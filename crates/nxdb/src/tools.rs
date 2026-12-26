// =============================================================================
// File: crates/nxdb/src/tools.rs
// Purpose: NXDB-43, tool-capable models. A tool-calling model is sent every tool schema of every request (MCP tool
//          descriptions or OpenAI function schemas), which costs prompt tokens and, with a big catalog, accuracy.
//          This module holds:
//            * tool cards: one JSON card per tool (`ToolCard`, parsed from an MCP tool or an OpenAI `tools[]`
//              entry), stored as one `tool` segment each (`SegmentKind::Tool`) of a `tools.nxdbp` partition
//              (`write_catalog` / `read_catalog`, every chunk verified on read);
//            * a tool router (`ToolCatalog::route`): picks, per request, only the cards the request needs. Scores are
//              IDF-weighted word matches (stems, a small action-verb table, tool name words weigh more), the same
//              word-level idea as router.rs. Tools already called in the conversation are always kept. A switchable
//              recall mode (`RecallMode::Recall`) keeps more cards when scores are close, and a request that matches
//              nothing well gets ALL tools (fail open: accuracy beats token savings);
//            * a tool-result cache (`ResultCache`) with expiry, like store_research.rs: key = SHA-256 of tool name +
//              canonical arguments, time-to-live per tool, byte and entry caps, and only tools the OPERATOR flagged
//              cacheable are ever cached.
//          Held tool calls (a call the model made that waits for the user, a long call) stay with the runtime: this
//          module never executes a tool and never holds a call; it only chooses cards and remembers results.
// Inputs:  tool JSON from MCP servers / API clients (UNTRUSTED: a tool server controls its own names, descriptions
//          and schemas), request text (UNTRUSTED), operator cache policy (trusted), tools.nxdbp (UNTRUSTED file).
// Outputs: selections (tool names), JSON for the model (`to_openai`), cached result text, a catalog partition file.
// Security controls:
//   - CWE-20: tool names allow-listed (`[A-Za-z0-9_.-]`, 1..=64), descriptions at most 4,000 characters, a card at
//     most 64 KiB, at most 4,096 tools, schema depth bounded; unknown card keys refused on read.
//   - CWE-345 / CWE-639: a tool's own JSON can NOT opt it into caching: the `cacheable` flag exists only in the
//     operator's policy (`set_cacheable`); a hostile server cannot get its results served from the cache, nor
//     get another tool's results (the key includes the tool name).
//   - CWE-400: result cache has an entry cap, a byte cap, a per-result cap and a TTL cap (7 days); eviction drops
//     expired entries, then least recently used.
//   - NIST SI-7: the catalog file is a partition: Merkle root and chunk hashes are checked when a card is read.
//   - Fail open for accuracy (not a security hole): an unclear request keeps all tools, so routing never hides a
//     tool the request needed. It cannot grant a tool: the runtime still checks every call against its own
//     permissions (a model can only call tools the runtime offered, and the runtime decides what runs).
//   - Errors and `is_error` results are never cached (CWE-524: a transient failure must not stick).
// Dependencies: serde_json, sha2 (pinned), partition.rs, router.rs (`tokens`, `QUESTION_WORDS`). No new crate.
// =============================================================================

use crate::partition::{PartitionReader, PartitionWriter, SegmentKind};
use crate::router::{tokens, QUESTION_WORDS};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

/// Catalog file name in a tool folder.
pub const TOOLS_FILE: &str = "tools.nxdbp";
/// Catalog partition format attribute.
pub const TOOLS_FORMAT: &str = "nxdb-tools-v1";
/// Most tools in a catalog (CWE-400).
pub const MAX_TOOLS: usize = 4096;
/// Longest tool name.
pub const MAX_NAME: usize = 64;
/// Longest description, characters.
pub const MAX_DESC_CHARS: usize = 4000;
/// Largest stored card, bytes.
pub const MAX_CARD_BYTES: usize = 64 * 1024;
/// Deepest JSON nesting accepted in a schema (CWE-674).
pub const MAX_SCHEMA_DEPTH: usize = 24;
/// Longest request text routed, bytes (the rest is ignored).
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Longest time-to-live of a cached result: 7 days.
pub const MAX_TTL_SECS: u64 = 7 * 24 * 3600;
/// Largest cached result, bytes.
pub const MAX_RESULT_BYTES: usize = 256 * 1024;
/// A top score below this keeps ALL tools (nothing matched well enough to trust the router).
pub const MIN_TOP_SCORE: f64 = 2.5;

/// Where a card came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolSource {
    /// MCP `tools/list` entry (`name`, `description`, `inputSchema`).
    Mcp,
    /// OpenAI `tools[]` entry (`{"type":"function","function":{name,description,parameters}}`).
    OpenAi,
}

/// One tool card.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCard {
    pub name: String,
    pub description: String,
    /// JSON Schema of the arguments (`inputSchema` / `parameters`).
    pub schema: Value,
    pub source: ToolSource,
}

/// SECURITY: tool names are allow-listed (CWE-20): they become segment names and cache keys.
pub fn valid_tool_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= MAX_NAME && n.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

fn depth_ok(v: &Value, d: usize) -> bool {
    if d > MAX_SCHEMA_DEPTH {
        return false;
    }
    match v {
        Value::Array(a) => a.iter().all(|x| depth_ok(x, d + 1)),
        Value::Object(o) => o.values().all(|x| depth_ok(x, d + 1)),
        _ => true,
    }
}

impl ToolCard {
    /// Builds a card, checking every bound.
    ///
    /// # Errors
    /// A one-line reason (no tool text echoed beyond the name check).
    pub fn new(name: &str, description: &str, schema: Value, source: ToolSource) -> Result<Self, String> {
        // SECURITY: allow-list before anything stores or keys on the name (CWE-20).
        if !valid_tool_name(name) {
            return Err("tool name not allowed (1..=64 of A-Z a-z 0-9 _ . -)".into());
        }
        if description.chars().count() > MAX_DESC_CHARS || description.chars().any(|c| c == '\0') {
            return Err("tool description too long or has NUL".into());
        }
        if !schema.is_object() || !depth_ok(&schema, 0) {
            return Err("tool schema must be a JSON object of limited depth".into());
        }
        let c = Self {
            name: name.to_string(),
            description: description.to_string(),
            schema,
            source,
        };
        if serde_json::to_vec(&c).map_or(true, |b| b.len() > MAX_CARD_BYTES) {
            return Err("tool card over 64 KiB".into());
        }
        Ok(c)
    }

    /// Parses an OpenAI tool (`{"type":"function","function":{...}}`) or an MCP tool (`{name, inputSchema}`).
    /// Any `cacheable` key in the input is IGNORED (the operator decides, see the module header).
    ///
    /// # Errors
    /// Unknown shape or a bound exceeded.
    pub fn from_json(v: &Value) -> Result<Self, String> {
        if let Some(f) = v
            .get("function")
            .filter(|_| v.get("type").and_then(Value::as_str) == Some("function"))
        {
            let name = f.get("name").and_then(Value::as_str).ok_or("function without a name")?;
            let desc = f.get("description").and_then(Value::as_str).unwrap_or("");
            let schema = f
                .get("parameters")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
            return Self::new(name, desc, schema, ToolSource::OpenAi);
        }
        let name = v.get("name").and_then(Value::as_str).ok_or("tool without a name")?;
        let desc = v.get("description").and_then(Value::as_str).unwrap_or("");
        let schema = v
            .get("inputSchema")
            .or_else(|| v.get("parameters"))
            .cloned()
            .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
        Self::new(name, desc, schema, ToolSource::Mcp)
    }

    /// The card as an OpenAI `tools[]` entry (what a chat template is given).
    pub fn to_openai(&self) -> Value {
        json!({"type": "function", "function": {"name": self.name, "description": self.description,
            "parameters": self.schema}})
    }

    /// Weighted words of the card: name words (incl. camelCase and `_`), description, parameter names and
    /// parameter descriptions. Value: (stem, in_name).
    fn words(&self) -> Vec<(String, bool)> {
        let mut out: Vec<(String, bool)> = Vec::new();
        for w in name_words(&self.name) {
            out.push((w, true));
        }
        for w in tokens(&self.description) {
            out.push((w, false));
        }
        if let Some(Value::Object(p)) = self.schema.get("properties") {
            for (k, v) in p.iter().take(64) {
                for w in name_words(k) {
                    out.push((w, false));
                }
                if let Some(d) = v.get("description").and_then(Value::as_str) {
                    for w in tokens(d) {
                        out.push((w, false));
                    }
                }
            }
        }
        out.into_iter()
            .filter(|(w, _)| !is_stop(w))
            .map(|(w, n)| (stem(&w), n))
            .collect()
    }
}

/// Splits a snake / kebab / dotted / camelCase name into lower-case words.
fn name_words(n: &str) -> Vec<String> {
    let mut spaced = String::new();
    let mut prev_lower = false;
    for c in n.chars() {
        if c.is_uppercase() && prev_lower {
            spaced.push(' ');
        }
        prev_lower = c.is_lowercase() || c.is_ascii_digit();
        spaced.push(c);
    }
    tokens(&spaced)
}

fn is_stop(w: &str) -> bool {
    const STOP: &[&str] = &[
        "my",
        "it",
        "its",
        "that",
        "this",
        "with",
        "from",
        "or",
        "at",
        "by",
        "as",
        "be",
        "if",
        "so",
        "up",
        "out",
        "into",
        "then",
        "also",
        "some",
        "any",
        "has",
        "have",
        "there",
        "them",
        "these",
        "those",
        "need",
        "want",
        "now",
        "just",
        "right",
        "using",
        "use",
        "used",
        "given",
        "optional",
        "optionally",
        "return",
        "returns",
    ];
    w.len() < 2 || QUESTION_WORDS.contains(&w) || STOP.contains(&w)
}

/// Light stemmer: plural and common verb endings (no dictionary, deterministic).
fn stem(w: &str) -> String {
    let s = w.to_string();
    let cut = |s: &str, suf: &str, min: usize| -> Option<String> {
        (s.len() >= suf.len() + min && s.ends_with(suf)).then(|| s[..s.len() - suf.len()].to_string())
    };
    if let Some(x) = cut(&s, "ies", 2) {
        return x + "y";
    }
    for (suf, min) in [("sses", 2), ("ing", 3), ("ed", 3), ("es", 3), ("s", 3)] {
        if suf == "sses" {
            if let Some(x) = cut(&s, suf, min) {
                return x + "ss";
            }
            continue;
        }
        if s.ends_with("ss") && suf == "s" {
            return s;
        }
        if let Some(x) = cut(&s, suf, min) {
            return x;
        }
    }
    s
}

/// Action groups: a request word and a card word of the same group both score the group token, so "show" finds a
/// "fetch" tool. A word may be in two groups. Small on purpose: it is a first-order help, not a thesaurus.
const ACTIONS: &[(&str, &[&str])] = &[
    (
        "act:get",
        &[
            "get", "show", "fetch", "read", "view", "lookup", "look", "retrieve", "open", "display", "detail", "check",
        ],
    ),
    (
        "act:list",
        &[
            "list",
            "browse",
            "enumerate",
            "all",
            "show",
            "every",
            "search",
            "find",
            "query",
        ],
    ),
    (
        "act:create",
        &[
            "create", "add", "new", "make", "start", "post", "register", "schedule", "write", "compose",
        ],
    ),
    (
        "act:delete",
        &[
            "delete", "remove", "drop", "erase", "cancel", "destroy", "discard", "clear",
        ],
    ),
    (
        "act:update",
        &[
            "update", "edit", "change", "modify", "set", "rename", "patch", "replace",
        ],
    ),
];

fn expand(stem_word: &str, out: &mut Vec<String>) {
    out.push(stem_word.to_string());
    for (g, ws) in ACTIONS {
        if ws.iter().any(|w| stem(w) == stem_word) {
            out.push((*g).to_string());
        }
    }
}

/// How many cards a request keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecallMode {
    /// No routing: every tool (the accuracy baseline).
    All,
    /// Fewer cards: keep scores at 50 % of the best, at least 3, at most 12.
    Lean,
    /// More cards when scores are close: keep scores at 15 % of the best, at least 8, at most 40.
    Recall,
}

impl RecallMode {
    fn params(self) -> (f64, usize, usize) {
        match self {
            Self::All => (0.0, usize::MAX, usize::MAX),
            Self::Lean => (0.5, 3, 12),
            Self::Recall => (0.15, 8, 40),
        }
    }
}

/// Operator cache policy of one tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachePolicy {
    pub ttl_secs: u64,
}

/// The routed tool set of a request.
#[derive(Debug, Clone, PartialEq)]
pub struct Selection {
    /// Names, in catalog order.
    pub names: Vec<String>,
    /// True when every tool was kept: nothing matched well, or routing was off. Never true after a cut
    /// ([`ToolCatalog::route_capped`]).
    pub all_kept: bool,
    /// Tools kept only because the conversation already called them.
    pub kept_called: usize,
    /// Best score (0 when no request word is known).
    pub top_score: f64,
}

/// A set of tool cards with their word index and the operator's cache policy.
#[derive(Debug, Clone, Default)]
pub struct ToolCatalog {
    cards: Vec<ToolCard>,
    /// Per card: token -> in_name (true wins).
    words: Vec<HashMap<String, bool>>,
    /// token -> number of cards holding it.
    df: HashMap<String, usize>,
    policy: BTreeMap<String, CachePolicy>,
}

impl ToolCatalog {
    /// Builds the catalog (duplicate names refused: a name must mean one tool, CWE-694).
    ///
    /// # Errors
    /// More than [`MAX_TOOLS`] or a duplicate name.
    pub fn new(cards: Vec<ToolCard>) -> Result<Self, String> {
        if cards.len() > MAX_TOOLS {
            return Err("too many tools".into());
        }
        let mut seen = HashSet::new();
        if !cards.iter().all(|c| seen.insert(c.name.clone())) {
            return Err("duplicate tool name".into());
        }
        let mut words = Vec::with_capacity(cards.len());
        let mut df: HashMap<String, usize> = HashMap::new();
        for c in &cards {
            let mut m: HashMap<String, bool> = HashMap::new();
            for (w, n) in c.words() {
                let mut ex = Vec::new();
                expand(&w, &mut ex);
                for e in ex {
                    let slot = m.entry(e).or_insert(false);
                    *slot |= n;
                }
            }
            for k in m.keys() {
                *df.entry(k.clone()).or_insert(0) += 1;
            }
            words.push(m);
        }
        Ok(Self {
            cards,
            words,
            df,
            policy: BTreeMap::new(),
        })
    }

    /// Parses a JSON array of tools (MCP or OpenAI entries).
    ///
    /// # Errors
    /// A bad entry (its position is named) or a bound exceeded.
    pub fn from_json_array(v: &Value) -> Result<Self, String> {
        let a = v.as_array().ok_or("tools must be a JSON array")?;
        let cards = a
            .iter()
            .enumerate()
            .map(|(i, t)| ToolCard::from_json(t).map_err(|e| format!("tool {i}: {e}")))
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(cards)
    }

    pub fn cards(&self) -> &[ToolCard] {
        &self.cards
    }
    pub fn len(&self) -> usize {
        self.cards.len()
    }
    pub fn is_empty(&self) -> bool {
        self.cards.is_empty()
    }
    pub fn get(&self, name: &str) -> Option<&ToolCard> {
        self.cards.iter().find(|c| c.name == name)
    }

    /// Operator flag: results of `name` may be cached for `ttl_secs` (1..=7 days). Without this call a tool is
    /// never cached.
    ///
    /// # Errors
    /// Unknown tool or a TTL outside the range.
    pub fn set_cacheable(&mut self, name: &str, ttl_secs: u64) -> Result<(), String> {
        if self.get(name).is_none() {
            return Err("unknown tool".into());
        }
        if ttl_secs == 0 || ttl_secs > MAX_TTL_SECS {
            return Err("ttl must be 1 second..=7 days".into());
        }
        self.policy.insert(name.to_string(), CachePolicy { ttl_secs });
        Ok(())
    }

    /// The cache policy of a tool (`None` = never cached).
    pub fn policy(&self, name: &str) -> Option<CachePolicy> {
        self.policy.get(name).copied()
    }

    /// Scores of every card for a request (same order as `cards`).
    pub fn scores(&self, request: &str) -> Vec<f64> {
        let cut = request
            .char_indices()
            .nth(MAX_REQUEST_BYTES)
            .map_or(request.len(), |(i, _)| i);
        let mut q: Vec<String> = Vec::new();
        for t in tokens(&request[..cut]) {
            if !is_stop(&t) {
                expand(&stem(&t), &mut q);
            }
        }
        q.sort();
        q.dedup();
        let n = self.cards.len().max(1) as f64;
        self.words
            .iter()
            .map(|m| {
                q.iter()
                    .filter_map(|w| {
                        let in_name = *m.get(w)?;
                        let idf = (1.0 + n / *self.df.get(w).unwrap_or(&1) as f64).ln();
                        // A word of the tool's name says more about it than a description word does.
                        Some(if in_name { idf * 1.5 } else { idf })
                    })
                    .sum()
            })
            .collect()
    }

    /// Picks the tools one request needs. `called` = names already called in this conversation (always kept, even
    /// in `Lean`). `RecallMode::All`, an empty catalog, or a top score under [`MIN_TOP_SCORE`] keeps every tool.
    ///
    /// Security: only chooses what is OFFERED; it cannot make a tool callable that the runtime would refuse.
    pub fn route(&self, request: &str, called: &[&str], mode: RecallMode) -> Selection {
        let all = |top: f64| Selection {
            names: self.cards.iter().map(|c| c.name.clone()).collect(),
            all_kept: true,
            kept_called: 0,
            top_score: top,
        };
        if mode == RecallMode::All || self.cards.is_empty() {
            return all(0.0);
        }
        let sc = self.scores(request);
        let top = sc.iter().copied().fold(0.0, f64::max);
        if top < MIN_TOP_SCORE {
            return all(top);
        }
        let (ratio, min_keep, max_keep) = mode.params();
        let mut order: Vec<usize> = (0..sc.len()).collect();
        order.sort_by(|&a, &b| sc[b].total_cmp(&sc[a]).then(a.cmp(&b)));
        // Keep by ratio to the best score, then floor at min_keep, cap at max_keep (a tie at the cut stays: equal
        // scores are not told apart, so dropping one of them would be arbitrary).
        let mut keep = order
            .iter()
            .take_while(|&&i| sc[i] >= ratio * top)
            .count()
            .max(min_keep)
            .min(max_keep);
        keep = keep.min(order.len());
        while keep < order.len() && keep > 0 && sc[order[keep]] == sc[order[keep - 1]] && sc[order[keep]] > 0.0 {
            keep += 1;
        }
        let mut pick: HashSet<usize> = order[..keep].iter().copied().collect();
        let before = pick.len();
        for (i, c) in self.cards.iter().enumerate() {
            if called.contains(&c.name.as_str()) {
                pick.insert(i);
            }
        }
        let kept_called = pick.len() - before;
        let mut idx: Vec<usize> = pick.into_iter().collect();
        idx.sort_unstable();
        Selection {
            names: idx.iter().map(|&i| self.cards[i].name.clone()).collect(),
            all_kept: false,
            kept_called,
            top_score: top,
        }
    }

    /// [`Self::route`], then at most `max_tools` names (PC-NXDB-43-1: the NEXUS runtime refuses more than 64 tool
    /// definitions with HTTP 400, so an all-tools fallback over a 120-tool catalog failed the whole request).
    /// Over the cap, tools the conversation already called are kept first, then the best-scored ones (ties in
    /// catalog order). Returns the selection and whether the cap cut it. `max_tools` 0 = no cap.
    ///
    /// Security: bounds what is offered to the model (CWE-400); never adds a tool the route did not keep.
    pub fn route_capped(
        &self,
        request: &str,
        called: &[&str],
        mode: RecallMode,
        max_tools: usize,
    ) -> (Selection, bool) {
        let sel = self.route(request, called, mode);
        if max_tools == 0 || sel.names.len() <= max_tools {
            return (sel, false);
        }
        let sc = self.scores(request);
        let kept: HashSet<&str> = sel.names.iter().map(String::as_str).collect();
        let mut order: Vec<usize> = (0..self.cards.len())
            .filter(|&i| kept.contains(self.cards[i].name.as_str()))
            .collect();
        let is_called = |i: usize| called.contains(&self.cards[i].name.as_str());
        order.sort_by(|&a, &b| {
            is_called(b)
                .cmp(&is_called(a))
                .then(sc[b].total_cmp(&sc[a]))
                .then(a.cmp(&b))
        });
        let mut idx: Vec<usize> = order.into_iter().take(max_tools).collect();
        idx.sort_unstable();
        let names: Vec<String> = idx.iter().map(|&i| self.cards[i].name.clone()).collect();
        let kept_called = sel.kept_called.min(names.len());
        (
            Selection {
                names,
                // The cap left tools out, so not every tool was kept, also when nothing matched.
                all_kept: false,
                kept_called,
                ..sel
            },
            true,
        )
    }

    /// Bytes of the OpenAI `tools[]` JSON for `names` (compact), the text a chat template receives.
    pub fn prompt_bytes(&self, names: &[String]) -> usize {
        self.cards
            .iter()
            .filter(|c| names.contains(&c.name))
            .map(|c| serde_json::to_vec(&c.to_openai()).map_or(0, |b| b.len()))
            .sum()
    }
}

/// Rough prompt tokens of `bytes` of JSON: 1 token per 4 bytes (an ESTIMATE; the real tokenizer is a PC check).
pub fn est_tokens(bytes: usize) -> usize {
    bytes.div_ceil(4)
}

/// Writes the catalog as a partition: one `tool/<name>` segment of kind `tool` per card.
///
/// # Errors
/// Partition write errors (an existing file is refused, no clobbering).
pub fn write_catalog(path: &Path, cat: &ToolCatalog) -> Result<(), String> {
    let mut w = PartitionWriter::create(path, 64 << 10, 4 << 20).map_err(|e| e.to_string())?;
    w.set_attr("format", TOOLS_FORMAT);
    w.set_attr("tools", &cat.len().to_string());
    for c in cat.cards() {
        let b = serde_json::to_vec(c).map_err(|_| "cannot encode a card".to_string())?;
        let mut at = BTreeMap::new();
        at.insert("source".to_string(), format!("{:?}", c.source).to_lowercase());
        w.add_segment(
            &format!("tool/{}", c.name),
            SegmentKind::Tool,
            at,
            &mut &b[..],
            b.len() as u64,
        )
        .map_err(|e| e.to_string())?;
    }
    w.finish().map(|_| ()).map_err(|e| e.to_string())
}

/// Reads a catalog partition (chunk-verified; the cache policy is NOT stored: it is the operator's).
///
/// # Errors
/// Wrong format, unreadable or damaged file, a bad card.
pub fn read_catalog(path: &Path) -> Result<ToolCatalog, String> {
    let mut r = PartitionReader::open(path).map_err(|e| e.to_string())?;
    if r.manifest().attrs.get("format").map(String::as_str) != Some(TOOLS_FORMAT) {
        return Err("not a tool catalog".into());
    }
    let names: Vec<(String, u64)> = r
        .manifest()
        .segments
        .iter()
        .filter(|s| s.kind == SegmentKind::Tool)
        .map(|s| (s.name.clone(), s.length))
        .collect();
    let mut cards = Vec::new();
    for (n, len) in names {
        // SECURITY: size cap before allocation (CWE-400); chunk hashes checked by the reader (NIST SI-7).
        let b = r
            .read_range(&n, 0, len, MAX_CARD_BYTES as u64)
            .map_err(|e| e.to_string())?;
        let c: ToolCard = serde_json::from_slice(&b).map_err(|_| "a card is not valid".to_string())?;
        // Re-validate: a card in a file is as untrusted as one from a server.
        let c = ToolCard::new(&c.name, &c.description, c.schema, c.source)?;
        if n != format!("tool/{}", c.name) {
            return Err("a card's segment name differs from its tool name".into());
        }
        cards.push(c);
    }
    ToolCatalog::new(cards)
}

// ---------------------------------------------------------------------------------------------------------------
// Result cache
// ---------------------------------------------------------------------------------------------------------------

/// Canonical JSON: object keys sorted, no whitespace, so equal arguments give one key.
pub fn canonical_json(v: &Value) -> String {
    fn go(v: &Value, out: &mut String) {
        match v {
            Value::Object(o) => {
                let mut ks: Vec<&String> = o.keys().collect();
                ks.sort();
                out.push('{');
                for (i, k) in ks.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(k).unwrap_or_default());
                    out.push(':');
                    go(&o[*k], out);
                }
                out.push('}');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    go(x, out);
                }
                out.push(']');
            }
            x => out.push_str(&x.to_string()),
        }
    }
    let mut s = String::new();
    go(v, &mut s);
    s
}

/// Cache key: SHA-256 (hex) of tool name, a NUL, and the canonical arguments.
pub fn cache_key(tool: &str, args: &Value) -> String {
    let mut h = Sha256::new();
    h.update(tool.as_bytes());
    h.update([0u8]);
    h.update(canonical_json(args).as_bytes());
    crate::partition::hex(&h.finalize())
}

/// What a cache lookup found.
#[derive(Debug, Clone, PartialEq)]
pub enum CacheLookup {
    /// Within its time-to-live: use this text instead of calling the tool.
    Fresh(String),
    /// Cached but expired (removed): call the tool and `put` again.
    Stale,
    /// Not cached: call the tool.
    Missing,
    /// The tool is not flagged cacheable by the operator: call the tool (never cached).
    NotCacheable,
}

/// Counters of one cache.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub expired: u64,
    pub evicted: u64,
    pub refused: u64,
}

struct CEntry {
    result: String,
    expires_at: u64,
    last_used: u64,
}

/// In-memory tool-result cache. The caller passes the clock (`now`, Unix seconds) so tests and replays are exact.
pub struct ResultCache {
    max_bytes: usize,
    max_entries: usize,
    bytes: usize,
    tick: u64,
    map: HashMap<String, CEntry>,
    pub stats: CacheStats,
}

impl ResultCache {
    /// `max_bytes` of cached result text (at most 1 GiB) and `max_entries` (at most 1,000,000).
    pub fn new(max_bytes: usize, max_entries: usize) -> Self {
        Self {
            max_bytes: max_bytes.min(1 << 30),
            max_entries: max_entries.clamp(1, 1_000_000),
            bytes: 0,
            tick: 0,
            map: HashMap::new(),
            stats: CacheStats::default(),
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Looks a call up. Never runs a tool.
    pub fn get(&mut self, cat: &ToolCatalog, tool: &str, args: &Value, now: u64) -> CacheLookup {
        // SECURITY: only operator-flagged tools are ever served from the cache (CWE-345).
        if cat.policy(tool).is_none() {
            return CacheLookup::NotCacheable;
        }
        self.tick += 1;
        let k = cache_key(tool, args);
        match self.map.get_mut(&k) {
            None => {
                self.stats.misses += 1;
                CacheLookup::Missing
            }
            Some(e) if e.expires_at <= now => {
                self.bytes -= e.result.len();
                self.map.remove(&k);
                self.stats.expired += 1;
                CacheLookup::Stale
            }
            Some(e) => {
                e.last_used = self.tick;
                self.stats.hits += 1;
                CacheLookup::Fresh(e.result.clone())
            }
        }
    }

    /// Remembers a successful result for the tool's TTL. Returns false (nothing stored) for a tool not flagged
    /// cacheable, an error result, or a result over [`MAX_RESULT_BYTES`] or the byte cap.
    pub fn put(&mut self, cat: &ToolCatalog, tool: &str, args: &Value, result: &str, is_error: bool, now: u64) -> bool {
        let Some(pol) = cat.policy(tool) else {
            self.stats.refused += 1;
            return false;
        };
        // SECURITY: a failed call is never cached (CWE-524); size bounds (CWE-400).
        if is_error || result.len() > MAX_RESULT_BYTES || result.len() > self.max_bytes {
            self.stats.refused += 1;
            return false;
        }
        self.tick += 1;
        let k = cache_key(tool, args);
        if let Some(old) = self.map.remove(&k) {
            self.bytes -= old.result.len();
        }
        self.map.insert(
            k,
            CEntry {
                result: result.to_string(),
                expires_at: now.saturating_add(pol.ttl_secs),
                last_used: self.tick,
            },
        );
        self.bytes += result.len();
        self.shrink(now);
        true
    }

    /// Drops expired entries, then least recently used ones, until both caps hold.
    fn shrink(&mut self, now: u64) {
        if self.bytes <= self.max_bytes && self.map.len() <= self.max_entries {
            return;
        }
        let dead: Vec<String> = self
            .map
            .iter()
            .filter(|(_, e)| e.expires_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for k in dead {
            if let Some(e) = self.map.remove(&k) {
                self.bytes -= e.result.len();
                self.stats.expired += 1;
            }
        }
        while self.bytes > self.max_bytes || self.map.len() > self.max_entries {
            let Some(k) = self.map.iter().min_by_key(|(_, e)| e.last_used).map(|(k, _)| k.clone()) else {
                break;
            };
            if let Some(e) = self.map.remove(&k) {
                self.bytes -= e.result.len();
                self.stats.evicted += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOUNS: &[(&str, &str)] = &[
        ("invoice", "invoices"),
        ("customer", "customers"),
        ("ticket", "tickets"),
        ("calendar event", "calendar events"),
        ("file", "files"),
        ("repository", "repositories"),
        ("pull request", "pull requests"),
        ("branch", "branches"),
        ("email", "emails"),
        ("contact", "contacts"),
        ("note", "notes"),
        ("task", "tasks"),
        ("project", "projects"),
        ("reminder", "reminders"),
        ("order", "orders"),
        ("product", "products"),
        ("payment", "payments"),
        ("subscription", "subscriptions"),
        ("user", "users"),
        ("server", "servers"),
        ("deployment", "deployments"),
        ("log entry", "log entries"),
        ("alert", "alerts"),
        ("document", "documents"),
        ("playlist", "playlists"),
        ("photo", "photos"),
        ("shipment", "shipments"),
        ("booking", "bookings"),
        ("review", "reviews"),
        ("coupon", "coupons"),
    ];

    /// 30 nouns x 4 actions = 120 tools, OpenAI style, with descriptions and parameters like real catalogs.
    fn catalog120() -> ToolCatalog {
        let mut v = Vec::new();
        for (s, p) in NOUNS {
            let id = s.replace(' ', "_");
            let idp = p.replace(' ', "_");
            let mk = |name: String, desc: String, props: Value, req: Value| {
                json!({"type": "function", "function": {"name": name, "description": desc,
                    "parameters": {"type": "object", "properties": props, "required": req}}})
            };
            v.push(mk(
                format!("list_{idp}"),
                format!("List the {p} of the account, newest first. Optional filters narrow the result."),
                json!({"status": {"type": "string", "description": format!("only {p} in this state")},
                       "limit": {"type": "integer", "description": "most rows to return"}}),
                json!([]),
            ));
            v.push(mk(
                format!("get_{id}"),
                format!("Fetch one {s} by its identifier with every field."),
                json!({"id": {"type": "string", "description": format!("identifier of the {s}")}}),
                json!(["id"]),
            ));
            v.push(mk(
                format!("create_{id}"),
                format!("Create a new {s} from the given fields and return its identifier."),
                json!({"title": {"type": "string", "description": format!("short title of the {s}")},
                       "details": {"type": "string", "description": "free text body"}}),
                json!(["title"]),
            ));
            v.push(mk(
                format!("delete_{id}"),
                format!("Delete a {s} by identifier. This cannot be undone."),
                json!({"id": {"type": "string", "description": format!("identifier of the {s}")}}),
                json!(["id"]),
            ));
        }
        ToolCatalog::from_json_array(&Value::Array(v)).unwrap()
    }

    /// (request, needed tools, kind). Kinds: A = wording from the router's action table, B = wording outside the
    /// table (the noun is still named), C = no noun of the tool in the request (hard).
    fn labelled() -> Vec<(String, Vec<String>, char)> {
        let mut out = Vec::new();
        // Deterministic spread over nouns and actions (LCG, fixed seed): 72 single-tool requests.
        let mut x: u64 = 0x9E37_79B9;
        let a_forms: [&[&str]; 4] = [
            &[
                "show me all {p} from last week",
                "list every one of my {p}",
                "browse the {p}, newest first",
            ],
            &[
                "fetch the {s} with id 4711",
                "show details of {s} 88",
                "look up the {s} number 12",
            ],
            &[
                "create a new {s} called Quarterly review",
                "add a {s} titled Welcome",
                "make a {s} named Alpha",
            ],
            &[
                "delete the {s} with id 9",
                "remove {s} 31 please",
                "erase the {s} number 5",
            ],
        ];
        let b_forms: [&[&str]; 4] = [
            &[
                "what {p} do I have open",
                "give me a rundown of the {p}",
                "pull up the {p} I still owe a look",
            ],
            &[
                "pull up {s} 4711 for me",
                "I need the full record of {s} 88",
                "grab {s} 12",
            ],
            &[
                "spin up a {s} for the Berlin team",
                "whip up a {s} named Beta",
                "put together a {s} for Monday",
            ],
            &["get rid of {s} 31", "bin the {s} with id 77", "throw away {s} 5"],
        ];
        for n in 0..72 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let noun = ((x >> 33) % NOUNS.len() as u64) as usize;
            let act = ((x >> 20) % 4) as usize;
            let kind_b = n % 3 == 2;
            let forms = if kind_b { &b_forms } else { &a_forms };
            let f = forms[act][(x >> 8) as usize % 3];
            let (s, p) = NOUNS[noun];
            let text = f.replace("{s}", s).replace("{p}", p);
            let id = s.replace(' ', "_");
            let idp = p.replace(' ', "_");
            let tool = match act {
                0 => format!("list_{idp}"),
                1 => format!("get_{id}"),
                2 => format!("create_{id}"),
                _ => format!("delete_{id}"),
            };
            out.push((text, vec![tool], if kind_b { 'B' } else { 'A' }));
        }
        // Two-tool requests (both needed).
        out.push((
            "look up customer 5 and then create a new ticket for them".into(),
            vec!["get_customer".into(), "create_ticket".into()],
            'A',
        ));
        out.push((
            "delete the old coupon 3 and add a new coupon called Spring".into(),
            vec!["delete_coupon".into(), "create_coupon".into()],
            'A',
        ));
        out.push((
            "fetch order 17 then list all shipments".into(),
            vec!["get_order".into(), "list_shipments".into()],
            'A',
        ));
        // Hard: the noun is not named.
        out.push(("what is on my plate today".into(), vec!["list_tasks".into()], 'C'));
        out.push(("who still owes us money".into(), vec!["list_invoices".into()], 'C'));
        out.push((
            "tell the Berlin office we are late".into(),
            vec!["create_email".into()],
            'C',
        ));
        out.push(("is the site up".into(), vec!["list_alerts".into()], 'C'));
        out
    }

    #[test]
    fn route_recall_and_tokens_on_labelled_set() {
        let cat = catalog120();
        assert_eq!(cat.len(), 120);
        let set = labelled();
        assert!(set.len() >= 60);
        let all_names: Vec<String> = cat.cards().iter().map(|c| c.name.clone()).collect();
        let all_bytes = cat.prompt_bytes(&all_names);
        let mut report = Vec::new();
        for mode in [RecallMode::All, RecallMode::Lean, RecallMode::Recall] {
            let (mut hit, mut total_bytes, mut kept, mut fell) = (0usize, 0usize, 0usize, 0usize);
            let mut missed = Vec::new();
            for (req, need, kind) in &set {
                let s = cat.route(req, &[], mode);
                let ok = need.iter().all(|t| s.names.contains(t));
                if ok {
                    hit += 1;
                } else {
                    missed.push(format!("{kind}:{req}"));
                }
                total_bytes += cat.prompt_bytes(&s.names);
                kept += s.names.len();
                fell += usize::from(s.all_kept);
            }
            let n = set.len();
            report.push(format!(
                "mode={mode:?} requests={n} recall={hit}/{n} mean_tools={:.1} fell_back_to_all={fell} mean_tokens_est={} \
                 all_tokens_est={} missed={missed:?}",
                kept as f64 / n as f64,
                est_tokens(total_bytes / n),
                est_tokens(all_bytes)
            ));
            if mode == RecallMode::All {
                assert_eq!(hit, n, "all-tools baseline must hold every needed tool");
            }
        }
        for r in &report {
            println!("NXDB43 {r}");
        }
        // The shipped accuracy mode must not lose a labelled needed tool; the hard kind-C cases must be caught by
        // the fail-open rule (this is checked, not tuned: see docs/research/nxdb43-tool-routing.md).
        let cat = &cat;
        for (req, need, kind) in &set {
            let s = cat.route(req, &[], RecallMode::Recall);
            assert!(
                need.iter().all(|t| s.names.contains(t)),
                "Recall mode missed a needed tool: {kind}:{req}"
            );
        }
    }

    #[test]
    fn called_tools_are_always_kept() {
        let cat = catalog120();
        let s = cat.route("delete the invoice with id 9", &["get_photo"], RecallMode::Lean);
        assert!(s.names.contains(&"get_photo".to_string()) && s.kept_called == 1 && !s.all_kept);
        assert!(s.names.contains(&"delete_invoice".to_string()));
    }

    #[test]
    fn unclear_request_keeps_everything() {
        let cat = catalog120();
        let s = cat.route("hmm", &[], RecallMode::Lean);
        assert!(s.all_kept && s.names.len() == 120);
        // PC-NXDB-43-1: the fallback stays under the runtime's 64-tool cap, called tools first.
        let (c, cut) = cat.route_capped("hmm", &["get_photo"], RecallMode::Lean, 64);
        assert!(cut && !c.all_kept && c.names.len() == 64 && c.names.contains(&"get_photo".to_string()));
        // Without a cap nothing is left out.
        let (c, cut) = cat.route_capped("hmm", &[], RecallMode::Lean, 0);
        assert!(!cut && c.all_kept && c.names.len() == 120);
        let (c, cut) = cat.route_capped("delete the invoice with id 9", &[], RecallMode::Lean, 64);
        assert!(!cut && c == cat.route("delete the invoice with id 9", &[], RecallMode::Lean));
    }

    #[test]
    fn parse_both_shapes_and_refuse_bad() {
        let oa = json!({"type": "function", "function": {"name": "get_weather", "description": "x",
            "parameters": {"type": "object", "properties": {}}}});
        let mcp = json!({"name": "read_file", "description": "y", "inputSchema": {"type": "object"},
            "cacheable": true});
        assert_eq!(ToolCard::from_json(&oa).unwrap().source, ToolSource::OpenAi);
        assert_eq!(ToolCard::from_json(&mcp).unwrap().source, ToolSource::Mcp);
        for bad in [
            json!({"name": "a b"}),
            json!({"name": ""}),
            json!({"name": "../x"}),
            json!({"description": "x"}),
        ] {
            assert!(ToolCard::from_json(&bad).is_err());
        }
        let mut deep = json!({});
        for _ in 0..40 {
            deep = json!({"a": deep});
        }
        assert!(ToolCard::new("t", "", deep, ToolSource::Mcp).is_err());
        let dup = Value::Array(vec![oa.clone(), oa]);
        assert!(ToolCatalog::from_json_array(&dup).is_err());
    }

    #[test]
    fn catalog_partition_roundtrip_and_tamper() {
        let d = std::env::temp_dir().join(format!("nxdb-tools-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let cat = catalog120();
        let p = d.join(TOOLS_FILE);
        write_catalog(&p, &cat).unwrap();
        let back = read_catalog(&p).unwrap();
        assert_eq!(back.cards(), cat.cards());
        assert!(write_catalog(&p, &cat).is_err(), "no clobbering");
        // Flip one byte inside the data area: a chunk check must fail.
        let mut b = std::fs::read(&p).unwrap();
        let n = b.len();
        b[n - 100] ^= 0xFF;
        std::fs::write(&p, &b).unwrap();
        assert!(read_catalog(&p).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn cache_rules() {
        let mut cat = catalog120();
        cat.set_cacheable("get_invoice", 60).unwrap();
        assert!(cat.set_cacheable("nope", 60).is_err() && cat.set_cacheable("get_invoice", 0).is_err());
        assert!(cat.set_cacheable("get_invoice", MAX_TTL_SECS + 1).is_err());
        let mut c = ResultCache::new(1000, 10);
        let a = json!({"id": "1", "x": [1, 2]});
        let a2 = json!({"x": [1, 2], "id": "1"});
        assert_eq!(
            cache_key("get_invoice", &a),
            cache_key("get_invoice", &a2),
            "key order must not matter"
        );
        assert_ne!(cache_key("get_invoice", &a), cache_key("get_order", &a));
        assert!(c.put(&cat, "get_invoice", &a, "RESULT", false, 100));
        assert_eq!(
            c.get(&cat, "get_invoice", &a2, 159),
            CacheLookup::Fresh("RESULT".into())
        );
        assert_eq!(c.get(&cat, "get_invoice", &a, 160), CacheLookup::Stale);
        assert_eq!(c.get(&cat, "get_invoice", &a, 160), CacheLookup::Missing);
        // Not flagged: never stored, never served.
        assert!(!c.put(&cat, "delete_invoice", &a, "R", false, 0));
        assert_eq!(c.get(&cat, "delete_invoice", &a, 0), CacheLookup::NotCacheable);
        // Errors and oversize are never stored.
        assert!(!c.put(&cat, "get_invoice", &a, "boom", true, 0));
        assert!(!c.put(&cat, "get_invoice", &a, &"x".repeat(1001), false, 0));
        // Byte cap: LRU goes first.
        let mut c = ResultCache::new(30, 10);
        for i in 0..5 {
            assert!(c.put(&cat, "get_invoice", &json!({"id": i}), "0123456789", false, 0));
        }
        assert!(c.bytes() <= 30 && c.len() == 3 && c.stats.evicted == 2);
        assert_eq!(c.get(&cat, "get_invoice", &json!({"id": 0}), 1), CacheLookup::Missing);
        assert!(matches!(
            c.get(&cat, "get_invoice", &json!({"id": 4}), 1),
            CacheLookup::Fresh(_)
        ));
    }
}
