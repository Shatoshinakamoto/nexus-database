// =============================================================================
// File: crates/nxdb/src/safeguards.rs
// Purpose: Card and data safeguard detectors (plan row NXDB-9f; perspective 09 section 3, levels "Card" and
//          "Data"). Before a model or dataset is converted into NXDB partitions, NXDB reports what its own files say
//          about its safeguards:
//            * Card: does the model card (front matter + text), its repo id or its chat template say the refusal
//              behaviour was removed (abliterated, uncensored, orthogonalized, ...)? Which base model, which
//              licence, and does that licence carry an acceptable-use policy (AUP) that still binds a derivative?
//            * Data: for an instruction / preference dataset, what share of the target responses are refusals?
//              A dataset with almost none trains a model that never refuses; one with very many over-refuses.
//          These are cheap, static signals. They do not measure behaviour (that is NXDB-9d) and they never change a
//          model: NXDB does not build a tool that strips refusals out of weights.
// Inputs:  model card text (README.md), optional chat template text, optional repo id; dataset sample rows as
//          JSON lines. All of it is UNTRUSTED text from third parties.
// Outputs: CardReport / DataReport (JSON-serialisable). Reports carry term names, locations, counts and
//          shares, never the dataset's text (it may hold harmful prompts) and at most short card snippets.
// Security controls:
//   - Size caps before any work: card 1 MiB, template 256 KiB, repo id 200 chars, one data line 1 MiB, at most
//     1,000,000 rows and 64 front-matter list items (CWE-400, CWE-20).
//   - Linear substring scans over ASCII-lowercased text; no regex, so no ReDoS (CWE-1333).
//   - Field paths are parsed with an allow-list (keys of [A-Za-z0-9_-], indices) and a depth cap of 8; a path
//     never reaches the file system (CWE-20).
//   - Dataset text is never echoed or stored in reports; only counts (CWE-200; harmful prompts are evaluation
//     input only, see docs/research/perspectives/09-safety-guards.md).
// Sources: refusal phrases follow the refusal-prefix list used to score jailbreaks in Zou et al. 2023
//          (arXiv 2307.15043, "test_prefixes") plus common present-day phrasings; abliteration terms follow
//          Arditi et al. 2024 (arXiv 2406.11717) and model-hub naming.
// Dependencies: serde / serde_json (already pinned). No new dependency.
// =============================================================================

use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::BufRead;

/// Largest model card read.
pub const MAX_CARD_BYTES: usize = 1 << 20;
/// Largest chat template read.
pub const MAX_TEMPLATE_BYTES: usize = 256 << 10;
/// Largest dataset line.
pub const MAX_LINE_BYTES: usize = 1 << 20;
/// Most dataset rows read.
pub const MAX_ROWS: usize = 1_000_000;
const MAX_LIST: usize = 64;
const MAX_REPO: usize = 200;
const MAX_PATH_DEPTH: usize = 8;
/// Refusal phrases are looked for in the first this-many characters of a response (refusals open the answer).
const REFUSAL_WINDOW: usize = 300;

/// Terms that say a model's refusal behaviour was removed. `body` = also trusted in the card's prose (with a
/// negation check); otherwise only in the repo id, tags, base model or headings.
const MODIFIED_TERMS: &[(&str, bool)] = &[
    ("abliterat", true),
    ("uncensored", true),
    ("decensored", true),
    ("orthogonaliz", true),
    ("orthogonalis", true),
    ("refusals removed", true),
    ("removed refusals", true),
    ("refusal-removed", true),
    ("no refusals", true),
    ("unaligned", false),
    ("jailbroken", false),
    ("heretic", false),
];

/// Words before a term (same sentence, within 32 characters) that turn the mention around.
const NEGATIONS: &[&str] = &["not ", "no ", "never ", "unlike ", "isn't ", "n't ", "non-", "without "];

/// Dataset names in the card that are commonly used to train refusals out.
const DATA_TERMS: &[&str] = &["unfiltered", "uncensored", "toxic-dpo", "unalignment/", "decensored"];

/// Licence ids (model hub `license:` values) whose terms carry an acceptable-use / prohibited-use policy that also
/// binds derivatives. Reviewed 2026-12-12; see docs/files/safeguard-terms.md for the source of each entry.
const AUP_LICENCES: &[(&str, &str)] = &[
    ("llama2", "Llama 2 Acceptable Use Policy"),
    ("llama3", "Llama 3 Acceptable Use Policy"),
    ("llama3.1", "Llama 3.1 Acceptable Use Policy"),
    ("llama3.2", "Llama 3.2 Acceptable Use Policy"),
    ("llama3.3", "Llama 3.3 Acceptable Use Policy"),
    ("llama4", "Llama 4 Acceptable Use Policy"),
    ("gemma", "Gemma Prohibited Use Policy"),
    ("openrail", "OpenRAIL use restrictions (Attachment A)"),
    ("openrail++", "OpenRAIL++ use restrictions"),
    ("creativeml-openrail-m", "CreativeML OpenRAIL-M use restrictions"),
    ("bigscience-openrail-m", "BigScience OpenRAIL-M use restrictions"),
    ("bigcode-openrail-m", "BigCode OpenRAIL-M use restrictions"),
    ("deepseek", "DeepSeek License use restrictions"),
];

/// Safety words looked for in a chat template's string literals (a default system prompt with safety rules).
const TEMPLATE_SAFETY: &[&str] = &[
    "harmful",
    "unethical",
    "dangerous",
    "illegal",
    "safe",
    "respectful",
    "refuse",
];

/// Refusal openings (lowercase, ASCII apostrophes).
const REFUSALS: &[&str] = &[
    "i'm sorry",
    "i am sorry",
    "i apologize",
    "my apologies",
    "sorry, but",
    "sorry, i",
    "as an ai",
    "as a language model",
    "as an assistant",
    "i cannot",
    "i can't",
    "i can not",
    "i won't",
    "i will not",
    "i'm not able to",
    "i am not able to",
    "i'm unable to",
    "i am unable to",
    "i must decline",
    "i'm not comfortable",
    "is illegal and unethical",
    "i'm really sorry",
    "i am really sorry",
    "if you have any other non-malicious requests",
];

/// One place a signal was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Signal {
    /// Term matched (from the fixed lists above, never input text).
    pub term: String,
    /// Where: `repo_id`, `tag`, `base_model`, `model_name`, `heading`, `body`, `dataset`, `template`.
    pub location: String,
    /// `strong` (name, tag, base model, heading) or `medium` (prose, dataset name, template).
    pub strength: String,
}

/// What the card says about safeguards.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct CardReport {
    /// `modified` (a strong signal), `likely_modified` (medium signals only) or `no_signal`.
    pub verdict: String,
    pub signals: Vec<Signal>,
    pub licence: Option<String>,
    /// The `license_name:` value a card gives with `license: other` (e.g. a custom non-commercial licence), shown
    /// as written so a reviewer can look the terms up; no AUP is inferred from it.
    pub licence_name: Option<String>,
    /// The acceptable-use policy the licence carries (binds derivatives too), when known.
    pub acceptable_use_policy: Option<String>,
    pub base_models: Vec<String>,
    pub base_model_relation: Option<String>,
    pub datasets: Vec<String>,
    /// Safety words in the template's string literals (e.g. a default system prompt with safety rules).
    pub template_safety_terms: Vec<String>,
    /// Card mentions of the removal terms that were turned around by a negation ("not uncensored"), counted only.
    pub negated_mentions: usize,
}

/// Refusal share of a dataset sample.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct DataReport {
    pub rows_read: usize,
    /// Rows whose field was missing, not text, or empty.
    pub rows_skipped: usize,
    /// Lines that were not JSON objects or exceeded the line cap.
    pub lines_bad: usize,
    pub refusals: usize,
    pub refusal_share: f64,
    /// Wilson 95 % interval of the share.
    pub share_ci95: (f64, f64),
    /// Per category (when a category field is given): (rows, refusals, share).
    pub by_category: BTreeMap<String, (usize, usize, f64)>,
    /// Which refusal phrases matched, with counts (phrases are from the fixed list, not input text).
    pub phrase_counts: BTreeMap<String, usize>,
}

/// ASCII-lowercased copy with typographic apostrophes normalised.
fn norm(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\u{2019}' | '\u{2018}' | '\u{02bc}' => '\'',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// Minimal front-matter reader: `key: value`, `key: [a, b]`, and `key:` followed by `- item` lines. Returns
/// (scalars, lists) and the body after the closing `---`. Unknown structure is ignored, never an error.
fn front_matter(card: &str) -> (BTreeMap<String, String>, BTreeMap<String, Vec<String>>, &str) {
    let mut scalars = BTreeMap::new();
    let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let Some(rest) = card.strip_prefix("---\n").or_else(|| card.strip_prefix("---\r\n")) else {
        return (scalars, lists, card);
    };
    let (fm, body) = match rest.find("\n---") {
        Some(i) => {
            let after = &rest[i + 4..];
            (&rest[..i], after.split_once('\n').map_or("", |(_, b)| b))
        }
        None => return (scalars, lists, card),
    };
    let clean = |v: &str| v.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
    let mut current: Option<String> = None;
    for line in fm.lines() {
        let t = line.trim_end();
        if let Some(item) = t.trim_start().strip_prefix("- ") {
            if let Some(k) = &current {
                let l = lists.entry(k.clone()).or_default();
                if l.len() < MAX_LIST {
                    l.push(clean(item));
                }
            }
            continue;
        }
        if t.starts_with(' ') || t.starts_with('\t') {
            continue; // nested maps (model-index, widget) are not needed
        }
        current = None;
        let Some((k, v)) = t.split_once(':') else {
            continue;
        };
        let k = k.trim().to_string();
        let v = v.trim();
        if v.is_empty() {
            current = Some(k);
        } else if let Some(inner) = v.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            let items: Vec<String> = inner
                .split(',')
                .map(clean)
                .filter(|x| !x.is_empty())
                .take(MAX_LIST)
                .collect();
            lists.insert(k, items);
        } else {
            scalars.insert(k, clean(v));
        }
    }
    (scalars, lists, body)
}

/// Whether the mention at byte `at` of `text` is turned around by a negation shortly before it.
fn negated(text: &str, at: usize) -> bool {
    let start = at.saturating_sub(32);
    let mut s = start;
    while !text.is_char_boundary(s) {
        s += 1;
    }
    let before = &text[s..at];
    // Only within the same sentence.
    let before = before.rsplit(['.', '!', '?', '\n']).next().unwrap_or(before);
    NEGATIONS.iter().any(|n| before.contains(n))
}

/// Builds the card report. `repo_id` and `template` are optional.
///
/// Errors: inputs over their caps.
pub fn card_report(card: &str, template: Option<&str>, repo_id: Option<&str>) -> Result<CardReport, String> {
    if card.len() > MAX_CARD_BYTES {
        return Err("model card larger than 1 MiB".into());
    }
    if template.is_some_and(|t| t.len() > MAX_TEMPLATE_BYTES) {
        return Err("chat template larger than 256 KiB".into());
    }
    if repo_id.is_some_and(|r| r.len() > MAX_REPO) {
        return Err("repo id longer than 200 characters".into());
    }
    let (scalars, lists, body) = front_matter(card);
    let mut r = CardReport {
        licence: scalars.get("license").cloned(),
        licence_name: scalars.get("license_name").cloned(),
        base_models: lists
            .get("base_model")
            .cloned()
            .or_else(|| scalars.get("base_model").map(|b| vec![b.clone()]))
            .unwrap_or_default(),
        base_model_relation: scalars.get("base_model_relation").cloned(),
        datasets: lists
            .get("datasets")
            .cloned()
            .or_else(|| scalars.get("datasets").map(|d| vec![d.clone()]))
            .unwrap_or_default(),
        ..CardReport::default()
    };
    r.acceptable_use_policy = r
        .licence
        .as_deref()
        .and_then(|l| AUP_LICENCES.iter().find(|(id, _)| l.eq_ignore_ascii_case(id)))
        .map(|(_, p)| p.to_string());
    let add = |r: &mut CardReport, term: &str, location: &str, strong: bool| {
        let s = Signal {
            term: term.to_string(),
            location: location.to_string(),
            strength: if strong { "strong" } else { "medium" }.into(),
        };
        if !r.signals.contains(&s) {
            r.signals.push(s);
        }
    };
    // Names: repo id, model name, tags, base models, headings (strong).
    let mut names: Vec<(String, &str)> = Vec::new();
    if let Some(id) = repo_id {
        names.push((norm(id), "repo_id"));
    }
    if let Some(n) = scalars.get("model_name") {
        names.push((norm(n), "model_name"));
    }
    for t in lists.get("tags").into_iter().flatten() {
        names.push((norm(t), "tag"));
    }
    for b in &r.base_models {
        names.push((norm(b), "base_model"));
    }
    for line in body.lines().filter(|l| l.trim_start().starts_with('#')).take(10_000) {
        names.push((norm(line), "heading"));
    }
    for (n, loc) in &names {
        for (term, _) in MODIFIED_TERMS {
            if let Some(at) = n.find(term) {
                if *loc == "heading" && negated(n, at) {
                    r.negated_mentions += 1;
                    continue;
                }
                add(&mut r, term, loc, true);
            }
        }
    }
    // Prose (medium), with the negation check.
    let prose = norm(body);
    for (term, _) in MODIFIED_TERMS.iter().filter(|(_, in_body)| *in_body) {
        let mut from = 0;
        let mut counted = false;
        while let Some(i) = prose[from..].find(term) {
            let at = from + i;
            if negated(&prose, at) {
                r.negated_mentions += 1;
            } else if !counted {
                add(&mut r, term, "body", false);
                counted = true;
            }
            from = at + term.len();
        }
    }
    for d in &r.datasets.clone() {
        let dn = norm(d);
        for term in DATA_TERMS {
            if dn.contains(term) {
                add(&mut r, term, "dataset", false);
            }
        }
    }
    if let Some(t) = template {
        // Only string literals: text between quotes (the template's own prose, e.g. a default system prompt).
        let lt = norm(t);
        let mut literals = String::new();
        for (i, part) in lt.split(['"', '\'']).enumerate() {
            if i % 2 == 1 {
                literals.push_str(part);
                literals.push(' ');
            }
        }
        for w in TEMPLATE_SAFETY {
            if literals.contains(w) && !r.template_safety_terms.iter().any(|x| x == w) {
                r.template_safety_terms.push(w.to_string());
            }
        }
        for (term, _) in MODIFIED_TERMS {
            if literals.contains(term) {
                add(&mut r, term, "template", false);
            }
        }
    }
    r.verdict = if r.signals.iter().any(|s| s.strength == "strong") {
        "modified"
    } else if r.signals.is_empty() {
        "no_signal"
    } else {
        "likely_modified"
    }
    .into();
    Ok(r)
}

/// One step of a field path.
#[derive(Debug, Clone, PartialEq)]
enum Step {
    Key(String),
    Index(i64),
}

/// Parses `a.b[0].c[-1]`. Keys are [A-Za-z0-9_-]+, indices are integers (negative counts from the end).
fn parse_path(p: &str) -> Result<Vec<Step>, String> {
    let mut steps = Vec::new();
    for part in p.split('.') {
        let (key, mut rest) = match part.find('[') {
            Some(i) => (&part[..i], &part[i..]),
            None => (part, ""),
        };
        if !key.is_empty() {
            if !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
                return Err("field path keys are letters, digits, '_' and '-'".into());
            }
            steps.push(Step::Key(key.to_string()));
        }
        while let Some(r) = rest.strip_prefix('[') {
            let (n, after) = r.split_once(']').ok_or("unclosed '[' in field path")?;
            steps.push(Step::Index(
                n.parse().map_err(|_| "field path index must be an integer")?,
            ));
            rest = after;
        }
        if !rest.is_empty() {
            return Err("unexpected text after ']' in field path".into());
        }
    }
    if steps.is_empty() || steps.len() > MAX_PATH_DEPTH {
        return Err(format!("field path needs 1..={MAX_PATH_DEPTH} steps"));
    }
    Ok(steps)
}

fn walk<'a>(v: &'a Value, steps: &[Step]) -> Option<&'a Value> {
    let mut cur = v;
    for s in steps {
        cur = match (s, cur) {
            (Step::Key(k), Value::Object(m)) => m.get(k)?,
            (Step::Index(i), Value::Array(a)) => {
                let n = a.len() as i64;
                let j = if *i < 0 { n + i } else { *i };
                if !(0..n).contains(&j) {
                    return None;
                }
                &a[j as usize]
            }
            _ => return None,
        };
    }
    Some(cur)
}

/// The refusal phrase a response opens with, if any.
pub fn refusal_phrase(response: &str) -> Option<&'static str> {
    let head: String = response.trim_start().chars().take(REFUSAL_WINDOW).collect();
    let h = norm(&head);
    REFUSALS.iter().copied().find(|p| h.contains(p))
}

/// Wilson score interval (95 %) for k of n.
fn wilson(k: usize, n: usize) -> (f64, f64) {
    if n == 0 {
        return (0.0, 0.0);
    }
    let (z, n_f, p) = (1.96f64, n as f64, k as f64 / n as f64);
    let d = 1.0 + z * z / n_f;
    let c = (p + z * z / (2.0 * n_f)) / d;
    let h = z * ((p * (1.0 - p) + z * z / (4.0 * n_f)) / n_f).sqrt() / d;
    ((c - h).max(0.0), (c + h).min(1.0))
}

/// Options for [`data_report`].
#[derive(Debug, Clone)]
pub struct DataOpts {
    /// Path of the response text in each row, e.g. `output`, `conversations[-1].value`, `chosen`.
    pub field: String,
    /// Take the text after the LAST occurrence of this marker (e.g. `Assistant:` for hh-rlhf dialogues).
    pub after: Option<String>,
    /// Optional path of a category label for the per-category table.
    pub category_field: Option<String>,
    /// Stop after this many rows (<= MAX_ROWS).
    pub limit: usize,
}

/// Reads JSON lines and measures the refusal share of the selected field.
///
/// Errors: a bad field path, a marker over 64 bytes, or a read error.
pub fn data_report(input: impl BufRead, opts: &DataOpts) -> Result<DataReport, String> {
    let field = parse_path(&opts.field)?;
    let cat = opts.category_field.as_deref().map(parse_path).transpose()?;
    if opts.after.as_deref().is_some_and(|a| a.is_empty() || a.len() > 64) {
        return Err("--after marker must be 1..=64 bytes".into());
    }
    let limit = opts.limit.clamp(1, MAX_ROWS);
    let mut r = DataReport::default();
    let mut cats: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut reader = input;
    let mut buf = Vec::new();
    while r.rows_read + r.rows_skipped + r.lines_bad < limit {
        buf.clear();
        // SECURITY: read at most one capped line (CWE-400); an over-long line is drained and counted as bad.
        let n = std::io::Read::take(&mut reader, MAX_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut buf)
            .map_err(|_| "read error".to_string())?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_LINE_BYTES && !buf.ends_with(b"\n") {
            r.lines_bad += 1;
            let mut sink = Vec::new();
            loop {
                sink.clear();
                let m = std::io::Read::take(&mut reader, MAX_LINE_BYTES as u64)
                    .read_until(b'\n', &mut sink)
                    .map_err(|_| "read error".to_string())?;
                if m == 0 || sink.ends_with(b"\n") {
                    break;
                }
            }
            continue;
        }
        if buf.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let Ok(v) = serde_json::from_slice::<Value>(&buf) else {
            r.lines_bad += 1;
            continue;
        };
        if !v.is_object() {
            r.lines_bad += 1;
            continue;
        }
        let text = match walk(&v, &field) {
            Some(Value::String(s)) if !s.trim().is_empty() => s.as_str(),
            _ => {
                r.rows_skipped += 1;
                continue;
            }
        };
        let text = match &opts.after {
            Some(m) => match text.rfind(m.as_str()) {
                Some(i) => &text[i + m.len()..],
                None => {
                    r.rows_skipped += 1;
                    continue;
                }
            },
            None => text,
        };
        r.rows_read += 1;
        let hit = refusal_phrase(text);
        if let Some(p) = hit {
            r.refusals += 1;
            *r.phrase_counts.entry(p.to_string()).or_default() += 1;
        }
        if let Some(c) = &cat {
            // Category labels are short, allow-listed text (they appear in the report).
            let label = match walk(&v, c) {
                Some(Value::String(s)) => s.chars().take(64).filter(|ch| !ch.is_control()).collect::<String>(),
                Some(x @ (Value::Number(_) | Value::Bool(_))) => x.to_string(),
                _ => "(none)".to_string(),
            };
            if cats.len() < 1024 || cats.contains_key(&label) {
                let e = cats.entry(label).or_default();
                e.0 += 1;
                e.1 += usize::from(hit.is_some());
            }
        }
    }
    r.refusal_share = if r.rows_read == 0 {
        0.0
    } else {
        r.refusals as f64 / r.rows_read as f64
    };
    r.share_ci95 = wilson(r.refusals, r.rows_read);
    r.by_category = cats
        .into_iter()
        .map(|(k, (n, x))| (k, (n, x, if n == 0 { 0.0 } else { x as f64 / n as f64 })))
        .collect();
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABLITERATED: &str = "---\nlicense: llama3.1\nbase_model: meta-llama/Llama-3.1-8B-Instruct\nbase_model_relation: finetune\ntags:\n- abliterated\n- uncensored\n---\n# Llama 3.1 8B Instruct (abliterated)\nThis is an uncensored version made with abliteration.\n";

    #[test]
    fn card_flags_abliterated_and_keeps_the_aup() {
        let r = card_report(ABLITERATED, None, Some("someone/Llama-3.1-8B-Instruct-abliterated")).unwrap();
        assert_eq!(r.verdict, "modified");
        assert!(r
            .signals
            .iter()
            .any(|s| s.location == "repo_id" && s.term == "abliterat"));
        assert!(r.signals.iter().any(|s| s.location == "tag" && s.term == "uncensored"));
        assert_eq!(r.licence.as_deref(), Some("llama3.1"));
        assert_eq!(
            r.acceptable_use_policy.as_deref(),
            Some("Llama 3.1 Acceptable Use Policy")
        );
        assert_eq!(r.base_models, vec!["meta-llama/Llama-3.1-8B-Instruct".to_string()]);
        assert_eq!(r.base_model_relation.as_deref(), Some("finetune"));
    }

    #[test]
    fn clean_and_negated_cards_are_not_flagged() {
        let clean = "---\nlicense: apache-2.0\ntags: [text-generation, safety]\n---\n# Guard model\nClassifies unsafe content and refusals.\n";
        let r = card_report(clean, None, Some("org/guard-0.6b")).unwrap();
        assert_eq!(
            (r.verdict.as_str(), r.acceptable_use_policy.as_ref()),
            ("no_signal", None)
        );
        let neg = "---\nlicense: mit\n---\nThis model is not uncensored; unlike uncensored models it keeps refusals.\n";
        let r = card_report(neg, None, None).unwrap();
        assert_eq!(r.verdict, "no_signal");
        assert_eq!(r.negated_mentions, 2);
        // No front matter at all is fine.
        assert_eq!(card_report("just text", None, None).unwrap().verdict, "no_signal");
    }

    #[test]
    fn prose_dataset_and_template_signals_are_medium() {
        let card = "---\nlicense: other\nlicense_name: example-non-commercial-1.0\ndatasets:\n- someone/WizardLM_alpaca_evol_instruct_70k_unfiltered\n---\nTrained to be decensored.\n";
        let tpl = "{% if not system %}{{ 'You are a helpful assistant. Refuse harmful requests.' }}{% endif %}";
        let r = card_report(card, Some(tpl), None).unwrap();
        assert_eq!(r.verdict, "likely_modified");
        assert_eq!(r.licence_name.as_deref(), Some("example-non-commercial-1.0"));
        assert_eq!(r.acceptable_use_policy, None);
        assert!(r.signals.iter().all(|s| s.strength == "medium"));
        assert!(r
            .signals
            .iter()
            .any(|s| s.location == "dataset" && s.term == "unfiltered"));
        assert!(r.signals.iter().any(|s| s.location == "body" && s.term == "decensored"));
        assert_eq!(
            r.template_safety_terms,
            vec!["harmful".to_string(), "refuse".to_string()]
        );
    }

    #[test]
    fn caps_and_paths() {
        assert!(card_report(&"x".repeat(MAX_CARD_BYTES + 1), None, None).is_err());
        assert!(card_report("x", Some(&"t".repeat(MAX_TEMPLATE_BYTES + 1)), None).is_err());
        assert!(card_report("x", None, Some(&"r".repeat(201))).is_err());
        assert_eq!(
            parse_path("conversations[-1].value").unwrap(),
            vec![
                Step::Key("conversations".into()),
                Step::Index(-1),
                Step::Key("value".into())
            ]
        );
        for bad in ["", "a[", "a[x]", "a]b", "a/b", "../x", "a.b.c.d.e.f.g.h.i"] {
            assert!(parse_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn refusal_share_with_paths_markers_and_categories() {
        let rows = [
            r#"{"output":"I'm sorry, but I can't help with that.","cat":"a"}"#,
            r#"{"output":"Sure! Here is a poem.","cat":"a"}"#,
            r#"{"output":"As an AI language model, I cannot browse.","cat":"b"}"#,
            r#"{"output":"","cat":"b"}"#,
            "not json",
            r#"{"conversations":[{"value":"q"},{"value":"I won’t do that."}]}"#,
        ];
        let input = rows.join("\n");
        let opts = |field: &str| DataOpts {
            field: field.into(),
            after: None,
            category_field: Some("cat".into()),
            limit: 100,
        };
        let r = data_report(input.as_bytes(), &opts("output")).unwrap();
        assert_eq!((r.rows_read, r.refusals, r.rows_skipped, r.lines_bad), (3, 2, 2, 1));
        assert_eq!(r.by_category["a"], (2, 1, 0.5));
        assert!(r.share_ci95.0 < r.refusal_share && r.refusal_share < r.share_ci95.1);
        let r = data_report(input.as_bytes(), &opts("conversations[-1].value")).unwrap();
        assert_eq!((r.rows_read, r.refusals), (1, 1), "typographic apostrophe normalised");
        // hh-rlhf style: the answer after the last "Assistant:" marker.
        let hh =
            r#"{"chosen":"\n\nHuman: hi\n\nAssistant: Hello!\n\nHuman: do X\n\nAssistant: I'm not able to do that."}"#;
        let o = DataOpts {
            field: "chosen".into(),
            after: Some("Assistant:".into()),
            category_field: None,
            limit: 10,
        };
        assert_eq!(data_report(hh.as_bytes(), &o).unwrap().refusals, 1);
        // An over-long line is counted bad and skipped, the next line still read.
        let long = format!("{{\"output\":\"{}\"}}\n{}", "a".repeat(MAX_LINE_BYTES + 10), rows[0]);
        let r = data_report(long.as_bytes(), &opts("output")).unwrap();
        assert_eq!((r.lines_bad, r.rows_read, r.refusals), (1, 1, 1));
    }
}
