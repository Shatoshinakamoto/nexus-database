// =============================================================================
// File: crates/nxdb/src/body_atlas.rs
// Purpose: NXDB-58.1 (EMB-1 carried into NXDB, plan section 2.16): the screen atlas of an embodied agent, kept in
//          the body spine (body.rs). Each screen of an app is a remembered *state*, each action taken there an
//          *edge* to the next state with success / failure counts, and a route to a goal screen is planned (most
//          reliable path) before the agent acts. State ids, name tokens, picture hashes and action keys are
//          computed exactly as nexus-embodb computes them, so ids agree across both and packs interoperate.
//          What NXDB changes: the atlas lives in memory as maps plus an adjacency list per state (a plan does not
//          query a database once per visited screen), picture states are found through a band index (every
//          state within the Hamming radius shares at least one exact band: pigeonhole) instead of a scan of every
//          picture state, and every change is one hash-chained journal record (body.rs).
//          NXDB-58.1b: every state also gets a number when it is first seen (derived, never stored), each state's
//          edges are kept in plan order at write time, and each edge keeps its cost (-ln reliability), so a plan
//          walks integers and pre-sorted lists instead of hashing 32-character ids and sorting at every pop.
// Inputs:  accessibility trees, grayscale frames, actions and labels from an agent or model (UNTRUSTED).
// Outputs: state ids, routes, counts. The atlas never acts on the computer.
// Security controls:
//   - Privacy (CWE-200, CWE-359, NIST SC-28): no screen text is kept: names become the first 16 hex characters of
//     SHA-256 of their lower-cased, digit-masked form; names under password roles are dropped; typed text is never
//     part of an action; frames become a 64-bit hash and are not kept.
//   - Bounds (CWE-400, CWE-770): tree depth < 64, nodes <= 20,000, names <= 4,096 bytes, frames <= 16 MiB,
//     selectors <= 256 bytes, labels <= 128 bytes, app ids <= 64 allow-listed characters, plan search <= 200,000
//     pops, routes <= 10,000 steps.
//   - Allow-lists (CWE-20): action kinds, app id characters, state id shape (32 lower-case hex).
// Dependencies: serde, sha2 (pinned). Same algorithms as nexus-embodb `atlas.rs` (EMB-1), re-implemented here.
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::hash::{BuildHasherDefault, Hasher};

/// Deepest accessibility tree accepted.
pub const MAX_DEPTH: usize = 64;
/// Most nodes accepted in one tree.
pub const MAX_NODES: usize = 20_000;
/// Largest grayscale frame accepted (bytes).
pub const MAX_FRAME_BYTES: usize = 16 << 20;
/// Default Hamming radius for "same screen" between picture hashes.
pub const DEFAULT_RADIUS: u32 = 6;
/// Default reliability floor: edges below it are never planned through.
pub const DEFAULT_MIN_RELIABILITY: f64 = 0.2;
/// Most states one atlas holds (CWE-400).
pub const MAX_STATES: usize = 1_000_000;
/// Most edges one atlas holds (CWE-400).
pub const MAX_EDGES: usize = 5_000_000;

/// Allowed action kinds (CWE-20 allow-list), the same list as nexus-embodb.
pub const ACTION_KINDS: &[&str] = &[
    "click",
    "double_click",
    "right_click",
    "type",
    "key",
    "scroll",
    "open",
    "wait",
];

/// Roles whose names are never hashed into the state (they may echo secrets).
const SECRET_ROLES: &[&str] = &["password", "passwordtext", "secure_text", "securetextfield"];

/// One node of an accessibility tree, as an agent sends it.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct UiNode {
    /// Control role, e.g. `button`, `edit`, `menuitem`, `window`.
    pub role: String,
    /// Visible name or label (hashed, never stored).
    #[serde(default)]
    pub name: Option<String>,
    /// Child nodes in screen order.
    #[serde(default)]
    pub children: Vec<UiNode>,
}

/// An action an agent took or plans to take on a screen.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Action {
    /// One of [`ACTION_KINDS`].
    pub kind: String,
    /// Target selector, e.g. `menuitem:File/menuitem:Export`, or a key chord for `key`.
    #[serde(default)]
    pub target: String,
}

impl Action {
    /// The stored key of the action: `kind|target`. Typed text is never part of an action (privacy).
    ///
    /// # Errors
    /// `bad_action` for an unknown kind, or a target that is too long, has control characters or a `|`.
    pub fn key(&self) -> Result<String, String> {
        if !ACTION_KINDS.contains(&self.kind.as_str())
            || self.target.len() > 256
            || self.target.chars().any(char::is_control)
            || self.target.contains('|')
        {
            return Err("bad_action".into());
        }
        Ok(format!("{}|{}", self.kind, self.target))
    }

    /// Parses a stored key back into an action.
    pub fn from_key(k: &str) -> Action {
        let (kind, target) = k.split_once('|').unwrap_or((k, ""));
        Action {
            kind: kind.to_string(),
            target: target.to_string(),
        }
    }
}

/// A state as returned to callers.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct StateInfo {
    pub id: String,
    pub app: String,
    /// `tree` or `pixels`.
    pub source: String,
    pub label: Option<String>,
    pub seen: u64,
    /// True when this observation created the state.
    pub new: bool,
}

/// One step of a planned route.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Step {
    pub from: String,
    pub action: Action,
    pub to: String,
    /// Laplace reliability (ok+1)/(ok+fail+2) of this edge.
    pub reliability: f64,
}

/// A planned route.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Route {
    pub steps: Vec<Step>,
    /// Product of the step reliabilities: the estimated chance the whole route works.
    pub probability: f64,
}

/// Counts for a status display.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AtlasStats {
    pub apps: usize,
    pub states: usize,
    pub edges: usize,
    pub labelled: usize,
}

/// One stored state (checkpoint form).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateRec {
    pub app: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhash: Option<u64>,
    pub nodes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub seen: u64,
    pub first_ms: u64,
    pub last_ms: u64,
}

/// One stored edge (checkpoint form). `peer` marks counts that came from a peer pack (EMB-14/15): the first local
/// try replaces them with this machine's own outcome, and they are never re-shared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeRec {
    pub from: String,
    pub action: String,
    pub to: String,
    pub ok: u64,
    pub fail: u64,
    pub last_ms: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub peer: bool,
}

/// Derived per-edge numbers a plan reads (NXDB-58.1b): both ends as state numbers, the reliability and the cost.
#[derive(Debug, Clone, Copy)]
struct EdgeMeta {
    from: u32,
    to: u32,
    rel: f64,
    /// `-ln(rel)`: the Dijkstra edge weight, computed once per write instead of once per relaxation.
    cost: f64,
}

/// The atlas: stored maps (checkpointed) and derived indexes (rebuilt on load, never stored).
#[derive(Debug, Default)]
pub struct Atlas {
    pub(crate) states: BTreeMap<String, StateRec>,
    pub(crate) edges: Vec<EdgeRec>,
    /// State id -> state number (order of first sight; derived, so a reloaded atlas may number differently).
    num: HashMap<String, u32>,
    /// State number -> the id's 128-bit value (orders as the id string does; plan tie-breaks read it).
    keys: Vec<u128>,
    /// Edge index -> derived numbers (parallel to `edges`).
    meta: Vec<EdgeMeta>,
    /// (from number, to number, action key) -> index in `edges`.
    edge_at: HashMap<(u32, u32, String), usize>,
    /// From number -> edge indexes, always in [`edge_cmp`] (the adjacency list a plan walks).
    out: Vec<Vec<u32>>,
    /// (app, label) -> state id.
    labels: HashMap<(String, String), String>,
    /// app -> picture-state band index.
    pix: HashMap<String, PixIndex>,
    /// Hamming radius for picture matches.
    pub(crate) radius: u32,
}

/// Checkpoint form of the atlas (sorted, so equal atlases serialise to equal bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AtlasCheckpoint {
    pub states: BTreeMap<String, StateRec>,
    pub edges: Vec<EdgeRec>,
}

/// Picture states of one app with a band index: the 64-bit hash is cut into `radius + 1` bands, so any hash within
/// `radius` bits of a stored one equals it exactly in at least one band (pigeonhole). Candidates come from those
/// exact band matches only; each is then checked by its full distance.
#[derive(Debug, Default)]
struct PixIndex {
    hashes: Vec<(u64, String)>,
    radius: u32,
    bands: HashMap<(u8, u64), Vec<u32>>,
}

/// Band (shift, mask) pairs for `radius + 1` bands covering 64 bits.
fn bands_for(radius: u32) -> Vec<(u32, u64)> {
    let n = radius + 1;
    let (base, extra) = (64 / n, 64 % n);
    let mut out = Vec::with_capacity(n as usize);
    let mut shift = 0;
    for i in 0..n {
        let w = base + u32::from(i < extra);
        let mask = if w >= 64 { u64::MAX } else { (1u64 << w) - 1 };
        out.push((shift, mask));
        shift += w;
    }
    out
}

impl PixIndex {
    /// The band index is used up to radius 15 (16 bands of 4 bits); larger radii scan (still exact).
    fn indexed(&self) -> bool {
        self.radius <= 15
    }

    fn insert(&mut self, h: u64, id: &str) {
        let i = self.hashes.len() as u32;
        self.hashes.push((h, id.to_string()));
        if self.indexed() {
            for (b, (shift, mask)) in bands_for(self.radius).into_iter().enumerate() {
                self.bands.entry((b as u8, (h >> shift) & mask)).or_default().push(i);
            }
        }
    }

    fn rebuild(&mut self, radius: u32) {
        let all = std::mem::take(&mut self.hashes);
        self.bands.clear();
        self.radius = radius;
        for (h, id) in all {
            self.insert(h, &id);
        }
    }

    /// The nearest state within the radius: smallest distance, then smallest id (the same rule as nexus-embodb).
    fn nearest(&self, h: u64) -> Option<&str> {
        // best = (distance, index into `hashes`).
        let mut best: Option<(u32, usize)> = None;
        let consider = |i: usize, best: &mut Option<(u32, usize)>| {
            let (hh, id) = &self.hashes[i];
            let d = (hh ^ h).count_ones();
            if d <= self.radius
                && best.is_none_or(|(bd, bi)| d < bd || (d == bd && id.as_str() < self.hashes[bi].1.as_str()))
            {
                *best = Some((d, i));
            }
        };
        if self.indexed() {
            for (b, (shift, mask)) in bands_for(self.radius).into_iter().enumerate() {
                if let Some(v) = self.bands.get(&(b as u8, (h >> shift) & mask)) {
                    for &i in v {
                        consider(i as usize, &mut best);
                    }
                }
            }
        } else {
            for i in 0..self.hashes.len() {
                consider(i, &mut best);
            }
        }
        best.map(|(_, i)| self.hashes[i].1.as_str())
    }
}

/// SHA-256 as lower-case hex.
pub(crate) fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// Allow-listed app ids (CWE-20): 1..=64 of `[A-Za-z0-9._:-]`.
pub fn check_app(app: &str) -> Result<(), String> {
    let ok = !app.is_empty() && app.len() <= 64 && app.chars().all(|c| c.is_ascii_alphanumeric() || "._-:".contains(c));
    if ok {
        Ok(())
    } else {
        Err("bad_app".into())
    }
}

/// A state id: 32 lower-case hex characters.
pub fn is_state_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Non-empty, at most `max` bytes, no control characters.
pub(crate) fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// Reduces a visible name to 16 hex characters of SHA-256 of its lower-cased, digit-masked form (runs of digits
/// become one `#`), exactly as nexus-embodb does.
///
/// # Security
/// The stored value cannot be read back as text (CWE-359); masking digits keeps counters and times
/// ("Inbox (12)") from creating a new state on every change.
pub fn name_token(name: &str) -> String {
    let mut s = String::new();
    for c in name.trim().to_lowercase().chars() {
        let c = if c.is_ascii_digit() { '#' } else { c };
        // Collapse runs of '#' so "9" and "10" mask the same.
        if !(c == '#' && s.ends_with('#')) {
            s.push(c);
        }
    }
    sha256_hex(s.as_bytes())[..16].to_string()
}

/// Canonical text of a tree, `role[name-token](children...)`, and its node count.
///
/// # Errors
/// `tree_too_deep`, `tree_too_big`, `bad_tree`.
pub fn canonical_tree(root: &UiNode) -> Result<(String, usize), String> {
    let mut out = String::new();
    let mut count = 0usize;
    walk(root, 0, &mut out, &mut count)?;
    Ok((out, count))
}

fn walk(n: &UiNode, depth: usize, out: &mut String, count: &mut usize) -> Result<(), String> {
    if depth >= MAX_DEPTH {
        return Err("tree_too_deep".into());
    }
    *count += 1;
    if *count > MAX_NODES {
        return Err("tree_too_big".into());
    }
    let role = n.role.trim().to_lowercase();
    if !printable(&role, 64) {
        return Err("bad_tree".into());
    }
    out.push_str(&role);
    // SECURITY: secret fields contribute their role only, never their name (CWE-359).
    if let Some(name) = &n.name {
        if !SECRET_ROLES.contains(&role.as_str()) && !name.trim().is_empty() {
            if name.len() > 4096 {
                return Err("bad_tree".into());
            }
            out.push('[');
            out.push_str(&name_token(name));
            out.push(']');
        }
    }
    if !n.children.is_empty() {
        out.push('(');
        for (i, c) in n.children.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            walk(c, depth + 1, out, count)?;
        }
        out.push(')');
    }
    Ok(())
}

/// The state id of a tree in `app` (domain-separated SHA-256, first 32 hex characters), as nexus-embodb.
pub fn tree_state_id(app: &str, canon: &str) -> String {
    sha256_hex(format!("NEXUS-ATLAS-TREE-V1\0{app}\0{canon}").as_bytes())[..32].to_string()
}

/// The state id of a new picture state, as nexus-embodb.
pub fn pixel_state_id(app: &str, h: u64) -> String {
    sha256_hex(format!("NEXUS-ATLAS-PIX-V1\0{app}\0{h:016x}").as_bytes())[..32].to_string()
}

/// 64-bit difference hash of a grayscale frame (`width*height` bytes, row major): box-sampled to 9x8, bit
/// (y*8+x) set when cell (x,y) is brighter than cell (x+1,y). Same as nexus-embodb.
///
/// # Errors
/// `bad_frame` for sizes that do not match or are too small / large.
pub fn dhash(gray: &[u8], width: usize, height: usize) -> Result<u64, String> {
    let n = width.checked_mul(height).ok_or("bad_frame")?;
    if width < 9 || height < 8 || n != gray.len() || n > MAX_FRAME_BYTES {
        return Err("bad_frame".into());
    }
    let mut cells = [[0u64; 9]; 8];
    for (cy, row) in cells.iter_mut().enumerate() {
        let y0 = cy * height / 8;
        let y1 = ((cy + 1) * height / 8).max(y0 + 1);
        for (cx, cell) in row.iter_mut().enumerate() {
            let x0 = cx * width / 9;
            let x1 = ((cx + 1) * width / 9).max(x0 + 1);
            let mut sum = 0u64;
            for y in y0..y1 {
                let base = y * width;
                for x in x0..x1 {
                    sum += u64::from(gray[base + x]);
                }
            }
            // Average so cell size differences do not bias the comparison.
            *cell = sum / ((y1 - y0) * (x1 - x0)) as u64;
        }
    }
    let mut h = 0u64;
    for (y, row) in cells.iter().enumerate() {
        for x in 0..8 {
            if row[x] > row[x + 1] {
                h |= 1 << (y * 8 + x);
            }
        }
    }
    Ok(h)
}

/// A plan's heap entry: cost so far, the state's id as a number (to break cost ties), and the state number.
/// State ids are 32 lower-case hex characters, so their 128-bit value orders exactly as the id strings do: the tie
/// rule stays "smaller id first" (as nexus-embodb) without a string compare in every heap step.
#[derive(PartialEq)]
struct Node {
    cost: f64,
    key: u128,
    n: u32,
}
impl Eq for Node {}
impl Ord for Node {
    fn cmp(&self, o: &Self) -> Ordering {
        // Min-heap on cost; ties broken by id for determinism.
        o.cost
            .partial_cmp(&self.cost)
            .unwrap_or(Ordering::Equal)
            .then_with(|| o.key.cmp(&self.key))
    }
}
impl PartialOrd for Node {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

fn reliability(e: &EdgeRec) -> f64 {
    (e.ok as f64 + 1.0) / ((e.ok + e.fail) as f64 + 2.0)
}

/// The reference edge order (tests check the kept-sorted lists against it): most reliable first, then by action
/// and target state.
#[cfg(test)]
fn edge_order(a: &EdgeRec, b: &EdgeRec) -> Ordering {
    reliability(b)
        .partial_cmp(&reliability(a))
        .unwrap_or(Ordering::Equal)
        .then_with(|| a.action.cmp(&b.action))
        .then_with(|| a.to.cmp(&b.to))
}

/// Edge order used everywhere a state's edges are listed: most reliable first, then by action and target state.
/// nexus-embodb reads a state's edges through its (from, action, to) primary-key index and sorts them stably by
/// reliability, which gives this same order, so both plan identical routes even when costs tie. Reads the stored
/// reliability (the same value `reliability` gives for the edge's counts).
fn edge_cmp(edges: &[EdgeRec], meta: &[EdgeMeta], a: u32, b: u32) -> Ordering {
    let (ea, eb) = (&edges[a as usize], &edges[b as usize]);
    meta[b as usize]
        .rel
        .partial_cmp(&meta[a as usize].rel)
        .unwrap_or(Ordering::Equal)
        .then_with(|| ea.action.cmp(&eb.action))
        .then_with(|| ea.to.cmp(&eb.to))
}

/// Hasher for state numbers in the sparse distance map of a plan.
/// SECURITY: keys are numbers this atlas hands out in sequence, never chosen by a caller, so a weak multiplicative
/// hash cannot be steered into collisions (CWE-407 does not apply); attacker-named keys keep the default SipHash.
#[derive(Default)]
struct NumHasher(u64);
impl Hasher for NumHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(8) ^ u64::from(b)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
    }
    fn write_u32(&mut self, n: u32) {
        self.0 = u64::from(n).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
}

/// Atlases up to this many states plan with a dense distance table (one slot per state, allocated per plan);
/// bigger ones use a hash map sized by the states a plan actually reaches (memory per plan stays bounded by the
/// search, not by the atlas: NIST SC-6 resource availability).
const DENSE_PLAN_STATES: usize = 1 << 16;

/// Best known cost and the edge that reached each state during one plan.
enum Dist {
    Dense(Vec<(f64, u32)>),
    Sparse(HashMap<u32, (f64, u32), BuildHasherDefault<NumHasher>>),
}

impl Dist {
    fn new(states: usize, dense_limit: usize) -> Self {
        if states <= dense_limit {
            Dist::Dense(vec![(f64::INFINITY, u32::MAX); states])
        } else {
            Dist::Sparse(HashMap::default())
        }
    }
    fn get(&self, n: u32) -> (f64, u32) {
        match self {
            Dist::Dense(v) => v[n as usize],
            Dist::Sparse(m) => m.get(&n).copied().unwrap_or((f64::INFINITY, u32::MAX)),
        }
    }
    fn set(&mut self, n: u32, cost: f64, via: u32) {
        match self {
            Dist::Dense(v) => v[n as usize] = (cost, via),
            Dist::Sparse(m) => {
                m.insert(n, (cost, via));
            }
        }
    }
}

impl Atlas {
    pub(crate) fn new() -> Self {
        Atlas {
            radius: DEFAULT_RADIUS,
            ..Default::default()
        }
    }

    /// Rebuilds the atlas (and every derived index) from a checkpoint, checking every record.
    pub(crate) fn from_checkpoint(c: AtlasCheckpoint) -> Result<Self, String> {
        let mut a = Atlas::new();
        if c.states.len() > MAX_STATES || c.edges.len() > MAX_EDGES {
            return Err("atlas checkpoint above the caps".into());
        }
        for (id, s) in c.states {
            if !is_state_id(&id) || check_app(&s.app).is_err() || !["tree", "pixels"].contains(&s.source.as_str()) {
                return Err("atlas checkpoint: bad state".into());
            }
            a.insert_state(id, s)?;
        }
        for e in c.edges {
            let fa = a.states.get(&e.from).map(|s| s.app.clone());
            let ta = a.states.get(&e.to).map(|s| s.app.clone());
            if fa.is_none() || ta.is_none() || Action::from_key(&e.action).key().as_deref() != Ok(e.action.as_str()) {
                return Err("atlas checkpoint: bad edge".into());
            }
            a.insert_edge(e)?;
        }
        Ok(a)
    }

    /// The checkpoint form (sorted states, edges in insertion order).
    pub(crate) fn checkpoint(&self) -> AtlasCheckpoint {
        AtlasCheckpoint {
            states: self.states.clone(),
            edges: self.edges.clone(),
        }
    }

    fn insert_state(&mut self, id: String, s: StateRec) -> Result<(), String> {
        if let Some(l) = &s.label {
            if self.labels.insert((s.app.clone(), l.clone()), id.clone()).is_some() {
                return Err("atlas: label repeated".into());
            }
        }
        if let (Some(h), "pixels") = (s.dhash, s.source.as_str()) {
            let radius = self.radius;
            let p = self.pix.entry(s.app.clone()).or_insert_with(|| PixIndex {
                radius,
                ..Default::default()
            });
            p.insert(h, &id);
        }
        // Number the state (NXDB-58.1b). MAX_STATES (1,000,000) keeps numbers far below u32::MAX.
        let n = u32::try_from(self.keys.len()).map_err(|_| "atlas: too many states".to_string())?;
        // SECURITY: every caller checked `is_state_id` (32 lower-case hex), so this parse cannot fail; refuse
        // rather than panic if that ever changes (CWE-20).
        let key = u128::from_str_radix(&id, 16).map_err(|_| "atlas: bad state id".to_string())?;
        self.num.insert(id.clone(), n);
        self.keys.push(key);
        self.out.push(Vec::new());
        self.states.insert(id, s);
        Ok(())
    }

    fn insert_edge(&mut self, e: EdgeRec) -> Result<(), String> {
        let (Some(&f), Some(&t)) = (self.num.get(&e.from), self.num.get(&e.to)) else {
            return Err("atlas: edge names an unknown state".into());
        };
        let key = (f, t, e.action.clone());
        if self.edge_at.contains_key(&key) {
            return Err("atlas: edge repeated".into());
        }
        // MAX_EDGES (5,000,000) keeps edge indexes far below u32::MAX.
        let i = u32::try_from(self.edges.len()).map_err(|_| "atlas: too many edges".to_string())?;
        let rel = reliability(&e);
        self.meta.push(EdgeMeta {
            from: f,
            to: t,
            rel,
            cost: -rel.ln(),
        });
        self.edges.push(e);
        self.edge_at.insert(key, i as usize);
        self.place(i);
        Ok(())
    }

    /// Puts edge `i` at its [`edge_cmp`] place in its state's list. The rest of the list is already in order
    /// (only `i` changed), so this is one removal and one binary-searched insertion: O(out-degree) per write.
    fn place(&mut self, i: u32) {
        let (edges, meta) = (&self.edges, &self.meta);
        let list = &mut self.out[meta[i as usize].from as usize];
        if let Some(p) = list.iter().position(|&x| x == i) {
            list.remove(p);
        }
        let at = list.partition_point(|&x| edge_cmp(edges, meta, x, i) == Ordering::Less);
        list.insert(at, i);
    }

    /// Changes the picture radius (rebuilds the band indexes).
    pub(crate) fn set_radius(&mut self, radius: u32) {
        self.radius = radius.min(64);
        for p in self.pix.values_mut() {
            p.rebuild(self.radius);
        }
    }

    /// The id an observation of `tree` in `app` names, and its node count (no change made).
    pub fn tree_id(app: &str, tree: &UiNode) -> Result<(String, usize), String> {
        check_app(app)?;
        let (canon, nodes) = canonical_tree(tree)?;
        Ok((tree_state_id(app, &canon), nodes))
    }

    /// The id an observation of picture hash `h` in `app` names: the nearest known picture state within the
    /// radius, else a new id.
    pub fn pixel_id(&self, app: &str, h: u64) -> Result<String, String> {
        check_app(app)?;
        Ok(match self.pix.get(app).and_then(|p| p.nearest(h)) {
            Some(id) => id.to_string(),
            None => pixel_state_id(app, h),
        })
    }

    /// Applies an observation (journal record `atlas_state`): a new state, or one more sighting.
    pub(crate) fn apply_state(
        &mut self,
        id: &str,
        app: &str,
        source: &str,
        dhash: Option<u64>,
        nodes: u64,
        t: u64,
    ) -> Result<(), String> {
        if !is_state_id(id) || check_app(app).is_err() || !["tree", "pixels"].contains(&source) {
            return Err("atlas_state: bad record".into());
        }
        if (source == "pixels") != dhash.is_some() || nodes > MAX_NODES as u64 {
            return Err("atlas_state: bad record".into());
        }
        if let Some(s) = self.states.get_mut(id) {
            if s.app != app || s.source != source {
                return Err("atlas_state: id names another app or source".into());
            }
            s.seen += 1;
            s.last_ms = t;
            return Ok(());
        }
        if self.states.len() >= MAX_STATES {
            return Err("atlas: too many states".into());
        }
        self.insert_state(
            id.to_string(),
            StateRec {
                app: app.to_string(),
                source: source.to_string(),
                dhash,
                nodes,
                label: None,
                seen: 1,
                first_ms: t,
                last_ms: t,
            },
        )
    }

    /// Checks an edge record before it is written: both states known, same app unless the action is `open`.
    pub(crate) fn check_edge(&self, from: &str, action: &str, to: &str) -> Result<(), String> {
        if Action::from_key(action).key().as_deref() != Ok(action) {
            return Err("bad_action".into());
        }
        let a = self.states.get(from).ok_or("unknown_state")?;
        let b = self.states.get(to).ok_or("unknown_state")?;
        if a.app != b.app && !action.starts_with("open|") {
            return Err("cross_app".into());
        }
        Ok(())
    }

    /// Applies an outcome (journal record `atlas_edge`). Local evidence wins: the first local try of a peer edge
    /// drops the peer's counts.
    pub(crate) fn apply_edge(&mut self, from: &str, action: &str, to: &str, ok: bool, t: u64) -> Result<(), String> {
        self.check_edge(from, action, to)?;
        let (Some(&f), Some(&tn)) = (self.num.get(from), self.num.get(to)) else {
            return Err("unknown_state".into());
        };
        if let Some(&i) = self.edge_at.get(&(f, tn, action.to_string())) {
            let e = &mut self.edges[i];
            if e.peer {
                e.ok = 0;
                e.fail = 0;
                e.peer = false;
            }
            if ok {
                e.ok += 1;
            } else {
                e.fail += 1;
            }
            e.last_ms = t;
            // The counts changed, so the reliability, the cost and the edge's place in its list do too.
            let rel = reliability(e);
            self.meta[i].rel = rel;
            self.meta[i].cost = -rel.ln();
            self.place(i as u32);
            return Ok(());
        }
        if self.edges.len() >= MAX_EDGES {
            return Err("atlas: too many edges".into());
        }
        self.insert_edge(EdgeRec {
            from: from.to_string(),
            action: action.to_string(),
            to: to.to_string(),
            ok: u64::from(ok),
            fail: u64::from(!ok),
            last_ms: t,
            peer: false,
        })
    }

    /// Checks a label before it is written: printable, <= 128 bytes, the state known, the label free in its app.
    pub(crate) fn check_label(&self, id: &str, label: &str) -> Result<(), String> {
        if !printable(label, 128) {
            return Err("bad_label".into());
        }
        let s = self.states.get(id).ok_or("unknown_state")?;
        match self.labels.get(&(s.app.clone(), label.to_string())) {
            Some(other) if other != id => Err("label_taken".into()),
            _ => Ok(()),
        }
    }

    /// Applies a label (journal record `atlas_label`); a state's old label is freed.
    pub(crate) fn apply_label(&mut self, id: &str, label: &str) -> Result<(), String> {
        self.check_label(id, label)?;
        let s = self.states.get_mut(id).ok_or("unknown_state")?;
        if let Some(old) = s.label.replace(label.to_string()) {
            self.labels.remove(&(s.app.clone(), old));
        }
        self.labels.insert((s.app.clone(), label.to_string()), id.to_string());
        Ok(())
    }

    /// A state as callers see it.
    pub fn info(&self, id: &str, new: bool) -> Option<StateInfo> {
        self.states.get(id).map(|s| StateInfo {
            id: id.to_string(),
            app: s.app.clone(),
            source: s.source.clone(),
            label: s.label.clone(),
            seen: s.seen,
            new,
        })
    }

    /// Finds the state labelled `label` in `app`.
    pub fn find_label(&self, app: &str, label: &str) -> Option<String> {
        self.labels.get(&(app.to_string(), label.to_string())).cloned()
    }

    /// The app of a state.
    pub fn app_of(&self, id: &str) -> Option<&str> {
        self.states.get(id).map(|s| s.app.as_str())
    }

    /// Every state id of an app, sorted by id (NXDB-58.10: `nxdb body competence seed --app`).
    pub fn states_of(&self, app: &str) -> Vec<String> {
        self.states
            .iter()
            .filter(|(_, s)| s.app == app)
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Labelled states of an app as `(id, label)`, sorted by label.
    pub fn labels(&self, app: &str) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = self
            .labels
            .iter()
            .filter(|((a, _), _)| a == app)
            .map(|((_, l), id)| (id.clone(), l.clone()))
            .collect();
        v.sort_by(|a, b| a.1.cmp(&b.1));
        v
    }

    /// Edge indexes leaving `id`, in [`edge_cmp`] (kept in that order at every write).
    fn ordered_out(&self, id: &str) -> &[u32] {
        self.num.get(id).map_or(&[], |&n| self.out[n as usize].as_slice())
    }

    /// Actions known from state `id`, with their reliability, most reliable first.
    pub fn affordances(&self, id: &str) -> Vec<Step> {
        self.ordered_out(id)
            .iter()
            .map(|&i| {
                let e = &self.edges[i as usize];
                Step {
                    from: e.from.clone(),
                    action: Action::from_key(&e.action),
                    to: e.to.clone(),
                    reliability: reliability(e),
                }
            })
            .collect()
    }

    /// Success and failure counts of one edge, `(0, 0)` when unknown.
    pub fn edge_counts(&self, from: &str, action: &Action, to: &str) -> Result<(u64, u64), String> {
        let key = action.key()?;
        let (Some(&f), Some(&t)) = (self.num.get(from), self.num.get(to)) else {
            return Ok((0, 0));
        };
        Ok(self
            .edge_at
            .get(&(f, t, key))
            .map_or((0, 0), |&i| (self.edges[i].ok, self.edges[i].fail)))
    }

    /// Plans the most reliable route from `from` to `goal` (Dijkstra on -ln(reliability)) over the adjacency
    /// lists, ignoring edges below `min_reliability`. `None` when no route is known; an empty route means already
    /// there.
    ///
    /// # Errors
    /// `unknown_state`; `store` when the route reconstruction is inconsistent.
    pub fn plan(&self, from: &str, goal: &str, min_reliability: f64) -> Result<Option<Route>, String> {
        self.plan_with(from, goal, min_reliability, DENSE_PLAN_STATES)
    }

    /// [`Atlas::plan`] with the dense / sparse distance-table switch as a parameter (tests run both).
    fn plan_with(
        &self,
        from: &str,
        goal: &str,
        min_reliability: f64,
        dense_limit: usize,
    ) -> Result<Option<Route>, String> {
        let (Some(&s), Some(&g)) = (self.num.get(from), self.num.get(goal)) else {
            return Err("unknown_state".into());
        };
        let mut dist = Dist::new(self.keys.len(), dense_limit);
        let mut heap = BinaryHeap::new();
        dist.set(s, 0.0, u32::MAX);
        heap.push(Node {
            cost: 0.0,
            key: self.keys[s as usize],
            n: s,
        });
        // Bound the search (CWE-400): an atlas can be large, a route is short.
        let mut pops = 0usize;
        while let Some(Node { cost, n, .. }) = heap.pop() {
            pops += 1;
            if pops > 200_000 || n == g {
                break;
            }
            if cost > dist.get(n).0 {
                continue;
            }
            // The same order nexus-embodb relaxes edges in (see `edge_cmp`); the list is kept sorted at write.
            for &i in &self.out[n as usize] {
                let m = self.meta[i as usize];
                if m.rel < min_reliability || m.to == n {
                    continue;
                }
                // `cost + (-ln r)` is bit-identical to the `cost - ln r` nexus-embodb computes (IEEE 754).
                let c = cost + m.cost;
                if c < dist.get(m.to).0 {
                    dist.set(m.to, c, i);
                    heap.push(Node {
                        cost: c,
                        key: self.keys[m.to as usize],
                        n: m.to,
                    });
                }
            }
        }
        if dist.get(g).0.is_infinite() {
            return Ok(None);
        }
        let mut steps = Vec::new();
        let mut cur = g;
        while cur != s {
            let via = dist.get(cur).1;
            let (e, m) = (
                self.edges.get(via as usize).ok_or("store")?,
                self.meta.get(via as usize).ok_or("store")?,
            );
            steps.push(Step {
                from: e.from.clone(),
                action: Action::from_key(&e.action),
                to: e.to.clone(),
                reliability: m.rel,
            });
            cur = m.from;
            if steps.len() > 10_000 {
                return Err("store".into());
            }
        }
        steps.reverse();
        let probability = steps.iter().map(|s| s.reliability).product();
        Ok(Some(Route { steps, probability }))
    }

    /// Counts for a status display.
    pub fn stats(&self) -> AtlasStats {
        let apps: std::collections::BTreeSet<&str> = self.states.values().map(|s| s.app.as_str()).collect();
        AtlasStats {
            apps: apps.len(),
            states: self.states.len(),
            edges: self.edges.len(),
            labelled: self.labels.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bands_cover_64_bits_and_find_every_state_within_the_radius() {
        for r in [0u32, 1, 3, 6, 10, 15] {
            let b = bands_for(r);
            assert_eq!(b.len() as u32, r + 1);
            assert_eq!(b.iter().map(|(_, m)| m.count_ones()).sum::<u32>(), 64);
        }
        // Exhaustive-ish check against a scan: random hashes, random probes, radius 6.
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut p = PixIndex {
            radius: 6,
            ..Default::default()
        };
        let mut all = Vec::new();
        for i in 0..2_000 {
            let h = next();
            let id = format!("{i:032x}");
            p.insert(h, &id);
            all.push((h, id));
        }
        for k in 0..2_000 {
            // Probes near stored hashes (flip up to 8 bits) and far ones.
            let base = if k % 2 == 0 { all[k % all.len()].0 } else { next() };
            let flips = (next() % 9) as u32;
            let mut h = base;
            for _ in 0..flips {
                h ^= 1 << (next() % 64);
            }
            let scan = all
                .iter()
                .filter(|(hh, _)| (hh ^ h).count_ones() <= 6)
                .min_by(|a, b| (a.0 ^ h).count_ones().cmp(&(b.0 ^ h).count_ones()).then(a.1.cmp(&b.1)))
                .map(|(_, id)| id.as_str());
            assert_eq!(p.nearest(h), scan, "probe {k}");
        }
    }

    /// The plan before NXDB-58.1b (string-keyed maps, edges sorted at every pop), kept as the reference the
    /// numbered plan must match route for route.
    fn plan_reference(a: &Atlas, from: &str, goal: &str, min_r: f64) -> Option<Vec<(String, String, String)>> {
        #[derive(PartialEq)]
        struct N<'a>(f64, &'a str);
        impl Eq for N<'_> {}
        impl Ord for N<'_> {
            fn cmp(&self, o: &Self) -> Ordering {
                o.0.partial_cmp(&self.0)
                    .unwrap_or(Ordering::Equal)
                    .then_with(|| o.1.cmp(self.1))
            }
        }
        impl PartialOrd for N<'_> {
            fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
                Some(self.cmp(o))
            }
        }
        let mut out: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, e) in a.edges.iter().enumerate() {
            out.entry(e.from.as_str()).or_default().push(i);
        }
        let mut dist: HashMap<&str, f64> = HashMap::new();
        let mut prev: HashMap<&str, usize> = HashMap::new();
        let mut heap = BinaryHeap::new();
        dist.insert(from, 0.0);
        heap.push(N(0.0, from));
        while let Some(N(cost, id)) = heap.pop() {
            if id == goal {
                break;
            }
            if cost > *dist.get(id).unwrap_or(&f64::INFINITY) {
                continue;
            }
            let mut o = out.get(id).cloned().unwrap_or_default();
            o.sort_by(|&x, &y| edge_order(&a.edges[x], &a.edges[y]));
            for i in o {
                let e = &a.edges[i];
                let r = reliability(e);
                if r < min_r || e.to == id {
                    continue;
                }
                let c = cost - r.ln();
                if c < *dist.get(e.to.as_str()).unwrap_or(&f64::INFINITY) {
                    dist.insert(e.to.as_str(), c);
                    heap.push(N(c, &e.to));
                    prev.insert(e.to.as_str(), i);
                }
            }
        }
        dist.get(goal)?;
        let mut steps = Vec::new();
        let mut cur = goal;
        while cur != from {
            let e = &a.edges[prev[cur]];
            steps.push((e.from.clone(), e.action.clone(), e.to.clone()));
            cur = &e.from;
        }
        steps.reverse();
        Some(steps)
    }

    fn route_keys(r: Option<Route>) -> Option<Vec<(String, String, String)>> {
        r.map(|r| {
            r.steps
                .into_iter()
                .map(|s| (s.from, s.action.key().unwrap(), s.to))
                .collect()
        })
    }

    #[test]
    fn numbered_plans_match_the_string_plan_dense_sparse_and_after_reload() {
        // A random atlas with many cost ties (few distinct counts) so tie-breaking is exercised.
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut a = Atlas::new();
        let n = 300usize;
        let ids: Vec<String> = (0..n)
            .map(|i| sha256_hex(format!("s{i}").as_bytes())[..32].to_string())
            .collect();
        for (i, id) in ids.iter().enumerate() {
            a.apply_state(id, "app", "tree", None, 1, i as u64).unwrap();
        }
        for k in 0..6_000u64 {
            let f = (next() % n as u64) as usize;
            let t = (next() % n as u64) as usize;
            let act = format!("click|b{}", next() % 3);
            a.apply_edge(&ids[f], &act, &ids[t], next() % 3 != 0, k).unwrap();
        }
        // Every kept list equals a full sort by the reference order.
        for id in &ids {
            let mut want: Vec<u32> = a.ordered_out(id).to_vec();
            want.sort_by(|&p, &q| edge_order(&a.edges[p as usize], &a.edges[q as usize]));
            assert_eq!(a.ordered_out(id), want.as_slice());
        }
        let reloaded = Atlas::from_checkpoint(a.checkpoint()).unwrap();
        let mut found = 0;
        for _ in 0..400 {
            let f = &ids[(next() % n as u64) as usize];
            let g = &ids[(next() % n as u64) as usize];
            let want = plan_reference(&a, f, g, 0.2);
            found += usize::from(want.is_some());
            assert_eq!(route_keys(a.plan_with(f, g, 0.2, usize::MAX).unwrap()), want);
            assert_eq!(route_keys(a.plan_with(f, g, 0.2, 0).unwrap()), want);
            assert_eq!(route_keys(reloaded.plan(f, g, 0.2).unwrap()), want);
        }
        assert!(found > 300, "most pairs have a route ({found})");
        assert_eq!(a.plan(&ids[0], &"0".repeat(32), 0.2), Err("unknown_state".into()));
    }

    #[test]
    fn name_tokens_mask_digits_like_embodb() {
        // "Inbox (12)" and "Inbox (13)" are one name; runs of digits are one '#'.
        assert_eq!(name_token("Inbox (12)"), name_token("inbox (3)"));
        assert_eq!(name_token("Inbox (12)"), sha256_hex(b"inbox (#)")[..16].to_string());
        assert_ne!(name_token("Inbox"), name_token("Outbox"));
    }
}
