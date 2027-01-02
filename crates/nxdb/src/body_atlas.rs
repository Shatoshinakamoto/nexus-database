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
//          NXDB-58.1c: a plan searches from both ends until they meet, then finishes the start's search only
//          inside the band of best routes, so it settles tens of screens instead of thousands and still returns
//          exactly the route nexus-embodb returns (ties included; see `Atlas::plan_with`).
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
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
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
    /// NXDB-58.W7: can the keyboard reach this control (`false` = mouse only)? Absent = not reported. Never part of
    /// the state id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focusable: Option<bool>,
}

/// NXDB-58.W7 / ENW-30: roles counted as controls for the accessibility counts (lower case; the secret-field roles
/// count too).
pub const CONTROL_ROLES: &[&str] = &[
    "button",
    "menuitem",
    "menuitemcheckbox",
    "menuitemradio",
    "link",
    "checkbox",
    "radio",
    "radiobutton",
    "switch",
    "edit",
    "textbox",
    "text_field",
    "searchbox",
    "combobox",
    "listbox",
    "option",
    "tab",
    "slider",
    "spinbutton",
    "treeitem",
    "password",
    "passwordtext",
    "secure_text",
    "securetextfield",
];

/// NXDB-58.W7 / ENW-30: accessibility counts of one screen state, from the tree's structure only (no names, no
/// text): controls seen, controls without an accessible name, controls the keyboard cannot reach. The first three
/// are the numbers the P2P-AI gateway's `a11y` gap report takes (ENW-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub struct A11y {
    pub controls: u32,
    pub unlabeled: u32,
    pub unreachable: u32,
    /// Controls whose keyboard reachability the agent reported at all (`focusable` present). `unreachable` counts
    /// only among these, so 0 here means "not measured", not "every control is reachable".
    pub reach_reported: u32,
}

impl A11y {
    /// The stored form: `[controls, unlabeled, unreachable, reach_reported]` (four numbers, so a state record
    /// grows by about 20 bytes, not by four field names).
    pub fn stored(self) -> [u32; 4] {
        [self.controls, self.unlabeled, self.unreachable, self.reach_reported]
    }

    /// Reads the stored form back.
    pub fn from_stored(c: [u32; 4]) -> A11y {
        A11y {
            controls: c[0],
            unlabeled: c[1],
            unreachable: c[2],
            reach_reported: c[3],
        }
    }

    /// The counts to keep for a state seen again: the new tree's, except that a sighting which reported no
    /// reachability at all keeps the reachability an earlier sighting measured (the state id fixes the roles, so
    /// the control count is the same; clamped anyway so the parts never exceed the whole).
    pub fn keep_reach(self, stored: Option<[u32; 4]>) -> A11y {
        match stored.map(A11y::from_stored) {
            Some(old) if self.reach_reported == 0 && old.reach_reported > 0 => {
                let reach_reported = old.reach_reported.min(self.controls);
                A11y {
                    unreachable: old.unreachable.min(reach_reported),
                    reach_reported,
                    ..self
                }
            }
            _ => self,
        }
    }
}

/// One screen state of an [`A11yReport`]: the state id and its counts (never a name or text).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct A11yState {
    pub state: String,
    #[serde(flatten)]
    pub counts: A11y,
}

/// Counts the controls of `tree` (iterative; call after [`canonical_tree`] accepted the tree, which bounds its size
/// and depth). A control is unlabeled when its name is missing or blank (the same blank test as the state id), and
/// unreachable only when the agent reported `focusable: false` (an unreported control is not claimed unreachable).
pub fn a11y_of(tree: &UiNode) -> A11y {
    let mut a = A11y::default();
    let mut stack = vec![tree];
    while let Some(n) = stack.pop() {
        if CONTROL_ROLES.contains(&n.role.trim().to_lowercase().as_str()) {
            // At most MAX_NODES (20,000) nodes were accepted, so no u32 count can overflow (CWE-190).
            a.controls += 1;
            a.unlabeled += u32::from(n.name.as_deref().is_none_or(|x| x.trim().is_empty()));
            a.unreachable += u32::from(n.focusable == Some(false));
            a.reach_reported += u32::from(n.focusable.is_some());
        }
        stack.extend(n.children.iter());
    }
    a
}

/// SECURITY (CWE-20): stored counts `[controls, unlabeled, unreachable, reach_reported]` are plausible only for a
/// tree state, with at most `max_controls` controls, no more unlabeled or reported controls than controls, and no
/// more unreachable than reported ones.
fn a11y_fits(source: &str, max_controls: u64, c: [u32; 4]) -> bool {
    source == "tree" && u64::from(c[0]) <= max_controls && c[1] <= c[0] && c[3] <= c[0] && c[2] <= c[3]
}

/// NXDB-58.W7: accessibility counts of one app over the screen states that carry them.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
pub struct A11yReport {
    pub app: String,
    /// Tree states of the app, and how many of them carry counts (states seen before this format do not).
    pub states: usize,
    pub states_counted: usize,
    /// Sums over the counted states (a control on two screens counts twice).
    pub controls: u64,
    pub unlabeled: u64,
    pub unreachable: u64,
    /// Controls whose reachability was reported at all; 0 means `unreachable` was never measured for this app.
    pub reach_reported: u64,
    /// The states with at least one unlabeled or unreachable control, worst first (at most 50): ids and counts only.
    pub worst: Vec<A11yState>,
}

/// What one sighting of a state measured: the changing part of an `atlas_state` journal record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Sighting {
    /// Picture hash (pixel states only).
    pub dhash: Option<u64>,
    /// Nodes of the tree (0 for a pixel state and for a state planted by a peer pack).
    pub nodes: u64,
    /// NXDB-58.W7 accessibility counts, when the record carries them.
    pub a11y: Option<[u32; 4]>,
}

/// NXDB-67: the accessibility counts a gap report may state as measured ([`Atlas::a11y_measured`]).
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct A11yMeasured {
    /// Screens these sums cover.
    pub states: usize,
    /// Screens left out because the sum of controls would have passed the caller's cap.
    pub states_over_cap: usize,
    pub controls: u64,
    pub unlabeled: u64,
    /// Controls the keyboard cannot reach; `None` when the app's tree source does not tell.
    pub unreachable: Option<u64>,
}

/// An action an agent took or plans to take on a screen.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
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

/// Text that was typed on a screen and opened another one, from which steps led back ([`Atlas::local_typing_detours`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypingDetour {
    /// The `type` step.
    pub action: Action,
    /// The screen that it opened.
    pub to: String,
    /// One step led back from there; otherwise the way back has more steps.
    pub straight_back: bool,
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
    /// NXDB-58.W7: accessibility counts of the last tree sighting that reported them, as
    /// `[controls, unlabeled, unreachable, reach_reported]`; absent for picture states and older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub a11y: Option<[u32; 4]>,
    /// NXDB-99: true when the state's label came from a peer pack, or when it is not known who gave it (an nxdb
    /// without this mark wrote the body, see [`Atlas::mark_labels`]); `export_peer` never shares such a label.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub peer_label: bool,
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
    /// Known only from a peer AND naming an irreversible action ([`peer_blocked`]): never planned or listed.
    blocked: bool,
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
    /// To number -> edge indexes arriving there, in write order (NXDB-58.1c: the goal's search walks these;
    /// its order never changes a route, see `Atlas::plan_with`).
    inn: Vec<Vec<u32>>,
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

/// Most states one peer pack's atlas segment may carry (CWE-400; nexus-embodb `MAX_PACK_STATES`).
pub const MAX_PEER_STATES: usize = 100_000;
/// Most edges one peer pack's atlas segment may carry (nexus-embodb `MAX_PACK_EDGES`).
pub const MAX_PEER_EDGES: usize = 500_000;
/// A peer's success and failure counts are capped at this per edge (nexus-embodb `PEER_COUNT_CAP`): three peer
/// successes score 0.8, which competence reads as "act with checks", never as proven local experience.
pub const PEER_COUNT_CAP: u64 = 3;

/// One state of a peer pack's atlas segment (NXDB-58.14). Wire form: the same JSON as nexus-embodb `PackState`, so
/// packs written by either side read on the other. Ids and hashes only, never screen text; `dhash` is the 64-bit
/// picture hash as a signed integer (SQLite's form in nexus-embodb; the same bits as the `u64` kept here).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerState {
    pub id: String,
    pub app: String,
    /// `tree` or `pixels`.
    pub source: String,
    pub dhash: Option<i64>,
    pub nodes: i64,
    /// Present only when the publisher chose to share labels.
    pub label: Option<String>,
}

/// One edge of a peer pack's atlas segment (wire form of nexus-embodb `PackEdge`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerEdge {
    pub from: String,
    pub action: String,
    pub to: String,
    pub ok: i64,
    pub fail: i64,
}

/// The atlas segment of a pack (wire form of nexus-embodb `AtlasSegment`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PeerSegment {
    pub states: Vec<PeerState>,
    pub edges: Vec<PeerEdge>,
}

/// What a peer import changed (same fields as nexus-embodb `AtlasImport`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub struct PeerImport {
    pub states_added: usize,
    pub edges_added: usize,
    /// Edges this atlas already knew: local evidence wins, the peer's counts are ignored.
    pub edges_kept_local: usize,
    pub labels_added: usize,
    /// Edges left out because their action names an irreversible step (send, pay, delete, ...), as a pack's skills
    /// with such a step are left out (ENW-12). Not in nexus-embodb's report.
    pub edges_refused: usize,
}

impl PeerImport {
    pub(crate) fn add(&mut self, o: PeerImport) {
        self.states_added += o.states_added;
        self.edges_added += o.edges_added;
        self.edges_kept_local += o.edges_kept_local;
        self.labels_added += o.labels_added;
        self.edges_refused += o.edges_refused;
    }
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
    crate::partition::hex(&Sha256::digest(b))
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

/// One peer state's own fields (nexus-embodb `import_peer` rules): id shape, app id, source with its hash (a
/// picture state has one, a tree state none), nodes 0..=20,000, label printable and <= 128 bytes.
fn peer_state_ok(s: &PeerState) -> Result<(), ()> {
    let src_ok = match s.source.as_str() {
        "tree" => s.dhash.is_none(),
        "pixels" => s.dhash.is_some(),
        _ => false,
    };
    let ok = is_state_id(&s.id)
        && check_app(&s.app).is_ok()
        && src_ok
        && (0..=MAX_NODES as i64).contains(&s.nodes)
        && s.label.as_deref().is_none_or(|l| printable(l, 128));
    if ok {
        Ok(())
    } else {
        Err(())
    }
}

/// One peer edge's own fields: a canonical action key and counts that are not negative.
fn peer_edge_ok(e: &PeerEdge) -> Result<(), ()> {
    if Action::from_key(&e.action).key().as_deref() == Ok(e.action.as_str()) && e.ok >= 0 && e.fail >= 0 {
        Ok(())
    } else {
        Err(())
    }
}

/// True when the stored action key names an irreversible step (send, pay, publish, delete, credentials): the same word
/// list and matching as the check on shared skills (`body_pack::target_irreversible`, ENW-12).
pub(crate) fn action_irreversible(key: &str) -> bool {
    crate::body_pack::target_irreversible(&Action::from_key(key).target)
}

/// True for an edge this machine must not act on by itself: it is known only from a peer pack and its action is
/// irreversible.
///
/// SECURITY: a plan is replayed step by step by an agent, so another machine's word must not put a click on a button
/// named Send or Pay into it (OWASP LLM06, ENW-12). Bodies that imported such edges before imports refused them keep
/// them in their journal; this check keeps them out of plans without rewriting the body. Once this machine has
/// recorded its own outcome of the action, the edge is its own experience (`peer` is false) and counts like any other.
/// The check reads English labels only: icon-only buttons, other languages and key shortcuts such as ctrl+enter pass,
/// so whoever performs a step still has to judge it.
fn peer_blocked(e: &EdgeRec) -> bool {
    e.peer && action_irreversible(&e.action)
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

/// Atlases up to this many states plan with dense tables (one slot per state, allocated per plan); bigger ones use
/// hash maps sized by the states a plan actually reaches (memory per plan stays bounded by the search, not by the
/// atlas: NIST SC-6 resource availability). Since the two-end plan (NXDB-58.1c) reaches only tens to hundreds of
/// states, the maps are as fast as the tables at 10,000 states (22 vs 24 us p50) and the tables win only on small
/// atlases (1,000 states: 4.6 vs 5.6 us), so the switch moved down from 65,536 states.
const DENSE_PLAN_STATES: usize = 1 << 12;

/// Most heap entries one plan pops, both searches together (CWE-400): an atlas can be large, a route is short.
const MAX_PLAN_POPS: usize = 200_000;

/// Relative float slack of the band a plan finishes in (NXDB-58.1c): the two searches add the same edge costs in
/// different orders, so their sums may differ in the last bits. The slack only keeps more states, never fewer.
const PLAN_TIE_SLACK: f64 = 1e-9;

/// Lower bound of the cost from state `n` to the goal during a plan (NXDB-58.1c): exact where the goal's search
/// finished the state, the goal search's frontier cost `frontier` elsewhere (nothing it has not finished is closer
/// to the goal than its cheapest queued entry).
fn goal_floor(bwd: &Dist<(f64, u32, bool)>, n: u32, frontier: f64) -> f64 {
    let (to_goal, _, done) = bwd.get(n);
    if done {
        to_goal
    } else {
        frontier
    }
}

/// One plan's per-state numbers (forward: best cost and the edge that reached the state; backward: best cost to
/// the goal, the edge towards it and whether the cost is final). Unvisited states read as `unset`.
enum Dist<T> {
    Dense(Vec<T>),
    Sparse(HashMap<u32, T, BuildHasherDefault<NumHasher>>, T),
}

impl<T: Copy> Dist<T> {
    fn new(states: usize, dense_limit: usize, unset: T) -> Self {
        if states <= dense_limit {
            Dist::Dense(vec![unset; states])
        } else {
            Dist::Sparse(HashMap::default(), unset)
        }
    }
    fn get(&self, n: u32) -> T {
        match self {
            Dist::Dense(v) => v[n as usize],
            Dist::Sparse(m, unset) => m.get(&n).copied().unwrap_or(*unset),
        }
    }
    fn set(&mut self, n: u32, v: T) {
        match self {
            Dist::Dense(d) => d[n as usize] = v,
            Dist::Sparse(m, _) => {
                m.insert(n, v);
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
            // NXDB-58.W7: the same plausibility test as a journal record, against the tree cap (a state first
            // learned from a peer pack keeps the peer's node count, so that number is no bound here).
            if s.a11y.is_some_and(|c| !a11y_fits(&s.source, MAX_NODES as u64, c)) {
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
        self.inn.push(Vec::new());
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
            blocked: peer_blocked(&e),
        });
        self.edges.push(e);
        self.edge_at.insert(key, i as usize);
        self.inn[t as usize].push(i);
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

    /// True when the atlas knows the step `from` --action--> `to` only from a peer and it is irreversible
    /// ([`peer_blocked`]). False for a step it does not know.
    pub(crate) fn step_blocked(&self, from: &str, action: &Action, to: &str) -> bool {
        let (Some(&f), Some(&t), Ok(key)) = (self.num.get(from), self.num.get(to), action.key()) else {
            return false;
        };
        self.edge_at.get(&(f, t, key)).is_some_and(|&i| self.meta[i].blocked)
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

    /// Applies an observation (journal record `atlas_state`): a new state, or one more sighting. `seen` is what
    /// the sighting measured ([`Sighting`]).
    pub(crate) fn apply_state(
        &mut self,
        id: &str,
        app: &str,
        source: &str,
        seen: Sighting,
        t: u64,
    ) -> Result<(), String> {
        let Sighting { dhash, nodes, a11y } = seen;
        if !is_state_id(id) || check_app(app).is_err() || !["tree", "pixels"].contains(&source) {
            return Err("atlas_state: bad record".into());
        }
        // SECURITY (CWE-20): counts only for tree states, never above this tree's own node count, parts never
        // above the whole; checked on write and on every replay, so a forged record cannot plant impossible counts.
        if a11y.is_some_and(|c| !a11y_fits(source, nodes, c)) {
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
            // The newest reported counts stand (the id fixes roles and names; reachability may be reported later).
            // A record without counts (an older record, or a sighting whose counts did not change) keeps them.
            if a11y.is_some() {
                s.a11y = a11y;
            }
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
                a11y,
                peer_label: false,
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
            // The edge is this machine's own now (`peer` was cleared above).
            self.meta[i].blocked = false;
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
        s.peer_label = false;
        self.labels.insert((s.app.clone(), label.to_string()), id.to_string());
        Ok(())
    }

    /// The ids of the states whose label was given on this machine.
    pub(crate) fn own_labels(&self) -> std::collections::BTreeSet<String> {
        self.states
            .iter()
            .filter(|(_, s)| s.label.is_some() && !s.peer_label)
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Whether any screen has a label, of this or another machine.
    pub(crate) fn has_labels(&self) -> bool {
        self.states.values().any(|s| s.label.is_some())
    }

    /// Sets the mark of every label: given on this machine when its state is in `own`, else not.
    ///
    /// # Security
    /// Used for a body that an nxdb without the mark wrote. A label of unknown origin counts as another machine's, so
    /// no word of another person leaves under this machine's key (CWE-359, fail closed); its owner names the screen
    /// again to share it.
    pub(crate) fn mark_labels(&mut self, own: &std::collections::BTreeSet<String>) {
        for (id, s) in &mut self.states {
            s.peer_label = s.label.is_some() && !own.contains(id);
        }
    }

    /// How many labels of the states that a pack for `apps` would hold are not this machine's own, so that the pack
    /// leaves them out even when labels are shared. `own` as in [`Atlas::export_peer_with`].
    pub(crate) fn labels_not_own(&self, apps: &[String], own: Option<&std::collections::BTreeSet<String>>) -> usize {
        self.states
            .iter()
            .filter(|(_, s)| s.seen > 0 && s.label.is_some() && apps.contains(&s.app))
            .filter(|(id, s)| own.map_or(s.peer_label, |o| !o.contains(*id)))
            .count()
    }

    pub(crate) fn apply_peer_label(&mut self, id: &str, label: &str) -> Result<(), String> {
        self.apply_label(id, label)?;
        if let Some(s) = self.states.get_mut(id) {
            s.peer_label = true;
        }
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

    /// Actions known from state `id`, with their reliability, most reliable first. Irreversible actions known only
    /// from a peer are left out ([`peer_blocked`]).
    pub fn affordances(&self, id: &str) -> Vec<Step> {
        self.ordered_out(id)
            .iter()
            .filter(|&&i| !self.meta[i as usize].blocked)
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

    /// Steps that THIS machine has carried out on screen `from` with success and that left the screen as it was (text
    /// typed into a field, a box that was ticked), each with its success and failure counts, in the order in which they
    /// were first recorded; a step that a pack brought first keeps the place it got there. A route never holds such a step
    /// ([`Atlas::plan`] looks for the shortest way between two screens), so whoever makes a skill of a route must ask for
    /// them. Empty for an unknown screen.
    ///
    /// Security: what only a peer has shown is not listed (EMB-15, CWE-345).
    pub fn local_loops(&self, from: &str) -> Vec<(Action, u64, u64)> {
        let Some(&f) = self.num.get(from) else {
            return Vec::new();
        };
        let mut at: Vec<u32> = self.out[f as usize].clone();
        at.retain(|&i| self.meta[i as usize].to == f);
        // An edge's number is its place in the journal: the order of the first record, a pack's records included.
        at.sort_unstable();
        let own = at
            .iter()
            .map(|&i| &self.edges[i as usize])
            .filter(|e| !e.peer && e.ok > 0);
        own.map(|e| (Action::from_key(&e.action), e.ok, e.fail)).collect()
    }

    /// Texts that THIS machine typed on screen `from` with success and that opened another screen, from which steps of
    /// this machine led back (a list of suggestions under a field), each action once, in the order of
    /// [`Self::local_loops`]. A route passes over them in the same way, because it reaches its goal without them. Text that
    /// nothing led back from is not listed: it is another way, not a part of one that goes on from `from`.
    ///
    /// Cost: one look at the edges of `from`; one walk over all edges when a text has no way back of a single step.
    ///
    /// Security: what only a peer has shown is not listed, neither the text nor the way back (EMB-15, CWE-345).
    pub fn local_typing_detours(&self, from: &str) -> Vec<TypingDetour> {
        let Some(&f) = self.num.get(from) else {
            return Vec::new();
        };
        let own = |i: &&u32| {
            let e = &self.edges[**i as usize];
            !e.peer && e.ok > 0
        };
        let back = |s: u32| {
            self.out[s as usize]
                .iter()
                .filter(own)
                .any(|&i| self.meta[i as usize].to == f)
        };
        let mut at: Vec<u32> = self.out[f as usize].iter().filter(own).copied().collect();
        at.sort_unstable();
        let mut found: Vec<TypingDetour> = Vec::new();
        // The screens that have a way back of any length: looked up once, and only when a text needs it.
        let mut with_way_back: Option<HashSet<u32>> = None;
        for i in at {
            let (to, e) = (self.meta[i as usize].to, &self.edges[i as usize]);
            let action = Action::from_key(&e.action);
            if action.kind != "type" || to == f {
                continue;
            }
            let straight_back = back(to);
            if !straight_back && !with_way_back.get_or_insert_with(|| self.local_ways_to(f)).contains(&to) {
                continue;
            }
            let one = TypingDetour {
                action,
                to: e.to.clone(),
                straight_back,
            };
            // The same field can open several screens: the one with the short way back says the most.
            match found.iter_mut().find(|d| d.action == one.action) {
                None => found.push(one),
                Some(d) if one.straight_back && !d.straight_back => *d = one,
                Some(_) => {}
            }
        }
        found
    }

    /// The screens from which steps of this machine that worked lead to screen `goal`, over any number of steps (`goal`
    /// itself is one when such a way leads around to it). Every edge is looked at once, every screen is entered once, so
    /// a circle ends.
    fn local_ways_to(&self, goal: u32) -> HashSet<u32> {
        let mut into: HashMap<u32, Vec<u32>> = HashMap::new();
        for (from, out) in self.out.iter().enumerate() {
            for &i in out {
                let e = &self.edges[i as usize];
                // SECURITY: a peer's claim is no way back (EMB-15, CWE-345).
                if !e.peer && e.ok > 0 {
                    into.entry(self.meta[i as usize].to).or_default().push(from as u32);
                }
            }
        }
        let (mut seen, mut next) = (HashSet::new(), vec![goal]);
        while let Some(at) = next.pop() {
            for &from in into.get(&at).map_or(&[][..], |v| v) {
                if seen.insert(from) {
                    next.push(from);
                }
            }
        }
        seen
    }

    /// Success and failure counts of one edge that THIS machine measured: `(0, 0)` when the edge is unknown, and
    /// also while its counts are still a peer pack's (`peer`; the first local outcome replaces them).
    ///
    /// # Security
    /// Callers that turn counts into proof (compiling a skill, seeding competence) use this one, so a route that a
    /// peer only claimed is never treated as this machine's own experience, and never published again under this
    /// machine's key (EMB-15, CWE-345, NIST SI-7).
    ///
    /// # Errors
    /// `bad_action` for an action that has no canonical key.
    pub fn local_edge_counts(&self, from: &str, action: &Action, to: &str) -> Result<(u64, u64), String> {
        let key = action.key()?;
        let (Some(&f), Some(&t)) = (self.num.get(from), self.num.get(to)) else {
            return Ok((0, 0));
        };
        Ok(self.edge_at.get(&(f, t, key)).map_or((0, 0), |&i| {
            let e = &self.edges[i];
            // SECURITY: a peer's counts are a hint for planning, never proof (see above).
            if e.peer {
                (0, 0)
            } else {
                (e.ok, e.fail)
            }
        }))
    }

    /// Plans the most reliable route from `from` to `goal` (Dijkstra on -ln(reliability)) over the adjacency
    /// lists, ignoring edges below `min_reliability` and irreversible actions known only from a peer
    /// ([`peer_blocked`]). `None` when no route is known; an empty route means already there.
    ///
    /// # Errors
    /// `unknown_state`; `store` when the route reconstruction is inconsistent.
    pub fn plan(&self, from: &str, goal: &str, min_reliability: f64) -> Result<Option<Route>, String> {
        self.plan_with(from, goal, min_reliability, DENSE_PLAN_STATES, MAX_PLAN_POPS)
    }

    /// [`Atlas::plan`] with the dense / sparse distance-table switch and the pop bound as parameters (tests run
    /// both tables and a tiny bound).
    ///
    /// NXDB-58.1c: two searches, one from each end, then the start's search finishes inside the band they found.
    ///
    /// 1. Meet. A Dijkstra from the start (over `out`, exactly the one-end plan's order) and one from the goal
    ///    (over `inn`, the edges reversed) take turns: the next pop goes to the search that will have scanned
    ///    fewer edges after it. Whenever a state is reached by both, `mu` (cost of the best route seen) may drop.
    ///    They stop when the two frontier costs add up to `mu` or more: no route can be cheaper than `mu` (the
    ///    classic two-end stopping rule, which holds for any order of turns).
    /// 2. Finish. The start's search goes on until it pops the goal, but only into states that can still lie on
    ///    a best route: cost so far + a lower bound of the cost left must stay within `mu` (plus a float slack).
    ///    The lower bound is [`goal_floor`]: the goal search's exact cost for states it finished, and its frontier
    ///    cost for the rest. Step 1 already applies the same test once `mu` is finite.
    ///
    /// Why the route is the one-end plan's route, ties included: the one-end plan takes, for each state, the
    /// first edge (pop order by cost then id, then the state's edge order) that reaches it at its final cost.
    /// Every such edge into a state of a best route starts at a state of a best route, so the band test never
    /// skips it; the states it skips cannot reach anything at a best cost, and skipping them leaves the pop order
    /// of the others unchanged. The forward search therefore sees the same
    /// edges into the route's states, with the same costs, in the same order, and keeps the same ones.
    /// `numbered_plans_match_the_string_plan_dense_sparse_and_after_reload` and
    /// `two_end_plans_keep_the_one_end_route_on_a_tie_heavy_tree` check this against the one-end reference.
    ///
    /// Both searches together pop at most `max_pops` entries (CWE-400). If the bound stops them before the goal
    /// is popped, the best route seen through a meeting state is returned (a real route, possibly not the most
    /// reliable), or `None` when they never met.
    fn plan_with(
        &self,
        from: &str,
        goal: &str,
        min_reliability: f64,
        dense_limit: usize,
        max_pops: usize,
    ) -> Result<Option<Route>, String> {
        let (Some(&s), Some(&g)) = (self.num.get(from), self.num.get(goal)) else {
            return Err("unknown_state".into());
        };
        if s == g {
            // Already there: the empty route (an empty product is 1).
            return Ok(Some(Route {
                steps: Vec::new(),
                probability: 1.0,
            }));
        }
        let states = self.keys.len();
        // Forward: (cost from the start, edge that reached the state). Backward: (cost to the goal, edge that
        // leaves the state towards the goal, cost final).
        let mut fwd: Dist<(f64, u32)> = Dist::new(states, dense_limit, (f64::INFINITY, u32::MAX));
        let mut bwd: Dist<(f64, u32, bool)> = Dist::new(states, dense_limit, (f64::INFINITY, u32::MAX, false));
        let (mut hf, mut hb) = (BinaryHeap::new(), BinaryHeap::new());
        fwd.set(s, (0.0, u32::MAX));
        hf.push(Node {
            cost: 0.0,
            key: self.keys[s as usize],
            n: s,
        });
        bwd.set(g, (0.0, u32::MAX, false));
        hb.push(Node {
            cost: 0.0,
            key: self.keys[g as usize],
            n: g,
        });
        // Best route seen through a state both searches reached: its cost and that state.
        let (mut mu, mut meet) = (f64::INFINITY, u32::MAX);
        let mut pops = 0usize;
        let frontier = |h: &BinaryHeap<Node>| h.peek().map_or(f64::INFINITY, |x| x.cost);

        // Edges each search has scanned. The next pop goes to the search whose total stays smaller once the edges
        // of the state it would pop are counted: a home screen with thousands of shortcuts is then expanded only
        // after the goal's search has done as much work, usually once a route is known and can prune them.
        let (mut work_f, mut work_b) = (0usize, 0usize);

        // ---- 1. Meet.
        loop {
            let (tf, tb) = (frontier(&hf), frontier(&hb));
            // Also ends when one search ran out of states (its frontier is infinite): then `mu` is final.
            if tf + tb >= mu {
                break;
            }
            pops += 1;
            if pops > max_pops {
                return self.meet_route(s, g, meet, &fwd, &bwd);
            }
            // Both heaps hold an entry here (an empty one has an infinite frontier and ended the loop).
            let next_f = hf
                .peek()
                .map_or(usize::MAX, |x| work_f.saturating_add(self.out[x.n as usize].len()));
            let next_b = hb
                .peek()
                .map_or(usize::MAX, |x| work_b.saturating_add(self.inn[x.n as usize].len()));
            if next_f <= next_b {
                let Some(Node { cost, n: u, .. }) = hf.pop() else { break };
                if cost > fwd.get(u).0 {
                    continue;
                }
                let out = &self.out[u as usize];
                work_f = work_f.saturating_add(out.len());
                // Once a route is known (`mu` finite), states that cannot lie on a best route are not queued: the
                // same test as step 2, with the goal search's current frontier as the floor (infinite `mu`: no test).
                let bound = mu + PLAN_TIE_SLACK * (1.0 + mu);
                // The same order nexus-embodb relaxes edges in (see `edge_cmp`); the list is kept sorted at write.
                for &i in out {
                    let m = self.meta[i as usize];
                    if m.blocked || m.rel < min_reliability || m.to == u {
                        continue;
                    }
                    // `cost + (-ln r)` is bit-identical to the `cost - ln r` nexus-embodb computes (IEEE 754).
                    let c = cost + m.cost;
                    if c < fwd.get(m.to).0 {
                        if c + goal_floor(&bwd, m.to, tb) > bound {
                            continue;
                        }
                        fwd.set(m.to, (c, i));
                        hf.push(Node {
                            cost: c,
                            key: self.keys[m.to as usize],
                            n: m.to,
                        });
                        let through = c + bwd.get(m.to).0;
                        if through < mu {
                            (mu, meet) = (through, m.to);
                        }
                    }
                }
            } else {
                let Some(Node { cost, n: v, .. }) = hb.pop() else { break };
                let (best, via, _) = bwd.get(v);
                if cost > best {
                    continue;
                }
                bwd.set(v, (best, via, true));
                let inn = &self.inn[v as usize];
                work_b = work_b.saturating_add(inn.len());
                for &i in inn {
                    let m = self.meta[i as usize];
                    if m.blocked || m.rel < min_reliability || m.from == v {
                        continue;
                    }
                    let c = cost + m.cost;
                    if c < bwd.get(m.from).0 {
                        bwd.set(m.from, (c, i, false));
                        hb.push(Node {
                            cost: c,
                            key: self.keys[m.from as usize],
                            n: m.from,
                        });
                        let through = fwd.get(m.from).0 + c;
                        if through < mu {
                            (mu, meet) = (through, m.from);
                        }
                    }
                }
            }
        }
        if mu.is_infinite() {
            return Ok(None);
        }

        // ---- 2. Finish the start's search inside the band of best routes.
        // SECURITY-relevant correctness: the slack only ever keeps more states (never fewer), so a float rounding
        // difference between the two searches' sums cannot drop a state of the one-end route. Sums differ by far
        // less than 1e-12 of their size on routes up to 10,000 steps.
        let bound = mu + PLAN_TIE_SLACK * (1.0 + mu);
        let left_floor = frontier(&hb);
        // Entries the start's search queued before the band was known (a home screen with thousands of shortcuts
        // can queue them all) are dropped in one pass instead of popped one by one.
        hf.retain(|x| x.cost + goal_floor(&bwd, x.n, left_floor) <= bound);
        while let Some(Node { cost, n: u, .. }) = hf.pop() {
            pops += 1;
            if pops > max_pops {
                return self.meet_route(s, g, meet, &fwd, &bwd);
            }
            if u == g {
                break;
            }
            if cost > fwd.get(u).0 {
                continue;
            }
            for &i in &self.out[u as usize] {
                let m = self.meta[i as usize];
                if m.blocked || m.rel < min_reliability || m.to == u {
                    continue;
                }
                let c = cost + m.cost;
                if c + goal_floor(&bwd, m.to, left_floor) > bound {
                    continue;
                }
                if c < fwd.get(m.to).0 {
                    fwd.set(m.to, (c, i));
                    hf.push(Node {
                        cost: c,
                        key: self.keys[m.to as usize],
                        n: m.to,
                    });
                }
            }
        }
        if fwd.get(g).0.is_infinite() {
            // Cannot happen while `mu` is finite (the states of a best route are never skipped); answer with the
            // meeting route rather than fail.
            return self.meet_route(s, g, meet, &fwd, &bwd);
        }
        let mut steps = Vec::new();
        let mut cur = g;
        while cur != s {
            let via = fwd.get(cur).1;
            let m = self.meta.get(via as usize).ok_or("store")?;
            steps.push(self.step(via)?);
            cur = m.from;
            if steps.len() > 10_000 {
                return Err("store".into());
            }
        }
        steps.reverse();
        let probability = steps.iter().map(|s| s.reliability).product();
        Ok(Some(Route { steps, probability }))
    }

    /// The route of edge `i` as a [`Step`].
    fn step(&self, i: u32) -> Result<Step, String> {
        let (e, m) = (
            self.edges.get(i as usize).ok_or("store")?,
            self.meta.get(i as usize).ok_or("store")?,
        );
        Ok(Step {
            from: e.from.clone(),
            action: Action::from_key(&e.action),
            to: e.to.clone(),
            reliability: m.rel,
        })
    }

    /// The route through `meet`: the start's search back to the start, then the goal's search on to the goal.
    /// Only used when the pop bound stops a plan early (`None` when the searches never met).
    fn meet_route(
        &self,
        s: u32,
        g: u32,
        meet: u32,
        fwd: &Dist<(f64, u32)>,
        bwd: &Dist<(f64, u32, bool)>,
    ) -> Result<Option<Route>, String> {
        if meet == u32::MAX {
            return Ok(None);
        }
        let mut steps = Vec::new();
        let mut cur = meet;
        while cur != s {
            let via = fwd.get(cur).1;
            steps.push(self.step(via)?);
            cur = self.meta.get(via as usize).ok_or("store")?.from;
            if steps.len() > 10_000 {
                return Err("store".into());
            }
        }
        steps.reverse();
        let mut cur = meet;
        while cur != g {
            let via = bwd.get(cur).1;
            steps.push(self.step(via)?);
            cur = self.meta.get(via as usize).ok_or("store")?.to;
            if steps.len() > 20_000 {
                return Err("store".into());
            }
        }
        let probability = steps.iter().map(|s| s.reliability).product();
        Ok(Some(Route { steps, probability }))
    }

    // ------------------------------------------------------------------------------------- peer packs (58.14)

    /// The atlas segment of a pack for `apps` (NXDB-58.14, nexus-embodb `Atlas::export_peer`): states this atlas
    /// has seen itself (`seen > 0`) in id order, and the edges between them whose counts are its own (peer edges
    /// left out), in (from, action, to) order, app by app in the order given (an app named twice counts once). Edges that
    /// name an irreversible step ([`action_irreversible`]) are left out too, and so are edges into a screen of an app that is
    /// not in `apps`: a pack holds both ends of every step, or no import takes it. For a map without such edges the bytes
    /// equal nexus-embodb's, so a pack reads the same from either writer.
    ///
    /// # Security
    /// A node never re-publishes what it got from a peer under its own key (EMB-15): peer-only states have
    /// `seen = 0` and peer edges keep `peer = true` until this machine's own outcome replaces their counts.
    /// Labels are the person's words: only with `include_labels`, and never one that came from a peer (CWE-359). For a
    /// body from an older nxdb use [`crate::body::Body::atlas_export_peer`], which asks the journal who gave them.
    ///
    /// # Errors
    /// `bad_app`, `too_large`.
    pub fn export_peer(&self, apps: &[String], include_labels: bool) -> Result<PeerSegment, String> {
        self.export_peer_with(apps, include_labels, None)
    }

    /// [`Atlas::export_peer`]; with `own`, the labels of exactly these states count as this machine's own, whatever the
    /// marks say (a body whose marks were never written).
    pub(crate) fn export_peer_with(
        &self,
        apps: &[String],
        include_labels: bool,
        own: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<PeerSegment, String> {
        let mut seg = PeerSegment::default();
        for (at, app) in apps.iter().enumerate() {
            check_app(app).map_err(|_| "bad_app".to_string())?;
            if apps[..at].contains(app) {
                continue;
            }
            let packed = |id: &str| self.states.get(id).is_some_and(|s| s.seen > 0 && apps.contains(&s.app));
            for (id, st) in self.states.iter().filter(|(_, st)| st.app == *app && st.seen > 0) {
                seg.states.push(PeerState {
                    id: id.clone(),
                    app: app.clone(),
                    source: st.source.clone(),
                    // The same 64 bits nexus-embodb keeps as a signed SQLite integer.
                    dhash: st.dhash.map(|h| h as i64),
                    nodes: st.nodes as i64,
                    // SECURITY: another person's word never leaves under this machine's key (NXDB-99, CWE-359).
                    label: if include_labels && own.map_or(!st.peer_label, |o| o.contains(id)) {
                        st.label.clone()
                    } else {
                        None
                    },
                });
            }
            let mut es: Vec<&EdgeRec> = self
                .edges
                .iter()
                // SECURITY: steps that send, pay or delete are not shared either (ENW-12). An importer refuses them, but
                // one of another version or program may not (OWASP LLM06).
                .filter(|e| !e.peer && !action_irreversible(&e.action) && packed(&e.from) && packed(&e.to))
                .filter(|e| self.states.get(&e.from).is_some_and(|s| s.app == *app))
                .collect();
            es.sort_by(|a, b| (&a.from, &a.action, &a.to).cmp(&(&b.from, &b.action, &b.to)));
            for e in es {
                seg.edges.push(PeerEdge {
                    from: e.from.clone(),
                    action: e.action.clone(),
                    to: e.to.clone(),
                    ok: i64::try_from(e.ok).unwrap_or(i64::MAX),
                    fail: i64::try_from(e.fail).unwrap_or(i64::MAX),
                });
            }
        }
        if seg.states.len() > MAX_PEER_STATES || seg.edges.len() > MAX_PEER_EDGES {
            return Err("too_large".into());
        }
        Ok(seg)
    }

    /// Checks a whole peer atlas segment before anything is written (nexus-embodb `import_peer` rules): every
    /// state well-formed and of an app in `apps`, no id twice, every edge's action canonical, counts not negative,
    /// both ends among the segment's own states and in one app unless the action opens an app, and no state id
    /// that this atlas already holds for another app or source.
    ///
    /// # Security
    /// Every field allow-listed before use (CWE-20); caps before work (CWE-400); a colliding id refuses the whole
    /// pack, so a peer cannot graft its screens onto another app's map (CWE-345).
    ///
    /// # Errors
    /// `bad_pack`, `too_large`.
    pub(crate) fn check_peer(&self, seg: &PeerSegment, apps: &[String]) -> Result<(), String> {
        let bad = || "bad_pack".to_string();
        if seg.states.len() > MAX_PEER_STATES || seg.edges.len() > MAX_PEER_EDGES {
            return Err("too_large".into());
        }
        let mut app_of: HashMap<&str, &str> = HashMap::with_capacity(seg.states.len());
        for s in &seg.states {
            peer_state_ok(s).map_err(|_| bad())?;
            if !apps.contains(&s.app) || app_of.insert(&s.id, &s.app).is_some() {
                return Err(bad());
            }
            if let Some(l) = self.states.get(&s.id) {
                if l.app != s.app || l.source != s.source {
                    return Err(bad());
                }
            }
        }
        for e in &seg.edges {
            peer_edge_ok(e).map_err(|_| bad())?;
            let (Some(fa), Some(ta)) = (app_of.get(e.from.as_str()), app_of.get(e.to.as_str())) else {
                return Err(bad());
            };
            if fa != ta && !e.action.starts_with("open|") {
                return Err(bad());
            }
        }
        Ok(())
    }

    /// What applying `states` then `edges` would change now (counts only; no change made). Used to report an
    /// import chunk by chunk, each counted right before it is written.
    pub(crate) fn peer_counts(&self, states: &[PeerState], edges: &[PeerEdge]) -> PeerImport {
        let mut out = PeerImport::default();
        let mut taken: HashSet<(&str, &str)> = HashSet::new();
        let mut labelled: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for s in states {
            if !self.states.contains_key(&s.id) {
                out.states_added += 1;
            }
        }
        for s in states {
            let Some(l) = s.label.as_deref() else { continue };
            let has = self.states.get(&s.id).is_some_and(|x| x.label.is_some()) || labelled.contains(s.id.as_str());
            let free = !self.labels.contains_key(&(s.app.clone(), l.to_string())) && !taken.contains(&(&s.app, l));
            if !has && free {
                taken.insert((&s.app, l));
                labelled.insert(&s.id);
                out.labels_added += 1;
            }
        }
        let mut new: std::collections::HashSet<(&str, &str, &str)> = std::collections::HashSet::new();
        for e in edges {
            let known = match (self.num.get(&e.from), self.num.get(&e.to)) {
                (Some(&f), Some(&t)) => self.edge_at.contains_key(&(f, t, e.action.clone())),
                _ => false,
            };
            if known || !new.insert((&e.from, &e.action, &e.to)) {
                out.edges_kept_local += 1;
            } else {
                out.edges_added += 1;
            }
        }
        out
    }

    /// Applies one peer import record (journal record `atlas_peer`): new states with `seen = 0` (a state this atlas
    /// knows is left as it is), then labels where the state has none and the name is free in its app, then edges
    /// this atlas does not know, marked `peer` with counts capped at [`PEER_COUNT_CAP`]; an edge it knows keeps
    /// its local counts.
    ///
    /// # Security
    /// The rules are checked again here, so a replayed journal line is held to them too (NIST SI-7).
    pub(crate) fn apply_peer(&mut self, states: &[PeerState], edges: &[PeerEdge], t: u64) -> Result<(), String> {
        let bad = || "atlas_peer: bad record".to_string();
        for s in states {
            peer_state_ok(s).map_err(|_| bad())?;
            if let Some(l) = self.states.get(&s.id) {
                if l.app != s.app || l.source != s.source {
                    return Err(bad());
                }
                continue;
            }
            if self.states.len() >= MAX_STATES {
                return Err("atlas: too many states".into());
            }
            self.insert_state(
                s.id.clone(),
                StateRec {
                    app: s.app.clone(),
                    source: s.source.clone(),
                    dhash: s.dhash.map(|h| h as u64),
                    nodes: s.nodes as u64,
                    label: None,
                    seen: 0,
                    first_ms: t,
                    last_ms: t,
                    a11y: None,
                    peer_label: false,
                },
            )?;
        }
        for s in states {
            let Some(l) = s.label.as_deref() else { continue };
            let has = self.states.get(&s.id).is_some_and(|x| x.label.is_some());
            if !has && !self.labels.contains_key(&(s.app.clone(), l.to_string())) {
                self.apply_peer_label(&s.id, l)?;
            }
        }
        for e in edges {
            peer_edge_ok(e).map_err(|_| bad())?;
            self.check_edge(&e.from, &e.action, &e.to).map_err(|_| bad())?;
            let (f, tn) = (self.num[&e.from], self.num[&e.to]);
            if self.edge_at.contains_key(&(f, tn, e.action.clone())) {
                continue;
            }
            if self.edges.len() >= MAX_EDGES {
                return Err("atlas: too many edges".into());
            }
            self.insert_edge(EdgeRec {
                from: e.from.clone(),
                action: e.action.clone(),
                to: e.to.clone(),
                ok: (e.ok as u64).min(PEER_COUNT_CAP),
                fail: (e.fail as u64).min(PEER_COUNT_CAP),
                last_ms: t,
                peer: true,
            })?;
        }
        Ok(())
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

    /// NXDB-58.W7: the stored counts of one state (`None`: unknown state, picture state or never counted).
    pub fn a11y_stored(&self, id: &str) -> Option<[u32; 4]> {
        self.states.get(id).and_then(|s| s.a11y)
    }

    /// NXDB-58.W7 / ENW-30: accessibility counts of `app` from the stored per-state counts (structure only: no
    /// name, text or picture is read or returned). The sums are what a node may send as the P2P-AI gateway's
    /// `a11y` gap report (ENW-7); `worst` says which screens to fix first.
    ///
    /// # Errors
    /// `bad_app`.
    pub fn a11y(&self, app: &str) -> Result<A11yReport, String> {
        check_app(app)?;
        let mut r = A11yReport {
            app: app.to_string(),
            ..Default::default()
        };
        for (id, s) in self.states.iter().filter(|(_, s)| s.app == app && s.source == "tree") {
            r.states += 1;
            let Some(c) = s.a11y.map(A11y::from_stored) else {
                continue;
            };
            r.states_counted += 1;
            // u64 sums of at most MAX_STATES u32 counts cannot overflow (CWE-190).
            r.controls += u64::from(c.controls);
            r.unlabeled += u64::from(c.unlabeled);
            r.unreachable += u64::from(c.unreachable);
            r.reach_reported += u64::from(c.reach_reported);
            if c.unlabeled > 0 || c.unreachable > 0 {
                r.worst.push(A11yState {
                    state: id.clone(),
                    counts: c,
                });
            }
        }
        // Worst first, then by id, so equal atlases answer the same.
        let bad = |s: &A11yState| u64::from(s.counts.unlabeled) + u64::from(s.counts.unreachable);
        r.worst
            .sort_by(|x, y| bad(y).cmp(&bad(x)).then_with(|| x.state.cmp(&y.state)));
        r.worst.truncate(50);
        Ok(r)
    }

    /// NXDB-67: the counts a gap report may state as measured: sums over the app's tree states that have controls.
    ///
    /// `unreachable` is given only when the app's tree source tells which controls the keyboard cannot reach. Many
    /// sources write `focusable` only where it is true (Chrome does), so a control they are silent about may be out of
    /// reach. The source tells if it said "not reachable" at least once, or left no control of the app unanswered. The
    /// sums then cover the states in which every control has an answer, so that both parts count over the same
    /// `controls`; a state with only some answers is left out whole.
    ///
    /// States are taken in id order (ids are digests, so the order favours neither good nor bad screens) while the
    /// control sum stays within `max_controls`; one that does not fit is counted in `states_over_cap`.
    ///
    /// # Errors
    /// `bad_app`.
    pub fn a11y_measured(&self, app: &str, max_controls: u64) -> Result<A11yMeasured, String> {
        check_app(app)?;
        let counted: Vec<A11y> = self
            .states
            .values()
            .filter(|s| s.app == app && s.source == "tree")
            .filter_map(|s| s.a11y.map(A11y::from_stored))
            .filter(|c| c.controls > 0)
            .collect();
        let whole = |c: &A11y| c.reach_reported == c.controls;
        let tells = counted.iter().any(|c| c.unreachable > 0) || counted.iter().all(whole);
        // Accuracy: silence is never read as "0 unreachable".
        let reach = tells && counted.iter().any(whole);
        let mut m = A11yMeasured {
            unreachable: reach.then_some(0),
            ..Default::default()
        };
        for c in counted.iter().filter(|c| !reach || whole(c)) {
            // u64 sums of at most MAX_STATES u32 counts cannot overflow (CWE-190).
            if m.controls + u64::from(c.controls) > max_controls {
                m.states_over_cap += 1;
                continue;
            }
            m.states += 1;
            m.controls += u64::from(c.controls);
            m.unlabeled += u64::from(c.unlabeled);
            m.unreachable = m.unreachable.map(|n| n + u64::from(c.unreachable));
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bodies filled before imports refused irreversible peer edges still hold them: the journal is replayed as it
    /// is, and the edges stay out of every plan and affordance list until this machine has its own outcome.
    #[test]
    fn a_stored_irreversible_peer_edge_is_never_planned() {
        let mut a = Atlas::default();
        let st = |n: u32| format!("{n:032x}");
        let states: Vec<PeerState> = (1..=3)
            .map(|n| PeerState {
                id: st(n),
                app: "mail".into(),
                source: "tree".into(),
                dhash: None,
                nodes: 1,
                label: None,
            })
            .collect();
        let edge = |f: u32, action: &str, t: u32| PeerEdge {
            from: st(f),
            action: action.into(),
            to: st(t),
            ok: 3,
            fail: 0,
        };
        let edges = [edge(1, "click|button:New", 2), edge(2, "click|button:Send", 3)];
        a.apply_peer(&states, &edges, 1).unwrap();
        assert_eq!(a.edges.len(), 2, "the record is replayed as written");
        assert_eq!(a.plan(&st(1), &st(2), 0.0).unwrap().unwrap().steps.len(), 1);
        for tiny in [1usize, MAX_PLAN_POPS] {
            for dense in [0usize, DENSE_PLAN_STATES] {
                assert!(a.plan_with(&st(1), &st(3), 0.0, dense, tiny).unwrap().is_none());
            }
        }
        assert!(a.affordances(&st(2)).is_empty());
        a.apply_edge(&st(2), "click|button:Send", &st(3), true, 2).unwrap();
        assert_eq!(a.plan(&st(1), &st(3), 0.0).unwrap().unwrap().steps.len(), 2);
        assert_eq!(a.affordances(&st(2)).len(), 1);
    }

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
            a.apply_state(
                id,
                "app",
                "tree",
                Sighting {
                    dhash: None,
                    nodes: 1,
                    a11y: None,
                },
                i as u64,
            )
            .unwrap();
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
            assert_eq!(
                route_keys(a.plan_with(f, g, 0.2, usize::MAX, MAX_PLAN_POPS).unwrap()),
                want
            );
            assert_eq!(route_keys(a.plan_with(f, g, 0.2, 0, MAX_PLAN_POPS).unwrap()), want);
            assert_eq!(route_keys(reloaded.plan(f, g, 0.2).unwrap()), want);
        }
        assert!(found > 300, "most pairs have a route ({found})");
        assert_eq!(a.plan(&ids[0], &"0".repeat(32), 0.2), Err("unknown_state".into()));
    }

    /// The bench's simulated app (NXDB-58.1c): a three-way tree of screens with Back edges, every 7th child edge
    /// also failed once, and every 5th screen reachable from home by a flaky shortcut (1 ok, 3 fails). Many
    /// routes tie exactly (2/3 * 1/2 == 1/3), which is where a two-end search could pick another route.
    fn tie_heavy_tree(n: usize) -> (Atlas, Vec<String>) {
        let mut a = Atlas::new();
        let ids: Vec<String> = (0..n)
            .map(|i| sha256_hex(format!("t{i}").as_bytes())[..32].to_string())
            .collect();
        for (i, id) in ids.iter().enumerate() {
            a.apply_state(
                id,
                "sim",
                "tree",
                Sighting {
                    dhash: None,
                    nodes: 1,
                    a11y: None,
                },
                i as u64,
            )
            .unwrap();
        }
        let mut t = 0u64;
        let mut edge = |a: &mut Atlas, f: usize, act: &str, to: usize, ok: bool| {
            t += 1;
            a.apply_edge(&ids[f], act, &ids[to], ok, t).unwrap();
        };
        for i in 0..n {
            for k in 1..=3 {
                let c = 3 * i + k;
                if c < n {
                    edge(&mut a, i, &format!("click|to{c}"), c, true);
                    edge(&mut a, c, "click|Back", i, true);
                    if c % 7 == 0 {
                        edge(&mut a, i, &format!("click|to{c}"), c, false);
                    }
                }
            }
            if i > 0 && i % 5 == 0 {
                edge(&mut a, 0, &format!("key|ctrl+{i}"), i, true);
                for _ in 0..3 {
                    edge(&mut a, 0, &format!("key|ctrl+{i}"), i, false);
                }
            }
        }
        (a, ids)
    }

    #[test]
    fn two_end_plans_keep_the_one_end_route_on_a_tie_heavy_tree() {
        let (a, ids) = tie_heavy_tree(2_000);
        let n = ids.len();
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        // Home to spread screens and random pairs, at three reliability floors (0.4 and 0.5 drop the shortcuts).
        let mut pairs: Vec<(usize, usize)> = (1..n).step_by(20).map(|g| (0, g)).collect();
        for _ in 0..100 {
            pairs.push(((next() % n as u64) as usize, (next() % n as u64) as usize));
        }
        let mut routed = 0;
        for min_r in [0.2, 0.4, 0.5] {
            for &(f, g) in &pairs {
                let want = plan_reference(&a, &ids[f], &ids[g], min_r);
                routed += usize::from(want.as_ref().is_some_and(|w| !w.is_empty()));
                let dense = a.plan_with(&ids[f], &ids[g], min_r, usize::MAX, MAX_PLAN_POPS).unwrap();
                let sparse = a.plan_with(&ids[f], &ids[g], min_r, 0, MAX_PLAN_POPS).unwrap();
                assert_eq!(route_keys(dense), want, "{f} -> {g} at {min_r}");
                assert_eq!(route_keys(sparse), want, "{f} -> {g} at {min_r}");
            }
        }
        assert!(routed > 500, "most pairs need steps ({routed})");
        // A floor above every edge: no route, and the start itself is still the empty route.
        assert_eq!(a.plan(&ids[0], &ids[7], 0.9), Ok(None));
        let here = a.plan(&ids[7], &ids[7], 0.9).unwrap().unwrap();
        assert!(here.steps.is_empty() && here.probability == 1.0);
    }

    #[test]
    fn a_plan_stopped_by_the_pop_bound_is_a_real_route_or_none() {
        let (a, ids) = tie_heavy_tree(600);
        for max_pops in [0usize, 1, 2, 5, 20, 60, 200] {
            for (f, g) in [(0usize, 599usize), (598, 3), (17, 400), (250, 251)] {
                let Some(r) = a.plan_with(&ids[f], &ids[g], 0.2, usize::MAX, max_pops).unwrap() else {
                    continue;
                };
                // Chained from the start to the goal, each step a stored edge, the probability their product.
                let mut at = ids[f].clone();
                for st in &r.steps {
                    assert_eq!(st.from, at);
                    assert!(a.edge_counts(&st.from, &st.action, &st.to).unwrap().0 > 0);
                    at = st.to.clone();
                }
                assert_eq!(at, ids[g], "bound {max_pops}: {f} -> {g}");
                assert_eq!(r.probability, r.steps.iter().map(|s| s.reliability).product::<f64>());
            }
        }
        // With room to finish, the bound changes nothing.
        let full = a.plan(&ids[598], &ids[3], 0.2).unwrap();
        assert_eq!(route_keys(full), plan_reference(&a, &ids[598], &ids[3], 0.2));
    }

    #[test]
    fn name_tokens_mask_digits_like_embodb() {
        // "Inbox (12)" and "Inbox (13)" are one name; runs of digits are one '#'.
        assert_eq!(name_token("Inbox (12)"), name_token("inbox (3)"));
        assert_eq!(name_token("Inbox (12)"), sha256_hex(b"inbox (#)")[..16].to_string());
        assert_ne!(name_token("Inbox"), name_token("Outbox"));
    }

    fn ui(role: &str, name: Option<&str>, focusable: Option<bool>, children: Vec<UiNode>) -> UiNode {
        UiNode {
            role: role.into(),
            name: name.map(str::to_string),
            children,
            focusable,
        }
    }

    /// NXDB-58.W7 / ENW-30: counts follow roles, blank names and the reported flag only; older JSON still reads.
    #[test]
    fn a11y_counts_from_structure() {
        let t = ui(
            "window",
            Some("w"),
            None,
            vec![
                ui(" Button ", Some("ok"), Some(true), vec![]),
                ui("menuitem", None, Some(false), vec![ui("LINK", Some(" "), None, vec![])]),
                ui("password", Some("secret"), Some(false), vec![]),
                ui("group", None, Some(false), vec![ui("text", None, None, vec![])]),
            ],
        );
        let c = a11y_of(&t);
        assert_eq!(c.stored(), [4, 2, 2, 3]);
        assert_eq!(A11y::from_stored(c.stored()), c);
        // A sighting without any flag keeps the measured reachability; one with a flag replaces it.
        let silent = A11y {
            controls: 4,
            unlabeled: 1,
            ..Default::default()
        };
        assert_eq!(silent.keep_reach(Some([4, 2, 2, 3])).stored(), [4, 1, 2, 3]);
        assert_eq!(silent.keep_reach(None), silent);
        assert_eq!(c.keep_reach(Some([4, 0, 0, 4])), c);
        // Clamped if the stored record names more controls than the tree has now.
        let small = A11y {
            controls: 1,
            ..Default::default()
        };
        assert_eq!(small.keep_reach(Some([4, 2, 2, 3])).stored(), [1, 0, 1, 1]);
        // The flag is optional on the wire and absent when not set; a node from before this format still reads.
        let old: UiNode = serde_json::from_str(r#"{"role":"button","name":"ok"}"#).unwrap();
        assert_eq!(old.focusable, None);
        assert_eq!(
            serde_json::to_string(&old).unwrap(),
            r#"{"role":"button","name":"ok","children":[]}"#
        );
        assert_eq!(
            canonical_tree(&old).unwrap(),
            canonical_tree(&ui("button", Some("ok"), Some(false), vec![])).unwrap()
        );
        // A stored state from before this format reads, and writes back without the field.
        let rec =
            r#"{"app":"a","source":"tree","dhash":null,"nodes":2,"label":null,"seen":1,"first_ms":5,"last_ms":5}"#;
        let s: StateRec = serde_json::from_str(rec).unwrap();
        assert_eq!(s.a11y, None);
        assert!(!serde_json::to_string(&s).unwrap().contains("a11y"));
    }

    /// NXDB-58.W7: impossible or misplaced counts are refused when applied, so on every replay too (CWE-20).
    #[test]
    fn a11y_records_are_bounded() {
        let mut a = Atlas::new();
        let id = "0".repeat(32);
        let pid = "1".repeat(32);
        for bad in [
            [3, 0, 0, 0],
            [2, 3, 0, 0],
            [2, 0, 0, 3],
            [2, 0, 2, 1],
            [u32::MAX, 0, 0, 0],
        ] {
            assert_eq!(
                a.apply_state(
                    &id,
                    "app",
                    "tree",
                    Sighting {
                        dhash: None,
                        nodes: 2,
                        a11y: Some(bad)
                    },
                    1
                ),
                Err("atlas_state: bad record".into()),
                "{bad:?}"
            );
        }
        // Picture states carry no tree, so no counts.
        assert!(a
            .apply_state(
                &pid,
                "app",
                "pixels",
                Sighting {
                    dhash: Some(7),
                    nodes: 0,
                    a11y: Some([0, 0, 0, 0])
                },
                1
            )
            .is_err());
        assert_eq!(a.stats().states, 0, "a refused record changes nothing");
        a.apply_state(
            &id,
            "app",
            "tree",
            Sighting {
                dhash: None,
                nodes: 2,
                a11y: Some([2, 1, 1, 2]),
            },
            1,
        )
        .unwrap();
        // A record without counts (older writer, unchanged sighting) keeps them; a refused one changes nothing.
        a.apply_state(
            &id,
            "app",
            "tree",
            Sighting {
                dhash: None,
                nodes: 2,
                a11y: None,
            },
            2,
        )
        .unwrap();
        assert!(a
            .apply_state(
                &id,
                "app",
                "tree",
                Sighting {
                    dhash: None,
                    nodes: 2,
                    a11y: Some([3, 0, 0, 0])
                },
                3
            )
            .is_err());
        assert_eq!(a.a11y_stored(&id), Some([2, 1, 1, 2]));
        let r = a.a11y("app").unwrap();
        assert_eq!(
            (r.states, r.states_counted, r.controls, r.unlabeled, r.unreachable),
            (1, 1, 2, 1, 1)
        );
        // An uncounted state is a state, not a counted one; worst lists problems only, worst first, at most 50.
        for i in 0..60u32 {
            let sid = format!("{:032x}", 0x1000 + i);
            let counts = (i % 3 != 0).then_some([10, i % 7, 0, 0]);
            a.apply_state(
                &sid,
                "big",
                "tree",
                Sighting {
                    dhash: None,
                    nodes: 20,
                    a11y: counts,
                },
                1,
            )
            .unwrap();
        }
        let r = a.a11y("big").unwrap();
        assert_eq!((r.states, r.states_counted), (60, 40));
        assert!(
            r.worst.len() <= 50
                && r.worst
                    .windows(2)
                    .all(|w| w[0].counts.unlabeled >= w[1].counts.unlabeled)
        );
        assert!(r.worst.iter().all(|w| w.counts.unlabeled > 0));
        assert_eq!(a.a11y("no app").unwrap_err(), "bad_app");
        // A checkpoint is checked the same way when it is loaded; a valid one round-trips with its counts.
        let ok = Atlas::from_checkpoint(a.checkpoint()).unwrap();
        assert_eq!(ok.a11y("big").unwrap(), r);
        let mut forged = a.checkpoint();
        forged.states.get_mut(&id).unwrap().a11y = Some([2, 3, 0, 0]);
        assert_eq!(
            Atlas::from_checkpoint(forged).err(),
            Some("atlas checkpoint: bad state".into())
        );
        let mut forged = a.checkpoint();
        forged.states.get_mut(&id).unwrap().source = "pixels".into();
        assert!(Atlas::from_checkpoint(forged).is_err());
    }

    #[test]
    fn nxdb99_peer_label_on_own_screen_is_excluded_from_export_labels() {
        let mut local = Atlas::default();
        let s_id = "aa".repeat(16);
        local
            .apply_state(
                &s_id,
                "notepad",
                "tree",
                Sighting {
                    dhash: None,
                    nodes: 1,
                    a11y: None,
                },
                100,
            )
            .unwrap();

        let peer_seg = PeerSegment {
            states: vec![PeerState {
                id: s_id.clone(),
                app: "notepad".into(),
                source: "tree".into(),
                dhash: None,
                nodes: 1,
                label: Some("PeerWord".into()),
            }],
            edges: vec![],
        };
        local.apply_peer(&peer_seg.states, &peer_seg.edges, 200).unwrap();
        assert_eq!(local.info(&s_id, false).unwrap().label.as_deref(), Some("PeerWord"));

        // Even with include_labels = true, the peer-supplied label must NOT be exported under this body's key.
        let exported = local.export_peer(&["notepad".into()], true).unwrap();
        assert_eq!(exported.states.len(), 1);
        assert_eq!(exported.states[0].label, None);

        // Once the person sets their own label on that screen, it IS exported when include_labels = true.
        local.apply_label(&s_id, "MyOwnWord").unwrap();
        let exported2 = local.export_peer(&["notepad".into()], true).unwrap();
        assert_eq!(exported2.states[0].label.as_deref(), Some("MyOwnWord"));
    }
}
