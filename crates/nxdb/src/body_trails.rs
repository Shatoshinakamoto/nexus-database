// =============================================================================
// File: crates/nxdb/src/body_trails.rs
// Purpose: NXDB-58.11 (EMB-11 carried into NXDB, plan section 2.16): associative trails of an embodied body, after
//          Vannevar Bush's Memex (1945). Two kinds of association across everything the agent touches (code
//          symbols, screens, tasks, passages, links, files, skills, sounds):
//          - learned links: items touched in the same working session are linked to the session's last 16 distinct
//            items (nearer ones more strongly: 1 / (1 + distance)); links strengthen on every touch and fade with a
//            14-day half-life. `recall` answers "what else was in play when I last worked on this?";
//          - named trails: an ordered path with a title and a note per step, saved and read back.
//          Same rules, limits and error codes as nexus-embodb `trails.rs`, so both recall the same associates in
//          the same order. What NXDB changes:
//          - every touch, end of session, saved trail and forget is one record of the body's hash-chained journal
//            (history: "what was linked to this last week?"), and the session windows are part of the state, so a
//            session continues across a restart and a replay rebuilds exactly the same links;
//          - strengths are fixed point (Q32, 1.0 = 2^32) and decay uses integer arithmetic (2^(-1/H) in Q62, raised
//            by squaring), so a replay on any machine gives the same bits (f64 `powf` may differ in its last bit
//            between platforms and would make `verify` fail on a body copied between them);
//          - past 1,024 sessions the least recently touched one is dropped (embodb refuses a new one), and past
//            1,000,000 links the weakest (decayed to the time of the touch) are dropped down to 900,000 in one pass;
//          - `forget` also removes the item from every session window (embodb keeps it in memory, so the next
//            touch would link it again).
//          The checkpoint segment is keyed blocks (body_kb.rs): one entry per item (its links and the trails
//          through it), per session and per named trail, so a recall after a reopen reads one block.
//          NXDB-58.11d: the faculty tracks what changed since the last checkpoint ([`Dirty`]: linked pairs, session
//          windows, trails-through lists, named trails), so a writer can write the tail index (`body.tail`, see
//          body.rs): the changed entries as they stand at one journal record, in keyed blocks. A reader puts them
//          over the checkpoint's entries ([`entry_at`]) and replays only the records after that one.
// Inputs:  sessions, item references, titles and notes from an agent or a person (UNTRUSTED), stored as data; a
//          `url:` item is never fetched (no SSRF surface, CWE-918).
// Outputs: associates (item, strength now), named trails, trails through an item.
// Security controls:
//   - Input validation (CWE-20): reference kinds allow-listed (`symbol state task passage url file skill sound`),
//     references and notes printable (no control characters) and <= 1 KiB, titles <= 256 bytes, session and trail
//     names 1..64 of `A-Z a-z 0-9 . _ -`; checked on write and on every replay and checkpoint load.
//   - Bounds (CWE-400, CWE-770): a touch links at most 16 items (bounded work); <= 1,000,000 links, <= 1,024
//     sessions, <= 10,000 trails x 200 steps; recall returns <= 100.
//   - Arithmetic (CWE-190): fixed-point products in u128 (no overflow: both factors < 2^64), sums saturate, ages
//     use saturating subtraction.
//   - Integrity (NIST SI-7): a checkpoint must be self-consistent (every link stored both ways with the same value,
//     counts and the trails-through index equal to what the entries hold), or it is refused. A tail-index entry is
//     shape-checked as strictly as a checkpoint entry before it is used ([`entry_at`]); `verify` proves the whole
//     index equal to a replay.
//   - Bounds of the change tracking (CWE-400): at most [`MAX_DIRTY`] changes are kept; past that the writer keeps
//     none until its next fold and writes no tail index (readers then scan the whole tail, as before).
// Dependencies: serde (pinned).
// =============================================================================

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

/// Allowed reference kinds (as nexus-embodb).
pub const REF_KINDS: &[&str] = &["symbol", "state", "task", "passage", "url", "file", "skill", "sound"];
/// Items of a session each touch links to.
pub const WINDOW: usize = 16;
/// Link half-life (14 days, Unix ms).
pub const HALF_LIFE_MS: i64 = 14 * 86_400_000;
/// Most links (each direction counts, as embodb's rows).
pub const MAX_LINKS: usize = 1_000_000;
/// Links kept when the cap is passed (weakest dropped first).
pub const LINKS_AFTER_DROP: usize = MAX_LINKS / 10 * 9;
/// Most open sessions (the least recently touched is dropped past it).
pub const MAX_SESSIONS: usize = 1024;
/// Most named trails.
pub const MAX_TRAILS: usize = 10_000;
/// Most steps of a named trail.
pub const MAX_STEPS: usize = 200;
/// Longest item reference or note (bytes).
pub const MAX_REF_BYTES: usize = 1024;
/// Longest trail title (bytes).
pub const MAX_TITLE_BYTES: usize = 256;
/// Most associates one recall returns.
pub const MAX_RECALL: usize = 100;
/// Most blocks of a trails checkpoint segment: one entry per item, session, trail and the meta entry, at most.
pub(crate) const MAX_ENTRIES: usize = MAX_LINKS + MAX_SESSIONS + MAX_TRAILS * (MAX_STEPS + 1) + 1;
/// Longest checkpoint key: `i:` + a reference.
pub(crate) const MAX_KEY_BYTES: usize = MAX_REF_BYTES + 2;

/// 1.0 in Q32 (stored strengths).
const ONE_Q32: u64 = 1 << 32;
/// 1.0 in Q62 (decay factors).
const ONE_Q62: u128 = 1 << 62;
/// 2^(-1 / HALF_LIFE_MS) in Q62, rounded (computed with 80-digit decimals).
const R_Q62: u128 = 4_611_686_015_784_714_987;

/// A learned link: strength (Q32) as of `at` (Unix ms). Stored as `[strength, at]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link(pub u64, pub i64);

/// A session's window: the time of its last touch and its last distinct items, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub last: i64,
    pub items: VecDeque<String>,
}

/// One step of a named trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrailStep {
    pub item: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A named trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedTrail {
    pub title: String,
    /// Journal time of the save that wrote it (Unix ms).
    pub created_ms: u64,
    pub steps: Vec<TrailStep>,
}

/// An associated item with its strength now.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Associate {
    pub item: String,
    pub strength: f64,
}

/// Key of the counts entry: `#` sorts before every `i:` / `s:` / `t:` key, so it sits in the first block, next to
/// the block index (a keyed read that needs it reads no other chunk).
pub(crate) const META_KEY: &str = "#";

/// Counts kept in the checkpoint so a keyed read knows whether a waiting touch could pass a cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Meta {
    pub(crate) links: u64,
    pub(crate) sessions: u64,
}

/// One checkpoint entry (keyed blocks): `i:<item>` holds `l` (links) and / or `x` (trails through it, sorted),
/// `s:<session>` holds `s`, `t:<name>` holds `t`, and [`META_KEY`] holds `m`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    #[serde(default)]
    pub(crate) l: Option<BTreeMap<String, Link>>,
    #[serde(default)]
    pub(crate) x: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) s: Option<Session>,
    #[serde(default)]
    pub(crate) t: Option<NamedTrail>,
    #[serde(default)]
    pub(crate) m: Option<Meta>,
}

/// [`Entry`] by reference, for encoding without copying the state.
#[derive(Serialize)]
struct EntryRef<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    l: Option<&'a BTreeMap<String, Link>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x: Option<&'a BTreeSet<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    s: Option<&'a Session>,
    #[serde(skip_serializing_if = "Option::is_none")]
    t: Option<&'a NamedTrail>,
    #[serde(skip_serializing_if = "Option::is_none")]
    m: Option<Meta>,
}

/// NXDB-58.11d: one entry of the tail index (keyed blocks of `body.tail`), the state at the indexed record of what
/// changed since the checkpoint: `i:<item>` holds `l` (the links of the item's changed pairs then; `null` = the
/// link is gone) and / or `x` (the trails through the item then, sorted; empty = none); `s:<session>` holds `s` (its
/// window then) or nothing (no such session then); `t:<name>` holds `t` (the trail then) or nothing; [`META_KEY`]
/// holds `m` (the counts then, always present).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TailEntry {
    #[serde(default)]
    pub(crate) l: Option<BTreeMap<String, Option<Link>>>,
    #[serde(default)]
    pub(crate) x: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) s: Option<Session>,
    #[serde(default)]
    pub(crate) t: Option<NamedTrail>,
    #[serde(default)]
    pub(crate) m: Option<Meta>,
}

/// [`TailEntry`] by reference, for encoding without copying the state.
#[derive(Serialize, Default)]
pub(crate) struct TailEntryRef<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    l: Option<BTreeMap<&'a str, Option<Link>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x: Option<Vec<&'a str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    s: Option<&'a Session>,
    #[serde(skip_serializing_if = "Option::is_none")]
    t: Option<&'a NamedTrail>,
    #[serde(skip_serializing_if = "Option::is_none")]
    m: Option<Meta>,
}

/// NXDB-58.11d: most changes the faculty tracks between two checkpoints (a changed pair, session, trails-through
/// list or named trail counts one). Past this nothing is tracked until the next fold, so no tail index is written
/// (memory and the size of one index write stay bounded, CWE-400).
pub(crate) const MAX_DIRTY: usize = 1 << 15;

/// NXDB-58.11d: what changed since the last checkpoint, for the tail index. Two faculties with the same state are
/// equal whatever their history, so equality ignores it.
#[derive(Debug, Default, Clone)]
pub(crate) struct Dirty {
    /// Changed links, each pair once: the smaller item -> the larger ones.
    pairs: BTreeMap<String, BTreeSet<String>>,
    sessions: BTreeSet<String>,
    /// Items whose list of trails through them changed.
    through: BTreeSet<String>,
    trails: BTreeSet<String>,
    /// Changes held.
    n: usize,
    /// More than [`MAX_DIRTY`] changes: nothing is held until [`Dirty::reset`].
    over: bool,
}

impl PartialEq for Dirty {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Dirty {
    /// Whether one more change may be held (past the cap everything is dropped and `over` set).
    fn room(&mut self) -> bool {
        if self.over {
            return false;
        }
        if self.n >= MAX_DIRTY {
            *self = Dirty {
                over: true,
                ..Dirty::default()
            };
            return false;
        }
        true
    }

    /// The link between `a` and `b` changed (either direction; they are stored both ways with the same value).
    fn pair(&mut self, a: &str, b: &str) {
        let (a, b) = if a < b { (a, b) } else { (b, a) };
        if self.pairs.get(a).is_some_and(|s| s.contains(b)) || !self.room() {
            return;
        }
        match self.pairs.get_mut(a) {
            Some(set) => {
                set.insert(b.to_string());
            }
            None => {
                self.pairs.insert(a.to_string(), BTreeSet::from([b.to_string()]));
            }
        }
        self.n += 1;
    }

    /// Adds `x` to one of the name sets (when it is new and there is room).
    fn one(&mut self, which: fn(&mut Dirty) -> &mut BTreeSet<String>, x: &str) {
        if which(self).contains(x) || !self.room() {
            return;
        }
        which(self).insert(x.to_string());
        self.n += 1;
    }

    fn session(&mut self, name: &str) {
        self.one(|d| &mut d.sessions, name);
    }

    fn through(&mut self, item: &str) {
        self.one(|d| &mut d.through, item);
    }

    fn trail(&mut self, name: &str) {
        self.one(|d| &mut d.trails, name);
    }

    /// Nothing changed (after a fold: the checkpoint now holds the state).
    pub(crate) fn reset(&mut self) {
        *self = Dirty::default();
    }
}

/// The trails faculty.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Trails {
    /// a -> b -> link; every link is stored both ways with the same value.
    pub(crate) links: BTreeMap<String, BTreeMap<String, Link>>,
    link_count: usize,
    pub(crate) sessions: BTreeMap<String, Session>,
    pub(crate) trails: BTreeMap<String, NamedTrail>,
    /// item -> names of the trails through it (derived from `trails`).
    through: BTreeMap<String, BTreeSet<String>>,
    /// NXDB-58.11d: changes since the checkpoint this faculty was decoded from (or the last fold).
    pub(crate) dirty: Dirty,
}

/// Checks a typed reference such as `symbol:src/a.rs:Foo::bar`.
///
/// # Errors
/// `bad_ref`.
pub fn check_ref(r: &str) -> Result<(), String> {
    let (kind, rest) = r.split_once(':').ok_or("bad_ref")?;
    if !REF_KINDS.contains(&kind) || rest.is_empty() || !printable(r, MAX_REF_BYTES) {
        return Err("bad_ref".into());
    }
    Ok(())
}

/// [`check_ref`] for a reference that is about to be recorded: a `url:` item must not carry a secret either.
///
/// SECURITY: an item is written to the journal in clear and shown by recall (CWE-522, CWE-598). Not part of
/// `check_ref`, which also reads stored items: a body that holds such a link from before must still open, and the item
/// must still be found and forgotten.
///
/// # Errors
/// `bad_ref`, `link_secret` (with the parameter's name, never its value).
pub(crate) fn check_new_ref(r: &str) -> Result<(), String> {
    check_ref(r)?;
    match r.strip_prefix("url:").and_then(crate::store::link_secret) {
        None => Ok(()),
        // SECURITY: the name is untrusted text: printable (`check_ref`) and short.
        Some(name) => Err(format!(
            "link_secret: the link carries a secret ({}); nothing was recorded: give it without that part",
            name.chars().take(40).collect::<String>()
        )),
    }
}

/// Checks a session or trail name: 1..64 of `A-Z a-z 0-9 . _ -`.
///
/// # Errors
/// `bad_name`.
pub fn check_name(n: &str) -> Result<(), String> {
    if !n.is_empty() && n.len() <= 64 && n.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        Ok(())
    } else {
        Err("bad_name".into())
    }
}

/// Non-empty, at most `max` bytes, no control characters (as embodb's `printable`).
fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// Checks a whole named trail (title, 1..=200 steps, references and notes).
///
/// # Errors
/// `bad_name`, `bad_ref`, `bad_trail`.
pub fn check_trail(name: &str, title: &str, steps: &[TrailStep]) -> Result<(), String> {
    check_name(name)?;
    if !printable(title, MAX_TITLE_BYTES) || steps.is_empty() || steps.len() > MAX_STEPS {
        return Err("bad_trail".into());
    }
    for s in steps {
        check_ref(&s.item)?;
        if s.note.as_deref().is_some_and(|n| !printable(n, MAX_REF_BYTES)) {
            return Err("bad_trail".into());
        }
    }
    Ok(())
}

/// 2^(-dt / HALF_LIFE_MS) in Q62 for an age `dt` in ms (1.0 for `dt <= 0`, 0 past 64 half-lives). Integer only,
/// so every machine computes the same bits.
fn factor_q62(dt: i64) -> u128 {
    if dt <= 0 {
        return ONE_Q62;
    }
    if dt >= 64 * HALF_LIFE_MS {
        return 0;
    }
    let (mut out, mut base, mut e) = (ONE_Q62, R_Q62, dt as u64);
    while e > 0 {
        if e & 1 == 1 {
            out = (out * base + (1 << 61)) >> 62;
        }
        base = (base * base + (1 << 61)) >> 62;
        e >>= 1;
    }
    out
}

/// Strength `s` (Q32) aged by `dt` ms.
pub(crate) fn decay(s: u64, dt: i64) -> u64 {
    // SECURITY: both factors are below 2^64 and 2^63, so the u128 product cannot overflow (CWE-190).
    ((u128::from(s) * factor_q62(dt) + (1 << 61)) >> 62) as u64
}

/// What a link at distance `dist` (0 = the item touched just before) adds: 1 / (1 + dist), in Q32.
pub(crate) fn add_q32(dist: usize) -> u64 {
    let d = dist as u64 + 1;
    (ONE_Q32 + d / 2) / d
}

/// A link after one more co-touch at `at`: the old strength aged to `at`, plus `add`.
pub(crate) fn bump(old: Option<Link>, add: u64, at: i64) -> Link {
    let s = old.map_or(0, |Link(s, t)| decay(s, at.saturating_sub(t)));
    Link(s.saturating_add(add), at)
}

/// Puts `item` last in a session window (touched at `at`) and returns the items it links to, nearest first.
pub(crate) fn window_push(s: &mut Session, item: &str, at: i64) -> Vec<String> {
    s.items.retain(|x| x != item);
    let others: Vec<String> = s.items.iter().rev().cloned().collect();
    s.items.push_back(item.to_string());
    while s.items.len() > WINDOW {
        s.items.pop_front();
    }
    s.last = at;
    others
}

/// Recall order of `links` as of `now`: strongest first, then by item; at most `limit` (<= 100), of kind `kind`.
///
/// # Errors
/// `bad_ref` for an unknown kind.
pub(crate) fn rank(
    links: &BTreeMap<String, Link>,
    kind: Option<&str>,
    limit: usize,
    now: i64,
) -> Result<Vec<Associate>, String> {
    if kind.is_some_and(|k| !REF_KINDS.contains(&k)) {
        return Err("bad_ref".into());
    }
    let mut v: Vec<(u64, &String)> = links
        .iter()
        .filter(|(b, _)| kind.is_none_or(|k| b.strip_prefix(k).is_some_and(|r| r.starts_with(':'))))
        .map(|(b, &Link(s, t))| (decay(s, now.saturating_sub(t)), b))
        .collect();
    v.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
    v.truncate(limit.min(MAX_RECALL));
    Ok(v.into_iter()
        .map(|(s, b)| Associate {
            item: b.clone(),
            strength: s as f64 / ONE_Q32 as f64,
        })
        .collect())
}

/// Checks a checkpoint entry's links for item `a` (shape only: each a valid reference other than `a`).
pub(crate) fn check_links(a: &str, l: &BTreeMap<String, Link>) -> Result<(), String> {
    if l.is_empty() || l.iter().any(|(b, _)| b == a || check_ref(b).is_err()) {
        return Err("trails checkpoint malformed".into());
    }
    Ok(())
}

/// The links (`l`) and trails-through names (`x`, sorted) of checkpoint entry `i:<item>`, shape-checked.
///
/// # Errors
/// `trails checkpoint malformed`.
pub(crate) fn item_entry(item: &str, e: Entry) -> Result<ItemEntry, String> {
    let bad = || "trails checkpoint malformed".to_string();
    let Entry {
        l,
        x,
        s: None,
        t: None,
        m: None,
    } = e
    else {
        return Err(bad());
    };
    if l.is_none() && x.is_none() {
        return Err(bad());
    }
    check_ref(item).map_err(|_| bad())?;
    if let Some(l) = &l {
        check_links(item, l)?;
    }
    if let Some(x) = &x {
        if x.is_empty() || x.windows(2).any(|w| w[0] >= w[1]) || x.iter().any(|n| check_name(n).is_err()) {
            return Err(bad());
        }
    }
    Ok((l, x))
}

/// Links and trails-through names of one item entry.
pub(crate) type ItemEntry = (Option<BTreeMap<String, Link>>, Option<Vec<String>>);

/// The window of checkpoint entry `s:<name>`, shape-checked (1..=16 distinct valid references).
///
/// # Errors
/// `trails checkpoint malformed`.
pub(crate) fn session_entry(name: &str, e: Entry) -> Result<Session, String> {
    let bad = || "trails checkpoint malformed".to_string();
    let Entry {
        s: Some(s),
        l: None,
        x: None,
        t: None,
        m: None,
    } = e
    else {
        return Err(bad());
    };
    check_name(name).map_err(|_| bad())?;
    let distinct: BTreeSet<&String> = s.items.iter().collect();
    if s.items.is_empty()
        || s.items.len() > WINDOW
        || distinct.len() != s.items.len()
        || s.items.iter().any(|i| check_ref(i).is_err())
    {
        return Err(bad());
    }
    Ok(s)
}

/// The named trail of checkpoint entry `t:<name>`, checked as a save checks it.
///
/// # Errors
/// `trails checkpoint malformed`.
pub(crate) fn trail_entry(name: &str, e: Entry) -> Result<NamedTrail, String> {
    let bad = || "trails checkpoint malformed".to_string();
    let Entry {
        t: Some(tr),
        l: None,
        x: None,
        s: None,
        m: None,
    } = e
    else {
        return Err(bad());
    };
    check_trail(name, &tr.title, &tr.steps).map_err(|_| bad())?;
    Ok(tr)
}

/// The counts of checkpoint entry [`META_KEY`].
///
/// # Errors
/// `trails checkpoint malformed`.
pub(crate) fn meta_entry(e: Entry) -> Result<Meta, String> {
    match e {
        Entry {
            m: Some(m),
            l: None,
            x: None,
            s: None,
            t: None,
        } if m.links <= MAX_LINKS as u64 && m.sessions <= MAX_SESSIONS as u64 => Ok(m),
        _ => Err("trails checkpoint malformed".into()),
    }
}

/// Message of a tail-index entry that breaks the entry rules: the reader then stops using the index and reads the
/// journal records it skipped instead (NXDB-58.11d).
pub(crate) const TAIL_MALFORMED: &str = "trails tail index malformed";

/// NXDB-58.11d: checkpoint entry `key` as it stood at the tail index's record: the index's entry (`tail`) over the
/// checkpoint's (`base`, read only when the index entry does not replace it whole). `Ok(None)` = no such entry then.
/// An item's index links replace or remove single links of its checkpoint links; its index trails-through list
/// replaces the checkpoint's; a session, trail or counts entry replaces the checkpoint's.
///
/// # Errors
/// [`TAIL_MALFORMED`] for an index entry that breaks the entry rules; `base`'s errors (the checkpoint's) as they
/// are.
///
/// # Security
/// The index entry is shape-checked as strictly as a checkpoint entry (references, names, windows, trails, caps)
/// before it is used, so the merged entry passes the checks a checkpoint entry passes (CWE-20). Its bytes were
/// checked against SHA-256 hashes under the index header's hash (NIST SI-7); `verify` proves the whole index equal
/// to a replay of the journal.
pub(crate) fn entry_at(
    key: &str,
    tail: Option<TailEntry>,
    base: impl FnOnce() -> Result<Option<Entry>, String>,
) -> Result<Option<Entry>, String> {
    let Some(TailEntry { l, x, s, t, m }) = tail else {
        return base();
    };
    let bad = || TAIL_MALFORMED.to_string();
    match key.split_once(':') {
        None if key == META_KEY => {
            if l.is_some() || x.is_some() || s.is_some() || t.is_some() {
                return Err(bad());
            }
            let m = meta_entry(Entry { m, ..Entry::default() }).map_err(|_| bad())?;
            Ok(Some(Entry {
                m: Some(m),
                ..Entry::default()
            }))
        }
        Some(("s", name)) => {
            if l.is_some() || x.is_some() || t.is_some() || m.is_some() {
                return Err(bad());
            }
            check_name(name).map_err(|_| bad())?;
            let Some(s) = s else {
                return Ok(None);
            };
            let s = session_entry(
                name,
                Entry {
                    s: Some(s),
                    ..Entry::default()
                },
            )
            .map_err(|_| bad())?;
            Ok(Some(Entry {
                s: Some(s),
                ..Entry::default()
            }))
        }
        Some(("t", name)) => {
            if l.is_some() || x.is_some() || s.is_some() || m.is_some() {
                return Err(bad());
            }
            check_name(name).map_err(|_| bad())?;
            let Some(t) = t else {
                return Ok(None);
            };
            let t = trail_entry(
                name,
                Entry {
                    t: Some(t),
                    ..Entry::default()
                },
            )
            .map_err(|_| bad())?;
            Ok(Some(Entry {
                t: Some(t),
                ..Entry::default()
            }))
        }
        Some(("i", item)) => {
            if s.is_some() || t.is_some() || m.is_some() || (l.is_none() && x.is_none()) {
                return Err(bad());
            }
            check_ref(item).map_err(|_| bad())?;
            if l.as_ref()
                .is_some_and(|l| l.is_empty() || l.keys().any(|b| b == item || check_ref(b).is_err()))
            {
                return Err(bad());
            }
            if x.as_ref()
                .is_some_and(|x| x.windows(2).any(|w| w[0] >= w[1]) || x.iter().any(|n| check_name(n).is_err()))
            {
                return Err(bad());
            }
            let (mut links, base_x) = match base()? {
                Some(e) => {
                    let (bl, bx) = item_entry(item, e)?;
                    (bl.unwrap_or_default(), bx)
                }
                None => (BTreeMap::new(), None),
            };
            for (b, v) in l.into_iter().flatten() {
                match v {
                    Some(v) => {
                        links.insert(b, v);
                    }
                    None => {
                        links.remove(&b);
                    }
                }
            }
            let x = match x {
                Some(x) => (!x.is_empty()).then_some(x),
                None => base_x,
            };
            let l = (!links.is_empty()).then_some(links);
            if l.is_none() && x.is_none() {
                return Ok(None);
            }
            Ok(Some(Entry {
                l,
                x,
                ..Entry::default()
            }))
        }
        _ => Err(bad()),
    }
}

/// A journal-tail operation as the keyed replay sees it (`t` = the record time of a save).
pub(crate) enum TailStep<'a> {
    Touch {
        session: &'a str,
        item: &'a str,
        at: i64,
    },
    End {
        session: &'a str,
    },
    Forget {
        item: &'a str,
    },
    Save {
        name: &'a str,
        title: &'a str,
        steps: &'a [TrailStep],
        t: u64,
    },
}

/// NXDB-58.11 keyed read: the named trails through `item` (name, title; by name) after the journal-tail `steps`,
/// from the names its checkpoint entry lists (`names`); the title of a trail no waiting save replaced is read
/// through `title` (its checkpoint entry, which must hold `item`). Same rules as [`Trails::apply_save`] and
/// [`Trails::apply_forget`]: a save lists or unlists the trail, a forget of `item` itself removes every one (a
/// forget of another item never empties a trail that still holds `item`).
///
/// # Errors
/// A step that breaks a faculty rule, or a checkpoint entry that does not check.
pub(crate) fn replay_item_through(
    item: &str,
    names: Vec<String>,
    steps: &[TailStep<'_>],
    mut title: impl FnMut(&str) -> Result<NamedTrail, String>,
) -> Result<Vec<(String, String)>, String> {
    let mut m: BTreeMap<String, Option<String>> = names.into_iter().map(|n| (n, None)).collect();
    for s in steps {
        match *s {
            TailStep::Save {
                name, title, steps: st, ..
            } => {
                check_trail(name, title, st)?;
                if st.iter().any(|x| x.item == item) {
                    m.insert(name.to_string(), Some(title.to_string()));
                } else {
                    m.remove(name);
                }
            }
            TailStep::Forget { item: z } => {
                check_ref(z)?;
                if z == item {
                    m.clear();
                }
            }
            TailStep::Touch { .. } | TailStep::End { .. } => {}
        }
    }
    let mut out = Vec::with_capacity(m.len());
    for (n, t) in m {
        let t = match t {
            Some(t) => t,
            None => {
                let tr = title(&n)?;
                // SECURITY: the item's entry must name trails that hold it (no forged index, CWE-345).
                if !tr.steps.iter().any(|x| x.item == item) {
                    return Err("trails checkpoint malformed".into());
                }
                tr.title
            }
        };
        out.push((n, t));
    }
    Ok(out)
}

/// NXDB-58.11 keyed read: named trail `name` after the journal-tail `steps`, from its checkpoint entry (`ckpt`):
/// the last waiting save of it replaces it (created at that record's time), forgets remove their item's steps and
/// a trail left empty is gone.
///
/// # Errors
/// A step that breaks a faculty rule.
pub(crate) fn replay_trail(
    name: &str,
    ckpt: Option<NamedTrail>,
    steps: &[TailStep<'_>],
) -> Result<Option<NamedTrail>, String> {
    let mut cur = ckpt;
    for s in steps {
        match *s {
            TailStep::Save {
                name: n,
                title,
                steps: st,
                t,
            } => {
                check_trail(n, title, st)?;
                if n == name {
                    cur = Some(NamedTrail {
                        title: title.to_string(),
                        created_ms: t,
                        steps: st.to_vec(),
                    });
                }
            }
            TailStep::Forget { item: z } => {
                check_ref(z)?;
                if let Some(tr) = cur.as_mut() {
                    tr.steps.retain(|x| x.item != z);
                    if tr.steps.is_empty() {
                        cur = None;
                    }
                }
            }
            TailStep::Touch { .. } | TailStep::End { .. } => {}
        }
    }
    Ok(cur)
}

/// NXDB-58.11 keyed read: the links of ONE `item` after the journal-tail operations `steps`, from its checkpoint
/// links, the checkpoint counts and the checkpoint windows of the sessions the steps touch or end (`session`), with
/// the same arithmetic as [`Trails::apply_touch`], so the answer equals a full decode. `Ok(None)` when a session or
/// link cap could be passed on the way (what a full replay drops then depends on every link: decode instead).
///
/// # Errors
/// A step that breaks a faculty rule, or a session entry that does not check.
pub(crate) fn replay_item_links(
    item: &str,
    mut links: BTreeMap<String, Link>,
    meta: Meta,
    steps: &[TailStep<'_>],
    mut session: impl FnMut(&str) -> Result<Option<Session>, String>,
) -> Result<Option<BTreeMap<String, Link>>, String> {
    // Every window a step names is read first: a forget changes the windows that later touches see.
    let mut read: BTreeMap<&str, Option<Session>> = BTreeMap::new();
    for s in steps {
        if let TailStep::Touch { session: n, .. } | TailStep::End { session: n } = *s {
            check_name(n)?;
            if !read.contains_key(n) {
                read.insert(n, session(n)?);
            }
        }
    }
    // The windows borrow their items from the read entries and the steps: a replay copies only the names of the
    // links it changes (a tail of touches costs no string copies per window item).
    let mut win: BTreeMap<&str, Option<VecDeque<&str>>> = read
        .iter()
        .map(|(n, s)| (*n, s.as_ref().map(|s| s.items.iter().map(String::as_str).collect())))
        .collect();
    // Upper bounds of the counts (a forget of a session never read only lowers the real ones).
    let (mut n_links, mut n_sessions) = (meta.links, meta.sessions);
    for s in steps {
        match *s {
            TailStep::Touch {
                session: n,
                item: y,
                at,
            } => {
                check_ref(y)?;
                let Some(w) = win.get_mut(n) else {
                    return Ok(None);
                };
                if w.is_none() {
                    if n_sessions >= MAX_SESSIONS as u64 {
                        return Ok(None);
                    }
                    n_sessions += 1;
                }
                // Same steps as `window_push`: drop `y`, link it to the rest (nearest first), put it last.
                let w = w.get_or_insert_with(VecDeque::new);
                w.retain(|x| *x != y);
                n_links += 2 * w.len() as u64;
                if n_links > MAX_LINKS as u64 {
                    return Ok(None);
                }
                if y == item {
                    for (dist, o) in w.iter().rev().enumerate() {
                        let l = bump(links.get(*o).copied(), add_q32(dist), at);
                        links.insert((*o).to_string(), l);
                    }
                } else if let Some(dist) = w.iter().rev().position(|o| *o == item) {
                    let l = bump(links.get(y).copied(), add_q32(dist), at);
                    links.insert(y.to_string(), l);
                }
                w.push_back(y);
                while w.len() > WINDOW {
                    w.pop_front();
                }
            }
            TailStep::End { session: n } => {
                if win.get_mut(n).and_then(Option::take).is_some() {
                    n_sessions = n_sessions.saturating_sub(1);
                }
            }
            TailStep::Forget { item: z } => {
                check_ref(z)?;
                if z == item {
                    links.clear();
                } else {
                    links.remove(z);
                }
                for w in win.values_mut() {
                    if let Some(s) = w {
                        s.retain(|x| *x != z);
                        if s.is_empty() {
                            *w = None;
                            n_sessions = n_sessions.saturating_sub(1);
                        }
                    }
                }
            }
            TailStep::Save { .. } => {}
        }
    }
    Ok(Some(links))
}

impl Trails {
    /// Links (each direction counts).
    pub fn links(&self) -> usize {
        self.link_count
    }

    /// Open sessions.
    pub fn sessions(&self) -> usize {
        self.sessions.len()
    }

    /// Named trails.
    pub fn trails(&self) -> usize {
        self.trails.len()
    }

    /// Whether working session `name` is open.
    pub fn has_session(&self, name: &str) -> bool {
        self.sessions.contains_key(name)
    }

    /// Whether `item` is anywhere: linked, a step of a trail, or in a session window.
    pub fn holds(&self, item: &str) -> bool {
        self.links.contains_key(item)
            || self.through.contains_key(item)
            || self.sessions.values().any(|s| s.items.iter().any(|x| x == item))
    }

    /// Links of `item` (each direction counts, as [`Trails::links`]).
    pub fn links_of(&self, item: &str) -> usize {
        self.links.get(item).map_or(0, |m| m.len() * 2)
    }

    /// Strongest associates of `item` as of `now` (Unix ms), optionally of one kind, at most `limit` (<= 100).
    ///
    /// # Errors
    /// `bad_ref`.
    pub fn recall_at(&self, item: &str, kind: Option<&str>, limit: usize, now: i64) -> Result<Vec<Associate>, String> {
        check_ref(item)?;
        match self.links.get(item) {
            Some(l) => rank(l, kind, limit, now),
            None => rank(&BTreeMap::new(), kind, limit, now),
        }
    }

    /// A named trail.
    ///
    /// # Errors
    /// `bad_name`, `unknown_trail`.
    pub fn trail(&self, name: &str) -> Result<&NamedTrail, String> {
        check_name(name)?;
        self.trails.get(name).ok_or_else(|| "unknown_trail".to_string())
    }

    /// Named trails through `item`: (name, title), by name.
    ///
    /// # Errors
    /// `bad_ref`.
    pub fn trails_through(&self, item: &str) -> Result<Vec<(String, String)>, String> {
        check_ref(item)?;
        Ok(self
            .through
            .get(item)
            .into_iter()
            .flatten()
            .filter_map(|n| self.trails.get(n).map(|t| (n.clone(), t.title.clone())))
            .collect())
    }

    /// Applies one touch (write and replay): links `item` to the session's window, then drops the weakest links
    /// if the cap is passed.
    pub(crate) fn apply_touch(&mut self, session: &str, item: &str, at: i64) -> Result<(), String> {
        check_name(session)?;
        check_ref(item)?;
        if !self.sessions.contains_key(session) && self.sessions.len() >= MAX_SESSIONS {
            // The least recently touched session goes (ties by name), so a body never stops taking touches.
            if let Some(old) = self
                .sessions
                .iter()
                .min_by(|a, b| a.1.last.cmp(&b.1.last).then_with(|| a.0.cmp(b.0)))
                .map(|(k, _)| k.clone())
            {
                self.sessions.remove(&old);
                self.dirty.session(&old);
            }
        }
        let others = window_push(self.sessions.entry(session.to_string()).or_default(), item, at);
        self.dirty.session(session);
        for (dist, other) in others.iter().enumerate() {
            let add = add_q32(dist);
            self.dirty.pair(item, other);
            for (a, b) in [(item, other.as_str()), (other.as_str(), item)] {
                let m = self.links.entry(a.to_string()).or_default();
                let old = m.get(b).copied();
                if old.is_none() {
                    self.link_count += 1;
                }
                m.insert(b.to_string(), bump(old, add, at));
            }
        }
        if self.link_count > MAX_LINKS {
            self.drop_weakest(at);
        }
        Ok(())
    }

    /// Drops the weakest links (both directions, strength aged to `now`, ties by the item pair) down to
    /// [`LINKS_AFTER_DROP`].
    fn drop_weakest(&mut self, now: i64) {
        let mut pairs: Vec<(u64, String, String)> = Vec::with_capacity(self.link_count / 2);
        for (a, m) in &self.links {
            for (b, &Link(s, t)) in m.range::<String, _>((std::ops::Bound::Excluded(a), std::ops::Bound::Unbounded)) {
                pairs.push((decay(s, now.saturating_sub(t)), a.clone(), b.clone()));
            }
        }
        pairs.sort();
        for (_, a, b) in pairs {
            if self.link_count <= LINKS_AFTER_DROP {
                break;
            }
            self.remove_pair(&a, &b);
        }
    }

    /// Removes the link between `a` and `b` (both directions).
    fn remove_pair(&mut self, a: &str, b: &str) {
        self.dirty.pair(a, b);
        for (x, y) in [(a, b), (b, a)] {
            if let Some(m) = self.links.get_mut(x) {
                if m.remove(y).is_some() {
                    self.link_count -= 1;
                }
                if m.is_empty() {
                    self.links.remove(x);
                }
            }
        }
    }

    /// Ends a session (forgets its window; links stay). An unknown session is nothing to do.
    pub(crate) fn apply_end(&mut self, session: &str) -> Result<(), String> {
        check_name(session)?;
        if self.sessions.remove(session).is_some() {
            self.dirty.session(session);
        }
        Ok(())
    }

    /// Checks that a trail could be saved (the checks `apply_save` makes).
    pub(crate) fn check_save(&self, name: &str, title: &str, steps: &[TrailStep]) -> Result<(), String> {
        check_trail(name, title, steps)?;
        if !self.trails.contains_key(name) && self.trails.len() >= MAX_TRAILS {
            return Err("too_many_trails".into());
        }
        Ok(())
    }

    /// Saves (or replaces) a named trail written at journal time `t`.
    pub(crate) fn apply_save(&mut self, name: &str, title: &str, steps: &[TrailStep], t: u64) -> Result<(), String> {
        self.check_save(name, title, steps)?;
        self.unindex(name);
        self.dirty.trail(name);
        let tr = NamedTrail {
            title: title.to_string(),
            created_ms: t,
            steps: steps.to_vec(),
        };
        for s in &tr.steps {
            self.through.entry(s.item.clone()).or_default().insert(name.to_string());
            self.dirty.through(&s.item);
        }
        self.trails.insert(name.to_string(), tr);
        Ok(())
    }

    /// Takes trail `name` out of the trails-through index.
    fn unindex(&mut self, name: &str) {
        if let Some(old) = self.trails.get(name) {
            for s in &old.steps {
                self.dirty.through(&s.item);
                if let Some(set) = self.through.get_mut(&s.item) {
                    set.remove(name);
                    if set.is_empty() {
                        self.through.remove(&s.item);
                    }
                }
            }
        }
    }

    /// Forgets `item` everywhere: its links (both directions), its steps in named trails (a trail left empty is
    /// removed) and its place in every session window. Returns the links removed (each direction counts).
    pub(crate) fn apply_forget(&mut self, item: &str) -> Result<usize, String> {
        check_ref(item)?;
        let before = self.link_count;
        let others: Vec<String> = self
            .links
            .get(item)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        for b in others {
            self.remove_pair(item, &b);
        }
        if let Some(names) = self.through.remove(item) {
            self.dirty.through(item);
            for name in names {
                self.dirty.trail(&name);
                if let Some(tr) = self.trails.get_mut(&name) {
                    tr.steps.retain(|s| s.item != item);
                    if tr.steps.is_empty() {
                        self.trails.remove(&name);
                    }
                }
            }
        }
        for (n, s) in self.sessions.iter_mut() {
            let before = s.items.len();
            s.items.retain(|x| x != item);
            if s.items.len() != before {
                self.dirty.session(n);
            }
        }
        self.sessions.retain(|_, s| !s.items.is_empty());
        Ok(before - self.link_count)
    }

    /// The checkpoint entries (keyed blocks; sorted, so equal states give equal bytes).
    ///
    /// # Errors
    /// Sizes past the keyed-block index fields.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, String> {
        let mut m: BTreeMap<String, EntryRef<'_>> = BTreeMap::new();
        let empty = || EntryRef {
            l: None,
            x: None,
            s: None,
            t: None,
            m: None,
        };
        for (a, l) in &self.links {
            m.entry(format!("i:{a}")).or_insert_with(empty).l = Some(l);
        }
        for (a, x) in &self.through {
            m.entry(format!("i:{a}")).or_insert_with(empty).x = Some(x);
        }
        for (n, s) in &self.sessions {
            m.entry(format!("s:{n}")).or_insert_with(empty).s = Some(s);
        }
        for (n, t) in &self.trails {
            m.entry(format!("t:{n}")).or_insert_with(empty).t = Some(t);
        }
        m.insert(
            META_KEY.into(),
            EntryRef {
                m: Some(Meta {
                    links: self.link_count as u64,
                    sessions: self.sessions.len() as u64,
                }),
                ..empty()
            },
        );
        // The counts sit in a block of their own: a keyed recall after a waiting touch reads them every time.
        crate::body_kb::encode_paged(&m, &|k| k == META_KEY)
    }

    /// NXDB-58.11d: the tail index of this state (keyed blocks of [`TailEntry`]): every entry that changed since the
    /// checkpoint the faculty was decoded from (or the last fold), as it stands now, plus the counts. Sorted maps,
    /// so equal states and changes give equal bytes (`verify` compares them). `None` when more than [`MAX_DIRTY`]
    /// changes were made (no index is written then).
    ///
    /// # Errors
    /// Sizes past the keyed-block index fields.
    #[cfg(test)]
    pub(crate) fn tail_index(&self) -> Result<Option<Vec<u8>>, String> {
        match self.tail_entries() {
            // The counts sit in a block of their own, as in the checkpoint (a recall after a waiting touch reads them).
            Some(m) => crate::body_kb::encode_paged(&m, &|k| k == META_KEY).map(Some),
            None => Ok(None),
        }
    }

    /// NXDB-58.5e: every change since the checkpoint is tracked (not past [`MAX_DIRTY`]), so a tail index can cover
    /// the faculty.
    pub(crate) fn tracks_changes(&self) -> bool {
        !self.dirty.over
    }

    /// The entries of [`Trails::tail_index`] (NXDB-58.5e: the body puts them in one index with the other keyed
    /// faculties' changes); `None` past [`MAX_DIRTY`] changes.
    pub(crate) fn tail_entries(&self) -> Option<BTreeMap<String, TailEntryRef<'_>>> {
        let d = &self.dirty;
        if d.over {
            return None;
        }
        // The changed links, per item (both directions of each changed pair; `None` = gone), then one entry per item.
        // A link is stored both ways with the same value, so each pair is looked up once, from its smaller item.
        let mut per: BTreeMap<&str, BTreeMap<&str, Option<Link>>> = BTreeMap::new();
        let mut back: Vec<(&str, &str, Option<Link>)> = Vec::new();
        for (a, bs) in &d.pairs {
            let la = self.links.get(a);
            let pa: BTreeMap<&str, Option<Link>> = bs
                .iter()
                .map(|b| (b.as_str(), la.and_then(|m| m.get(b)).copied()))
                .collect();
            back.extend(pa.iter().map(|(b, v)| (*b, a.as_str(), *v)));
            per.insert(a.as_str(), pa);
        }
        back.sort_unstable_by(|x, y| x.0.cmp(y.0));
        for g in back.chunk_by(|x, y| x.0 == y.0) {
            per.entry(g[0].0)
                .or_default()
                .extend(g.iter().map(|(_, a, v)| (*a, *v)));
        }
        let mut m: BTreeMap<String, TailEntryRef<'_>> = BTreeMap::new();
        for (a, l) in per {
            m.entry(format!("i:{a}")).or_default().l = Some(l);
        }
        for a in &d.through {
            m.entry(format!("i:{a}")).or_default().x = Some(
                self.through
                    .get(a)
                    .map(|x| x.iter().map(String::as_str).collect())
                    .unwrap_or_default(),
            );
        }
        for n in &d.sessions {
            m.entry(format!("s:{n}")).or_default().s = self.sessions.get(n);
        }
        for n in &d.trails {
            m.entry(format!("t:{n}")).or_default().t = self.trails.get(n);
        }
        m.insert(
            META_KEY.into(),
            TailEntryRef {
                m: Some(Meta {
                    links: self.link_count as u64,
                    sessions: self.sessions.len() as u64,
                }),
                ..TailEntryRef::default()
            },
        );
        Some(m)
    }

    /// Rebuilds the faculty from checkpoint entries, checking every entry, the caps, that every link is stored
    /// both ways with the same value, and that the counts and the trails-through index equal what the entries hold.
    pub(crate) fn from_entries(e: BTreeMap<String, Entry>) -> Result<Self, String> {
        let bad = || "trails checkpoint malformed".to_string();
        let mut t = Trails::default();
        let mut meta = None;
        let mut through: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (k, v) in e {
            match k.split_once(':') {
                None if k == META_KEY => meta = Some(meta_entry(v)?),
                Some(("i", item)) => {
                    let (l, x) = item_entry(item, v)?;
                    if let Some(l) = l {
                        t.link_count += l.len();
                        t.links.insert(item.to_string(), l);
                    }
                    if let Some(x) = x {
                        through.insert(item.to_string(), x.into_iter().collect());
                    }
                }
                Some(("s", name)) => {
                    let w = session_entry(name, v)?;
                    t.sessions.insert(name.to_string(), w);
                }
                Some(("t", name)) => {
                    let tr = trail_entry(name, v)?;
                    t.trails.insert(name.to_string(), tr);
                }
                _ => return Err(bad()),
            }
        }
        let meta = meta.ok_or_else(bad)?;
        if t.link_count > MAX_LINKS || t.sessions.len() > MAX_SESSIONS || t.trails.len() > MAX_TRAILS {
            return Err(bad());
        }
        if meta.links != t.link_count as u64 || meta.sessions != t.sessions.len() as u64 {
            return Err(bad());
        }
        for (a, m) in &t.links {
            for (b, l) in m {
                if t.links.get(b).and_then(|r| r.get(a)) != Some(l) {
                    return Err(bad());
                }
            }
        }
        for (name, tr) in &t.trails {
            for s in &tr.steps {
                t.through.entry(s.item.clone()).or_default().insert(name.clone());
            }
        }
        if t.through != through {
            return Err(bad());
        }
        Ok(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_point_decay_matches_the_half_life() {
        assert_eq!(decay(ONE_Q32, 0), ONE_Q32);
        assert_eq!(decay(ONE_Q32, -5), ONE_Q32);
        let half = decay(ONE_Q32, HALF_LIFE_MS);
        assert!((half as i64 - (ONE_Q32 / 2) as i64).abs() <= 2, "{half}");
        let quarter = decay(ONE_Q32, 2 * HALF_LIFE_MS);
        assert!((quarter as i64 - (ONE_Q32 / 4) as i64).abs() <= 2, "{quarter}");
        for dt in [1i64, 1_000, 86_400_000, 30 * 86_400_000, 500 * 86_400_000] {
            let want = 0.5f64.powf(dt as f64 / HALF_LIFE_MS as f64);
            let got = decay(ONE_Q32 * 1000, dt) as f64 / (ONE_Q32 * 1000) as f64;
            assert!((got - want).abs() < 1e-9, "{dt}: {got} vs {want}");
        }
        assert_eq!(decay(u64::MAX, 0), u64::MAX);
        assert_eq!(decay(ONE_Q32, 64 * HALF_LIFE_MS), 0);
        assert_eq!(decay(ONE_Q32, i64::MAX), 0);
        assert_eq!(add_q32(0), ONE_Q32);
        assert_eq!(add_q32(1), ONE_Q32 / 2);
        assert_eq!(add_q32(2), (ONE_Q32 + 1) / 3);
        assert_eq!(bump(Some(Link(u64::MAX, 0)), ONE_Q32, 0).0, u64::MAX, "saturates");
    }

    #[test]
    fn checks_and_caps() {
        let mut t = Trails::default();
        for bad in ["nokind", "exe:rm -rf", "url:", "file:a\nb", ""] {
            assert_eq!(t.apply_touch("work", bad, 0).unwrap_err(), "bad_ref", "{bad}");
            assert_eq!(check_new_ref(bad).unwrap_err(), "bad_ref", "{bad}");
        }
        // A link that lets its holder in is refused when it is new, and still read when a body already holds it.
        let old = "url:https://e.org/p?access_token=HUSH-7";
        let e = check_new_ref(old).unwrap_err();
        assert!(
            e.starts_with("link_secret: ") && e.contains("access_token") && !e.contains("HUSH"),
            "{e}"
        );
        assert_eq!(check_ref(old), Ok(()));
        assert_eq!(check_new_ref("url:https://e.org/p?id=7"), Ok(()));
        assert_eq!(check_new_ref("file:notes?token=x"), Ok(()));
        assert_eq!(t.apply_touch("a b", "file:x", 0).unwrap_err(), "bad_name");
        assert_eq!(t.apply_touch(&"s".repeat(65), "file:x", 0).unwrap_err(), "bad_name");
        let long = format!("file:{}", "a".repeat(MAX_REF_BYTES));
        assert_eq!(t.apply_touch("w", &long, 0).unwrap_err(), "bad_ref");
        let step = |i: &str| TrailStep {
            item: i.into(),
            note: None,
        };
        assert_eq!(t.check_save("n", "t", &[]).unwrap_err(), "bad_trail");
        assert_eq!(t.check_save("n", "", &[step("file:a")]).unwrap_err(), "bad_trail");
        assert_eq!(
            t.check_save(
                "n",
                "t",
                &[TrailStep {
                    item: "file:a".into(),
                    note: Some(String::new())
                }]
            )
            .unwrap_err(),
            "bad_trail"
        );
        assert_eq!(
            t.check_save("n", "t", &vec![step("file:a"); MAX_STEPS + 1])
                .unwrap_err(),
            "bad_trail"
        );
        // Session cap: the least recently touched session goes.
        for i in 0..=MAX_SESSIONS as i64 {
            t.apply_touch(&format!("s{i}"), "file:x", i).unwrap();
        }
        assert_eq!(t.sessions(), MAX_SESSIONS);
        assert!(!t.sessions.contains_key("s0") && t.sessions.contains_key("s1"));
    }

    #[test]
    fn link_cap_drops_the_weakest_pairs() {
        let mut t = Trails::default();
        // Two new items per step, 1/1000 of a half-life apart, in 1,000 sessions: the run spans ~17 half-lives, so
        // age outweighs the 1/(1+distance) spread and the oldest pairs are the weakest when the cap is passed.
        // A touch never leaves more than MAX_LINKS behind, so the drop shows as the count going down.
        let mut i = 0i64;
        loop {
            let before = t.links();
            let s = format!("p{}", i % 1000);
            t.apply_touch(&s, &format!("file:a{i}"), i * (HALF_LIFE_MS / 1000))
                .unwrap();
            t.apply_touch(&s, &format!("file:b{i}"), i * (HALF_LIFE_MS / 1000))
                .unwrap();
            i += 1;
            assert!(t.links() <= MAX_LINKS);
            if t.links() < before {
                break;
            }
        }
        assert!(t.links() <= LINKS_AFTER_DROP + 2 * WINDOW, "{}", t.links());
        // Symmetric after the drop, and the newest pair survived.
        for (a, m) in &t.links {
            for (b, l) in m {
                assert_eq!(t.links[b].get(a), Some(l));
            }
        }
        let last = i - 1;
        let linked = |a: &str, b: &str| t.links.get(a).is_some_and(|m| m.contains_key(b));
        assert!(
            linked(&format!("file:a{last}"), &format!("file:b{last}")),
            "the newest pair stayed"
        );
        assert!(
            !linked("file:a0", "file:b0") && !linked("file:b0", "file:a0"),
            "the oldest pair went"
        );
        // The checkpoint round-trips.
        let b = t.encode().unwrap();
        let e = crate::body_kb::decode_all::<Entry>(&b, MAX_ENTRIES, MAX_KEY_BYTES).unwrap();
        assert_eq!(Trails::from_entries(e).unwrap(), t);
    }

    #[test]
    fn checkpoint_entries_are_checked() {
        let mut t = Trails::default();
        t.apply_touch("w", "file:a", 1).unwrap();
        t.apply_touch("w", "file:b", 2).unwrap();
        t.apply_save(
            "n",
            "title",
            &[TrailStep {
                item: "file:a".into(),
                note: Some("why".into()),
            }],
            3,
        )
        .unwrap();
        let enc = |m: &BTreeMap<String, serde_json::Value>| crate::body_kb::encode_paged(m, &|_| false).unwrap();
        let dec = |b: &[u8]| {
            crate::body_kb::decode_all::<Entry>(b, MAX_ENTRIES, MAX_KEY_BYTES).and_then(Trails::from_entries)
        };
        let good: BTreeMap<String, serde_json::Value> =
            crate::body_kb::decode_all(&t.encode().unwrap(), MAX_ENTRIES, MAX_KEY_BYTES).unwrap();
        assert_eq!(dec(&enc(&good)).unwrap(), t);
        let mut cases: Vec<BTreeMap<String, serde_json::Value>> = Vec::new();
        // One direction of a link changed or missing.
        let mut c = good.clone();
        c.get_mut("i:file:a").unwrap()["l"]["file:b"][0] = 7.into();
        cases.push(c);
        let mut c = good.clone();
        c.get_mut("i:file:b").unwrap().as_object_mut().unwrap().remove("l");
        cases.push(c);
        // Counts that do not match, a missing meta entry, an unknown field, a wrong namespace.
        let mut c = good.clone();
        c.get_mut(META_KEY).unwrap()["m"]["links"] = 3.into();
        cases.push(c);
        let mut c = good.clone();
        c.remove(META_KEY);
        cases.push(c);
        let mut c = good.clone();
        c.get_mut("t:n").unwrap()["extra"] = 1.into();
        cases.push(c);
        let mut c = good.clone();
        c.insert("q:x".into(), serde_json::json!({"m": {"links": 0, "sessions": 0}}));
        cases.push(c);
        // A trails-through index that disagrees with the trails, a bad reference, a window too long.
        let mut c = good.clone();
        c.get_mut("i:file:a").unwrap()["x"] = serde_json::json!(["other"]);
        cases.push(c);
        let mut c = good.clone();
        let v = c.remove("i:file:b").unwrap();
        c.insert("i:exe:b".into(), v);
        cases.push(c);
        let mut c = good.clone();
        c.get_mut("s:w").unwrap()["s"]["items"] =
            serde_json::json!((0..17).map(|i| format!("file:{i}")).collect::<Vec<_>>());
        cases.push(c);
        for (i, c) in cases.iter().enumerate() {
            assert!(dec(&enc(c)).is_err(), "case {i}");
        }
    }

    #[test]
    fn keyed_replay_gives_up_where_a_cap_could_drop() {
        let w = |items: &[&str]| Session {
            last: 0,
            items: items.iter().map(|x| x.to_string()).collect(),
        };
        let touch = |session, item| TailStep::Touch { session, item, at: 5 };
        let near = |links: usize, sessions: usize| Meta {
            links: links as u64,
            sessions: sessions as u64,
        };
        // A touch that may add links past the cap, or open a session past the cap: decode instead.
        let one = [touch("a", "file:x")];
        let open = |n: &str| Ok((n == "a").then(|| w(&["file:y"])));
        assert_eq!(
            replay_item_links("file:x", BTreeMap::new(), near(MAX_LINKS - 1, 1), &one, open).unwrap(),
            None
        );
        let fresh = [touch("new", "file:x")];
        assert_eq!(
            replay_item_links("file:x", BTreeMap::new(), near(0, MAX_SESSIONS), &fresh, |_| Ok(None)).unwrap(),
            None
        );
        // Below the caps it answers: the touch links x to y (distance 0 = full strength).
        let got = replay_item_links("file:x", BTreeMap::new(), near(0, 1), &one, open)
            .unwrap()
            .unwrap();
        assert_eq!(got.get("file:y"), Some(&Link(ONE_Q32, 5)));
        // A session ended in the tail no longer counts, so a new one fits again.
        let steps = [TailStep::End { session: "a" }, touch("new", "file:x")];
        assert!(
            replay_item_links("file:x", BTreeMap::new(), near(0, MAX_SESSIONS), &steps, open)
                .unwrap()
                .is_some()
        );
        // A step that breaks a rule is an error, never skipped.
        let bad = [touch("a", "exe:x")];
        assert!(replay_item_links("file:x", BTreeMap::new(), near(0, 1), &bad, open).is_err());
    }

    #[test]
    fn forget_removes_an_item_everywhere() {
        let mut t = Trails::default();
        for (i, it) in ["file:a", "file:b", "file:c"].iter().enumerate() {
            t.apply_touch("w", it, i as i64).unwrap();
        }
        t.apply_save(
            "n",
            "t",
            &[
                TrailStep {
                    item: "file:a".into(),
                    note: None,
                },
                TrailStep {
                    item: "file:b".into(),
                    note: None,
                },
            ],
            1,
        )
        .unwrap();
        t.apply_save(
            "only-a",
            "t",
            &[TrailStep {
                item: "file:a".into(),
                note: None,
            }],
            1,
        )
        .unwrap();
        assert_eq!(t.apply_forget("file:a").unwrap(), 4);
        assert!(!t.links.contains_key("file:a"));
        assert_eq!(t.links(), 2);
        assert_eq!(t.trail("n").unwrap().steps.len(), 1);
        assert_eq!(t.trail("only-a").unwrap_err(), "unknown_trail");
        assert!(t.sessions["w"].items.iter().all(|x| x != "file:a"));
        assert!(t.trails_through("file:a").unwrap().is_empty());
        let b = t.encode().unwrap();
        let e = crate::body_kb::decode_all::<Entry>(&b, MAX_ENTRIES, MAX_KEY_BYTES).unwrap();
        assert_eq!(Trails::from_entries(e).unwrap(), t);
    }

    /// Test view of an entry (`Entry` has no `Serialize`): `null` = absent.
    fn ev(e: Option<Entry>) -> serde_json::Value {
        e.map_or(
            serde_json::Value::Null,
            |e| serde_json::json!({"l": e.l, "x": e.x, "s": e.s, "t": e.t, "m": e.m}),
        )
    }

    /// Random trails operations (touches over `sessions` sessions, ends, saves, forgets).
    fn random_ops(t: &mut Trails, rnd: &mut dyn FnMut(u64) -> u64, n: usize, sessions: u64, at: &mut i64) {
        let item = |k: u64| format!("{}:{k}", ["file", "symbol", "task"][(k % 3) as usize]);
        for _ in 0..n {
            *at += rnd(3_600_000) as i64;
            let it = item(rnd(40));
            match rnd(100) {
                0..=74 => t.apply_touch(&format!("s{}", rnd(sessions)), &it, *at).unwrap(),
                75..=82 => t.apply_end(&format!("s{}", rnd(sessions))).unwrap(),
                83..=88 => drop(t.apply_forget(&it).unwrap()),
                _ => {
                    let steps: Vec<TrailStep> = (0..1 + rnd(4))
                        .map(|_| TrailStep {
                            item: item(rnd(40)),
                            note: None,
                        })
                        .collect();
                    t.apply_save(&format!("t{}", rnd(4)), "title", &steps, *at as u64)
                        .unwrap();
                }
            }
        }
    }

    /// NXDB-58.11d: for EVERY key, the tail index over the checkpoint's entries is the entry of the state now (the
    /// change tracking misses nothing: touches, ends, forgets, saves, and sessions dropped past the session cap).
    #[test]
    fn the_tail_index_over_the_checkpoint_is_the_state_now() {
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut rnd = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        for seed in 0..6u64 {
            let mut t = Trails::default();
            let mut at = 1_700_000_000_000i64;
            random_ops(&mut t, &mut rnd, 400, 8, &mut at);
            let base_bytes = t.encode().unwrap();
            let decode = |b: &[u8]| crate::body_kb::decode_all::<Entry>(b, MAX_ENTRIES, MAX_KEY_BYTES).unwrap();
            let mut base = decode(&base_bytes);
            // As a writer's faculty after a fold: changes are tracked from the checkpoint on.
            t.dirty.reset();
            // Seeds 4 and 5 open more sessions than the cap, so the least recently touched ones are dropped.
            let sessions = if seed >= 4 { MAX_SESSIONS as u64 + 60 } else { 8 };
            random_ops(&mut t, &mut rnd, 300 + seed as usize * 200, sessions, &mut at);
            let kb = t.tail_index().unwrap().unwrap();
            let mut tail = crate::body_kb::decode_all::<TailEntry>(&kb, MAX_ENTRIES, MAX_KEY_BYTES).unwrap();
            let mut now = decode(&t.encode().unwrap());
            let keys: BTreeSet<String> = base.keys().chain(now.keys()).chain(tail.keys()).cloned().collect();
            assert!(tail.contains_key(META_KEY));
            for k in keys {
                let b = base.remove(&k);
                let got = entry_at(&k, tail.remove(&k), || Ok(b)).unwrap();
                assert_eq!(ev(got), ev(now.remove(&k)), "seed {seed} key {k}");
            }
            // Equal state and changes give equal bytes (verify compares them).
            assert_eq!(t.clone().tail_index().unwrap().unwrap(), kb);
        }
    }

    /// NXDB-58.11d: past [`MAX_DIRTY`] changes nothing is tracked and no tail index is made, until a fold resets it.
    #[test]
    fn past_the_change_cap_there_is_no_tail_index() {
        let mut t = Trails::default();
        let mut k = 0i64;
        while !t.dirty.over {
            t.apply_touch("s", &format!("file:{}", k % 5000), k).unwrap();
            k += 1;
        }
        assert!(t.dirty.pairs.is_empty() && t.dirty.n == 0, "nothing held past the cap");
        assert!(t.tail_index().unwrap().is_none());
        t.dirty.reset();
        t.apply_touch("s", "file:x", k).unwrap();
        assert!(t.tail_index().unwrap().is_some());
    }

    /// NXDB-58.11d: a tail-index entry that breaks the entry rules is refused as such (the reader then drops the
    /// index); a good one replaces or edits the checkpoint's entry as documented.
    #[test]
    fn tail_index_entries_are_checked_and_merged() {
        let te = |j: serde_json::Value| -> TailEntry { serde_json::from_value(j).unwrap() };
        let none = || Ok(None);
        for (k, j) in [
            (
                "#",
                serde_json::json!({"l": {"file:b": [1, 1]}, "m": {"links": 0, "sessions": 0}}),
            ),
            ("#", serde_json::json!({"m": {"links": 2_000_000, "sessions": 0}})),
            ("#", serde_json::json!({})),
            (
                "s:a",
                serde_json::json!({"t": {"title": "t", "created_ms": 1, "steps": [{"item": "file:a"}]}}),
            ),
            ("s:bad name", serde_json::json!({})),
            ("s:a", serde_json::json!({"s": {"last": 1, "items": []}})),
            (
                "t:n",
                serde_json::json!({"t": {"title": "t", "created_ms": 1, "steps": []}}),
            ),
            ("t:n", serde_json::json!({"m": {"links": 0, "sessions": 0}})),
            ("i:file:a", serde_json::json!({})),
            ("i:file:a", serde_json::json!({"l": {}})),
            ("i:file:a", serde_json::json!({"l": {"file:a": [1, 1]}})),
            ("i:file:a", serde_json::json!({"l": {"exe:b": [1, 1]}})),
            ("i:file:a", serde_json::json!({"x": ["b", "a"]})),
            ("i:file:a", serde_json::json!({"x": ["bad name"]})),
            ("i:exe:a", serde_json::json!({"x": []})),
            ("q:a", serde_json::json!({"x": []})),
        ] {
            assert_eq!(
                entry_at(k, Some(te(j.clone())), none).unwrap_err(),
                TAIL_MALFORMED,
                "{k} {j}"
            );
        }
        assert!(serde_json::from_value::<TailEntry>(serde_json::json!({"z": 1})).is_err());
        // Merges: links set and removed over the checkpoint's; trails-through replaced; an emptied item is gone.
        let base = || {
            Ok(Some(Entry {
                l: Some(BTreeMap::from([
                    ("file:b".into(), Link(5, 1)),
                    ("file:c".into(), Link(6, 1)),
                ])),
                x: Some(vec!["n".into()]),
                ..Entry::default()
            }))
        };
        let got = entry_at(
            "i:file:a",
            Some(te(serde_json::json!({"l": {"file:b": null, "file:d": [7, 2]}}))),
            base,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            got.l.unwrap(),
            BTreeMap::from([("file:c".into(), Link(6, 1)), ("file:d".into(), Link(7, 2))])
        );
        assert_eq!(got.x.unwrap(), vec!["n".to_string()]);
        let got = entry_at(
            "i:file:a",
            Some(te(serde_json::json!({"l": {"file:b": null, "file:c": null}, "x": []}))),
            base,
        )
        .unwrap();
        assert!(got.is_none(), "no links and no trails through: no entry");
        assert!(entry_at("s:a", Some(te(serde_json::json!({}))), base)
            .unwrap()
            .is_none());
        // A checkpoint entry that fails is the checkpoint's error, not the index's.
        let broken = || Err::<Option<Entry>, String>("trails checkpoint malformed".into());
        assert_eq!(
            entry_at("i:file:a", Some(te(serde_json::json!({"x": ["n"]}))), broken).unwrap_err(),
            "trails checkpoint malformed"
        );
    }
}
