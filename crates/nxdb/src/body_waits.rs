// =============================================================================
// File: crates/nxdb/src/body_waits.rs
// Purpose: NXDB-58.30 (EMB-30 carried into NXDB, plan section 2.16): learned settle waits of an embodied body. After
//          an action on a screen (an atlas edge: "click Save in the editor"), how long until the next screen has
//          settled? A fixed sleep is either flaky (too short for slow steps) or slow (too long for fast ones). The
//          body keeps the last 64 measured settle times per (app, edge) and recommends their 95th percentile plus
//          15 ms, clamped to 40..10,000 ms; an edge never measured gets 250 ms.
//          Same rules, limits, error codes and numbers as nexus-embodb `waits.rs` (the same percentiles of the same
//          samples), so both recommend the same wait on the same history; embodb's study: fixed 150 ms flaky on
//          400 / 400 steps, learned p95 on 19 / 400 with less total waiting than a safe fixed 500 ms.
//          What NXDB changes: every measurement is a `wait_observe` record of the body's hash-chained journal
//          (verified with the rest of the body; "what would it have waited last week?" via history) instead of a
//          row in a separate SQLite file; a reopened body reads one edge's samples from one keyed block.
// Inputs:  app names, edge keys and settle times from an executor (UNTRUSTED). A recommendation is advice for the
//          executor's sleep; it grants nothing.
// Outputs: recommendations {app, edge_key, wait_ms, p50_ms, p95_ms, sample_count}.
// Security controls:
//   - Input validation (CWE-20): app 1..128 and edge key 1..256 bytes without control characters (as embodb);
//     settle times clamped to 1..10,000 ms on write and refused outside it on replay / checkpoint load.
//   - Bounds (CWE-400, CWE-770, CWE-190): <= 64 samples per edge (oldest dropped, as embodb), <= 100,000 edges per
//     body (NXDB keeps them in memory; embodb has no cap); waits clamped so a bad sample never stalls an executor
//     for more than 10 s; saturating arithmetic.
// Dependencies: serde (pinned).
// =============================================================================

use std::collections::{BTreeMap, VecDeque};

use serde::Serialize;

/// Samples kept per (app, edge), as nexus-embodb.
pub const MAX_SAMPLES_PER_EDGE: usize = 64;
/// Shortest recommended wait (ms).
pub const MIN_WAIT_MS: u32 = 40;
/// Longest recommended wait and largest kept sample (ms).
pub const MAX_WAIT_MS: u32 = 10_000;
/// Wait for an edge never measured (ms).
pub const DEFAULT_WAIT_MS: u32 = 250;
/// Margin over the 95th percentile (ms).
pub const MARGIN_MS: u32 = 15;
/// Longest app name (bytes).
pub const MAX_APP_BYTES: usize = 128;
/// Longest edge key (bytes).
pub const MAX_EDGE_BYTES: usize = 256;
/// Most (app, edge) pairs one body keeps (NXDB cap; embodb has none).
pub const MAX_EDGES: usize = 100_000;
/// Longest checkpoint key: `<app>\n<edge>`.
pub(crate) const MAX_KEY_BYTES: usize = MAX_APP_BYTES + 1 + MAX_EDGE_BYTES;

/// Wait budget recommended for one (app, edge), as nexus-embodb's `WaitRecommendation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WaitRecommendation {
    pub app: String,
    pub edge_key: String,
    pub wait_ms: u32,
    pub p50_ms: u32,
    pub p95_ms: u32,
    pub sample_count: usize,
}

/// The learned waits: the last settle times of each (app, edge), oldest first.
#[derive(Debug, Default)]
pub struct Waits {
    /// Key `<app>\n<edge>` (a newline is refused in both, so the key is unambiguous).
    pub(crate) edges: BTreeMap<String, VecDeque<u32>>,
    /// NXDB-58.5e: edges changed since the checkpoint this faculty was decoded from (or the last fold), with how
    /// many samples each got, for the tail index.
    pub(crate) changed: crate::body_kb::Changed,
}

/// `s` is 1..=`max` bytes without control characters (nexus-embodb `printable`).
fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// Checks an app name.
///
/// # Errors
/// `bad_app`.
pub fn check_app(app: &str) -> Result<(), String> {
    if printable(app, MAX_APP_BYTES) {
        Ok(())
    } else {
        Err("bad_app".into())
    }
}

/// Checks an edge key.
///
/// # Errors
/// `bad_edge`.
pub fn check_edge(edge: &str) -> Result<(), String> {
    if printable(edge, MAX_EDGE_BYTES) {
        Ok(())
    } else {
        Err("bad_edge".into())
    }
}

/// Checkpoint key of (app, edge).
pub(crate) fn key(app: &str, edge: &str) -> String {
    format!("{app}\n{edge}")
}

/// A settle time as kept: 1..=10,000 ms (as embodb clamps on write).
pub fn clamp_ms(ms: u32) -> u32 {
    ms.clamp(1, MAX_WAIT_MS)
}

/// The recommendation from `samples` (any order), with embodb's percentiles: p50 = sorted[(n-1)/2], p95 =
/// sorted[(n-1)*95/100], wait = p95 + 15 clamped to 40..=10,000; no samples = 250 ms.
pub(crate) fn recommend_samples(app: &str, edge: &str, samples: impl Iterator<Item = u32>) -> WaitRecommendation {
    let mut s: Vec<u32> = samples.map(clamp_ms).collect();
    let (wait_ms, p50_ms, p95_ms) = if s.is_empty() {
        (DEFAULT_WAIT_MS, DEFAULT_WAIT_MS, DEFAULT_WAIT_MS)
    } else {
        s.sort_unstable();
        let n = s.len();
        let p95 = s[((n - 1) * 95) / 100];
        (
            p95.saturating_add(MARGIN_MS).clamp(MIN_WAIT_MS, MAX_WAIT_MS),
            s[(n - 1) / 2],
            p95,
        )
    };
    WaitRecommendation {
        app: app.to_string(),
        edge_key: edge.to_string(),
        wait_ms,
        p50_ms,
        p95_ms,
        sample_count: s.len(),
    }
}

/// The checkpoint checks of one edge (also used by a keyed read of one edge): a valid `<app>\n<edge>` key and
/// 1..=64 samples of 1..=10,000 ms.
pub(crate) fn check_checkpoint_edge(k: &str, q: &VecDeque<u32>) -> Result<(), String> {
    let bad = || "waits checkpoint above the caps or malformed".to_string();
    let (app, edge) = k.split_once('\n').ok_or_else(bad)?;
    check_app(app).map_err(|_| bad())?;
    check_edge(edge).map_err(|_| bad())?;
    if q.is_empty() || q.len() > MAX_SAMPLES_PER_EDGE || q.iter().any(|&m| !(1..=MAX_WAIT_MS).contains(&m)) {
        return Err(bad());
    }
    Ok(())
}

impl Waits {
    /// (app, edge) pairs with at least one sample.
    pub fn edges(&self) -> usize {
        self.edges.len()
    }

    /// Checks that a settle time could be recorded for (app, edge) (the checks `apply_observe` makes).
    pub(crate) fn check_observe(&self, app: &str, edge: &str, ms: u32) -> Result<(), String> {
        check_app(app)?;
        check_edge(edge)?;
        if !(1..=MAX_WAIT_MS).contains(&ms) {
            return Err("bad_settle_ms".into());
        }
        if self.edges.len() >= MAX_EDGES && !self.edges.contains_key(&key(app, edge)) {
            return Err("too_many_waits".into());
        }
        Ok(())
    }

    /// Applies one `wait_observe` (write and replay): the sample goes last, the oldest past 64 goes.
    pub(crate) fn apply_observe(&mut self, app: &str, edge: &str, ms: u32) -> Result<(), String> {
        self.check_observe(app, edge, ms)?;
        let k = key(app, edge);
        self.changed.note(&k);
        let q = self.edges.entry(k).or_default();
        q.push_back(ms);
        while q.len() > MAX_SAMPLES_PER_EDGE {
            q.pop_front();
        }
        Ok(())
    }

    /// The wait recommended for (app, edge).
    ///
    /// # Errors
    /// `bad_app`, `bad_edge`.
    pub fn recommend(&self, app: &str, edge: &str) -> Result<WaitRecommendation, String> {
        check_app(app)?;
        check_edge(edge)?;
        Ok(recommend_samples(
            app,
            edge,
            self.edges.get(&key(app, edge)).into_iter().flatten().copied(),
        ))
    }

    /// Rebuilds the faculty from a checkpoint, re-checking every key, sample and cap.
    pub(crate) fn from_checkpoint(c: BTreeMap<String, VecDeque<u32>>) -> Result<Self, String> {
        if c.len() > MAX_EDGES {
            return Err("waits checkpoint above the caps or malformed".into());
        }
        for (k, q) in &c {
            check_checkpoint_edge(k, q)?;
        }
        Ok(Waits {
            edges: c,
            changed: Default::default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_as_embodb() {
        // embodb part2 test: [40, 50, 420] -> p95 index ((3-1)*95)/100 = 1 -> 50 ms + 15.
        let mut w = Waits::default();
        for ms in [40, 50, 420] {
            w.apply_observe("browser", "open-dialog", ms).unwrap();
        }
        let r = w.recommend("browser", "open-dialog").unwrap();
        assert_eq!((r.wait_ms, r.p50_ms, r.p95_ms, r.sample_count), (65, 50, 50, 3));
        w.apply_observe("browser", "open-dialog", 430).unwrap();
        assert!(w.recommend("browser", "open-dialog").unwrap().p95_ms >= 420);
        // Never measured: the default.
        let d = w.recommend("browser", "other").unwrap();
        assert_eq!((d.wait_ms, d.p50_ms, d.p95_ms, d.sample_count), (250, 250, 250, 0));
        // Clamps: a tiny p95 waits 40 ms, a huge one 10 s.
        let mut w = Waits::default();
        w.apply_observe("a", "fast", 1).unwrap();
        w.apply_observe("a", "slow", MAX_WAIT_MS).unwrap();
        assert_eq!(w.recommend("a", "fast").unwrap().wait_ms, MIN_WAIT_MS);
        assert_eq!(w.recommend("a", "slow").unwrap().wait_ms, MAX_WAIT_MS);
    }

    #[test]
    fn window_checks_and_caps() {
        let mut w = Waits::default();
        for ms in 1..=100u32 {
            w.apply_observe("app", "e", ms).unwrap();
        }
        let q = &w.edges[&key("app", "e")];
        assert_eq!(q.len(), MAX_SAMPLES_PER_EDGE);
        assert_eq!(q.front(), Some(&37), "the oldest go first");
        for (app, edge, code) in [
            ("", "e", "bad_app"),
            ("a\nb", "e", "bad_app"),
            (&"x".repeat(129)[..], "e", "bad_app"),
            ("a", "", "bad_edge"),
            ("a", "e\u{7}", "bad_edge"),
            ("a", &"y".repeat(257)[..], "bad_edge"),
        ] {
            assert_eq!(w.apply_observe(app, edge, 5).unwrap_err(), code, "{app:?} {edge:?}");
            assert_eq!(w.recommend(app, edge).unwrap_err(), code);
        }
        for ms in [0, MAX_WAIT_MS + 1] {
            assert_eq!(w.apply_observe("a", "e", ms).unwrap_err(), "bad_settle_ms");
        }
        assert_eq!(clamp_ms(0), 1);
        assert_eq!(clamp_ms(u32::MAX), MAX_WAIT_MS);
        // The edge cap: a new pair is refused at 100,000, a known one still learns.
        let mut w = Waits::default();
        for i in 0..MAX_EDGES {
            w.edges.insert(key("a", &format!("e{i}")), VecDeque::from([5]));
        }
        assert_eq!(w.apply_observe("a", "new", 5).unwrap_err(), "too_many_waits");
        w.apply_observe("a", "e7", 6).unwrap();
    }

    #[test]
    fn checkpoint_entries_are_checked() {
        let ok = |k: &str, q: &[u32]| check_checkpoint_edge(k, &q.iter().copied().collect()).is_ok();
        assert!(ok("app\nedge", &[1, 10_000]));
        assert!(!ok("app-edge", &[5]), "no separator");
        assert!(!ok("\nedge", &[5]));
        assert!(!ok("app\n", &[5]));
        assert!(!ok("app\nedge", &[]));
        assert!(!ok("app\nedge", &[0]));
        assert!(!ok("app\nedge", &[10_001]));
        assert!(!ok("app\nedge", &[5; 65]));
        assert!(!ok("app\ne\u{0}", &[5]));
        let mut m = BTreeMap::new();
        m.insert("app\nedge".to_string(), VecDeque::from([7u32]));
        assert_eq!(
            Waits::from_checkpoint(m)
                .unwrap()
                .recommend("app", "edge")
                .unwrap()
                .p95_ms,
            7
        );
    }
}
