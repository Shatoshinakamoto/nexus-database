// =============================================================================
// File: crates/nxdb/src/body_effector.rs
// Purpose: NXDB-58.24 (EMB-24 of nexus-embodb carried into NXDB, plan section 2.16): the effector ladder, kept as
//          store records on the body (body_records.rs). An agent can act on an app through a CLI, an API, an MCP
//          tool, the accessibility tree or raw pixels; cheaper rungs are much cheaper (embodb's study: 4.3x fewer
//          tokens, 4.8x faster than screenshot-first). The ladder records each attempt's outcome, tokens and time
//          per (task family, rung) and recommends the cheapest rung whose Laplace-smoothed success rate reaches a
//          threshold, followed by the escalation order. Same rungs, rules, numbers (bit-equal f64), error codes and
//          answers as nexus-embodb `effector.rs`.
//          What NXDB changes: each attempt is a `rec` record of the body's hash-chained journal (verified with the
//          body, readable as of a past moment) instead of a row in a separate SQLite file; time is an argument.
// Inputs:  task family names, rung names and measured numbers from an executor (UNTRUSTED).
// Outputs: per-rung statistics and a recommendation (advice only: this module never executes anything).
// Store layout (records kind `effector`): key `{family}/{rung}` (rung one of cli, api, mcp, a11y, pixels; the family
//          is everything before the last `/`, so keys never collide) -> [`Cell`].
// Security controls:
//   - Input validation (CWE-20): rung allow-list (enum), family 1..128 printable bytes without control characters
//     (as embodb); stored cells decoded fail-closed (`store`).
//   - Bounds (CWE-190, CWE-400): counters and totals use saturating arithmetic; the body caps entries (500,000).
//   - Advisory only (OWASP LLM06): a recommendation grants no permission and runs nothing.
//   - Errors are fixed short codes (CWE-209).
// Dependencies: serde, serde_json (pinned); body_receipts (shared `printable`, `now_ms`).
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_receipts::{now_ms, printable};
use crate::body_records::{get_as, RecSet, RecordsView};

/// Records kind of the ladder cells.
pub const KIND: &str = "effector";
/// Default minimum smoothed success probability to start at a rung (as embodb).
pub const DEFAULT_MIN_SUCCESS: f64 = 0.65;
/// Longest family name (bytes, as embodb).
pub const MAX_FAMILY_BYTES: usize = 128;

/// Effector rungs, cheapest first (as embodb `EffectorTier`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectorTier {
    Cli,
    Api,
    Mcp,
    Accessibility,
    Pixels,
}

impl EffectorTier {
    /// Every rung, cheapest first.
    pub const ALL: [Self; 5] = [Self::Cli, Self::Api, Self::Mcp, Self::Accessibility, Self::Pixels];

    /// Position on the ladder (0 = cheapest).
    pub fn rank(self) -> i64 {
        match self {
            Self::Cli => 0,
            Self::Api => 1,
            Self::Mcp => 2,
            Self::Accessibility => 3,
            Self::Pixels => 4,
        }
    }

    /// The rung's name as stored and shown.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Api => "api",
            Self::Mcp => "mcp",
            Self::Accessibility => "a11y",
            Self::Pixels => "pixels",
        }
    }

    /// Parses a rung name (`a11y` or `accessibility` for the accessibility tree).
    ///
    /// # Errors
    /// `bad_tier`.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "cli" => Ok(Self::Cli),
            "api" => Ok(Self::Api),
            "mcp" => Ok(Self::Mcp),
            "a11y" | "accessibility" => Ok(Self::Accessibility),
            "pixels" => Ok(Self::Pixels),
            _ => Err("bad_tier".into()),
        }
    }

    /// The next, richer rung when this one cannot solve a task.
    pub fn escalate(self) -> Option<Self> {
        match self {
            Self::Cli => Some(Self::Api),
            Self::Api => Some(Self::Mcp),
            Self::Mcp => Some(Self::Accessibility),
            Self::Accessibility => Some(Self::Pixels),
            Self::Pixels => None,
        }
    }
}

/// Statistics of one (family, rung) (fields as embodb `TierStats`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TierStats {
    pub family: String,
    pub tier: String,
    pub rank: i64,
    pub successes: u64,
    pub failures: u64,
    /// `(successes + 1) / (successes + failures + 1)`: optimistic prior, as embodb.
    pub success_rate: f64,
    pub avg_tokens: f64,
    pub avg_ms: f64,
}

/// A recommendation (fields as embodb `LadderPlan`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LadderPlan {
    pub family: String,
    pub start_tier: String,
    pub order: Vec<String>,
    pub stats: Vec<TierStats>,
}

/// One stored (family, rung) cell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cell {
    pub successes: i64,
    pub failures: i64,
    pub total_tokens: i64,
    pub total_ms: i64,
    pub updated_ms: i64,
}

fn check_family(s: &str) -> Result<(), String> {
    // SECURITY: bounded, no control characters (CWE-20, CWE-117), as embodb `check_str`.
    if printable(s, MAX_FAMILY_BYTES) {
        Ok(())
    } else {
        Err("bad_family".into())
    }
}

fn cell_key(family: &str, tier: EffectorTier) -> String {
    format!("{family}/{}", tier.as_str())
}

/// Records one attempt of `family` on `tier`, now.
///
/// # Errors
/// As [`record_at`].
pub fn record(
    b: &mut Body,
    family: &str,
    tier: EffectorTier,
    ok: bool,
    tokens: u32,
    elapsed_ms: u32,
) -> Result<(), String> {
    record_at(b, family, tier, ok, tokens, elapsed_ms, now_ms())
}

/// Records one attempt of `family` on `tier` at `now` (Unix ms): adds to its success or failure count and its
/// token and time totals (one journal record).
///
/// # Errors
/// `bad_family`, `store` (a damaged cell), body write errors.
pub fn record_at(
    b: &mut Body,
    family: &str,
    tier: EffectorTier,
    ok: bool,
    tokens: u32,
    elapsed_ms: u32,
    now: i64,
) -> Result<(), String> {
    check_family(family)?;
    let key = cell_key(family, tier);
    b.stores_change(|r| {
        let mut c: Cell = get_as(r, KIND, &key).map_err(|_| "store".to_string())?.unwrap_or(Cell {
            successes: 0,
            failures: 0,
            total_tokens: 0,
            total_ms: 0,
            updated_ms: now,
        });
        // SECURITY: saturating sums; a flood of huge numbers cannot wrap a total negative (CWE-190).
        if ok {
            c.successes = c.successes.saturating_add(1);
        } else {
            c.failures = c.failures.saturating_add(1);
        }
        c.total_tokens = c.total_tokens.saturating_add(i64::from(tokens));
        c.total_ms = c.total_ms.saturating_add(i64::from(elapsed_ms));
        c.updated_ms = now;
        let v = serde_json::to_value(&c).map_err(|_| "store".to_string())?;
        Ok(((), vec![RecSet::put(KIND, &key, v)]))
    })
}

/// The recorded rungs of `family`, cheapest first (rungs never tried are left out, as embodb).
///
/// # Errors
/// `bad_family`, `store`, body read errors.
pub fn stats(b: &Body, family: &str) -> Result<Vec<TierStats>, String> {
    check_family(family)?;
    let r = b.stores()?;
    let mut out = Vec::new();
    for t in EffectorTier::ALL {
        let Some(c) = get_as::<Cell>(r, KIND, &cell_key(family, t)).map_err(|_| "store".to_string())? else {
            continue;
        };
        // Same arithmetic as embodb: negatives clamp to 0, averages over max(1, n), u64 -> f64.
        let succ = c.successes.max(0) as u64;
        let fail = c.failures.max(0) as u64;
        let tok = c.total_tokens.max(0) as f64;
        let ms = c.total_ms.max(0) as f64;
        let n = succ.saturating_add(fail);
        let total = n.max(1) as f64;
        out.push(TierStats {
            family: family.to_string(),
            tier: t.as_str().to_string(),
            rank: t.rank(),
            successes: succ,
            failures: fail,
            success_rate: succ.saturating_add(1) as f64 / n.saturating_add(1) as f64,
            avg_tokens: if n == 0 { 0.0 } else { tok / total },
            avg_ms: if n == 0 { 0.0 } else { ms / total },
        });
    }
    Ok(out)
}

/// The cheapest rung whose smoothed success rate is `>= min_success` (clamped to 0..=1; an untried rung counts as
/// 1.0; pixels when none), followed by its escalation rungs (as embodb).
///
/// # Errors
/// `bad_family`, `store`, body read errors.
pub fn recommend(b: &Body, family: &str, min_success: f64) -> Result<LadderPlan, String> {
    check_family(family)?;
    let thresh = min_success.clamp(0.0, 1.0);
    let stats = stats(b, family)?;
    let mut start = EffectorTier::Cli;
    for t in EffectorTier::ALL {
        let rate = stats
            .iter()
            .find(|s| s.tier == t.as_str())
            .map_or(1.0, |s| s.success_rate);
        if rate >= thresh || t == EffectorTier::Pixels {
            start = t;
            break;
        }
    }
    let mut order = Vec::new();
    let mut cur = Some(start);
    while let Some(t) = cur {
        order.push(t.as_str().to_string());
        cur = t.escalate();
    }
    Ok(LadderPlan {
        family: family.to_string(),
        start_tier: start.as_str().to_string(),
        order,
        stats,
    })
}

/// Families with recorded attempts, in key order (at most `limit`). NXDB addition for listing tools.
///
/// # Errors
/// Body read errors.
pub fn families(b: &Body, limit: usize) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for (k, _) in b.stores()?.scan(KIND, "", usize::MAX) {
        if let Some((f, _)) = k.rsplit_once('/') {
            if out.last().map(String::as_str) != Some(f) && !out.iter().any(|x| x == f) {
                out.push(f.to_string());
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Tmp(PathBuf);

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("nxdb-effector-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Tmp(d)
    }

    /// nexus-embodb tests/part2.rs `emb24_effector_...` (ladder part) on a body, plus stats numbers and reopen.
    #[test]
    fn emb24_ladder_starts_cheap_and_escalates_and_survives_reopen() {
        let t = tmp("flow");
        let mut b = Body::create(&t.0).unwrap();
        for _ in 0..3 {
            record(&mut b, "rename-file", EffectorTier::Cli, true, 90, 20).unwrap();
        }
        assert_eq!(
            recommend(&b, "rename-file", DEFAULT_MIN_SUCCESS).unwrap().start_tier,
            "cli"
        );
        for _ in 0..3 {
            record(&mut b, "browser-export", EffectorTier::Cli, false, 120, 40).unwrap();
        }
        let p = recommend(&b, "browser-export", DEFAULT_MIN_SUCCESS).unwrap();
        assert_eq!(p.start_tier, "api");
        assert_eq!(p.order, ["api", "mcp", "a11y", "pixels"]);
        let s = &p.stats[0];
        assert_eq!(
            (s.successes, s.failures, s.success_rate, s.avg_tokens, s.avg_ms),
            (0, 3, 0.25, 120.0, 40.0)
        );
        // Every rung failing: pixels.
        for t in EffectorTier::ALL {
            for _ in 0..4 {
                record(&mut b, "hard", t, false, 1, 1).unwrap();
            }
        }
        assert_eq!(recommend(&b, "hard", 0.9).unwrap().start_tier, "pixels");
        // Threshold clamps to 1.0: cli's 3 / 3 successes smooth to (3 + 1) / (3 + 1) = 1.0, as embodb.
        assert_eq!(recommend(&b, "rename-file", 7.0).unwrap().start_tier, "cli");
        assert_eq!(recommend(&b, "rename-file", -1.0).unwrap().start_tier, "cli");
        let before = stats(&b, "rename-file").unwrap();
        drop(b);
        let b = Body::open(&t.0).unwrap();
        assert_eq!(stats(&b, "rename-file").unwrap(), before);
        assert_eq!(families(&b, 10).unwrap(), ["browser-export", "hard", "rename-file"]);
        assert!(stats(&b, "never").unwrap().is_empty());
        assert!(Body::verify(&t.0).is_ok());
    }

    /// Malicious input refused; families containing `/` never collide with another family's cells.
    #[test]
    fn hostile_input_and_key_collisions() {
        let t = tmp("bad");
        let mut b = Body::create(&t.0).unwrap();
        for f in ["", "a\nb", "\u{7}", &"f".repeat(129)] {
            assert_eq!(
                record(&mut b, f, EffectorTier::Cli, true, 1, 1).unwrap_err(),
                "bad_family"
            );
            assert_eq!(stats(&b, f).unwrap_err(), "bad_family");
            assert_eq!(recommend(&b, f, 0.5).unwrap_err(), "bad_family");
        }
        for bad in ["CLI", "shell", "", "pixel"] {
            assert_eq!(EffectorTier::parse(bad).unwrap_err(), "bad_tier");
        }
        assert_eq!(
            EffectorTier::parse("accessibility").unwrap(),
            EffectorTier::Accessibility
        );
        record(&mut b, "a/cli", EffectorTier::Api, true, 1, 1).unwrap();
        record(&mut b, "a", EffectorTier::Cli, false, 1, 1).unwrap();
        assert_eq!(stats(&b, "a").unwrap().len(), 1);
        assert_eq!(stats(&b, "a/cli").unwrap()[0].tier, "api");
        // Huge numbers saturate instead of wrapping.
        for _ in 0..3 {
            record(&mut b, "big", EffectorTier::Cli, true, u32::MAX, u32::MAX).unwrap();
        }
        assert_eq!(stats(&b, "big").unwrap()[0].avg_tokens, f64::from(u32::MAX));
        // A damaged cell fails closed.
        b.stores_write(vec![RecSet::put(KIND, "x/cli", serde_json::json!("junk"))])
            .unwrap();
        assert_eq!(stats(&b, "x").unwrap_err(), "store");
        assert_eq!(record(&mut b, "x", EffectorTier::Cli, true, 1, 1).unwrap_err(), "store");
    }
}
