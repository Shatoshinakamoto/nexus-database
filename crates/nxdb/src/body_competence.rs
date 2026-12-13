// =============================================================================
// File: crates/nxdb/src/body_competence.rs
// Purpose: NXDB-58.10 (EMB-10 carried into NXDB, plan section 2.16): the competence ledger of an embodied body. A
//          self-model: how good is the agent, measured, at each app, skill, tool or kind of task? Outcomes are
//          recorded per domain (`app:mail`, `skill:save-as`, `tool:cargo`, `task:refactor`), aged with a half-life
//          so old luck fades, and turned into a conservative estimate (Wilson 95 % lower bound) with advice:
//          `act`, `act_with_checks` or `ask_person`. A new domain always starts at `ask_person`.
//          Same rules, error codes and numbers as nexus-embodb `competence.rs` (outcomes summed in the order they
//          were recorded, the same formula), so both give the same advice on the same history.
//          What NXDB changes: outcomes are `competence_record` records of the body's hash-chained journal (time
//          travel: "how sure was the agent last week?") instead of rows in a separate SQLite file, and the
//          weight is a whole number 1..=1000 so a replay rebuilds exactly the same state.
// Inputs:  domains and outcomes from an agent or executor (UNTRUSTED). The advice never grants anything:
//          approval gates stay where they are.
// Outputs: assessments (decayed successes / total, rate, lower bound, advice) and a report weakest first.
// Security controls:
//   - Input validation (CWE-20): domain 1..128 bytes of `A-Z a-z 0-9 . _ : / -`, with a `:` not at the start;
//     weight 1..=1000; checked on write and on every replay / checkpoint load.
//   - Bounds (CWE-400, CWE-770): <= 100,000 outcomes per domain (oldest dropped, as embodb), <= 10,000 domains,
//     and <= 5,000,000 outcomes per body (NXDB keeps them in memory; refused past it).
//   - Arithmetic (CWE-190): ages use saturating subtraction; sums are f64 over bounded weights.
//   - Conservative by design: few samples mean a low bound, so the advice is to ask.
// Dependencies: serde (pinned).
// =============================================================================

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

/// Default half-life of an outcome (30 days), as nexus-embodb.
pub const DEFAULT_HALF_LIFE_MS: f64 = 30.0 * 86_400_000.0;
/// Lower bound at or above which the advice is `act`.
pub const ACT_AT: f64 = 0.8;
/// Lower bound at or above which the advice is `act_with_checks` (below: `ask_person`).
pub const CHECKS_AT: f64 = 0.5;
/// Most outcomes kept per domain (the oldest is dropped past it).
pub const MAX_PER_DOMAIN: usize = 100_000;
/// Most domains.
pub const MAX_DOMAINS: usize = 10_000;
/// Most outcomes in a body (memory bound; NXDB-only).
pub const MAX_OUTCOMES: usize = 5_000_000;
/// Largest weight of one outcome (a seeded count carries its multiplicity up to this).
pub const MAX_WEIGHT: u32 = 1000;

/// One outcome: success, weight (1..=1000), time (Unix ms). Stored as a JSON array `[ok, weight, at]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome(pub bool, pub u32, pub i64);

/// The assessment of one domain (same fields and meaning as nexus-embodb's).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Assessment {
    pub domain: String,
    /// Decayed successes and total.
    pub successes: f64,
    pub total: f64,
    /// Plain success rate (decayed).
    pub rate: f64,
    /// Wilson 95 % lower bound of the success rate.
    pub lower: f64,
    /// `act`, `act_with_checks` or `ask_person`.
    pub advice: &'static str,
}

/// The competence faculty: outcomes per domain, in recording order.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Competence {
    pub(crate) domains: BTreeMap<String, VecDeque<Outcome>>,
    total: usize,
    /// NXDB-58.5e: domains changed since the checkpoint this faculty was decoded from (or the last fold), with how
    /// many outcomes each got, for the tail index.
    pub(crate) changed: crate::body_kb::Changed,
}

/// Domain names: 1..128 bytes of `A-Z a-z 0-9 . _ : / -`, containing a `:` that is not the first byte.
pub fn check_domain(d: &str) -> Result<(), String> {
    let ok = d.len() <= 128
        && d.contains(':')
        && !d.starts_with(':')
        && d.chars().all(|c| c.is_ascii_alphanumeric() || "._:/-".contains(c));
    if ok {
        Ok(())
    } else {
        Err("bad_domain".into())
    }
}

/// Wilson score interval lower bound for `s` successes of `n` at z = 1.96 (0 for no samples).
pub fn wilson_lower(s: f64, n: f64) -> f64 {
    if n <= 0.0 {
        return 0.0;
    }
    let z = 1.96f64;
    let p = s / n;
    let den = 1.0 + z * z / n;
    let centre = p + z * z / (2.0 * n);
    let margin = z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt();
    ((centre - margin) / den).clamp(0.0, 1.0)
}

/// The advice for a lower bound.
pub fn advice(lower: f64) -> &'static str {
    if lower >= ACT_AT {
        "act"
    } else if lower >= CHECKS_AT {
        "act_with_checks"
    } else {
        "ask_person"
    }
}

/// Assesses one domain's outcomes (in recording order) as of `now` (the faculty's and the keyed read's shared formula).
pub(crate) fn assess_outcomes<'a>(
    domain: &str,
    outcomes: impl Iterator<Item = &'a Outcome>,
    now: i64,
    half_life_ms: f64,
) -> Assessment {
    let (mut s, mut n) = (0.0f64, 0.0f64);
    // Same order and formula as nexus-embodb (rows by id within the domain), so the sums are equal.
    for &Outcome(ok, w, at) in outcomes {
        let age = now.saturating_sub(at).max(0) as f64;
        let w = f64::from(w) * 0.5f64.powf(age / half_life_ms);
        n += w;
        if ok {
            s += w;
        }
    }
    let lower = wilson_lower(s, n);
    Assessment {
        domain: domain.to_string(),
        successes: s,
        total: n,
        rate: if n > 0.0 { s / n } else { 0.0 },
        lower,
        advice: advice(lower),
    }
}

/// The checkpoint checks of one domain's outcomes (also used for a keyed read of one domain, NXDB-58.5c).
pub(crate) fn check_checkpoint_domain(d: &str, q: &VecDeque<Outcome>) -> Result<(), String> {
    let bad = || "competence checkpoint above the caps or malformed".to_string();
    check_domain(d).map_err(|_| bad())?;
    if q.is_empty() || q.len() > MAX_PER_DOMAIN || q.iter().any(|o| !(1..=MAX_WEIGHT).contains(&o.1)) {
        return Err(bad());
    }
    Ok(())
}

impl Competence {
    /// Domains with at least one outcome.
    pub fn domains(&self) -> usize {
        self.domains.len()
    }

    /// Outcomes kept in the body.
    pub fn outcomes(&self) -> usize {
        self.total
    }

    /// Checks that one outcome could be recorded (the same checks `apply_record` makes).
    pub(crate) fn check_record(&self, domain: &str, weight: u32) -> Result<(), String> {
        check_domain(domain)?;
        if !(1..=MAX_WEIGHT).contains(&weight) {
            return Err("bad_weight".into());
        }
        match self.domains.get(domain) {
            None if self.domains.len() >= MAX_DOMAINS => Err("too_many_domains".into()),
            // A domain at its own cap drops one outcome per record, so the body total does not grow.
            Some(q) if q.len() >= MAX_PER_DOMAIN => Ok(()),
            _ if self.total >= MAX_OUTCOMES => Err("too_many_outcomes".into()),
            _ => Ok(()),
        }
    }

    /// Applies one `competence_record` (write and replay).
    pub(crate) fn apply_record(&mut self, domain: &str, ok: bool, weight: u32, at: i64) -> Result<(), String> {
        self.check_record(domain, weight)?;
        let q = self.domains.entry(domain.to_string()).or_default();
        q.push_back(Outcome(ok, weight, at));
        if q.len() > MAX_PER_DOMAIN {
            q.pop_front();
        } else {
            self.total += 1;
        }
        self.changed.note(domain);
        Ok(())
    }

    /// Assesses `domain` as of `now` (Unix ms) with outcome half-life `half_life_ms`. An unknown domain is
    /// assessed as no evidence (`ask_person`).
    ///
    /// # Errors
    /// `bad_domain`.
    pub fn assess_at(&self, domain: &str, now: i64, half_life_ms: f64) -> Result<Assessment, String> {
        check_domain(domain)?;
        Ok(assess_outcomes(
            domain,
            self.domains.get(domain).into_iter().flatten(),
            now,
            half_life_ms,
        ))
    }

    /// Every domain assessed as of `now`, weakest first (ties in domain order, as embodb).
    pub fn report_at(&self, now: i64, half_life_ms: f64) -> Vec<Assessment> {
        let mut out: Vec<Assessment> = self
            .domains
            .keys()
            .filter_map(|d| self.assess_at(d, now, half_life_ms).ok())
            .collect();
        out.sort_by(|a, b| a.lower.partial_cmp(&b.lower).unwrap_or(std::cmp::Ordering::Equal));
        out
    }

    /// Rebuilds the faculty from a checkpoint, re-checking every domain, weight and cap.
    pub(crate) fn from_checkpoint(c: BTreeMap<String, VecDeque<Outcome>>) -> Result<Self, String> {
        let bad = || "competence checkpoint above the caps or malformed".to_string();
        if c.len() > MAX_DOMAINS {
            return Err(bad());
        }
        let mut total = 0usize;
        for (d, q) in &c {
            check_checkpoint_domain(d, q)?;
            total += q.len();
        }
        if total > MAX_OUTCOMES {
            return Err(bad());
        }
        Ok(Competence {
            domains: c,
            total,
            changed: Default::default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_and_checks() {
        let mut c = Competence::default();
        assert_eq!(c.apply_record("no-colon", true, 1, 0).unwrap_err(), "bad_domain");
        assert_eq!(c.apply_record(":x", true, 1, 0).unwrap_err(), "bad_domain");
        assert_eq!(c.apply_record("app:x y", true, 1, 0).unwrap_err(), "bad_domain");
        assert_eq!(c.apply_record("app:x", true, 0, 0).unwrap_err(), "bad_weight");
        assert_eq!(c.apply_record("app:x", true, 1001, 0).unwrap_err(), "bad_weight");
        // Per-domain cap: the oldest outcome goes, the total stays.
        for i in 0..(MAX_PER_DOMAIN as i64 + 5) {
            c.apply_record("app:x", i % 2 == 0, 1, i).unwrap();
        }
        assert_eq!(c.outcomes(), MAX_PER_DOMAIN);
        assert_eq!(c.domains["app:x"].front().unwrap().2, 5);
        // An age far in the past or the future never overflows.
        assert!(c.assess_at("app:x", i64::MIN, DEFAULT_HALF_LIFE_MS).is_ok());
        assert!(c.assess_at("app:x", i64::MAX, DEFAULT_HALF_LIFE_MS).is_ok());
        // A checkpoint with a weight out of range is refused.
        let mut cp = c.domains.clone();
        cp.get_mut("app:x").unwrap()[0].1 = 0;
        assert!(Competence::from_checkpoint(cp).is_err());
    }
}
