// =============================================================================
// File: crates/nxdb/src/body_affordance.rs
// Purpose: NXDB-58.20 (EMB-20 of nexus-embodb carried into NXDB, plan section 2.16): the affordance manual of an
//          embodied body. Per `(app, control)` it keeps observed effects of acting on the control (state changes,
//          files touched, network seen, whether the action could be undone, settle times), so an agent asks "is this
//          safe to click?" and gets an evidence-backed prediction instead of a guess.
//          Same operations, checks, limits, error codes, arithmetic and ordering as nexus-embodb `affordance.rs`.
//          What NXDB changes: each observation is one record of the body's hash-chained journal (verified with the
//          body, readable as of a past moment) instead of a row of a separate SQLite file.
// Inputs:  observations from an executor (UNTRUSTED): app id, control selector, counts, settle time, effect text.
// Outputs: [`AffordanceEntry`] aggregates and [`ReversibilityPrediction`]s (advice only; nothing is executed).
// Store layout: records kind `afford`, key `<app> <control>` (the app id holds no space) -> [`Stored`].
// Security controls:
//   - Input validation (CWE-20): app 1..64 of `[A-Za-z0-9._:-]`, control 1..256 and effect 1..256 printable bytes
//     without control characters (as embodb).
//   - Bounds (CWE-400, CWE-770, CWE-190): at most 50,000 controls (`manual_full`), the newest 128 settle samples per
//     control, settle time clamped to 0..=120,000 ms, saturating counters.
//   - Privacy (CWE-200, CWE-359): only selectors, counts and a short effect summary; never typed text.
//   - Conservative advice (OWASP LLM06): unknown or network-touching controls always need confirmation.
//   - Fail closed (CWE-703): a stored value of the wrong shape is `damaged_afford`.
// Dependencies: serde, serde_json (pinned); crate::body, crate::body_records, crate::body_receipts (`printable`,
//          `now_ms`).
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_receipts::{now_ms, printable};
use crate::body_records::{get_as, to_value, RecSet, RecordsView};

/// Records kind of the manual.
pub const KIND: &str = "afford";
/// Most controls one body keeps, as nexus-embodb.
pub const MAX_CONTROLS: usize = 50_000;
/// Settle samples kept per control (newest), as nexus-embodb.
pub const MAX_SETTLE_HIST: usize = 128;

/// One observed interaction outcome for `(app, control)` (as nexus-embodb `Observation`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation<'a> {
    pub app: &'a str,
    pub control: &'a str,
    pub state_changed: bool,
    pub files_touched: u32,
    pub network_seen: bool,
    pub reversible: bool,
    pub settle_ms: u32,
    pub effect_summary: Option<&'a str>,
}

/// Aggregated knowledge about one control (as nexus-embodb `AffordanceEntry`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AffordanceEntry {
    pub app: String,
    pub control: String,
    pub uses: i64,
    pub state_changed_count: i64,
    pub reversible_count: i64,
    pub irreversible_count: i64,
    pub network_count: i64,
    pub files_touched_total: i64,
    pub p50_settle_ms: i64,
    pub p95_settle_ms: i64,
    pub p_reversible: f64,
    pub last_effect: Option<String>,
}

/// Prediction before acting on a control (as nexus-embodb `ReversibilityPrediction`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReversibilityPrediction {
    pub app: String,
    pub control: String,
    pub known: bool,
    pub predicted_reversible: bool,
    pub confidence: f64,
    pub p_reversible: f64,
    pub needs_confirmation: bool,
    pub suggested_settle_ms: i64,
}

/// The stored aggregate of one control.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    uses: i64,
    state_changed: i64,
    reversible_ok: i64,
    irreversible_seen: i64,
    network_seen: i64,
    files_touched: i64,
    samples: Vec<i64>,
    last_effect: Option<String>,
    updated_ms: i64,
}

fn check_app(app: &str) -> Result<(), String> {
    let ok = !app.is_empty() && app.len() <= 64 && app.chars().all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c));
    if ok {
        Ok(())
    } else {
        Err("bad_app".into())
    }
}

fn check_control(ctrl: &str) -> Result<(), String> {
    if printable(ctrl, 256) {
        Ok(())
    } else {
        Err("bad_control".into())
    }
}

fn percentile(sorted: &[i64], pct: usize) -> i64 {
    if sorted.is_empty() {
        return 0;
    }
    sorted[((sorted.len() - 1) * pct) / 100]
}

fn key_of(app: &str, control: &str) -> String {
    format!("{app} {control}")
}

/// Records one observed control execution (embodb `observe`) as one journal record.
///
/// # Errors
/// `bad_app`, `bad_control`, `bad_effect`, `manual_full`, `damaged_afford`, body write errors.
pub fn observe(b: &mut Body, obs: &Observation<'_>) -> Result<(), String> {
    observe_at(b, obs, now_ms())
}

/// [`observe`] with an explicit time (tests, imports).
///
/// # Errors
/// As [`observe`].
pub fn observe_at(b: &mut Body, obs: &Observation<'_>, now: i64) -> Result<(), String> {
    check_app(obs.app)?;
    check_control(obs.control)?;
    if obs.effect_summary.is_some_and(|e| !printable(e, 256)) {
        return Err("bad_effect".into());
    }
    let k = key_of(obs.app, obs.control);
    b.stores_change(|r| {
        let old: Option<Stored> = get_as(r, KIND, &k)?;
        if old.is_none() && r.count(KIND) >= MAX_CONTROLS {
            return Err("manual_full".into());
        }
        let mut s = old.unwrap_or_default();
        s.samples.push(i64::from(obs.settle_ms).clamp(0, 120_000));
        if s.samples.len() > MAX_SETTLE_HIST {
            let drop_n = s.samples.len() - MAX_SETTLE_HIST;
            s.samples.drain(0..drop_n);
        }
        // SECURITY: saturating counters (CWE-190).
        s.uses = s.uses.saturating_add(1);
        s.state_changed = s.state_changed.saturating_add(i64::from(obs.state_changed));
        s.reversible_ok = s.reversible_ok.saturating_add(i64::from(obs.reversible));
        s.irreversible_seen = s.irreversible_seen.saturating_add(i64::from(!obs.reversible));
        s.network_seen = s.network_seen.saturating_add(i64::from(obs.network_seen));
        s.files_touched = s.files_touched.saturating_add(i64::from(obs.files_touched));
        if let Some(e) = obs.effect_summary {
            s.last_effect = Some(e.to_string());
        }
        s.updated_ms = now;
        Ok(((), vec![RecSet::put(KIND, &k, to_value(&s)?)]))
    })
}

fn entry(app: &str, control: &str, s: Stored) -> AffordanceEntry {
    let mut samples = s.samples;
    samples.sort_unstable();
    // Conservative prior: 1 reversible vs 1 irreversible until observed outcomes dominate (as embodb).
    let p_reversible = (s.reversible_ok as f64 + 1.0) / (s.uses as f64 + 2.0);
    AffordanceEntry {
        app: app.into(),
        control: control.into(),
        uses: s.uses,
        state_changed_count: s.state_changed,
        reversible_count: s.reversible_ok,
        irreversible_count: s.irreversible_seen,
        network_count: s.network_seen,
        files_touched_total: s.files_touched,
        p50_settle_ms: percentile(&samples, 50),
        p95_settle_ms: percentile(&samples, 95),
        p_reversible,
        last_effect: s.last_effect,
    }
}

/// The learned entry for `(app, control)` (embodb `get`).
///
/// # Errors
/// `bad_app`, `bad_control`, `damaged_afford`, body read errors.
pub fn get(b: &Body, app: &str, control: &str) -> Result<Option<AffordanceEntry>, String> {
    check_app(app)?;
    check_control(control)?;
    Ok(get_as::<Stored>(b.stores()?, KIND, &key_of(app, control))?.map(|s| entry(app, control, s)))
}

/// Predicts whether acting on `(app, control)` is reversible (embodb `predict_reversible`): unknown controls and
/// controls that touched the network always need confirmation.
///
/// # Errors
/// As [`get`].
pub fn predict_reversible(b: &Body, app: &str, control: &str) -> Result<ReversibilityPrediction, String> {
    let Some(e) = get(b, app, control)? else {
        return Ok(ReversibilityPrediction {
            app: app.into(),
            control: control.into(),
            known: false,
            predicted_reversible: false,
            confidence: 0.0,
            p_reversible: 0.5,
            needs_confirmation: true,
            suggested_settle_ms: 500,
        });
    };
    let predicted_reversible = e.irreversible_count == 0 || (e.p_reversible >= 0.75 && e.network_count == 0);
    let confidence = (e.uses as f64 / (e.uses as f64 + 4.0)).clamp(0.0, 1.0);
    // SECURITY: advice errs towards asking the person (OWASP LLM06).
    let needs_confirmation = !predicted_reversible || e.uses < 2 || e.network_count > 0;
    Ok(ReversibilityPrediction {
        app: e.app,
        control: e.control,
        known: true,
        predicted_reversible,
        confidence,
        p_reversible: e.p_reversible,
        needs_confirmation,
        suggested_settle_ms: e.p95_settle_ms.max(50),
    })
}

/// Entries of `app` (or of every app), most used first, then by app and control; `limit` clamped to 1..=500
/// (embodb `list`).
///
/// # Errors
/// `bad_app`, `damaged_afford`, body read errors.
pub fn list(b: &Body, app: Option<&str>, limit: usize) -> Result<Vec<AffordanceEntry>, String> {
    if let Some(a) = app {
        check_app(a)?;
    }
    let prefix = app.map_or(String::new(), |a| format!("{a} "));
    let mut rows = Vec::new();
    for (k, v) in b.stores()?.scan(KIND, &prefix, usize::MAX) {
        let s: Stored = serde_json::from_value(v).map_err(|_| "damaged_afford".to_string())?;
        let (a, c) = k.split_once(' ').ok_or_else(|| "damaged_afford".to_string())?;
        rows.push((a.to_string(), c.to_string(), s));
    }
    // ORDER BY uses DESC, app, control (byte order, as SQLite's BINARY collation).
    rows.sort_by(|x, y| y.2.uses.cmp(&x.2.uses).then_with(|| (&x.0, &x.1).cmp(&(&y.0, &y.1))));
    Ok(rows
        .into_iter()
        .take(limit.clamp(1, 500))
        .map(|(a, c, s)| entry(&a, &c, s))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(std::path::PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("nxdb-afford-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Tmp(d)
    }
    fn obs<'a>(app: &'a str, control: &'a str, reversible: bool, net: bool, settle: u32) -> Observation<'a> {
        Observation {
            app,
            control,
            state_changed: true,
            files_touched: 1,
            network_seen: net,
            reversible,
            settle_ms: settle,
            effect_summary: Some("dialog opened"),
        }
    }

    /// nexus-embodb's EMB-20 test flow on a body: unknown asks, a reversible control learns, a sender stays gated.
    #[test]
    fn emb20_predictions_learn_from_outcomes_and_survive_reopen() {
        let t = tmp("flow");
        let mut b = Body::create(&t.0).unwrap();
        let p = predict_reversible(&b, "mail", "btn:Send").unwrap();
        assert!(!p.known && p.needs_confirmation && p.suggested_settle_ms == 500);
        for ms in [100, 200, 300, 400] {
            observe(&mut b, &obs("mail", "btn:Bold", true, false, ms)).unwrap();
        }
        let p = predict_reversible(&b, "mail", "btn:Bold").unwrap();
        assert!(p.known && p.predicted_reversible && !p.needs_confirmation);
        assert_eq!(p.confidence, 0.5);
        assert_eq!(p.p_reversible, 5.0 / 6.0);
        assert_eq!(p.suggested_settle_ms, 300, "p95 index (3 * 95) / 100 = 2");
        observe(&mut b, &obs("mail", "btn:Send", false, true, 900)).unwrap();
        observe(&mut b, &obs("mail", "btn:Send", true, true, 50)).unwrap();
        let p = predict_reversible(&b, "mail", "btn:Send").unwrap();
        assert!(!p.predicted_reversible && p.needs_confirmation);
        let before = list(&b, None, 10).unwrap();
        assert_eq!(
            before.iter().map(|e| e.control.as_str()).collect::<Vec<_>>(),
            ["btn:Bold", "btn:Send"]
        );
        drop(b);
        let b = Body::open(&t.0).unwrap();
        assert_eq!(list(&b, Some("mail"), 0).unwrap(), before[..1], "limit clamps to 1");
        assert_eq!(list(&b, None, 10).unwrap(), before);
    }

    #[test]
    fn samples_are_bounded_and_clamped_and_input_is_checked() {
        let t = tmp("bound");
        let mut b = Body::create(&t.0).unwrap();
        for i in 0..200u32 {
            observe(&mut b, &obs("x", "c", true, false, i * 1000)).unwrap();
        }
        let e = get(&b, "x", "c").unwrap().unwrap();
        assert_eq!(e.uses, 200);
        assert_eq!(e.p95_settle_ms, 120_000, "clamped to 120 s");
        let s: Stored = get_as(b.stores().unwrap(), KIND, "x c").unwrap().unwrap();
        assert_eq!(s.samples.len(), MAX_SETTLE_HIST);
        let seq = b.status().unwrap().seq;
        assert_eq!(
            observe(&mut b, &obs("a b", "c", true, false, 1)).unwrap_err(),
            "bad_app"
        );
        assert_eq!(
            observe(&mut b, &obs("a", "c\u{7}", true, false, 1)).unwrap_err(),
            "bad_control"
        );
        let mut o = obs("a", "c", true, false, 1);
        o.effect_summary = Some("");
        assert_eq!(observe(&mut b, &o).unwrap_err(), "bad_effect");
        assert_eq!(b.status().unwrap().seq, seq);
        b.stores_write(vec![RecSet::put(KIND, "a c", serde_json::json!(1))])
            .unwrap();
        assert_eq!(get(&b, "a", "c").unwrap_err(), "damaged_afford");
    }
}
