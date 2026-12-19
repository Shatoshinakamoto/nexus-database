// =============================================================================
// File: crates/nxdb/src/body_preferences.rs
// Purpose: NXDB-58.22 (EMB-22 of nexus-embodb carried into NXDB, plan section 2.16): the preference ledger of an
//          embodied body. Every user correction ("no, put invoices in Finance") creates or reinforces a scoped
//          preference `(scope, key) -> value` with its evidence; a contradiction weakens an option; weights decay
//          with a half-life; `explain` answers "why did you pick that?" with every option, its decayed score and its
//          evidence; `forget` removes a `(scope, key)` with all of its evidence.
//          Same operations, checks, limits, error codes, decay arithmetic (same f64 operations in the same order)
//          and ordering as nexus-embodb `preferences.rs`. What NXDB changes: preferences are records of the body's
//          store faculty (body_records.rs), so every learn / contradict / forget is one record of the body's
//          hash-chained journal (verified with the body, readable as of a past moment) instead of rows of a
//          separate SQLite file. `forget_exact` adds `Body::trim`, so the forgotten values leave the journal too.
// Inputs:  scope / key identifiers, values and evidence text from the agent or the person (UNTRUSTED), times.
// Outputs: [`PreferenceView`] lists with decayed scores and evidence (newest first).
// Store layout (records kinds):
//   - `pref`      key `<scope> <key> <value>` -> [`Stored`] (id, weights, half-life, updated time). Scope and key
//                 hold no space (identifier rule), so a prefix scan of `<scope> ` / `<scope> <key> ` is embodb's
//                 `WHERE scope=? [AND pref_key=?]`.
//   - `pref_ev`   key `<pref id:020>/<evidence id:020>` -> [`EvidenceItem`] (at most 32 per preference: older
//                 evidence is deleted in the same record, as embodb's trim).
//   - `pref_meta` key `ids` -> next preference and evidence ids (embodb's AUTOINCREMENT).
// Security controls:
//   - Input validation (CWE-20): scope and key 1..64 of `[A-Za-z0-9._:/*-]`, value 1..256 and evidence 1..512
//     printable bytes without control characters, half-life 0.01..=3650 days and finite (as embodb).
//   - Bounds (CWE-400, CWE-770): at most 20,000 preferences (`prefs_full`), 32 evidence items each, weights capped
//     at 10,000.
//   - Privacy (CWE-200, CWE-359): `forget` deletes the preference and every evidence item in one journal record;
//     `forget_exact` also trims the journal so the old text is gone from disk (embodb's `secure_delete=ON`).
//   - Fail closed (CWE-703): a stored value of the wrong shape is an error (`damaged_pref`), never a default.
//   - Errors are fixed short codes (CWE-209).
// Dependencies: serde, serde_json (pinned); crate::body, crate::body_records, crate::body_receipts (`printable`,
//          `now_ms`).
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_receipts::{now_ms, printable};
use crate::body_records::{get_as, to_value, RecSet, RecordsView};

/// Records kind of the preferences.
pub const KIND: &str = "pref";
/// Records kind of the evidence items.
pub const KIND_EV: &str = "pref_ev";
/// Records kind of the id counters.
pub const KIND_META: &str = "pref_meta";
/// Default preference half-life (30 days in milliseconds), as nexus-embodb.
pub const DEFAULT_HALF_LIFE_MS: f64 = 30.0 * 86_400_000.0;
/// Most preferences one body keeps, as nexus-embodb.
pub const MAX_PREFS: usize = 20_000;
/// Most evidence items kept per preference (newest), as nexus-embodb.
pub const MAX_EVIDENCE_PER_PREF: usize = 32;

/// One evidence record behind a preference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceItem {
    pub kind: String,
    pub summary: String,
    pub at_ms: i64,
}

/// An option with its decayed score and its evidence (newest first), as nexus-embodb `PreferenceView`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PreferenceView {
    pub scope: String,
    pub key: String,
    pub value: String,
    pub raw_support: f64,
    pub contradictions: f64,
    pub decayed_score: f64,
    pub half_life_days: f64,
    pub updated_ms: i64,
    pub evidence: Vec<EvidenceItem>,
}

/// The stored value of one option (kind `pref`). Weights and half-life are kept as their IEEE-754 bit patterns
/// (`f64::to_bits`): a JSON decimal does not always parse back to the same last bit, and the decay arithmetic
/// must continue from exactly the value embodb's REAL column holds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    id: i64,
    #[serde(with = "f64_bits")]
    ok: f64,
    #[serde(with = "f64_bits")]
    cw: f64,
    #[serde(with = "f64_bits")]
    hl: f64,
    upd: i64,
}

/// Serde adapter: an `f64` as its exact bit pattern (`u64`), so a stored weight reads back bit for bit.
pub(crate) mod f64_bits {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &f64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(v.to_bits())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
        u64::deserialize(d).map(f64::from_bits)
    }
}

/// Next ids (kind `pref_meta`, key `ids`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ids {
    pref: i64,
    ev: i64,
}

/// Identifier rule for scope and key, as nexus-embodb `check_ident` (no space, so keys split unambiguously).
fn check_ident(s: &str, max: usize, code: &str) -> Result<(), String> {
    let ok = !s.is_empty() && s.len() <= max && s.chars().all(|c| c.is_ascii_alphanumeric() || "._:-/*".contains(c));
    if ok {
        Ok(())
    } else {
        Err(code.to_string())
    }
}

fn check_text(value: &str, evidence: &str) -> Result<(), String> {
    // SECURITY: bounded printable text without control characters (CWE-20, CWE-117).
    if !printable(value, 256) || !printable(evidence, 512) {
        return Err("bad_preference".into());
    }
    Ok(())
}

fn pref_key(scope: &str, key: &str, value: &str) -> String {
    format!("{scope} {key} {value}")
}

fn ev_prefix(id: i64) -> String {
    format!("{id:020}/")
}

fn ids(r: &dyn RecordsView) -> Result<Ids, String> {
    Ok(get_as(r, KIND_META, "ids")?.unwrap_or_default())
}

/// Sets that add one evidence item to `pref_id` and drop the oldest beyond 32 (embodb `push_evidence`).
fn push_evidence(
    r: &dyn RecordsView,
    ids: &mut Ids,
    pref_id: i64,
    kind: &str,
    summary: &str,
    now: i64,
    sets: &mut Vec<RecSet>,
) -> Result<(), String> {
    ids.ev += 1;
    let item = EvidenceItem {
        kind: kind.into(),
        summary: summary.into(),
        at_ms: now,
    };
    let prefix = ev_prefix(pref_id);
    sets.push(RecSet::put(
        KIND_EV,
        &format!("{prefix}{:020}", ids.ev),
        to_value(&item)?,
    ));
    let have = r.scan(KIND_EV, &prefix, usize::MAX);
    // Existing items are in id order; with the new one there are have.len() + 1, keep the newest 32.
    let drop = (have.len() + 1).saturating_sub(MAX_EVIDENCE_PER_PREF);
    for (k, _) in have.iter().take(drop) {
        sets.push(RecSet::del(KIND_EV, k));
    }
    Ok(())
}

/// Learns or reinforces a preference from a correction or explicit choice at the current time.
///
/// # Errors
/// As [`learn_at`].
pub fn learn(
    b: &mut Body,
    scope: &str,
    key: &str,
    value: &str,
    evidence: &str,
    half_life_days: Option<f64>,
) -> Result<(), String> {
    learn_at(b, scope, key, value, evidence, half_life_days, now_ms())
}

/// Learns or reinforces a preference at `now` (embodb `learn_at`): an existing option's weight decays to `now` and
/// gains 1 (capped at 10,000); a new option starts at 1. The half-life given replaces the stored one.
///
/// # Errors
/// `bad_scope`, `bad_key`, `bad_preference`, `bad_half_life`, `prefs_full`, `damaged_pref`, body write errors.
pub fn learn_at(
    b: &mut Body,
    scope: &str,
    key: &str,
    value: &str,
    evidence: &str,
    half_life_days: Option<f64>,
    now: i64,
) -> Result<(), String> {
    check_ident(scope, 64, "bad_scope")?;
    check_ident(key, 64, "bad_key")?;
    check_text(value, evidence)?;
    let hl_ms = match half_life_days {
        Some(d) => {
            // SECURITY: finite and bounded (CWE-20); NaN or infinity never reach the decay arithmetic.
            if !d.is_finite() || !(0.01..=3650.0).contains(&d) {
                return Err("bad_half_life".into());
            }
            d * 86_400_000.0
        }
        None => DEFAULT_HALF_LIFE_MS,
    };
    let pk = pref_key(scope, key, value);
    b.stores_change(|r| {
        let mut ids = ids(r)?;
        let mut sets = Vec::new();
        let stored = match get_as::<Stored>(r, KIND, &pk)? {
            Some(s) => {
                let age = (now - s.upd).max(0) as f64;
                let decayed = s.ok * 0.5f64.powf(age / s.hl.max(1.0));
                let next_w = (decayed + 1.0).min(10_000.0);
                Stored {
                    ok: next_w,
                    hl: hl_ms,
                    upd: now,
                    ..s
                }
            }
            None => {
                if r.count(KIND) >= MAX_PREFS {
                    return Err("prefs_full".into());
                }
                ids.pref += 1;
                Stored {
                    id: ids.pref,
                    ok: 1.0,
                    cw: 0.0,
                    hl: hl_ms,
                    upd: now,
                }
            }
        };
        sets.push(RecSet::put(KIND, &pk, to_value(&stored)?));
        push_evidence(r, &mut ids, stored.id, "correction", evidence, now, &mut sets)?;
        sets.push(RecSet::put(KIND_META, "ids", to_value(&ids)?));
        Ok(((), sets))
    })
}

/// Records a contradiction against an existing option at the current time.
///
/// # Errors
/// As [`contradict_at`].
pub fn contradict(b: &mut Body, scope: &str, key: &str, value: &str, evidence: &str) -> Result<bool, String> {
    contradict_at(b, scope, key, value, evidence, now_ms())
}

/// Records a contradiction against an existing option `value` at `now` (embodb `contradict_at`): both weights
/// decay to `now`, the contradiction weight gains 1. Returns false (and writes nothing) for an unknown option.
///
/// # Errors
/// `bad_scope`, `bad_key`, `bad_preference`, `damaged_pref`, body write errors.
pub fn contradict_at(
    b: &mut Body,
    scope: &str,
    key: &str,
    value: &str,
    evidence: &str,
    now: i64,
) -> Result<bool, String> {
    check_ident(scope, 64, "bad_scope")?;
    check_ident(key, 64, "bad_key")?;
    check_text(value, evidence)?;
    let pk = pref_key(scope, key, value);
    // Unknown option: nothing to write (a change with no sets would be refused by the body).
    if get_as::<Stored>(b.stores()?, KIND, &pk)?.is_none() {
        return Ok(false);
    }
    b.stores_change(|r| {
        let Some(s) = get_as::<Stored>(r, KIND, &pk)? else {
            return Ok((false, Vec::new()));
        };
        let mut ids = ids(r)?;
        let age = (now - s.upd).max(0) as f64;
        let factor = 0.5f64.powf(age / s.hl.max(1.0));
        let new_cw = (s.cw * factor + 1.0).min(10_000.0);
        let new_ok = s.ok * factor;
        let stored = Stored {
            ok: new_ok,
            cw: new_cw,
            upd: now,
            ..s
        };
        let mut sets = vec![RecSet::put(KIND, &pk, to_value(&stored)?)];
        push_evidence(r, &mut ids, s.id, "contradiction", evidence, now, &mut sets)?;
        sets.push(RecSet::put(KIND_META, "ids", to_value(&ids)?));
        Ok((true, sets))
    })
}

/// The winning option for `(scope, key)` at the current time, if its decayed score is at least 0.1.
///
/// # Errors
/// As [`explain_at`].
pub fn preferred(b: &Body, scope: &str, key: &str) -> Result<Option<PreferenceView>, String> {
    preferred_at(b, scope, key, now_ms())
}

/// The winning option for `(scope, key)` at `now`, if its decayed score is at least 0.1 (embodb `preferred_at`).
///
/// # Errors
/// As [`explain_at`].
pub fn preferred_at(b: &Body, scope: &str, key: &str, now: i64) -> Result<Option<PreferenceView>, String> {
    let mut all = explain_at(b, scope, key, now)?;
    all.retain(|p| p.decayed_score >= 0.1);
    Ok(all.into_iter().next())
}

/// Every option learned for `(scope, key)`, strongest first, with evidence (embodb `explain_at`).
///
/// # Errors
/// `bad_scope`, `bad_key`, `damaged_pref`, `damaged_pref_ev`, body read errors.
pub fn explain_at(b: &Body, scope: &str, key: &str, now: i64) -> Result<Vec<PreferenceView>, String> {
    check_ident(scope, 64, "bad_scope")?;
    check_ident(key, 64, "bad_key")?;
    fetch(b.stores()?, &format!("{scope} {key} "), true, now)
}

/// Every preference (optionally of one scope), strongest first (embodb `list`).
///
/// # Errors
/// `bad_scope`, `damaged_pref`, `damaged_pref_ev`, body read errors.
pub fn list(b: &Body, scope: Option<&str>, now: i64) -> Result<Vec<PreferenceView>, String> {
    if let Some(s) = scope {
        check_ident(s, 64, "bad_scope")?;
    }
    let prefix = scope.map_or(String::new(), |s| format!("{s} "));
    fetch(b.stores()?, &prefix, scope.is_some(), now)
}

/// Forgets every option and evidence item under `(scope, key)` in one journal record; returns how many options
/// were removed (embodb `forget`). The old values stay in the journal's history until [`forget_exact`] or
/// `Body::trim`.
///
/// # Errors
/// `bad_scope`, `bad_key`, `damaged_pref`, body write errors.
pub fn forget(b: &mut Body, scope: &str, key: &str) -> Result<usize, String> {
    check_ident(scope, 64, "bad_scope")?;
    check_ident(key, 64, "bad_key")?;
    let prefix = format!("{scope} {key} ");
    if b.stores()?.scan(KIND, &prefix, 1).is_empty() {
        return Ok(0);
    }
    b.stores_change(|r| {
        let mut sets = Vec::new();
        let opts = r.scan(KIND, &prefix, usize::MAX);
        for (k, v) in &opts {
            let s: Stored = serde_json::from_value(v.clone()).map_err(|_| "damaged_pref".to_string())?;
            sets.push(RecSet::del(KIND, k));
            for (ek, _) in r.scan(KIND_EV, &ev_prefix(s.id), usize::MAX) {
                sets.push(RecSet::del(KIND_EV, &ek));
            }
        }
        Ok((opts.len(), sets))
    })
}

/// [`forget`], then `Body::trim`: the forgotten text is removed from the journal and old bases too (exact
/// forgetting, as embodb's `secure_delete`). Trimming drops the whole body's history before now.
///
/// # Errors
/// As [`forget`] and `Body::trim`.
///
/// # Security
/// Privacy (CWE-359): after this call no file of the body holds the forgotten values.
pub fn forget_exact(b: &mut Body, scope: &str, key: &str) -> Result<usize, String> {
    let n = forget(b, scope, key)?;
    if n > 0 {
        b.trim()?;
    }
    Ok(n)
}

/// Builds views for the options under `prefix` in embodb's order: decayed score descending, then newest update;
/// ties keep SQLite's row order (index order `(scope, key, id)` when a scope is given, else id order).
fn fetch(r: &dyn RecordsView, prefix: &str, by_index: bool, now: i64) -> Result<Vec<PreferenceView>, String> {
    let mut rows: Vec<(String, String, String, Stored)> = Vec::new();
    for (k, v) in r.scan(KIND, prefix, usize::MAX) {
        let s: Stored = serde_json::from_value(v).map_err(|_| "damaged_pref".to_string())?;
        // Keys are `<scope> <key> <value>`; scope and key hold no space.
        let mut it = k.splitn(3, ' ');
        let (Some(sc), Some(ky), Some(val)) = (it.next(), it.next(), it.next()) else {
            return Err("damaged_pref".into());
        };
        rows.push((sc.into(), ky.into(), val.into(), s));
    }
    if by_index {
        rows.sort_by(|a, b| (&a.0, &a.1, a.3.id).cmp(&(&b.0, &b.1, b.3.id)));
    } else {
        rows.sort_by_key(|x| x.3.id);
    }
    let mut out = Vec::with_capacity(rows.len());
    for (sc, k, val, s) in rows {
        let age = (now - s.upd).max(0) as f64;
        let factor = 0.5f64.powf(age / s.hl.max(1.0));
        let eff_ok = s.ok * factor;
        let eff_cw = s.cw * factor;
        let decayed_score = (eff_ok - 0.75 * eff_cw).max(0.0);
        let mut evidence = Vec::new();
        for (_, v) in r.scan(KIND_EV, &ev_prefix(s.id), usize::MAX).into_iter().rev() {
            evidence.push(serde_json::from_value(v).map_err(|_| "damaged_pref_ev".to_string())?);
        }
        out.push(PreferenceView {
            scope: sc,
            key: k,
            value: val,
            raw_support: eff_ok,
            contradictions: eff_cw,
            decayed_score,
            half_life_days: s.hl / 86_400_000.0,
            updated_ms: s.upd,
            evidence,
        });
    }
    out.sort_by(|a, b| {
        b.decayed_score
            .partial_cmp(&a.decayed_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.updated_ms.cmp(&a.updated_ms))
    });
    Ok(out)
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
        let d = std::env::temp_dir().join(format!("nxdb-prefs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Tmp(d)
    }

    /// nexus-embodb tests/part2.rs `emb22_preferences_and_emb23_receipts` (preference part), plus reopen and the
    /// numbers behind it.
    #[test]
    fn emb22_correction_wins_after_decay_and_forget_removes_both() {
        let t = tmp("flow");
        let mut b = Body::create(&t.0).unwrap();
        let t0 = 1_700_000_000_000i64;
        learn_at(
            &mut b,
            "billing",
            "folder",
            "Receipts",
            "user first saved here",
            Some(10.0),
            t0,
        )
        .unwrap();
        let t1 = t0 + 20 * 86_400_000i64;
        assert!(contradict_at(
            &mut b,
            "billing",
            "folder",
            "Receipts",
            "no, invoices belong in Finance",
            t1
        )
        .unwrap());
        learn_at(
            &mut b,
            "billing",
            "folder",
            "Finance",
            "user moved invoice PDF",
            Some(30.0),
            t1,
        )
        .unwrap();
        let top = preferred_at(&b, "billing", "folder", t1 + 1000).unwrap().unwrap();
        assert_eq!(top.value, "Finance");
        assert!(!top.evidence.is_empty());
        // Receipts: 1 decayed two half-lives = 0.25, contradiction 1 -> score max(0.25 - 0.75, 0) = 0.
        let all = explain_at(&b, "billing", "folder", t1).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(
            (all[1].value.as_str(), all[1].raw_support, all[1].decayed_score),
            ("Receipts", 0.25, 0.0)
        );
        assert_eq!(all[1].evidence[0].kind, "contradiction");
        assert!(!contradict_at(&mut b, "billing", "folder", "Nope", "x", t1).unwrap());
        drop(b);
        let mut b = Body::open_rw(&t.0).unwrap();
        assert_eq!(explain_at(&b, "billing", "folder", t1).unwrap(), all);
        assert_eq!(list(&b, None, t1).unwrap().len(), 2);
        assert_eq!(forget(&mut b, "billing", "folder").unwrap(), 2);
        assert!(list(&b, Some("billing"), t1).unwrap().is_empty());
        assert_eq!(
            b.stores().unwrap().count(KIND_EV),
            0,
            "evidence goes with its preference"
        );
        assert_eq!(forget(&mut b, "billing", "folder").unwrap(), 0);
    }

    #[test]
    fn evidence_is_capped_and_weights_capped_and_ordering_matches() {
        let t = tmp("cap");
        let mut b = Body::create(&t.0).unwrap();
        for i in 0..40 {
            learn_at(&mut b, "s", "k", "v", &format!("ev {i}"), None, 1000 + i).unwrap();
        }
        let v = &explain_at(&b, "s", "k", 1040).unwrap()[0];
        assert_eq!(v.evidence.len(), MAX_EVIDENCE_PER_PREF);
        assert_eq!(v.evidence[0].summary, "ev 39", "newest first");
        assert_eq!(v.evidence[31].summary, "ev 8");
        assert_eq!(b.stores().unwrap().count(KIND_EV), MAX_EVIDENCE_PER_PREF);
        // Ties (same score and time) keep id order, as SQLite's row order.
        learn_at(&mut b, "s", "t", "b", "x", None, 5).unwrap();
        learn_at(&mut b, "s", "t", "a", "x", None, 5).unwrap();
        let vals: Vec<_> = explain_at(&b, "s", "t", 5)
            .unwrap()
            .into_iter()
            .map(|p| p.value)
            .collect();
        assert_eq!(vals, ["b", "a"]);
    }

    /// Weights survive the journal bit for bit (a decimal round trip can move the last bit).
    #[test]
    fn weights_read_back_bit_for_bit() {
        let t = tmp("bits");
        let mut b = Body::create(&t.0).unwrap();
        let mut now = 1_800_000_000_000i64;
        for i in 0..50 {
            now += 7_919_000 * (i % 13 + 1);
            learn_at(&mut b, "s", "k", "v", "e", Some(1.0 + (i % 17) as f64), now).unwrap();
        }
        let before = explain_at(&b, "s", "k", now).unwrap();
        drop(b);
        let b = Body::open(&t.0).unwrap();
        let after = explain_at(&b, "s", "k", now).unwrap();
        assert_eq!(before[0].raw_support.to_bits(), after[0].raw_support.to_bits());
    }

    #[test]
    fn hostile_input_is_refused_and_writes_nothing() {
        let t = tmp("bad");
        let mut b = Body::create(&t.0).unwrap();
        let seq = b.status().unwrap().seq;
        let cases = [
            ("bad scope", "k", "v", "e", None, "bad_scope"),
            ("s", "k k", "v", "e", None, "bad_key"),
            ("s", "k", "v\u{1b}[2J", "e", None, "bad_preference"),
            ("s", "k", "v", "", None, "bad_preference"),
            ("s", "k", "v", "e", Some(f64::NAN), "bad_half_life"),
            ("s", "k", "v", "e", Some(0.001), "bad_half_life"),
            ("s", "k", "v", "e", Some(4000.0), "bad_half_life"),
        ];
        for (s, k, v, e, h, code) in cases {
            assert_eq!(learn_at(&mut b, s, k, v, e, h, 1).unwrap_err(), code, "{s} {k} {v}");
        }
        assert_eq!(explain_at(&b, &"s".repeat(65), "k", 1).unwrap_err(), "bad_scope");
        assert_eq!(b.status().unwrap().seq, seq);
        // A damaged stored value is an error, never a default.
        b.stores_write(vec![RecSet::put(KIND, "s k v", serde_json::json!("junk"))])
            .unwrap();
        assert_eq!(explain_at(&b, "s", "k", 1).unwrap_err(), "damaged_pref");
    }

    #[test]
    fn forget_exact_removes_the_text_from_every_file() {
        let t = tmp("exact");
        let mut b = Body::create(&t.0).unwrap();
        learn_at(&mut b, "mail", "sig", "SECRET-SIGNATURE-TEXT", "typed it", None, 1).unwrap();
        b.fold().unwrap();
        learn_at(&mut b, "mail", "lang", "en", "x", None, 2).unwrap();
        assert_eq!(forget_exact(&mut b, "mail", "sig").unwrap(), 1);
        drop(b);
        for e in std::fs::read_dir(&t.0).unwrap().flatten() {
            if e.path().is_file() {
                let bytes = std::fs::read(e.path()).unwrap();
                assert!(
                    !bytes.windows(21).any(|w| w == b"SECRET-SIGNATURE-TEXT"),
                    "{} still holds the forgotten value",
                    e.path().display()
                );
            }
        }
        let b = Body::open(&t.0).unwrap();
        assert_eq!(list(&b, None, 3).unwrap().len(), 1);
        assert!(Body::verify(&t.0).is_ok());
    }
}
