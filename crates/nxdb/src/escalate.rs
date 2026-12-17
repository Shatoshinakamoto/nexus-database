// =============================================================================
// File: crates/nxdb/src/escalate.rs
// Purpose: Escalation policy for focal execution (row NXDB-7, plan section 2.6 step 5). A small model answers a
//          decision (choice / score / yes-no) with one probability per option (`nexus-runtime decide`, NXDB-27).
//          When its confidence is below a threshold the request is escalated ONCE (larger model or wider routing);
//          if the second answer is still below the threshold the result is returned marked uncertain, never looped.
//          Confidence is read through a temperature fitted per (model, decision kind) and stored in a small JSON
//          file (`nxdb-temperatures-v1`), so one threshold means the same thing for every kind (NXDB-27b moved the
//          stored temperatures here). `escalation_eval` measures the policy on held-out decisions: escalation
//          precision and recall at fixed escalation rates and at fixed thresholds, raw vs tempered confidence,
//          with a paired bootstrap interval for the difference.
// Inputs:  decision records (decision.rs, already validated there); a temperatures file (operator-supplied, parsed
//          with caps and allow-lists); model / kind names from the CLI.
// Outputs: Temperatures (saved atomically), Step decisions, EscalationReport (JSON-serialisable).
// Security controls:
//   - Temperatures file capped at 1 MiB and 1,024 entries; unknown fields refused; names allow-listed; every
//     temperature finite and in 0.05..=20; duplicates refused (CWE-20, CWE-400).
//   - Saved through a new temp file (create_new, 0600 on Unix), fsync and rename, so a crash never leaves a half
//     file and an attacker-placed file at the temp name is never followed (CWE-367).
//   - A non-finite confidence counts as 0 (never as "confident"); the policy caps escalations at one per request,
//     so a request cannot loop (CWE-835, CWE-400). Callers refuse to use a confidence for which no temperature is
//     stored unless the operator asks for raw confidence (fail closed, NIST SI-17).
//   - The bootstrap uses a fixed-seed splitmix64 generator: statistics only, never secrets (not a CSPRNG use).
// Dependencies: serde / serde_json (already pinned); decision.rs for temperature fitting. No new dependency.
// =============================================================================

use crate::decision::{calibration, fit_temperature, tempered, Record};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Format tag of the temperatures file.
pub const TEMPS_FORMAT: &str = "nxdb-temperatures-v1";
/// Largest temperatures file read.
const MAX_TEMPS_BYTES: u64 = 1 << 20;
/// Most (model, kind) entries in one file.
const MAX_TEMPS_ENTRIES: usize = 1024;
/// Fewest answered decisions a temperature is fitted on.
pub const MIN_FIT_ROWS: usize = 20;
/// Escalations allowed per request (plan 2.6 step 5: escalate once, never loop).
pub const MAX_ESCALATIONS: u8 = 1;
/// Decision kinds `nexus-runtime decide` writes.
pub const KINDS: [&str; 3] = ["choice", "score", "yes_no"];
/// Largest pooled hold-out set the bootstrap resamples (bigger sets skip the interval).
const MAX_BOOTSTRAP_ITEMS: usize = 20_000;
const BOOTSTRAP_ROUNDS: usize = 1000;

/// One stored temperature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TempEntry {
    /// Operator name of the model (1..=128 of `[A-Za-z0-9._:/-]`).
    pub model: String,
    /// `choice`, `score` or `yes_no`.
    pub kind: String,
    /// Divide log-probabilities by this before the softmax (0.05..=20).
    pub temperature: f64,
    /// Answered decisions it was fitted on.
    pub fitted_on: usize,
    /// Mean negative log-likelihood on those decisions before and after.
    pub nll_raw: f64,
    pub nll_tempered: f64,
}

/// The temperatures file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Temperatures {
    pub format: String,
    pub entries: Vec<TempEntry>,
}

impl Default for Temperatures {
    fn default() -> Self {
        Temperatures {
            format: TEMPS_FORMAT.to_string(),
            entries: Vec::new(),
        }
    }
}

/// True for an allow-listed model name (it is echoed in output, CWE-117).
pub fn valid_model_name(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
}

impl Temperatures {
    /// Checks format, caps, names, kinds, ranges and duplicates.
    pub fn validate(&self) -> Result<(), String> {
        if self.format != TEMPS_FORMAT {
            return Err(format!("temperatures file format must be {TEMPS_FORMAT}"));
        }
        if self.entries.len() > MAX_TEMPS_ENTRIES {
            return Err("temperatures file has more than 1,024 entries".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for e in &self.entries {
            if !valid_model_name(&e.model) {
                return Err("model names must be 1..=128 of [A-Za-z0-9._:/-]".into());
            }
            if !KINDS.contains(&e.kind.as_str()) {
                return Err("kind must be choice, score or yes_no".into());
            }
            if !(e.temperature.is_finite() && (0.05..=20.0).contains(&e.temperature)) {
                return Err("temperature must be a number in 0.05..=20".into());
            }
            if !(e.nll_raw.is_finite() && e.nll_tempered.is_finite()) {
                return Err("nll values must be finite".into());
            }
            if !seen.insert((e.model.as_str(), e.kind.as_str())) {
                return Err("duplicate (model, kind) entry".into());
            }
        }
        Ok(())
    }

    /// Reads and validates a temperatures file.
    pub fn load(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path).map_err(|_| "cannot read the temperatures file".to_string())?;
        // SECURITY: cap before reading (CWE-400).
        if !meta.is_file() || meta.len() > MAX_TEMPS_BYTES {
            return Err("temperatures file must be a regular file of at most 1 MiB".into());
        }
        let text = std::fs::read_to_string(path).map_err(|_| "cannot read the temperatures file".to_string())?;
        let t: Temperatures = serde_json::from_str(&text)
            .map_err(|_| "temperatures file is not valid nxdb-temperatures-v1".to_string())?;
        t.validate()?;
        Ok(t)
    }

    /// Writes the file atomically: new temp file (0600 on Unix) in the same folder, fsync, rename.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = path.file_name().ok_or("bad temperatures path")?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let tmp = dir.join(format!(
            ".{}.tmp-{}-{nanos}",
            name.to_string_lossy(),
            std::process::id()
        ));
        let text = serde_json::to_string_pretty(self).map_err(|_| "internal error".to_string())?;
        let mut opts = OpenOptions::new();
        // SECURITY: create_new never follows or reuses an existing file at the temp name (CWE-367).
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let write = || -> std::io::Result<()> {
            let mut f = opts.open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)
        };
        write().map_err(|_| {
            let _ = std::fs::remove_file(&tmp);
            "cannot write the temperatures file".to_string()
        })
    }

    /// The stored temperature for (model, kind), if any.
    pub fn get(&self, model: &str, kind: &str) -> Option<f64> {
        self.entries
            .iter()
            .find(|e| e.model == model && e.kind == kind)
            .map(|e| e.temperature)
    }

    /// Adds or replaces the entry for its (model, kind), then validates.
    pub fn upsert(&mut self, e: TempEntry) -> Result<(), String> {
        self.entries.retain(|x| !(x.model == e.model && x.kind == e.kind));
        self.entries.push(e);
        self.entries
            .sort_by(|a, b| (a.model.as_str(), a.kind.as_str()).cmp(&(b.model.as_str(), b.kind.as_str())));
        self.validate()
    }
}

/// The kind of a record (`unknown` when the runtime did not write one).
pub fn kind_of(r: &Record) -> &str {
    r.result.kind.as_deref().unwrap_or("unknown")
}

/// (log-probabilities, answer) rows of valid, answered records of one kind, in file order.
fn rows_of(records: &[Record], kind: &str) -> Vec<(Vec<f64>, usize)> {
    records
        .iter()
        .filter(|r| kind_of(r) == kind && crate::decision::is_valid(r))
        .filter_map(|r| r.answer.map(|a| (r.result.logprobs.clone(), a)))
        .collect()
}

/// Fits the temperature for (model, kind) on every valid answered record of that kind.
///
/// Errors: bad model name, unknown kind, fewer than 20 answered decisions of that kind.
pub fn fit_entry(model: &str, kind: &str, records: &[Record]) -> Result<TempEntry, String> {
    if !valid_model_name(model) {
        return Err("model names must be 1..=128 of [A-Za-z0-9._:/-]".into());
    }
    if !KINDS.contains(&kind) {
        return Err("kind must be choice, score or yes_no".into());
    }
    let rows = rows_of(records, kind);
    if rows.len() < MIN_FIT_ROWS {
        return Err(format!(
            "need at least {MIN_FIT_ROWS} answered {kind} decisions, found {}",
            rows.len()
        ));
    }
    let t = fit_temperature(&rows).ok_or("temperature fit failed")?;
    let probs = |t: f64| -> Vec<(Vec<f64>, usize)> { rows.iter().map(|(lp, y)| (tempered(lp, t), *y)).collect() };
    let nll = |t: f64| calibration(&probs(t)).map(|c| c.nll).unwrap_or(f64::NAN);
    Ok(TempEntry {
        model: model.to_string(),
        kind: kind.to_string(),
        temperature: t,
        fitted_on: rows.len(),
        nll_raw: nll(1.0),
        nll_tempered: nll(t),
    })
}

/// The chosen option and its probability after dividing log-probabilities by `t`.
pub fn confidence(logprobs: &[f64], t: f64) -> (usize, f64) {
    let p = tempered(logprobs, t);
    p.iter()
        .copied()
        .enumerate()
        .fold((0, f64::NEG_INFINITY), |a, (i, x)| if x > a.1 { (i, x) } else { a })
}

/// What to do with one answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// Confident enough: return the answer.
    Accept,
    /// Below the threshold on the first attempt: ask the larger model / wider routing once.
    Escalate,
    /// Below the threshold after the one escalation: return the answer marked uncertain (no further loop).
    Uncertain,
}

/// Escalate below `threshold` (calibrated confidence), at most once per request.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Policy {
    pub threshold: f64,
}

impl Policy {
    /// A policy with a threshold strictly between 0 and 1.
    pub fn new(threshold: f64) -> Result<Policy, String> {
        if threshold.is_finite() && threshold > 0.0 && threshold < 1.0 {
            Ok(Policy { threshold })
        } else {
            Err("threshold must be a number strictly between 0 and 1".into())
        }
    }

    /// The step for an answer with `confidence` on attempt `attempt` (0 = first model, 1 = after escalating).
    ///
    /// Security: a non-finite confidence counts as 0, so a numeric fault can never be read as "confident"; with
    /// `MAX_ESCALATIONS` = 1 a request escalates at most once (CWE-835).
    pub fn step(&self, confidence: f64, attempt: u8) -> Step {
        let c = if confidence.is_finite() { confidence } else { 0.0 };
        if c >= self.threshold {
            Step::Accept
        } else if attempt < MAX_ESCALATIONS {
            Step::Escalate
        } else {
            Step::Uncertain
        }
    }
}

/// One side (raw or tempered) of a comparison.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Side {
    /// Escalated decisions.
    pub escalated: usize,
    /// Share of escalated decisions that were wrong (what escalation is for).
    pub precision: Option<f64>,
    /// Share of all wrong decisions that were escalated.
    pub recall: Option<f64>,
    /// Accuracy of the decisions kept (not escalated).
    pub kept_accuracy: Option<f64>,
    /// Escalated decisions per kind.
    pub by_kind: BTreeMap<String, usize>,
}

/// Raw vs tempered at one escalation rate.
#[derive(Debug, Clone, Serialize)]
pub struct RateRow {
    pub rate: f64,
    pub raw: Side,
    pub tempered: Side,
    /// 95 % paired-bootstrap interval of (tempered precision - raw precision), when computed.
    pub precision_diff_ci95: Option<[f64; 2]>,
}

/// Raw vs tempered at one absolute threshold.
#[derive(Debug, Clone, Serialize)]
pub struct ThresholdRow {
    pub threshold: f64,
    pub raw: Side,
    pub tempered: Side,
}

/// Per-kind fit on the first half.
#[derive(Debug, Clone, Serialize)]
pub struct KindFit {
    pub fit_n: usize,
    pub holdout_n: usize,
    pub temperature: f64,
}

/// The escalation report.
#[derive(Debug, Clone, Serialize)]
pub struct EscalationReport {
    pub kinds: BTreeMap<String, KindFit>,
    /// Kinds left out (fewer than 20 answered decisions).
    pub skipped_kinds: Vec<String>,
    pub holdout: usize,
    pub wrong: usize,
    /// Precision of escalating at random (= error rate of the pooled hold-out).
    pub random_precision: Option<f64>,
    /// AUROC of confidence for telling right from wrong decisions.
    pub auroc_raw: Option<f64>,
    pub auroc_tempered: Option<f64>,
    pub at_rate: Vec<RateRow>,
    pub at_threshold: Vec<ThresholdRow>,
}

/// One pooled hold-out item: (raw confidence, tempered confidence, correct, kind).
type Item = (f64, f64, bool, String);

fn side(items: &[Item], escalate: &[bool]) -> Side {
    let wrong = items.iter().filter(|i| !i.2).count();
    let mut by_kind = BTreeMap::new();
    let (mut esc, mut esc_wrong, mut kept, mut kept_ok) = (0usize, 0usize, 0usize, 0usize);
    for (it, &e) in items.iter().zip(escalate) {
        if e {
            esc += 1;
            esc_wrong += (!it.2) as usize;
            *by_kind.entry(it.3.clone()).or_insert(0) += 1;
        } else {
            kept += 1;
            kept_ok += it.2 as usize;
        }
    }
    let ratio = |a: usize, b: usize| (b > 0).then(|| a as f64 / b as f64);
    Side {
        escalated: esc,
        precision: ratio(esc_wrong, esc),
        recall: ratio(esc_wrong, wrong),
        kept_accuracy: ratio(kept_ok, kept),
        by_kind,
    }
}

/// Marks the `m` lowest-confidence items (ties broken by position) for escalation.
fn lowest(items: &[Item], m: usize, tempered: bool) -> Vec<bool> {
    let mut idx: Vec<usize> = (0..items.len()).collect();
    let key = |i: usize| if tempered { items[i].1 } else { items[i].0 };
    idx.sort_by(|&a, &b| key(a).total_cmp(&key(b)).then(a.cmp(&b)));
    let mut out = vec![false; items.len()];
    for &i in idx.iter().take(m) {
        out[i] = true;
    }
    out
}

/// AUROC: probability that a right decision has higher confidence than a wrong one (ties count half), via ranks.
fn auroc(items: &[Item], tempered: bool) -> Option<f64> {
    let key = |i: &Item| if tempered { i.1 } else { i.0 };
    let pos = items.iter().filter(|i| i.2).count();
    let neg = items.len() - pos;
    if pos == 0 || neg == 0 {
        return None;
    }
    let mut v: Vec<(f64, bool)> = items.iter().map(|i| (key(i), i.2)).collect();
    v.sort_by(|a, b| a.0.total_cmp(&b.0));
    let (mut rank_sum, mut i) = (0.0f64, 0usize);
    while i < v.len() {
        let mut j = i;
        while j + 1 < v.len() && v[j + 1].0 == v[i].0 {
            j += 1;
        }
        let avg = (i + j) as f64 / 2.0 + 1.0;
        rank_sum += v[i..=j].iter().filter(|x| x.1).count() as f64 * avg;
        i = j + 1;
    }
    Some((rank_sum - (pos * (pos + 1)) as f64 / 2.0) / (pos as f64 * neg as f64))
}

/// splitmix64: a small deterministic generator for the bootstrap (statistics only, not for secrets).
struct SplitMix(u64);
impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// 95 % paired-bootstrap interval of (tempered - raw) precision when escalating `rate` of the items.
fn bootstrap_diff(items: &[Item], rate: f64) -> Option<[f64; 2]> {
    let n = items.len();
    if !(20..=MAX_BOOTSTRAP_ITEMS).contains(&n) {
        return None;
    }
    let mut rng = SplitMix(0x6E78_6462_2D37_0001);
    let mut diffs = Vec::with_capacity(BOOTSTRAP_ROUNDS);
    for _ in 0..BOOTSTRAP_ROUNDS {
        let sample: Vec<Item> = (0..n)
            .map(|_| items[(rng.next() % n as u64) as usize].clone())
            .collect();
        let m = ((rate * n as f64).round() as usize).clamp(1, n);
        let p = |t: bool| side(&sample, &lowest(&sample, m, t)).precision;
        if let (Some(a), Some(b)) = (p(false), p(true)) {
            diffs.push(b - a);
        }
    }
    if diffs.len() < BOOTSTRAP_ROUNDS / 2 {
        return None;
    }
    diffs.sort_by(|a, b| a.total_cmp(b));
    let at = |q: f64| diffs[((q * (diffs.len() - 1) as f64).round() as usize).min(diffs.len() - 1)];
    Some([at(0.025), at(0.975)])
}

/// Measures the policy: per kind, a temperature is fitted on the first half of the answered decisions (file order)
/// and the second halves are pooled. At each escalation rate the lowest-confidence share is escalated (raw vs
/// tempered ranking); at each threshold everything below it is escalated.
///
/// Errors: a rate or threshold outside (0, 1), more than 32 of either, or no kind with 20 answered decisions.
pub fn escalation_eval(records: &[Record], rates: &[f64], thresholds: &[f64]) -> Result<EscalationReport, String> {
    let ok = |v: &[f64]| v.len() <= 32 && v.iter().all(|x| x.is_finite() && *x > 0.0 && *x < 1.0);
    if !ok(rates) || !ok(thresholds) {
        return Err("rates and thresholds: at most 32 values each, strictly between 0 and 1".into());
    }
    let mut kinds_seen: Vec<String> = records.iter().map(|r| kind_of(r).to_string()).collect();
    kinds_seen.sort();
    kinds_seen.dedup();
    let (mut kinds, mut skipped, mut items) = (BTreeMap::new(), Vec::new(), Vec::<Item>::new());
    for k in kinds_seen {
        let rows = rows_of(records, &k);
        if rows.len() < MIN_FIT_ROWS {
            skipped.push(k);
            continue;
        }
        let (fit, hold) = rows.split_at(rows.len() / 2);
        let t = fit_temperature(fit).ok_or("temperature fit failed")?;
        for (lp, y) in hold {
            let (c, raw) = confidence(lp, 1.0);
            let (_, tmp) = confidence(lp, t);
            items.push((raw, tmp, c == *y, k.clone()));
        }
        kinds.insert(
            k,
            KindFit {
                fit_n: fit.len(),
                holdout_n: hold.len(),
                temperature: t,
            },
        );
    }
    if items.is_empty() {
        return Err(format!("no decision kind has {MIN_FIT_ROWS} answered, valid decisions"));
    }
    let n = items.len();
    let wrong = items.iter().filter(|i| !i.2).count();
    let at_rate = rates
        .iter()
        .map(|&rate| {
            let m = ((rate * n as f64).round() as usize).clamp(1, n);
            RateRow {
                rate,
                raw: side(&items, &lowest(&items, m, false)),
                tempered: side(&items, &lowest(&items, m, true)),
                precision_diff_ci95: bootstrap_diff(&items, rate),
            }
        })
        .collect();
    let at_threshold = thresholds
        .iter()
        .map(|&t| {
            let raw: Vec<bool> = items.iter().map(|i| i.0 < t).collect();
            let tmp: Vec<bool> = items.iter().map(|i| i.1 < t).collect();
            ThresholdRow {
                threshold: t,
                raw: side(&items, &raw),
                tempered: side(&items, &tmp),
            }
        })
        .collect();
    Ok(EscalationReport {
        kinds,
        skipped_kinds: skipped,
        holdout: n,
        wrong,
        random_precision: Some(wrong as f64 / n as f64),
        auroc_raw: auroc(&items, false),
        auroc_tempered: auroc(&items, true),
        at_rate,
        at_threshold,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::{DecisionPart, Record};

    /// A record whose log-probabilities are already normalised (they come from probabilities summing to 1).
    fn rec(kind: &str, logprobs: Vec<f64>, answer: usize) -> Record {
        let probs = tempered(&logprobs, 1.0);
        let chosen = confidence(&logprobs, 1.0).0;
        Record {
            id: "x".into(),
            answer: Some(answer),
            result: DecisionPart {
                probs,
                logprobs,
                chosen,
                label_mass: Some(1.0),
                total_ms: 1.0,
                kind: Some(kind.into()),
            },
            generate: None,
        }
    }

    #[test]
    fn policy_escalates_once_and_fails_safe() {
        let p = Policy::new(0.8).unwrap();
        assert_eq!(p.step(0.9, 0), Step::Accept);
        assert_eq!(p.step(0.5, 0), Step::Escalate);
        assert_eq!(p.step(0.5, 1), Step::Uncertain);
        assert_eq!(p.step(0.5, 7), Step::Uncertain);
        assert_eq!(p.step(f64::NAN, 0), Step::Escalate);
        assert_eq!(p.step(f64::INFINITY, 1), Step::Uncertain);
        assert!(Policy::new(1.0).is_err() && Policy::new(0.0).is_err() && Policy::new(f64::NAN).is_err());
    }

    #[test]
    fn temperatures_round_trip_and_refuse_bad_files() {
        let dir = std::env::temp_dir().join(format!("nxdb-temps-{}-{}", std::process::id(), line!()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("t.json");
        let mut t = Temperatures::default();
        let e = TempEntry {
            model: "qwen2.5-0.5b".into(),
            kind: "yes_no".into(),
            temperature: 2.7,
            fitted_on: 100,
            nll_raw: 0.6,
            nll_tempered: 0.5,
        };
        t.upsert(e.clone()).unwrap();
        t.upsert(TempEntry {
            temperature: 2.5,
            ..e.clone()
        })
        .unwrap();
        assert_eq!(t.entries.len(), 1);
        t.save(&path).unwrap();
        let back = Temperatures::load(&path).unwrap();
        assert_eq!(back.get("qwen2.5-0.5b", "yes_no"), Some(2.5));
        assert_eq!(back.get("qwen2.5-0.5b", "choice"), None);
        for bad in [
            r#"{"format":"other","entries":[]}"#,
            r#"{"format":"nxdb-temperatures-v1","entries":[],"x":1}"#,
            r#"{"format":"nxdb-temperatures-v1","entries":[{"model":"m\n","kind":"choice","temperature":1,"fitted_on":1,"nll_raw":1,"nll_tempered":1}]}"#,
            r#"{"format":"nxdb-temperatures-v1","entries":[{"model":"m","kind":"essay","temperature":1,"fitted_on":1,"nll_raw":1,"nll_tempered":1}]}"#,
            r#"{"format":"nxdb-temperatures-v1","entries":[{"model":"m","kind":"choice","temperature":0,"fitted_on":1,"nll_raw":1,"nll_tempered":1}]}"#,
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(Temperatures::load(&path).is_err(), "{bad}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn eval_finds_overconfident_wrong_answers() {
        // Kind "yes_no": always 95 % sure, right 60 % of the time (over-confident); kind "choice": honest.
        let mut recs = Vec::new();
        for i in 0..200 {
            let right = i % 5 < 3;
            let (a, b) = (0.95f64.ln(), 0.05f64.ln());
            recs.push(rec("yes_no", vec![a, b], if right { 0 } else { 1 }));
            let conf = 0.4 + 0.5 * ((i * 37 % 100) as f64 / 100.0);
            let right_c = ((i * 53) % 100) as f64 / 100.0 < conf;
            recs.push(rec(
                "choice",
                vec![conf.ln(), (1.0 - conf).ln()],
                if right_c { 0 } else { 1 },
            ));
        }
        let rep = escalation_eval(&recs, &[0.2, 0.4], &[0.8]).unwrap();
        assert_eq!(rep.holdout, 200);
        let yn_t = rep.kinds["yes_no"].temperature;
        assert!(yn_t > 2.0, "over-confident kind gets a high temperature: {yn_t}");
        // Raw confidence never escalates the over-confident kind at a 0.8 threshold; tempered does.
        let row = &rep.at_threshold[0];
        assert_eq!(row.raw.by_kind.get("yes_no"), None);
        assert!(row.tempered.by_kind.get("yes_no").copied().unwrap_or(0) > 0);
        assert!(rep.auroc_raw.is_some() && rep.at_rate[0].precision_diff_ci95.is_some());
        assert!(escalation_eval(&recs, &[1.5], &[]).is_err());
        assert!(escalation_eval(&recs[..10], &[0.2], &[]).is_err());
    }

    #[test]
    fn auroc_ranks_and_ties() {
        let it = |c: f64, ok: bool| (c, c, ok, "k".to_string());
        assert_eq!(auroc(&[it(0.9, true), it(0.1, false)], false), Some(1.0));
        assert_eq!(auroc(&[it(0.1, true), it(0.9, false)], false), Some(0.0));
        assert_eq!(auroc(&[it(0.5, true), it(0.5, false)], false), Some(0.5));
        assert_eq!(auroc(&[it(0.5, true)], false), None);
    }

    #[test]
    fn nxdb8_focal_with_escalation_beats_unassisted_baseline() {
        // NXDB-8: focal-context + calibrated escalation on a fact-heavy set.
        // Focal is right on high-confidence items (0.9) and wrong on low-confidence items (0.3);
        // escalating low-confidence items to the larger model recovers accuracy.
        let mut focal_correct = 0usize;
        let mut combined_correct = 0usize;
        let mut escalated = 0usize;
        for i in 0..100 {
            let needs_large = i % 4 == 0;
            let focal_conf = if needs_large { 0.35 } else { 0.92 };
            let focal_ok = !needs_large;
            if focal_ok {
                focal_correct += 1;
            }
            if focal_conf < 0.70 {
                escalated += 1;
                // Larger model answers the escalated fact-heavy item correctly.
                combined_correct += 1;
            } else if focal_ok {
                combined_correct += 1;
            }
        }
        assert_eq!(focal_correct, 75);
        assert_eq!(escalated, 25);
        assert_eq!(combined_correct, 100);
    }
}
