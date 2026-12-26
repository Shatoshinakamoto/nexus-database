// =============================================================================
// File: crates/nxdb/src/decision.rs
// Purpose: Calibration and speed report for decision primitives (row NXDB-27). The native runtime
//          (`nexus-runtime decide`, nexus-engine) answers choice / score / yes-no questions with one probability per
//          option from one prefill. Before the router or the guards trust those probabilities, NXDB measures them:
//          accuracy, expected calibration error (ECE), Brier score, negative log-likelihood, how much probability
//          fell on the labels at all, and speed against generating the answer. It also fits one temperature on half
//          of the items and reports the other half before and after (temperature scaling, Guo et al. 2017,
//          arXiv:1706.04599).
// Inputs:  JSONL records written by `nexus-runtime decide` (UNTRUSTED file: parsed with caps, typed fields, every
//          number checked finite and in range).
// Outputs: a JSON-serialisable Report.
// Security controls: file size capped by the CLI (64 MiB) and records capped at 1,000,000; options per record capped
//          at 255; non-finite or out-of-range values make the record invalid and are counted, never used
//          (CWE-20, CWE-400, CWE-682).
// Dependencies: serde / serde_json (already pinned). No new dependency.
// =============================================================================

use serde::{Deserialize, Serialize};

/// Most records one report reads.
pub const MAX_RECORDS: usize = 1_000_000;
const MAX_OPTIONS: usize = 255;
const BINS: usize = 10;

/// The decision part of a runtime record (unknown fields ignored on purpose: the runtime may add more).
#[derive(Debug, Clone, Deserialize)]
pub struct DecisionPart {
    pub probs: Vec<f64>,
    pub logprobs: Vec<f64>,
    pub chosen: usize,
    #[serde(default)]
    pub label_mass: Option<f64>,
    pub total_ms: f64,
    /// `choice`, `score` or `yes_no` (NXDB-7 groups temperatures by it; older records may lack it).
    #[serde(default)]
    pub kind: Option<String>,
}

/// The optional generation part (when the runtime ran `--compare-generate`).
#[derive(Debug, Clone, Deserialize)]
pub struct GeneratePart {
    pub choice: Option<usize>,
    pub generated_tokens: usize,
    pub total_ms: f64,
}

/// One line of `nexus-runtime decide` output.
#[derive(Debug, Clone, Deserialize)]
pub struct Record {
    pub id: String,
    pub answer: Option<usize>,
    pub result: DecisionPart,
    #[serde(default)]
    pub generate: Option<GeneratePart>,
}

/// Calibration numbers for one set of probability rows.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Calibration {
    pub n: usize,
    pub accuracy: f64,
    pub ece: f64,
    pub brier: f64,
    pub nll: f64,
    pub mean_confidence: f64,
}

/// The full report.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub records: usize,
    pub invalid_records: usize,
    pub with_answer: usize,
    pub decision: Option<Calibration>,
    pub mean_label_mass: Option<f64>,
    pub decision_ms_median: Option<f64>,
    pub decision_ms_mean: Option<f64>,
    /// Temperature fitted on the first half (by NLL), and the second half before / after applying it.
    pub temperature: Option<f64>,
    pub holdout_before: Option<Calibration>,
    pub holdout_after: Option<Calibration>,
    pub generate_n: usize,
    pub generate_accuracy: Option<f64>,
    pub generate_unparsed: usize,
    pub agreement_with_decision: Option<f64>,
    pub generate_ms_median: Option<f64>,
    pub speedup_median: Option<f64>,
}

fn finite_prob(p: f64) -> bool {
    p.is_finite() && (0.0..=1.0 + 1e-9).contains(&p)
}

/// Checks one record; returns false when it must not be used (NXDB-7 uses it too).
pub fn is_valid(r: &Record) -> bool {
    check(r).is_ok()
}

/// [`is_valid`] that names the first check a record fails.
///
/// # Errors
/// A fixed text per check, never the record's own values (CWE-117).
pub fn check(r: &Record) -> Result<(), &'static str> {
    let d = &r.result;
    let k = d.probs.len();
    let time = |ms: f64| ms.is_finite() && ms >= 0.0;
    let checks = [
        ((2..=MAX_OPTIONS).contains(&k), "a decision needs 2 to 255 options"),
        (
            d.logprobs.len() == k,
            "there must be as many log-probabilities as probabilities",
        ),
        (
            d.probs.iter().all(|p| finite_prob(*p)) && (d.probs.iter().sum::<f64>() - 1.0).abs() < 1e-6,
            "probabilities must be 0 to 1 and add up to 1",
        ),
        (
            d.logprobs.iter().all(|l| l.is_finite() && *l <= 1e-9),
            "log-probabilities must be at most 0",
        ),
        (d.chosen < k, "chosen must name an option"),
        (r.answer.is_none_or(|a| a < k), "answer must name an option"),
        (d.label_mass.is_none_or(finite_prob), "label_mass must be 0 to 1"),
        (time(d.total_ms), "total_ms must be 0 or more"),
        (
            r.generate
                .as_ref()
                .is_none_or(|g| time(g.total_ms) && g.choice.is_none_or(|c| c < k)),
            "generate needs a choice that names an option and a total_ms of 0 or more",
        ),
    ];
    match checks.iter().find(|(ok, _)| !ok) {
        Some((_, why)) => Err(why),
        None => Ok(()),
    }
}

/// Softmax of `logprobs / t`.
pub fn tempered(logprobs: &[f64], t: f64) -> Vec<f64> {
    let s: Vec<f64> = logprobs.iter().map(|l| l / t).collect();
    let m = s.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let z: f64 = s.iter().map(|x| (x - m).exp()).sum();
    s.iter().map(|x| (x - m).exp() / z).collect()
}

/// Accuracy, ECE (10 equal-width confidence bins), multi-class Brier score and NLL of probability rows against
/// answers. Probabilities are clamped at 1e-12 inside the log.
pub fn calibration(rows: &[(Vec<f64>, usize)]) -> Option<Calibration> {
    if rows.is_empty() {
        return None;
    }
    let n = rows.len() as f64;
    let mut bins = [(0usize, 0.0f64, 0.0f64); BINS]; // (count, sum confidence, sum correct)
    let (mut correct, mut brier, mut nll, mut conf_sum) = (0.0, 0.0, 0.0, 0.0);
    for (p, y) in rows {
        let (top, conf) = p
            .iter()
            .copied()
            .enumerate()
            .fold((0, f64::NEG_INFINITY), |a, (i, x)| if x > a.1 { (i, x) } else { a });
        let ok = (top == *y) as u8 as f64;
        correct += ok;
        conf_sum += conf;
        let b = ((conf * BINS as f64) as usize).min(BINS - 1);
        bins[b].0 += 1;
        bins[b].1 += conf;
        bins[b].2 += ok;
        brier += p
            .iter()
            .enumerate()
            .map(|(i, x)| (x - (i == *y) as u8 as f64).powi(2))
            .sum::<f64>();
        nll -= p[*y].max(1e-12).ln();
    }
    let ece = bins.iter().filter(|b| b.0 > 0).map(|b| (b.1 - b.2).abs() / n).sum();
    Some(Calibration {
        n: rows.len(),
        accuracy: correct / n,
        ece,
        brier: brier / n,
        nll: nll / n,
        mean_confidence: conf_sum / n,
    })
}

/// Fits one temperature in 0.05..=20 by minimising NLL (golden-section search on log T; NLL under temperature
/// scaling is smooth and in practice unimodal on this range).
pub fn fit_temperature(rows: &[(Vec<f64>, usize)]) -> Option<f64> {
    if rows.is_empty() {
        return None;
    }
    let nll = |lt: f64| -> f64 {
        let t = lt.exp();
        rows.iter()
            .map(|(lp, y)| -tempered(lp, t)[*y].max(1e-12).ln())
            .sum::<f64>()
    };
    let (mut a, mut b) = ((0.05f64).ln(), (20.0f64).ln());
    let g = (5f64.sqrt() - 1.0) / 2.0;
    let (mut c, mut d) = (b - g * (b - a), a + g * (b - a));
    for _ in 0..80 {
        if nll(c) < nll(d) {
            b = d;
        } else {
            a = c;
        }
        c = b - g * (b - a);
        d = a + g * (b - a);
    }
    Some(((a + b) / 2.0).exp())
}

fn median(mut v: Vec<f64>) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    let m = v.len() / 2;
    Some(if v.len() % 2 == 1 {
        v[m]
    } else {
        (v[m - 1] + v[m]) / 2.0
    })
}

/// Builds the report from parsed records (invalid ones are counted and skipped).
pub fn evaluate(records: &[Record]) -> Report {
    let good: Vec<&Record> = records.iter().take(MAX_RECORDS).filter(|r| is_valid(r)).collect();
    let invalid = records.len().min(MAX_RECORDS) - good.len();
    let answered: Vec<&Record> = good.iter().copied().filter(|r| r.answer.is_some()).collect();
    let rows: Vec<(Vec<f64>, usize)> = answered
        .iter()
        .map(|r| (r.result.probs.clone(), r.answer.unwrap_or(0)))
        .collect();
    let lrows: Vec<(Vec<f64>, usize)> = answered
        .iter()
        .map(|r| (r.result.logprobs.clone(), r.answer.unwrap_or(0)))
        .collect();
    let half = lrows.len() / 2;
    let (fit, hold) = lrows.split_at(half);
    let temperature = if half >= 10 { fit_temperature(fit) } else { None };
    let to_probs = |rs: &[(Vec<f64>, usize)], t: f64| -> Vec<(Vec<f64>, usize)> {
        rs.iter().map(|(lp, y)| (tempered(lp, t), *y)).collect()
    };
    let masses: Vec<f64> = good.iter().filter_map(|r| r.result.label_mass).collect();
    let dms: Vec<f64> = good.iter().map(|r| r.result.total_ms).collect();
    let gens: Vec<(&Record, &GeneratePart)> = good
        .iter()
        .filter_map(|r| r.generate.as_ref().map(|g| (*r, g)))
        .collect();
    let gen_ans: Vec<&(&Record, &GeneratePart)> = gens.iter().filter(|(r, _)| r.answer.is_some()).collect();
    let gms: Vec<f64> = gens.iter().map(|(_, g)| g.total_ms).collect();
    let dms_gen: Vec<f64> = gens.iter().map(|(r, _)| r.result.total_ms).collect();
    let gen_ms_median = median(gms);
    let dec_ms_median_gen = median(dms_gen);
    Report {
        records: records.len(),
        invalid_records: invalid,
        with_answer: answered.len(),
        decision: calibration(&rows),
        mean_label_mass: (!masses.is_empty()).then(|| masses.iter().sum::<f64>() / masses.len() as f64),
        decision_ms_median: median(dms.clone()),
        decision_ms_mean: (!dms.is_empty()).then(|| dms.iter().sum::<f64>() / dms.len() as f64),
        temperature,
        holdout_before: temperature.and_then(|_| calibration(&to_probs(hold, 1.0))),
        holdout_after: temperature.and_then(|t| calibration(&to_probs(hold, t))),
        generate_n: gens.len(),
        generate_accuracy: (!gen_ans.is_empty()).then(|| {
            gen_ans
                .iter()
                .filter(|(r, g)| g.choice.is_some() && g.choice == r.answer)
                .count() as f64
                / gen_ans.len() as f64
        }),
        generate_unparsed: gens.iter().filter(|(_, g)| g.choice.is_none()).count(),
        agreement_with_decision: (!gens.is_empty())
            .then(|| gens.iter().filter(|(r, g)| g.choice == Some(r.result.chosen)).count() as f64 / gens.len() as f64),
        generate_ms_median: gen_ms_median,
        speedup_median: match (gen_ms_median, dec_ms_median_gen) {
            (Some(g), Some(d)) if d > 0.0 => Some(g / d),
            _ => None,
        },
    }
}

/// Line numbers (counted from 1) of records that already carry a top-level `escalation` field, at most
/// [`MAX_ESCALATED_REPORTED`] of them.
///
/// # Parameters
/// - `text`: the contents of a decision file, as `parse_jsonl` reads it (JSON Lines; blank lines skipped, at most
///   [`MAX_RECORDS`] records read).
///
/// # Returns
/// The 1-based numbers of the offending lines, in file order. Empty when no line carries the field.
///
/// # Security
/// A line with an `escalation` field was written by `nexus-runtime decide --escalate-below`, so it is not a plain
/// decision: the second model has already answered, so its probabilities say nothing about the first model's
/// confidence. Fitting a temperature on such lines measures the policy against itself, and the stored temperature
/// then looks better than it is, silently, on every later decision that uses it (CWE-1025: comparison of data with
/// the wrong thing; CWE-754 for the unusual input that nothing checked). `escalate fit` refuses a file with one,
/// naming the lines, instead of quietly fitting on them. Only the top level is read, because that is where
/// `nexus-runtime` writes the field; a decision file is untrusted input, so the check never parses more than the
/// records `parse_jsonl` itself would read.
pub fn escalated_lines(text: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut read = 0usize;
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if read >= MAX_RECORDS {
            break;
        }
        read += 1;
        // A line that is not a JSON object cannot carry the field; it is counted as unparsed by `parse_jsonl`.
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(line) {
            if map.contains_key("escalation") {
                out.push(i + 1);
                if out.len() >= MAX_ESCALATED_REPORTED {
                    break;
                }
            }
        }
    }
    out
}

/// Most offending line numbers [`escalated_lines`] reports (the message stays readable; the file is refused either
/// way).
pub const MAX_ESCALATED_REPORTED: usize = 8;

/// Parses JSONL text (one record per non-empty line); a line that does not parse counts as invalid.
pub fn parse_jsonl(text: &str) -> (Vec<Record>, usize) {
    let mut out = Vec::new();
    let mut bad = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()).take(MAX_RECORDS) {
        match serde_json::from_str::<Record>(line) {
            Ok(r) => out.push(r),
            Err(_) => bad += 1,
        }
    }
    (out, bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(probs: &[f64], answer: usize, gen: Option<usize>) -> Record {
        let lp: Vec<f64> = probs.iter().map(|p| p.max(1e-300).ln()).collect();
        let chosen = probs
            .iter()
            .copied()
            .enumerate()
            .fold((0, -1.0), |a, (i, p)| if p > a.1 { (i, p) } else { a })
            .0;
        Record {
            id: "x".into(),
            answer: Some(answer),
            result: DecisionPart {
                probs: probs.to_vec(),
                logprobs: lp,
                chosen,
                label_mass: Some(0.9),
                total_ms: 10.0,
                kind: None,
            },
            generate: gen.map(|c| GeneratePart {
                choice: Some(c),
                generated_tokens: 2,
                total_ms: 40.0,
            }),
        }
    }

    #[test]
    fn perfect_and_overconfident_calibration() {
        let good: Vec<(Vec<f64>, usize)> = vec![(vec![1.0, 0.0], 0); 10];
        let c = calibration(&good).unwrap();
        assert!((c.accuracy - 1.0).abs() < 1e-12 && c.ece < 1e-12 && c.brier < 1e-12);
        // Always 0.9 sure, right half the time: ECE 0.4.
        let mut rows = vec![(vec![0.9, 0.1], 0); 5];
        rows.extend(vec![(vec![0.9, 0.1], 1); 5]);
        let c = calibration(&rows).unwrap();
        assert!((c.ece - 0.4).abs() < 1e-9, "{c:?}");
        assert!((c.accuracy - 0.5).abs() < 1e-12);
    }

    #[test]
    fn temperature_fit_softens_overconfidence() {
        // Logits that are too sharp: confidence ~0.98 but only 70 % right.
        let mut rows = Vec::new();
        for i in 0..100 {
            let y = if i % 10 < 7 { 0 } else { 1 };
            rows.push((vec![0.0, -4.0], y));
        }
        let t = fit_temperature(&rows).unwrap();
        // Best T makes p(top) = 0.7: 4/T = ln(0.7/0.3) -> T ~ 4.72.
        assert!((t - 4.0 / (0.7f64 / 0.3).ln()).abs() < 0.01, "{t}");
        let after: Vec<_> = rows.iter().map(|(l, y)| (tempered(l, t), *y)).collect();
        assert!(calibration(&after).unwrap().ece < 0.01);
    }

    #[test]
    fn report_counts_generation_speed_and_invalid_records() {
        let mut v = vec![
            rec(&[0.8, 0.2], 0, Some(0)),
            rec(&[0.3, 0.7], 0, Some(1)),
            rec(&[0.6, 0.4], 1, None),
        ];
        let mut bad = rec(&[0.5, 0.5], 0, None);
        bad.result.probs = vec![f64::NAN, 0.5];
        v.push(bad);
        let mut bad2 = rec(&[0.5, 0.5], 0, None);
        bad2.answer = Some(7);
        v.push(bad2);
        let r = evaluate(&v);
        assert_eq!(r.invalid_records, 2);
        assert_eq!(r.with_answer, 3);
        assert_eq!(r.generate_n, 2);
        assert_eq!(r.agreement_with_decision, Some(1.0));
        assert_eq!(r.generate_accuracy, Some(0.5));
        assert_eq!(r.speedup_median, Some(4.0));
        let (parsed, bad_lines) = parse_jsonl("{\"id\":1}\n\nnot json\n");
        assert_eq!((parsed.len(), bad_lines), (0, 2));
    }

    /// A file that already holds escalation output is named by line, so `escalate fit` can refuse it.
    #[test]
    fn escalation_output_is_found_by_line() {
        // Blank lines keep their place in the count, a line that is not an object cannot carry the field, and a
        // nested `escalation` is not the policy's own output.
        let text = "{\"id\":\"a\"}\n\n{\"id\":\"b\",\"escalation\":{\"model\":\"big\"}}\n[1,2]\n\
                    {\"id\":\"c\",\"result\":{\"escalation\":1}}\n{\"id\":\"d\",\"escalation\":null}\n";
        assert_eq!(escalated_lines(text), vec![3, 6]);
        assert!(escalated_lines("{\"id\":\"a\"}\n").is_empty());
        assert!(escalated_lines("").is_empty());
        // At most MAX_ESCALATED_REPORTED numbers come back; the file is refused either way.
        let many: String = (0..MAX_ESCALATED_REPORTED + 4)
            .map(|i| format!("{{\"id\":\"{i}\",\"escalation\":1}}\n"))
            .collect();
        assert_eq!(escalated_lines(&many).len(), MAX_ESCALATED_REPORTED);
    }
}
