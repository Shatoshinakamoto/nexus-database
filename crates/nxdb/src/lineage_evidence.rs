// =============================================================================
// File: crates/nxdb/src/lineage_evidence.rs
// Purpose: NXDB-73 (plan section 2.17), benchmark results beside a merged or grown model: reads the lines that
//          `nexus-bench evidence` (nexus-engine) prints for the signed results it verified, finds the model each line
//          is about, and sets the output beside its best source where the two values may be compared. lineage.rs keeps
//          the results in `lineage.nxdbp`.
// Inputs:  evidence lines (UNTRUSTED JSON Lines, format `nexus-bench-evidence-v1`: field table in nexus-engine
//          docs/files/bench-record-formats.md, shared examples in tests/data/nexus-bench-evidence-vectors.json).
// Outputs: checked entries and comparison rows.
// Trust boundary: a line is not signed. It is as good as whoever ran `nexus-bench evidence`, and it names the signed
//          record by SHA-256, so whoever has the record can check it again. The signature check stays in nexus-bench
//          (one verifier, no copy here).
// Security controls:
//   - CWE-20, CWE-400: 4 KiB a line, 256 results a model; every field has a pattern or a range; whole numbers only; a
//     known field given twice is refused (CWE-436); unknown fields are ignored and not kept, as the format asks.
//   - CWE-345: a line that names a model file by SHA-256 counts only for the model with that file. A line without it
//     counts for the model the person names, and says so (`file_checked: false`).
//   - CWE-682: two values are set side by side only when benchmark, version and run settings (which include the items)
//     are equal.
//   - The same rules hold when a stored entry is read back (NIST SI-7): anything else refuses the record.
// Dependencies: serde, serde_json (pinned, already used by nxdb).
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Most results on one model.
pub const MAX_RESULTS: usize = 256;
/// Longest line.
pub const MAX_LINE: usize = 4096;
const FORMAT: &str = "nexus-bench-evidence-v1";
const MAX_MICRO: i64 = 1_000_000_000_000_000;
const MAX_ITEMS: u32 = 10_000_000;
/// 9999-12-31T23:59:59Z.
const MAX_TIME_MS: i64 = 253_402_300_799_000;

/// One verified benchmark result, as `nexus-bench evidence` prints it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceLine {
    pub format: String,
    pub kind: String,
    /// SHA-256 of the signed record's file.
    pub record_sha256: String,
    /// The same bytes as a content id.
    pub record_id: String,
    /// Ed25519 key that signed the record.
    pub signer: String,
    pub model_cid: String,
    pub benchmark: String,
    /// The value in millionths of the benchmark's unit.
    pub value_micro: i64,
    /// `higher` or `lower`: which way is better.
    pub direction: String,
    pub items: u32,
    /// The signer's own words.
    pub hardware_class: String,
    pub time_ms: i64,
    pub benchmark_version: String,
    /// Equal only for the same items and the same run settings.
    pub settings_sha256: String,
    /// SHA-256 of the model file; absent when the line was printed without the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_sha256: Option<String>,
}

/// 64 lowercase hex digits.
pub(crate) fn sha_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `[a-z0-9-]`, 1 to `max` characters, no `-` in front.
fn id_ok(s: &str, max: usize) -> bool {
    let word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    (1..=max).contains(&s.len()) && !s.starts_with('-') && s.bytes().all(word)
}

/// The SHA-256 (hex) in a content id, and whether the id names raw bytes; `None` when it is not a version 1 id in
/// lowercase base32 with SHA-256 over raw bytes or a file tree (dag-pb).
fn cid_sha256(id: &str) -> Option<(String, bool)> {
    let (mut bytes, mut acc, mut bits) = (Vec::with_capacity(36), 0u32, 0u32);
    if id.len() != 59 {
        return None;
    }
    for c in id.strip_prefix('b')?.bytes() {
        let v = match c {
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // Left-over bits must be zero, so that one digest has one text.
    match bytes.as_slice() {
        [1, codec @ (0x55 | 0x70), 0x12, 32, digest @ ..] if digest.len() == 32 && acc == 0 => {
            Some((digest.iter().map(|b| format!("{b:02x}")).collect(), *codec == 0x55))
        }
        _ => None,
    }
}

impl EvidenceLine {
    /// Reads and checks one line (without its line break), with the codes of nexus-bench's own reader.
    ///
    /// # Errors
    /// `evidence_line_too_long`, `bad_evidence_line`, `bad_evidence_format`, `unknown_evidence_kind`,
    /// `bad_evidence_entry`.
    pub fn parse(line: &[u8]) -> Result<EvidenceLine, &'static str> {
        if line.len() > MAX_LINE {
            return Err("evidence_line_too_long");
        }
        let v: serde_json::Value = serde_json::from_slice(line).map_err(|_| "bad_evidence_line")?;
        // SECURITY: an object, not a bare list of values, which serde would take for the struct too (CWE-436).
        match v.as_object().and_then(|o| o.get("format")?.as_str()) {
            None => return Err("bad_evidence_line"),
            Some(f) if f != FORMAT => return Err("bad_evidence_format"),
            Some(_) => {}
        }
        // From the bytes, not from `v`: only this pass sees a field that is given twice.
        let e: EvidenceLine = serde_json::from_slice(line).map_err(|_| "bad_evidence_line")?;
        e.check()?;
        Ok(e)
    }

    /// Checks every field.
    ///
    /// # Errors
    /// `bad_evidence_format`, `unknown_evidence_kind`, `bad_evidence_entry`.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.format != FORMAT {
            return Err("bad_evidence_format");
        }
        if self.kind != "result" {
            return Err("unknown_evidence_kind");
        }
        let version = &self.benchmark_version;
        // SECURITY: both names of the record must name the same bytes (CWE-345).
        let ok = cid_sha256(&self.record_id) == Some((self.record_sha256.clone(), true))
            && sha_ok(&self.signer)
            && cid_sha256(&self.model_cid).is_some()
            && id_ok(&self.benchmark, 64)
            && (-MAX_MICRO..=MAX_MICRO).contains(&self.value_micro)
            && matches!(self.direction.as_str(), "higher" | "lower")
            && (1..=MAX_ITEMS).contains(&self.items)
            && id_ok(&self.hardware_class, 48)
            && (0..=MAX_TIME_MS).contains(&self.time_ms)
            && (1..=32).contains(&version.chars().count())
            && !version.chars().any(char::is_control)
            && version.trim() == version
            && sha_ok(&self.settings_sha256)
            && self.model_sha256.as_deref().is_none_or(sha_ok);
        ok.then_some(()).ok_or("bad_evidence_entry")
    }

    /// What must be equal before two values may be compared.
    fn measured(&self) -> Measured<'_> {
        (
            &self.benchmark,
            &self.benchmark_version,
            &self.settings_sha256,
            &self.direction,
        )
    }
}

/// Benchmark, version, settings, direction.
type Measured<'a> = (&'a str, &'a str, &'a str, &'a str);

/// A result kept with a model's lineage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultRec {
    /// `output` or `source:<number in the lineage record>`.
    pub subject: String,
    /// True when the line names the SHA-256 of the subject's own model file; false when a person said which model the
    /// line is about.
    pub file_checked: bool,
    pub line: EvidenceLine,
}

/// The number in `source:<number>`, for the output `None`.
///
/// # Errors
/// `bad_evidence_subject`: another word, a number in another notation, or no such source.
pub(crate) fn subject_source(subject: &str, sources: usize) -> Result<Option<usize>, String> {
    if subject == "output" {
        return Ok(None);
    }
    subject
        .strip_prefix("source:")
        .and_then(|n| n.parse::<usize>().ok())
        .filter(|n| *n < sources && subject == format!("source:{n}"))
        .map(Some)
        .ok_or_else(|| "bad_evidence_subject".into())
}

/// Decides which model a line is about. `files` holds the SHA-256 of the output's model file (when known) and those of
/// the sources; `said` is what the person named, if anything.
///
/// # Errors
/// `evidence_other_model`: the line names another file than the subject's, or none of this model's files;
/// `evidence_needs_subject`: it names no file and the person named no subject; `bad_evidence_subject`.
pub(crate) fn assign(
    line: EvidenceLine,
    said: Option<&str>,
    files: (Option<&str>, &[&str]),
) -> Result<ResultRec, String> {
    let (output, sources) = files;
    let file_of = |s: &str| -> Result<Option<&str>, String> {
        Ok(match subject_source(s, sources.len())? {
            None => output,
            Some(n) => Some(sources[n]),
        })
    };
    let subject = match (&line.model_sha256, said) {
        // SECURITY: a file named in the line decides, whatever the person says (CWE-345).
        (Some(sha), Some(s)) => (file_of(s)? == Some(sha.as_str())).then(|| s.to_string()),
        (Some(sha), None) if output == Some(sha.as_str()) => Some("output".into()),
        (Some(sha), None) => sources.iter().position(|s| s == sha).map(|n| format!("source:{n}")),
        (None, Some(s)) => file_of(s).map(|_| Some(s.to_string()))?,
        (None, None) => return Err("evidence_needs_subject".into()),
    };
    Ok(ResultRec {
        subject: subject.ok_or("evidence_other_model")?,
        file_checked: line.model_sha256.is_some(),
        line,
    })
}

/// Puts `new` into `held`: per subject, benchmark, version and settings the newest result stays (of two with the same
/// time, the one held). Answers how many were taken.
///
/// # Errors
/// `too_many_results`.
pub(crate) fn merge_in(held: &mut Vec<ResultRec>, new: Vec<ResultRec>) -> Result<usize, String> {
    let mut taken = 0;
    for r in new {
        let same = |h: &ResultRec| h.subject == r.subject && h.line.measured() == r.line.measured();
        match held.iter().position(same) {
            Some(i) if held[i].line.time_ms >= r.line.time_ms => continue,
            Some(i) => held[i] = r,
            None if held.len() >= MAX_RESULTS => return Err("too_many_results".into()),
            None => held.push(r),
        }
        taken += 1;
    }
    Ok(taken)
}

/// Checks stored entries (see the file header).
///
/// # Errors
/// The codes above.
pub(crate) fn check_all(rs: &[ResultRec], sources: usize) -> Result<(), String> {
    if rs.len() > MAX_RESULTS {
        return Err("too_many_results".into());
    }
    for r in rs {
        subject_source(&r.subject, sources)?;
        r.line.check()?;
        if r.file_checked && r.line.model_sha256.is_none() {
            return Err("bad_evidence_entry".into());
        }
    }
    Ok(())
}

/// The output beside its best source, measured the same way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResultComparison {
    pub benchmark: String,
    pub benchmark_version: String,
    pub settings_sha256: String,
    pub direction: String,
    /// `None` when the output (or, below, any source) has no result measured this way.
    pub output_micro: Option<i64>,
    pub output_items: Option<u32>,
    pub best_source: Option<String>,
    pub best_source_micro: Option<i64>,
    pub best_source_items: Option<u32>,
    pub regressed_below_best_source: bool,
}

/// One row per way of measuring, in name order.
pub(crate) fn compare(rs: &[ResultRec]) -> Vec<ResultComparison> {
    let mut rows: BTreeMap<Measured<'_>, (Option<&ResultRec>, Option<&ResultRec>)> = BTreeMap::new();
    for r in rs {
        let row = rows.entry(r.line.measured()).or_default();
        let better = |a: i64, b: i64| if r.line.direction == "lower" { a < b } else { a > b };
        if r.subject == "output" {
            row.0 = Some(r);
        } else if row.1.is_none_or(|b| better(r.line.value_micro, b.line.value_micro)) {
            row.1 = Some(r);
        }
    }
    rows.into_iter()
        .map(|((benchmark, version, settings, direction), (out, best))| {
            let value = |r: Option<&ResultRec>| r.map(|r| r.line.value_micro);
            ResultComparison {
                benchmark: benchmark.into(),
                benchmark_version: version.into(),
                settings_sha256: settings.into(),
                direction: direction.into(),
                output_micro: value(out),
                output_items: out.map(|r| r.line.items),
                best_source: best.map(|r| r.subject.clone()),
                best_source_micro: value(best),
                best_source_items: best.map(|r| r.line.items),
                regressed_below_best_source: match (value(out), value(best)) {
                    (Some(o), Some(b)) => o != b && (o < b) == (direction == "higher"),
                    _ => false,
                },
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// The examples nexus-bench is tested with (nexus-engine crates/nexus-bench/tests/data/evidence-vectors.json).
    fn vectors() -> Value {
        serde_json::from_str(include_str!("../tests/data/nexus-bench-evidence-vectors.json")).unwrap()
    }

    fn text(v: &Value) -> &str {
        v.as_str().unwrap()
    }

    /// The example with a model file, with some fields changed.
    fn line(changes: &[(&str, Value)]) -> EvidenceLine {
        let all = vectors();
        let case = all["cases"].as_array().unwrap().iter();
        let case = case.clone().find(|c| c["name"] == "with_model_file").unwrap();
        let mut v: Value = serde_json::from_str(text(&case["line"])).unwrap();
        for (k, x) in changes {
            v[*k] = x.clone();
        }
        EvidenceLine::parse(v.to_string().as_bytes()).unwrap()
    }

    fn result(subject: &str, value: i64, changes: &[(&str, Value)]) -> ResultRec {
        let mut all = vec![("value_micro", Value::from(value))];
        all.extend_from_slice(changes);
        ResultRec {
            subject: subject.into(),
            file_checked: true,
            line: line(&all),
        }
    }

    #[test]
    fn the_shared_examples_read_as_in_nexus_bench() {
        let all = vectors();
        assert_eq!(text(&all["line_format"]), FORMAT);
        assert_eq!(all["max_line_bytes"], MAX_LINE);
        let cases = all["cases"].as_array().unwrap();
        for c in cases {
            let e = EvidenceLine::parse(text(&c["line"]).as_bytes())
                .unwrap_or_else(|err| panic!("{}: {err}", text(&c["name"])));
            // Nothing is lost or added when a line is kept.
            let back: Value = serde_json::from_str(text(&c["line"])).unwrap();
            assert_eq!(serde_json::to_value(&e).unwrap(), back, "{}", c["name"]);
        }
        let newer = &all["line_with_an_unknown_field"];
        let like = cases.iter().find(|c| c["name"] == newer["reads_like_case"]).unwrap();
        assert_eq!(
            EvidenceLine::parse(text(&newer["line"]).as_bytes()),
            EvidenceLine::parse(text(&like["line"]).as_bytes())
        );
        let refused = all["refused_lines"].as_array().unwrap();
        assert!(cases.len() >= 5 && refused.len() >= 16);
        for r in refused {
            let got = EvidenceLine::parse(text(&r["line"]).as_bytes()).unwrap_err();
            assert_eq!(got, text(&r["error"]), "{}", r["name"]);
        }
    }

    #[test]
    fn a_line_counts_only_for_the_model_whose_file_it_names() {
        let (x, y, z) = ("1".repeat(64), "2".repeat(64), "3".repeat(64));
        let of = |file: Option<&str>, said: Option<&str>| {
            let mut l = line(&[]);
            l.model_sha256 = file.map(String::from);
            assign(l, said, (Some(&x), &[&y, &z])).map(|r| (r.subject, r.file_checked))
        };
        // The file decides.
        assert_eq!(of(Some(&x), None), Ok(("output".into(), true)));
        assert_eq!(of(Some(&z), None), Ok(("source:1".into(), true)));
        assert_eq!(of(Some(&z), Some("source:1")), Ok(("source:1".into(), true)));
        assert_eq!(of(Some(&z), Some("output")), Err("evidence_other_model".into()));
        assert_eq!(of(Some(&"4".repeat(64)), None), Err("evidence_other_model".into()));
        // Without a file, only a person's word, and the entry says so.
        assert_eq!(of(None, Some("source:0")), Ok(("source:0".into(), false)));
        assert_eq!(of(None, None), Err("evidence_needs_subject".into()));
        for bad in ["source:2", "source:+1", "source:01", "source:", "source", "Output", ""] {
            assert_eq!(of(None, Some(bad)), Err("bad_evidence_subject".into()), "{bad}");
            assert_eq!(of(Some(&y), Some(bad)), Err("bad_evidence_subject".into()), "{bad}");
        }
        // An older record does not know its output's file: such a line cannot be placed.
        assert_eq!(
            assign(line(&[]), Some("output"), (None, &[&y])).unwrap_err(),
            "evidence_other_model"
        );
    }

    #[test]
    fn only_values_measured_the_same_way_are_compared() {
        let other: [(&str, Value); 1] = [("settings_sha256", "5".repeat(64).into())];
        let error: [(&str, Value); 2] = [("benchmark", "wer".into()), ("direction", "lower".into())];
        // Better than source 0, worse than source 1.
        let rs = [
            result("source:0", 400_000, &[]),
            result("source:1", 600_000, &[]),
            result("output", 500_000, &[]),
        ];
        let c = compare(&rs);
        assert_eq!(c.len(), 1);
        assert_eq!(
            (c[0].best_source.as_deref(), c[0].best_source_micro),
            (Some("source:1"), Some(600_000))
        );
        assert!(c[0].regressed_below_best_source);
        // The better source ran with other settings: two rows, and no claim about it.
        let c = compare(&[rs[0].clone(), result("source:1", 600_000, &other), rs[2].clone()]);
        assert_eq!(c.len(), 2);
        assert!(c.iter().all(|r| !r.regressed_below_best_source));
        assert!(c
            .iter()
            .any(|r| r.output_micro.is_none() && r.best_source_micro == Some(600_000)));
        // Lower is better: 10 % errors beat 12 %, and 13 % are a step back.
        let sources = [result("source:0", 120_000, &error), result("source:1", 150_000, &error)];
        for (value, worse) in [(100_000, false), (120_000, false), (130_000, true)] {
            let mut rs = sources.to_vec();
            rs.push(result("output", value, &error));
            let c = compare(&rs);
            assert_eq!(c[0].best_source.as_deref(), Some("source:0"));
            assert_eq!(c[0].regressed_below_best_source, worse, "{value}");
        }
    }

    #[test]
    fn the_newest_result_stays_and_the_list_is_bounded() {
        let at = |t: i64, v: i64| result("output", v, &[("time_ms", t.into())]);
        let mut held = Vec::new();
        assert_eq!(merge_in(&mut held, vec![at(5, 1), at(9, 2), at(7, 3), at(9, 4)]), Ok(2));
        assert_eq!(held, [at(9, 2)]);
        let many = |n: usize| -> Vec<ResultRec> {
            let settings = |i: usize| Value::from(format!("{i:064x}"));
            (0..n)
                .map(|i| result("source:0", 1, &[("settings_sha256", settings(i))]))
                .collect()
        };
        assert_eq!(merge_in(&mut held, many(MAX_RESULTS - 1)), Ok(MAX_RESULTS - 1));
        assert_eq!(merge_in(&mut held, many(MAX_RESULTS)), Err("too_many_results".into()));
        // What is read back is checked like what is attached.
        assert_eq!(check_all(&held, 1), Ok(()));
        assert_eq!(check_all(&held, 0), Err("bad_evidence_subject".into()));
        held[0].line.model_sha256 = None;
        assert_eq!(check_all(&held, 1), Err("bad_evidence_entry".into()));
    }
}
