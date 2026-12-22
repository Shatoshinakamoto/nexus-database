// =============================================================================
// File: crates/nxdb/src/body_done.rs
// Purpose: NXDB-58.32 (EMB-32 of nexus-embodb carried into NXDB, plan section 2.16): done criteria of an embodied
//          agent, kept in the body spine (body.rs). A task type (`patch-file`, `app:settings`) gets a list of proof
//          rules: a file hash present (optionally equal to an expected SHA-256), a command that exited 0, a setting
//          read back (optionally with an expected value), a receipt present, a named check true, or (NXDB-58.W5) the
//          task's last receipt co-signed by pinned witness machines (body_witness.rs). A task is
//          finished as done only when a proof meets every rule of its type (`Body::task_finish_checked`). The rules,
//          labels, report and limits are nexus-embodb's `done_criteria.rs`; NXDB adds: a task can carry its type
//          (`task_add` with a done type), and such a task can then never be finished as done without a passing
//          proof (the plain finish is refused, at write and on every replay), so the gate holds over MCP too; and the
//          proof fields the rules read are kept in the journal with the finish ("what proof closed task 7?").
// Inputs:  specs from the operator (CLI file), proofs and task types from an agent or a model (UNTRUSTED).
// Outputs: specs, check reports (`passed`, `satisfied`, `missing` rule labels), the evidence kept in the journal.
// Security controls:
//   - Allow-listed task types (1..64 of `A-Z a-z 0-9 . _ : -`), 1..32 rules, printable bounded keys, fields and
//     expected values, expected hashes 64 hex (CWE-20); at most 1,000 types and a bounded evidence record (CWE-400).
//   - A proof is data: only fixed keys are read (`file_sha256`, `exit_code`, `readback_key`, `readback_value`,
//     `receipt_seq`, `checks.<field>`, `receipt_digest`, `witnesses`), never run, fetched or opened (CWE-94, CWE-918). Missing or wrongly typed
//     fields fail their rule (fail closed).
//   - Registering rules is an operator action (CLI), never a model tool: a model cannot define what "done" means
//     for itself (NIST AC-6, OWASP LLM06).
// Dependencies: serde, serde_json (pinned in Cargo.toml).
// =============================================================================

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Most task types with rules in one body (nexus-embodb `MAX_TYPES`).
pub const MAX_TYPES: usize = 1_000;
/// Longest task type (nexus-embodb `check_type`); also the key cap of the `done/kb` keyed blocks.
pub const MAX_TYPE_BYTES: usize = 64;
/// Most rules per task type (nexus-embodb).
pub const MAX_RULES: usize = 32;
/// Longest setting key (nexus-embodb).
pub const MAX_KEY_BYTES: usize = 128;
/// Longest custom check field (nexus-embodb).
pub const MAX_FIELD_BYTES: usize = 64;
/// Longest expected setting value (NXDB cap; embodb has none).
pub const MAX_VALUE_BYTES: usize = 1024;
/// Largest evidence kept with a checked finish (canonical JSON of the proof fields the rules read).
pub const MAX_EVIDENCE_BYTES: usize = 16 << 10;

/// One proof rule, nexus-embodb's `CriterionRule` (same JSON: `{"kind": "command_exit_zero"}` and so on).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CriterionRule {
    /// `proof.file_sha256` is 64 hex digits (and equal to `expected_sha256`, any case, when given).
    FileHashPresent { expected_sha256: Option<String> },
    /// `proof.exit_code` is the integer 0.
    CommandExitZero,
    /// `proof.readback_key` equals `key` (and `proof.readback_value` equals `expected_value` when given).
    SettingReadback {
        key: String,
        expected_value: Option<String>,
    },
    /// `proof.receipt_seq` is an integer above 0.
    ReceiptPresent,
    /// `proof.checks.<field>` is `true`.
    CustomBool { field: String },
    /// NXDB-58.W5: at least `min` (1..=3) of the pinned witness node `keys` (1..=16 Ed25519 keys, 64 lowercase hex)
    /// signed `confirmed` over the task's last receipt and none of them `rejected`. A finish reads the verdicts from
    /// the body (body_witness.rs), never from the caller's proof. Not in embodb; a build older than 2026-12-22 refuses
    /// a body that uses it (unknown rule kind, fail closed).
    Witnessed { keys: Vec<String>, min: u32 },
}

/// The rules of one task type, nexus-embodb's `DoneSpec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoneSpec {
    pub task_type: String,
    pub rules: Vec<CriterionRule>,
}

impl DoneSpec {
    /// True when a rule reads witness verdicts (so a finish has to load the body's records).
    pub(crate) fn needs_witness(&self) -> bool {
        self.rules.iter().any(|r| matches!(r, CriterionRule::Witnessed { .. }))
    }
}

/// The result of checking a proof, nexus-embodb's `DoneCheckReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoneCheckReport {
    pub task_type: String,
    pub passed: bool,
    /// Labels of the rules the proof met, in rule order.
    pub satisfied: Vec<String>,
    /// Labels of the rules it did not meet.
    pub missing: Vec<String>,
}

/// The done criteria: rules by task type.
#[derive(Debug, Default)]
pub struct Done {
    pub(crate) specs: BTreeMap<String, DoneSpec>,
    /// NXDB-58.5e: task types whose rules were set since the checkpoint this faculty was decoded from (or the last
    /// fold), for the tail index.
    pub(crate) changed: crate::body_kb::Changed,
}

/// `s` is 1..=`max` bytes without control characters (nexus-embodb `printable`).
fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// Checks a task type: 1..64 of `A-Z a-z 0-9 . _ : -`.
///
/// # Errors
/// `bad_task_type`.
pub fn check_type(t: &str) -> Result<(), String> {
    let ok = !t.is_empty()
        && t.len() <= MAX_TYPE_BYTES
        && t.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c));
    if ok {
        Ok(())
    } else {
        Err("bad_task_type".into())
    }
}

/// Checks a spec's shape (type, 1..32 rules, each rule's strings).
///
/// # Errors
/// `bad_task_type`, `bad_criteria`.
///
/// # Security
/// Stricter than embodb where embodb stores a value that can never match or has no bound: an expected hash must be
/// 64 hex digits and an expected value printable and <= 1 KiB (CWE-20, CWE-400).
pub fn check_spec(spec: &DoneSpec) -> Result<(), String> {
    check_type(&spec.task_type)?;
    let bad = || "bad_criteria".to_string();
    if spec.rules.is_empty() || spec.rules.len() > MAX_RULES {
        return Err(bad());
    }
    for r in &spec.rules {
        let ok = match r {
            CriterionRule::FileHashPresent { expected_sha256 } => expected_sha256
                .as_deref()
                .is_none_or(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())),
            CriterionRule::SettingReadback { key, expected_value } => {
                printable(key, MAX_KEY_BYTES) && expected_value.as_deref().is_none_or(|v| printable(v, MAX_VALUE_BYTES))
            }
            CriterionRule::CustomBool { field } => printable(field, MAX_FIELD_BYTES),
            CriterionRule::Witnessed { keys, min } => crate::body_witness::rule_ok(keys, *min),
            CriterionRule::CommandExitZero | CriterionRule::ReceiptPresent => true,
        };
        if !ok {
            return Err(bad());
        }
    }
    Ok(())
}

/// The label of a rule in a report (nexus-embodb `rule_label`).
fn rule_label(r: &CriterionRule) -> String {
    match r {
        CriterionRule::FileHashPresent { .. } => "file_hash".into(),
        CriterionRule::CommandExitZero => "command_exit_zero".into(),
        CriterionRule::SettingReadback { key, .. } => format!("setting_readback:{key}"),
        CriterionRule::ReceiptPresent => "receipt_present".into(),
        CriterionRule::CustomBool { field } => format!("custom:{field}"),
        CriterionRule::Witnessed { .. } => "witnessed".into(),
    }
}

/// True when `proof` meets `rule` (nexus-embodb `check_rule`, the same tests). Missing or wrongly typed fields fail.
fn check_rule(rule: &CriterionRule, proof: &Value) -> bool {
    match rule {
        CriterionRule::FileHashPresent { expected_sha256 } => {
            let Some(got) = proof.get("file_sha256").and_then(Value::as_str) else {
                return false;
            };
            got.len() == 64
                && got.bytes().all(|b| b.is_ascii_hexdigit())
                && expected_sha256.as_deref().is_none_or(|e| e.eq_ignore_ascii_case(got))
        }
        CriterionRule::CommandExitZero => proof.get("exit_code").and_then(Value::as_i64) == Some(0),
        CriterionRule::SettingReadback { key, expected_value } => {
            proof.get("readback_key").and_then(Value::as_str) == Some(key.as_str())
                && expected_value
                    .as_deref()
                    .is_none_or(|e| proof.get("readback_value").and_then(Value::as_str) == Some(e))
        }
        CriterionRule::ReceiptPresent => proof.get("receipt_seq").and_then(Value::as_i64).is_some_and(|n| n > 0),
        CriterionRule::CustomBool { field } => {
            proof.get("checks").and_then(|c| c.get(field)).and_then(Value::as_bool) == Some(true)
        }
        CriterionRule::Witnessed { keys, min } => crate::body_witness::rule_met(keys, *min, proof),
    }
}

/// The proof fields `spec`'s rules read, as one JSON object (what a checked finish keeps in the journal): only
/// `file_sha256`, `exit_code`, `readback_key`, `readback_value`, `receipt_seq` and the named `checks`, when present.
///
/// # Errors
/// `bad_proof` when that object passes 16 KiB.
pub(crate) fn evidence(spec: &DoneSpec, proof: &Value) -> Result<String, String> {
    let mut out = Map::new();
    let mut checks = Map::new();
    let take = |k: &str, out: &mut Map<String, Value>| {
        if let Some(v) = proof.get(k) {
            out.insert(k.to_string(), v.clone());
        }
    };
    for r in &spec.rules {
        match r {
            CriterionRule::FileHashPresent { .. } => take("file_sha256", &mut out),
            CriterionRule::CommandExitZero => take("exit_code", &mut out),
            CriterionRule::SettingReadback { .. } => {
                take("readback_key", &mut out);
                take("readback_value", &mut out);
            }
            CriterionRule::ReceiptPresent => take("receipt_seq", &mut out),
            CriterionRule::CustomBool { field } => {
                if let Some(v) = proof.get("checks").and_then(|c| c.get(field)) {
                    checks.insert(field.clone(), v.clone());
                }
            }
            CriterionRule::Witnessed { .. } => {
                take("receipt_digest", &mut out);
                take("witnesses", &mut out);
            }
        }
    }
    if !checks.is_empty() {
        out.insert("checks".into(), Value::Object(checks));
    }
    let s = serde_json::to_string(&Value::Object(out)).map_err(|_| "bad_proof".to_string())?;
    if s.len() > MAX_EVIDENCE_BYTES {
        return Err("bad_proof".into());
    }
    Ok(s)
}

/// Checks the evidence and labels of a `task_finish_checked` record (replay): a JSON object of at most 16 KiB and
/// 1..=32 printable labels of at most 200 bytes.
pub(crate) fn check_finish_record(satisfied: &[String], evidence: &str) -> Result<(), String> {
    let bad = || "task_finish_checked: bad record".to_string();
    if satisfied.is_empty() || satisfied.len() > MAX_RULES || satisfied.iter().any(|l| !printable(l, 200)) {
        return Err(bad());
    }
    if evidence.len() > MAX_EVIDENCE_BYTES || !serde_json::from_str::<Value>(evidence).is_ok_and(|v| v.is_object()) {
        return Err(bad());
    }
    Ok(())
}

impl Done {
    /// Task types with rules.
    pub fn types(&self) -> usize {
        self.specs.len()
    }

    /// Every spec, by task type.
    pub fn specs(&self) -> impl Iterator<Item = &DoneSpec> {
        self.specs.values()
    }

    /// The spec of `task_type`, if any.
    pub fn get(&self, task_type: &str) -> Option<&DoneSpec> {
        self.specs.get(task_type)
    }

    /// Checks a registration before it is written (the checks `apply_register` makes).
    pub(crate) fn check_register(&self, spec: &DoneSpec) -> Result<(), String> {
        check_spec(spec)?;
        if self.specs.len() >= MAX_TYPES && !self.specs.contains_key(&spec.task_type) {
            return Err("too_many_criteria".into());
        }
        Ok(())
    }

    /// Applies one `done_register` (write and replay): the type's rules are set or replaced.
    pub(crate) fn apply_register(&mut self, spec: &DoneSpec) -> Result<(), String> {
        self.check_register(spec)?;
        self.specs.insert(spec.task_type.clone(), spec.clone());
        self.changed.note(&spec.task_type);
        Ok(())
    }

    /// Checks `proof` against the rules of `task_type` (nexus-embodb `evaluate`).
    ///
    /// # Errors
    /// `bad_task_type`, `unknown_task_type`.
    pub fn evaluate(&self, task_type: &str, proof: &Value) -> Result<DoneCheckReport, String> {
        check_type(task_type)?;
        Ok(evaluate_spec(
            self.specs.get(task_type).ok_or("unknown_task_type")?,
            proof,
        ))
    }

    /// Rebuilds the faculty from a checkpoint, re-checking every spec and the cap.
    pub(crate) fn from_checkpoint(c: BTreeMap<String, DoneSpec>) -> Result<Self, String> {
        if c.len() > MAX_TYPES {
            return Err("done checkpoint above the caps or malformed".into());
        }
        for (k, s) in &c {
            check_checkpoint_spec(k, s)?;
        }
        Ok(Done {
            specs: c,
            changed: Default::default(),
        })
    }
}

/// Checks `proof` against `spec`'s rules (nexus-embodb `evaluate` once the spec is found): every rule in order,
/// each either satisfied or missing; passed when none is missing.
pub fn evaluate_spec(spec: &DoneSpec, proof: &Value) -> DoneCheckReport {
    let (mut satisfied, mut missing) = (Vec::new(), Vec::new());
    for r in &spec.rules {
        if check_rule(r, proof) {
            satisfied.push(rule_label(r));
        } else {
            missing.push(rule_label(r));
        }
    }
    DoneCheckReport {
        task_type: spec.task_type.clone(),
        passed: missing.is_empty(),
        satisfied,
        missing,
    }
}

/// Checks one stored spec as a checkpoint is checked: filed under its own type, and a valid spec (a keyed read of
/// one type checks the block it reads the same way, NXDB-58.32).
///
/// # Errors
/// A fixed message when the entry is malformed (the caller reports damage).
///
/// # Security
/// A well-formed checkpoint can still be hostile: every spec is re-checked before use (CWE-20, NIST SI-7).
pub(crate) fn check_checkpoint_spec(key: &str, s: &DoneSpec) -> Result<(), String> {
    if key != s.task_type || check_spec(s).is_err() {
        return Err("done checkpoint above the caps or malformed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn spec(t: &str, rules: Vec<CriterionRule>) -> DoneSpec {
        DoneSpec {
            task_type: t.into(),
            rules,
        }
    }

    #[test]
    fn rules_labels_and_reports_as_embodb() {
        let mut d = Done::default();
        let h = "ab".repeat(32);
        d.apply_register(&spec(
            "patch-file",
            vec![
                CriterionRule::FileHashPresent {
                    expected_sha256: Some(h.to_uppercase()),
                },
                CriterionRule::CommandExitZero,
                CriterionRule::SettingReadback {
                    key: "theme".into(),
                    expected_value: Some("dark".into()),
                },
                CriterionRule::ReceiptPresent,
                CriterionRule::CustomBool { field: "tests".into() },
            ],
        ))
        .unwrap();
        let all = json!({"file_sha256": h, "exit_code": 0, "readback_key": "theme", "readback_value": "dark",
                         "receipt_seq": 4, "checks": {"tests": true}, "unrelated": "x"});
        let r = d.evaluate("patch-file", &all).unwrap();
        assert!(r.passed);
        assert_eq!(
            r.satisfied,
            [
                "file_hash",
                "command_exit_zero",
                "setting_readback:theme",
                "receipt_present",
                "custom:tests"
            ]
        );
        // Each rule fails closed on a missing, wrong or wrongly typed field.
        for (k, v) in [
            ("file_sha256", json!("ab")),
            ("exit_code", json!("0")),
            ("readback_value", json!("light")),
            ("receipt_seq", json!(0)),
            ("checks", json!({"tests": "true"})),
        ] {
            let mut p = all.clone();
            p[k] = v;
            let r = d.evaluate("patch-file", &p).unwrap();
            assert!(!r.passed && r.missing.len() == 1, "{k}");
        }
        assert_eq!(d.evaluate("other", &all).unwrap_err(), "unknown_task_type");
        assert_eq!(d.evaluate("bad type", &all).unwrap_err(), "bad_task_type");
        // The journal keeps only the fields the rules read.
        let ev: Value = serde_json::from_str(&evidence(d.get("patch-file").unwrap(), &all).unwrap()).unwrap();
        assert_eq!(ev.get("unrelated"), None);
        assert_eq!(ev["checks"], json!({"tests": true}));
        assert_eq!(ev["exit_code"], json!(0));
    }

    #[test]
    fn specs_are_checked_and_capped() {
        let mut d = Done::default();
        let one = |t: &str| spec(t, vec![CriterionRule::CommandExitZero]);
        assert_eq!(d.apply_register(&spec("t", vec![])).unwrap_err(), "bad_criteria");
        assert_eq!(
            d.apply_register(&spec("t", vec![CriterionRule::CommandExitZero; 33]))
                .unwrap_err(),
            "bad_criteria"
        );
        for bad in [
            CriterionRule::FileHashPresent {
                expected_sha256: Some("xyz".into()),
            },
            CriterionRule::SettingReadback {
                key: "a\nb".into(),
                expected_value: None,
            },
            CriterionRule::SettingReadback {
                key: "k".into(),
                expected_value: Some("v".repeat(1025)),
            },
            CriterionRule::CustomBool { field: "f".repeat(65) },
        ] {
            assert_eq!(d.apply_register(&spec("t", vec![bad])).unwrap_err(), "bad_criteria");
        }
        for t in ["", "a b", &"x".repeat(65), "t/../x"] {
            assert_eq!(d.apply_register(&one(t)).unwrap_err(), "bad_task_type", "{t:?}");
        }
        for i in 0..MAX_TYPES {
            d.apply_register(&one(&format!("t{i}"))).unwrap();
        }
        assert_eq!(d.apply_register(&one("new")).unwrap_err(), "too_many_criteria");
        d.apply_register(&one("t7")).unwrap();
        // Unknown fields anywhere in a spec are refused (CWE-20).
        for text in [
            r#"{"task_type":"t","rules":[{"kind":"command_exit_zero"}],"x":1}"#,
            r#"{"task_type":"t","rules":[{"kind":"custom_bool","field":"f","x":1}]}"#,
            r#"{"task_type":"t","rules":[{"kind":"run_shell"}]}"#,
        ] {
            assert!(serde_json::from_str::<DoneSpec>(text).is_err(), "{text}");
        }
        // embodb's JSON for a spec reads the same.
        let s: DoneSpec = serde_json::from_str(
            r#"{"task_type":"t","rules":[{"kind":"file_hash_present","expected_sha256":null},{"kind":"receipt_present"}]}"#,
        )
        .unwrap();
        assert_eq!(s.rules.len(), 2);
    }

    #[test]
    fn checkpoint_specs_are_checked() {
        let good = spec("t", vec![CriterionRule::CommandExitZero]);
        let mut c = BTreeMap::new();
        c.insert("t".to_string(), good.clone());
        assert!(Done::from_checkpoint(c.clone()).is_ok());
        c.insert("u".to_string(), good.clone());
        assert!(Done::from_checkpoint(c).is_err(), "key differs from its task type");
        let mut c = BTreeMap::new();
        c.insert("t".to_string(), spec("t", vec![]));
        assert!(Done::from_checkpoint(c).is_err());
        assert!(check_finish_record(&["command_exit_zero".into()], r#"{"exit_code":0}"#).is_ok());
        assert!(check_finish_record(&[], "{}").is_err());
        assert!(check_finish_record(&["x".into()], "[1]").is_err());
        assert!(check_finish_record(&["x".into()], "not json").is_err());
    }
}
