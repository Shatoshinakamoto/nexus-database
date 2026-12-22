// =============================================================================
// File: crates/nxdb/src/body_witness.rs
// Purpose: NXDB-58.W5 (ENW-5 "witnessed done" of the P2P-AI embodied network, plan section 2.16): a second machine
//          checks the result of a task and signs its verdict over the task's signed receipt (body_receipts.rs). The
//          body keeps the co-signature next to the receipt, and a done criterion (body_done.rs, rule `witnessed`) can
//          demand it: the task is then finished as done only when enough witnesses the OPERATOR pinned confirmed the
//          task's LAST receipt and none of them rejected it.
//          The signed bytes are exactly those of P2P-AI `P2P-AI-Nodes/Go/embodiedwitness` (prefix + canonical JSON),
//          pinned by the shared vector tests/data/embodied-network-vectors.json, so a verdict signed by a P2P-AI node
//          verifies here and the other way round.
// Inputs:  statements, node keys and signatures from other machines (UNTRUSTED until the signature verifies), criteria
//          from requesters (UNTRUSTED), receipts of this body.
// Outputs: [`Witnessed`] records; the witness part of a proof for `Body::task_finish_checked`.
// Store layout (records kind): `witness` key `{receipt seq:020}/{witness node key}` -> [`Witnessed`].
// Security controls:
//   - CWE-347 / NIST SC-13, AU-10: domain-separated Ed25519 over bytes REBUILT from checked fields, never over raw
//     input; the signature is checked when a record is stored AND again when a rule reads it.
//   - CWE-294 (replay): a verdict binds the receipt digest; a finish reads only records of that task's own last
//     receipt, so a co-signature earned by another task or an earlier attempt never closes this one.
//   - OWASP LLM06 / NIST AC-6: `witnesses` in a caller's proof is discarded by the finish and replaced by the stored,
//     verified records, so a model can neither invent a witness nor hide a rejection.
//   - CWE-284 (collusion): the receipt's own signer cannot witness it; which witnesses count is pinned by the operator.
//   - CWE-20 / CWE-918: criteria are https URLs on public-looking host names only. Nothing here fetches a URL; the
//     witnessing node's fetcher must still refuse private addresses after DNS.
//   - CWE-400: at most 8 witnesses per receipt, bounded fields.
// Dependencies: ring (Ed25519), serde, serde_json (pinned, already used by nxdb).
// =============================================================================

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

use crate::body::Body;
use crate::body_done::DoneSpec;
use crate::body_receipts::{seq_key, Receipt, KIND as KIND_RECEIPT, KIND_TASK};
use crate::body_records::{get_as, to_value, RecSet, Records};
use crate::partition::hex;
use crate::serve_witness::{ed25519_ok, valid_key};

/// Domain prefix of witness signatures (P2P-AI `embodiedwitness.Prefix`).
pub const PREFIX: &str = "P2P-EMBODIED-WITNESS-V1\n";
/// Records kind of witness verdicts.
pub const KIND: &str = "witness";
/// Most witnesses kept per receipt.
pub const MAX_WITNESSES: usize = 8;
/// Longest criterion URL (bytes) and text value (characters), as P2P-AI.
pub const MAX_URL_BYTES: usize = 512;
pub const MAX_TEXT_CHARS: usize = 200;

/// A done-criterion a second machine can check by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Criterion {
    /// `url_sha256` or `page_contains`.
    pub kind: String,
    pub url: String,
    /// 64 lowercase hex (`url_sha256`) or 1..=200 characters of text (`page_contains`).
    pub value: String,
}

/// A witness's verdict on one result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    /// Remote-hands task id, `ht_` + 16 lowercase hex.
    pub task: String,
    /// The receipt digest (64 lowercase hex): `receipt_hash` of the body's receipt.
    pub receipt: String,
    pub criterion: Criterion,
    /// `confirmed` or `rejected`.
    pub verdict: String,
}

/// A stored, signed verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Witnessed {
    pub statement: Statement,
    /// The witness's Ed25519 public key (64 lowercase hex).
    pub node_key: String,
    /// Its signature (128 lowercase hex).
    pub sig: String,
}

/// `s` is exactly `prefix` followed by `n` lowercase hex digits.
pub(crate) fn tagged_hex(s: &str, prefix: &str, n: usize) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|r| r.len() == n && r.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// Every `%` of `s` starts a two-digit escape (Go's URL parser refuses others in a path).
fn escapes_ok(s: &str) -> bool {
    s.split('%').skip(1).all(|p| {
        let b = p.as_bytes();
        b.len() >= 2 && b[0].is_ascii_hexdigit() && b[1].is_ascii_hexdigit()
    })
}

impl Criterion {
    /// Checks a criterion. Everything accepted here is accepted by P2P-AI's `Criterion.Check` too (this side is
    /// slightly stricter: lowercase scheme, printable ASCII URLs, no control characters at all).
    ///
    /// # Errors
    /// `bad_criterion`.
    ///
    /// # Security
    /// https only, no user info, fragment, other port, IP literal, single-label or local host (first line against
    /// CWE-918; the fetcher re-checks after DNS); no control characters (CWE-117).
    pub fn check(&self) -> Result<(), String> {
        let bad = || "bad_criterion".to_string();
        let rest = self.url.strip_prefix("https://").ok_or_else(bad)?;
        if self.url.len() > MAX_URL_BYTES
            || !self.url.bytes().all(|b| b.is_ascii_graphic())
            || rest.contains('#')
            || !escapes_ok(rest)
        {
            return Err(bad());
        }
        let auth = &rest[..rest.find(['/', '?']).unwrap_or(rest.len())];
        let host = auth.strip_suffix(":443").unwrap_or(auth).to_ascii_lowercase();
        // The allow-list has no `@`, `:`, `[` or `%`, so user info, other ports and IPv6 literals stop here.
        let host_ok = !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
            && host.contains('.')
            && host.parse::<std::net::Ipv4Addr>().is_err()
            && ![".local", ".internal", ".localhost"].iter().any(|s| host.ends_with(s));
        let value_ok = match self.kind.as_str() {
            "url_sha256" => tagged_hex(&self.value, "", 64),
            "page_contains" => {
                (1..=MAX_TEXT_CHARS).contains(&self.value.chars().count()) && !self.value.chars().any(char::is_control)
            }
            _ => false,
        };
        if host_ok && value_ok {
            Ok(())
        } else {
            Err(bad())
        }
    }
}

/// A JSON string as Go's `encoding/json` writes it: serde's text with `<`, `>`, `&`, U+2028 and U+2029 escaped.
fn go_json(s: &str) -> String {
    serde_json::Value::from(s)
        .to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

impl Statement {
    /// The exact bytes a witness signs: prefix + canonical JSON (keys sorted, no spaces), as P2P-AI.
    ///
    /// # Errors
    /// `bad_witness`, `bad_criterion`.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        if !tagged_hex(&self.task, "ht_", 16)
            || !tagged_hex(&self.receipt, "", 64)
            || !matches!(self.verdict.as_str(), "confirmed" | "rejected")
        {
            return Err("bad_witness".into());
        }
        self.criterion.check()?;
        let c = &self.criterion;
        // Every other field is an allow-listed word or hex, so only the URL and the text need JSON escaping.
        Ok(format!(
            "{PREFIX}{{\"criterion\":{{\"kind\":\"{}\",\"url\":{},\"value\":{}}},\"receipt\":\"{}\",\"task\":\"{}\",\"verdict\":\"{}\"}}",
            c.kind,
            go_json(&c.url),
            go_json(&c.value),
            self.receipt,
            self.task,
            self.verdict
        )
        .into_bytes())
    }
}

/// Signs a verdict with this machine's key (the witness side).
///
/// # Errors
/// As [`Statement::signing_bytes`].
pub fn sign(key: &Ed25519KeyPair, statement: Statement) -> Result<Witnessed, String> {
    let sig = key.sign(&statement.signing_bytes()?);
    Ok(Witnessed {
        statement,
        node_key: crate::sign::public_key_hex(key),
        sig: hex(sig.as_ref()),
    })
}

/// Checks a signed verdict's shape and signature. Says WHO signed, not whether to believe them.
///
/// # Errors
/// `bad_witness`, `bad_criterion`, `bad_witness_signature`.
pub fn verify(w: &Witnessed) -> Result<(), String> {
    let msg = w.statement.signing_bytes()?;
    if !valid_key(&w.node_key) {
        return Err("bad_witness".into());
    }
    // SECURITY: Ed25519 over the rebuilt bytes (CWE-347).
    if ed25519_ok(&w.node_key, &msg, &w.sig) {
        Ok(())
    } else {
        Err("bad_witness_signature".into())
    }
}

/// Keeps a witness's verdict next to receipt `seq` of this body. Attaching the same verdict again changes nothing.
///
/// # Errors
/// As [`verify`]; `unknown_receipt`, `receipt_mismatch` (the verdict is about another receipt), `not_independent`
/// (signed by the receipt's own key), `task_mismatch` (another witness named another task id), `already_witnessed` (this
/// witness gave another verdict before), `witness_limit`, `store`, body write errors.
///
/// # Security
/// Verdicts are append-only: a witness cannot change its mind and nobody can remove a rejection (NIST AU-9).
pub fn attach(b: &mut Body, seq: i64, w: &Witnessed) -> Result<(), String> {
    verify(w)?;
    b.stores_change(|r| {
        let rec: Receipt = get_as(r, KIND_RECEIPT, &seq_key(seq))
            .map_err(|_| "store".to_string())?
            .ok_or("unknown_receipt")?;
        if rec.receipt_hash != w.statement.receipt {
            return Err("receipt_mismatch".into());
        }
        // SECURITY: the machine that did the work cannot confirm it (CWE-284).
        if rec.public_key.eq_ignore_ascii_case(&w.node_key) {
            return Err("not_independent".into());
        }
        let held = of_receipt(r, seq)?;
        if let Some(old) = held.iter().find(|h| h.node_key == w.node_key) {
            return if old == w {
                Ok(((), Vec::new()))
            } else {
                Err("already_witnessed".into())
            };
        }
        if held.iter().any(|h| h.statement.task != w.statement.task) {
            return Err("task_mismatch".into());
        }
        if held.len() >= MAX_WITNESSES {
            return Err("witness_limit".into());
        }
        let key = format!("{}/{}", seq_key(seq), w.node_key);
        Ok(((), vec![RecSet::put(KIND, &key, to_value(w)?)]))
    })
}

/// Stored verdicts of receipt `seq` (a damaged record is `store`, never skipped: it could be a rejection).
fn of_receipt(r: &Records, seq: i64) -> Result<Vec<Witnessed>, String> {
    r.scan_text(KIND, &format!("{}/", seq_key(seq)))
        .map(|(_, t)| serde_json::from_str(t).map_err(|_| "store".to_string()))
        .collect()
}

/// The verdicts kept next to receipt `seq`, by witness key.
///
/// # Errors
/// `store`, body read errors.
pub fn list(b: &Body, seq: i64) -> Result<Vec<Witnessed>, String> {
    of_receipt(b.stores()?, seq)
}

/// Checks the strings of a `witnessed` rule: 1..=16 distinct pinned keys, 1..=min(3, keys) confirmations.
pub(crate) fn rule_ok(keys: &[String], min: u32) -> bool {
    let distinct: BTreeSet<&String> = keys.iter().collect();
    (1..=16).contains(&keys.len())
        && distinct.len() == keys.len()
        && keys.iter().all(|k| valid_key(k))
        && (1..=3).contains(&min)
        && min as usize <= keys.len()
}

/// True when `proof.witnesses` holds at least `min` confirmations of `proof.receipt_digest` by distinct pinned `keys`
/// and no rejection by one. Verdicts of other keys are ignored; any malformed or unsigned entry fails the rule.
pub(crate) fn rule_met(keys: &[String], min: u32, proof: &Value) -> bool {
    let Some(digest) = proof.get("receipt_digest").and_then(Value::as_str) else {
        return false;
    };
    let Some(list) = proof.get("witnesses").and_then(Value::as_array) else {
        return false;
    };
    if list.len() > MAX_WITNESSES {
        return false;
    }
    let mut yes = BTreeSet::new();
    for v in list {
        // SECURITY: fail closed on anything that does not decode, verify or name this receipt (CWE-347, CWE-636).
        let Ok(w) = Witnessed::deserialize(v) else {
            return false;
        };
        if w.statement.receipt != digest || verify(&w).is_err() {
            return false;
        }
        if keys.contains(&w.node_key) {
            if w.statement.verdict != "confirmed" {
                return false;
            }
            yes.insert(w.node_key);
        }
    }
    yes.len() >= min as usize
}

/// The proof a finish of ledger task `task` is judged on when `spec` has a `witnessed` rule: the caller's proof with
/// `receipt_digest` and `witnesses` REPLACED by what this body holds for the task's last receipt (or removed when it
/// has none). `None` when the spec has no such rule (the proof is used as it is).
///
/// # Errors
/// `store`, `bad_proof` (not an object).
pub(crate) fn supply(r: &Records, task: u64, spec: &DoneSpec, proof: &Value) -> Result<Option<Value>, String> {
    if !spec.needs_witness() {
        return Ok(None);
    }
    let mut m = proof.as_object().ok_or("bad_proof")?.clone();
    // SECURITY: whatever the caller claims about witnesses is dropped (OWASP LLM06).
    m.remove("receipt_digest");
    m.remove("witnesses");
    let last = r.scan_text(KIND_TASK, &format!("{task}/")).last().map(|(k, _)| k);
    if let Some(k) = last {
        let seq: i64 = k.rsplit('/').next().and_then(|s| s.parse().ok()).ok_or("store")?;
        let rec: Receipt = get_as(r, KIND_RECEIPT, &seq_key(seq))
            .map_err(|_| "store".to_string())?
            .ok_or("store")?;
        m.insert("receipt_digest".into(), Value::from(rec.receipt_hash));
        m.insert("witnesses".into(), to_value(&of_receipt(r, seq)?)?);
    }
    Ok(Some(Value::Object(m)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body_done::CriterionRule;
    use crate::body_receipts::{record_at, Action};
    use serde_json::json;

    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn st(receipt: &str, verdict: &str) -> Statement {
        Statement {
            task: "ht_0123456789abcdef".into(),
            receipt: receipt.into(),
            criterion: Criterion {
                kind: "page_contains".into(),
                url: "https://example.org/status?a=1&b=2".into(),
                value: "Order <saved> & \"ok\"".into(),
            },
            verdict: verdict.into(),
        }
    }

    fn act(task: i64) -> Action<'static> {
        Action {
            day: "2026-12-22",
            task_id: Some(task),
            effector: "ui",
            action: "save",
            target: "Report",
            outcome: "ok",
            artifact_sha256: None,
        }
    }

    #[test]
    fn hostile_criteria_and_statements_are_refused() {
        let ok = "a".repeat(64);
        for (k, u, v) in [
            ("url_sha256", "http://example.org/x", ok.as_str()),
            ("url_sha256", "https://127.0.0.1/x", &ok),
            ("url_sha256", "https://[::1]/x", &ok),
            ("url_sha256", "https://localhost/x", &ok),
            ("url_sha256", "https://printer.local/x", &ok),
            ("url_sha256", "https://db.internal", &ok),
            ("url_sha256", "https://intranet/x", &ok),
            ("url_sha256", "https://user:pw@example.org/x", &ok),
            ("url_sha256", "https://example.org:8443/x", &ok),
            ("url_sha256", "https://example.org/x#f", &ok),
            ("url_sha256", "https://example.org/%zz", &ok),
            ("url_sha256", "https://example.org/a b", &ok),
            ("url_sha256", "https://example.org/x", "abc"),
            ("page_contains", "https://example.org/x", ""),
            ("page_contains", "https://example.org/x", "line\nbreak"),
            ("screen_state", "https://example.org/x", "x"),
        ] {
            let c = Criterion {
                kind: k.into(),
                url: u.into(),
                value: v.into(),
            };
            assert!(c.check().is_err(), "{k} {u} {v}");
        }
        for u in ["https://example.org", "https://Example.org:443/a%20b?q=1"] {
            let c = Criterion {
                kind: "url_sha256".into(),
                url: u.into(),
                value: ok.clone(),
            };
            assert!(c.check().is_ok(), "{u}");
        }
        let w = sign(&key(1), st(&ok, "confirmed")).unwrap();
        assert!(verify(&w).is_ok());
        for f in [
            |w: &mut Witnessed| w.statement.verdict = "rejected".into(),
            |w: &mut Witnessed| w.statement.receipt = "b".repeat(64),
            |w: &mut Witnessed| w.statement.task = "ht_0123456789abcdee".into(),
            |w: &mut Witnessed| w.node_key = "c".repeat(64),
        ] {
            let mut t = w.clone();
            f(&mut t);
            assert_eq!(verify(&t).unwrap_err(), "bad_witness_signature");
        }
    }

    /// A typed task needs a pinned witness of its own last receipt: forged, foreign, stale, unpinned and rejected
    /// verdicts all leave it running.
    #[test]
    fn witnessed_task_closes_only_on_its_own_last_receipt() {
        let d = std::env::temp_dir().join(format!("nxdb-witness-body-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut b = Body::create(&d).unwrap();
        let (me, w1, w2, other) = (key(9), key(1), key(2), key(3));
        let pins: Vec<String> = [&w1, &w2].iter().map(|k| crate::sign::public_key_hex(k)).collect();
        let bad = DoneSpec {
            task_type: "remote".into(),
            rules: vec![CriterionRule::Witnessed {
                keys: pins.clone(),
                min: 3,
            }],
        };
        assert_eq!(b.done_register(&bad).unwrap_err(), "bad_criteria");
        b.done_register(&DoneSpec {
            task_type: "remote".into(),
            rules: vec![
                CriterionRule::CommandExitZero,
                CriterionRule::Witnessed { keys: pins, min: 1 },
            ],
        })
        .unwrap();
        let t1 = b.task_add_typed(None, "one", None, 3, Some("remote")).unwrap();
        let t2 = b.task_add_typed(None, "two", None, 3, Some("remote")).unwrap();
        let (l1, l2) = (b.task_start(t1, 60_000).unwrap(), b.task_start(t2, 60_000).unwrap());
        let r1 = record_at(&mut b, &me, &act(t1 as i64), 1).unwrap();
        let good = sign(&w1, st(&r1.receipt_hash, "confirmed")).unwrap();
        // Not stored: a proof that merely carries a genuine verdict is not enough.
        let claim = json!({"exit_code": 0, "receipt_digest": r1.receipt_hash, "witnesses": [good]});
        let fin = |b: &mut Body, id, tok: &str, p: &Value| b.task_finish_checked(id, tok, None, p);
        assert_eq!(fin(&mut b, t1, &l1.token, &claim).unwrap_err(), "criteria_unmet");
        // Refusals at attach.
        assert_eq!(attach(&mut b, 7, &good).unwrap_err(), "unknown_receipt");
        let own = sign(&me, st(&r1.receipt_hash, "confirmed")).unwrap();
        assert_eq!(attach(&mut b, 1, &own).unwrap_err(), "not_independent");
        let foreign = sign(&w1, st(&"d".repeat(64), "confirmed")).unwrap();
        assert_eq!(attach(&mut b, 1, &foreign).unwrap_err(), "receipt_mismatch");
        // An unpinned witness is kept but does not count.
        attach(&mut b, 1, &sign(&other, st(&r1.receipt_hash, "confirmed")).unwrap()).unwrap();
        assert_eq!(fin(&mut b, t1, &l1.token, &claim).unwrap_err(), "criteria_unmet");
        attach(&mut b, 1, &good).unwrap();
        attach(&mut b, 1, &good).unwrap();
        assert_eq!(list(&b, 1).unwrap().len(), 2);
        let flip = sign(&w1, st(&r1.receipt_hash, "rejected")).unwrap();
        assert_eq!(attach(&mut b, 1, &flip).unwrap_err(), "already_witnessed");
        // Task two cannot use task one's witness, even when the proof names it.
        assert_eq!(fin(&mut b, t2, &l2.token, &claim).unwrap_err(), "criteria_unmet");
        // A later receipt of task one needs its own witness; a rejection of it cannot be hidden.
        let r2 = record_at(&mut b, &me, &act(t1 as i64), 2).unwrap();
        assert_eq!(fin(&mut b, t1, &l1.token, &claim).unwrap_err(), "criteria_unmet");
        attach(&mut b, 2, &sign(&w1, st(&r2.receipt_hash, "confirmed")).unwrap()).unwrap();
        attach(&mut b, 2, &sign(&w2, st(&r2.receipt_hash, "rejected")).unwrap()).unwrap();
        assert_eq!(fin(&mut b, t1, &l1.token, &claim).unwrap_err(), "criteria_unmet");
        let r3 = record_at(&mut b, &me, &act(t1 as i64), 3).unwrap();
        attach(&mut b, 3, &sign(&w2, st(&r3.receipt_hash, "confirmed")).unwrap()).unwrap();
        // The other rules still hold.
        assert_eq!(
            fin(&mut b, t1, &l1.token, &json!({"exit_code": 1})).unwrap_err(),
            "criteria_unmet"
        );
        let rep = fin(&mut b, t1, &l1.token, &json!({"exit_code": 0})).unwrap();
        assert_eq!(rep.satisfied, ["command_exit_zero", "witnessed"]);
        drop(b);
        assert!(Body::verify(&d).is_ok());
        let journal: String = std::fs::read_dir(&d)
            .unwrap()
            .filter_map(|e| std::fs::read(e.unwrap().path()).ok())
            .map(|x| String::from_utf8_lossy(&x).into_owned())
            .collect();
        assert!(
            journal.contains(&r3.receipt_hash),
            "the co-signature is kept with the finish"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
