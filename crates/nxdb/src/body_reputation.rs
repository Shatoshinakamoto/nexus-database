// =============================================================================
// File: crates/nxdb/src/body_reputation.rs
// Purpose: NXDB-58.W13 (ENW-13 "receipt-backed reputation" of the P2P-AI embodied network, plan section 2.16): a book of
//          finished remote-hands tasks per machine, on a body of its own. A task counts as GOOD only when it was done,
//          its receipt is proven to be in the public receipt log (inclusion proof against a tree head this server
//          witnessed, serve_witness.rs), the requester did not dispute it and no witness rejected it. The score is the
//          Wilson lower bound of good / finished. Same counts, names and score as P2P-AI `embodied_trust.go`, plus one
//          rule the gateway lacks: a receipt counts for ONE task (`receipt_reused`).
// Inputs:  events from the reporter that relayed the task (an admin token; UNTRUSTED shapes), proofs and witness
//          verdicts (UNTRUSTED until they verify).
// Outputs: [`Reputation`] counts per machine; never requesters, URLs or task content.
// Store layout (records kinds): `rep` key `<node key>/<task id>` -> [`Outcome`]; `rep_rcpt` key `<receipt digest>` ->
//          `<node key>/<task id>` (one task per receipt).
// Security controls:
//   - CWE-345 / NIST AU-10: "logged" needs an RFC 9162 inclusion proof of the outcome's OWN receipt digest; "witnessed"
//     needs a verdict signature over that digest. The reporter is believed only for done / failed / disputed.
//   - CWE-294: one task per receipt digest, over all machines, so one logged receipt cannot be counted many times.
//   - NIST AU-9: facts only accumulate: no event clears a dispute, a rejection or a failure; every event is a record of
//     the body's hash-chained journal.
//   - CWE-359: machine keys, task ids, digests and words only; requesters are not stored.
//   - CWE-770: 512 outcomes per machine and 200,000 in all (the oldest make room), 3 witnesses per outcome.
// Dependencies: serde, serde_json; body_witness.rs (verdicts), serve_witness.rs (inclusion), serve_votes.rs (Wilson).
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::body::Body;
use crate::body_records::{get_as, to_value, RecSet, Records, RecordsView};
use crate::body_witness::{self, tagged_hex, Witnessed};
use crate::serve_votes::wilson;
use crate::serve_witness::{hash_of, valid_key, verify_inclusion};

/// Records kind of outcomes.
pub const KIND: &str = "rep";
/// Records kind of the receipt index.
pub const KIND_RECEIPT: &str = "rep_rcpt";
/// Newest outcomes kept per machine (P2P-AI `trustOutcomesNode`).
pub const MAX_PER_NODE: usize = 512;
/// Most outcomes in one book.
pub const MAX_OUTCOMES: usize = 200_000;
/// Most witnesses per outcome (P2P-AI `trustMaxWitnesses`).
pub const MAX_WITNESSES: usize = 3;
/// How long after its end a task can be disputed (P2P-AI: 7 days).
pub const DISPUTE_MS: i64 = 7 * 24 * 3600 * 1000;
/// Dispute words (P2P-AI `trustDisputeWords`).
pub const DISPUTE_WORDS: &[&str] = &["not_done", "wrong_result", "damage", "other"];
/// How far ahead of this clock an outcome may end.
const AHEAD_MS: i64 = 5 * 60 * 1000;

/// One finished task as the book keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub done: bool,
    /// Receipt digest (64 lowercase hex) of a done task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<String>,
    /// When the task ended (Unix ms, as reported).
    pub at_ms: i64,
    /// Size of the witnessed log head that proved the receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logged: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disputed: Option<String>,
    /// Witness node key -> confirmed (true) or rejected (false).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub witnesses: BTreeMap<String, bool>,
}

impl Outcome {
    fn good(&self) -> bool {
        self.done && self.logged.is_some() && self.disputed.is_none() && self.witnesses.values().all(|v| *v)
    }
}

/// A machine's public counts (P2P-AI `reputationLocked` names).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Reputation {
    pub tasks: usize,
    pub done: usize,
    pub logged: usize,
    pub disputed: usize,
    pub witnessed: usize,
    pub witness_rejected: usize,
    pub good: usize,
    pub score: f64,
}

fn key_of(node: &str, task: &str) -> Result<String, String> {
    // SECURITY: fixed-length hex ids, so a key cannot reach another machine's entries (CWE-20, CWE-639).
    if !valid_key(node) {
        return Err("bad_node".into());
    }
    if !tagged_hex(task, "ht_", 16) {
        return Err("bad_task".into());
    }
    Ok(format!("{node}/{task}"))
}

fn outcome(r: &Records, key: &str) -> Result<Outcome, String> {
    get_as(r, KIND, key)
        .map_err(|_| "store".to_string())?
        .ok_or_else(|| "unknown_task".into())
}

/// (end time, key, receipt) of every outcome under `prefix`.
fn ended(r: &Records, prefix: &str) -> Result<Vec<(i64, String, Option<String>)>, String> {
    r.scan_text(KIND, prefix)
        .map(|(k, t)| {
            let o: Outcome = serde_json::from_str(t).map_err(|_| "store")?;
            Ok((o.at_ms, k.to_string(), o.receipt))
        })
        .collect()
}

/// Removes the `n` oldest of `old` (with their receipt index entries).
fn evict(mut old: Vec<(i64, String, Option<String>)>, n: usize, sets: &mut Vec<RecSet>) {
    old.sort_unstable();
    for (_, k, rc) in old.into_iter().take(n) {
        sets.push(RecSet::del(KIND, &k));
        if let Some(rc) = rc {
            sets.push(RecSet::del(KIND_RECEIPT, &rc));
        }
    }
}

/// Adds a finished task: `receipt` is the receipt digest of a done task (required then, refused for a failed one).
/// Reporting the same outcome again changes nothing. One journal record.
///
/// # Errors
/// `bad_node`, `bad_task`, `bad_receipt`, `bad_time`, `already_recorded` (another outcome of this task),
/// `receipt_reused` (the digest belongs to another task), `store`, body write errors.
pub fn record(b: &mut Body, node: &str, task: &str, receipt: Option<&str>, at_ms: i64, now: i64) -> Result<(), String> {
    let key = key_of(node, task)?;
    if receipt.is_some_and(|h| hash_of(h).is_none()) {
        return Err("bad_receipt".into());
    }
    if at_ms <= 0 || at_ms > now.saturating_add(AHEAD_MS) {
        return Err("bad_time".into());
    }
    b.stores_change(|r| {
        if let Some(o) = get_as::<Outcome>(r, KIND, &key).map_err(|_| "store")? {
            return if o.receipt.as_deref() == receipt && o.at_ms == at_ms {
                Ok(((), Vec::new()))
            } else {
                Err("already_recorded".into())
            };
        }
        // SECURITY: one logged receipt = one good task at most (CWE-294).
        if receipt.is_some_and(|h| r.get_text(KIND_RECEIPT, h).is_some()) {
            return Err("receipt_reused".into());
        }
        let mut sets = Vec::new();
        let node_prefix = format!("{node}/");
        let mine = r.scan_text(KIND, &node_prefix).count();
        if mine >= MAX_PER_NODE {
            evict(ended(r, &node_prefix)?, mine + 1 - MAX_PER_NODE, &mut sets);
        } else if r.count(KIND) >= MAX_OUTCOMES {
            // Rare full pass, amortised over the 60 writes it makes room for (one record holds 128 sets).
            evict(ended(r, "")?, 60, &mut sets);
        }
        if let Some(h) = receipt {
            sets.push(RecSet::put(KIND_RECEIPT, h, serde_json::Value::from(key.as_str())));
        }
        let o = Outcome {
            done: receipt.is_some(),
            receipt: receipt.map(str::to_string),
            at_ms,
            logged: None,
            disputed: None,
            witnesses: BTreeMap::new(),
        };
        sets.push(RecSet::put(KIND, &key, to_value(&o)?));
        Ok(((), sets))
    })
}

/// Marks a done task's receipt as proven: `proof` shows it is leaf `index` of the log of `size` leaves with `root`.
/// The caller vouches that `root` is a head signed by the pinned log key (`serve_witness::root_at`).
///
/// # Errors
/// `bad_node`, `bad_task`, `unknown_task`, `not_done`, `bad_proof`, `store`, body write errors.
pub fn prove_logged(
    b: &mut Body,
    node: &str,
    task: &str,
    index: u64,
    size: u64,
    root: &[u8; 32],
    proof: &[[u8; 32]],
) -> Result<(), String> {
    let key = key_of(node, task)?;
    b.stores_change(|r| {
        let mut o = outcome(r, &key)?;
        let digest = o.receipt.as_deref().and_then(hash_of).ok_or("not_done")?;
        // SECURITY: the digest is the stored one, never the request's (CWE-345).
        if !verify_inclusion(&digest, index, size, root, proof) {
            return Err("bad_proof".into());
        }
        if o.logged.is_some() {
            return Ok(((), Vec::new()));
        }
        o.logged = Some(size);
        Ok(((), vec![RecSet::put(KIND, &key, to_value(&o)?)]))
    })
}

/// Records the requester's dispute of a done task, within 7 days of its end. It cannot be taken back.
///
/// # Errors
/// `bad_node`, `bad_task`, `bad_reason`, `unknown_task`, `not_done`, `already_disputed`, `dispute_closed`, `store`,
/// body write errors.
pub fn dispute(b: &mut Body, node: &str, task: &str, reason: &str, now: i64) -> Result<(), String> {
    let key = key_of(node, task)?;
    // SECURITY: a menu word, never free text (CWE-20, CWE-117).
    if !DISPUTE_WORDS.contains(&reason) {
        return Err("bad_reason".into());
    }
    b.stores_change(|r| {
        let mut o = outcome(r, &key)?;
        if !o.done {
            return Err("not_done".into());
        }
        if o.disputed.is_some() {
            return Err("already_disputed".into());
        }
        if now.saturating_sub(o.at_ms) > DISPUTE_MS {
            return Err("dispute_closed".into());
        }
        o.disputed = Some(reason.into());
        Ok(((), vec![RecSet::put(KIND, &key, to_value(&o)?)]))
    })
}

/// Adds a witness's signed verdict to a done task.
///
/// # Errors
/// `bad_node`, `bad_task`, `bad_witness`, `bad_criterion`, `bad_witness_signature`, `receipt_mismatch` (about another
/// task or receipt), `not_independent` (signed by the machine itself), `already_witnessed`, `witness_limit`,
/// `unknown_task`, `store`, body write errors.
pub fn witness(b: &mut Body, node: &str, w: &Witnessed) -> Result<(), String> {
    body_witness::verify(w)?;
    let key = key_of(node, &w.statement.task)?;
    if w.node_key == node {
        return Err("not_independent".into());
    }
    let ok = w.statement.verdict == "confirmed";
    b.stores_change(|r| {
        let mut o = outcome(r, &key)?;
        if o.receipt.as_deref() != Some(w.statement.receipt.as_str()) {
            return Err("receipt_mismatch".into());
        }
        match o.witnesses.get(&w.node_key) {
            Some(v) if *v == ok => return Ok(((), Vec::new())),
            Some(_) => return Err("already_witnessed".into()),
            None if o.witnesses.len() >= MAX_WITNESSES => return Err("witness_limit".into()),
            None => {}
        }
        o.witnesses.insert(w.node_key.clone(), ok);
        Ok(((), vec![RecSet::put(KIND, &key, to_value(&o)?)]))
    })
}

/// A machine's counts and score (zeros for an unknown machine).
///
/// # Errors
/// `bad_node`, `store`, body read errors.
pub fn reputation(b: &Body, node: &str) -> Result<Reputation, String> {
    if !valid_key(node) {
        return Err("bad_node".into());
    }
    let mut p = Reputation::default();
    for (_, t) in b.stores()?.scan_text(KIND, &format!("{node}/")) {
        let o: Outcome = serde_json::from_str(t).map_err(|_| "store")?;
        p.tasks += 1;
        if !o.done {
            continue;
        }
        p.done += 1;
        p.logged += usize::from(o.logged.is_some());
        p.disputed += usize::from(o.disputed.is_some());
        p.witnessed += usize::from(o.witnesses.values().any(|v| *v));
        p.witness_rejected += usize::from(o.witnesses.values().any(|v| !*v));
        p.good += usize::from(o.good());
    }
    p.score = wilson(p.good, p.tasks);
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body_witness::{Criterion, Statement};
    use crate::partition::hex;
    use crate::serve_witness::merkle_root;
    use ring::signature::Ed25519KeyPair;

    const T: i64 = 1_800_000_000_000;

    fn task(i: usize) -> String {
        format!("ht_{i:016x}")
    }

    fn digest(i: usize) -> [u8; 32] {
        crate::serve_witness::hash_of(&crate::body_receipts::sha256_hex(&i.to_le_bytes())).unwrap()
    }

    fn verdict(seed: u8, i: usize, v: &str) -> Witnessed {
        body_witness::sign(
            &Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap(),
            Statement {
                task: task(i),
                receipt: hex(&digest(i)),
                criterion: Criterion {
                    kind: "page_contains".into(),
                    url: "https://example.org/".into(),
                    value: "ok".into(),
                },
                verdict: v.into(),
            },
        )
        .unwrap()
    }

    /// Six tasks: good, unlogged, disputed, rejected, failed, confirmed. Only facts that verify move the counts.
    #[test]
    fn only_logged_undisputed_unrejected_tasks_are_good() {
        let d = std::env::temp_dir().join(format!("nxdb-rep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut b = Body::create(&d).unwrap();
        let n = "a".repeat(64);
        for i in 0..6 {
            let h = hex(&digest(i));
            record(&mut b, &n, &task(i), (i != 4).then_some(h.as_str()), T, T).unwrap();
        }
        // A log of one leaf per receipt size 1: root = leaf hash, empty proof.
        for i in [0, 2, 3, 5] {
            prove_logged(&mut b, &n, &task(i), 0, 1, &merkle_root(&[digest(i)]), &[]).unwrap();
        }
        dispute(&mut b, &n, &task(2), "wrong_result", T + 1).unwrap();
        witness(&mut b, &n, &verdict(1, 3, "confirmed")).unwrap();
        witness(&mut b, &n, &verdict(2, 3, "rejected")).unwrap();
        witness(&mut b, &n, &verdict(1, 5, "confirmed")).unwrap();
        let want = Reputation {
            tasks: 6,
            done: 5,
            logged: 4,
            disputed: 1,
            witnessed: 2,
            witness_rejected: 1,
            good: 2,
            score: wilson(2, 6),
        };
        assert_eq!(reputation(&b, &n).unwrap(), want);
        // Attempts to raise the score.
        let (h0, m) = (hex(&digest(0)), "b".repeat(64));
        let r9 = merkle_root(&[digest(9)]);
        assert_eq!(
            record(&mut b, &n, &task(9), Some(&h0), T, T).unwrap_err(),
            "receipt_reused"
        );
        assert_eq!(
            record(&mut b, &m, &task(9), Some(&h0), T, T).unwrap_err(),
            "receipt_reused"
        );
        assert_eq!(
            record(&mut b, &n, &task(4), Some(&hex(&digest(4))), T, T).unwrap_err(),
            "already_recorded"
        );
        assert_eq!(
            prove_logged(&mut b, &n, &task(1), 0, 1, &r9, &[]).unwrap_err(),
            "bad_proof"
        );
        assert_eq!(
            prove_logged(&mut b, &n, &task(4), 0, 1, &r9, &[]).unwrap_err(),
            "not_done"
        );
        assert_eq!(
            witness(&mut b, &n, &verdict(2, 3, "confirmed")).unwrap_err(),
            "already_witnessed"
        );
        assert_eq!(
            dispute(&mut b, &n, &task(0), "rude words", T).unwrap_err(),
            "bad_reason"
        );
        assert_eq!(
            dispute(&mut b, &n, &task(0), "other", T + DISPUTE_MS + 1).unwrap_err(),
            "dispute_closed"
        );
        assert_eq!(
            dispute(&mut b, &n, &task(2), "other", T).unwrap_err(),
            "already_disputed"
        );
        let me = crate::sign::public_key_hex(&Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap());
        assert_eq!(
            witness(&mut b, &me, &verdict(1, 0, "confirmed")).unwrap_err(),
            "not_independent"
        );
        assert_eq!(record(&mut b, "../x", &task(1), None, T, T).unwrap_err(), "bad_node");
        assert_eq!(record(&mut b, &n, "ht_1", None, T, T).unwrap_err(), "bad_task");
        assert_eq!(
            record(&mut b, &n, &task(8), None, T + AHEAD_MS + 1, T).unwrap_err(),
            "bad_time"
        );
        drop(b);
        let b = Body::open(&d).unwrap();
        assert_eq!(reputation(&b, &n).unwrap(), want);
        assert_eq!(reputation(&b, &m).unwrap(), Reputation::default());
        assert!(Body::verify(&d).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_oldest_outcomes_of_a_machine_make_room() {
        let d = std::env::temp_dir().join(format!("nxdb-repcap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut b = Body::create(&d).unwrap();
        let n = "a".repeat(64);
        for i in 0..MAX_PER_NODE + 3 {
            record(&mut b, &n, &task(i), Some(&hex(&digest(i))), T + i as i64, T + 1_000).unwrap();
        }
        assert_eq!(reputation(&b, &n).unwrap().tasks, MAX_PER_NODE);
        let r = b.stores().unwrap();
        assert!(r.get_text(KIND, &format!("{n}/{}", task(2))).is_none());
        assert!(r.get_text(KIND, &format!("{n}/{}", task(3))).is_some());
        assert_eq!(r.count(KIND_RECEIPT), MAX_PER_NODE);
        let _ = std::fs::remove_dir_all(&d);
    }
}
