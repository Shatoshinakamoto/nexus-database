// =============================================================================
// File: crates/nxdb/src/body_rehearsal.rs
// Purpose: NXDB-58.21 (EMB-21 of nexus-embodb carried into NXDB, plan section 2.16): overlay rehearsal before a
//          risky batch. A proposed batch of edits is played on a shadow copy of the live state first; target
//          collisions, protected items and expected-value mismatches are reported with an exact diff and its
//          SHA-256; a batch commits to the live state only when it was clean, approved against that exact diff, not
//          yet committed, and the live state still matches the diff's "before" values.
//          Same operations, checks, limits, conflict strings, diff bytes and SHA-256, and error codes as nexus-embodb
//          `rehearsal.rs` (embodb's study winner: 48 / 48 planted faults caught). What NXDB changes: runs are
//          records of the body's hash-chained journal (verified with the body, readable as of a past moment);
//          the diff and conflict lists are kept bytes (`body_saga::keep`: inline when small, else a content-addressed,
//          SHA-256-checked file in `<body>/saga-files/`), because a 2,000-op diff exceeds a 16 KiB record value.
// Inputs:  session name, the live state map and the proposed batch from an agent (UNTRUSTED); the approval digest
//          (must come from the person who read the diff).
// Outputs: [`RehearsalReport`]s; `commit_to_live` mutates the caller's map only after every check passed.
// Store layout (records kinds):
//   - `reh_run`  key `{id:020}` -> [`Stored`] (counts, digest, kept diff and conflicts, approved / committed bits)
//   - `reh_sess` key `{sha256(session)[..32]}/{id:020}` -> true (index for `list(session)`; sessions may hold
//                spaces and are up to 128 bytes, so the key uses a digest prefix)
//   - `reh_meta` key `ids` -> next run id (embodb's AUTOINCREMENT)
// Security controls:
//   - Dry-run isolation and explicit approval (OWASP LLM06, NIST AC-3): the live map is never touched by
//     `rehearse`; `approve` needs a clean run and the exact diff digest (the person approves what they saw);
//     `commit_to_live` refuses conflicts, missing approval, a second commit, and a live state that drifted.
//   - Input validation and caps (CWE-20, CWE-400): at most 2,000 ops; session 1..128, item 1..256, target 1..512,
//     expected value 1..4096 printable bytes; new value <= 4,096 bytes without NUL (as embodb).
//   - Integrity (NIST SI-7): the diff digest is SHA-256 over the canonical diff JSON; kept files are re-checked
//     against their SHA-256 on every read; run records are in the hash-chained journal.
//   - Fail closed (CWE-703): damaged stored runs or kept bytes are errors (`store`), never defaults.
// Dependencies: serde, serde_json (pinned); crate::body, crate::body_records, crate::body_saga (kept bytes),
//          crate::body_atlas (`sha256_hex`), crate::body_receipts (`printable`, `now_ms`).
// =============================================================================

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_atlas::sha256_hex;
use crate::body_receipts::{now_ms, printable};
use crate::body_records::{get_as, to_value, RecSet, RecordsView};
use crate::body_saga::{keep, kept_bytes, Kept};

/// Records kind of a run.
pub const KIND_RUN: &str = "reh_run";
/// Records kind of the session index.
pub const KIND_SESS: &str = "reh_sess";
/// Records kind of the id counter.
pub const KIND_META: &str = "reh_meta";
/// Maximum operations in one rehearsed batch (CWE-400), as nexus-embodb.
pub const MAX_BATCH_OPS: usize = 2_000;

/// One proposed item of a batch (as nexus-embodb `BatchOp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchOp {
    pub item_id: String,
    pub target: String,
    pub expected_before: Option<String>,
    pub new_value: String,
    #[serde(default)]
    pub protected: bool,
}

/// Difference preview of one operation (as nexus-embodb `DiffEntry`; same field order, so the same JSON bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEntry {
    pub item_id: String,
    pub before: Option<String>,
    pub after_target: String,
    pub after_value: String,
    pub protected: bool,
}

/// Summary of a rehearsal run (as nexus-embodb `RehearsalReport`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RehearsalReport {
    pub run_id: i64,
    pub session: String,
    pub op_count: usize,
    pub conflicts: Vec<String>,
    pub protected_hits: usize,
    pub clean: bool,
    pub approved: bool,
    pub committed: bool,
    pub diff_sha256: String,
    pub diff: Vec<DiffEntry>,
}

/// The stored run (kind `reh_run`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    session: String,
    op_count: i64,
    conflict_count: i64,
    protected_count: i64,
    diff_sha256: String,
    diff: Kept,
    conflicts: Kept,
    approved: bool,
    committed: bool,
    created_ms: i64,
}

/// Live state as the caller keeps it: `item_id -> (target, value)` (as nexus-embodb).
pub type LiveState = HashMap<String, (String, String)>;

fn check_str(s: &str, max: usize, code: &str) -> Result<String, String> {
    if printable(s, max) {
        Ok(s.to_string())
    } else {
        Err(code.to_string())
    }
}

fn run_key(id: i64) -> String {
    format!("{id:020}")
}

fn sess_prefix(session: &str) -> String {
    format!("{}/", &sha256_hex(session.as_bytes())[..32])
}

/// Plays `ops` on a shadow copy of `live_state` (never modified) and stores the run (embodb `rehearse`).
///
/// # Errors
/// `bad_session`, `bad_batch`, `bad_item`, `bad_target`, `bad_value`, `too_large`, `read_only`, saga file and
/// body write errors.
pub fn rehearse(
    b: &mut Body,
    session: &str,
    live_state: &LiveState,
    ops: &[BatchOp],
) -> Result<RehearsalReport, String> {
    rehearse_at(b, session, live_state, ops, now_ms())
}

/// [`rehearse`] with an explicit time.
///
/// # Errors
/// As [`rehearse`].
pub fn rehearse_at(
    b: &mut Body,
    session: &str,
    live_state: &LiveState,
    ops: &[BatchOp],
    now: i64,
) -> Result<RehearsalReport, String> {
    let sess = check_str(session, 128, "bad_session")?;
    if ops.is_empty() || ops.len() > MAX_BATCH_OPS {
        return Err("bad_batch".into());
    }
    // The overlay: same algorithm, same order as embodb (conflict strings and diff bytes must match).
    let mut shadow: LiveState = live_state.clone();
    let mut target_owners: HashMap<String, String> = HashMap::new();
    for (id, (tgt, _)) in &shadow {
        target_owners.insert(tgt.clone(), id.clone());
    }
    let mut seen_targets: HashSet<String> = HashSet::new();
    let mut conflicts = Vec::new();
    let mut diff = Vec::with_capacity(ops.len());
    let mut protected_hits = 0usize;
    for op in ops {
        let item_id = check_str(&op.item_id, 256, "bad_item")?;
        let target = check_str(&op.target, 512, "bad_target")?;
        // SECURITY: bounded value without NUL (CWE-20, CWE-400).
        if op.new_value.len() > 4096 || op.new_value.contains('\0') {
            return Err("bad_value".into());
        }
        let new_val = op.new_value.clone();
        if op.protected {
            protected_hits += 1;
            conflicts.push(format!("protected_item:{item_id}"));
        }
        let current = shadow.get(&item_id).map(|(_, v)| v.clone());
        if let Some(exp) = &op.expected_before {
            let exp_clean = check_str(exp, 4096, "bad_value")?;
            if current.as_deref() != Some(exp_clean.as_str()) {
                conflicts.push(format!("precondition_mismatch:{item_id}"));
            }
        }
        if !seen_targets.insert(target.clone()) {
            conflicts.push(format!("batch_target_collision:{target}"));
        } else if let Some(owner) = target_owners.get(&target) {
            if owner != &item_id {
                conflicts.push(format!("live_target_collision:{target}"));
            }
        }
        if let Some((old_tgt, _)) = shadow.get(&item_id).cloned() {
            if old_tgt != target {
                target_owners.remove(&old_tgt);
            }
        }
        shadow.insert(item_id.clone(), (target.clone(), new_val.clone()));
        target_owners.insert(target.clone(), item_id.clone());
        diff.push(DiffEntry {
            item_id,
            before: current,
            after_target: target,
            after_value: new_val,
            protected: op.protected,
        });
    }
    let diff_json = serde_json::to_string(&diff).map_err(|_| "store".to_string())?;
    let conflicts_json = serde_json::to_string(&conflicts).map_err(|_| "store".to_string())?;
    let diff_sha256 = sha256_hex(diff_json.as_bytes());
    let stored = Stored {
        session: sess.clone(),
        op_count: ops.len() as i64,
        conflict_count: conflicts.len() as i64,
        protected_count: protected_hits as i64,
        diff_sha256: diff_sha256.clone(),
        diff: keep(b, diff_json.as_bytes())?,
        conflicts: keep(b, conflicts_json.as_bytes())?,
        approved: false,
        committed: false,
        created_ms: now,
    };
    let run_id = b.stores_change(|r| {
        let id = get_as::<i64>(r, KIND_META, "ids")?.unwrap_or(0) + 1;
        Ok((
            id,
            vec![
                RecSet::put(KIND_RUN, &run_key(id), to_value(&stored)?),
                RecSet::put(
                    KIND_SESS,
                    &format!("{}{}", sess_prefix(&sess), run_key(id)),
                    serde_json::json!(true),
                ),
                RecSet::put(KIND_META, "ids", serde_json::json!(id)),
            ],
        ))
    })?;
    Ok(RehearsalReport {
        run_id,
        session: sess,
        op_count: ops.len(),
        clean: conflicts.is_empty(),
        conflicts,
        protected_hits,
        approved: false,
        committed: false,
        diff_sha256,
        diff,
    })
}

fn stored(r: &dyn RecordsView, run_id: i64) -> Result<Stored, String> {
    get_as::<Stored>(r, KIND_RUN, &run_key(run_id))
        .map_err(|_| "store".to_string())?
        .ok_or_else(|| "not_found".to_string())
}

/// Approves a clean run against its exact diff digest (embodb `approve`).
///
/// # Errors
/// `digest_mismatch`, `not_found`, `rehearsal_conflict`, `store`, body write errors.
///
/// # Security
/// The digest binds the approval to the diff the person read (NIST AC-3); a run with conflicts cannot be approved.
pub fn approve(b: &mut Body, run_id: i64, expected_diff_sha256: &str) -> Result<(), String> {
    let sha = check_str(expected_diff_sha256, 64, "digest_mismatch")?;
    b.stores_change(|r| {
        let mut s = stored(r, run_id)?;
        if s.conflict_count > 0 {
            return Err("rehearsal_conflict".into());
        }
        if s.diff_sha256 != sha {
            return Err("digest_mismatch".into());
        }
        s.approved = true;
        Ok(((), vec![RecSet::put(KIND_RUN, &run_key(run_id), to_value(&s)?)]))
    })
}

/// Takes back every approval of a run that was not committed yet (NXDB-87: in a fork, `Body::fork_at`; the body it was
/// taken from still holds the approval). Returns how many.
///
/// # Errors
/// `store` (a damaged run), body write errors.
pub(crate) fn withdraw_approvals(b: &mut Body) -> Result<usize, String> {
    let given: Vec<(String, Stored)> = b
        .stores()?
        .scan(KIND_RUN, "", usize::MAX)
        .into_iter()
        .map(|(k, v)| Ok((k, serde_json::from_value::<Stored>(v).map_err(|_| "store".to_string())?)))
        .filter(|x| {
            x.as_ref()
                .map_or(true, |(_, s): &(String, Stored)| s.approved && !s.committed)
        })
        .collect::<Result<_, String>>()?;
    for (key, old) in &given {
        let mut new = old.clone();
        new.approved = false;
        b.stores_change(|_| Ok(((), vec![RecSet::put(KIND_RUN, key, to_value(&new)?)])))?;
    }
    Ok(given.len())
}

fn diff_of(b: &Body, s: &Stored) -> Result<Vec<DiffEntry>, String> {
    let bytes = kept_bytes(b, &s.diff).map_err(|_| "store".to_string())?;
    serde_json::from_slice(&bytes).map_err(|_| "store".to_string())
}

/// Commits a clean, approved, not yet committed run onto `live_state`, after re-checking every "before" value;
/// refuses before mutating anything (embodb `commit_to_live`). Returns how many items changed.
///
/// # Errors
/// `not_found`, `rehearsal_conflict`, `needs_approval`, `already_committed`, `stale_live_state`, `store`, body
/// write errors.
pub fn commit_to_live(b: &mut Body, run_id: i64, live_state: &mut LiveState) -> Result<usize, String> {
    let s = stored(b.stores()?, run_id)?;
    if s.conflict_count > 0 {
        return Err("rehearsal_conflict".into());
    }
    if !s.approved {
        return Err("needs_approval".into());
    }
    if s.committed {
        return Err("already_committed".into());
    }
    let entries = diff_of(b, &s)?;
    // SECURITY: re-check live preconditions before mutating (TOCTOU between rehearsal and commit, CWE-367).
    for e in &entries {
        if live_state.get(&e.item_id).map(|(_, v)| v.as_str()) != e.before.as_deref() {
            return Err("stale_live_state".into());
        }
    }
    // Mark committed first: a crash after this leaves a run that cannot be committed twice (embodb order applies
    // the map first; the caller's map is in memory, so marking first is the safe order for a journal).
    b.stores_change(|r| {
        let mut s2 = stored(r, run_id)?;
        if s2.committed {
            return Err("already_committed".into());
        }
        s2.committed = true;
        Ok(((), vec![RecSet::put(KIND_RUN, &run_key(run_id), to_value(&s2)?)]))
    })?;
    for e in &entries {
        live_state.insert(e.item_id.clone(), (e.after_target.clone(), e.after_value.clone()));
    }
    Ok(entries.len())
}

/// A stored run as a report (embodb `get`).
///
/// # Errors
/// `not_found`, `store`.
pub fn get(b: &Body, run_id: i64) -> Result<RehearsalReport, String> {
    let s = stored(b.stores()?, run_id)?;
    let diff = diff_of(b, &s)?;
    let conflicts: Vec<String> = serde_json::from_slice(&kept_bytes(b, &s.conflicts).map_err(|_| "store".to_string())?)
        .map_err(|_| "store".to_string())?;
    Ok(RehearsalReport {
        run_id,
        session: s.session,
        op_count: s.op_count.max(0) as usize,
        conflicts,
        protected_hits: s.protected_count.max(0) as usize,
        clean: s.conflict_count == 0,
        approved: s.approved,
        committed: s.committed,
        diff_sha256: s.diff_sha256,
        diff,
    })
}

/// Newest runs first (of one session or all), `limit` clamped to 1..=200 (embodb `list`).
///
/// # Errors
/// `bad_session`, `not_found`, `store`.
pub fn list(b: &Body, session: Option<&str>, limit: usize) -> Result<Vec<RehearsalReport>, String> {
    let cap = limit.clamp(1, 200);
    let r = b.stores()?;
    let ids: Vec<i64> = match session {
        Some(s) => {
            let clean = check_str(s, 128, "bad_session")?;
            let prefix = sess_prefix(&clean);
            let mut v: Vec<i64> = r
                .scan(KIND_SESS, &prefix, usize::MAX)
                .iter()
                .filter_map(|(k, _)| k[prefix.len()..].parse().ok())
                .collect();
            v.reverse();
            // A digest prefix could in theory be shared by two sessions: keep only this session's runs.
            v.into_iter()
                .filter(|id| stored(r, *id).is_ok_and(|s| s.session == clean))
                .take(cap)
                .collect()
        }
        None => {
            let mut v: Vec<i64> = r
                .scan(KIND_RUN, "", usize::MAX)
                .iter()
                .filter_map(|(k, _)| k.parse().ok())
                .collect();
            v.reverse();
            v.truncate(cap);
            v
        }
    };
    ids.into_iter().map(|id| get(b, id)).collect()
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
        let d = std::env::temp_dir().join(format!("nxdb-reh-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Tmp(d)
    }
    fn op(item: &str, target: &str, before: Option<&str>, value: &str, protected: bool) -> BatchOp {
        BatchOp {
            item_id: item.into(),
            target: target.into(),
            expected_before: before.map(Into::into),
            new_value: value.into(),
            protected,
        }
    }
    fn live() -> LiveState {
        let mut m = LiveState::new();
        m.insert("a".into(), ("file_a.txt".into(), "v1".into()));
        m.insert("b".into(), ("file_b.txt".into(), "v2".into()));
        m
    }

    /// nexus-embodb tests/part2.rs EMB-21 flow on a body: conflicts found before any mutation, a clean batch needs
    /// the exact digest, commits once, and the run survives a reopen.
    #[test]
    fn emb21_rehearse_approve_commit_and_reopen() {
        let t = tmp("flow");
        let mut b = Body::create(&t.0).unwrap();
        let mut state = live();
        let bad = rehearse(
            &mut b,
            "batch rename",
            &state,
            &[
                op("a", "file_b.txt", Some("v1"), "x", false),
                op("b", "file_c.txt", Some("WRONG"), "y", true),
            ],
        )
        .unwrap();
        assert_eq!(
            bad.conflicts,
            [
                "live_target_collision:file_b.txt",
                "protected_item:b",
                "precondition_mismatch:b"
            ]
        );
        assert_eq!(state, live(), "rehearsal never touches the live map");
        assert_eq!(
            approve(&mut b, bad.run_id, &bad.diff_sha256).unwrap_err(),
            "rehearsal_conflict"
        );
        assert_eq!(
            commit_to_live(&mut b, bad.run_id, &mut state).unwrap_err(),
            "rehearsal_conflict"
        );
        let good = rehearse(
            &mut b,
            "batch rename",
            &state,
            &[op("a", "file_a_renamed.txt", Some("v1"), "v1_new", false)],
        )
        .unwrap();
        assert!(good.clean);
        assert_eq!(
            good.diff_sha256,
            sha256_hex(serde_json::to_string(&good.diff).unwrap().as_bytes())
        );
        assert_eq!(
            commit_to_live(&mut b, good.run_id, &mut state).unwrap_err(),
            "needs_approval"
        );
        assert_eq!(
            approve(&mut b, good.run_id, &"0".repeat(64)).unwrap_err(),
            "digest_mismatch"
        );
        approve(&mut b, good.run_id, &good.diff_sha256).unwrap();
        assert_eq!(commit_to_live(&mut b, good.run_id, &mut state).unwrap(), 1);
        assert_eq!(state["a"], ("file_a_renamed.txt".into(), "v1_new".into()));
        assert_eq!(
            commit_to_live(&mut b, good.run_id, &mut state).unwrap_err(),
            "already_committed"
        );
        drop(b);
        let b = Body::open(&t.0).unwrap();
        let runs = list(&b, Some("batch rename"), 10).unwrap();
        assert_eq!(
            runs.iter().map(|r| r.run_id).collect::<Vec<_>>(),
            [good.run_id, bad.run_id]
        );
        assert!(runs[0].approved && runs[0].committed);
        assert_eq!(runs[1].conflicts, bad.conflicts);
        assert_eq!(list(&b, Some("other"), 10).unwrap().len(), 0);
        assert_eq!(get(&b, 99).unwrap_err(), "not_found");
    }

    #[test]
    fn stale_live_state_and_large_batches_and_bad_input() {
        let t = tmp("big");
        let mut b = Body::create(&t.0).unwrap();
        let mut state = LiveState::new();
        let ops: Vec<BatchOp> = (0..MAX_BATCH_OPS)
            .map(|i| {
                op(
                    &format!("item-{i}"),
                    &format!("target-{i}"),
                    None,
                    &"v".repeat(300),
                    false,
                )
            })
            .collect();
        let rep = rehearse(&mut b, "big", &state, &ops).unwrap();
        assert!(rep.clean && rep.diff.len() == MAX_BATCH_OPS);
        approve(&mut b, rep.run_id, &rep.diff_sha256).unwrap();
        state.insert("item-7".into(), ("elsewhere".into(), "drifted".into()));
        assert_eq!(
            commit_to_live(&mut b, rep.run_id, &mut state).unwrap_err(),
            "stale_live_state"
        );
        assert_eq!(state.len(), 1, "a refused commit changes nothing");
        // The large diff is a kept file and reads back exactly; gc keeps it.
        assert_eq!(crate::body_saga::files_gc(&b).unwrap(), 0);
        assert_eq!(get(&b, rep.run_id).unwrap().diff, rep.diff);
        let seq = b.status().unwrap().seq;
        assert_eq!(rehearse(&mut b, "", &state, &ops[..1]).unwrap_err(), "bad_session");
        assert_eq!(rehearse(&mut b, "s", &state, &[]).unwrap_err(), "bad_batch");
        assert_eq!(
            rehearse(&mut b, "s", &state, &[op("", "t", None, "v", false)]).unwrap_err(),
            "bad_item"
        );
        assert_eq!(
            rehearse(&mut b, "s", &state, &[op("i", "t\n", None, "v", false)]).unwrap_err(),
            "bad_target"
        );
        assert_eq!(
            rehearse(&mut b, "s", &state, &[op("i", "t", None, "v\0", false)]).unwrap_err(),
            "bad_value"
        );
        assert_eq!(b.status().unwrap().seq, seq);
    }
}
