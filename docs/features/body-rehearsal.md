# Overlay rehearsal before risky batches (NXDB-58.21)

## 1. Overview

A proposed batch of edits (renames, value changes) is played on a shadow copy of the live state first. Target collisions, protected items and expected-value mismatches are reported with an exact diff and its SHA-256. The batch commits to the live state only when it was clean, the person approved that exact diff digest, it was not committed before, and the live state still matches the diff's "before" values. embodb's study: 48 / 48 planted faults caught.

It is EMB-21 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same operations,
checks, limits, error codes and answers as `nexus-embodb/src/rehearsal.rs`. What NXDB changes: the state is records
of the body's store faculty ([embodied-body](embodied-body.md), NXDB-58.0c) instead of rows of a separate SQLite
file, so every change is one record of the body's hash-chained journal, checked by `nxdb body verify`, and readable
as of any past moment (`Body::history_at`).

## 2. How it works

Code: `crates/nxdb/src/body_rehearsal.rs`. Records (kind, key -> value):

* `reh_run` `{id:020}` -> counts, diff digest, the diff and conflict lists as kept bytes (inline when small, else a SHA-256-checked file in `<body>/saga-files/`, shared with the saga journal and its `files_gc`), approved and committed bits
* `reh_sess` `{sha256(session)[..32]}/{id:020}` -> `true` (session index)
* `reh_meta` `ids` -> next run id

Every change goes through `Body::stores_change`: the module reads the current records, decides, and returns the sets
it wants; the body checks them and writes them as one journal record under the writer lock (all or none).

```mermaid
flowchart LR
  C[caller / executor] --> M[body_rehearsal.rs]
  M -->|read| R[body records]
  M -->|"sets (one record)"| J[hash-chained journal]
  J --> K[checkpoint records/kb]
```

## 3. How it is secure

* Dry-run isolation and explicit approval (OWASP LLM06, NIST AC-3): `rehearse` never touches the live map; approval is bound to the diff digest; commit refuses conflicts, missing approval, a second commit and drifted live state (CWE-367).
* Input validation and caps (CWE-20, CWE-400): 2,000 ops per batch; bounded printable session, item, target and expected values; new value up to 4,096 bytes without NUL.
* Integrity (NIST SI-7): SHA-256 diff digest over the canonical diff JSON (byte-equal to embodb's); kept files re-checked on every read.
* A run is marked committed before the caller's map changes, so a crash cannot apply it twice.

Shared with every store module: kinds and keys are allow-listed and bounded, values are canonical JSON of at most
16 KiB, a change holds at most 64 sets, a body holds at most 500,000 entries (CWE-20, CWE-400, CWE-770); stored
values are decoded fail-closed; errors are short fixed codes (CWE-209); the journal and checkpoint are SHA-256
checked (NIST SI-7).

## 4. How to use it

```rust
use nxdb::{body::Body, body_rehearsal as rh};
let mut b = Body::open_rw(dir)?;
let rep = rh::rehearse(&mut b, "rename invoices", &live, &ops)?;
if rep.clean {
    // show rep.diff to the person; they approve this exact digest
    rh::approve(&mut b, rep.run_id, &rep.diff_sha256)?;
    rh::commit_to_live(&mut b, rep.run_id, &mut live)?;
}
```

## 5. Dependencies

serde, serde_json, sha2 (via body_atlas): pinned nxdb dependencies; saga kept bytes for large diffs. No new dependency was added (checked 2026-12-19; the pins and their OSV status are in
[SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* The live state is the caller's map; applying it to real files is the executor's job.
* When two live items share a target, the overlay's owner for that target follows hash-map order (as embodb).
* A diff larger than 16 MiB is refused (`too_large`).

## 7. Troubleshooting

* `rehearsal_conflict`: the run had conflicts; fix the batch and rehearse again.
* `digest_mismatch`: the approval was for another diff.
* `stale_live_state`: the live state changed since the rehearsal.
* `store`: a stored run or kept file is damaged.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_rehearsal` (2 tests: conflicts before mutation, digest-bound approval, single commit, reopen and session list; a 2,000-op batch as a kept file, stale live state, hostile input); embodb's tests for the module are ported as Rust
tests with the same inputs and answers. nexus-database keeps evidence in docs/research (no HistoryTest folder).
