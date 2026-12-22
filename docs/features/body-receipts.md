# Signed action receipts (NXDB-58.23)

## 1. Overview

Every real-world action an embodied agent takes (a command run, a file converted, a button clicked) gets one Ed25519-signed receipt, SHA-256 chained to the receipt before it. A day is summarised by a signed RFC 6962 Merkle root over all of its receipts, so a deleted or edited receipt is caught. The same key, inputs and time give byte-equal receipts, hashes, roots and signatures on NXDB and embodb.

It is EMB-23 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same operations,
checks, limits, error codes and answers as `nexus-embodb/src/receipts.rs`. What NXDB changes: the state is records
of the body's store faculty ([embodied-body](embodied-body.md), NXDB-58.0c) instead of rows of a separate SQLite
file, so every change is one record of the body's hash-chained journal, checked by `nxdb body verify`, and readable
as of any past moment (`Body::history_at`).

## 2. How it works

Code: `crates/nxdb/src/body_receipts.rs`. Records (kind, key -> value):

* `receipt` `{seq:020}` -> the whole receipt (seq 1, 2, ... in order)
* `receipt_day` `{day}/{seq:020}` -> `true` (index of one day)
* `receipt_task` `{task_id}/{seq:020}` -> `true` (index of one task)
* `receipt_digest` `{day}` -> the last daily digest built for that day

Every change goes through `Body::stores_change`: the module reads the current records, decides, and returns the sets
it wants; the body checks them and writes them as one journal record under the writer lock (all or none).

```mermaid
flowchart LR
  C[caller / executor] --> M[body_receipts.rs]
  M -->|read| R[body records]
  M -->|"sets (one record)"| J[hash-chained journal]
  J --> K[checkpoint records/kb]
```

## 3. How it is secure

* Integrity and non-repudiation (NIST AU-9, AU-10, SI-7; CWE-345, CWE-353): each receipt is signed over its canonical JSON and chained; `verify_all` re-hashes and re-verifies the whole log; the digest's Merkle root covers every receipt of its day. The body journal adds its own chain on top.
* Input validation (CWE-20): day shape `YYYY-MM-DD`, token allow-lists `[A-Za-z0-9._:/-]`, printable bounded target, 64-hex output hash.
* Secret minimisation (CWE-532): a receipt holds a hash of an output, never the output.
* Append-only: there is no delete; an audit record is never forgotten.

Shared with every store module: kinds and keys are allow-listed and bounded, values are canonical JSON of at most
16 KiB, a change holds at most 128 sets, a body holds at most 500,000 entries (CWE-20, CWE-400, CWE-770); stored
values are decoded fail-closed; errors are short fixed codes (CWE-209); the journal and checkpoint are SHA-256
checked (NIST SI-7).

## 4. How to use it

```rust
use nxdb::{body::Body, body_receipts as rc};
let (key, _created) = nxdb::sign::load_or_create_key(&keys_dir)?;
let mut b = Body::open_rw(dir)?;
let r = rc::record(&mut b, &key, &rc::Action { day: "2026-12-19", task_id: Some(7), effector: "cli",
    action: "convert", target: "m.dbrt", outcome: "ok", artifact_sha256: None })?;
assert_eq!(rc::verify_all(&b)?, rc::count(&b)?);
let d = rc::build_daily_digest(&mut b, &key, "2026-12-19")?;
assert!(rc::verify_daily_digest(&b, &d)?);
```

## 5. Dependencies

ring (Ed25519), sha2, serde, serde_json: pinned nxdb dependencies. No new dependency was added (checked 2026-12-19; the pins and their OSV status are in
[SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* A receipt says what this machine did, not that it worked: a second machine can sign a verdict over it ([embodied-network.md](embodied-network.md)).
* The signing key file is the trust root: protect it as nxdb's other keys (owner-only file).
* `verify_all` reads every receipt (linear in the log).
* Receipts count against the body's 500,000-entry cap; there is no rotation yet.

## 7. Troubleshooting

* `chain_broken` / `bad_signature`: a stored receipt was changed or the chain was cut; run `nxdb body verify` and compare with `history --at`.
* `bad_day`, `bad_effector`, `bad_action`, `bad_target`: the input failed the allow-list.
* `store`: a stored value has the wrong shape (damaged body).

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_receipts` (4 tests: chain, signatures, digest, reopen, tamper detection, hostile input, known canonical bytes); embodb's tests for the module are ported as Rust
tests with the same inputs and answers. nexus-database keeps evidence in docs/research (no HistoryTest folder).
