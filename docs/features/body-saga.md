# Saga journal (NXDB-58.18 (saga part))

## 1. Overview

Every effector call is recorded with its target, a reversibility class (`undoable`, `compensable`, `irreversible`) and its compensating action. A reverse rollback ("undo the last N steps", or every step since a time) walks one session's steps newest first and stops at the first irreversible step. An irreversible step is refused unless the person's approval is recorded with it. The file-journal half of the row, which performs file and settings actions and undoes them exactly, is [body-saga-fs](body-saga-fs.md).

It is EMB-18 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same operations,
checks, limits, error codes and answers as `nexus-embodb/src/saga.rs`. What NXDB changes: the state is records
of the body's store faculty ([embodied-body](embodied-body.md), NXDB-58.0c) instead of rows of a separate SQLite
file, so every change is one record of the body's hash-chained journal, checked by `nxdb body verify`, and readable
as of any past moment (`Body::history_at`).

## 2. How it works

Code: `crates/nxdb/src/body_saga.rs`. Records (kind, key -> value):

* `saga_step` `<session> <seq:020>` -> the step (action, target, reversibility, compensation, time, rolled-back mark)
* `saga_rollback` `<session> <id:020>` -> the steps one rollback reverted
* `saga_meta` counters (`seq`, `rollback`)
* Bytes too large for a record (compensating payloads over 512 B) are kept as files `<body>/saga-files/<sha256>`, content-addressed; `files_gc` removes files no record names.

Every change goes through `Body::stores_change`: the module reads the current records, decides, and returns the sets
it wants; the body checks them and writes them as one journal record under the writer lock (all or none).

```mermaid
flowchart LR
  C[caller / executor] --> M[body_saga.rs]
  M -->|read| R[body records]
  M -->|"sets (one record)"| J[hash-chained journal]
  J --> K[checkpoint records/kb]
```

## 3. How it is secure

* Hard human gate (OWASP LLM06, NIST AC-3, CWE-862): `irreversible` needs `approved_by_person`; MCP servers must refuse a model-supplied approval.
* Input validation (CWE-20): session and action kind `[A-Za-z0-9._:/-]{1,64}`, printable targets up to 512 bytes, payload JSON up to 16 KiB without NUL.
* Bounds (CWE-400, CWE-770): at most 50,000 steps, rollback window 1..=500.
* Saga files (CWE-22, CWE-59, CWE-367, CWE-732, NIST SI-7): fixed 64-hex names in a fixed subfolder, never a model path; the folder must be a real folder, owner-only; files are written to a `create_new` temp name, synced and renamed; reads use `O_NOFOLLOW` on Unix, check type and length on the open handle, then compare the SHA-256.
* A rollback is one journal record (all of its marks or none).

Shared with every store module: kinds and keys are allow-listed and bounded, values are canonical JSON of at most
16 KiB, a change holds at most 128 sets, a body holds at most 500,000 entries (CWE-20, CWE-400, CWE-770); stored
values are decoded fail-closed; errors are short fixed codes (CWE-209); the journal and checkpoint are SHA-256
checked (NIST SI-7).

## 4. How to use it

```rust
use nxdb::{body::Body, body_saga::{SagaJournal, Reversibility, CompensatingAction}};
let mut b = Body::open_rw(dir)?;
let s = SagaJournal::new();
let comp = CompensatingAction { kind: "rename".into(), target: "b.txt".into(), payload_json: r#"{"to":"a.txt"}"#.into() };
s.record(&mut b, "sess1", "rename", "a.txt", Reversibility::Compensable, Some(&comp), false)?;
let plan = s.rollback_last(&mut b, "sess1", 5)?; // compensations to run, newest first
```

## 5. Dependencies

serde, serde_json, sha2, libc (Unix `O_NOFOLLOW`), windows-sys via `winacl` (Windows owner-only ACL): pinned nxdb dependencies. No new dependency was added (checked 2026-12-19; the pins and their OSV status are in
[SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* The rollback plan says what to run; executing the compensations is the executor's job.
* `history_at` views of steps whose saga files were removed by `files_gc` answer `saga_file_missing`.
* File and settings actions with exact undo are the other half of the row: [body-saga-fs](body-saga-fs.md).

## 7. Troubleshooting

* `needs_approval`: an irreversible step without the person's approval.
* `missing_compensation` / `bad_compensation`: a compensable step needs a valid compensating action.
* `saga_full`: 50,000 steps reached.
* `saga_file_bad` / `saga_file_missing`: a saga file was changed or removed on disk.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_saga` (4 tests: irreversible gate and reverse rollback, read-only body and file gc, hex round trip and more); embodb's tests for the module are ported as Rust
tests with the same inputs and answers. nexus-database keeps evidence in docs/research (no HistoryTest folder).
