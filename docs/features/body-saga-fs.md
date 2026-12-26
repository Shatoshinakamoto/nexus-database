# File-acting saga journal (undo for the real world) (NXDB-58.18)

## 1. Overview

The saga journal of [body-saga](body-saga.md) records effector calls and hands back rollback plans. This file journal goes further: it PERFORMS file and settings actions itself (write, create, move, delete, mkdir, one JSON settings key), keeps what it needs, and undoes them exactly. Every step has a reversibility class: `undoable` (the journal restores the earlier state itself), `compensable` (an action outside the journal, such as a draft created in an app, with a compensating action the executor must run) or `irreversible` (send, pay, delete or overwrite of a file over 16 MiB), which is refused until the person approves that exact intent. Undo walks steps newest first and stops at the first step whose result was changed since by the person or another program, so their change is never destroyed. `undo_since(ms)` is "undo the last ten minutes".

It is EMB-18b of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same operations,
checks, limits, error codes and answers as `nexus-embodb/src/saga_fs.rs`. What NXDB changes: the state is records
of the body's store faculty ([embodied-body](embodied-body.md), NXDB-58.0c) instead of rows of a separate SQLite
file, so every change is one record of the body's hash-chained journal, checked by `nxdb body verify`, and readable
as of any past moment (`Body::history_at`).

## 2. How it works

Code: `crates/nxdb/src/body_saga_fs.rs`. Records (kind, key -> value):

* `saga_fs_step` `{id:020}` -> the step: saga, time, op, class, intent and its SHA-256, paths, the kept earlier bytes or settings value (`body_saga::Kept`), whether something was there before, the SHA-256 of what the step left, compensation, status (`done`, `pending_approval`, `approved`, `undone`, `compensation_due`, `compensated`, `conflict`)
* `saga_fs_saga` `{id:020}` -> label, start time, step count
* `saga_fs_sidx` `{saga:020}/{id:020}` -> steps of a saga in order
* `saga_fs_pend` `{id:020}` -> saga and intent SHA-256 while a step waits for approval
* `saga_fs_done` `{id:020}` -> time, while a step is `done` (the undo candidates)
* `saga_fs_meta` `saga_ids`, `step_ids`, `copies` (bytes kept by `done` / `conflict` steps)

Earlier file contents are kept with `body_saga::keep`: inline when at most 512 bytes, else a content-addressed file `<body>/saga-files/<sha256>` written and synced BEFORE the file it protects is changed, and checked against its SHA-256 and length when undo reads it. `body_saga::files_gc` keeps every copy a step still names.

Every change goes through `Body::stores_change`: the module reads the current records, decides, and returns the sets
it wants; the body checks them and writes them as one journal record under the writer lock (all or none).

```mermaid
flowchart LR
  C[caller / executor] --> M[body_saga_fs.rs]
  M -->|read| R[body records]
  M -->|"sets (one record)"| J[hash-chained journal]
  J --> K[checkpoint records/kb]
```

## 3. How it is secure

* Root confinement (CWE-22, CWE-59): relative paths only (no `..`, absolute, drive, UNC or `:`), the canonical parent must be under the canonical root, the target is never a link. The body folder is refused even when it lies under the root: an agent can never act on the journal that judges it.
* Atomic writes (CWE-377, CWE-362): temp file with a CSPRNG name opened `create_new` (0600 on Unix), synced, renamed; an existing file keeps its permissions.
* Human gate (OWASP LLM06, NIST AC-3, CWE-862): an irreversible action records a `pending_approval` step and fails `needs_approval`; only `FileSaga::approve` (the person's CLI, never a model tool) marks it approved; the approval is bound to the saga and the SHA-256 of the exact intent text and is consumed once (`approval_mismatch` otherwise).
* Undo never overwrites a change it did not make (CWE-367): each step checks the file SHA-256 / settings value SHA-256 it left; a mismatch marks the step `conflict` and stops the undo there.
* Caps (CWE-400, CWE-770): one kept copy <= 16 MiB, all kept copies <= 256 MiB, texts <= 2 KiB, 10,000 steps per saga, settings files <= 4 MiB, settings keys 1-8 segments of `[A-Za-z0-9_-]`.
* Integrity and fail closed (NIST SI-7, CWE-703): steps are records of the hash-chained journal; a damaged step or kept copy is an error, never a default.

Shared with every store module: kinds and keys are allow-listed and bounded, values are canonical JSON of at most
16 KiB, a change holds at most 128 sets, a body holds at most 500,000 entries (CWE-20, CWE-400, CWE-770); stored
values are decoded fail-closed; errors are short fixed codes (CWE-209); the journal and checkpoint are SHA-256
checked (NIST SI-7).

## 4. How to use it

```rust
use nxdb::{body::Body, body_saga_fs::{Class, FileSaga}};
let mut b = Body::open_rw(&body_dir)?;
let fs = FileSaga::open(&b, &project_root)?;       // the folder the agent may act on
let saga = fs.begin(&mut b, "tidy the downloads")?;
fs.write(&mut b, saga, "notes/todo.md", b"- [ ] ship", None)?;
fs.move_path(&mut b, saga, "a.pdf", "papers/a.pdf")?;
fs.set_json(&mut b, saga, "settings.json", "editor.tabSize", &serde_json::json!(4))?;
fs.external(&mut b, saga, Class::Compensable, "draft created", Some("delete the draft"), None)?;
// irreversible: first call fails needs_approval and lists the step in fs.pending(&b);
// the person runs approve(step) from their own CLI, then the executor calls again with Some(step).
let report = fs.undo(&mut b, saga)?;                // or fs.undo_since(&mut b, ten_minutes_ago)
// report.restored, report.compensations_due, report.irreversible, report.stopped_at
```

## 5. Dependencies

serde, serde_json and ring (CSPRNG temp names), all pinned already; crate::body_saga (kept bytes), crate::body_code (`safe_rel`). No new dependency was added (checked 2026-12-19; the pins and their OSV status are in
[SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* A crash between the file action and its journal record leaves the action done but unrecorded (as embodb, whose SQLite row follows the action too); the kept copy is written first, so nothing is lost, and `files_gc` removes an unnamed copy.
* Moves keep no copy: undo moves the file back only when nothing is at the old place and the moved file is unchanged.
* Kept copies are not encrypted (they are owner-only files in the body folder); do not point a root at secrets you would not keep in the body.
* Each undo step is its own journal record (as embodb's separate UPDATEs), so a long undo grows the journal; the bench folder was 4.2 MB vs embodb's 1.3-1.5 MB for ~1,600 actions.

## 7. Troubleshooting

* `bad_path`: the path is absolute, has `..`, `:` or a link, leaves the root, or points into the body folder.
* `no_parent`: create the parent folder first (`mkdir`).
* `needs_approval`: the step is waiting in `pending`; the person must approve it (`nxdb body journal approve`, also while the
  agent's MCP server runs), then call again with its id.
* `approval_mismatch`: the id is for another saga or intent, not approved, or already used.
* `journal_full` / `too_many_steps`: undo or finish old sagas, then run `body_saga::files_gc`.
* Undo stopped (`stopped_at`): the file changed after the step; look at it, then undo the remaining steps by hand or leave them.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_saga_fs` (4 tests: exact undo of every op after a reopen, stop at a person's change, the approval gate (asked once, exact intent, used once), path refusals incl. links and the body folder); embodb's tests for the module are ported as Rust
tests with the same inputs and answers. nexus-database keeps evidence in docs/research (no HistoryTest folder).
