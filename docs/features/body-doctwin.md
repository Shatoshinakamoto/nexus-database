# Document twin: cells, keys, sections and slides as handles (NXDB-58.25)

## 1. Overview

Agents that edit spreadsheets, configs or slide notes through a GUI are slow and brittle, and rewriting whole files wastes tokens and risks clobbering other changes. The document twin indexes CSV / TSV cells and rows, JSON top-level keys, INI / CFG settings and Markdown sections and `---` slides into small handles (`sheet.csv:R2C3`, `cfg.json:retries`, `app.ini:[db]host`, `notes.md:sec:Plan`, `deck.md:slide:2`). An agent outlines a file, reads one unit, and replaces just that unit when its SHA-256 still matches what it read; every edit can be undone exactly.

It is EMB-25 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same operations,
checks, limits, error codes and answers as `nexus-embodb/src/doctwin.rs`. What NXDB changes: the state is records
of the body's store faculty ([embodied-body](embodied-body.md), NXDB-58.0c) instead of rows of a separate SQLite
file, so every change is one record of the body's hash-chained journal, checked by `nxdb body verify`, and readable
as of any past moment (`Body::history_at`).

## 2. How it works

Code: `crates/nxdb/src/body_doctwin.rs`. Records (kind, key -> value):

* `doctwin_doc` `<path>` -> SHA-256, size, kind, unit count, and the unit list (inside the record when its JSON is at most 12 KiB, else kept bytes in `saga-files/`)
* `doctwin_edit` `{id:020}` -> path, the file's earlier bytes (kept bytes), before / after SHA-256, handle, time, undone
* `doctwin_meta` `edit_ids` -> last edit id

One document is one record, so a 10,000-cell sheet is not 10,000 records. The scanners are embodb's, copied unchanged, so handles, line numbers and byte spans are identical. A handle is looked up by trying each `path:` prefix that names an indexed document. Reads decode the stored JSON text directly (`Records::get_text`).

Every change goes through `Body::stores_change`: the module reads the current records, decides, and returns the sets
it wants; the body checks them and writes them as one journal record under the writer lock (all or none).

```mermaid
flowchart LR
  C[caller / executor] --> M[body_doctwin.rs]
  M -->|read| R[body records]
  M -->|"sets (one record)"| J[hash-chained journal]
  J --> K[checkpoint records/kb]
```

## 3. How it is secure

* Root confinement (CWE-22, CWE-59): relative paths only (no `..`, absolute, prefix or empty component), the target must be a regular file (links refused) whose canonical path is under the canonical root; the body folder is never indexed or edited, even when it lies under the root.
* Optimistic concurrency (CWE-367): `replace` needs the unit's current SHA-256 and re-reads the file just before writing; `undo` restores only when the file still holds what the edit wrote.
* Atomic writes (CWE-377): CSPRNG temp name, `create_new`, synced, renamed, permissions kept; the earlier bytes are kept before the file changes.
* Caps (CWE-400, CWE-770): documents <= 4 MiB, replacement <= 1 MiB without NUL, index walk <= 20,000 files and depth 24; hidden, `.git`, `target`, `node_modules`, `dist`, `build` folders skipped.
* Parsing: bounded byte scanners only (no evaluation of file contents).

Shared with every store module: kinds and keys are allow-listed and bounded, values are canonical JSON of at most
16 KiB, a change holds at most 128 sets, a body holds at most 500,000 entries (CWE-20, CWE-400, CWE-770); stored
values are decoded fail-closed; errors are short fixed codes (CWE-209); the journal and checkpoint are SHA-256
checked (NIST SI-7).

## 4. How to use it

```rust
use nxdb::{body::Body, body_doctwin::DocTwin};
let mut b = Body::open_rw(&body_dir)?;
let tw = DocTwin::open(&b, &project_root)?;
tw.index(&mut b)?;
let units = tw.outline(&mut b, "budget.csv")?;               // handles, lines, byte spans, hashes
let cell = tw.read_handle(&mut b, "budget.csv:R4C2")?;
let ed = tw.replace(&mut b, "budget.csv:R4C2", &cell.unit.sha256, "1250")?;
tw.undo(&mut b, ed.edit_id)?;                                 // exact earlier bytes
```

## 5. Dependencies

serde, serde_json and ring (CSPRNG temp names), all pinned already. No new dependency was added (checked 2026-12-19; the pins and their OSV status are in
[SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* Scanners are structural, not full parsers: JSON gives top-level keys only, INI ignores continuation lines, Markdown sections run to the next heading of the same or higher level (as embodb).
* Handles name positions (`R4C2`, `#2` for a repeated key), so inserting a row shifts later handles; read the outline again after structural edits.
* Disk: every re-index writes the unit list again (bench folder 6.4-6.9 MB vs embodb 0.66-0.73 MB); `body_saga::files_gc` removes unit-list files no record names any more.
* A read right after an outside change re-indexes the document and syncs one journal record, so read p99 is above embodb's (267-320 vs 117-137 us).

## 7. Troubleshooting

* `unknown_handle`: outline the file again (the document changed or was never indexed).
* `changed_since`: the unit or file changed after you read it; read it again and retry.
* `bad_path`: the path leaves the root, is absolute, or points into the body folder.
* `unknown_file`: missing, a link, or not a regular file.
* `file_too_big`: documents are limited to 4 MiB.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_doctwin` (2 tests: the four formats, one-unit reads, a stale and a good replace, undo after a reopen, `already_undone`; the body folder and links are never documents); embodb's tests for the module are ported as Rust
tests with the same inputs and answers. nexus-database keeps evidence in docs/research (no HistoryTest folder).
