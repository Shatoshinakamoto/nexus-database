# NXDB-58.18 second half: the file-acting saga journal against nexus-embodb

Date 2026-12-19. Row NXDB-58.18 (EMB-18b `saga_fs`), [feature page](../features/body-saga-fs.md). Same bench as
[part 1](nxdb58-stores-wave3a.md) and [part 2](nxdb58-stores-wave3b.md) (`stores`, which now runs nine stores; the
eight earlier stores gave equal answers again), seeds 59-61, release build, 4-core cloud container. Raw numbers:
[data/nxdb58/stores-wave3c.json](data/nxdb58/stores-wave3c.json).

## Method

Two roots start with the same 100 files (0-2 KiB of seeded bytes, so kept copies are both inline and saga files).
2,000 seeded actions run on embodb (SQLite journal, root A) and on NXDB (body journal, root B): 40 % writes, 5 %
mkdir, 15 % moves into four folders, 15 % deletes, 15 % JSON settings keys (nested, created on demand), 6 %
compensable external actions, 4 % irreversible external actions (asked, approved by the "person" from the pending
list, then performed with the approval). Every result or error code and every step (time removed) must be equal.
Every 50 actions, a third of the time the person edits a file first, then the saga is undone: the undo reports
(restored, compensations due, irreversible, stopped at) and every step status must be equal; a new saga starts.
At the end `undo_since(0)` runs on both, and the two roots must hold byte-identical trees.

## Results

All answers equal on all three seeds: 1,563-1,590 successful actions (and every refusal code), 37-39 undos of which
1-4 stopped at the person's change, equal final trees (101-103 entries).

| Operation | NXDB p50 (us) | embodb p50 | NXDB p99 | embodb p99 |
|---|---|---|---|---|
| act (one file / settings / external action) | 384-404 | 948-1,050 | 1,693-3,135 | 2,406-3,689 |
| undo of one saga (about 40 steps) | 13,834-17,596 | 26,793-32,154 | 30,641-59,602 | 55,083-84,046 |

Folder bytes: NXDB 4.21-4.22 MB (body + saga files) vs embodb 1.25-1.47 MB.

## Reading

* Acting is about 2.5x faster at p50 and level to better at p99; an undo is about 1.8-2x faster. Both run the same
  file system work (read, keep, temp write, fsync, rename), so the gap is the journal: one body record versus a
  SQLite transaction with a WAL sync.
* NXDB is bigger on disk: every status change (approve, undone, conflict) is a new journal record holding the whole
  step, where SQLite updates a row in place. Kept copies are the same bytes on both sides. Shorter status-only records
  (or folding more often) would close most of the gap; noted on the plan row, not built (speed and accuracy already
  win, and the size stays well under the 256 MiB copy cap).
* One deliberate difference that the bench cannot see: NXDB refuses any path inside the body folder even when the
  root contains it (embodb's journal is a separate SQLite file the root may contain).
