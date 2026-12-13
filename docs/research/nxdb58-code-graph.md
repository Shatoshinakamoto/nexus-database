# NXDB-58.3: the code graph against nexus-embodb (2026-12-13)

Row NXDB-58.3 (plan section 2.16) carries EMB-3 into NXDB: "embodb code-graph tests mirrored; index time and bytes
vs embodb on the same tree". Code: `crates/nxdb/src/body_code.rs`, scanners `crates/nxdb/src/codescan.rs` (a copy of
nexus-engine `nexus-codescan` at commit 7301dcc0c), CLI `nxdb code`. Feature page:
[features/code-graph.md](../features/code-graph.md).

## Method

`body-vs-embodb --code-tree ../nexus-engine/crates --code-only` ([command page](../commands/body-vs-embodb.md)):
a copy of nexus-engine's `crates/` folder (1,270 files copied; 1,155 Rust / Python / JS / TS / Go files indexed, 29 MB
of source) is indexed by both code graphs in one process, each keeping its index on disk (NXDB: one partition plus
its log; embodb: one SQLite file). Then: every file's outline compared (handle, kind, byte span, SHA-256), the
references of 300 random names compared, both reopened, 1,000 random outline / find / refs / read calls each, and
200 random symbols replaced (their own text plus a space) and undone on each side in turn (NXDB edits journaled in
a body, embodb in its `edits` table). The 4-core cloud box was shared with a model eval (about 2.5 cores busy) for
both sides. Data: [data/nxdb58/code-graph-vs-embodb.json](data/nxdb58/code-graph-vs-embodb.json) (numbers only).

## Same answers

| Check | Result |
|---|---|
| Files, symbols, references | 1,155 / 33,360 / 200,000 (the reference cap) on both |
| Outlines (handle, kind, span, hash) | 1,155 / 1,155 files identical |
| References of 300 sampled names | 300 / 300 identical |
| `read` of 1,000 random handles | same symbol hash every time |
| embodb's 8 code-graph tests mirrored (`tests/body_code.rs`) | 8 / 8 pass, same fixtures and expected answers |

## Speed and size (p50 microseconds unless noted; p99 in brackets)

| Workload | NXDB | embodb | NXDB faster by |
|---|---|---|---|
| Index the whole tree (incl. writing the index) | **1.13 s** | 23.3 s (19.7 s in the first run) | 17-21x |
| Outline of a file | 7.9 (50) | 33.2 (174) | 4.2x |
| Find a name | 3.1 (17) | 25.8 (70) | 8.3x |
| References of a name | 0.3 (28) | 12.3 (50) | 41x |
| Read a symbol (re-reads and hashes the file on both sides) | 41.7 (663) | 58.7 (707) | 1.4x |
| Replace a symbol, durable + journaled | **4,815** (26,588) | 31,706 (60,402) | 6.6x |
| Undo it | **3,432** (23,049) | 30,372 (78,936) | 8.9x |
| Reopen | **146,176** | 297 | **0.002x: embodb opens 490x faster** |
| Index bytes | 13.4 MB (+ 11.9 MB log after the 400 edits) | 49.5 MB | 3.7x smaller (2.0x with the log) |
| Undo bytes kept | 15.2 MB in `code-before/` (200 edits; budget 64 MiB) | inside its 49.5 MB | |

The first run (before re-indexes stopped copying every defined name: `entry_for` now reads the index's own name map)
had replace 11.4 ms and undo 10.2 ms; the table is the second run. Full verify of the code body after the bench:
400 records, 200 undo files checked.

## Reading

* **Index, queries, edits: NXDB wins** because the index is built in memory and written once (embodb inserts every
  symbol and reference row through SQLite), lookups are hash-map hits, and an edit re-indexes one file and appends
  one log line instead of deleting and re-inserting rows.
* **Open: embodb wins by far.** SQLite opens lazily; NXDB loads the whole index at open: SHA-256 of every chunk (40 %
  of the open, callgrind), JSON parsing (23 %) and building the lookup maps (28 %). For a long-running agent (MCP
  server) that is paid once; for one-shot CLI calls it dominates. It also holds the index in memory: 91 MB peak RSS
  for this tree. Fix row **NXDB-58.3b** (below).
* **What NXDB adds:** the edit history is part of the body's hash-chained journal (tamper-evident, readable at any
  past moment, checked by `nxdb body verify` together with the undo bytes); an undo never writes back bytes whose
  hash differs from the journal; if an edit cannot be journaled the file is put back; the journal names the root by
  a salted hash, never by its path.

**Verdict.** Built and kept: same answers as embodb on a real 1,155-file tree, 17-21x faster indexing, 4-41x
faster queries, 6.6-8.9x faster edits, 3.7x smaller index. One loss (open time and memory) becomes fix row
NXDB-58.3b: compact per-file records and lazy name / reference tables read through verified chunks (as NXDB-36 and
38i did for stores), Done-when one-shot open + find on this tree under embodb's.

**Reproduce:** see the [command page](../commands/body-vs-embodb.md).
