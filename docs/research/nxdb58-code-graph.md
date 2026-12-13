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

## NXDB-58.3b: lazy index

Row NXDB-58.3b (2026-12-13) closes the open loss above. Done-when: "one-shot open + find under embodb's on the same
tree with the same answers; peak memory not above embodb's". The index is now stored as keyed blocks and read
lazily (format `nxdb-codegraph-v2`, [files page](../files/nxdb-embodied.md#code-index-nxdb-codegraph-v2-nxdb-583b-written-now)):
open checks the manifest only, each segment's block index is read and checked on first use, and an answer reads and
checks one or two 8 KiB blocks. A v1 index still opens (decoded whole).

### Method

Same workload H as above on nexus-engine's `crates/` today (1,282 files copied, 1,167 indexed, 33,718 symbols,
200,000 references), three seeds (59, 60, 61), 4-core cloud box. New in the bench: **one-shot open + find** (a fresh
child process per side opens the stored index and answers one `find`; time inside the child; 7 random names, the same
for both sides; median), **peak memory** of that child (VmHWM, beside a child that does nothing: 3.6-3.7 MB), the
**reopen** as the median of 7 fresh opens per side in turn, and the cost of decoding the whole index (what the first
write after an open pays). Data: [data/nxdb58/code-graph-58.3b.json](data/nxdb58/code-graph-58.3b.json) (numbers
only).

### Same answers

1,167 / 1,167 outlines identical (handle, kind, byte span, hash), 300 / 300 sampled names give identical
references, the 1,000 timed `read`s are asserted equal on both sides, 7 / 7 one-shot finds give the same handles, on
every seed. In the tests, `lazy_store_answers_as_the_index_in_memory` compares every answer of the lazy reader with
the index in memory before and after logged edits.

### Results (three seeds; p50 microseconds unless noted, p99 in brackets)

| Workload | NXDB 58.3b | embodb | |
|---|---|---|---|
| **One-shot open + find** (child process, median of 7) | **310-319** | 423-441 | NXDB 1.3-1.4x faster (58.3: 146 ms) |
| **Peak memory of that child** | **5.80-5.88 MB** | 6.18-6.30 MB | NXDB lower (58.3: about 91 MB) |
| Reopen (median of 7) | **77-183** | 92-268 | NXDB faster on every seed |
| Outline of a file | **36.7-38.8** (271-334) | 44.6-46.0 (246-301) | p50 1.2x faster, p99 about level |
| Find a name | **13.8-14.2** (43-49) | 27.5-29.6 (71-74) | 2.0x |
| References of a name | **10.2-10.5** (48-75) | 13.4-13.8 (49-65) | 1.3x |
| Read a symbol (re-reads and hashes the file on both sides) | **55.6-59.8** (565-579) | 61.2-66.0 (522-539) | p50 1.1x faster, p99 7-10 % slower |
| Replace a symbol (durable, journaled) | **3,224-3,530** | 26,995-27,338 | 7.7-8.5x |
| Undo it | **2,058-2,440** | 26,042-26,387 | 10.8-12.8x |
| Index the whole tree | **1.45-1.46 s** | 17.7-18.6 s | 12x |
| Index bytes | **24.2 MB** | 45.2-50.0 MB | half (v1 was 13.4 MB: the v2 block tables and the per-name lists cost space) |
| Decode the whole index (first write after an open) | 194-202 ms | (none) | new cost, see below |

### What each step gave (seed 59-61 ranges, NXDB vs embodb)

| Step | One-shot open + find | Outline | Find | Refs | Read |
|---|---|---|---|---|---|
| 1. Three keyed-block segments, 4 KiB JSON blocks, block indexes read at open | 1,270-1,460 vs 440-510 | 34 vs 44 | 16 vs 34 | 9.5 vs 15 | 222-263 vs 75-85 |
| 2. Five segments, 16 KiB blocks, block indexes read on first use | 418-476 vs 424-471 | 90 vs 49 | 36 vs 32 | 31 vs 15 | 112 vs 67 |
| 3. KB3 blocks: a binary key table, only the asked value parsed | 406-423 vs 431-458 | 70-75 vs 47-48 | 23 vs 29-31 | 19 vs 14 | 84-86 vs 64-67 |
| 4. Compact symbol records (handle and path from the key), 8 KiB blocks, `read` reuses its first lookup, prefix reads stop at the expected count | 399-438 vs 420-476 | 52-55 vs 46-49 | 15 vs 29-30 | 11.5-11.9 vs 13.8-14.1 | 62-63 vs 63-67 |
| 5. A block index keeps its first keys in one allocation | 310-395 vs 451-495 | 50-55 vs 46-49 | 14-15 vs 29-31 | 10.6-11.0 vs 13.9-14.7 | 62-64 vs 63-68 |
| 6. A file's record and symbols in one file-aligned block (`outline/kb`), last checked block kept per segment | **310-319 vs 423-441** | **37-39 vs 45-46** | **14 vs 28-30** | **10.2-10.5 vs 13.4-13.8** | **56-60 vs 61-66** |

Profile notes: with SHA extensions the block hash runs at about 1.5 GB/s (OpenSSL `speed`), so a 16 KiB block costs
about 11 us to check, which is why steps 3-6 shrink the bytes each answer checks (smaller blocks, compact records,
one block per outline) rather than the number of checks. Under callgrind (no SHA extensions) the hash was 79 % of an
outline.

### Reading

* **Done-when met:** one-shot open + find under embodb's on every seed with the same answers, peak memory below
  embodb's. Every steady query is now faster at p50; edits stay 8-13x faster; the index stays half embodb's size.
* **Still embodb's:** (a) the p99 of `read` (7-10 %) and of `outline` (about level): a cold block costs a disk read
  plus a hash; (b) **the first write after an open decodes the whole index** (194-202 ms on this tree, once per open):
  a one-shot `nxdb code replace` costs about 200 ms + 3.4 ms where embodb's costs about 27 ms (estimated from the
  measured parts; not timed as one call). Fix row **NXDB-58.3c**: re-index and log one file from the stored names
  (`defs/kb` keys) without decoding the rest.
* **What the lazy reader keeps:** every byte an answer uses is checked against a SHA-256 that chains up to the
  manifest root (block -> block index -> manifest attribute), damaged blocks answer `index_damaged` instead of a
  wrong answer, and at most one checked block per segment is kept in memory.

**Verdict.** Built and kept (NXDB-58.3b): the open loss is closed and the steady queries now beat embodb too; the
remaining one-shot write cost becomes NXDB-58.3c.
