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

## NXDB-58.3c: one-shot writes and the delta

Row NXDB-58.3c (2026-12-13) closes the write cost left by 58.3b. Done-when: "a one-shot `nxdb code replace` on the
bench tree (open + replace) under embodb's with the same file bytes, journal record and answers afterwards".

### What was built

1. **Lazy writes.** `replace`, `undo` and a changed file re-read build the file's new index entry without decoding
   the index: which of the file's used names the index defines comes from the name keys of `defs/kb` (key tables
   only, values unparsed, names sharing a block share its read: `body_kb::has_keys`) and the stored counts; only a
   name whose base definitions may be hidden (defined by the base version of a changed file) gets a paged check for
   a definition elsewhere. The entry is built before anything is written, so a damaged block stops the edit with
   the file untouched.
2. **The log had to go.** With lazy writes alone, 400 in-process edits left a 12.3 MB log that every open parses
   (65 ms): one-shot replace 96 ms vs embodb's 33 ms, peak memory 30 vs 10 MB. So the log is folded once it passes
   512 KiB into a **delta partition** (`FILE.delta`, format `nxdb-codegraph-delta-v1`): the changed files' keys
   (`outline/kb`, `refs/kb` as the base; `defs/kb`, `uses/kb` keyed `name NUL path`), the paths it holds and the
   names their base versions define (`hidden/kb`). It is bound to the base's random generation.
3. **Folds made cheap.** A fold must not stall the edit that triggers it:

| Fold step (5.2 MB delta + 0.47 MB log, the store left by seed 59) | Fold | In-process replace p99, seed 59 (NXDB vs embodb) | One-shot replace |
|---|---|---|---|
| Old delta values re-read as raw JSON (`RawValue`), hidden names a JSON list read at every open | 75 ms (38 decode, 32 encode + write) | 76.9 vs 52.6 ms (loses) | 12.2 vs 30.4 ms |
| Values copied as stored bytes (no JSON parse); hidden names a keyed segment read only for asked names | 49 ms (19 copy, 16 encode, 11 write) | 54.6 vs 53.6 ms (level) | 11.3 vs 30.8 ms |
| Blocks that keep all their keys and gain none written back as they are, with their hash (`merge_tabled`) | **31 ms** (merge 20, write 10) | **46.6 vs 57.2 ms** | **11.7 vs 31.3 ms** |

   In the last step, outline/kb wrote back 256 of 271 blocks, refs/kb 35 of 40, defs/kb 84 of 264 (a changed
   file's names are spread over the alphabet), uses/kb none of 57; every old block is still hash-checked first.

### Method

Workload H as for 58.3b on nexus-engine's `crates/` (1,282 files copied, 1,167 indexed), seeds 59, 60, 61 (and a
fourth run, seed 62, made while checking memory), 4-core cloud box. New in the bench: **one-shot edits** (7 random
symbols; per side a fresh child process opens the stored index and makes one `replace`, then a fresh one makes the
`undo`; time inside the child; NXDB's edit undone before embodb's); checked each time: the same file bytes after the
edit, the same outline of the file and refs of the name from a fresh open, NXDB's journal record (path, handle,
file hashes), the same symbol back after both undos, NXDB stayed lazy. The 200 in-process replace + undo pairs now
run on the lazily opened NXDB index (the log folds into the delta every 512 KiB). Data:
[data/nxdb58/code-graph-58.3c.json](data/nxdb58/code-graph-58.3c.json) (numbers only).

### Same answers

7 / 7 one-shot edits on every seed: same bytes, answers and symbol, journal record right, file restored, NXDB lazy
throughout. 1,167 / 1,167 outlines and 300 / 300 refs identical as before. In the tests, a fold after every log line
is compared answer by answer with the whole index after every step (`delta_folds_answer_as_the_whole_index`, 149
files in the delta, a delta file losing a name), lazy edits write the same log bytes as edits on the whole index,
and mutations of the fold (old hidden names dropped, dropped keys kept in a written-back block) fail the tests.

### Results (seeds 59-61; seed 62 in brackets)

| Workload | NXDB 58.3c | embodb | |
|---|---|---|---|
| **One-shot replace** (open + replace, child process, median of 7) | **10.5-16.9 ms** (12.2) | 28.4-34.7 ms (30.0) | NXDB 2.1-2.7x faster; 58.3b: about 200 ms (whole decode) |
| One-shot undo | **8.6-11.1 ms** (9.1) | 27.3-34.8 ms (29.0) | 3.0-3.2x |
| Peak memory of the one-shot replace child | **7.6-8.4 MB** (7.0) | 9.9-10.5 MB (9.8) | NXDB lower |
| In-process replace p50 / p90 | **6.8-7.1 / 12.7-17.0 ms** | 28.5-29.2 / 37.0-40.3 ms | 4x / 2.3-2.9x |
| In-process replace p99 | 46.6, 54.8, 48.1 (51.4) ms | 57.2, 50.7, 55.3 (55.6) ms | NXDB under on 3 of 4 runs, 4 ms over on seed 60 |
| In-process replace max | 66.7, 61.5, **735.7** (66.4) ms | 68.5, 69.8, 70.0 (65.4) ms | seed 61 wrote a new base once (see below) |
| In-process replace mean | **9.7-12.1 ms** (9.8) | 30.4-30.7 ms (31.2) | 2.5-3.1x, the base write included |
| In-process undo p50 / p99 / max | **5.3-6.0 / 35.4-41.5 / 38.8-55.3 ms** | 27.7-28.9 / 48.4-50.5 / 64.0-65.3 ms | NXDB faster at every percentile |
| One-shot open + find | **308-354 us** (388) | 404-489 us (448) | as 58.3b |
| Its peak memory | 6.05-6.24 MB (5.51) | 6.15-6.28 MB (5.84) | level (58.3b: 5.80-5.88 vs 6.18-6.30); see below |
| Outline / find / refs / read p50 | 32-35 / 13.4-14.3 / 9.7-10.1 / 52-53 us | 42-46 / 27.3-27.5 / 13.3-13.8 / 61-63 us | as 58.3b |
| Delta left after 400 edits | 1.0-5.3 MB + log 0.14-0.47 MB | (one file, 45.9-50.3 MB) | base 24.2 MB |

### Reading

* **Done-when met:** a one-shot `replace` is 2.1-2.7x faster than embodb's on every seed (undo 3x), with the same
  file bytes, answers and journal record, using less memory. The in-process edit is 4x faster at p50 and at least
  2.5x faster on average.
* **The base write (still embodb's): fix row NXDB-58.3d.** Once the delta plus the log would pass a quarter of the
  base (about 150 distinct files changed, after about 400 random edits here), the fold writes a new base from the
  whole index: 0.74 s measured on the seed-59 store (decode 0.2 s, encode and write the rest), once, in the edit
  that triggers it (seed 61: max 736 ms vs embodb's 70 ms). Next: build the new base the way the delta fold works
  (merge the delta into the base's blocks, rebuilding only the name lists the changed files touch), or bound the
  pause otherwise; done-when the slowest of 400 edits stays under embodb's slowest.
* **The fold itself** adds about 30 ms to one edit in roughly 15-20 (every 512 KiB of log); that is what puts the
  p99 near embodb's (one seed 4 ms over). The delta's `defs/kb` and `uses/kb` are rewritten mostly whole because a
  file's names are spread over the alphabet; the rest of the fold cost is hashing (old blocks checked, new chunks
  hashed) and writing.
* **One-shot find memory:** level with embodb now (one seed 84 KB over). Checked on one store with the 58.3b binary
  and this one in turn: anonymous memory 424-428 vs 432-436 KB and heap peak 131,327 vs 132,719 bytes (dhat), the
  same system calls; the difference is the file-backed pages of the larger binary (RssFile 5.18-5.52 vs 5.74-5.88
  MB), not memory the index uses.
* **Security kept:** a fold checks every old delta block before copying or regrouping it, a block written back keeps
  its verified hash, the delta is used only over the base whose 128-bit random generation it names, a stale delta is
  ignored, a damaged one is never used, and a link at its path is refused.

**Verdict.** Built and kept (NXDB-58.3c): one-shot writes now beat embodb by 2-3x and steady edits by 4x at p50; the
rare base rewrite (0.74 s once per about 150 changed files) becomes NXDB-58.3d.

## NXDB-58.3d: the new base in the background

Row NXDB-58.3d (2026-12-13) closes the last embodb win left by 58.3c: the edit that pushed the delta past a quarter
of the base wrote a whole new base itself (0.74 s; seed 61's slowest edit 736 ms vs embodb's 70 ms). Done-when: "over
400 random edits on the bench tree (seeds 59-61), the slowest NXDB edit under embodb's slowest, with the same
answers; one-shot and p50 not worse".

### What was built

The plan named two ways: merge the delta into the base's blocks, or keep the pause off the edit. The second was
built. The new base is still the whole index decoded and written again, but on a background thread, from files
nobody changes while it runs:

1. **Start.** When a fold finds the delta plus the log past a quarter of the base, the log still goes into the delta
   (a normal 30 ms fold), and a thread (`nxdb-code-base`) is started with the base's generation (`code_gen`) and
   the delta's new random generation (`delta_gen`, 128 bits from `ring::rand::SystemRandom`). It opens its own
   readers, checks the base and delta attributes name those generations (the delta must be a regular file), decodes
   the whole index from them, and writes `FILE.next` with a fresh `code_gen` and the two generations it was built
   from.
2. **Meanwhile.** Edits go on into the log. The log is not folded while the build runs (the delta must stay the one
   the thread reads), up to 16 times its fold size (8 MiB); past that an edit waits for the build.
3. **Swap.** The next fold after the thread has finished, `finish_background()`, or dropping the graph joins the
   thread and swaps: the lazy readers are closed, `FILE.next`'s attributes must name the base and delta in use, it
   is renamed over `FILE`, the delta is removed, and the log (not cleared: it holds the edits made meanwhile) is
   read again over the new base. If anything does not match, `FILE.next` is removed and the old base and delta stay.
4. **Overtaken.** `index` or any whole write (`save`) joins the build first and drops its result. A `FILE.next` left by
   a process that ended is removed at open; a link at that path makes the open fail (`bad_store`).
5. **Switch.** `set_background_base(false)` (or a thread that cannot start) keeps 58.3c's behaviour: the edit that
   passes the quarter writes the new base itself.

Merging the delta into the base's blocks was not tried: the base's `defs/kb` and `uses/kb` are keyed by name, and
about 150 changed files touch names across most of the alphabet, so most of those blocks would be regrouped anyway
(the delta fold already rewrote 84 of 264 `defs/kb` blocks for a smaller change). Moving the work off the edit
bounds the pause without a second merge path in the format.

### Method

Workload H as for 58.3c (nexus-engine `crates/`, 1,282 files copied, 1,167 indexed), seeds 59, 60, 61, 4-core
cloud box, the same binary layout; seed 61 is the run whose edits pass the quarter (same seed, same edits as the
58.3c run that hit 736 ms). The bench keeps the default (background on) and takes no special step: the swap happens
at a later fold or when the graph is dropped at the end. Checked on a re-run of seed 61: the base left after the run
carries `from_base_gen` / `from_delta_gen`, so it is the one the background build wrote, and edits after the swap
were folded into a new delta (1.0 MB); that re-run's slowest replace was 57.8 vs embodb's 68.0 ms. Memory of a whole decode (what the thread holds) was
measured with a throwaway probe on a stored index of the same tree: peak resident set of one process that only
opens, one that decodes the whole index, and one that indexes the tree. Data:
[data/nxdb58/code-graph-58.3d.json](data/nxdb58/code-graph-58.3d.json) (numbers only).

### Same answers

7 / 7 one-shot edits on every seed (same file bytes, outline, refs and symbol back after both undos, journal record
right, NXDB stayed lazy); 1,167 / 1,167 outlines and 300 / 300 refs identical. The test
`background_base_swaps_in_with_the_same_answers` (40 files, every answer compared with a fresh whole index after
every step) covers a build swapped in by a fold, by `finish_background` and by dropping the graph; a build overtaken
by `index`; a leftover `FILE.next` removed at open; a link there refused; and the background switched off.

### Results (seeds 61 / 59 / 60, NXDB 58.3d vs embodb; ms unless noted)

| Workload | NXDB 58.3d | embodb | 58.3c (NXDB) |
|---|---|---|---|
| **In-process replace max** | **57.2 / 67.9 / 58.4** | 67.7 / 69.3 / 68.9 | 735.7 / 66.7 / 61.5 |
| In-process replace p99 | **45.7 / 47.6 / 38.2** | 51.7 / 56.9 / 55.5 | 48.1 / 46.6 / 54.8 |
| In-process replace p50 / p90 | **6.9-7.5 / 12.5-17.7** | 29.0-29.3 / 38.2-39.5 | 6.8-7.1 / 12.7-17.0 |
| In-process replace mean | **9.1-10.5** | 30.7-31.3 | 9.7-12.1 |
| In-process undo p50 / p99 / max | **5.6-6.2 / 37.9-45.1 / 38.7-56.2** | 27.8-28.9 / 51.3-67.9 / 66.2-74.0 | 5.3-6.0 / 35.4-41.5 / 38.8-55.3 |
| One-shot replace (child, median of 7) | **16.8 / 11.5 / 9.9** | 36.5 / 29.0 / 25.4 | 16.9 / 11.7 / 10.5 |
| One-shot undo | **10.9 / 9.5 / 7.8** | 37.1 / 28.7 / 27.0 | 11.1 / 9.1 / 8.6 |
| One-shot replace peak memory (MB) | **8.4 / 7.6 / 7.9** | 10.6 / 10.1 / 10.1 | 8.4 / 7.6 / 7.9 |
| One-shot open + find (us) | **343 / 343 / 326** | 436 / 537 / 435 | 308-354 |
| Outline / find / refs / read p50 (us) | **34-37 / 13.8-14.4 / 10.1-10.2 / 53-57** | 44-46 / 27.6-29.8 / 13.5-14.3 / 61-65 | as before |

| Memory (peak resident set, bench tree) | |
|---|---|
| Open the stored index (lazy) | 2.9 MB |
| Decode the whole index (what the background build holds) | 85.5 MB |
| Index the tree from scratch | 226.7 MB |

### Reading

* **Done-when met on all three seeds:** the slowest in-process edit is under embodb's slowest (57.2 vs 67.7 ms on
  the seed that needed a new base, where 58.3c took 736 ms); seed 59 is closest (67.9 vs 69.3 ms). The slowest
  edits are now the ordinary 30 ms folds stacked on a slow write, not the base. p99 is under embodb's on every
  seed; one-shot replace, undo, open + find and p50 are as in 58.3c.
* **Cost moved, not removed:** the build still decodes and writes the whole index (about 0.7 s of a second core)
  and holds about 85 MB while it runs, once per about 150 changed files. A one-shot CLI command that happens to start
  a build waits for it after printing its answer. A host that cannot spare the memory or a second core switches
  the background off (`set_background_base(false)`) and gets 58.3c's pause instead.
* **Security kept:** the thread reads only files bound to the generations it started from and writes only
  `FILE.next`; the swap checks those generations before replacing anything; folds wait while it runs and whole
  writes join it first, so nothing it reads is replaced under it (CWE-362); a link at `FILE.next` is refused
  (CWE-59); every block it reads is hash-checked as at open (CWE-345).

**Verdict.** Built and kept (NXDB-58.3d): the last code-graph edit pause that lost to embodb is gone (slowest edit
57-68 vs 68-69 ms); remaining code-graph cost is the 30 ms fold, tracked with the other folds in NXDB-58.5d.
