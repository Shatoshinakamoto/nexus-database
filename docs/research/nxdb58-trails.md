# NXDB-58.11: associative trails on the body, against nexus-embodb (2026-12-13)

Row NXDB-58.11 (plan section 2.16) carries embodb's EMB-11 trails (`crates/nexus-embodb/src/trails.rs` in
nexus-engine) into the NXDB body: learned links between items touched in one working session, recall, named trails
and forget, with the same rules, limits, MCP tool names and answers. Done when "the same recalls as embodb on bench L,
writes faster, and the reopen to the first recall no slower than embodb's, folded and as left". Code:
`crates/nxdb/src/body_trails.rs` (the faculty and the keyed replay), `crates/nxdb/src/body.rs` (format v6, operations,
keyed reads), `crates/nxdb/src/body_kb.rs` (keyed blocks v2), `crates/nxdb/src/mcp_body.rs` (4 tools),
`crates/nxdb/src/bin/nxdb.rs` (`nxdb body trail`). Feature page: [features/body-trails.md](../features/body-trails.md);
format: [files/nxdb-embodied.md](../files/nxdb-embodied.md). Data (numbers only):
[data/nxdb58/trails-58.11.json](data/nxdb58/trails-58.11.json).

## Bench L

`scripts/bench/body_vs_embodb --trails 3000 --trails-only --seed S` (S = 59, 60, 61), release builds, the cloud box
(4 cores, shared). 600 items over 30 topics; 60-64 sessions of 20..80 touches drawn mostly from one topic; 200 named
trails; then 500 recalls (some by kind), 500 `trails_through`, the reopen measurements, 50 forgets and 100 recalls
again. Both sides get the same calls with the same timestamps. A reopen time is the median of 7 fresh opens, each
open plus the first recall (files in the page cache on both sides).

### Answers

| Check | Seed 59 | 60 | 61 |
|---|---|---|---|
| recalls in the same order as embodb | 500/500 | 500/500 | 500/500 |
| largest strength difference at the same rank | 1.0e-9 | 1.0e-9 | 1.0e-9 |
| `trails_through` equal | 500/500 | 500/500 | 500/500 |
| forget counts equal | 50/50 | 50/50 | 50/50 |
| recalls and trails equal after the forgets | 100/100 | 100/100 | 100/100 |
| every reopen (live, as left, folded, worst live) answers as embodb | yes | yes | yes |

Strengths are fixed point on NXDB (1.0 = 2^32, integer decay) and `f64` on embodb, hence the 1e-9.

### Calls on an open store (p50, us)

| Call | NXDB (59 / 60 / 61) | embodb (59 / 60 / 61) |
|---|---|---|
| touch | 125 / 130 / 130 | 13,570 / 13,456 / 14,579 |
| recall (20) | 5.3 / 5.3 / 5.6 | 17.3 / 16.4 / 18.0 |
| trails_through | 1.0 / 0.9 / 1.0 | 53.6 / 53.9 / 57.1 |
| save trail | 93 / 102 / 129 | 600 / 726 / 826 |
| forget | 129 / 145 / 155 | 1,695 / 2,025 / 2,126 |
| end session | 109 / 114 / 109 | 3.0 / 2.9 / 2.9 |

NXDB writes one journal record per change (fsync'd); embodb rewrites up to 32 link rows per touch in SQLite. Ending a
session is the one loss: embodb keeps windows in memory only (so its sessions start empty after a restart), NXDB
journals the end like every other change. Row NXDB-58.11c tracks it.

### Reopen to the first recall (median of 7 opens, us)

| State | NXDB (59 / 60 / 61) | median | embodb (59 / 60 / 61) | median |
|---|---|---|---|---|
| after a fold | 50 / 56 / 74 | **56** | 62 / 78 / 103 (as left) | 78 |
| as the writer left it (tail 0 / 0 / 12) | 53 / 59 / 73 | **59** | 62 / 78 / 103 | 78 |
| live: writer still open, tail 35 / 36 / 12 records | 82 / 91 / 78 | **82** | 64 / 67 / 86 (writer open) | 67 |
| live, worst: one record short of an in-session fold, 95 / 93 / 100 records | 144 / 134 / 157 | **144** | 64 / 67 / 86 | 67 |

NXDB wins folded and as left, and loses with a live tail: about 0.55 us per tail record at open (each record's chain
link and SHA-256 are checked) plus about 0.2 us per waiting touch on every keyed recall. Row NXDB-58.11b tracks it.
Seed 61 ran slower on both sides (shared CPU).

Store size: checkpoint 595-640 KB, body folder 1.43-1.48 MB (with the journal history) against embodb's 1.47-1.60
MB database. Closing the writer: 1-7 ms (a fold when the tail is worth it).

## How the reopen was won

The first build read a trails block the way 58.5c read competence blocks: through the 64 KiB checkpoint chunks around
it, each SHA-checked. A fair reopen (median of 7) then cost 190-380 us against embodb's 61-66, though one-shot timings
had suggested a tie (they weighed one cold open on each side). Measured with throwaway probes, then fixed:

| Cost (35-record live tail unless noted) | Before | After | Change |
|---|---|---|---|
| a block read: hash 64 KiB of chunks | 70-85 us | 7.4 us (pread 0.4, SHA-256 2.5, key lookup 4.5) | **keyed blocks v2**: each block's SHA-256 in the index, the index checked against a manifest attribute (`kb_index_sha256`, covered by the partition root); a keyed read hashes only its block |
| parse the one value out of a 4 KiB block | 20-44 us (whole block) | 4.5 us | skip-parse: only the key's value is built; every key still checked ascending and in range |
| waiting touches, per recall | 0.4 us/record parse + 0.5 copies | 0.1 + 0.1 | a touch in this code's exact form is read from its text (equal to the parse, tested); session windows borrow their items |
| waiting saved trails, parsed with every step on every recall | live reopen 185 us (seed 59) | 82 us | records a read does not use are skipped by exact leading tag (a recall skips saves; `trail_get` and `trails_through` skip touches and ends); they are parsed and checked at decode and by `verify` |
| the counts (`#`) read by every recall after a touch | 7.4 us (shared 4 KiB block) | about 1 us | the counts entry sits in a block of its own |
| manifest check at every open (6 segments) | 15.8 us | 7.1 us | hex from a table instead of `format!` per byte (every chunk read benefits) |

Probe totals (seed-59 body, 35-record live tail): open 62 -> 46 us, first recall 75 -> 47 us; folded: open 43 ->
27 us, first recall 35 -> 30 us.

## What is left

* **NXDB-58.11b, live tail.** Done with NXDB-58.11d (below): the live reopen is at or under embodb's since 58.11b,
  and the worst live tail (about 100 records) since the tail index of 58.11d.
* **NXDB-58.11c, end session.** Done (below): the end is written with the next record, 9 us p50 vs 120-130 before
  and embodb's 3.
* Competence (bench K) also reads KB2 blocks after its next fold; its numbers with the median-of-7 reopen are in
  [nxdb58-keyed-blocks.md](nxdb58-keyed-blocks.md).

## NXDB-58.11b: paged blocks and a cheaper open (2026-12-13)

Row NXDB-58.11b: "bench L live and worst-live reopen to the first recall at or under embodb's with the same answers".
Data: [data/nxdb58/trails-58.11b.json](data/nxdb58/trails-58.11b.json) (numbers only).

### Where a reopen with a 95-record tail went (before, 129 us)

| Step | us |
|---|---|
| open the checkpoint (manifest read, parse 5, check 8; lazy segments 5) | 24 |
| scan the journal tail: per record the chain link and SHA-256 (0.18 us), the parse, the newline search | 45 |
| read the trails block index (KB2: one hash over its 14.9 KB) | 13.7 |
| keep the tail texts for the faculty | 7.5 |
| read the item, counts and session blocks, replay the 95 touches | 30 |

### What changed

| Change | Effect (probe: bench-L-like body, open plus first recall) |
|---|---|
| **KB4 paged keyed blocks** (format `nxdb-embodied-v9`; layout in [files/nxdb-embodied.md](../files/nxdb-embodied.md)): blocks of about 2 KiB behind a top index of pages (32 blocks per page), so the first keyed read hashes the top (a few hundred bytes), one page (about 2 KiB) and one block instead of the whole index; the competence, trails, waits and done segments are written this way, v8 (KB2) stores still read and fold to KB4 | tail 0: 53.3 -> 40.8 us; tail 35: 89 -> 64.4 us |
| **One open per file**: checkpoint and journal opened once with `O_NOFOLLOW \| O_NONBLOCK` and checked with `fstat` (the path checks before the open are gone), the partition header and manifest in one 16 KiB read, the journal tail read with positional reads sized from the file length (no 256 KiB zero fill) | system calls 35 -> 16 per open and recall; time unchanged within noise (CPU work dominates) |
| **Newline search eight bytes at a time** (safe Rust, word compare) in the journal scan | tail 95: 111 -> 103 us |

Probe series (open plus first recall, us; the checkpoint was 811,024 bytes):

| Tail records | 0 | 10 | 35 | 60 | 95 |
|---|---|---|---|---|---|
| before | 53.3 | 69 | 89 | 104 | 121-129 |
| now | **37.1** | **48.9** | **64.6** | **80.4** | **103.0** |
| of which open | 19.8 | 24.9 | 36.6 | 47.6 | 64.5 |

Per tail record: 0.47 us at open (0.18 of it the record's SHA-256, which stays) and 0.22 us of replay on the first
recall.

### Bench L, two runs of 3 seeds (median of 7 opens, us; answers equal in every run)

| State | NXDB run 1 (59 / 60 / 61) | NXDB run 2 | embodb run 1 | embodb run 2 |
|---|---|---|---|---|
| after a fold | 32 / 45 / 50 | 30 / 44 / 43 | 67 / 76 / 122 (as left) | 66 / 71 / 94 |
| as left (tail 9 / 9 / 0) | 40 / 45 / 50 | 41 / 51 / 59 | | |
| live, tail 9 / 9 / 31 | **52 / 63 / 98** | **63 / 50 / 74** | 64 / 93 / 110 (writer open) | 62 / 79 / 86 |
| live, worst (99 / 97 / 103 records) | 102 / 133 / 129 | 107 / 117 / 123 | as live | as live |

Before this row: after a fold 50 / 56 / 74, live 82 / 91 / 78 (tails 35 / 36 / 12), worst 144 / 134 / 157 against
embodb 64 / 67 / 86. **The live reopen is now under embodb's on 5 of 6 runs (seed 59 run 2: 63 vs 62, noise); the
worst live tail still loses on seeds 59 and 60.** 1,500 / 1,500 recalls in embodb's order, strengths within 1e-9,
`trails_through` 1,500 / 1,500, forgets 150 / 150. Calls unchanged: touch 135-150 vs 14,387-16,024 us p50 (p99 2.5-2.9
vs 28.7-31.2 ms), recall 5.6-6.3 vs 17.5-19.4 us.

### The other keyed faculties (one run of 3 seeds; their segments are KB4 too)

| Bench | after a fold, before -> now | live | worst live | embodb |
|---|---|---|---|---|
| K competence (20,000 outcomes) | 53 / 51 / 47 -> **33 / 43 / 34** | 69 / 92 / 93 (tail 60 / 58 / 57) | 101 / 114 / 113 (113 records) | 116 / 153 / 113 (writer open 115 / 243 / 118) |
| M waits (20,000 x 1,000) | 35 / 43 / 34 -> **28 / 26 / 27** | 35 / 44 / 33 | **66 / 80 / 70** (was 82 / 84 / 77) | 80 / 96 / 78 (writer open 104 / 120 / 91) |
| N done (3,000 steps) | 40 / 37 / 36 -> **29 / 27 / 30** | 47 / 47 / 42 | n/a | 68 / 58 / 52 |

Same answers on every run. Write p99s are fold-bound as before (K record 2.22-2.27 vs 2.36-2.71 ms, M observe
1.55-1.62 vs 1.56-1.85 ms, N checked finish 3.04-3.32 vs 3.01-3.11 ms; row 58.5d).

### Why the worst live tail is still behind, and what is next (row NXDB-58.11d)

The worst live tail is the tail one record short of an in-session fold (16 KiB or a 32nd of the checkpoint: about
100 trail touches here). At 0.69 us per record it adds about 70 us to a 37 us base. Folding sooner does not pay as
things are: a fold rewrites the whole checkpoint (5.2-6.6 ms here: encode 2.4, write and fsync 3.3), so folding every
~30 records would put that stall on 3 % of all writes and lose write p99 on K, M and N (where embodb's p99 is 1.6-3.1
ms); doing it in a background thread does not bound the tail either, because a writer at full speed (one touch per
130-150 us) adds about 40 records while a fold runs. A state delta (only the changed keys) does not help trails: one
touch rewrites the link lists of up to 16 items, many times more bytes than the 210-byte record. The fix that fits is
an **indexed tail** (row NXDB-58.11d): a small, hashed index of the tail records written every few KiB, keyed so a
reader replays only the records its key depends on, with the full fold kept rare.

## NXDB-58.11d: an indexed tail (2026-12-13)

Row NXDB-58.11d: "bench L worst live reopen to the first recall at or under embodb's with the same answers, write p99
on K / L / M / N not worse". Data: [data/nxdb58/trails-58.11d.json](data/nxdb58/trails-58.11d.json) (numbers only).
Format: [files/nxdb-embodied.md](../files/nxdb-embodied.md#tail-index-bodytail-nxdb-5811d).

### What was built

* **The writer tracks what changed.** Since its last fold the trails faculty keeps the set of changed link pairs
  (each pair once), sessions, items whose trail list changed and trails (at most 32,768; past that it keeps nothing
  and writes no index until the next fold). Equality of two faculties ignores it.
* **Every 2 KiB of journal, and at close, the writer writes `body.tail`:** for each changed key the change over the
  checkpoint's entry (links set or removed, the trail list, the session window, the trail, the counts), as KB4 keyed
  blocks behind a 232-byte header that binds it to the checkpoint (root, sequence, journal length) and to the last
  record it covers (sequence, offsets, time, previous hash, hash). It is written after that record is synced, to a
  new owner-only temp file, then renamed; not synced (a cache). A fold or trim removes it.
* **A reader** that finds a header that checks and fits the checkpoint scans the journal from that record (whose
  place, time and hash must match), so it chain-checks only the records after it (at most about 2 KiB, 10 touches
  here). A keyed recall reads the index entry over the checkpoint entry, then replays those few records. Any other
  faculty, a full decode, a fold or `verify` reads the skipped records once, chain-checked, and must arrive at the
  indexed record's hash. Any failure (stale, torn, damaged, of another body, a merged entry that fails the checks)
  means the plain path: the whole tail, the same answer.
* **`verify`** replays the journal and compares the index with what a writer would have written at its record,
  byte for byte (`tail_index`: `none`, `ok`, `unused`, `damaged`; a well-hashed index that differs is an error).

### One write cost found on the way: rename over an existing file on ext4

The first version took about 500 us per index write, 240 us of it in the rename. A rename that replaces an existing
file on ext4 (default `auto_da_alloc`) starts writing the new file's data at once, because a file replaced without
an fsync is the classic lost-data case. Measured on the cloud box with a 50 KB file: replace by rename 110-176 us,
remove the old file then rename 14 us. The writer now removes the old index first (Unix); a reader in that gap finds
no index and scans the tail. With that and one map lookup per changed pair, an index write takes about 155 us
(building and encoding about 115, the file about 40).

### Bench L, same-session A/B (median of 7 opens, us; answers equal on every run)

Each seed ran with the index, then with `--no-tail-index`, back to back, twice.

| Reopen to the first recall | index on, round 1 (59 / 60 / 61) | round 2 | index off, round 1 | round 2 | embodb as left, rounds 1 / 2 | embodb, writer open |
|---|---|---|---|---|---|---|
| worst live tail (99 / 97 / 103 records) | **52 / 47 / 76** | **50 / 48 / 65** | 106 / 126 / 126 | 115 / 127 / 122 | 61 / 71 / 106, 58 / 69 / 80 | 70 / 79 / 102, 73 / 104 / 97 |
| records still scanned at that reopen | 2 / 0 / 6 | 2 / 0 / 6 | 99 / 97 / 103 | 99 / 97 / 103 | | |
| live (tail 9 / 9 / 31) | 47 / 52 / 60 | 52 / 55 / 61 | 43 / 60 / 75 | 41 / 53 / 79 | | |
| as left | 38 / 55 / 51 | 42 / 46 / 49 | 43 / 46 / 45 | 53 / 51 / 44 | | |
| after a fold | 35 / 39 / 45 | 34 / 40 / 45 | 32 / 40 / 45 | 37 / 48 / 46 | | |

Over all 15 runs with the index (the two runs above, two earlier runs of 3 seeds and 3 more of seed 61) the worst
live tail is 47-106 us, at or under embodb's as-left reopen on 14 of 15 (seed 61 once 94 vs 81) and under embodb with
its writer open on 13 of 15 (seed 61: 106 vs 99, 94 vs 85). Medians per seed: **51 / 49 / 76 us against embodb's
60 / 74 / 85 as left and 72 / 81 / 97 with its writer open** (58.11b: 102-133). Seed 61 sits higher because its base
is higher (45 us after a fold vs 34-40) and its probe still scans 6 records. 1,500 / 1,500 recalls in embodb's order
per run, `trails_through` 1,500 / 1,500, forgets 150 / 150, recalls after forgets 300 / 300.

### Writes

| Touch (us) | index on (6 runs) | index off (6 runs) | embodb |
|---|---|---|---|
| p50 | 137-159 | 135-155 | 12,711-15,123 |
| p90 | **316-348** | 199-238 | 17,942-20,791 |
| p99 | 2,357-3,030 | 2,341-3,466 | 23,472-28,305 |

The p99 (the in-session fold, about 33 folds in 3,000 touches) is level: 2.36 / 2.63 / 2.65 and 2.58 / 2.64 / 3.03 ms
with the index against 2.34 / 2.34 / 3.22 and 3.16 / 2.64 / 3.47 ms without, seed by seed. The index write lands on
about one touch in ten, so it shows at p90 (+110 us); embodb's touch p50 is 12.7-15.1 ms. Benches K / M / N (one run of 3
seeds; their writers check the index conditions after each commit but have no trails records, so they write none):
K record p99 2.00 / 2.08 / 2.04 ms (58.11b 2.22-2.27), M observe 1.50 / 1.50 / 1.48 ms (1.55-1.62), N checked finish
2.92 / 3.24 / 2.97 ms (3.04-3.32): not worse. Their reopens: K worst live 96 / 98 / 97 vs embodb 103-136, M worst
71-77 vs 68-80 (writer open 98-104), N live 40-59 vs 52-63.

### Kept and its cost (triangle)

* Speed: worst live reopen about 2x faster (from behind embodb to ahead); write p50 and p99 level; p90 +110 us.
* Accuracy: the same answers on every run; a bad index never changes an answer (tested: torn, flipped header and
  block bytes, nine re-hashed header edits, forged blocks or faculty bits, stale after a fold, a link at its path).
* Usage: one extra file per body, a little under the size of the changed trails state (owner-only, removed by every
  fold); the change set held by the writer is capped at 32,768 entries.
* Switch: `Body::set_tail_index(false)` per writer (bench `--no-tail-index`).

### What is next

* Only the trails are indexed: competence, waits and done keep the plain tail scan (their worst live tails are
  already level or ahead: K 96-98 vs 103-136, M 71-77 vs 68-80). Indexing them is the same pattern if a bench shows
  a loss.
* A cheaper index write (only the changed blocks, appended) would take the p90 cost away; not built, since write
  p50 / p99 are level and embodb's p50 is 40x NXDB's p90.
* 58.11c (ending a session) is done (below); 58.5d (fold cost, which sets every write p99) is still open.

## NXDB-58.11c: ending a session (2026-12-13)

Row NXDB-58.11c: "end session p50 under 10 us on bench L with sessions still surviving a restart". Data:
[data/nxdb58/trails-58.11c.json](data/nxdb58/trails-58.11c.json) (numbers only).

Before: `trail_end` was one journal record written and synced like every other, 120-130 us p50 (p99 0.44-1.7 ms,
max up to 6.7 ms when it set off a fold), where embodb drops an in-memory window (3 us) that is gone after a restart.

### First try, not kept: write the end at once without its own sync

The end was written to the journal and synced by the next record. Bench L: 26-29 us p50 (two runs of 3 seeds). A
probe showed why it stayed far above the 4 us the same call takes in a tight loop: in bench L the end runs right
after embodb's SQLite commit, which leaves the CPU caches cold, and a cold `pwrite` of 110 bytes costs about 12 us
(0.34 us warm; after a 64 MiB cache sweep 11.9 us), the whole cold end 25-28 us.

| Probe (us, p50) | warm loop | right after an embodb touch | after a 64 MiB cache sweep |
|---|---|---|---|
| end written, not synced | 4.2 | 28.1 | 25.2 |
| end written with the next record (built) | 2.0 | 9.1 | 6.6 |

### Built: the end is written with the next record

* `trail_end` checks the session, applies the end to the writer's state at once (a second end of the same session is
  refused at once, the window is gone for every read of this writer), and keeps the record, with its time, in a list
  of waiting ends (at most 64; the 65th writes them).
* The next record of any faculty writes the waiting ends first, each chained in its place with its own time, then
  itself, in one write and one sync. A fold writes them before it builds the checkpoint, and `close`, drop and
  `Body::flush_ends` write them too, so a checkpoint or tail index never holds an end the journal lacks. The command
  line (`nxdb body trail end`) closes before it answers, so its end is on disk when it exits.
* Lost only in a crash, and only the ends made since the last write: that session's window then stays open, and the
  next touch of that session extends it (tested by cutting the end off a journal). embodb forgets every window at a
  restart; NXDB windows still survive a restart, as before.
* Readers in other processes see the end with the next record (their recalls do not depend on windows).
* `Body::set_durable_ends(true)` writes and syncs each end at once, as before.

### Bench L, two runs of 3 seeds (us; answers equal on every run)

| End session | run 1 (59 / 60 / 61) | run 2 | before (58.11d runs) | embodb |
|---|---|---|---|---|
| p50 | **9.2 / 9.2 / 9.6** | **9.6 / 9.6 / 8.8** | 120-130 | 2.9-3.3 |
| p99 | 20.3 / 12.2 / 13.5 | 25.0 / 23.0 / 12.9 | 438-1,695 | 5.0-6.0 |
| max | 26.7 / 13.4 / 14.5 | 42.2 / 24.1 / 14.9 | 458-6,726 | |

The touch that follows writes the end with itself: touch p50 150-156 us and p99 2.54-3.08 ms, as in the 58.11d runs
(137-159, 2.36-3.03). Still about three times embodb's 3 us: what is left is cold-cache work in memory (name check,
two map operations, the change set), measured at 2 us warm. Reopens unchanged (worst live tail 48-79 vs embodb
64-97); 1,500 / 1,500 recalls in embodb's order per run.

## Reproduce

```sh
cd scripts/bench/body_vs_embodb
CARGO_TARGET_DIR=/tmp/bodybench-target cargo build --release --offline
for s in 59 60 61; do
  # --dir must not exist yet: a fresh name inside a new temp folder.
  p=$(mktemp -d)
  /tmp/bodybench-target/release/body-vs-embodb --dir "$p/run" --trails 3000 --trails-only --seed "$s" > "L-$s.json"
  rm -rf "$p"
done
```

NXDB-58.11d A/B: the same loop once more with `--no-tail-index` added (the writers keep no `body.tail`), run right
after the first so both share the box's state.
