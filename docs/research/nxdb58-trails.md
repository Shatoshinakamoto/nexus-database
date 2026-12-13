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

* **NXDB-58.11b, live tail.** Per tail record: 0.55 us at open (chain + SHA-256; the hash is required) and about
  0.2 us per keyed recall (replay), plus one session block per session the tail touches. Options: carry a small
  replay summary across recalls of one open body; fold cost that follows the change (58.5d) so a writer can fold
  more often.
* **NXDB-58.11c, end session.** 109 us vs 3 us: embodb does not persist it. Options: write the end in the next
  record of the same session, or no fsync for an end (a lost end only leaves a window that the next touch extends).
* Competence (bench K) also reads KB2 blocks after its next fold; its numbers with the median-of-7 reopen are in
  [nxdb58-keyed-blocks.md](nxdb58-keyed-blocks.md).

## Reproduce

```sh
cd scripts/bench/body_vs_embodb
CARGO_TARGET_DIR=/tmp/bodybench-target cargo build --release --offline
for s in 59 60 61; do
  /tmp/bodybench-target/release/body-vs-embodb --dir "$(mktemp -d)" --trails 3000 --trails-only --seed "$s" > "L-$s.json"
done
```
