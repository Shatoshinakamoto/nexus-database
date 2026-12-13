# NXDB-58.30: learned settle waits on the body, against nexus-embodb (2026-12-13)

Row NXDB-58.30 (plan section 2.16) carries embodb's EMB-30 learned waits (`crates/nexus-embodb/src/waits.rs` in
nexus-engine) into the NXDB body: after an action on an atlas edge, the agent asks how long to wait for the screen
to settle (p95 of the last 64 measured settle times + 15 ms, clamped to 40..10,000 ms, 250 ms with no samples) and
then records the time it really took. Same rules, limits, MCP tool names and answers as embodb. Done when "the
flaky-wait study mirrored" and every embodb waits test passes on the body. Code: `crates/nxdb/src/body_waits.rs`
(the faculty), `crates/nxdb/src/body.rs` (format v7, operation `wait_observe`, keyed read of one edge),
`crates/nxdb/src/mcp_body.rs` (2 tools), `crates/nxdb/src/bin/nxdb.rs` (`nxdb body wait`). Feature page:
[features/body-waits.md](../features/body-waits.md); format: [files/nxdb-embodied.md](../files/nxdb-embodied.md).
Data (numbers only): [data/nxdb58/waits-58.30.json](data/nxdb58/waits-58.30.json).

## Bench M

`scripts/bench/body_vs_embodb --waits EPISODES --wait-edges E --waits-only --seed S` (S = 59, 60, 61), release
builds, the cloud box (4 cores, shared). The EMB-30 study (embodb `examples/emb_part2_studies.rs`
`study_emb30_learned_waits`) run on the two real stores instead of in memory: half the edges settle in 45 ms + 0..90 ms
of jitter, half in 380 ms + 0..90 ms; each episode picks an edge, asks both stores for a wait, counts a flaky step when
the screen settles later than the wait, then records the settle time on both. Fixed 150 ms and 500 ms sleeps are
counted beside it. Two sizes: the study's (400 episodes over 10 edges) and a larger one (20,000 over 1,000 edges).
A reopen time is the median of 7 fresh opens, each open plus the first recommendation (files in the page cache).

### Answers and flaky steps

| Check | 400 x 10 (59 / 60 / 61) | 20,000 x 1,000 (59 / 60 / 61) |
|---|---|---|
| recommendations equal to embodb's (wait, p50, p95, samples) | 400 / 400 / 400 of 400 | 20,000 of 20,000 each |
| flaky steps, learned | 29 / 35 / 29 | 2,640 / 2,667 / 2,651 |
| flaky steps, fixed 150 ms | 190 / 201 / 211 | 10,070 / 9,985 / 9,926 |
| flaky steps, fixed 500 ms | 0 / 0 / 0 | 0 / 0 / 0 |
| time spent waiting, learned | 116 / 118 / 123 s | 5,879 / 5,850 / 5,821 s |
| time spent waiting, fixed 150 / 500 ms | 60 / 200 s | 3,000 / 10,000 s |

Learned waits cut flaky steps 6-7x against a short fixed sleep at the study size (3.8x at the larger one) and wait
about 40 % less than a safe one. The answers are
the same on both stores (same algorithm), so the flaky counts are the same too. At 20 samples per edge (the larger
run) 13 % of steps are still flaky: with few samples, p95 is close to the largest seen, and the first step on a slow
edge uses the 250 ms default. Row NXDB-58.30b studies a better estimate for small windows (accuracy side of the
triangle; built only if the study shows fewer flaky steps for the same total wait).

### The published embodb study numbers are an RNG artifact

The study's published result ("19/400 flaky vs 400/400 at 150 ms", HistoryTest run
`2026-12-09_204329Z_emb-part2-studies_dd4a5f1` in nexus-engine) reproduces exactly (19, 400, 187.5 s), but every one
of its 400 episodes landed on a slow edge: its generator is a 64-bit LCG whose lowest bit alternates, the study draws
two numbers per episode, and `next % 10` therefore always gives an odd edge (the slow half). The fast edges were never
exercised, so fixed 150 ms was flaky on every step. With a generator whose low bits are random (bench M, xorshift64*),
a fixed 150 ms sleep is flaky on about half the steps, as the edge mix says it should be. The study's conclusion
(learned waits beat fixed sleeps) holds; its 400/400 does not. The other part-2 studies use the same `Rng::usize` and
need the same check (row EMB-30b in the embodied plan, owned by this thread).

### Calls on an open store (p50, us)

| Call | 400 x 10: NXDB / embodb | 20,000 x 1,000: NXDB / embodb |
|---|---|---|
| recommend | 1.7-1.9 / 20.3-20.5 | 2.2-2.4 / 23.5-25.0 |
| observe | 61-90 / 493-642 | 96-102 / 620-643 |
| observe p99 | 604-831 / 991-1,759 | **1,334-1,355 / 1,219-1,461** |

NXDB writes one fsync'd journal record per sample; embodb inserts a row and deletes the 65th in SQLite (rollback
journal, synchronous FULL). The p99 of NXDB's observe at the larger size is the in-session fold: a writer folds every
16 KiB of journal (about 75 samples), and each fold rewrites the whole 150 KB checkpoint. Two of three seeds are
behind embodb there. Row NXDB-58.5d (a fold whose cost follows the change) covers it; waits are a clean case (a fold
changes only the blocks of the edges observed since the last one).

### Reopen to the first recommendation (median of 7 opens, us)

| State | 400 x 10 NXDB (59 / 60 / 61) | 20,000 x 1,000 NXDB | embodb (writer open) | embodb (as left) |
|---|---|---|---|---|
| after a fold | 26 / 26 / 27 | 35 / 43 / 34 | | |
| as the writer left it (tail 18 / 17 / 18; 4 / 11 / 4) | 38 / 36 / 40 | 38 / 44 / 37 | | 65 / 67 / 72; 91 / 77 / 64 |
| live: writer still open, same tails | 43 / 37 / 42 | 42 / 46 / 42 | 80 / 74 / 73; 81 / 68 / 82 | |
| live, worst: one record short of a fold (75 / 74 records) | **71 / 71 / 68** | **82 / 84 / 77** | 80 / 74 / 73; 81 / 68 / 82 | 65 / 67 / 72; 91 / 77 / 64 |

NXDB reads one edge's block (one 64-sample list) and replays only the waiting records for that edge, so folded, as
left and with an ordinary live tail it opens in about half embodb's time. At the worst live tail it is level with
embodb (71 vs 67-74 us at the study size, 82 vs 77-81 at the larger one): the 0.55 us per tail record that open spends
checking each record's chain link and SHA-256 is the whole difference (26 -> 71 us for 75 records). That is the cost
row NXDB-58.11b already tracks for every faculty.

### Bytes

| Store | 400 x 10 | 20,000 x 1,000 |
|---|---|---|
| NXDB checkpoint (all faculties, 64 KiB chunks) | 48.5 KB | 150 KB |
| NXDB folder with full history (journal kept) | 151 KB | 4.54 MB |
| NXDB folder after `nxdb body trim` | | 0.30 MB |
| embodb waits file (no history) | 53 KB | 1.55 MB |

The live state is 10x smaller than embodb's (150 KB against 1.55 MB: one JSON list per edge in keyed blocks against a
row per sample with an index). The journal is the cost: NXDB keeps every sample until `trim`, so "what wait was used
then" can be answered (`nxdb body wait recommend --at`), at about 220 bytes per record, of which 128 are the record's
own hash and the previous record's hash written out in hex. Row NXDB-58.0b studies journal lines without the repeated
previous hash (usage side of the triangle).

## What else was checked

- embodb's `tests/part2.rs` EMB-30 assertions on a journaled body (40, 50, 420 ms -> 65 ms; one more sample lifts p95
  to at least 420), plus clamps, refusals before a record, the 64-sample window and history
  (`body::tests::learned_waits_answer_as_embodb_on_the_body`).
- A keyed read of one edge equals the decoded faculty and a full replay for 80 edges, with tail records this code
  writes, records in other valid forms (fields reordered, an escaped edge) and an edge whose name needs escapes
  (`body::tests::keyed_wait_reads_equal_the_decoded_faculty`); no faculty is decoded by a recommendation.
- MCP: same tool names, schemas and answers as embodb; the write tool is hidden and refused without `--allow-write`;
  bad times, apps, extra fields and edge keys refused with fixed codes (`tests/body_waits.rs`).
- Older bodies (formats v1..v6) open with no waits and are written as v7 at their next fold (the format test loop).
