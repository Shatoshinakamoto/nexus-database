# NXDB-58.0..58.2: the body spine against nexus-embodb (wave 1 results, 2026-12-13)

**Question.** Plan section 2.16 carries the embodied-AI faculties of nexus-embodb into NXDB on one spine. Rows
NXDB-58.0..58.2 are done when the embodb tests pass on the NXDB body, routes are the same, and write, plan and
picture lookup are timed against embodb on the same task. Does one hash-chained journal with in-memory faculties beat
one SQLite file per faculty, and where does it not?

**Setup.** `scripts/bench/body_vs_embodb` ([command page](../commands/body-vs-embodb.md)): the same inputs go to the
NXDB body and to nexus-embodb in one process, call by call, on the same drive (cloud VM, 4 cores, ext4 on a virtual
disk). Both write durably on every call: NXDB one journal line + `fdatasync`; embodb SQLite autocommit with its
defaults (rollback journal, `synchronous=FULL`). Code: nexus-database at the commit that adds this page (body
modules), nexus-engine `b0ea28128` (nexus-embodb). Raw numbers: [data/nxdb58/](data/nxdb58/) (numbers only).

Two runs:

* **1k**: 1,000 screens (2,936 outcomes), 1,000 picture states, 500 tasks. Run while a model evaluation used the
  4 cores (CPU and disk contention: embodb's several syncs per write suffered most).
* **10k**: 10,000 screens (29,422 outcomes), 2,000 picture states, 1,000 tasks. Run as that evaluation was stopped
  and the next one was loading its model (lighter load).

Both sides saw the same load in each run (calls interleaved), so the ratios within a run are fair; absolute times
differ between runs.

## Same answers

| Check | 1k | 10k |
|---|---|---|
| State ids equal (tree states) | 1,000 / 1,000 | 10,000 / 10,000 |
| Picture state ids equal (new and seen again) | 2,000 / 2,000 | 4,000 / 4,000 |
| Frames with one pixel changed found as the same state | 1,000 / 1,000 | 2,000 / 2,000 |
| Identical routes (steps and probability) | 1,999 / 1,999 | 2,000 / 2,000 |
| Same next ready task at every step, same final checklist | yes (495 steps) | yes (990 steps) |
| nexus-embodb's own tests mirrored on the body | 17 / 17 pass (`tests/body_faculties.rs`); the simulated-app test gives embodb's own numbers (102 planned vs 1,560 explored actions) | |

## Speed (p50, microseconds; p99 in brackets)

| Workload | 1k NXDB | 1k embodb | 10k NXDB | 10k embodb | NXDB faster by |
|---|---|---|---|---|---|
| Observe a screen (tree), durable | 193 (3,449) | 3,764 (7,951) | 160 (2,984) | 852 (8,126) | 5.3-19.5x |
| Record an outcome, durable | 184 (4,252) | 3,797 (9,234) | 163 (3,484) | 1,681 (8,465) | 10.3-20.6x |
| Plan a route | 390 (746) | 4,112 (8,169) | 8,691 (13,927) | 54,025 (95,715) | 6.2-10.5x |
| Picture: new state, durable | 194 | 3,789 | 166 | 1,556 | 9.4-19.5x |
| Picture: seen again (lookup + sighting), durable | 185 | 3,784 | 150 | 1,401 | 9.3-20.5x |
| Picture lookup alone (band index, no write) | 4.5 | n/a | 6.1 | n/a | |
| Task add | 178 | 7,769 | 114 | 1,522 | 13.4-43.6x |
| Task dependency | 186 | 7,787 | 110 | 1,634 | 14.8-41.9x |
| Task start | 231 | 7,899 | 290 | 2,200 | 7.6-34.2x |
| Task finish | 168 | 7,084 | 120 | 1,395 | 11.7-42.2x |
| Open + first plan | 4,356 folded / 14,758 replaying 3,936 records | 12,429 | 51,830 folded / 91,995 replaying 19,422 records | 98,258 | 1.9-2.9x folded; 0.8-1.1x replaying a long tail |

Total time of the write phase (observe + record, 10k): NXDB 9.2 s, embodb 90.5 s.

## Size and integrity

| | 1k | 10k |
|---|---|---|
| NXDB checkpoint (the whole state) | 739 KB | 5.23 MB |
| embodb atlas + ledger files | 774 KB + 348 KB = 1.12 MB | 6.13 MB + 0.65 MB = 6.78 MB |
| NXDB journal (every change ever made, for time travel and verify) | 2.03 MB (7,560 records) | 12.9 MB (46,669 records) |
| NXDB folder in all | 2.77 MB | 18.1 MB |
| NXDB full verify (every chunk, whole chain, replay of every record, checkpoint = replay) | 31 ms | 275 ms |
| embodb integrity check | ledger event chain only, 2.1 ms (1,674 events); the atlas has none | 4.7 ms (3,347 events); atlas none |

## Reading

* **Writes are 5-44x faster at the same durability**, because a change is one appended line and one `fdatasync`
  (about 90 us on this disk, NXDB-25) instead of a SQLite transaction with its rollback journal and several syncs.
  The gap is largest under load (1k run), where embodb's extra syncs wait longest.
* **Plans are 6-10x faster** because the graph is in memory (no query per visited screen). At 10,000 screens a plan
  still takes 8.7 ms: the search keys states by their 32-character ids. Interning ids as integers (a follow-up,
  NXDB-58.1b) should cut most of that.
* **Picture lookup** by band index costs 4-6 us at 1,000-2,000 picture states; embodb scans every picture state of
  the app on each frame (its cost is hidden under its write cost at this size and grows with the atlas).
* **Open** wins once folded (1.9-2.9x) and is about even when it must replay a long tail (a writer folds every 20,000
  records by itself, so tails stay short in use).
* **Bytes**: the state alone is 23-34 % smaller than embodb's two files; the folder is 2.5-2.7x larger because the
  journal keeps every change (embodb keeps no atlas history). `nxdb body trim` drops history when it is not wanted.
* **Integrity**: NXDB checks the whole body (atlas included) and proves the checkpoint equals the journal; embodb
  chains only ledger events. The full check costs 31-275 ms; it is an audit, not part of open.

**Verdict.** NXDB-58.0..58.2 pass their Done-when: same ids, routes and checklists; the faster side on every timed
workload except open with a long unfolded tail (even) and total bytes with history kept (larger, by design, with
`trim`). Built and kept. Next for this faculty: integer state ids in the plan search (58.1b), then the rest of wave 1.

**Reproduce:** see the [command page](../commands/body-vs-embodb.md); runs used seeds 58 and the flags above.
