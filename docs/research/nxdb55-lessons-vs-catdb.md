# NXDB-55: experience memory against catdb's lessons (2026-12-19)

**Question.** Does the NXDB experience memory (`nxdb::lessons::Lessons`, catdb LRN parity) do what catdb's lessons
do, on the same inputs, at no loss on speed, accuracy or disk?

**Method.** `scripts/bench/nxdb55_lessons_vs_catdb.py` drives both MCP servers over stdio with the same calls (same
tool names): 300 error shapes over six tools, each failure recorded 3 times (900 calls), a fix for every shape, 150
shapes verified (consolidated: summary taught to `lessons/<tool>`, raw samples deleted), then all 300 looked up again
with a whitespace variant of the error. NXDB: `nxdb mcp --lessons STORE --allow-write` on a two-document store;
catdb: `nexus-catdb --db FILE mcp --allow-write` (nexus-engine main 2026-12-19, release). Cloud box, 4 vCPU Xeon
2.1 GHz, ext4. Raw numbers: [data/nxdb55/lessons-vs-catdb-n300.json](data/nxdb55/lessons-vs-catdb-n300.json).

**Parity.** catdb's lesson tests were ported to `crates/nxdb/tests/lessons.rs` (14 tests: lifecycle open -> learned ->
verified -> regressed / unresolved, samples deleted once learned, storm caps, compaction, secret scrubbing and label
allow-lists, MCP write tools off by default, HistoryTest import, fix candidates by posterior mean, families,
similar-shape hints, chained journal with other writers, torn line, changed byte refused). All 14 pass. Shapes and
signatures use the same normalisation rules as catdb (`lessons_text.rs`).

| Per call (us) | NXDB p50 | catdb p50 | NXDB p99 | catdb p99 |
|---|---:|---:|---:|---:|
| record failure | 674 | 1,934 | 2,556 | 4,757 |
| record fix | 487 | 2,463 | 2,645 | 6,015 |
| verify (consolidate, delete samples) | 2,866 | 4,353 | 4,907 | 7,454 |
| lookup | 158 | 491 | 513 | 826 |

| Outcome | NXDB | catdb |
|---|---:|---:|
| lookups that returned the fix | 300 / 300 | 300 / 300 |
| protocol errors | 0 | 0 |
| bytes on disk (lessons + taught summaries) | 870,048 | 741,376 |

**Findings.**
- NXDB is faster on every call: 2.9x record, 5.1x fix, 1.5x verify, 3.1x lookup at p50; p99 1.5-2.3x lower.
- Same answers: every lookup found its fix in both.
- Disk is 17 % higher. The first run folded the journal at 1 MiB and used 1,429,435 B (1.9x catdb); folding at
  256 KiB (now the default) brought it to 870,048 B at a p99 cost on `record fix` (1.2 -> 2.6 ms, still under
  catdb's 6.0). A folded store is smaller still: after `nxdb lessons fold` the 875 KB journal became a 259 KB
  checkpoint. The rest is the store's edit journal for the taught summaries.

**Decision.** Built (triangle: speed and accuracy win, usage slightly worse; within the owner rule). Open:
`edits.journal` growth from taught summaries could be folded by `nxdb store compact`; measured on the PC with real
tool failures (NXDB-PC-18).
