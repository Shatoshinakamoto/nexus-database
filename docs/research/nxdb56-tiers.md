# NXDB-56: use-based tiers, sealed archives, verified re-attach (2026-12-19)

**Question.** Can a store keep only the partitions in use on its fast tier, move the rest within the wear budget,
seal cold ones into archives that can be detached and brought back, and refuse any changed byte, without changing
answers?

**Method.** `scripts/bench/nxdb56_tiers.py`: a 60-topic, 3,600-document store (60 partitions, 3,498,240 B), 150
two-word queries on 5 topics counted by `nxdb store query`, `store tiers plan` + `apply --wear-ledger` (policy
`--warm-after 100 --promote-uses 2`), 40 answers compared before and after, then `move --all --to archive`, `detach`,
`attach` of a copy with one flipped bit, `attach` of the good copy, `verify`. Cloud box, one disk (every tier is a
folder on it). Raw numbers: [data/nxdb56/tiers-skewed.json](data/nxdb56/tiers-skewed.json).

| Result | Value |
|---|---:|
| partitions moved hot -> warm | 37 of 60 |
| hot tier bytes | 3,498,240 -> 1,340,992 (-62 %) |
| apply time (copy, verify chunks + root, wear charge, state) | 83 ms |
| answers identical after demotion | 40 / 40 |
| query p50 (CLI, one process per query) | 3.4 -> 4.5 ms |
| seal everything into one archive | 24 ms, 3,510,717 B |
| re-attach (copy in + check every byte) | 17 ms |
| archive with one flipped bit | refused |
| `verify` (seal chain + every entry) | 6.2 ms, 0 errors |
| wear charged (background) | 3,510,717 B, settled to bytes written |

**Findings.** The resource gain is real: the fast drive holds 38 % of the bytes with the same answers. In the cloud
the latency cannot show the drive gain (one disk); the per-query cost of counting uses in a short CLI process is
+1.1 ms (state read + use flush). A long-running reader counts in RAM and flushes once. The drive speed gain is PC
check NXDB-PC-17 (hot on NVMe, warm on the HDD).

**Decision.** Built (usage win, same accuracy; speed to be shown on real drives).
