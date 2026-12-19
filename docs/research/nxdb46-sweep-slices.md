# NXDB-46 partitions as sweep slices: measurement

Test: `cargo test -p nxdb --lib sweep_slices -- --nocapture` (`crates/nxdb/src/sweep_slices.rs`). Synthetic store:
30 topics x 4 shards = 120 partitions (store order is reverse of topic name on purpose), 60 questions, each answered by
one shard (a rare word pair held by that shard only).

Rank of the answering partition (1 = first slice shown):

| order | mean rank | worst | rank 1 |
|---|---|---|---|
| unordered (store order) | 61.00 | 120 | 0/60 |
| topic probability only | 3.00 | 4 | 0/60 |
| probability x best word run (`sketch`) | 1.05 | 2 | 57/60 |
| same / read cost, NVMe (`sketch_per_cost`) | 1.08 | 3 | 56/60 |

Topic probability alone finds the topic (4 shards tie, so rank 3 to 4 by store order); the best rare word run of the
question picks the shard. Dividing by read cost did not help here (all shards are the same size) and is kept as an
option for stores with mixed sizes or tiers, not measured to gain.

Incremental sweep: 4 of 120 partitions changed (3 roots edited, 1 added, 1 removed): reread 12.6 KB of 481.7 KB
(2.6 %). Receipt cost: 120 entries = 36 KB JSON (301 bytes per entry), built signed in about 2 ms, verified
(chain, signature, every root vs store) in about 2 to 6 ms in a debug build. Reading a manifest root costs one header
read per partition.

Not measured: real answers and time on the runtime's `sweep_bench_http.py` (PC check PC-NXDB-46-1); a real store's
rank (the synthetic set is clean: a real corpus has overlapping topics).
