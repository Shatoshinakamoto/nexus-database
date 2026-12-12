# NXDB-18: does a shared partition cache raise throughput for concurrent agents? (Yes, with an admission rule.)

2026-12-12. Plan row NXDB-18 asks for a partition cache shared across concurrent and swarm requests, tested by
**throughput at N concurrent agents**. The owner's standing rule is to build only what a benchmark shows to be a
real improvement, so the cache stays opt-in (`--cache-mb`, default off) and is measured here against the uncached
store. Feature page: [features/partition-cache.md](../features/partition-cache.md).

## Method

- Store: the NXDB-5b DBpedia store ([NXDB-5](nxdb5-router-bench.md)): 240,942 documents, 219 topics, 1,313
  partitions, 227 MB of partition files. Query files: the 2,000 known-item and 2,000 topical evaluation queries.
- Benchmark: `nxdb store concurrency`. N agents (OS threads) share one opened store. Each asks a fixed number of
  queries drawn from a pool (the first 500 queries of the file) with Zipf(1.0) popularity, xorshift seed 7. Every
  run starts with an empty cache, so the numbers include warm-up.
- Workloads:
  - **known**: exact lookups through the hybrid router, 1.5 partitions read per query, 400 queries per agent;
  - **topical**: new-wording queries that read their top-20 topics (`--read-topics`), 187 partitions per query,
    30 queries per agent.
- Grid: 1, 2 and 4 agents x cache off, 64 MiB and 1024 MiB. Then, with 4 agents, uniform popularity (`--zipf 0`)
  and mostly unique queries (`--zipf 0 --pool 2000`).
- Machine: cloud VM, 4 cores, ext4 on a virtual disk. The store files stayed in the OS page cache in every run, so
  "cache off" reads came from RAM and the gain measured is CPU (chunk hashing, JSON parsing, word splitting).
- Script: [scripts/bench/concurrency_grid.sh](../../scripts/bench/concurrency_grid.sh). Raw JSON reports:
  [data/nxdb18/](data/nxdb18/) (`before-admission/`, `after-admission/`, `script-rerun/`, `parity/`).

## Results

**First version (plain LRU) had a regression.** Known-item lookups gained 2-3x at every size. Topical scans gained
4-8x with 1024 MiB, but with 64 MiB they got **slower** than no cache as agents were added:

| Topical, queries per second | 1 agent | 2 agents | 4 agents |
|---|---|---|---|
| Cache off | 2.4 | 4.7 | 9.0 |
| 64 MiB, plain LRU | 2.6 | 4.1 | 6.7 |

The 4-agent 64 MiB run had 12,873 misses and 12,539 evictions for 9,728 hits. Each topical query reads 187
partitions, so the scans are bigger than the cache, and LRU evicts entries before they come back. Every miss pays a
full parse that is then thrown away. From the single-agent run, a miss that parses and keeps an entry costs about
1.4 times a plain streaming read. Freeing evicted entries outside the lock changed nothing (6.8 vs 6.7 queries per
second), so lock contention was not the cause.

**Fix: frequency-based admission (TinyLFU style).** Each partition has a one-byte recent-use count (saturating at 15,
all counts halved every 10 uses per partition). Once the cache is full, a missed partition is parsed and kept only if
it is used more often than the least recently used entry. Otherwise the query reads it the uncached streaming way.

**After the fix (Zipf 1.0 over 500 queries):**

| Known-item, queries per second | Cache off | 64 MiB | 1024 MiB | p50 ms off -> 64 MiB |
|---|---|---|---|---|
| 1 agent | 271 | 551 (2.0x) | 547 (2.0x) | 2.97 -> 0.74 |
| 2 agents | 523 | 1,369 (2.6x) | 1,336 (2.6x) | 2.93 -> 0.65 |
| 4 agents | 1,053 | 3,190 (3.0x) | 3,265 (3.1x) | 2.88 -> 0.57 |

| Topical, queries per second | Cache off | 64 MiB (plain LRU) | 64 MiB (admission) | 1024 MiB |
|---|---|---|---|---|
| 1 agent | 2.4 | 2.6 | 4.7 (1.9x) | 9.4 (3.9x) |
| 2 agents | 4.7 | 4.1 | 8.2 (1.7x) | 28.1 (6.0x) |
| 4 agents | 8.9 | 6.7 | 14.8 (1.7x) | 72.5 (8.1x) |

Topical p50 with 4 agents: 435 ms off, 245 ms at 64 MiB, 39 ms at 1024 MiB. Topical p95 at 1024 MiB is 215 ms. The
first query to touch each partition still pays the cold read. 120 topical queries touched 1,121 of the 1,313
partitions, which is 204 MB parsed. 1024 MiB held all of them (0 evictions, 95 % of partition reads served from the
cache).

**Robustness, 4 agents:**

| Popularity | Workload | Cache off | 64 MiB | 1024 MiB |
|---|---|---|---|---|
| Uniform over 500 | known | 885 | 1,406 (1.6x) | 2,696 (3.0x) |
| Uniform over 500 | topical | 9.1 | 15.8 (1.7x) | 75.7 (8.3x) |
| Mostly unique (pool 2,000) | known | 998 | 1,242 (1.2x) | 1,885 (2.0x; scripted re-run, where cache off gave 962) |
| Mostly unique (pool 2,000) | topical | 9.3 | 16.3 (1.8x) | 72.6 (7.8x) |

Even with mostly unique queries, topical searches gain, because queries on related subjects route to the same topic
partitions. Known-item lookups gain less when queries do not repeat, but they never lose.

**Scripted re-run.** `concurrency_grid.sh` repeated the whole grid into `script-rerun/`. For example, 4 agents
known-item at 64 MiB gave 3,304 queries per second, and topical at 64 MiB gave 15.4. Every cell is within a few per
cent of the table above.

**Same answers.** `store batch` on all 2,000 known-item queries gave the same found rate (0.998), the same missed
ids and the same partitions read as the pre-NXDB-18 binary, with the cache off, at 64 MiB and at 1024 MiB. The 300
queries with topics read gave the same result too (found 1.0; [data/nxdb18/parity/](data/nxdb18/parity/)). The unit
test `cache_gives_the_same_matches` checks paths, matches, snippets and partitions read with no cache, a roomy cache
and a tight cache that bypasses.

## Decision

- **Build it (done):** the cache is a real improvement at every tested size and concurrency once admission is in:
  1.2-3.1x for known-item lookups and 1.7-8.3x for topical scans, with identical answers.
- It stays **opt-in** (`--cache-mb`, default 0): RAM is the operator's choice, and a single query gains nothing.
  Suggested sizes: 256-1024 MiB for `nxdb mcp` and batch jobs. A cache that holds the hot working set gives the
  big gains (parsed size is about 1.1x the raw text of the partitions read).
- Plain LRU without admission is a **negative** result for scan-heavy workloads and is not offered.
- Cold-drive gains are not measured yet: PC check NXDB-PC-6 adds a cold-cache run on the owner's NVMe and HDD.

## Reproduce

```sh
cargo build --release
python3 -I scripts/bench/prepare_dbpedia.py ...          # see commands/prepare-dbpedia.md
target/release/nxdb store build ~/rb-data/s200/corpus.jsonl ~/rb-store
scripts/bench/concurrency_grid.sh target/release/nxdb ~/rb-store ~/rb-data/s200 ~/runs/nxdb18-new   # ~3 min, 4 cores
target/release/nxdb store batch ~/rb-store ~/rb-data/s200/queries-known-eval.jsonl --cache-mb 64     # parity check
```
