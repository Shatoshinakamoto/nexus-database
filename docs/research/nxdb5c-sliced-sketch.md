# NXDB-5c: sliced sketch, the sketch path when sketches do not fit RAM (2026-12-12)

## Question

The hybrid router (NXDB-5) finds a known phrase by testing every partition's word-pair Bloom filter. NXDB-5b loads
those filters at open and drops them all when they exceed the RAM cap; the store then routes by topics only, which on
the DBpedia bench read 186 partitions (26 MB) and took about 380 ms per known-item lookup instead of 2.5 ms.

Can the filters stay on disk and still give the same answers, fast enough to be worth it?

## Design tested

The per-partition filters are turned on their side (a "bit-sliced" signature file): partitions are grouped by filter
size m; group g stores m rows, and row r is a bitmap with one bit per member partition (bit r of that partition's
filter). A word pair hashes to k row numbers; a partition passes when all its bits in those rows are set. This is the
same test as `Bloom::contains` on each filter, so the candidate set is identical, but a query reads k rows per word
pair per group (a few KB) instead of touching 1,313 filters.

Filters smaller than the group size are replicated (row r uses bit r mod m_p), which is exact because all sizes are
powers of two and the hash index is (h1 + i h2) mod m. Groups are merged into the next size while that costs no
bytes, or while there are more groups than `--max-groups` (default 4). Code: `crates/nxdb/src/sliced.rs`; file
format: [nxdb-sliced-sketch.md](../files/nxdb-sliced-sketch.md).

## Setup

* Store: DBpedia bench store (240,942 documents, 1,313 partitions, 4-bit sketches = 18.1 MB of filters), the same as
  NXDB-5b/6/18 ([nxdb5-router-bench.md](nxdb5-router-bench.md)).
* Queries: `queries-known-eval.jsonl` (2,000 known-item phrases) and `queries-topical-eval.jsonl` (2,000 topical
  sentences) from `scripts/bench/prepare_dbpedia.py`.
* Box: cloud container, 4 cores, ext4 on a virtual disk (drive class `network`). **All runs had the sliced file in
  the OS page cache**, so "disk" here measures verified reads (one 64 KiB chunk SHA-256 per row read), not drive
  latency. **A guard-model evaluation was running on the same 4 cores** (load average about 4.7) for every run;
  every mode ran under the same load, so comparisons hold, absolute times are pessimistic.
* Commands (`nxdb` at this commit):

```bash
nxdb store slice ~/rb-store [--max-groups 1|2|4]
nxdb store slice-check ~/rb-store queries-known-eval.jsonl
nxdb store slice-check ~/rb-store queries-topical-eval.jsonl
nxdb store batch ~/rb-store queries-known-eval.jsonl --limit-queries 500 --sketch-ram-mb 1024 --sliced off  # per-partition filters in RAM
nxdb store batch ~/rb-store queries-known-eval.jsonl --limit-queries 500 --sketch-ram-mb 1024              # auto: sliced in RAM
nxdb store batch ~/rb-store queries-known-eval.jsonl --limit-queries 500 --sketch-ram-mb 0                 # auto: sliced from disk
nxdb store batch ~/rb-store queries-known-eval.jsonl --limit-queries 500 --sketch-ram-mb 0 --sliced off --read-topics  # before NXDB-5c
```

Raw JSON: [data/nxdb5c/](data/nxdb5c/).

## Results

### Same answers

| Query set | Queries | Identical candidate sets (per-partition RAM = sliced RAM = sliced disk) | Mean candidates |
|---|---|---|---|
| known-item | 2,000 | **2,000** | 1.81 |
| topical | 2,000 | **2,000** | 0.005 |

Also identical for 1, 2 and 3 groups (`check-g*-known.json`), and in the unit tests (`store::tests::
sliced_sketch_parity_stale_and_tamper`, `sliced::tests::replicated_rows_answer_like_each_filter`).

### Sketch pass alone (`slice-check`, known-item, 2,000 queries)

| Layout | Groups | Size | Build | Pass in RAM, mean | Pass from disk, mean / p95 | Rows read per query |
|---|---|---|---|---|---|---|
| per-partition filters (before) | 1,313 filters | 18.1 MB | (store build) | 255-262 us | (not possible: dropped) | - |
| sliced, `--max-groups 1` | 1 | 44.0 MB | 0.86 s | 10.2 us | 2.17 ms / 2.53 ms | 27.6 |
| sliced, `--max-groups 2` | 2 | 23.1 MB | 0.42 s | 11.7 us | 2.19 ms / 2.71 ms | 33.3 |
| sliced, `--max-groups 4` (default; 3 groups result) | 3 | 19.4 MB | 0.38 s | 12.9 us | 2.56 ms / 3.52 ms | 43.3 |

Topical queries (default layout): RAM 42.7 us, disk 1.34 ms, 23.9 rows (most fail on the first rows).

### End to end, known-item lookups (`store batch`, 500 queries)

| Mode | Found | Partitions read | Bytes read | Route ms (mean) | Total p50 / p95 ms |
|---|---|---|---|---|---|
| RAM cap 0, before NXDB-5c (topics only, `--read-topics`) | 92.2 % | 185.8 | 26.4 MB | 0.46 | 379.8 / 435.9 |
| RAM cap 0, sliced from disk (auto) | **100 %** | **1.72** | **0.21 MB** | 2.94 | **4.9 / 13.8** |
| RAM cap 1 GiB, per-partition filters | 100 % | 1.72 | 0.21 MB | 0.53 | 2.53 / 10.85 |
| RAM cap 1 GiB, sliced in RAM (auto) | 100 % | 1.72 | 0.21 MB | 0.33 | 2.30 / 10.63 |

Route time includes the topic posterior (about 0.3 ms), which every mode computes.

## What this shows

* **Over the RAM cap, the sketch path now survives.** Instead of falling back to topics (186 partitions, 380 ms p50,
  92 % found), the store reads 43 verified rows and then 1.7 partitions: 4.9 ms p50 (78x faster), 124x fewer bytes,
  and every known item found.
* **Even when the filters fit, the sliced layout is faster**: one sketch pass is 13 us instead of about 255 us
  (about 20x), for 7 % more RAM. That is why `--sliced auto` (the default) prefers the sliced file in RAM whenever
  one exists and fits the cap. End to end this is a small gain (p50 2.53 -> 2.30 ms) because reading the partitions
  dominates.
* **Fewer groups = fewer row reads, more bytes.** One group (full replication) is the fastest from disk but 2.4x the
  size; the default stays the smallest layout. A store on a slow drive can trade size for reads with
  `--max-groups 1` or `2`.
* An earlier version made two sketch passes per query (one to select, one to decide the path); harmless in RAM but
  it doubled the disk rows (86.6 per query, route 5.5 ms). Queries and the composer now make one pass
  (`router::select_hybrid`).

## Limits

* The file was in the OS page cache for every run. On a cold drive each row read is one random read: about 43 x
  0.1 ms on NVMe (still far below the topics fallback) but 43 x 8 ms = about 350 ms on an HDD, close to the topics
  fallback there. Measuring cold NVMe and HDD is a PC check (NXDB-PC-6 extended); `--max-groups 1` (28 rows) or
  keeping the sliced file on NVMe are the levers for an HDD store.
* Disk mode reads rows through one reader behind a lock, so concurrent queries on one store serialise their sketch
  pass (about 2.5 ms each, roughly 400 passes per second). Per-thread readers would lift that; not built because no
  measured workload needs it yet.
* The build holds one group's filters and rows in RAM (about twice the largest group) and refuses a sliced form over
  4 GiB; a store with more filter bytes than that needs a streaming build (not built).
* A sliced file is bound to the exact store state; rebuilding or editing any partition makes it stale (refused, and
  reported as `not used: stale ...`), so it must be rebuilt with `nxdb store slice` after a store change.
