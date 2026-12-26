# Shared partition cache (NXDB-18)

## 1. Overview

When many agents use one NXDB store at the same time (a swarm, a coordinator with worker threads, an MCP server
answering a long session), they keep asking for the same hot partitions. Without a cache, every query opens each
partition file again, re-hashes every chunk and re-parses every document line. The shared partition cache keeps
partitions that were already verified and parsed in RAM, shared by every thread of the process, under a byte cap.

It is **off by default** and turned on with `--cache-mb N` on `nxdb store query | batch | concurrency` and
`nxdb mcp`, or `Store::set_cache_mb(n)` from Rust. Measured on the 1,313-partition DBpedia store with 4 agents
([research/nxdb18-partition-cache.md](../research/nxdb18-partition-cache.md)):

| Workload (4 agents) | Cache off | 64 MiB | 1024 MiB |
|---|---|---|---|
| Known-item lookups (1.5 partitions per query), queries per second | 1,053 | 3,190 (3.0x) | 3,265 (3.1x) |
| Topical searches reading their topics (187 partitions per query), queries per second | 8.9 | 14.8 (1.7x) | 72.5 (8.1x) |

Answers are identical with the cache on or off (same matches, same misses, same partitions read). The table was measured
before 2026-12-22. Since then a match behind the first 200 characters of its document costs one more read (section 6).

## 2. How it works

```mermaid
flowchart LR
  Q[agent query] --> R[router: partitions in read order]
  R --> L{cache lookup per partition}
  L -->|hit| F[substring search on parsed words]
  L -->|another agent is reading it| W[wait for that read] --> F
  L -->|miss, room or hot enough| P[read chunk-verified, parse, keep] --> F
  L -->|miss, full and colder than the LRU entry| S[stream it uncached, as with no cache]
```

Code: `crates/nxdb/src/cache.rs` (the cache), `crates/nxdb/src/store.rs` (`read_and_match`, `set_cache_mb`,
`cache_stats`, `concurrency`).

| Piece | What it does |
|---|---|
| `ParsedPart::parse` | turns a verified `docs/jsonl` segment into documents with their words joined as `" w1 w2 ... "` and a 200-character snippet |
| `ParsedPart::find` | a phrase match is a substring search for `" w1 w2 "` (same answer as the word-by-word match, because words never contain spaces). The file is opened only to show a match that stands behind the first 200 characters of its document |
| `PartCache::get_or_load` | returns `Hit`, `Loaded`, `Bypass` or `Unreadable`; the loader runs outside the lock |
| Single flight | while one thread reads a partition, others asking for it wait on a condition variable and then take the same value |
| Byte cap + LRU | entries are counted by their heap bytes; the least recently used entries are evicted until the total fits; an entry larger than the whole cap is used once and not kept |
| Admission (TinyLFU style) | each partition has a one-byte recent-use count (saturating at 15, all counts halved every 10 uses per partition). Once one more average entry would not fit, a missed partition is parsed and kept only if it is used more often than the entry that would be evicted; otherwise the query streams it the uncached way. Ties lose, so a one-off scan never pushes out hot entries |
| `CacheStats` | hits, misses, waits, evictions, too large, bypassed, entries, resident bytes, cap |

Why admission matters: without it, a 64 MiB cache under topical scans was **slower** than no cache with 4 agents
(6.7 vs 9.0 queries per second). Under a scan larger than the cache, LRU evicts entries before they are reused, and
every miss pays a full parse that is then thrown away (from the single-agent run: a miss that parses and keeps
costs about 1.4 times a plain streaming read). With
admission the same cache is 1.7 times faster than no cache.

Without a cache, the store keeps its original streaming path (snippets built only for matches), which is 12-16 %
faster than parsing everything when nothing is ever reused.

## 3. How it is secure

Threat model: the agents asking queries are untrusted (a model may be steered by prompt injection); partition files
may have been changed on disk; one agent must not be able to change what another reads or exhaust the machine.

| Control | Where | Standard |
|---|---|---|
| Only verified data enters the cache: the loader reads through `PartitionReader` (Merkle root + per-chunk SHA-256), exactly like the uncached path | `store.rs` | NIST SI-7, CWE-345 |
| Cached values are immutable and shared as `Arc` with no interior mutability: no agent can change another agent's view | `cache.rs` | NIST SC-4, CWE-362 |
| Hard byte cap with LRU eviction; an entry over the cap is never kept; `--cache-mb` bounded to 0..1,048,576; per-partition counters sized by the store's partition count, at most 2^24 (16 MiB) | `cache.rs`, `bin/nxdb.rs` | CWE-400, CWE-770, NIST SC-5 |
| A panicking loader cannot leave other agents waiting forever: an in-flight guard clears its mark and wakes waiters on drop (tested) | `cache.rs` | CWE-833 |
| A poisoned lock is recovered (plain maps and counters stay consistent between statements) instead of turning into a panic in every agent | `cache.rs` | CWE-755 |
| Evicted partitions are freed after the lock is released, so one agent's eviction never stalls the others | `cache.rs` | CWE-400 |
| Use counts can be pushed by an agent that asks for some partitions on purpose: this only changes which partitions stay cached (speed), never which results are returned | `cache.rs` | accepted, bounded |
| A text that another program forgot does not stay readable in a server's cache: the cache starts empty when the store is opened again after an outside edit (`Store::refresh`) | `store.rs` | CWE-212, CWE-524 |
| The cache never writes to disk (no wear, no leftover files) | `cache.rs` | CWE-459 |

## 4. How to use it

```sh
# one-off query: a cache gives nothing here (one read per partition)
nxdb store query ~/stores/dbpedia "Tomichi Creek which takes"
# many queries in one process: the batch reuses partitions
nxdb store batch ~/stores/dbpedia ~/rb-data/s200/queries-known-eval.jsonl --cache-mb 256
# measure N agents sharing one store, cache off vs on
nxdb store concurrency ~/stores/dbpedia ~/rb-data/s200/queries-topical-eval.jsonl \
  --threads 4 --per-thread 30 --read-topics --cache-mb 1024
# MCP server for a long agent session: repeated nxdb_store_query calls hit the cache
nxdb mcp --store dbpedia=~/stores/dbpedia --cache-mb 512
# the whole benchmark grid (about 3 minutes on 4 cores)
scripts/bench/concurrency_grid.sh target/release/nxdb ~/stores/dbpedia ~/rb-data/s200 ~/runs/nxdb18-new
```

From Rust:

```rust
let mut st = nxdb::store::Store::open(std::path::Path::new("stores/dbpedia"), 1024)?;
st.set_cache_mb(512);                     // 0 turns it off again
let r = st.query("rivers of colorado", 64, 20, 10, true);
println!("{} of {} partitions from the cache", r.partitions_from_cache, r.partitions_read);
println!("{:?}", st.cache_stats());
```

**Sizing.** Parsed partitions take about 1.1 times their raw text. A cache that holds the hot working set gives
the big gains (topical scans on this store touch 1,121 partitions = 204 MB parsed, so 1024 MiB held all of them);
a smaller cache still helps once admission keeps the most-used partitions.

## 5. Dependencies

No new dependency: `serde =1.0.230`, `serde_json =1.0.157` (already pinned; OSV checked clean 2026-12-12) and the
standard library (`Mutex`, `Condvar`, `Arc`, `BTreeMap`, `HashMap`). The grid script uses bash and the Python
standard library only.

## 6. Limitations and known risks

* All benchmark runs had the store files in the operating system's page cache, so "cache off" never waited for a
  drive: the measured gain is CPU (chunk hashing, JSON parsing, word splitting). On a cold NVMe or HDD the cache also
  saves the reads (but see the next point), so the gain should be larger; that is part of PC check NXDB-PC-6.
* The cache keeps the first 200 characters of each text to show them. For a match further behind, the file is opened on
  every query, also on a hit, and the 64 KiB chunks that hold the document are read and checked. In a check on one small
  store of 560-character documents this took most of the cache's gain for such matches.
* The byte count is the strings' capacities plus struct sizes; allocator overhead is not counted, so the process can
  use somewhat more RAM than the cap.
* One cache per process and per store. Separate processes do not share it, and peers on other machines do not share
  it (peer-owned partitions are later network rows).
* The cache keeps document text in RAM for as long as it is cached (up to the cap). It is the same data the process
  reads anyway, but it stays longer; the memory is not locked against swapping.
* A single query gains nothing; the cache pays off only when partitions are read again (batches, concurrent agents,
  long MCP sessions).
* Benchmark runs start with an empty cache, so their numbers include warm-up; a long-running server would do a bit
  better.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `--cache-mb must be in 0..=1048576` | pick a size in MiB within that range |
| `bypassed` is high and `cache_share` low | the cache is smaller than the hot working set; raise `--cache-mb` (parsed size is about 1.1x the raw text of the partitions read) |
| `too_large` is above 0 | one partition is larger than the whole cap; raise the cap or split shards |
| No speed-up on single `store query` calls | expected: each call is a new process with an empty cache |
| RAM use higher than the cap | allocator overhead (see limitations); size the cap with some headroom |

## 8. Test evidence

* Unit tests in `cache.rs`: token rules and substring matching, LRU eviction and the byte cap, entries over the cap
  not kept, single flight (8 threads, 1 read), a panicking loader releases waiters, admission keeps hot entries under
  a 30-partition scan and later admits a partition that becomes hot, unknown keys are bypassed, counts age.
* Unit test `store::tests::cache_gives_the_same_matches`: identical paths, matches, snippets and partitions read with
  no cache, a roomy cache (cold and warm) and a tight cache that bypasses.
* Store batch parity on 2,000 known-item queries and on 300 with topics read: found rate, missed ids and partitions
  read identical to the pre-NXDB-18 binary ([data/nxdb18/parity/](../research/data/nxdb18/parity/)).
* Benchmark grid before and after admission plus a scripted re-run:
  [research/nxdb18-partition-cache.md](../research/nxdb18-partition-cache.md).
