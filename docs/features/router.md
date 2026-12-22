# Partition router (NXDB-5)

## 1. Overview

A large NXDB store holds thousands of partitions spread over RAM, NVMe, SSD and HDD. For each request the router
decides **which partitions to read and in what order**, so the answer is found while reading as little as possible
from slow drives. It is plan Layer 3 (the "lightning" router) in
[roadmap/NXDB-ARCHITECTURE-PLAN.md](../roadmap/NXDB-ARCHITECTURE-PLAN.md).

The measured default ([research/nxdb5-router-bench.md](../research/nxdb5-router-bench.md)) is the **hybrid**:

1. **Sketch:** every partition keeps a small Bloom filter of the word pairs it contains (4 bits per pair). A query
   whose word pairs all appear in a partition's filter may be in that partition; any other partition certainly is not.
   On 1,313 partitions this reads 1.8 partitions per exact lookup at 100 % recall.
2. **Topics:** when no partition passes (new wording) or more than 64 pass (very common words), read the 20 most
   probable topics instead (naive Bayes over the topic tree's leaves): 95.7 % recall reading 14 % of the store.
3. **Order:** read the chosen partitions by probability divided by read cost on their drive, which finds the right
   partition 21 to 31 % sooner on mixed NVMe/HDD stores.

The older catdb rule (gate + top-2, read everything when unsure) and a tree beam are kept as options for comparison.

Topics have 1 to 6 levels (NXDB-37, catdb's depth; corpus lines give `l1`, `l2`, `l3` or one `topic` path). The
hybrid scores every topic flat, so depth does not change it. The tree beam keeps three steps: the first level, the
first two levels, then every topic under those two levels, however deep, as one choice.

## 2. How it works

```mermaid
flowchart LR
  Q[query] --> S{sketch test on every partition}
  S -->|1..64 pass| P1[those partitions]
  S -->|0 or more than 64| T[naive Bayes over topics: top-20] --> P2[their partitions]
  P1 --> O[order by probability / read cost]
  P2 --> O
  O --> R[read: smaller partition first when equally likely]
```

Code: `crates/nxdb/src/router.rs`.

| Piece | What it does |
|---|---|
| `Index::build_with(corpus, sketch_bits)` | streams the corpus JSONL; builds topic models (flat leaves and the 3-level tree), per-partition word-pair Bloom filters, and partition sizes |
| `leaf_posterior(q)` | probability of each leaf topic (log space, softmax) |
| `beam(q, ratio)` | tree search keeping branches within `ratio` of the leader at each level |
| `sketch_pass(q, among)`, `sketch_pass_items(grams, among)` | partitions whose filter holds every word pair of `q` (or every given item) |
| `spans(q, max_parts, max_spans, min_share)` | NXDB-38c: runs of `q`'s words that a partition may hold as written. Each pair must pass the sketch, and each word must be in the partition's topic counts. Runs are weighed by word rarity across topics; `QUESTION_WORDS` weigh 0, and runs under `MIN_SPAN_WEIGHT` (0.05) are dropped. They come back rarest first, with their share of the question's weight. Used by the composer and `Store::query` when no document holds the whole question ([research](../research/nxdb38c-plain-questions.md)) |
| `RouterCfg` | `All`, `FlatTopK`, `GateTopK` (DBA-1), `Beam`, `SketchAll`, `BeamSketch`, `Hybrid` |
| `read_cost(class, bytes)` | one positioning + sequential transfer from `DeviceClass::typical()` |
| `bench(dir, bits)` / `bench_index` | runs every router on prepared queries; `nxdb route-bench` prints the report |
| `scan_corpus`, `TopicCounts::{encode, decode}`, `Bloom::{to_bytes, from_bytes}`, `Index::from_counts` | the router state as bytes, so it can live in partition files (v1 layout, still read) |
| `words.rs` `WordTable`, `Index::from_table`, `Level` | NXDB-36 router v2: topic counts stored per word (sorted blocks + block index), loaded as bytes and checked in one pass; each tree level is a naive Bayes model computed from the word postings with the same integers and order as v1, so scores are bit-identical |
| `store.rs`: `build`, `Store::open`, `Store::query`, `batch` | the routed store on partition files (NXDB-5b) |
| `WordTable::load_lazy`, `LazySegment` (NXDB-38i) | with a `router/word-sums` segment, open reads only the block index and the stored per-topic totals; a block's file chunks are read, hash-checked and validated the first time a query needs it, and kept. A failed chunk or block is a sticky `Index::word_table_error`, and every query surface returns an error from then on. `store compact` makes the table resident with full checks first ([research](../research/nxdb38i-lazy-router.md)) |
| `Index::set_edit_words`, `current` (NXDB-38h) | with store edits in force, a word's counts are the table's plus its changes in the edit word tables, summed when the word is looked up; the smoothing vocabulary size stays the router table's word count until `store compact` ([store edits](store-edits.md), [research](../research/nxdb38h-lazy-edit-words.md)). NXDB-38j: `NXDBEWT2` tables are read per block like the router table, and a failed edit-table block is also a sticky `word_table_error` ([research](../research/nxdb38j-lazy-edit-tables.md)) |

## 3. How it is secure

Threat model: the corpus and query files are untrusted input (downloads, other users' text). Attacks considered:
memory or CPU exhaustion through huge files or lines, hostile names becoming paths or log lines, crafted text that
makes many partitions pass the sketch.

| Control | Where | Standard |
|---|---|---|
| Corpus capped at 4 GiB and 1,000,000 lines, query files at 64 MiB and 100,000 lines, 64 KiB per line, 4,096 tokens per query, streamed line by line | `router.rs` | CWE-400, NIST SC-5 |
| Typed JSON fields with serde; any bad line is an error with a line number and no content echoed | `router.rs` | CWE-20, CWE-209, ASVS V5.1 |
| Topic and partition names allow-listed (letters, digits, `_` and `/` only: no dots, so no `..`); a test feeds a `../` name and expects refusal. Topics have 1 to 6 non-empty levels (NXDB-37, `valid_topic`) | `router.rs` | CWE-22, CWE-117, CWE-20 |
| Scores computed in log space, softmax with max subtraction | `router.rs` | CWE-682 |
| The Bloom filter has no false negatives; its hash (FNV) is not cryptographic, so crafted text can only cause false positives: extra reads, never a missed or wrong partition. The hybrid's 64-partition cap bounds that cost | `router.rs` | CWE-400 (accepted, bounded) |
| `route-bench` is read-only; `--sketch-bits` allow-listed to 1..32 | `bin/nxdb.rs` | NIST AC-6 |
| Store: router state read only through the partition reader (Merkle root, per-chunk SHA-256); sketch and topic decoders check every length before allocating; segment reads capped (topics 1 GiB, sketch 256 MiB, documents 1 GiB); at most 1,000,000 partitions | `store.rs`, `router.rs` | NIST SI-7, CWE-345, CWE-20, CWE-400 |
| Store: partition files found only by the name pattern `p` + 6 digits + `.nxdbp` inside `parts/`, never by names from file contents | `store.rs` | CWE-22 |
| Store (NXDB-36): the v2 router lists every partition's expected Merkle root; each partition read checks it, so a whole file swapped for another valid partition is refused and reported in `partitions_unreadable`; a partition file the router and edits do not list makes open fail | `store.rs` | NIST SI-7, CWE-345 |
| Store (NXDB-36): the word table is validated block by block before use (bounds, sort order, UTF-8, topic numbers in range, counts >= 1, size caps); topic totals saturate; an unknown `router_format` is refused | `words.rs`, `store.rs`, `router.rs` | CWE-20, CWE-125, CWE-190, CWE-400 |
| Store (NXDB-38i): a lazy word table uses a block only after its file chunks match their SHA-256 (from the manifest verified at open) and the block passes the same checks; reads are positional on the handle opened at open, so a file renamed over the router later is never mixed in; a failure is sticky and fails closed (query `router_error`, MCP `store_damaged`, compose / batch / concurrency errors); compaction recomputes and compares the stored totals | `partition.rs`, `words.rs`, `store.rs`, `compose.rs`, `mcp.rs` | NIST SI-7, CWE-345, CWE-367, CWE-20, CWE-125 |
| Store: `build` creates a new folder (fails if it exists); every file via temp + no-clobber publish | `store.rs` | CWE-367 |
| Store: sketch RAM cap; over it the router falls back to topics (fail-safe, reported) | `store.rs` | CWE-400 |
| CLI numbers bounded (`--k` 1..1000, `--max-sketch` 1..100,000, `--limit` 1..10,000, `--sketch-ram-mb` 0..1,048,576); query text <= 64 KiB | `bin/nxdb.rs` | CWE-20, CWE-400 |

## 4. How to use it

```sh
# prepare the DBpedia benchmark store (see commands/prepare-dbpedia.md), then:
cargo build --release
target/release/nxdb route-bench --dir ~/rb-data/s200                 # default 4-bit sketches
target/release/nxdb route-bench --dir ~/rb-data/s200 --sketch-bits 10 # bigger sketches, fewer false positives
```

From Rust:

```rust
use nxdb::router::{Index, RouterCfg};
let ix = Index::build(std::path::Path::new("corpus.jsonl"))?;
let hybrid = RouterCfg::Hybrid { max_sketch: 64, k: 20 };
let passing = ix.sketch_pass("tomichi creek which takes a westward course", None);
```

### Routed store (NXDB-5b)

A store keeps everything the router needs inside NXDB partition files ([files/nxdb-store-layout.md](../files/nxdb-store-layout.md)):

```sh
nxdb store build ~/rb-data/s200/corpus.jsonl ~/stores/dbpedia          # 1,313 partition files + router.nxdbp
nxdb store query ~/stores/dbpedia "Tomichi Creek which takes a westward course"   # exact lookup, prints matches
nxdb store query ~/stores/dbpedia "rivers of colorado" --read-topics --limit 5     # topic path, read top topics
nxdb store batch ~/stores/dbpedia ~/rb-data/s200/queries-known-eval.jsonl         # recall + timings
nxdb route-bench --dir ~/rb-data/s200 --store ~/stores/dbpedia                    # parity with the corpus router
```

`Store::open` reads the router through the partition reader (chunk-verified). Since NXDB-36 the router holds the
word table and the list of partitions with their roots and sizes, so open reads one file (0.056 s in process on
the 241k-document bench store, was 0.51 s; a one-shot `compose` takes 46 ms against catdb's 104 ms,
[research](../research/nxdb36-fast-open.md)); partition files are opened when a question reads them, and their
root must match. Stores built before NXDB-36 still open (converted at open, about 0.68 s); `nxdb store compact`
upgrades them once. Since NXDB-38i the router also stores the word table's totals (`router/word-sums`), so open no
longer reads, hashes and validates the whole 9.3 MB word table: blocks are checked when a query first reads them.
One-shot `compose` on the bench store: 34.1 -> 18.1 ms p50 (catdb 42.1), and peak RAM 17.4 -> 9.1 MiB (catdb 9.0).
Routers written before NXDB-38i are still read whole; `nxdb store compact` adds the totals (0.2 s on the bench
store) ([research](../research/nxdb38i-lazy-router.md)). Sketches are read through the partition reader too, so a changed sketch is refused, not
trusted. If all sketches together exceed `--sketch-ram-mb` (default 1,024), they
are dropped; with a sliced sketch file (`nxdb store slice`, NXDB-5c, [feature](sliced-sketch.md)) the sketch path
keeps working from disk (4.9 ms p50 per lookup, identical candidates), and without one the router uses topics only:
nothing is missed, but reads grow (about 140x slower in the measurement). When a sliced file exists it is also
preferred in RAM (one sketch pass 13 us instead of about 255 us). When the sketch path reads its partitions and no document holds the phrase, the query falls back to
the topic router (`path: sketch+topics`).
Signed stores: sign `router.nxdbp` and each partition with `nxdb sign` and check with `nxdb verify --sig` before
opening; the store does not check signatures itself yet.

Many agents on one store: `--cache-mb N` turns on the shared partition cache (NXDB-18), which keeps verified, parsed
partitions in RAM for every thread. With 4 agents it measured 3.1x the throughput for exact lookups and 8.1x for
topical scans, with identical answers ([feature](partition-cache.md)).

## 5. Dependencies

No new dependency: `serde =1.0.230`, `serde_json =1.0.157` (already pinned; OSV checked clean 2026-12-12) and the
standard library. The benchmark script `scripts/bench/prepare_dbpedia.py` uses the Python standard library only.

## 6. Limitations and known risks

* Read times in the benchmark are modelled, not measured (PC check NXDB-PC-6 replays them on real drives).
* Sketch RAM is about 12 % of the text size at 4 bits. Over the RAM cap the store drops the per-partition sketches;
  build a sliced sketch (NXDB-5c, [feature](sliced-sketch.md)) to keep the sketch path from disk, else it routes by
  topics only.
* `store build` holds the corpus in RAM while grouping shards (about the corpus size; corpus capped at 4 GiB).
* The store does not check signatures itself; run `nxdb verify --sig` on its files first when they come from others.
* Exact matching is by whole words in order (lower-cased, punctuation ignored); ranking inside topic partitions is
  the composer's job (NXDB-6), not the store's.
* NXDB-38i lazy word table: the stored per-topic totals are compared with the table only by `store compact`. A
  router whose totals were changed AND whose file still passes its own chunk hashes (only possible by rewriting the
  file with valid hashes) routes with those totals until then. Run `nxdb verify router.nxdbp` (whole-file hashes)
  and sign the router when files come from others. A damaged block is found when a query first reads it, not at
  open: that query and every later one in the process return an error.
* Word-level naive Bayes topics only; an embedding router is not tested yet. New wording reaches 76 % recall at top-1
  and 96 % at top-20 on this data.
* Exact sketches miss paraphrases by design; the topic fallback covers them. Since NXDB-38c, a question that holds
  a stored name or phrase ("Who is Edwin Towler?") is found through its rarest run of words. A run is only found
  when it is written the same way as the stored text.
* Topic posteriors are over-confident. A fitted temperature fixes the calibration (NLL 10.2 -> 1.6 on topical
  queries) but does not improve routing: a calibrated top-p rule loses 3-7 recall points to flat top-k at equal
  reads, so the hybrid keeps flat top-20 (`nxdb route-calib`, [results](../research/nxdb27b-router-temperature.md)).

## 7. Troubleshooting

| Error | Cause and fix |
|---|---|
| `nxdb: line N longer than 64 KiB` | a corpus or query line is too long; split the document |
| `nxdb: line N is not valid` | the line is not the expected JSON shape (`l1`, `l2`, `l3`, `shard`, `text`, or `topic`, `shard`, `text`); re-run `prepare_dbpedia.py` |
| `topic or shard name not allowed` | a topic with more than 6 levels or an empty level, both `topic` and `l1/l2/l3` (or only part of them) on one line, or a shard not under its topic |
| `nxdb: ... name ...` refusal | a topic or shard name has characters outside the allow-list |
| `--sketch-bits must be in 1..=32` | pick 2, 4 (default) or 10 |
| `router_error: ... does not match its hash` in `store query` output, `store_damaged` from MCP, or the same text from compose | a chunk of `router/words` changed after the store was opened or on disk (NXDB-38i lazy reads). Check with `nxdb verify <store>/router.nxdbp`; restore the store from a copy or rebuild it |
| Many partitions read for short queries | short phrases share common word pairs; use longer queries or raise `max_sketch` |

## 8. Test evidence

* Unit tests in `router.rs`: routing, sketch and hybrid paths on a tiny store, hostile names refused, reading-order
  expectation, Bloom false-negative and false-positive bounds at 2, 4 and 10 bits (crate 42/42, clippy clean).
* Benchmark outputs: [research/data/nxdb5/](../research/data/nxdb5/) with the dataset hashes.
* Store tests in `store.rs`: build / open / query, routing parity with the corpus index, RAM cap fallback, a changed
  sketch byte refused at open, name pattern, sketch and topic encodings round trip and refuse garbage (crate 48/48).
* Store at scale: 40/40 router rows identical from files; live batch results in the research page.
* NXDB-36 (router v2): `router::tests::scores_match_the_v1_model` (bit-identical scores to the v1 model, also after
  a round trip and teach + forget), `words::tests` (hostile tables refused, multi-thread checks),
  `store::tests::{router_list_roots_swaps_strays_and_missing_files, v1_router_opens_the_same_and_compact_upgrades_it}`;
  at scale 0 differences in `route-bench` and `route-calib` and 4,000/4,000 identical composed contexts
  ([research](../research/nxdb36-fast-open.md)).
* NXDB-38i (lazy word table): `words::tests::lazy_tables_answer_like_resident_ones_and_fail_closed` (lookups and
  walks equal to a resident table, one lookup reads at most two chunks; wrong totals refused; a changed chunk and an out-of-range topic fail closed and
  stay failed) and `store::tests::lazy_router_answers_like_resident_and_fails_closed` (lazy, resident, old and
  upgraded routers give identical query / compose / posterior answers; a damaged block sets `router_error`, compose
  and compact refuse); at scale 25,000 contexts identical to NXDB-38h ([research](../research/nxdb38i-lazy-router.md)).
