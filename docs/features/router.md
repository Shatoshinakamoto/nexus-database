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

## 2. How it works

```mermaid
flowchart LR
  Q[query] --> S{sketch test on every partition}
  S -->|1..64 pass| P1[those partitions]
  S -->|0 or more than 64| T[naive Bayes over topics: top-20] --> P2[their partitions]
  P1 --> O[order by probability / read cost]
  P2 --> O
  O --> R[read: NVMe first when equally likely]
```

Code: `crates/nxdb/src/router.rs`.

| Piece | What it does |
|---|---|
| `Index::build_with(corpus, sketch_bits)` | streams the corpus JSONL; builds topic models (flat leaves and the 3-level tree), per-partition word-pair Bloom filters, and partition sizes |
| `leaf_posterior(q)` | probability of each leaf topic (log space, softmax) |
| `beam(q, ratio)` | tree search keeping branches within `ratio` of the leader at each level |
| `sketch_pass(q, among)` | partitions whose filter holds every word pair of `q` |
| `RouterCfg` | `All`, `FlatTopK`, `GateTopK` (DBA-1), `Beam`, `SketchAll`, `BeamSketch`, `Hybrid` |
| `read_cost(class, bytes)` | one positioning + sequential transfer from `DeviceClass::typical()` |
| `bench(dir, bits)` | runs every router on prepared queries; `nxdb route-bench` prints the report |

## 3. How it is secure

Threat model: the corpus and query files are untrusted input (downloads, other users' text). Attacks considered:
memory or CPU exhaustion through huge files or lines, hostile names becoming paths or log lines, crafted text that
makes many partitions pass the sketch.

| Control | Where | Standard |
|---|---|---|
| Corpus capped at 4 GiB and 1,000,000 lines, query files at 64 MiB and 100,000 lines, 64 KiB per line, 4,096 tokens per query, streamed line by line | `router.rs` | CWE-400, NIST SC-5 |
| Typed JSON fields with serde; any bad line is an error with a line number and no content echoed | `router.rs` | CWE-20, CWE-209, ASVS V5.1 |
| Topic and partition names allow-listed (letters, digits, `_` and `/` only: no dots, so no `..`); a test feeds a `../` name and expects refusal | `router.rs` | CWE-22, CWE-117 |
| Scores computed in log space, softmax with max subtraction | `router.rs` | CWE-682 |
| The Bloom filter has no false negatives; its hash (FNV) is not cryptographic, so crafted text can only cause false positives: extra reads, never a missed or wrong partition. The hybrid's 64-partition cap bounds that cost | `router.rs` | CWE-400 (accepted, bounded) |
| `route-bench` is read-only; `--sketch-bits` allow-listed to 1..32 | `bin/nxdb.rs` | NIST AC-6 |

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

The router is not yet in a live read path: NXDB-5b stores each sketch inside its partition and calls the hybrid
before reading.

## 5. Dependencies

No new dependency: `serde =1.0.230`, `serde_json =1.0.157` (already pinned; OSV checked clean 2026-12-12) and the
standard library. The benchmark script `scripts/bench/prepare_dbpedia.py` uses the Python standard library only.

## 6. Limitations and known risks

* Read times in the benchmark are modelled, not measured (PC check NXDB-PC-6 replays them on real drives).
* Sketch RAM is about 12 % of the text size at 4 bits; large stores need NXDB-5b's spill-to-NVMe.
* Word-level naive Bayes topics only; an embedding router is not tested yet. New wording reaches 76 % recall at top-1
  and 96 % at top-20 on this data.
* Exact sketches miss paraphrases by design; the topic fallback covers them.

## 7. Troubleshooting

| Error | Cause and fix |
|---|---|
| `nxdb: line N longer than 64 KiB` | a corpus or query line is too long; split the document |
| `nxdb: line N is not valid` | the line is not the expected JSON shape (`l1`, `l2`, `l3`, `shard`, `text`); re-run `prepare_dbpedia.py` |
| `nxdb: ... name ...` refusal | a topic or shard name has characters outside the allow-list |
| `--sketch-bits must be in 1..=32` | pick 2, 4 (default) or 10 |
| Many partitions read for short queries | short phrases share common word pairs; use longer queries or raise `max_sketch` |

## 8. Test evidence

* Unit tests in `router.rs`: routing, sketch and hybrid paths on a tiny store, hostile names refused, reading-order
  expectation, Bloom false-negative and false-positive bounds at 2, 4 and 10 bits (crate 42/42, clippy clean).
* Benchmark outputs: [research/data/nxdb5/](../research/data/nxdb5/) with the dataset hashes.
