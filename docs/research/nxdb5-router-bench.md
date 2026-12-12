# NXDB-5: branching router benchmark (1,313 partitions)

Plan row NXDB-5 asked: on a store of 1,000+ partitions, does a branching ("lightning") router with a storage-aware
read order beat the current catdb rule (DBA-1: confidence gate + top-2 topics, read everything when unsure) at equal
recall, on both NVMe and HDD? Answer measured 2026-12-12:

* **Yes, but not because of the branching.** The winner is a **hybrid**: a small per-partition sketch of word pairs
  answers exact lookups by reading 1.8 of 1,313 partitions (100 % recall; the gate reads 797 for 97.8 %), and
  questions in new words fall back to reading a **ranked top-20 of topics** (95.7 % recall reading 188 partitions;
  the gate reads 447 for 95.05 %). That is about **440x less reading** for exact lookups and **2.4x less** for
  topic questions, on NVMe and HDD alike.
* **The tree beam (the "lightning" stepped leader) is a negative result.** At equal partitions read it is no better
  than a flat top-k over all 219 topics for exact lookups, and worse for topic questions (89 % vs 88 % recall at 75
  vs 28 partitions). Its only win is router CPU time (0.06 to 0.5 ms instead of 0.2 to 1.6 ms), which is tiny next
  to the reads. It stays in the code as an option, not the default.
* **Storage-aware order is a real gain.** On a store with 30 % of partitions on NVMe and 70 % on HDD, reading by
  probability / read cost finds the right partition 21 to 31 % sooner than reading by probability alone, whenever the
  router hands over many partitions. With the sketch (about 2 partitions) the gain is 7 %.
* **Why the gate loses:** naive Bayes is over-confident, so a gate tuned for 95 % precision needs the top topic at
  probability 0.984 (exact lookups) or 0.999999 (topic questions). Most queries miss that bar and read the whole
  store. A ranked top-k has no such cliff.

## Store and queries

| Item | Value |
|---|---|
| Source | Hugging Face dataset `DeveloperOats/DBPedia_Classes`, revision `4d0aa96069f24063697e4df63b95be78d3f7fb7d` (card licence CC0-1.0; the texts are DBpedia / Wikipedia abstracts, CC BY-SA). Data not committed; SHA-256 of every input and output in [data/nxdb5/dataset-meta.json](data/nxdb5/dataset-meta.json) |
| Store | train split, 240,942 documents, 3-level topic tree (9 / 70 / 219 topics), each level-3 topic cut into shards of at most 200 documents (order by SHA-256 of the row id, seed 0): **1,313 partitions, 151.8 MB of text** |
| Known-item queries | 10 consecutive words of a stored document; target = its partition. 1,000 calibration + 2,000 evaluation |
| Short known-item | the same 2,000, cut to their first 4 words (3 word pairs) |
| Topical queries | whole held-out abstracts (val split: 1,000 calibration; test split: 2,000 evaluation; median 70 words); target = its level-3 topic, which means **every** partition of that topic |
| Recall | share of queries whose target partitions were all selected |
| Read time | modelled: one positioning plus a sequential read per partition, figures from `DeviceClass::typical()` (NVMe 80 us + 5,000 MB/s; HDD 8 ms + 150 MB/s). Mixed = 30 % NVMe / 70 % HDD by a fixed hash of the partition number. No page cache |
| Machine | cloud container, 4 vCPU Xeon 2.1 GHz, 15 GB RAM; Rust 1.97.0 release build; index build 14.6 s single-threaded |

## Routers

| Name | What it reads |
|---|---|
| all | every partition |
| gate top-2 (DBA-1) | top-2 topics when the top topic's probability is at least the gate, else everything (ordered by belief). Gate calibrated on the calibration set for 95 % precision: 0.984 (known), 0.999999 (topical) |
| flat top-k | the k most probable of the 219 level-3 topics (multinomial naive Bayes, alpha 0.5) |
| beam r | the topic tree: at each level keep every branch whose path probability is at least r x the leader's |
| sketch | every partition whose Bloom filter holds all word pairs of the query (no false negatives) |
| beam+sketch r | the sketch test only inside the beam's partitions (falls back to all sketches when none pass) |
| **hybrid** | the sketch over all partitions; if 1 to 64 partitions pass, read those; otherwise flat top-20 |

## Results (sketch 4 bits per word pair, the new default)

Raw output: [data/nxdb5/route-bench-4bits.json](data/nxdb5/route-bench-4bits.json) (also
[10 bits](data/nxdb5/route-bench-10bits.json), [2 bits](data/nxdb5/route-bench-2bits.json)).

### Known-item (exact lookups), 2,000 queries

| Router | Recall | Partitions read | MB read | NVMe ms | HDD ms | Mixed ms |
|---|---|---|---|---|---|---|
| all | 100 % | 1,313 | 151.8 | 135.4 | 11,516 | 8,109 |
| **gate top-2 (DBA-1)** | **97.80 %** | **796.6** | **92.2** | **82.2** | **6,987** | **4,921** |
| flat top-3 | 78.50 % | 28.4 | 3.89 | 3.05 | 253 | 182 |
| flat top-20 | 92.30 % | 187.5 | 25.8 | 20.2 | 1,671 | 1,204 |
| beam 0.001 | 88.95 % | 87.9 | 12.0 | 9.4 | 783 | 562 |
| beam 1e-6 | 97.85 % | 341.2 | 44.6 | 36.2 | 3,027 | 2,162 |
| sketch | 100 % | 1.81 | 0.22 | 0.19 | 15.9 | 11.3 |
| beam+sketch 0.01 | 98.85 % | 1.70 | 0.20 | 0.18 | 15.0 | 10.6 |
| **hybrid** | **100 %** | **1.81** | **0.22** | **0.19** | **15.9** | **11.3** |

At the gate's recall the beam (1e-6) reads 2.3x less than the gate, so the beam alone passes the plan's test here;
the sketch and the hybrid read about 440x less at higher recall.

### Topical (questions in new words), 2,000 held-out abstracts

| Router | Recall | Partitions read | MB read | NVMe ms | HDD ms | Mixed ms |
|---|---|---|---|---|---|---|
| all | 100 % | 1,313 | 151.8 | 135.4 | 11,516 | 8,109 |
| **gate top-2 (DBA-1)** | **95.05 %** | **447.3** | **52.0** | **46.2** | **3,925** | **2,765** |
| flat top-1 | 76.00 % | 9.3 | 1.21 | 0.98 | 82 | 59 |
| flat top-3 | 88.25 % | 28.3 | 3.91 | 3.05 | 253 | 183 |
| flat top-10 | 93.65 % | 95.0 | 13.1 | 10.2 | 847 | 614 |
| flat top-20 | 95.90 % | 188.3 | 26.2 | 20.3 | 1,682 | 1,218 |
| beam 0.001 | 79.85 % | 14.3 | 1.87 | 1.52 | 127 | 92 |
| beam 1e-12 | 89.00 % | 75.3 | 9.81 | 7.99 | 668 | 481 |
| **hybrid** | **95.70 %** | **187.9** | **26.2** | **20.3** | **1,678** | **1,215** |

The beam never reaches the gate's 95 % here (89 % at ratio 1e-12), so the beam alone **fails** the plan's test on
topical queries; flat top-20 and the hybrid pass it with 2.4x less reading. Exact-phrase sketches do not help new
wording (an unseen abstract shares almost no complete set of word pairs with any partition), which is why the hybrid
falls back to topics.

### Short known-item (4 words)

| Router | Recall | Partitions read | MB read | HDD ms |
|---|---|---|---|---|
| flat top-3 | 60.55 % | 28.6 | 3.87 | 254 |
| beam 0.001 | 94.15 % | 426.5 | 54.3 | 3,774 |
| sketch | 100 % | 33.4 | 4.21 | 295 |
| beam+sketch 0.01 | 90.40 % | 20.0 | 2.67 | 178 |
| hybrid | 97.40 % | 27.7 | 3.76 | 247 |

Three word pairs are common enough that ~33 partitions pass; when more than 64 pass, the hybrid uses topics and
loses 2.6 points of recall. A larger cap trades reads for recall.

### Sketch size

| Bits per word pair | Sketch RAM | Share of store | Known: partitions | Short: partitions | Hybrid short recall |
|---|---|---|---|---|---|
| 2 | 9.0 MB | 5.9 % | 2.40 | 73.3 | 92.65 % |
| **4 (default)** | **18.1 MB** | **11.9 %** | **1.81** | **33.4** | **97.40 %** |
| 10 | 44.7 MB | 29.5 % | 1.78 | 30.3 | 97.90 % |

4 bits keeps nearly all of the 10-bit result for 2.5x less RAM, so it is the default (`DEFAULT_SKETCH_BITS`).

### Reading order on mixed tiers

Mean time until the target is read (queries whose target was selected), reading by probability vs by probability /
read cost:

| Set, router | By probability | By probability / cost | Gain |
|---|---|---|---|
| known, all | 4,005 ms | 3,026 ms | 24 % |
| known, gate top-2 | 326 ms | 258 ms | 21 % |
| known, flat top-20 | 112.7 ms | 86.0 ms | 24 % |
| known, beam 1e-6 | 262 ms | 205 ms | 22 % |
| known, sketch / hybrid | 8.6 ms | 8.0 ms | 7 % |
| topical, all | 6,980 ms | 4,837 ms | 31 % |
| topical, flat top-k | same | same | 0 % (the whole topic must be read, so the order inside it does not matter) |

A unit test checks the expectation argument (reading the cheaper of two equally likely partitions first is never
slower on average).

### Router CPU time (mean per query)

flat 0.2 ms (10 words) to 1.6 ms (70-word abstracts); beam 0.06 to 0.5 ms; sketch over 1,313 partitions 0.18 ms;
hybrid 0.44 ms (known) and 2.0 ms (topical). All small next to one HDD positioning (8 ms).

## Decision

* Default router for NXDB: **hybrid** (sketch first, cap 64, then flat top-20), reading in **probability / cost**
  order. Gate top-2 stays only as the catdb compatibility rule.
* The tree beam stays available (`RouterCfg::Beam`) for stores where a flat scan over all topics is too slow (tens of
  thousands of topics); this benchmark does not justify it at 219 topics.
* **NXDB-5b (done, section below):** sketches stored inside each partition and the hybrid in a real read path; over
  the RAM cap the store drops sketches and routes by topics (spilling sketches to NVMe is not built: NXDB-5c).
  **NXDB-PC-6** replay the read orders on the
  owner's real NVMe and HDD with `nxdb probe` figures instead of the typical figures; NXDB-27b tested temperature scaling
  (2026-12-12): it calibrates the posterior but an adaptive top-p router still loses 3-7 recall points to flat
  top-k at equal reads ([results](nxdb27b-router-temperature.md)), so flat top-20 stays.

## Live store on partition files (NXDB-5b, 2026-12-12)

The router state now lives **inside** NXDB partition files: `nxdb store build` wrote the same corpus as 1,313
partition files (one per shard: a `docs/jsonl` segment and a `router/sketch` segment) plus `router.nxdbp` (topic
counts), 227 MB in 15.5 s. `Store::open` reads every sketch and the topic counts back through the partition reader
(each 64 KiB chunk SHA-256-checked) in **0.44 to 0.72 s**.

**Parity.** `nxdb route-bench --store` routes with the index loaded from those files. All 40 router rows (known,
short, topical) give the **same recall and the same partitions read** as the index built from the corpus, and the
calibrated gates are identical ([raw](data/nxdb5/route-bench-4bits-from-store.json)). Only the bytes per partition
differ slightly (the JSONL document segment is 4 % larger than the plain text).

**Real reads.** `nxdb store batch` runs known-item queries through the live path: hybrid routing, verified reads of
the chosen partitions in probability / cost order, and an exact word-sequence match inside each document. Cloud
container disk (ext4 on a virtual disk that `nxdb detect` classes as `network`), page cache dropped before the cold
run:

| Run | Queries | Target document found | Path | Partitions read | KB read | p50 ms | p95 ms |
|---|---|---|---|---|---|---|---|
| exact, 10 words, cold cache | 2,000 | 99.8 % | sketch 2,000 | 1.78 | 222 | 2.8 | 12.3 |
| exact, 10 words, warm | 2,000 | 99.8 % | sketch 2,000 | 1.78 | 222 | 2.7 | 11.7 |
| short, 4 words, warm | 2,000 | 86.95 % | sketch 1,801 / topics 199 | 7.8 | 1,027 | 5.0 | 68.0 |
| exact, sketches dropped (RAM cap 0), topics read | 200 | 94.5 % | topics 200 | 185.7 | 26,363 | 391.2 | 445.9 |

Store open took 0.44 to 0.69 s in these runs. A first run of the same batches before the `sketch+topics` fallback
was added gave the same found rates and reads (p50 2.4 to 2.5 ms exact, 336 ms with sketches dropped); timings on
this shared cloud disk vary by about 15 % between runs.

Raw: [cold](data/nxdb5/live-known-cold.json), [warm](data/nxdb5/live-known-warm.json),
[short](data/nxdb5/live-known-short.json), [cap 0](data/nxdb5/live-known-cap0-topics.json).

* The 4 exact misses are not routing misses: each phrase is boilerplate found in more documents than the 64 matches
  a batch query collects (for example "artistic gymnast, representing his nation at international competitions. He
  competed" is in 221 documents), so the target was not among the first 64 listed.
* Short queries: 199 of 2,000 took the topic path (more than 64 partitions passed the sketch, or none did), and the
  batch does not read topic-path partitions by default (that is the composer's job, NXDB-6); 62 more are the same
  64-match limit. The router's own recall on these queries is 97.4 % (table above).
* Sketches are worth **about 140x** in real time here: p50 2.7 ms vs 391 ms per exact lookup when the RAM cap drops
  them and the router has to read the top-20 topics.
* When every word pair of a query is in some partition but no document holds the phrase (for example "rivers of
  colorado"), the store reads those partitions, finds nothing, and falls back to the topic router (`sketch+topics`).

## Limitations

* Read times are modelled from typical device figures, one positioning per partition, no page cache, no batching
  (NXDB-4). Ratios between routers are robust to the figures; absolute milliseconds are not.
* One corpus (encyclopaedia abstracts, English) and a word-level naive Bayes router. An embedding router (the
  plan's "eyes" of Layer 3) and non-text partitions (vectors, weights) were not tested.
* Known-item queries are verbatim spans, the best case for sketches. Paraphrases go to the topic router, whose
  recall (76 % top-1, 96 % top-20) is the honest limit for new wording on this data.
* Sketch RAM grows with distinct word pairs: about 12 % of the text size at 4 bits. At 1 TB of text that is ~120 GB,
  so large stores need NXDB-5b's spill-to-NVMe or a shared word-pair index.
* Single run per setting. Recall and partition counts are deterministic (fixed seeds); router CPU times vary by about
  10 % between runs.

## Reproduce

```sh
# 1. download the three CSV files of the pinned revision into a new, empty folder
REV=4d0aa96069f24063697e4df63b95be78d3f7fb7d
mkdir -p ~/rb-data/raw && cd ~/rb-data/raw
for f in DBPEDIA_train.csv DBPEDIA_val.csv DBPEDIA_test.csv; do
  curl -fL -o "$f" "https://huggingface.co/datasets/DeveloperOats/DBPedia_Classes/resolve/$REV/$f"
done
sha256sum *.csv   # compare with docs/research/data/nxdb5/dataset-meta.json "inputs"
# 2. build the store and queries (outputs must match "outputs" in the same file)
cd <nexus-database checkout>
python3 -I scripts/bench/prepare_dbpedia.py --raw ~/rb-data/raw --out ~/rb-data/s200
# 3. run the benchmark (about 1 minute)
cargo build --release
target/release/nxdb route-bench --dir ~/rb-data/s200 --sketch-bits 4 > route-bench-4bits.json
```

Re-running step 2 on 2026-12-12 gave byte-identical outputs (same `meta.json`).
