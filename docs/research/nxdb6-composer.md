# NXDB-6: focal context composer, first measurement (2026-12-12)

## Question

Focal execution needs the smallest context that answers (plan section 2.6 step 2). Which composer choices put the
right material into a fixed token budget, at what read cost: ranking (BM25 vs the plain store's read order),
extractive compression, spreading reads across topics, de-duplication, and how many partitions to read?

## Setup

| Item | Value |
|---|---|
| Store | DBpedia bench store: 240,942 documents, 219 topics, 1,313 partitions (scripts/bench/prepare_dbpedia.py, HF `DeveloperOats/DBPedia_Classes` rev `4d0aa960`; `nxdb store build`) |
| Questions | first 200 of `queries-topical-eval.jsonl` (a sentence from a held-out document; target = its topic leaf) and first 200 of `queries-known-eval.jsonl` (a fragment of a stored document; target = that document) |
| Budgets | 256 and 1,024 tokens (estimate: characters / 4) |
| Hit | topical: some chunk comes from the target topic; known-item: the target document is in the context |
| Leaf precision | topical: share of chunks from the target topic |
| Machine | cloud, 4 vCPU, files in the OS page cache (times are CPU, not drive), while another job used about 3.5 cores |
| Command | `nxdb compose-bench --store STORE --dir DATA --queries 200 --budget B` |
| Raw output | [data/nxdb6/compose-bench-b256.json](data/nxdb6/compose-bench-b256.json), [data/nxdb6/compose-bench-b1024.json](data/nxdb6/compose-bench-b1024.json) |

Every configuration reads at most 8 partitions on the topic path unless named otherwise; "spread" = at most one
partition per topic. The short-question table uses the 200 NXDB-8 entity names (`scripts/bench/prepare_fact_eval.py`).

## Results

Defaults: BM25, compressed, one partition per topic, 8 partitions on the topic path, sketch scan of up to 64
candidates that stops at the first exact-phrase document (see "Short questions" below for why).

| Configuration | Budget | Topical hit | Leaf precision | Known-item hit | KB read (topical / known) | Mean ms (topical) |
|---|---|---|---|---|---|---|
| Plain store read (read order, full documents) | 256 | 78.0 % | 76.2 % | 80.0 % | 527 / 147 | 20 |
| BM25, full documents | 256 | 84.0 % | 69.1 % | 80.0 % | 527 / 147 | 27 |
| Read order, compressed | 256 | 78.5 % | 77.1 % | 92.0 % | 527 / 147 | 20 |
| **BM25, compressed (default)** | 256 | **87.0 %** | 70.6 % | **92.0 %** | 527 / 147 | 27 |
| BM25, compressed, no spread (8 per topic) | 256 | 78.0 % | 77.9 % | 92.0 % | 1,044 / 147 | 54 |
| BM25, compressed, dedupe | 256 | 87.0 % | 70.6 % | 92.0 % | 527 / 147 | 32 |
| Plain store read | 1,024 | 79.0 % | 77.3 % | 96.0 % | 527 / 147 | 20 |
| BM25, full documents | 1,024 | 88.5 % | 71.3 % | 96.0 % | 527 / 147 | 27 |
| **BM25, compressed (default)** | 1,024 | **90.0 %** | 70.1 % | 96.0 % | 527 / 147 | 28 |
| BM25, compressed, no spread | 1,024 | 79.0 % | 78.1 % | 96.0 % | 1,044 / 147 | 53 |
| BM25, compressed, dedupe | 1,024 | 90.0 % | 70.1 % | 96.0 % | 527 / 147 | 32 |

Partitions read on the topic path (BM25, compressed, spread, budget 1,024):

| Partitions | Topical hit | KB read | Mean ms |
|---|---|---|---|
| 1 | 78.0 % | 68 | 5 |
| 4 | 88.0 % | 264 | 15 |
| 8 (default) | 90.0 % | 527 | 28 |
| 16 | 91.5 % | 1,073 | 55 |

### Short questions (found while preparing NXDB-8)

Entity names ("Edwin Towler", "Spring Creek") have one or two word pairs. With 4 sketch bits per pair, Bloom false
positives let dozens of partitions pass, so with the first setting (sketch path only when at most 8 partitions pass)
most names fell to the topic router, which cannot place a bare name: the named document was in the context for
only 95 of 200 names. Scanning up to 64 sketch candidates in probability / cost order and stopping once
`sketch_stop` documents hold the exact phrase:

| Sketch scan | Names: document in context | Names: partitions / KB | Known-item hit (256 tokens) | Known: partitions / KB |
|---|---|---|---|---|
| first setting (path at <= 8 candidates, all read) | 95 / 200 | 4.5 / 360 | 93.5 % | 1.54 / 181 |
| up to 64, stop at 1 exact document (**default**) | 143 / 200 | 2.5 / 224 | 92.0 % | 1.19 / 147 |
| up to 64, stop at 2 | 151 / 200 | 8.9 / 987 | 94.5 % | 1.46 / 186 |
| up to 64, stop at 4 | 156 / 200 | 11.3 / 1,262 | 94.5 % | 1.50 / 192 |

Stopping at the first exact document gains 48 names for fewer bytes; known-item hits move by 3 of 200 (within
noise). A first exact match can be a different entity with the same name (many rivers are called Spring Creek),
which is why more names are found with a later stop. `--sketch-stop 2` buys 8 more names for 4.4x the bytes.

## What this shows

* **Ranking + spread**: BM25 over a spread read finds the question's topic 87-90 % of the time against 78-79 % for
  the plain store read, with the same bytes. Spreading reads one partition from each of the router's top topics
  instead of eight from the first: +9-11 points at half the bytes. Kept (default).
* **Compression** matters when the budget is tight: at 256 tokens the known-item document fits 92 % of the time
  instead of 80 %; at 1,024 tokens it changes nothing for known items. Kept (default).
* **Leaf precision** falls from about 77 % to 70 % with BM25: it fills the budget with relevant documents from
  neighbouring topics. A task that needs one topic only should set `--per-leaf` higher.
* **Dedupe** gave nothing on this corpus (0.02-0.07 duplicates per question) and costs about 5 ms: **off by
  default** (owner rule: only measured gains ship on). It stays available (`--dedupe`) for corpora that repeat
  documents (crawls, merged sources); re-measure there before turning it on.
* **Partitions**: 4 reads give most of the topical gain (88 %) at half the bytes of 8; 16 adds 1.5 points for twice
  the bytes. Default 8; storage-starved machines should use 4.
* **Short questions** need the sketch scan with an early stop (table above): +48 names found, fewer bytes.

## Limits

* Hit is a retrieval proxy: whether a model answers better with this context is NXDB-8 (focal vs larger model).
* Token counts are estimates (characters / 4); the runtime's tokenizer decides the real fit.
* DBpedia abstracts are short (3-5 sentences), so compression has less to cut than on long documents.
* Times include another job using most of the CPU; compare rows with each other, not with other runs.
