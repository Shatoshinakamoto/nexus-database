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

Every configuration reads at most 8 partitions unless named otherwise; "spread" = at most one partition per topic.

## Results

| Configuration | Budget | Topical hit | Leaf precision | Known-item hit | KB read (topical) | Mean ms (topical) |
|---|---|---|---|---|---|---|
| Plain store read (read order, full documents) | 256 | 78.0 % | 76.2 % | 81.5 % | 527 | 20 |
| BM25, full documents | 256 | 84.0 % | 69.1 % | 81.5 % | 527 | 27 |
| Read order, compressed | 256 | 78.5 % | 77.1 % | 93.5 % | 527 | 20 |
| **BM25, compressed (default)** | 256 | **87.0 %** | 70.6 % | **93.5 %** | 527 | 27 |
| BM25, compressed, no spread (8 per topic) | 256 | 78.0 % | 77.9 % | 95.0 % | 1,044 | 54 |
| BM25, compressed, dedupe | 256 | 87.0 % | 70.6 % | 93.5 % | 527 | 32 |
| Plain store read | 1,024 | 79.0 % | 77.3 % | 97.5 % | 527 | 20 |
| BM25, full documents | 1,024 | 88.5 % | 71.3 % | 97.5 % | 527 | 26 |
| **BM25, compressed (default)** | 1,024 | **90.0 %** | 70.1 % | 97.5 % | 527 | 27 |
| BM25, compressed, no spread | 1,024 | 79.0 % | 78.1 % | 99.0 % | 1,044 | 53 |
| BM25, compressed, dedupe | 1,024 | 90.0 % | 70.1 % | 97.5 % | 527 | 31 |

Partitions read (BM25, compressed, spread, budget 1,024):

| Partitions | Topical hit | Known-item hit | KB read (topical) | Mean ms |
|---|---|---|---|---|
| 1 | 78.0 % | 88.5 % | 66 | 5 |
| 4 | 88.0 % | 96.0 % | 264 | 14 |
| 8 (default) | 90.0 % | 97.5 % | 527 | 27 |
| 16 | 91.5 % | 97.5 % | 1,073 | 54 |

## What this shows

* **Ranking + spread**: BM25 over a spread read finds the question's topic 87-90 % of the time against 78-79 % for
  the plain store read, with the same bytes. Spreading reads one partition from each of the router's top topics
  instead of eight from the first: +9-11 points at half the bytes. Kept (default).
* **Compression** matters when the budget is tight: at 256 tokens the known-item document fits 93.5 % of the time
  instead of 81.5 %; at 1,024 tokens it changes nothing for known items and adds 1.5 points topical. Kept (default).
* **Leaf precision** falls from about 77 % to 70 % with BM25: it fills the budget with relevant documents from
  neighbouring topics. For a generator that is context, not noise, but a task that needs one topic only should set
  `--per-leaf` higher.
* **Dedupe** gave nothing on this corpus (0.02-0.07 duplicates per question) and costs about 5 ms: **off by
  default** (owner rule: only measured gains ship on). It stays available (`dedupe: true`) for corpora that repeat
  documents (crawls, merged sources); re-measure there before turning it on.
* **Partitions**: 4 reads give most of the gain (88 % topical, 96 % known) at half the bytes of 8; 16 adds 1.5
  points for twice the bytes. Default 8; storage-starved machines should use 4.
* Known-item questions without an exact phrase match do 1.5 points better with no spread (they belong to the top
  topic); an adaptive spread for the `sketch+topics` path is a possible follow-up, not built.

## Limits

* Hit is a retrieval proxy: whether a model answers better with this context is NXDB-8 (focal vs larger model).
* Token counts are estimates (characters / 4); the runtime's tokenizer decides the real fit.
* DBpedia abstracts are short (3-5 sentences), so compression has less to cut than on long documents.
* Times include another job using most of the CPU; compare rows with each other, not with other runs.
