# Focal context composer (`nxdb compose`, NXDB-6)

## 1. Overview

A small model answers well only if its context holds the right material and little else. The composer builds that
context from a routed store for one question: it reads a few partitions, ranks their documents, keeps the sentences
that matter, fits everything into a token budget and labels every chunk with where it came from. Measured on 400
DBpedia questions: the right topic is in the context 90 % of the time (79 % for a plain store read) with the same
bytes, and at a 256-token budget the asked-for document fits 92 % of the time instead of 80 %
([results](../research/nxdb6-composer.md)).

## 2. How it works

```mermaid
flowchart LR
  Q[question] --> R{word pairs may be in<br/>1..max-sketch partitions?}
  R -->|yes| S[read them in order until sketch-stop exact documents]
  S --> X{exact phrase found?}
  X -->|no| T
  R -->|no| T[read top topics, one partition per topic, up to --partitions]
  X -->|yes| K
  T --> K[rank: exact phrase first, then BM25 on content words]
  K --> D[optional dedupe: SHA-256 exact, 3-word shingle Jaccard >= 0.8]
  D --> C[compress: first sentence + sentences sharing a content word]
  C --> B[fill the token budget, best first]
  B --> O[chunks with source nxdb:shard#doc and partition Merkle root]
```

* **Route**: the hybrid router (NXDB-5). When 1..`--max-sketch` (64) partitions may hold the question's word pairs,
  they are read in probability / cost order until `--sketch-stop` (16; 1 until NXDB-34) documents hold the exact
  phrase; then nothing else is read. Otherwise the router's top topics are read, at most `--per-leaf` (2; 1 until
  NXDB-34) partitions per topic (spread), up to `--partitions`. NXDB-34 re-measured both on 4,000 questions: stop 16
  finds 99.1 % of known items instead of 94.8 %, and 2 per topic lifts topic precision from 65 % to 72 % at the same
  hit rate ([research/nxdb34-vs-catdb.md](../research/nxdb34-vs-catdb.md)). The early stop matters for short questions such as names, which pass many sketches through
  Bloom false positives.
* **Rank**: documents with the exact phrase first, then BM25 (k1 = 1.2, b = 0.75) on the question's content words
  (stop words removed), with document frequencies from the documents read. `--scoring read-order` keeps file order
  (the plain store read, for comparison).
* **Compress** (the `compress` slot): the first sentence and every sentence sharing a content word with the question,
  in order, joined with ` ... `. A model-based compressor (LLMLingua-class, NTI) can replace it later.
* **Budget**: chunks are added best first while they fit (estimate: characters / 4); at most `--chunks` chunks; only
  the top 4 x `--chunks` ranked documents are considered.
* **Provenance**: each chunk carries `source` (`nxdb:<shard>#<doc id>`), the partition's Merkle root, its score,
  whether it matched exactly and whether it was compressed.
* `--render` prints a prompt-ready block: a header saying the context is data, then `[n] source` and the text.

Code: `crates/nxdb/src/compose.rs`, `Store::read_docs` in `store.rs`, `router::select_hybrid` (one sketch pass for selection and path), CLI in `bin/nxdb.rs`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Indirect prompt injection from stored text (closing a chat template, fake system turns) | `render` labels the block as data and breaks up `<|`, `|>`, `<think>`, `</think>`, `[INST]`, `[/INST]`, `<s>`, `</s>`; control characters replaced. The runtime must still encode retrieved text as plain text | OWASP LLM01, CWE-74, CWE-150 |
| Tampered partitions | text comes only through the chunk-verified reader; provenance carries the partition root for re-verification | NIST SI-7, CWE-345 |
| Huge questions or settings | question <= 64 KiB, no NUL; budget 64..32,768, partitions 1..256, chunks 1..256, per-leaf 1..64, k and max-sketch 1..1,000 | CWE-20, CWE-400 |
| Unbounded ranking work | only the top 4 x chunks ranked documents are considered for the budget | CWE-400 |
| Hash misuse | SHA-256 for exact duplicates; FNV-1a for near-duplicate statistics only, never for a security decision | NIST SC-13 |

Read-only: the composer writes nothing.

## 4. How to use it

```sh
# basic: JSON with chunks and costs
nxdb compose STORE_DIR "Which river flows through the Rio Grande Valley?"
# prompt-ready block, tight budget, fewer reads
nxdb compose STORE_DIR "Which river flows through the Rio Grande Valley?" --budget 256 --partitions 4 --render
# one topic only, de-duplicated
nxdb compose STORE_DIR "history of the Senate of Nevada" --per-leaf 8 --no-compress --dedupe
# benchmark the choices on a prepared dataset
nxdb compose-bench --store STORE_DIR --dir DATA_DIR --queries 200 --budget 1024
```

Every flag: [commands/nxdb.md](../commands/nxdb.md).

## 5. Dependencies

None added (serde, serde_json, sha2 already pinned).

## 6. Limitations and known risks

* Retrieval quality only; whether answers improve is NXDB-8.
* Token counts are estimates; leave headroom or let the runtime trim.
* The composer reads full documents from the files and does not use the NXDB-18 cache (the cache keeps snippets);
  many agents composing over the same partitions read them repeatedly from the OS page cache.
* BM25 document frequencies come from the documents read, not the whole store, so rare-word weighting depends on
  what was read.
* Sentence splitting is punctuation based; abbreviations ("Dr. Smith") can split a sentence.
* Neutralising template markers is defence in depth, not a guarantee: a model can still follow instructions written
  in plain words inside retrieved text. Keep tool permissions and guards independent of retrieved content.

## 7. Troubleshooting

| Message or symptom | Fix |
|---|---|
| `budget must be 64..=32768 tokens`, `sketch-stop must be 1..=64` (and similar) | use a value in the range |
| `question must be at most 64 KiB without NUL` | shorten the question |
| empty `chunks` | the budget is smaller than every candidate: raise `--budget` or keep compression on |
| `path` is `sketch+topics` | the word pairs were found but not the exact phrase; the context comes from topics |

## 8. Test evidence

* Unit tests in `compose.rs` (6): sentence split and extraction, content terms, neutralising markers, near
  duplicates, settings ranges, and an end-to-end store test (exact path, duplicate dropped with dedupe and kept
  without, provenance root equals the partition root, compression, safe rendering, bad input). 2026-12-12: 75/75
  crate unit tests.
* Benchmark: [research/nxdb6-composer.md](../research/nxdb6-composer.md).
