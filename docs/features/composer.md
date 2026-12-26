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
  X -->|no| SP
  R -->|no| SP{rarest run of the question's words<br/>found as written? NXDB-38c}
  SP -->|no| T[read top topics, per-leaf partitions per topic, up to --partitions]
  SP -->|yes| K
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
* **Runs (NXDB-38c)**: when no document holds the whole question, the composer looks for the question's rarest run
  of words as written (`router::Index::spans`). Take "Who is Edwin Towler?": the whole question is in no document,
  but the run "edwin towler" is.
  * A run's partitions pass the sketch for each of its word pairs, and their topic holds each of its words.
  * Runs are weighed by word rarity across topics, and question words ("what", "tell", "about", ...) weigh nothing.
  * A run must carry at least 70 % of the question's weight, so a rare name inside a long passage does not take
    over.
  * Runs are tried rarest first, within `--span-reads` (32) partition reads. The documents holding the first run
    found rank first (`path` = `span`), and no topic partitions are read.
  * Measured on 1,000 plain DBpedia questions: 97.6 % of targets found (10.2 % before, catdb 41.2 %). Known and
    topical results are not lower ([research/nxdb38c-plain-questions.md](../research/nxdb38c-plain-questions.md)).
* **Rank**: documents with the exact phrase first, then BM25 (k1 = 1.2, b = 0.75) on the question's content words
  (stop words removed), with document frequencies from the documents read. `--scoring read-order` keeps file order
  (the plain store read, for comparison).
* **Compress** (the `compress` slot): the first sentence and every sentence sharing a content word with the question,
  in order. ` ... ` stands exactly where text was left out, also at the start and at the end; neighbouring sentences are
  joined with a space (since 2026-12-22; before, every joint had the mark and a cut end had none). A model-based
  compressor (LLMLingua-class, NTI) can replace it later.
* **Budget**: chunks are added best first while they fit (estimate: characters / 4); at most `--chunks` chunks; only
  the top 4 x `--chunks` ranked documents are considered.
  * NXDB-38d: a document that holds the question (or the run found) as written but does not fit, such as a long
    research page, is cut to its best sentences (`compose::trim`) instead of dropped.
  * A sentence scores the BM25 weights of its question words, plus a bonus for holding the question or run and for
    being first. The best sentences are kept, in document order, within half of the budget.
  * Other long documents are still dropped, because cutting them too cost topical hits.
  * Research pages: 60 / 60 answers in the context, against 0 / 60 before and catdb's 8 / 60
    ([research/nxdb38d-long-documents.md](../research/nxdb38d-long-documents.md)).
* **Provenance**: each chunk carries `source` (`nxdb:<shard>#<doc id>`), the partition's Merkle root, its score,
  whether it matched exactly and whether it was compressed.
* `--render` prints a prompt-ready block: a header saying the context is data, then `[n] source` and the text.

### Chat answers (NXDB-39)

`nxdb compose STORE - --chat` is the interface a chat runtime uses (nexus-engine `nexus_nxdb`, see its
`docs/features/nxdb-chat-context.md`):

* `-` reads the question from stdin (UTF-8, at most 64 KiB, else a usage error, exit 2), so a prompt never shows in
  the process list.
* `--chat` prints one JSON object, format `nxdb-chat-context-v1`: `render` (the `--render` block, empty when nothing
  matched), `sources` (`{n, source, partition_root, cite?, at}`, numbered as the block's `[n]` markers; `at` is the byte
  range of the source's passage in `render`, so a runtime whose content gate refuses the whole block can leave out
  single passages), `path`,
  `tokens`, `partitions_read`, `partitions_unreadable`, `compose_ms`. `--chat` with `--render` is refused.
* The runtime runs it once per chat turn in a read-only jail (no network, no file change, no write opens) and checks
  every field before it adds the block as reference data.

### Chat messages: the asking sentence (NXDB-39)

A chat message is more than its question: lettered options, an instruction, small talk. Their words carry rarity
too, so no run of the whole message reaches the 70 % share and the run search used to give up (the asked-about
document was in the context for 5.8 % of 1,000 questions with options and 4.8 % in small talk, against 97.6 % bare).
Now, when the whole message finds nothing:

* The message is split into sentences and lines (`segments`: line breaks, and `?`, `!`, `.`, `:`, `;` followed by
  white space; at most 8).
* Asking sentences (ending with `?`, or holding who / what / which / when / where / why / how / tell / describe /
  explain / summarize / summary / overview / define / know / give / show / list) are searched first, each with the
  70 % rule inside it, rarest run first, within the reads left of `--span-reads`. Other sentences only when no asking
  run was found; a message without an asking run (a pasted passage) is not searched at all.
* A run found this way gives path `span+topics`: its documents rank first, and the topic path still reads its own
  `--partitions` (the rest of the message may be about something else).
* Word-pair sketch passes are made once per compose and reused (`router::PairPasses`).

Result: 97.2 % with options, 97.1 % in small talk; bare and known questions give identical contexts; topical hits
88.65 -> 89.15 %; one chat turn's compose 46 -> 54-56 ms p50 ([research](../research/nxdb39-chat-hook.md)).

Code: `crates/nxdb/src/compose.rs`, `Store::read_docs` in `store.rs`, `router::select_hybrid` (one sketch pass for selection and path), CLI in `bin/nxdb.rs`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Indirect prompt injection from stored text (closing a chat template, fake system turns) | `render` labels the block as data and breaks up `<|`, `|>`, `<think>`, `</think>`, `[INST]`, `[/INST]`, `<s>`, `</s>`; control characters replaced. The runtime must still encode retrieved text as plain text | OWASP LLM01, CWE-74, CWE-150 |
| Tampered partitions | text comes only through the chunk-verified reader; provenance carries the partition root for re-verification | NIST SI-7, CWE-345 |
| Huge questions or settings | question <= 64 KiB, no NUL (on stdin too: `-` reads at most 64 KiB of UTF-8, NXDB-39); budget 64..32,768, partitions 1..256, chunks 1..256, per-leaf 1..64, k and max-sketch 1..1,000, span-reads 0..64 | CWE-20, CWE-400 |
| Cutting long documents (NXDB-38d) | at most 4,096 sentences of one document are scored; the cut uses at most half of the budget | CWE-400 |
| Sentence search cost (NXDB-39) | at most 8 sentences; it shares the `--span-reads` reads with the whole-message search; word-pair passes made once; only when the whole message found nothing and an asking sentence has a run | CWE-400 |
| Run search cost (NXDB-38c) | only the first 32 tokens are scanned (at most 31 sketch passes); at most 16 runs tried and `--span-reads` partitions read; nothing is computed when the question's words cannot reach the least weight | CWE-400 |
| Unbounded ranking work | only the top 4 x chunks ranked documents are considered for the budget | CWE-400 |
| Hash misuse | SHA-256 for exact duplicates; FNV-1a for near-duplicate statistics only, never for a security decision | NIST SC-13 |

Read-only: the composer writes nothing into the store. With `--count-uses` it writes one small file of use counts for the
[tiers](tiers.md#which-readers-count) (`tiers-uses.json`).

## 4. How to use it

```sh
# basic: JSON with chunks and costs
nxdb compose STORE_DIR "Which river flows through the Rio Grande Valley?"
# the chat-hook answer: question on stdin, JSON with the block and numbered sources (NXDB-39)
printf %s "Who is Edwin Towler?" | nxdb compose STORE_DIR - --chat --budget 1024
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
| `path` is `span` but the answer is missing | the run was found but names something else, or the answer shares no word with the question (a cut keeps sentences that share question words). Quote the name as written, or raise `--budget` |
| `dropped_budget` > 0 | a document did not fit what was left: exact documents are cut to fit (NXDB-38d), others dropped. Raise `--budget`, or keep compression on |
| a plain question still takes `topics` | no run of its words is stored as written (spelling, word order), or every run has more than `--max-sketch` partitions; try `--span-reads 64` or the name alone |

## 8. Test evidence

* NXDB-38d (2026-12-12): unit tests `compose::tests::trim_keeps_the_answering_sentences_in_order_within_the_cap` and
  `compose::tests::a_long_exact_document_is_cut_to_its_answer_instead_of_dropped`; 116 crate unit tests pass.
  Measured: [research/nxdb38d-long-documents.md](../research/nxdb38d-long-documents.md).
* NXDB-38c (2026-12-12): unit tests `compose::tests::plain_questions_find_the_named_document_by_a_rare_run`
  (span path, off switch, sketch path unchanged, old settings get the default) and
  `router::tests::spans_find_the_rare_run_of_a_plain_question`; 114 crate unit tests pass. Measured:
  [research/nxdb38c-plain-questions.md](../research/nxdb38c-plain-questions.md).

* Unit tests in `compose.rs` (6): sentence split and extraction, content terms, neutralising markers, near
  duplicates, settings ranges, and an end-to-end store test (exact path, duplicate dropped with dedupe and kept
  without, provenance root equals the partition root, compression, safe rendering, bad input). 2026-12-12: 75/75
  crate unit tests.
* Benchmark: [research/nxdb6-composer.md](../research/nxdb6-composer.md).
