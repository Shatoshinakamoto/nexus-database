# NXDB-38d: long documents are cut to their answer, not dropped

Plan row NXDB-38d ([plan](../roadmap/NXDB-ARCHITECTURE-PLAN.md)). Raw numbers:
[data/nxdb38d/results.json](data/nxdb38d/results.json). Bench: [scripts/bench/nxdb38_bench.py](../../scripts/bench/nxdb38_bench.py)
([command page](../commands/nxdb38-bench.md)) and the NXDB-38c DBpedia sets
([nxdb38c-plain-questions.md](nxdb38c-plain-questions.md)).

## The gap

A research page of about 18 KB (4,500 tokens) holds one fact, at a random paragraph. Asked about it, NXDB-38c found
the page (path `span`). The composer then compressed it to the sentences sharing a question word. The question's
common words ("valve", "station") are in most of the page's sentences, so the page still did not fit the
1,024-token budget, and a document that did not fit was dropped whole. Result: 0 / 60 for plain questions and
21 / 60 for phrases.

catdb found the pages (60 / 60 cited) but cuts each passage from its start at 4,000 characters, so the answer
was in its context only 8 / 60 times.

## What was built

`compose::trim` cuts a document to its best sentences when it does not fit what is left of the budget.

* **Which documents.** Only documents that hold the question, or the run that was found, as written (`exact`).
  These are the documents the question names.
* **Scoring.** Each sentence scores the BM25 weights of its distinct question words, plus a large bonus when it
  holds the question or run as written, plus 1 for the first sentence. Sentences scoring 0 are never kept.
* **Picking.** The best sentences are taken while they fit, then put back in document order and joined with
  ` ... `.
* **Size.** A cut document uses at most half of the whole budget, so other documents still get room. At most
  4,096 sentences of one document are considered.
* **Without compression** (`--no-compress`) the caller asked for whole documents, and a long one is still dropped.

## Results (2026-12-12, fresh copies of both 240,942-document stores)

| Set | NXDB before | **NXDB now** | catdb |
|---|---|---|---|
| Pages, plain question: answer / cited (60) | 0 / 0 | **60 / 60** | 8 / 60 |
| Pages, phrase: answer / cited (60) | 21 / 60 | **60 / 60** | 8 / 60 |
| Handbook, plain question / phrase (40 each) | 40 / 40, 40 / 40 | 40 / 40, 40 / 40 | 40 / 40, 40 / 40 |
| DBpedia plain questions (1,000) | 97.6 % | 97.6 % | 41.2 % |
| DBpedia bare names (1,000) | 98.1 % | 98.1 % | 58.4 % |
| DBpedia known items (2,000) | 99.1 % | 99.1 % | 54.9 % |
| DBpedia topical (2,000): hit, precision | 88.7 %, 72.6 % | 88.7 %, 72.6 % | 73.4 %, 73.4 % |

Contexts that changed against NXDB-38c: 20 of 2,000 known, 2 of 2,000 topical, 6 of 1,000 plain and 7 of 1,000
names. In each, an exact document that was dropped before is now in the context, cut. Hit rates did not move.

On every recall measure of the NXDB-38 bench, NXDB is now at or above catdb. catdb still wins the one-shot write
and lookup times: research remember 48 vs 13 ms, lookup 7.7 vs 4.0 ms, re-import 0.24 vs 0.035 s. That is row
NXDB-38b. A one-shot `compose` of a page question also takes 64 ms against catdb's 51 ms.

## Choices measured

| Rule | Topical hits (2,000) | Kept |
|---|---|---|
| Cut every long document, at most half the budget | 1,767 (-6) | no |
| Cut every long document, at most a quarter | 1,769 (-4) | no |
| **Cut only documents holding the question or run, at most half** | **1,773 (same)** | **yes** |

Cutting every long document gives the same pages result. On topical questions, though, a cut off-topic document
takes room that a short on-topic one would have used.

NXDB-38c's run weight also changed: stop words now weigh nothing, as question words already did. In a store with
few topics, "at" or "of" weighed as much as a name and pushed a run under the 70 % share. The unit test
`a_long_exact_document_is_cut_to_its_answer_instead_of_dropped` found this. All DBpedia numbers are unchanged
by it.

## Limits

* Sentence splitting is punctuation based. A page without sentence punctuation (a table dump) is one sentence, and
  if that sentence does not fit, the page is still dropped.
* The cut keeps sentences that share question words. An answer that shares no word with the question and is not
  next to the run is not found this way.

## Note of 2026-12-22

The marks changed: ` ... ` now stands only where text was left out, also at the start and at the end of a cut document, and
8 characters of the budget are kept for the last two. The numbers above were measured before; the sentences that are chosen
are the same, except in a document whose choice filled the budget to the last characters.

## Reproduce

```bash
cp -r STORE /tmp/nx-copy && cp full.catdb /tmp/cat-copy.catdb
python3 -I scripts/bench/nxdb38_bench.py --nxdb target/release/nxdb --catdb ../nexus-engine/target/release/nexus-catdb \
  --docconv "$PWD/../nexus-engine/target/release/nexus-docconv" --nxdb-store /tmp/nx-copy \
  --catdb-file /tmp/cat-copy.catdb --work /tmp/nx38-work > bench.json
# DBpedia sets: docs/research/nxdb38c-plain-questions.md "Reproduce"
```
