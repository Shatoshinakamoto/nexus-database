# NXDB-38c: plain questions about stored text

Plan row NXDB-38c ([plan](../roadmap/NXDB-ARCHITECTURE-PLAN.md)). Raw numbers (no question or document text):
[data/nxdb38c/results.json](data/nxdb38c/results.json). Question set script:
[scripts/bench/nxdb38c_plain.py](../../scripts/bench/nxdb38c_plain.py) ([command page](../commands/nxdb38c-plain.md)).

## The gap

NXDB-38 found that a question which is not a phrase of the stored text missed. It missed on its own synthetic
handbook (0 / 40, catdb 40 / 40) and on research pages (0 / 60 cited, catdb 60 / 60). The same gap shows on real
text. Take 1,000 DBpedia entities and ask "Who is Edwin Towler?", "Tell me about Fighter World." or "Can you
describe Gambling for me?": NXDB put the right document in the context for **10.2 %** of them and catdb for
**41.2 %**.

The cause was the router, in two ways:

* The sketch path (NXDB-5) needs every word pair of the question in one partition, and "who is", "is edwin" are not
  pairs of the answer.
* On the topic path, the naive-Bayes prior of a big topic outvotes the two rare name words (Laplace smoothing over
  a 500k-word vocabulary).

catdb's full-text index finds the rare words wherever they are.

## What was built

The composer and `store query` now back off to the question's **rarest run of words** (`router::Index::spans`).
This happens only when no document holds the whole question.

1. **Runs.** A run is two or more consecutive question words, or one word. A partition may hold a run if:
   * its sketch holds each of the run's word pairs, and
   * its topic's word counts hold each of the run's words.

   The word counts are exact, so this second test also removes sketch false positives from other topics. The
   first 32 tokens are scanned.
2. **Weight.** A run's weight is the sum over its distinct words of ln(live topics / topics holding the word).
   * Question words ("what", "who", "tell", "me", "about", "describe", ...: `router::QUESTION_WORDS`) weigh
     nothing.
   * Runs under 0.05 are dropped, as are runs with more than `--max-sketch` partitions.
   * `share` is the run's weight over the whole question's weight. Runs under **0.7** are dropped, so a rare name
     inside a long passage does not replace the topic path.
3. **Search.** Runs are tried by weight, then length:
   * Documents already read are checked first.
   * Then the run's unread partitions are read, in probability / cost order, until `--sketch-stop` documents hold
     the run as written or `--span-reads` (32) partitions have been read in all.
   * The first run found wins. Its documents rank first, as exact matches do (`path` = `span`, `span_words` =
     run length).
   * As on the sketch path, no topic partitions are read after that.

## Results (240,942 DBpedia documents, 2026-12-12)

Same store and questions for every row. NXDB used `compose-batch` with default settings. catdb used nexus-engine's
`nxdb34_catdb query` (k = 12, 4,500 characters, the NXDB-34 settings). Hit means the target document is in the
context. Known and topical are the NXDB-34 sets: 2,000 questions each, against NXDB before this change.

| Set | NXDB before | **NXDB now** | catdb | NXDB now: p50 / p95 ms, partitions read |
|---|---|---|---|---|
| Plain questions (1,000) | 10.2 % | **97.6 %** [96.5, 98.4] | 41.2 % [38.2, 44.3] | 3.7 / 44 ms, 3.8 (catdb 36 / 82 ms) |
| Bare names, same 1,000 entities | 91.7 % | **98.1 %** [97.1, 98.8] | 58.4 % | 9.2 / 87 ms, 12.1 (catdb 19 / 64 ms) |
| Known items, NXDB-34 (2,000) | 99.1 % | **99.1 %** (2,000 / 2,000 contexts identical) | 54.9 % | 3.2 / 15 ms, 1.7 |
| Topical, NXDB-34 (2,000) | 88.5 %, precision 72.1 % | **88.7 %**, precision 72.6 % | 73.4 %, 73.4 % | 37 / 63 ms, 7.9 |

The NXDB-38 bench was rerun on fresh copies of both stores:

| Set | NXDB answer / cited | catdb answer / cited |
|---|---|---|
| Handbook, plain question (40) | **40 / 40** (was 0 / 0) | 40 / 40 |
| Handbook, phrase (40) | 40 / 40 | 40 / 40 |
| Pages, plain question (60) | 0 / 0 (60 / 60 after NXDB-38d) | 8 / 60 |
| Pages, phrase (60) | 21 / 60 | 8 / 60 |

The pages still miss, and the router is no longer the reason. The run is found (`path` = `span`), but the page
(18 KB, about 4,500 tokens) still holds more than the 1,024-token budget after compression, because the question's
common words ("valve", "station") are in most of its sentences. The whole document is then dropped. That is row
**NXDB-38d**: cut a long document to its best sentences instead of dropping it.

## Choices measured

All on the same 1,000 plain questions and the 2,000 topical questions.

| Choice | Plain hits | Topical hits | Kept |
|---|---|---|---|
| First cut: no share rule, 8 reads, skip topics after a run | 928 | 1,484 (-285) | no: a rare name in a topical passage replaced its topic |
| Share >= 0.5, skip topics | 928 | 1,759 (-10) | no |
| **Share >= 0.7, skip topics** | 928 | **1,773 (+4)** | **yes** |
| Share >= 0.5 or 0.7, read topics too after a run | 930 | 1,774 | no: plain p50 3.3 -> 17 ms and 8.4 partitions for +2 hits |
| Span reads 8 / 16 / **32** / 64 (with a fix: a run's other partitions are read even when a document already read holds it) | 937 / 967 / **978** / 978 | | 32: same hits as 64, p95 43 ms vs 45 |
| Least run weight 0.0001 / **0.05** / 0.3 / ln 2 | 978 / **976** / 973 / 960 | | 0.05: drops "about it" in "tell me about it" (no reads), keeps names of common words ("Horizon") |
| Stop words weigh nothing too (added with NXDB-38d; in a 2-topic store "at" weighed as much as a name) | 976 | 1,773 | yes: same numbers |

## Limits

* **Cost in one-shot use.** `store query` now spends 2-10 ms more on routing when it backs off. Each word pair is
  one sliced-sketch pass, and in one-shot mode each pass reads its rows from disk. In batch or server use the rows
  are in RAM (plain p50 3.7 ms). Making one-shot writes and lookups cheaper is row NXDB-38b, and this cost can
  join it.
* **Wording.** A run must be written the same way as the stored text. "Who wrote Hamlet?" finds "Hamlet". "Towler,
  Edwin" or a misspelling does not find "Edwin Towler". catdb's word index has the same limit for phrases, but it
  ranks single rare words anywhere. Single rare words are runs here too, over their topics' partitions, within
  `--span-reads`.
* `QUESTION_WORDS` is an English list. Other languages fall back to the rarity weights, which already make most
  function words near zero.

## Reproduce

```bash
python3 -I scripts/bench/nxdb38c_plain.py --corpus ~/rb-data/s200/corpus.jsonl --out ~/p38c --n 1000 --seed 38
nxdb compose-batch STORE ~/p38c/q-plain.jsonl > plain.jsonl
nxdb compose-batch STORE ~/p38c/q-name.jsonl > name.jsonl
nxdb34_catdb query full.catdb ~/p38c/queries-plain.jsonl --k 12 --max-chars 4500 > catdb-plain.jsonl   # nexus-engine
python3 -I scripts/bench/nxdb34_score.py --eval-known ~/p38c/queries-plain.jsonl \
  --eval-topical ~/rb-data/s200/queries-topical-eval.jsonl \
  --run nxdb-plain:nxdb:known:plain.jsonl --run catdb-plain:catdb:known:catdb-plain.jsonl
# known / topical: docs/research/nxdb34-vs-catdb.md section 5; NXDB-38 bench: docs/commands/nxdb38-bench.md
```

The per-question outputs hold DBpedia text, so they are not committed.
