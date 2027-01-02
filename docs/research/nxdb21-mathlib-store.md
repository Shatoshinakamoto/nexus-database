# NXDB-21: a real large store from Mathlib, and how it answers

Measured 2027-01-02 in the cloud (4 CPU, 15 GB RAM), `nxdb` release build of main `3193ea9`, Mathlib `23ccdf81` (Apache-2.0,
https://github.com/leanprover-community/mathlib4). Scripts: [commands/nxdb21-mathlib.md](../commands/nxdb21-mathlib.md).
Raw results: [data/nxdb21/](data/nxdb21/).

## What was built

Every `theorem` and `lemma` statement of Mathlib, with its doc comment and without its proof, is one document. 8,812 files gave
188,997 statements; 1,000 were held out as topical questions and the other 187,997 were stored. The category of a document is
its folder path (`Mathlib/<second level>/<file or folder>`): 1,216 categories in 1,879 partitions of at most 200 documents.

| | NXDB store | SQLite FTS5 (same documents) |
|---|---|---|
| Build time | 3.1 s (peak 313 MiB) | 3.6 s |
| Size on disk | 90.3 MB (corpus file 50.8 MB) | 46.5 MB |

`nxdb store batch` on the 1,000 known-item questions: 0.948 found, 4.3 partitions and 138 KB read per question, sketches
3.3 MB in RAM, p50 1.3 ms in process.

## Retrieval, 1,000 known-item and 1,000 topical questions

Known item: ten consecutive words of a stored statement; the question is answered when that statement is among the answers.
Topical: a whole statement that is not stored; the question is answered when an answer comes from the statement's category.
The intervals are 95 % Wilson intervals.

| | NXDB `store query` | NXDB `compose` (what a chat gets, 1,024-token budget) | FTS5 |
|---|---|---|---|
| Known item, first answer | 0.828 (0.803 to 0.850) | 0.809 (0.784 to 0.832) | 0.571 (0.540 to 0.601) |
| Known item, in first 10 | 0.942 | 0.943 | 0.877 |
| Topical, first answer in the category | 0.193 | 0.785 (0.759 to 0.809) | 0.884 (0.863 to 0.902) |
| Topical, in first 10 | 0.194 | 0.868 | 0.978 |
| Latency p50 / p95 | 43 / 69 ms (one program start per question) | 5.1 / 13.5 ms (the program's own `compose_ms`) | 176 / 355 ms (in process, 64-word OR query) |

The three latency figures are not the same kind of time and are not a race.

## What it says

- Known item: NXDB finds the exact statement first far more often than full-text search (0.81 to 0.83 against 0.57), because
  it matches the phrase, and the two are equal in the first ten (0.94 against 0.88, a difference the intervals separate).
- Topical: NXDB does **not** beat full-text search here. The context a chat gets puts a statement of the right category first
  78.5 % of the time against 88.4 %, and has one in the first ten 86.8 % against 97.8 %. The plain `store query` is a phrase
  search, not a topical one, and should not be used for topical questions (0.19).
- Size: the store is about twice the size of the FTS5 index (it keeps a sketch per partition and per-document hashes).
- So this row is met as a real store at scale with a query benchmark, and the result is mixed: the phrase side wins, the
  topical side loses to a standard index. It is not a reason to change the router; a topical gain would need a measured idea.

## Limits of this measurement

- One corpus, one seed (21), one machine; the category is a folder name, which is a coarse label (several categories of the
  same area would also be right answers for a human reader).
- The FTS5 run uses its default tokenizer and an OR of up to 64 words ranked by `bm25`; a tuned index could differ.
- Statements were cut from doc comments and source lines by a line parser, not by Lean; a few statements are partial.
- No model reads these contexts here. Whether a model answers better with them is NXDB-8.

## Reproduce

```
git clone --depth 1 https://github.com/leanprover-community/mathlib4 M   # then note `git -C M rev-parse HEAD`
python3 -I scripts/bench/nxdb21_prepare_mathlib.py --repo M --out DATA
nxdb store build DATA/corpus.jsonl STORE
nxdb store batch STORE DATA/queries-known.jsonl
python3 -I scripts/bench/nxdb21_score.py --data DATA --store STORE --nxdb nxdb --fts NEW_FILE.db
```
