# NXDB-38h: edit word counts looked up per query word, not replayed at open

Plan row NXDB-38h ([plan](../roadmap/NXDB-ARCHITECTURE-PLAN.md)). Raw numbers (numbers only, no text):
[data/nxdb38h/compose.json](data/nxdb38h/compose.json) (one-shot compose, two interleaved runs per store),
[fixed-vocab.json](data/nxdb38h/fixed-vocab.json) (answers with a fixed vocabulary size),
[profile.json](data/nxdb38h/profile.json) (open stages before and after),
[scale2000.json](data/nxdb38h/scale2000.json) and [scale2000-first-build.json](data/nxdb38h/scale2000-first-build.json)
(remember over 2,000 pages), [scale400.json](data/nxdb38h/scale400.json) and
[scale400-38g.json](data/nxdb38h/scale400-38g.json) (400 pages, this build and 38g back to back),
[bench-a.json](data/nxdb38h/bench-a.json) and [bench-b.json](data/nxdb38h/bench-b.json) (two NXDB-38 bench runs).
Benches: [scripts/bench/nxdb38b_scale.py](../../scripts/bench/nxdb38b_scale.py),
[scripts/bench/nxdb38_bench.py](../../scripts/bench/nxdb38_bench.py),
[scripts/bench/nxdb34_score.py](../../scripts/bench/nxdb34_score.py). Formats:
[files/nxdb-store-edits.md](../files/nxdb-store-edits.md).

## The gap

NXDB-38g kept the remember (a write) under catdb at 2,000 learned pages. The read side had not been measured on a
learned store. It was the weak spot. After 2,000 remembered pages (2,000 words each, on the 241k DBpedia store),
a one-shot `nxdb compose` took **125 ms p50**. catdb's `context` took **43 ms**. On the fresh store NXDB was ahead
(34 vs 43 ms).

A probe build split the 128 ms (ms):

| Stage | ms |
|---|---|
| applying the edits: 70,892 word count changes replayed into the router's word table overlay | 63 |
| of which looking each word up in the router table first | 41 |
| opening the 286 edited partitions and reading their sketches | 11 |
| reading and checking the router file (read + SHA-256 about 7.5, validating the word table about 7) | 16.5 |

`store compact` (1.0 s) brought the same store to 38.4 ms (catdb 47.7). So the gap was the edits in force, almost
all of it the word count replay, which grew with every page learned. A query reads perhaps 10 words. The open
replayed 70,892 of them.

## What was built

* **Word-major edit word tables** (`crates/nxdb/src/edit_table.rs`, format `nxdb-ewt-v1`). Before, the word count
  changes were stored topic-major. Now each table is stored by word: a topic list, then a block index and word
  entries in the router's own v2 word table format (`words.rs`). An entry's "leaf" is a position in the table's
  topic list and its count is zigzag(change). The `edits.nxdbp` checkpoint is now `nxdb-edits-v3`, with segment
  `router/edit-table`. Each journal record holds one table, and its head says so (`word_table: true`).
* **Lookup per query word.** A full open no longer touches the router's word table for edits. It decodes and
  validates each table (the checkpoint's and one per journal record) and adds their per-topic totals to the class
  totals. `Index::current(word)` returns the router table's postings plus the word's changes from every table,
  summed per topic. Edits made in the same process still use the overlay.
* **Fixed vocabulary size between compactions.** Naive Bayes smoothing uses V, the vocabulary size. Before, V was
  recounted live: a word an edit added, or whose count fell to zero, changed V at once. Knowing V exactly meant
  looking up every edited word at open, which is the cost this row removes. V is now the router table's word count
  until `store compact` recounts it. The effect was measured before building it (below).
* **Parallel open.** On a full open, the edited partitions (when there are 32 or more) are opened on up to 4
  threads. Edit word tables are decoded on up to 4 threads too. An edit-only open (teach, remember) is unchanged.
* **Older stores keep working.** v1 and v2 checkpoints and 38e to 38g journal records are converted to tables in
  memory. The first edit by this version folds them to a v3 checkpoint. A store rewritten as v2, with a mix of old
  and new journal records, opens with identical postings, totals and answers (test).
* **Cheaper writes.** A table is built without a per-word allocation (`WordTableBuilder`). A single-topic edit,
  the common case, takes a fast path.

## Results

Cloud box, 4 cores, files in the OS page cache. Timings move between container restarts, so compare within a run.
The scale and NXDB-38 bench runs used the build just before the first-edit fold rule (below). That rule only acts
on edits written by an older nxdb, and these runs start from stores without edits.

**One-shot compose, 100 plain questions, interleaved per question (p50 / mean ms):**

| Store | 38g build | 38h build | catdb |
|---|---|---|---|
| 2,000 learned pages, run 1 | 123.1 / 133.7 | **45.5 / 55.5** | 42.9 / 62.5 |
| 2,000 learned pages, run 2 | 125.3 / 135.2 | **45.5 / 56.2** | 42.7 / 61.3 |
| same pages, files written by 38g (run 2) | | 65.9 / 74.8 | |
| 2,000 learned pages, run 3 | | 44.9 / 54.7 | 42.6 / 60.9 |
| same pages, files written by 38g (run 3) | | 65.3 / 76.3 | |
| the 38g files after one 38h edit folded them (run 3) | | **41.2 / 50.4** | |
| fresh store, run 1 | 34.7 | 32.9 / 43.6 | 42.5 / 62.3 |
| fresh store, run 2 | 34.2 / 45.8 | 33.2 / 43.2 | 43.4 / 62.8 |

Learned-store compose is 2.7x faster. NXDB's mean is now below catdb's (55 to 56 vs 61 to 62 ms), but catdb's p50
is still 2.3 to 2.8 ms lower. A store written by 38g is slower (65 ms), because its topic-major blobs are
converted at every open. So the first edit by this version folds them to v3, a one-time cost (that teach took 60
ms). After that fold, the same pages compose in **41.2 ms p50, under catdb's 42.6**, because the store then holds
one table and no journal. The 38h-written store carries a 539 KB journal of 52 records just before its next fold.
Decoding those tables costs about 3.6 ms, which is a lever for row NXDB-38j.

**What a fixed vocabulary size changes** (2,000-page store; `exact` = V recounted live, the 38g rule, eager
scratch build; `fixed` = V fixed, eager scratch build; `lazy` = this code):

| Question set | exact | fixed | lazy | contexts identical, exact vs fixed | fixed vs lazy |
|---|---|---|---|---|---|
| known items (target found), 2,000 | 1,982 | 1,982 | 1,982 | 2,000 | 2,000 |
| topical (topic hit), 2,000 | 1,758 (87.9 %) | 1,773 (88.65 %) | 1,773 | 1,866 | 2,000 |
| plain questions (target found), 1,000 | 976 | 976 | 976 | 998 | 1,000 |

Topical leaf precision went from 72.1 to 72.6 %. Fixing V lost no answer here, and the lazy code gives exactly the
contexts of the eager fixed-V build. One run on one store: this says the change does no harm here. It does not
prove that a fixed V is better in general.

**Remember (a write), p50 ms per block:**

| Pages remembered | 250 | 500 | 1,000 | 1,500 | 2,000 |
|---|---|---|---|---|---|
| NXDB-38h | 10.7 | 12.6 | 13.5 | 14.7 | 15.4 |
| catdb (same run) | 21.4 | 25.7 | 26.7 | 26.9 | 27.4 |
| NXDB-38g ([its run](data/nxdb38g/scale2000.json)) | 10.4 | 12.0 | 12.9 | 14.3 | 14.7 |

400 pages, the two builds back to back (blocks of 50): 38h 9.5 -> 11.9 ms, 38g 9.3 -> 11.7, catdb 16.1 -> 26.1.
A remember costs 0.2 to 0.7 ms more than in 38g: a word-major record is larger (word index, plus a topic count and
topic position per word). It is still 11 to 12 ms under catdb at 2,000 pages. At 2,000 pages the edits files hold
1.33 MB: a 789 KB checkpoint (head 159 KB, table 609 KB) plus a 539 KB journal just before a fold. The same changes
topic-major took 474 KB, so word-major costs about 28 % more bytes for the counts.

**NXDB-38 bench (two runs, p50, NXDB vs catdb):** remember 10.9 / 10.8 vs 12.5 / 12.5 ms; lookup 2.7 vs
3.8 / 3.9 ms; research question 37.1 / 36.6 vs 50.5 / 50.2 ms; research phrase 31.0 / 30.4 vs 34.3 / 34.0 ms;
answers on learned pages 60/60 vs 8/60; document question 38.6 / 38.2 vs 50.9 / 50.7 ms (40/40 both); import
docx 0.082 / 0.059 vs 1.01 / 0.86 s, pdf 0.24 / 0.20 vs 1.47 / 0.76 s; re-import 3-4 vs 34-179 ms; RSS 12.3 MiB
both. Unchanged from 38g.

**Open stages after (2,000-page store, ms, one thread, before the threads were added):** router 16.2, edits head
and journal 1.9, edit tables 4.2 (checkpoint read 1.0, decode 0.7, 52 journal records 2.3), edited partitions 4.4
(open only) plus 7.5 (sketches). On 4 threads the partitions take about 3.

## What did not reach the row's target, and what is next

* **Target: a learned store's one-shot compose within 2 ms of a fresh one.** Not met: 45.5 vs 33 ms (41.2 right
  after a fold). The rest is the edits head (1.9 ms), the edit tables (about 4 ms; journal records are most of it,
  so a store that is mostly read could fold sooner) and the 286 edited partitions (about 3 ms on 4 threads).
  The edit-only open already skips those partitions, and a full open could too. Row **NXDB-38j**, which also takes
  over 38h's remember items: binary edits head, the teach's growth, research journal replay.
* **Target: remember within 1 ms from 50 to 2,000 pages.** Not met. It grows 4.7 ms from 250 to 2,000 pages
  (38g: 4.3), while catdb grows 6 ms. Row NXDB-38j.
* **Biggest lever left: the router file** (16 ms of every one-shot open, fresh or learned). That is about 7.5 ms
  of chunk SHA-256 and about 7 ms validating a word table that has 60,000+ entries, when a query reads a few blocks.
  With V fixed, the word count and per-topic totals can be stored in the router. Blocks can then be checked when
  they are read. Row **NXDB-38i** targets compose at least 10 ms faster on every store. That would put NXDB clearly
  under catdb on learned stores too.

## Checks

* `cargo test --release -p nxdb`: 134 unit + 2 process tests pass. `cargo clippy --release -p nxdb --all-targets
  -- -D warnings` is clean. New tests:
  * `edit_table::tests::round_trip_lookups_totals_and_canonical_bytes`
  * `edit_table::tests::hostile_blobs_are_refused_and_never_panic`: every cut is refused, a changed byte at each
    position never panics, wrong magic, topics out of order and a topic that is not allowed are refused, a change
    too large for 32 bits is refused at write.
  * `router::tests::edit_word_tables_are_added_per_lookup_and_bad_ones_refused`: postings equal the eager overlay.
    Unknown topics and negative class totals are refused with nothing changed. A negative word count is clamped,
    counted, and compaction refuses it.
  * `store::edit::tests::older_edit_formats_open_the_same_and_fold_to_v3`: a v2 checkpoint with old and new
    journal records opens the same, and one teach leaves a v3 checkpoint and no journal.
* Changed tests:
  * `scores_match_the_v1_model` checks an edited index with the base V and a compacted index with the full V.
  * `forget_base_new_topic_sliced_overrides_and_compact` compares a compacted store with the edited one at the
    compacted V.
* The data files hold numbers only (no page or DBpedia text). `gitleaks detect --no-git` on them found no leaks.

## Reproduce

```sh
# remember over 2,000 pages, both databases (copies of the store and catdb file are made under --work)
python3 -I scripts/bench/nxdb38b_scale.py --nxdb target/release/nxdb --catdb ../nexus-engine/target/release/nexus-catdb \
  --nxdb-store ~/stores/dbpedia --catdb-file ~/stores/full.catdb --work /tmp/nx38h-scale --pages 2000 --block 250 \
  > scale2000.json
# then time one-shot `nxdb compose /tmp/nx38h-scale/nx "<question>" --render` against
# `nexus-catdb --db /tmp/nx38h-scale/cat.catdb context "<question>"`, one process each, alternating per question
# NXDB-38 bench
python3 -I scripts/bench/nxdb38_bench.py --nxdb target/release/nxdb --catdb ../nexus-engine/target/release/nexus-catdb \
  --docconv "$PWD/../nexus-engine/target/release/nexus-docconv" --nxdb-store /tmp/nx-copy \
  --catdb-file /tmp/cat-copy.catdb --work /tmp/nx38-work > bench.json
# answers: nxdb compose-batch on the learned store, then
python3 -I scripts/bench/nxdb34_score.py --eval-known ~/rb-data/s200/queries-known-eval.jsonl \
  --eval-topical ~/rb-data/s200/queries-topical-eval.jsonl --run h-known:nxdb:known:known.jsonl \
  --run h-topical:nxdb:topical:topical.jsonl
```

The store is the v2 bench store built from DBpedia abstracts (CC BY-SA). No document text is kept in this
repository.
