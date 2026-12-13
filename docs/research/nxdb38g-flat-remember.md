# NXDB-38g: a remember that stays under catdb at 2,000 learned pages

Plan row NXDB-38g ([plan](../roadmap/NXDB-ARCHITECTURE-PLAN.md)). Raw numbers (numbers only, no text):
[data/nxdb38g/scale2000-before.json](data/nxdb38g/scale2000-before.json) (2,000 pages at fd1fd5e, NXDB-38e),
[scale2000.json](data/nxdb38g/scale2000.json) and [scale400.json](data/nxdb38g/scale400.json) (this build),
[bench-a.json](data/nxdb38g/bench-a.json) and [bench-b.json](data/nxdb38g/bench-b.json) (two NXDB-38 bench runs,
both databases in each) and [profile.json](data/nxdb38g/profile.json) (remember phases before and after). Benches:
[scripts/bench/nxdb38b_scale.py](../../scripts/bench/nxdb38b_scale.py) ([command page](../commands/nxdb38b-scale.md))
and [scripts/bench/nxdb38_bench.py](../../scripts/bench/nxdb38_bench.py) ([command page](../commands/nxdb38-bench.md)).
Formats: [files/nxdb-research-cache.md](../files/nxdb-research-cache.md),
[files/nxdb-store-edits.md](../files/nxdb-store-edits.md).

## The gap

NXDB-38e left NXDB ahead of catdb on every NXDB-38 bench measure at 400 learned pages. A longer run (2,000 pages of
2,000 words, one remember each, same 241k DBpedia store and catdb file) showed catdb pulling ahead again: catdb
stays near 27 ms, NXDB grew about 1.5 ms per 100 pages, and they crossed near 1,200 pages.

| Pages remembered | 250 | 500 | 1,000 | 1,500 | 2,000 |
|---|---|---|---|---|---|
| NXDB-38e remember p50 (ms) | 12.1 | 14.9 | 24.4 | 31.5 | 38.4 |
| catdb (ms) | 20.7 | 24.1 | 26.6 | 27.2 | 27.1 |

A probe build split one remember at 2,000 pages (ms, p50 of 30): store open 16.6 (router 1.7, edits 0.9, opening
each of the 290 edited partitions 4.9, reading their own sketches 8.3, sliced sketch 0.45), research cache load
7.6 and save 5.2 (every link read, checked and rewritten: 0.45 KB a link), stamp 0.5, teach 5.9. Two costs grew
with every page: the research cache file (13 ms) and the per-edited-partition work at open (13 ms).

## What was built

* **Keyed research cache with a journal.** `research.nxdbp` is now a checkpoint (`nxdb-research-v3`) with a sorted
  binary index (44 bytes a link: key, offset, length) and one JSON entry per line; `research.journal` holds the
  writes since. A remember appends one record (its entry, the link count, a stamp change, the partitions it cites
  and its key), using the store journal's hash-chained record layout with its own magic and chain seed. A lookup
  finds a link by a binary search over index blocks and reads one entry line. At 256 KiB of journal a fold writes
  a new checkpoint (hits from the hit log folded in) and removes the journal and the log. v1 / v2 files are read
  as before and folded into v3 by the first write.
* **Stamp deltas.** The store-state stamp lets a lookup skip the router's partition list. Before, every remember
  wrote the roots of every partition any link cites (290 at 2,000 pages). Now a remember writes only the roots of
  the partitions it changed or cites, extending the stamp when it was current, and a lookup that finds a stale
  stamp appends a full one instead of rewriting the file.
* **Edited partitions from the edits.** Each edited partition's entry in the edits now carries its document and
  sketch sizes. An edit-only open takes the partition from the edits instead of opening the file, and checks its
  root when it reads it. Only the last journal record's partitions are opened, because only a commit whose publish
  a crash interrupted can leave a file behind its committed root; the open finishes it from its `.next` file.
* **Duplicates by text key.** Every taught document's 64-bit text key is kept in the edits (`text_keys`). A large
  topic's duplicate check takes candidates from the sliced sketch (the router's state, base rows of edited
  partitions included) plus the edited partitions holding that key, so no edited partition's sketch is read.
  Candidates are still confirmed by reading the partition and comparing the text. Stores whose edits predate 38g
  (some taught ids without keys) keep the old path until `store compact`.
* **Forget checks the root** of the partition it rewrites (the edit-only open no longer did it at open).

## Results

Same store, catdb file, page generator and seed as the "before" run; cloud box, 4 cores, files in the OS page
cache; compare within a run.

| Pages remembered | 250 | 500 | 1,000 | 1,500 | 2,000 |
|---|---|---|---|---|---|
| NXDB-38g remember p50 (ms) | 10.4 | 12.0 | 12.9 | 14.3 | 14.7 |
| catdb (ms) | 20.7 | 25.4 | 26.4 | 26.8 | 26.6 |
| NXDB-38e (before, ms) | 12.1 | 14.9 | 24.4 | 31.5 | 38.4 |

The 400-page run (blocks of 50): NXDB 9.8 -> 12.1 ms (NXDB-38e: 10.1 -> 14.8), catdb 16.1 -> 25.1 ms.

Profile after (ms, p50 of 30 remembers; pages learned before the 30):

| Phase | 0 pages | 430 pages | 1,660 pages |
|---|---|---|---|
| whole remember (wall, process start to exit) | 9.1 | 11.6 | 14.6 |
| store open: router | 1.72 | 1.74 | 1.75 |
| store open: edits head and journal | 0.25 | 0.71 | 1.59 |
| store open: partition list | 0.74 | 0.80 | 0.86 |
| store open: sliced sketch (topic over 64 partitions) | 0 | 0 | 0.40 |
| research cache open (journal replay) | 0.11 | 0.44 | 1.09 |
| research entry lookup | 0.00 | 0.02 | 0.11 |
| teach | 3.61 | 4.83 | 5.55 |
| journal append | 0.17 | 0.19 | 0.24 |

The NXDB-38 bench (two runs of the final build; NXDB vs catdb, p50):

| Measure | NXDB-38g | catdb | NXDB-38e |
|---|---|---|---|
| remember (ms) | 10.4 / 10.7 | 11.9 / 12.8 | 11.0-11.3 |
| lookup (ms) | 2.7 / 2.9 | 3.6 / 3.9 | 2.6 |
| page question (ms) | 38.1 / 38.8 | 50.1 / 45.5 | 38.2-38.5 |
| document import docx, first (s) | 0.065 / 0.060 | 1.41 / 1.42 | 0.058 |
| answers on learned pages | 60/60 | 8/60 | 60/60 |

No regression; every answer and citation count equals NXDB-38e's.

## What did not reach the row's target, and what is next

* The row's target was a remember flat within 1 ms from 50 to 400 pages. It grows 2.3 ms there (9.8 -> 12.1) and
  4.3 ms from 250 to 2,000, against 26 ms before; it stays under catdb at every size measured, by 12 ms at 2,000.
* The rest of the growth (profile above): the edits head is JSON whose taught ids, text keys and partition entries
  grow with every page (+1.3 ms at 1,660 pages); the research journal replay is a sawtooth up to about 1 ms just
  before a fold; the teach grows 1.9 ms (not yet split). New row **NXDB-38h**: binary edits head (ids, keys,
  partition entries) and a profile of the teach's growth; and the query-side open still reads every edited
  partition's sketch.

## Checks

* `cargo test --release -p nxdb`: 130 unit + 2 process tests pass; clippy `--all-targets -D warnings` clean.
  New tests: `store::research::tests::keyed_cache_folds_converts_v2_and_refuses_damage` (a v2 file read and folded,
  40 links across several folds with hits kept, fast path after every remember, ownership moved in one record, a
  changed journal byte refused, a torn last record not committed), `store::research::view::tests` (stamp and record
  codecs refuse every cut, extra byte, unsorted or out-of-range partition and forged count; delta rules), and
  `store::edit::tests::edit_only_open_skips_edited_partitions_and_finds_duplicates_by_key`.
* The data files hold numbers only (no page or DBpedia text); `gitleaks detect --no-git` on them: no leaks.

## Reproduce

```sh
cp -a ~/stores/dbpedia /tmp/nx-copy && cp ~/stores/full.catdb /tmp/cat-copy.catdb
python3 -I scripts/bench/nxdb38_bench.py --nxdb target/release/nxdb --catdb ../nexus-engine/target/release/nexus-catdb \
  --docconv "$PWD/../nexus-engine/target/release/nexus-docconv" --nxdb-store /tmp/nx-copy \
  --catdb-file /tmp/cat-copy.catdb --work /tmp/nx38-work > bench.json
python3 -I scripts/bench/nxdb38b_scale.py --nxdb target/release/nxdb --catdb ../nexus-engine/target/release/nexus-catdb \
  --nxdb-store ~/stores/dbpedia --catdb-file ~/stores/full.catdb --work /tmp/nx38g-scale --pages 2000 --block 250 \
  > scale2000.json
```

The store is the v2 bench store built from DBpedia abstracts (CC BY-SA); no document text is kept in this
repository.
