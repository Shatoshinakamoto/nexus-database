# NXDB-38e: append-only commit journal and small learned partitions

Plan row NXDB-38e ([plan](../roadmap/NXDB-ARCHITECTURE-PLAN.md)). Raw numbers (numbers only, no text):
[data/nxdb38e/bench-a.json](data/nxdb38e/bench-a.json), [bench-b.json](data/nxdb38e/bench-b.json),
[bench-c.json](data/nxdb38e/bench-c.json) (three NXDB-38 bench runs of the final build, both databases in each),
[data/nxdb38e/scale.json](data/nxdb38e/scale.json) (400 pages) and
[data/nxdb38e/experiments.json](data/nxdb38e/experiments.json) (profiles, append cap runs). Benches:
[scripts/bench/nxdb38_bench.py](../../scripts/bench/nxdb38_bench.py) ([command page](../commands/nxdb38-bench.md))
and [scripts/bench/nxdb38b_scale.py](../../scripts/bench/nxdb38b_scale.py)
([command page](../commands/nxdb38b-scale.md)). Format: [files/nxdb-store-edits.md](../files/nxdb-store-edits.md).

## The gap

After NXDB-38b, catdb was still ahead in two places ([NXDB-38b](nxdb38b-one-shot-writes.md)):

* **A remember cost more the more the store had learned**: 20 ms after 50 pages, 47 ms after 400 (catdb 18 to
  29 ms). A profile of one remember on the 400-page store showed why. Every commit read, copied and rewrote
  the whole edits file: 593 KB of JSON, 98 % of it net word counts. Load took 17-20 ms (JSON parse 11, checks 4),
  the clone 3.5 ms, the save 4.5 ms and the drop 3 ms. That is 26 of the 38 ms.
* **Learned-page questions were slower** (row NXDB-38f): 65.6 ms plain / 58.7 ms phrase against catdb's 52.2 /
  35.2 ms.

## What was built

* **Journal (`edits.journal`).** A commit appends ONE record, only what this edit changed, and data-syncs it. The
  record holds the changed partition entries, document counts and ids (null = removed), the next id, and this
  edit's word count changes as a compact binary blob. That append is the commit point. Each record carries the
  SHA-256 of its two parts and a digest chained from the journal header. The header names the generation and
  Merkle root of the state the journal extends (the checkpoint, or the router). A changed, dropped, moved or
  foreign record is therefore caught. A record cut short by a crash, with nothing after it, was never committed
  and is cut by the next append.
* **Checkpoint (`edits.nxdbp` v2).** The JSON head now has no word counts. They are a binary segment
  (`router/edit-words`, varint encoding, one canonical form). The checkpoint is rewritten only by a **fold**: when
  the journal holds at least 256 KiB and more bytes than the checkpoint's word counts. So a word count byte is
  rewritten about twice in total instead of once per later edit. A v1 file is still read, and the next edit folds
  it into v2.
* **Lazy word counts.** An edit-only open reads the checkpoint head and the record heads, never word counts. A
  full open streams the checkpoint's counts and each record's into the word table overlay without building a map.
* **Teach append cap 512 -> 64 KiB.** Teach appends to a topic's smallest partition while it holds under 64 KiB,
  else it starts a new one. Built partitions (about 140 KiB on DBpedia) are no longer appended to.
* `edits_bytes_written()`: the CLI's wear accounting now charges the journal and checkpoint bytes really written.

## Results (2026-12-13, final build, three NXDB-38 bench runs on fresh copies of both 240,942-document stores)

p50 of one process per call; ranges are the three runs.

| One process per call | NXDB-38b | **NXDB-38e** | catdb (same runs) |
|---|---|---|---|
| Research remember (ms) | 14.8 | **11.0-11.3** | 11.9-12.2 |
| Research lookup (ms) | 2.7 | **2.6** | 3.6-3.7 |
| Learned page, plain question (ms) | 65.6 | **38.2-38.5** | 50.1-50.8 |
| Learned page, phrase (ms) | 58.7 | **32.1-32.5** | 33.7-34.0 |
| Handbook, plain question (ms) | 51.6 | **38.4-39.4** | 49.9-50.7 |
| Handbook, phrase (ms) | 45.6 | **32.2-32.6** | 34.1-34.6 |
| Import docx, 120 parts (s) | 0.081 | **0.058-0.059** | 0.89-1.07 |
| Import pdf, 120 parts (s) | 0.200 | **0.197-0.202** | 0.73-1.26 |
| Import the same docx again (ms) | 4 | **3-5** | 34-35 |
| Page answers cited (plain / phrase) | 60 / 60 | **60 / 60** | 8 / 60 |
| Handbook answers cited | 40 / 40 | 40 / 40 | 40 / 40 |

**NXDB is now ahead of catdb on every measure of the NXDB-38 bench.** The 38b remember (14.8 ms) and the 38e one
were measured on different days; the catdb column of each run is the fair comparison.

### Remember as the store learns (400 distinct pages, scale script)

| Pages remembered | NXDB-38b p50 (ms) | **NXDB-38e p50 (ms)** | catdb p50 (ms) | NXDB edits files | NXDB partitions |
|---|---|---|---|---|---|
| 50 | 20.1 | **10.1** | 15.2 | 266 KiB | 1,321 |
| 100 | 27.9 | **10.8** | 17.8 | 456 KiB | 1,328 |
| 200 | 37.3 | **11.8** | 21.2 | 550 KiB | 1,342 |
| 400 | 46.9 | **14.8** | 24.8 | 798 KiB | 1,371 |

The edits files are the checkpoint plus the journal (up to about twice the net edits; the 38b column counted one
file only). After 400 pages NXDB's remember costs 4.6 ms more than after 50; catdb's 9.6 ms more. What still grows
on NXDB's side is the research cache file (198 KB after 400 pages), rewritten whole by every remember: about
2.7 ms to load and 1.6-2 ms to save at 400 pages. That is new row **NXDB-38g**.

### Why the append cap mattered now (and not in NXDB-38b)

NXDB-38b tried 128 and 256 KiB caps and saw only noise, because the edits file rewrite dominated each remember.
With the journal the partition rewrite is the largest write left. An strace of one remember shows the partition
`.next` sync at 1.07 ms and the rename over the old file at 1.56 ms (freeing the old ~500 KB file). The journal's
data sync takes 0.20 ms. The cap also decides how much a one-shot compose of a learned page must read and check:
the whole partition that holds it.

| Append cap (journal build) | Remember NXDB / catdb (ms) | Page question | Page phrase | Handbook question | Handbook phrase |
|---|---|---|---|---|---|
| 512 KiB (3 runs) | 11.9-12.1 / 11.8-12.4 | 66.7-67.5 / 49.9-51.8 | 60.3-61.8 / 34.3-35.5 | 49.5-51.1 / 50.3-51.4 | 42.6-44.4 / 33.2-35.3 |
| 128 KiB (2 runs) | 11.6-11.8 / 12.1-12.3 | 41.6-42.0 / 50.7-51.0 | 35.9-36.2 / 34.7 | 45.9-46.0 / 50.1-51.5 | 39.2-39.7 / 34.4-35.0 |
| **64 KiB** (1 run + the 3 final runs) | 11.0-11.4 / 11.9-12.7 | 38.2-38.6 / 50.1-50.9 | 32.1-32.8 / 32.9-34.0 | 38.4-39.4 / 49.9-51.1 | 32.2-32.9 / 34.1-34.6 |

In an 80-remember A/B on one store copy, the p50 was 10.84 ms with a 512 KiB cap and 9.89 ms with 128 KiB. Only
64 KiB put every compose measure ahead of catdb, so it was taken. Answers stayed 60 / 60 and 40 / 40 in every run.

**Cost of the smaller cap:** taught text needs more partition files. 400 pages of about 12 KB added 58 partitions
(1,313 -> 1,371); the NXDB-38 bench added 20. Each adds one router entry, about 190 bytes of JSON read at open,
and `compact` does not merge them. This only matters for stores that learn gigabytes. A binary parts list (row
NXDB-38f) would make each entry cheaper to read.

### Where the old 26 ms went (400-page store, one remember)

| Step | Before (v1 edits file) | After (journal) |
|---|---|---|
| Edits load | 17-20 ms | 0.3 ms |
| Commit | 4.5 ms save + 3.5 ms clone | 0.2-0.35 ms |
| Remember p50 (60 runs) | about 38 ms | 13.6 ms (first remember: 54 ms, the one-time v1 -> v2 fold) |

## Checks

* Exactness: test `journal_commits_replay_and_fold_exactly`. Through 24 teaches and forgets (journal-only and
  folded states), a fresh open after every step has the live handle's word counts, generation and edits. It also
  covers an edit-only handle's append, a crash between a fold's checkpoint and the journal removal, and a
  compaction.
* Crash and damage: `torn_journal_tails_are_not_committed_and_damage_is_refused` (a torn last record is ignored
  and cut, a bad record with bytes after it refuses the store, a journal for another base is refused),
  `store::journal::tests::appends_chain_from_the_base_and_torn_tails_are_cut`.
* Upgrade: `v1_edits_files_are_read_and_upgraded_by_the_next_edit`.
* Word count codec: `words_round_trip_canonically_and_refuse_bad_blobs` (round trip, canonical bytes, truncated /
  unsorted / zero / oversized blobs refused).
* `cargo test --release -p nxdb`: 126 unit + 2 process tests pass; clippy `--all-targets -D warnings` clean.

## Reproduce

```sh
cp -a ~/stores/dbpedia /tmp/nx-copy && cp ~/stores/full.catdb /tmp/cat-copy.catdb
python3 -I scripts/bench/nxdb38_bench.py --nxdb target/release/nxdb --catdb ../nexus-engine/target/release/nexus-catdb \
  --docconv "$PWD/../nexus-engine/target/release/nexus-docconv" --nxdb-store /tmp/nx-copy \
  --catdb-file /tmp/cat-copy.catdb --work /tmp/nx38-work > bench.json
python3 -I scripts/bench/nxdb38b_scale.py --nxdb target/release/nxdb --catdb ../nexus-engine/target/release/nexus-catdb \
  --nxdb-store ~/stores/dbpedia --catdb-file ~/stores/full.catdb --work /tmp/nx38e-scale > scale.json
```

Cloud box, 4 cores, store files in the OS page cache; compare within a run. The store is the v2 bench store
(`nxdb37-fresh`, built from DBpedia abstracts, CC BY-SA; no document text is kept in this repository).
