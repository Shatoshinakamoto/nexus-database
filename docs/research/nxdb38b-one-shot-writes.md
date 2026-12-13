# NXDB-38b: one-shot writes and lookups against catdb

Plan row NXDB-38b ([plan](../roadmap/NXDB-ARCHITECTURE-PLAN.md)). Raw numbers:
[data/nxdb38b/bench.json](data/nxdb38b/bench.json) (NXDB-38 bench, both databases in one run),
[data/nxdb38b/scale.json](data/nxdb38b/scale.json) (400 pages) and
[data/nxdb38b/experiments.json](data/nxdb38b/experiments.json) (side measurements). Benches:
[scripts/bench/nxdb38_bench.py](../../scripts/bench/nxdb38_bench.py) ([command page](../commands/nxdb38-bench.md))
and [scripts/bench/nxdb38b_scale.py](../../scripts/bench/nxdb38b_scale.py)
([command page](../commands/nxdb38b-scale.md)).

## The gap

NXDB-38 left catdb ahead on every one-shot write: a research remember took 48 ms (catdb 12 ms), a lookup 7.7 ms
(catdb 3.8 ms), importing a 120-part document 0.94 s (catdb 0.59 s) and importing it again 0.25 s (catdb
0.034 s). Each CLI call is a new process, so the cost was the open: the 9.3 MB topic word table, the id index,
the `parts/` listing and the drive check. Then each part of an import was its own edit: the partition was read,
re-sketched and rewritten, the log synced and the edits file committed, 120 times.

## What was built

* **Edit-only open (`EditStore`).** Teach, forget, research remember and import open the store without the topic
  word table (`read_router_light`). They do not list `parts/` and do not detect the drive class. An edit-only
  handle with no topic over 64 partitions reads no sketch at all: no sliced file and no edited partition's own
  sketch. A forget still reads the word table, because it checks the topic counts before taking words away.
  `EditStore::into_store` turns the handle into a full one.
* **One commit per batch (`teach_many`).** An import or a page's parts are ONE edit. Each changed partition is
  written once, the log is synced once, and the edits file is committed once. The result is the same as teaching
  the parts one by one: same ids, same duplicates, same partition choice and numbers, same files and Merkle roots,
  same edits (test `batch_teach_equals_one_by_one_and_edit_only_equals_full`).
* **Extended sketches.** An append ORs the new word pairs into the partition's sketch instead of re-reading every
  document. A Bloom filter is the OR of its items' bits, so the file is the one a rebuild writes, as long as the
  size for the new item count is unchanged (segment attribute `items`). Otherwise it is rebuilt.
* **Duplicate check by hash.** Every partition now holds a `docs/hashes` segment. It has one 16-byte record per
  document: the first 8 bytes of SHA-256 of the text, then the line's offset. A teach reads the records (16 bytes
  a document) instead of parsing every line of the topic. A matching key reads the line and compares the text
  byte for byte, so a key collision can never merge two texts. Partitions without records (stores built before
  this row) are checked the old way, through the sketch and then the documents.
* **Ids without the id index.** A teach with a new id reads only the highest id: the edits file's `ids_base`
  attribute, else the id index's `max_id` attribute, else its last record. An explicit id or a forget loads the
  index.
* **Atomic file replace.** `PartitionWriter::create_replacing` writes a synced temp file, renames it over the edits
  and cache files and syncs the folder: one folder sync, not two. A committed partition is published without a
  folder sync. If the rename is lost in a crash, the commit still names the new root and `open` finishes it from
  the `.next` file.
* **Research cache v2.** The cache file has a store-state stamp: the router root, the edits generation and the
  roots of the partitions it cites. A lookup whose stamp matches reads only manifests, never the partition list.
  Counted hits go to an append-only hit log (`research-hits.bin`, 40-byte records, synced) instead of rewriting
  the cache. A remember or a 1 MiB log folds them back. Each cited document keeps its line offset, so a lookup
  reads one verified chunk, and only the looked-up entry is validated in full. When the stamp is stale or a line
  has moved, the lookup takes the exact slow path, and a counted lookup restamps (test
  `hit_log_stamp_and_offsets_keep_lookups_exact`). Version-1 cache files are still read.
* **Re-import of an unchanged file.** A finished import is recorded in `imports.nxdbp` under a key. The key is
  SHA-256 over the topic, citation name, part size, format label, converter identity (path, size and modification
  time of `nexus-docconv`) and the file's SHA-256. Importing the same file again answers from the record:
  nothing is converted or written, and the report is the one a normal import gives. This needs every document it
  names to still be there. A forget, a compaction, another name, topic or part size, or a replaced converter all
  lead to a normal import (test `reimport_of_an_unchanged_file_skips_the_conversion`).

## Results (2026-12-13, NXDB-38 bench on fresh copies of both 240,942-document stores, one run, cloud box)

| One process per call | NXDB-38 | **NXDB-38b** | catdb (same run) |
|---|---|---|---|
| Import docx, 120 parts (s) | 0.943 | **0.081** | 1.015 |
| Import pdf, 120 parts (s) | 1.062 | **0.200** | 1.518 |
| Import the same docx again (s) | 0.251 | **0.004** | 0.035 |
| Import the same pdf again (s) | 0.396 | **0.005** | 0.177 |
| Research remember, p50 (ms) | 48.2 | 14.8 | **13.4** |
| Research lookup, p50 (ms) | 7.8 | **2.7** | 4.0 |
| Peak RAM of a remember (MiB) | 23.5 | **12.0** | 12.0 |
| Page answers cited (plain question / phrase) | 60 / 60, 60 / 60 | 60 / 60, 60 / 60 | 8 / 60, 8 / 60 |

catdb's first import took 0.59 s in the NXDB-38 run and 1.0 s in this one; the two runs were on different days, so
compare within a column pair only. NXDB's remember was 12.2-12.6 ms when run alone (catdb not interleaved), and
14.8-16.5 ms in two full bench runs. catdb was 13.4 ms in both.

**Still behind: one-shot compose for learned text** (same run, p50 of one process per question): page questions
65.6 ms plain / 58.7 ms phrase against catdb's 52.2 / 35.2 ms (NXDB answers 60 / 60, catdb 8 / 60); handbook
phrases 45.6 against 35.9 ms; handbook plain questions 51.6 against 53.5 ms (NXDB ahead). New row **NXDB-38f**.

**Where a remember's 12 ms goes** (one call, probes since removed): process start 0.2, router topics and partition
list 1.7, edits 0.3, partition list walk 0.7, tokenizing 0.65, duplicate check 0.1, reading the target partition
0.8, writing it and syncing 2.0, log sync 0.25, edits commit 1.3, publish 0.4, research cache save 1.2. Half of it
is writing whole files again: the partition (copy on write), the edits file and the cache file.

### Measured and not taken

| Change | Result | Kept |
|---|---|---|
| Append cap 256 or 128 KiB instead of 512 (smaller partition rewrites) | 12.7-14.6 ms vs 13.9-14.4: within run-to-run noise | no |
| Duplicate check through sketch, then documents | 3.0 ms a remember (the bench's common words pass every sketch) | replaced by hash records (0.15 ms) |

## Found: the cost of a remember grows with what the store learned

400 distinct pages of 2,000 made-up words each (Zipf-like, 60,000-word vocabulary) remembered into one topic,
NXDB and catdb one after the other:

| Pages remembered | NXDB p50 (ms) | catdb p50 (ms) | NXDB edits file | NXDB cache file |
|---|---|---|---|---|
| 50 | 20.1 | 17.9 | 238 KiB | 41 KiB |
| 100 | 27.9 | 19.7 | 349 KiB | 62 KiB |
| 200 | 37.3 | 24.3 | 479 KiB | 105 KiB |
| 400 | 46.9 | 28.6 | 596 KiB | 190 KiB |

Every commit reads and rewrites the whole edits file (net word counts per topic and the ids added since the
router was written) and the whole research cache file. Both grow with every page, so a remember costs more the
more the store has learned. catdb appends to SQLite pages. The fix is new row **NXDB-38e**: an append-only commit
journal. A commit appends its delta (ids, word counts, partition roots, cache entry) and syncs it, and the
checkpoint files are rewritten only when the journal outgrows them. This also removes the two whole-file
rewrites that keep the single remember behind catdb.

## Reproduce

```sh
cp -a ~/stores/dbpedia /tmp/nx-copy && cp ~/stores/full.catdb /tmp/cat-copy.catdb
python3 -I scripts/bench/nxdb38_bench.py --nxdb target/release/nxdb --catdb ../nexus-engine/target/release/nexus-catdb \
  --docconv "$PWD/../nexus-engine/target/release/nexus-docconv" --nxdb-store /tmp/nx-copy \
  --catdb-file /tmp/cat-copy.catdb --work /tmp/nx38-work > bench.json
python3 -I scripts/bench/nxdb38b_scale.py --nxdb target/release/nxdb --catdb ../nexus-engine/target/release/nexus-catdb \
  --nxdb-store ~/stores/dbpedia --catdb-file ~/stores/full.catdb --work /tmp/nx38b-scale > scale.json
```
