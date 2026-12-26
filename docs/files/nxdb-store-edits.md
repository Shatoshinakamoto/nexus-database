# Store edit files: `edits.journal`, `edits.nxdbp`, `ids.nxdbp`, `edits-log.jsonl`, `edit.lock`, `imports.nxdbp` (NXDB-35, 38b, 38e, 38h, 38j)

**What:** the files that let a routed store ([layout](nxdb-store-layout.md)) teach and forget single documents.
**Written by:** `nxdb store build` (`ids.nxdbp`), `nxdb store teach / forget / research-remember / import`
(`edits.journal`, sometimes `edits.nxdbp`, one partition per document, `edit.lock`), `nxdb store compact`
(`router.nxdbp`, `ids.nxdbp`, removes `edits.nxdbp` and `edits.journal`), `nxdb store index-ids` (`ids.nxdbp`).
**Read by:** every store open (`crates/nxdb/src/store.rs`, `store_edit.rs`, `store_journal.rs`). Feature page:
[features/store-edits.md](../features/store-edits.md). Added 2026-12-12 for NXDB-35 (owner goal: NXDB must do
everything catdb does, better); journal added 2026-12-13 for NXDB-38e; word-major edit word tables (checkpoint v3,
`word_table` journal records) added 2026-12-13 for NXDB-38h; lazily read tables with stored totals (`NXDBEWT2`,
checkpoint v4 in 64 KiB chunks) and recorded sketch places added 2026-12-13 for NXDB-38j.

All `.nxdbp` files here are ordinary partition files ([nxdb-partition-format.md](nxdb-partition-format.md)):
chunk SHA-256s and a Merkle root, so `nxdb verify`, `nxdb ls` and `nxdb sign` work on them.

## How the edits in force are stored (NXDB-38e)

The edits since the router was last written are the **checkpoint** `edits.nxdbp` (optional) plus the records of
**`edits.journal`** (optional) replayed over it, in order:

```mermaid
flowchart LR
  R[router.nxdbp<br/>edits_generation G0] --> C[edits.nxdbp checkpoint<br/>generation G1, root C]
  C --> J1[journal record G1+1]
  J1 --> J2[journal record G1+2]
  J2 --> Jn[... last committed record]
```

* **Commit** of an edit = one record appended to `edits.journal` and data-synced (`fdatasync`). Before NXDB-38e
  the whole `edits.nxdbp` was rewritten instead, which grew with every earlier edit.
* **Fold**: after a commit, when the journal holds at least 256 KiB and more bytes than the checkpoint's word
  segment, the merged edits are written as a new checkpoint (v4 since NXDB-38j; synced temp file, rename, folder
  sync) and the journal is removed. The first edit after an upgrade always folds when the checkpoint is v1, v2 or
  v3 or a journal record holds an `NXDBEWT1` table, so older tables are rewritten in the lazily readable form. Each byte of word counts is thus rewritten about
  twice on average instead of once per edit. A fold that fails leaves the journal in force (the next edit tries
  again).
* **Compaction** folds everything into `router.nxdbp` and `ids.nxdbp` and removes both files.
* **Reading the word changes (NXDB-38h):** a full open no longer replays every word count change into the router's
  word table. It decodes and validates the checkpoint's edit word table and each record's (on up to 4 threads),
  adds their per-topic totals to the class totals, and keeps the tables. A query looks up only its own words: a
  word's counts are the router table's plus the sum of its changes in every table, per topic. Older blobs (v1 map,
  v2 segment, 38e records) are converted to tables in memory and folded into a v4 checkpoint by the next edit.
* **Reading the tables lazily (NXDB-38j):** an `NXDBEWT2` table stores its word count, pair count and per-topic
  totals in its header, so a full open reads the header and block index only (the checkpoint's table through the
  handle the open already verified, 64 KiB chunk by chunk). A block is SHA-checked (checkpoint chunk) and
  validated when a query first looks up a word in it; a failure is kept as the store's router error and every
  query surface fails closed. Fold and `store compact` decode every table whole with every check and compare the
  stored words, pairs and totals with the computed ones. `NXDBEWT1` tables are still decoded whole at open.
* **Edited partitions' sketches (NXDB-38j):** each `parts` entry records where the partition's `router/sketch`
  segment starts in the file written and the SHA-256 of its bytes. A full open that may use the sliced sketch
  reads those bytes there (on up to 4 threads) and uses them only when the hash matches; otherwise it opens the
  file, checks the root against the committed one and reads the sketch through the file's chunk hashes (a mismatch
  refuses the open, as before). The file's root is then checked when a query first reads the partition's
  documents, as for listed partitions (NXDB-36) and edit-only opens (NXDB-38g).

## `edits.nxdbp` checkpoint (`nxdb-edits-v4`; `nxdb-edits-v3`, `-v2` and `-v1` still read)

Present only while edits are in force and a fold (or a pre-38e edit) wrote it.

| Attribute | Value |
|---|---|
| `store_format` | `nxdb-store-v1` |
| `edits_format` | `nxdb-edits-v4` (written since NXDB-38j: table `nxdb-ewt-v2`, 64 KiB chunks), `nxdb-edits-v3` (NXDB-38h / 38i: table `nxdb-ewt-v1`, 1 MiB chunks), `nxdb-edits-v2` (NXDB-38e to 38g) or `nxdb-edits-v1` (before NXDB-38e). v1 to v3 are read, and the next edit folds them (and any journal records from before NXDB-38j) into a v4 checkpoint |
| `generation` | edit counter of the last edit folded in (raised by one per edit; continues after a compaction) |
| `base_router_root` | Merkle root of the `router.nxdbp` these edits apply to |
| `ids_base` (NXDB-38b, optional) | first id above every id in `ids.nxdbp`, once a teach read it: a hint that spares the next teach reading the id index. An unparsable value is ignored (the index is read instead) |

The file is replaced atomically: a synced temp file renamed over `edits.nxdbp`, then the folder synced.

Segment `router/edits` (kind `meta`): JSON with exactly these keys (unknown keys refused):

| Key | Type | Meaning | Checks on load |
|---|---|---|---|
| `format` | string | as the attribute | must equal the attribute |
| `generation` | u64 | as the attribute | must equal the attribute |
| `base_router_root` | 64 hex | router these edits apply to | must equal the current router root, unless `generation` <= the router's `edits_generation` (then the file is already folded and ignored) |
| `parts` | object: file name -> `{base_root, root, shard, leaf, bytes, sketch_bytes, sketch}` | every partition changed since the router was written; `base_root` null for a partition created by teach; `bytes` / `sketch_bytes` (NXDB-38g, optional) its `docs/jsonl` and `router/sketch` sizes at `root`, so an edit-only open does not open the file; `sketch` (NXDB-38j, optional) `{at, sha256}`: byte offset of the `router/sketch` segment in the file at `root` and the SHA-256 of its `sketch_bytes` bytes, so a full open reads the sketch without parsing the file's manifest | names match `pNNNNNN.nxdbp`; roots 64 hex; topic 1 to 6 allow-listed non-empty levels (three before NXDB-37); shard under its topic; `sketch` (unknown keys refused) only with `sketch_bytes`, `sha256` 64 hex, `at` a multiple of the partition alignment |
| `leaf_docs` | object: topic -> i64 | net document count change | no zero entries; result never below zero |
| `words` | object: topic -> object: word -> i64 | v1 only: net word count change | v2 / v3: must be absent (counts outside their segment are refused). v1: no zero entries; words are single tokens <= 1 KiB; result never below zero |
| `words_topics` | array of topics | v2 / v3: the topics whose word counts the checkpoint changes | allow-listed topics |
| `ids_added` | object: id -> file name | documents taught since the router was written | names match `pNNNNNN.nxdbp` |
| `text_keys` | object: id -> u64 (NXDB-38g, optional) | 64-bit text key (first 8 bytes of SHA-256, little-endian) of each document in `ids_added`: an edit-only handle finds the edited partitions that may hold a duplicate text by key instead of reading their sketches | every id must be in `ids_added`; used only when every `ids_added` id has one (edits written before 38g: the sketches are read as before) |
| `ids_removed` | array of ids | documents of the id index that were forgotten | |
| `next_id` | u64 | smallest id a teach without `--id` may take | |

v4 / v3 segment `router/edit-table` (kind `meta`, attribute `scheme=nxdb-ewt-v2` in v4, `nxdb-ewt-v1` in v3, at
most 32 MiB): the net word count changes as one edit word table (below). A v4 file is written in 64 KiB chunks
(v3: 1 MiB) so a lookup reads and checks one small chunk. v2 segment `router/edit-words` (kind `meta`, attribute
`scheme=nxdb-words-v1`, at most 32 MiB; read only): the same changes topic-major (below).

Example head (v4, shortened, placeholder roots):

```json
{"format":"nxdb-edits-v4","generation":3,"base_router_root":"<64 hex>",
 "parts":{"p000412.nxdbp":{"base_root":"<64 hex>","root":"<64 hex>","shard":"Place/Stream/River/s000","leaf":"Place/Stream/River",
   "bytes":51125,"sketch_bytes":8212,"sketch":{"at":53248,"sha256":"<64 hex>"}}},
 "leaf_docs":{"Place/Stream/River":1},"words_topics":["Place/Stream/River"],
 "ids_added":{"900000001":"p000412.nxdbp"},"ids_removed":[],"next_id":900000002}
```

Size cap 256 MiB for the head (then `store compact` is required). It holds word counts, roots and ids only, never
document text.

### Edit word table (`nxdb-ewt-v2`, NXDB-38j; `nxdb-ewt-v1`, NXDB-38h, still read)

Used by the checkpoint's `router/edit-table` segment and by journal records whose head has `word_table: true`.
Sorted by **word**, so a query reads only the entries of its own words. Code: `crates/nxdb/src/edit_table.rs`.
Little-endian:

| Part | Bytes | Content |
|---|---|---|
| magic | 8 | `NXDBEWT2` (written now) or `NXDBEWT1` (read; decoded whole) |
| topic count T | 4 | u32, at most the router's leaf cap (0 for an edit without word changes), checked against the bytes left |
| topics | T x (2 + n) | u16 length, then the UTF-8 topic name (1 to 256 bytes, allow-listed); names strictly increasing |
| words, pairs | 8 + 8 | `NXDBEWT2` only: u64 number of words and of (topic, word) entries in the data |
| totals | T x 8 | `NXDBEWT2` only: i64 signed sum of the changes per topic, in topic order |
| index length | 4 | u32 |
| index | index length | a `router/word-index` blob ([nxdb-store-layout.md](nxdb-store-layout.md)): magic `NXDBWRD2`, block count, data length, first word and offset of every block of 64 words |
| data | the rest | a `router/words` blob: per word (strictly increasing), its entries `(topic position, zigzag(change))` |

An entry's "leaf" is a position in this table's own topic list and its count is zigzag(change) (`-3` is stored as
`5`), so a change is never 0 and fits 32 bits (larger changes are refused at write: run `store compact`). Topics
without a change are left out, so equal changes always give the same bytes. A decode checks every part before use:
magic, topic count and names, index length, then the whole word table (block bounds, UTF-8, word order, topic
position range, non-zero counts) while it sums each topic's signed total with checked arithmetic. A table naming a
topic the router does not have, or whose totals would take a topic's word total below zero, is refused at open.
A single word's summed count that would fall below zero (only possible with damaged or hostile files that still
pass their hashes) is clamped to zero, counted (`Index::edit_word_stats`), and makes `store compact` refuse.

A lazy `NXDBEWT2` read (full store open) checks the header, topics and block index, and that the stored word and
pair counts fit the index, then uses the stored totals; each block passes the same checks as above when a lookup
first reads it. The stored words, pairs and totals are compared with the computed ones only when the whole table
is decoded (fold, compaction): until then a hostile file that passes its chunk hashes could carry wrong totals,
which only changes smoothing weights (accepted risk, docs/SECURITY-LOG.md 2026-12-13 NXDB-38j).

### Word count encoding (`nxdb-words-v1`, read only since NXDB-38h)

Used by v2 checkpoint segments and by journal records written by NXDB-38e to 38g (no `word_table` flag). All
integers are LEB128 varints (at most 10 bytes):

```
topics | per topic: len, topic bytes, words | per word: len, word bytes, zigzag(change)
```

Topics and words are strictly increasing in byte order and no change is 0, so a map has exactly one encoding.
Topics must pass the topic allow-list, words must be single tokens (what the router's tokenizer produces) of 1 to
1,024 bytes; every count is checked against the bytes left before a loop runs.

## `edits.journal` (NXDB-38e)

Present only while edits made after the checkpoint (or after the router, when there is no checkpoint) are in force.
Binary, little-endian, at most 64 MiB (a fold keeps it far smaller):

| Part | Bytes | Content |
|---|---|---|
| header magic | 8 | `NXDBJ001` |
| base generation | 8 | generation of the state the journal extends: the checkpoint's, or the router's `edits_generation` (0 if none) |
| base root | 32 | raw Merkle root of that state: the checkpoint's root, or the router's root |
| record magic | 4 | `NXR1` |
| head length | 4 | u32, at most 16 MiB |
| words length | 4 | u32, at most 32 MiB |
| generation | 8 | the edit's generation: strictly above the previous record's (and the base's) |
| head SHA-256 | 32 | of the head bytes |
| words SHA-256 | 32 | of the word bytes |
| digest | 32 | SHA-256 over the previous digest and then the record's first 84 bytes; the first record chains from the SHA-256 over `nxdb-journal-v1` and then the header |
| head | head length | JSON, keys refused when unknown: `generation`, `parts` (file name -> entry, or null = no longer edited), `leaf_docs` (topic -> count, or null), `ids_added` (id -> file name, or null), `text_keys` (NXDB-38g: id -> key, or null), `ids_removed` (id -> true: now forgotten / false: no longer forgotten), `next_id`, `ids_base` (optional), `words_topics`, `word_table` (NXDB-38h: true = the words blob is an edit word table; absent = `nxdb-words-v1`) |
| words | words length | this edit's word count changes: an edit word table (`nxdb-ewt-v2` since NXDB-38j, `nxdb-ewt-v1` before) when the head has `word_table: true`, else `nxdb-words-v1`. The `parts` entries of records written since NXDB-38j carry `sketch` (see the checkpoint's `parts`) |

Rules applied on every open (fail closed, NIST SI-7):

* **Torn tail:** a last record that a crash interrupted was never committed (its partition was never published), so it is
  ignored, and the next writer cuts it off before appending. It is recognised by what such a write leaves behind: the file
  ends inside the record, or one of the record's 512-byte sectors was never written and reads as zeros.
* **Damage:** every other record that does not check is refused ("damaged"); the store does not open. That includes a
  changed mark (`magic`) or a changed length. Before 2026-12-26 both were read as "the file ends here", so that record and
  all later edits were left out without a word.
* **Wrong base:** a journal whose base is not the checkpoint (or router) in force is ignored when every record's
  generation is at or below the base generation (a fold that crashed before removing the journal: all of it is in
  the checkpoint already); otherwise it is refused ("does not extend the edits in force").
* A new journal is written whole (synced temp file `.edits.journal.tmp-<pid>`, rename, folder sync on Unix); each
  append is one write followed by a data sync, under the edit lock.
* **Unpublished partitions (NXDB-38g):** an edit appends its record, then publishes its partitions (renames their
  `.next` files). Every writer opens the store before its own commit, and an open finishes any rename the last
  record left behind; a fold runs only after a publish. So only the **last** record's partitions can be
  unpublished, and an edit-only open opens just those (a v1 checkpoint, whose commit point was the checkpoint, still
  opens every edited partition). Other edited partitions are taken from `parts` and their root is checked when they
  are read.

The research cache journal `research.journal` (NXDB-38g) uses this same record layout with its own magic
(`NXDBRJ01`) and chain seed; see [nxdb-research-cache.md](nxdb-research-cache.md).

## `ids.nxdbp` (`nxdb-ids-v1`)

| Attribute | Value |
|---|---|
| `store_format` | `nxdb-store-v1` |
| `ids_format` | `nxdb-ids-v1` |
| `router_root` | Merkle root of the router state the index belongs to |
| `partitions` | number of partition files at that state |

Since NXDB-38b also attribute `max_id` (the highest id, absent when the index is empty), so a teach finds the next
free id without reading the index; files without it are read from their last record.

One segment `index/ids` (kind `table`): 12-byte little-endian records `(id u64, partition number u32)`, strictly
increasing by id (unique). Partition number = position in the sorted `parts/` listing, below `partitions`. Size
cap 1 GiB (about 89 million documents). Edits since the router was written live in the checkpoint and journal
(`ids_added`, `ids_removed`), not here.

## `edits-log.jsonl` (NXDB-35b audit log)

Append-only JSON lines, one per teach, forget and compaction, written and synced before the edit commits. Never
rewritten or folded by compaction, so the SHA-256 of a forgotten text stays in it
([what stays readable after a forget](../features/store-edits.md#what-stays-readable-after-a-forget)). Keys (unknown keys refused when read):

| Key | Type | Meaning |
|---|---|---|
| `seq` | u64 | 0, 1, 2, ... in file order |
| `unix_ms` | u64 | UTC milliseconds |
| `op` | string | `teach`, `forget`, `compact` |
| `generation` | u64 | edits generation the entry commits (compact: the generation folded) |
| `id` | u64 or null | document id (null for compact) |
| `leaf`, `partition` | string or null | topic and partition file (null for compact) |
| `root` | 64 hex | new partition root, or new router root for compact |
| `text_sha256` | 64 hex or null | SHA-256 of the document text (taught or forgotten); the text itself is never logged |
| `words` | u64 | the document's word count |
| `prev` | 64 hex | `hash` of the previous entry (64 zeros for the first) |
| `hash` | 64 hex | SHA-256 of this entry's JSON with `hash` set to `""` |

`nxdb store log <dir>` checks every line (4 KiB cap, file 1 GiB cap): consecutive `seq`, `prev` = previous
`hash`, `hash` recomputed. It also compares the `generation` of the entries with the store: `missing_edits` counts edits
without an entry, a last entry that is not the edit the store has, and a last compaction without an entry. More than 0 ends
with exit 1, and so does a store whose state cannot be read (`missing_edits` is null then). Editors check the last entry before appending and stop when it does
not verify; a last line that is whole and only lost its line end gets one first.

Example (placeholder hashes):

```json
{"seq":0,"unix_ms":1797105600000,"op":"teach","generation":1,"id":900000001,"leaf":"Place/Stream/River","partition":"p000412.nxdbp","root":"<64 hex>","text_sha256":"<64 hex>","words":7,"prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"<64 hex>"}
```

## `edit.lock`

An empty file used only for an OS advisory lock (`flock` on Unix, `LockFileEx` on Windows) while one process edits
or compacts the store. The OS releases the lock when the process exits or dies. Deleting the file while nobody
edits is harmless.

## `*.next` files

`parts/pNNNNNN.nxdbp.next`, `edits.nxdbp.next`, `router.nxdbp.next`, `ids.nxdbp.next`: files being written.
Before the commit (since NXDB-38e the synced journal append; the rename of `router.nxdbp.next` in a compaction)
they are ignored and removed by the next edit. After the commit, `open` finishes an interrupted partition rename from its `.next`
file if that file has exactly the committed root; otherwise the store refuses to open.

## `imports.nxdbp` (`nxdb-imports-v1`, NXDB-38b)

Written by `nxdb store import` after each finished import (and by `Store::import_document_keyed`); read by the
next `nxdb store import` before it converts anything. Attributes `store_format=nxdb-store-v1`,
`imports_format=nxdb-imports-v1`; one segment `imports/entries` (kind `meta`, at most 64 MiB), JSON with unknown keys
refused:

| Key | Type | Meaning | Checks on load |
|---|---|---|---|
| `format` | string | `nxdb-imports-v1` | must match |
| `router_root` | 64 hex | router state the records' ids belong to | must equal the current router root (a compaction or rebuild voids every record) |
| `entries` | object: key -> record | one record per import key, at most 10,000 (the oldest are dropped first) | keys 64 hex |
| record `topic`, `source` | strings | the import's topic and citation name | topic allow-listed; both must equal the caller's |
| record `parts`, `truncated` | int, bool | as in the import report | `parts` <= 1,024 |
| record `cut` | bool | written only when it is true (since 2026-12-26): text was really left out. A record with `truncated` and without `cut` is from an older nxdb and is not used | absent = false |
| record `doc_ids` | array of ids | the report's ids, in part order | <= 1,024 |
| record `added` | array of ids | the ids the committed edits had added | subset size <= `doc_ids` |
| record `unix_ms` | u64 | when the import finished (eviction order) | |

The key is SHA-256 over length-prefixed fields: the topic, the citation name, the part size, the format label, the
converter identity (`text` for Markdown / text files; else the `nexus-docconv` path, size and modification time) and
the SHA-256 of the file's bytes. The path appears only inside this hash. A record answers a new import only if every
id is still in the store: an `added` id must still be in `ids_added` of the edits, any other id must not be in
`ids_removed`. Any damage (failed chunk, bad JSON, wrong router) makes the file count as absent: the import then
converts as usual and writes a fresh file. The file holds ids, names and hashes, never document text. Written like
`edits.nxdbp` (synced temp file, rename, folder sync), after the edits commit. A failure to write it only costs the
next import its shortcut.

## Changing the format

A new layout gets a new `edits_format` / `ids_format` value; readers refuse values they do not know. Do not edit
these files by hand: any byte change breaks the chunk hash.

## Risks of misuse

* Copying a partition from another store, or restoring an old one, makes its root differ from the committed one:
  the store refuses to open (by design). Restore the whole folder instead.
* Restoring an old `router.nxdbp` without its `ids.nxdbp`, `edits.nxdbp` and `edits.journal` leaves them bound to
  another root: run `nxdb store index-ids` (no edits in force) or restore all of them together.
* Deleting or truncating `edits-log.jsonl` loses the audit trail (an entry cut in the middle stops edits; after whole lines
  were removed or the log was deleted, edits go on, and `nxdb store log` and `store history` report `missing_edits` from
  then on): keep copies or forward entries to a central log where removals must stay accountable.
* Removing `edits.nxdbp` or `edits.journal` while edits are in force drops them while the edited partitions stay:
  the store then refuses to open (an edited partition's root no longer matches) or, for edits whose partitions were
  forgotten back, routes on stale counts. Never delete them by hand; run `nxdb store compact`.
* Copying an `edits.journal` from another store or another moment: its chain starts from another base root, so it
  is refused (or ignored when every record is older than the checkpoint in force).
* NXDB-38h: an nxdb older than 38h refuses a v3 checkpoint (`unknown format`) and a journal record with
  `word_table` (unknown key), so it cannot misread the word-major blobs; run `store compact` before opening such a
  store with an older binary.
* NXDB-38j: an nxdb older than 38j refuses a v4 checkpoint (`unknown format`), a `parts` entry with `sketch`
  (unknown key) and an `NXDBEWT2` table (bad magic); run `store compact` before opening such a store with an older
  binary. The first edit by 38j or later folds an older checkpoint (one fold of about 80 ms on a store with 2,000
  learned pages).
