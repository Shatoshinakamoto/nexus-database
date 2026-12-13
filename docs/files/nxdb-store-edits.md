# Store edit files: `edits.nxdbp`, `ids.nxdbp`, `edits-log.jsonl`, `edit.lock`, `imports.nxdbp` (NXDB-35, 38b)

**What:** the files that let a routed store ([layout](nxdb-store-layout.md)) teach and forget single documents.
**Written by:** `nxdb store build` (`ids.nxdbp`), `nxdb store teach / forget` (`edits.nxdbp`, one partition,
`edit.lock`), `nxdb store compact` (`router.nxdbp`, `ids.nxdbp`, removes `edits.nxdbp`), `nxdb store index-ids`
(`ids.nxdbp`). **Read by:** every store open (`crates/nxdb/src/store.rs`, `store_edit.rs`). Feature page:
[features/store-edits.md](../features/store-edits.md). Added 2026-12-12 for NXDB-35 (owner goal: NXDB must do
everything catdb does, better).

All `.nxdbp` files here are ordinary partition files ([nxdb-partition-format.md](nxdb-partition-format.md)):
chunk SHA-256s and a Merkle root, so `nxdb verify`, `nxdb ls` and `nxdb sign` work on them.

## `edits.nxdbp` (`nxdb-edits-v1`)

Present only while edits are in force (between the first edit and the next `store compact`).

| Attribute | Value |
|---|---|
| `store_format` | `nxdb-store-v1` |
| `edits_format` | `nxdb-edits-v1` |
| `generation` | edit counter (raised by one per edit; continues after a compaction) |
| `base_router_root` | Merkle root of the `router.nxdbp` these edits apply to |
| `ids_base` (NXDB-38b, optional) | first id above every id in `ids.nxdbp`, once a teach read it: a hint that spares the next teach reading the id index. An unparsable value is ignored (the index is read instead) |

Since NXDB-38b the file is replaced atomically: a synced temp file renamed over `edits.nxdbp`, then the folder
synced. A batch (an import, a page's parts) is one commit.

One segment `router/edits` (kind `meta`), JSON with exactly these keys (unknown keys refused):

| Key | Type | Meaning | Checks on load |
|---|---|---|---|
| `format` | string | `nxdb-edits-v1` | must match |
| `generation` | u64 | as the attribute | |
| `base_router_root` | 64 hex | router these edits apply to | must equal the current router root, unless `generation` <= the router's `edits_generation` (then the file is already folded and ignored) |
| `parts` | object: file name -> `{base_root, root, shard, leaf}` | every partition changed since the router was written; `base_root` null for a partition created by teach | names match `pNNNNNN.nxdbp`; roots 64 hex; topic 1 to 6 allow-listed non-empty levels (three before NXDB-37); shard under its topic |
| `leaf_docs` | object: topic -> i64 | net document count change | no zero entries; result never below zero |
| `words` | object: topic -> object: word -> i64 | net word count change | no zero entries; words are single tokens <= 1 KiB; result never below zero |
| `ids_added` | object: id -> file name | documents taught since the router was written | names match `pNNNNNN.nxdbp` |
| `ids_removed` | array of ids | documents of the id index that were forgotten | |
| `next_id` | u64 | smallest id a teach without `--id` may take | |

Example (shortened, placeholder roots):

```json
{"format":"nxdb-edits-v1","generation":3,"base_router_root":"<64 hex>",
 "parts":{"p000412.nxdbp":{"base_root":"<64 hex>","root":"<64 hex>","shard":"Place/Stream/River/s000","leaf":"Place/Stream/River"}},
 "leaf_docs":{"Place/Stream/River":1},
 "words":{"Place/Stream/River":{"gunnison":2,"tomichi":1}},
 "ids_added":{"900000001":"p000412.nxdbp"},"ids_removed":[],"next_id":900000002}
```

Size cap 256 MiB (then `store compact` is required). It holds word counts, roots and ids only, never document text.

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
cap 1 GiB (about 89 million documents). Edits since the router was written live in `edits.nxdbp`
(`ids_added`, `ids_removed`), not here.

## `edits-log.jsonl` (NXDB-35b audit log)

Append-only JSON lines, one per teach, forget and compaction, written and synced before the edit commits. Never
rewritten or folded by compaction. Keys (unknown keys refused when read):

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
`hash`, `hash` recomputed. Editors check the last entry before appending and stop when it does not verify.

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
Before the commit (the rename of `edits.nxdbp.next`, or of `router.nxdbp.next` in a compaction) they are ignored
and removed by the next edit. After the commit, `open` finishes an interrupted partition rename from its `.next`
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
* Restoring an old `router.nxdbp` without its `ids.nxdbp` and `edits.nxdbp` leaves them bound to another root:
  run `nxdb store index-ids` (no edits in force) or restore all three together.
* Deleting or truncating `edits-log.jsonl` loses the audit trail (a truncated tail stops edits; a deleted log
  starts a new chain): keep copies or forward entries to a central log where removals must stay accountable.
* Removing `edits.nxdbp` while edits are in force silently drops them from routing while the edited partitions
  stay: never delete it by hand; run `nxdb store compact`.
