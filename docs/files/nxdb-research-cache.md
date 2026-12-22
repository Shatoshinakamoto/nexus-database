# `research.nxdbp`, `research.journal` and `research-hits.bin`: the research cache files (NXDB-38; v3 since NXDB-38g)

## What it is and what reads it

Files in an NXDB store folder, written by `nxdb store research-remember` (and a counted `research-lookup`), read
by `research-lookup`, `Store::research_lookup`, `store::research_lookup_dir` and the MCP tool
`nxdb_research_lookup`. Absent until the first remember; no files is an empty cache. Feature page:
[features/research-cache.md](../features/research-cache.md). Code: `crates/nxdb/src/store_research.rs` (remember,
lookup) and `crates/nxdb/src/store_research_view.rs` (file formats, journal replay, fold).

Since NXDB-38g the cache is a **checkpoint** (`research.nxdbp`) plus a **journal** (`research.journal`) of the
writes since that checkpoint. A remember appends one journal record instead of rewriting every link (at 2,000 links
the rewrite cost 13 ms of a 38 ms remember); a lookup reads one block of the checkpoint's index and one entry line
instead of every link. When the journal passes 256 KiB, a **fold** writes a new checkpoint and removes the journal.

**Security:** links and titles stand in these files in clear. Since 2026-12-22 a link that carries a token, key,
password or signature is refused before it is stored (CWE-522); entries written by older versions are read as they
are and never rewritten. How to remove one: [research cache, limitations](../features/research-cache.md#6-limitations-and-known-risks).

## `research.nxdbp` (checkpoint, `nxdb-research-v3`)

An NXDB partition file ([nxdb-partition-format.md](nxdb-partition-format.md): chunk SHA-256 hashes and a Merkle
root; 64 KiB chunks, so a lookup verifies only the chunks it reads) with:

| Attribute | Value |
|---|---|
| `store_format` | `nxdb-store-v1` |
| `research_format` | `nxdb-research-v3` (NXDB-38g; v1 and v2 files are still read, and the first write folds them into v3) |
| `entries` | number of cached links (must equal the index length / 44) |
| `epoch` | hit-log epoch (below) |
| `seq` | generation of the last journal record folded into this checkpoint (the base of the next journal) |

Segments:

| Segment | Kind | Content |
|---|---|---|
| `research/index` | table | one 44-byte record per link: link key (32 bytes, the raw SHA-256 behind `key`), entry offset (u64 little-endian), entry length (u32 little-endian); keys strictly increasing |
| `research/entries` | table | one JSON entry per line (shape below), in key order |
| `research/state` | meta | the store-state stamp (binary, below): "clear" or "full" |
| `research/cited` | meta | u32 count, then the partition numbers any entry names (u32 each, increasing) |

A lookup finds a key by a binary search over the first key of every block of 1,024 index records (one small read
each), then reads that block (at most 45,056 bytes) and searches it in memory; an unsorted block is reported as
damage. The entry line is read by its offset and length (at most 1 MiB), parsed into the fixed entry shape (unknown
keys refused), re-validated, and used only when its key is the key looked up.

## `research.journal` (NXDB-38g)

The journal layout of [nxdb-store-edits.md](nxdb-store-edits.md) (section `edits.journal`) with its own file magic
`NXDBRJ01` and chain seed `nxdb-research-journal-v1` (a journal of one kind can never be read as the other). Base:
`(seq, Merkle root of research.nxdbp)`, or `(0, 64 zeros)` while there is no checkpoint. Each record:

* **head** (hashed in the record header, checked before it is parsed): JSON `{"entries": [Entry, ...]}`, the links
  this write adds or changes (normally one; more when a changed page hands its shared documents to other links);
* **second part** (hashed in the record header): entries after this write (u64) | stamp length (u32) | stamp change
  (binary, below) | cited count (u32) | cited partition numbers (u32 each, increasing) | key count (u32) | the
  32-byte keys of the head's entries, in head order (an open maps keys to records without parsing any JSON).

Records are appended and synced (`fdatasync`) under the store's edit lock; a record is committed when its sync
returns. A torn last record (crash mid-append) is not committed and is cut by the next append; a bad record with
bytes after it, or a journal of another checkpoint holding records that checkpoint does not have, refuses the cache
("the store is inconsistent"). A journal of an older checkpoint whose records are all folded (generations <= `seq`:
a crash after a fold published its checkpoint) is ignored and replaced by the next write. Readers that do not take
the lock read the journal before the checkpoint, so a fold running in between looks like an already-folded journal.

## Store-state stamp (binary)

"When the store's router root is R and its edits generation is G, partition file F has root X." While R and G still
match the store (read from the router's and edits checkpoint's manifests and the edits journal's record headers, no
JSON), a lookup trusts the stamped roots and reads nothing else of the store; otherwise it takes the slow path (the
router's partition list and the edits), which gives the same answer, and a counted lookup appends a record with a
full new stamp.

Encoding: flag (u8: 0 clear, 1 full, 2 delta), then unless clear: R (32 bytes) | from (u64) | G (u64) | count (u32)
| count x (partition number u32, increasing, below 1,000,000 | root 32 bytes).

* **full**: the whole stamp (the checkpoint's, and a re-stamping lookup's record).
* **delta**: written by a remember: the roots of the partitions it changed or its entries cite. If the stamp in force
  was taken at generation `from` of the same router root, the delta extends it (the remember changed nothing else);
  otherwise it replaces it. A replaced stamp is partial but true: every root it names is a committed root, other
  partitions take the slow path.
* **clear**: no stamp.

## Entry fields

| Field | Type | Meaning | Checked on use |
|---|---|---|---|
| `key` | string | SHA-256 hex of `url` | equals `url_key(url)` and the key looked up |
| `url` | string | normalised link | re-normalising gives the same text |
| `title` | string | page title, at most 300 characters (+ `…`) | no control characters |
| `content_sha256` | string | SHA-256 of the page text as remembered | 64 lower-case hex |
| `topic` | string | topic the page was taught to | allow-listed, 1 to 6 levels |
| `docs` | array | the page's documents, in order (1 to 1,024) | see below |
| `fetched_at` | integer | Unix seconds of the remember | |
| `expires_at` | integer or null | Unix seconds; null = never stale | not before `fetched_at` |
| `hits` | integer | counted lookups folded into this entry | |

Each `docs` entry: `id` (document id), `partition` (file name `pNNNNNN.nxdbp`, allow-listed: documents never move
between partition files, compaction keeps them), `sha256` (SHA-256 of the document text when learned: a different
document under a reused id is never returned), `owned` (true when this cache taught it; only owned documents are
forgotten when the page changes), and since NXDB-38b `offset` (optional: the byte offset of the document's line in
the partition's `docs/jsonl` when it was taught). A lookup reads that line alone (whole verified chunks) and uses it
only if its id and text hash match; after a forget moved the line, the whole partition is read as before.

Example entry line (shortened hashes are for reading only; real values are 64 hex characters):

```json
{"key":"3f6c…","url":"https://example.org/launch","title":"Launch news","content_sha256":"a1b2…","topic":"web/news","docs":[{"id":240962,"partition":"p001315.nxdbp","sha256":"a1b2…","owned":true}],"fetched_at":1797112800,"expires_at":1799704800,"hits":3}
```

## `research-hits.bin` (NXDB-38b hit log)

Append-only, 40-byte records: the link key (32 bytes) and the epoch (u64 little-endian). A counted lookup appends
one record and syncs it instead of rewriting anything; the hits a lookup or remember reports are the entry's `hits`
plus its records of the current `epoch`. Since NXDB-38g a remember leaves the log alone; a **fold** (journal over
256 KiB, or log over 1 MiB) adds the current epoch's records to the entries, writes the new checkpoint with `epoch`
+ 1, then removes the journal and the log. Records of another epoch (left by a crash after that write) are ignored;
a torn last record is cut off by the next append and never counted. The log is read at most up to 2 MiB.

## Older formats

* `nxdb-research-v2` (NXDB-38b to 38e) and `nxdb-research-v1` (NXDB-38): one segment `research/entries` holding
  JSON `{"entries": [...], "state": {...}, "epoch": N}` (v1: no `state`, no `epoch`). Read whole (duplicate links
  and the stamp checked; each entry checked when used). The first remember, or a counted lookup that re-stamps,
  folds it into v3. A journal is never written beside a v1 / v2 file.

## Other files the feature touches

* Partition lines (`docs/jsonl`) of taught documents carry `"source"` (the normalised link, `link#part-N`, or a
  file name for [document import](../features/document-import.md)); see
  [nxdb-store-layout.md](nxdb-store-layout.md).
* `.research.nxdbp.tmp-<pid>`, `.research.journal.tmp-<pid>`: a checkpoint or a new journal being written (synced,
  renamed into place, folder synced on Unix).
* `edit.lock`: the store's edit lock, held by every writer (remember, counted lookup, fold).

## Changing it safely

Do not edit by hand: a changed byte fails a chunk check or a record hash and the cache refuses to load. To empty the
cache, delete `research.nxdbp`, `research.journal` and `research-hits.bin` together while no writer runs (learned
documents stay in the store; forget them by id). Back them up with the rest of the store folder, never one alone.

## Risks of misconfiguration

* Restoring an old `research.nxdbp` without its `research.journal` loses the links remembered since; restoring a
  journal beside another checkpoint refuses the cache ("the store is inconsistent") unless all its records are
  already folded. Restore the whole folder from one copy.
* Restoring an old cache beside newer partitions makes some lookups report forgotten text (`text` empty) or a
  changed partition (an error); remember the links again.
* Copying the files into another store: entries point at partitions of the first store; lookups then fail their
  checks.
