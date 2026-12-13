# `research.nxdbp` and `research-hits.bin`: the research cache files (NXDB-38, v2 since NXDB-38b)

## What it is and what reads it

One file in an NXDB store folder, written by `nxdb store research-remember` (and a counted `research-lookup`), read
by `research-lookup`, `Store::research_lookup`, `store::research_lookup_dir` and the MCP tool
`nxdb_research_lookup`. Absent until the first remember; an absent file is an empty cache. Feature page:
[features/research-cache.md](../features/research-cache.md).

## Format

An NXDB partition file ([nxdb-partition-format.md](nxdb-partition-format.md): chunk SHA-256 hashes and a Merkle
root) with:

| Attribute | Value |
|---|---|
| `store_format` | `nxdb-store-v1` |
| `research_format` | `nxdb-research-v2` (NXDB-38b; `nxdb-research-v1` files are still read and are rewritten as v2 by the next remember) |
| `entries` | number of cached links |

and one segment `research/entries` (kind meta), JSON `{"entries": [Entry, ...], "state": Stamp or absent, "epoch":
N}`, entries sorted by key, unknown keys refused at every level. `state` and `epoch` are NXDB-38b:

* `state` (the store-state stamp): `{"router_root": 64 hex, "generation": u64, "roots": {partition file: 64 hex}}`,
  the store state the entries were last checked against, with the root of every partition the entries cite. When
  the router root and the edits generation (read from the router and checkpoint manifests and, since NXDB-38e, the
  journal's record headers, no JSON parsed) still match, a lookup trusts the
  cited partitions' roots from here and reads nothing else of the store. Otherwise it takes the slow path (the
  router's partition list and the edits), which gives the same answer, and a counted lookup writes a new stamp.
* `epoch` (u64): the hit-log epoch (below).

Entry fields:

| Field | Type | Meaning | Checked on load |
|---|---|---|---|
| `key` | string | SHA-256 hex of `url` | equals `url_key(url)` |
| `url` | string | normalised link | re-normalising gives the same text |
| `title` | string | page title, at most 300 characters (+ `…`) | no control characters |
| `content_sha256` | string | SHA-256 of the page text as remembered | 64 lower-case hex |
| `topic` | string | topic the page was taught to | allow-listed, 1 to 6 levels |
| `docs` | array | the page's documents, in order (1 to 1,024) | see below |
| `fetched_at` | integer | Unix seconds of the remember | |
| `expires_at` | integer or null | Unix seconds; null = never stale | not before `fetched_at` |
| `hits` | integer | counted lookups that answered fresh | |

Each `docs` entry: `id` (document id), `partition` (file name `pNNNNNN.nxdbp`, allow-listed: documents never move
between partition files, compaction keeps them), `sha256` (SHA-256 of the document text when learned: a different
document under a reused id is never returned), `owned` (true when this cache taught it; only owned documents are
forgotten when the page changes), and since NXDB-38b `offset` (optional: the byte offset of the document's line in
the partition's `docs/jsonl` when it was taught). A lookup reads that line alone (whole verified chunks) and uses it
only if its id and text hash match; after a forget moved the line, the whole partition is read as before.

Example (shortened hashes are for reading only; real values are 64 hex characters):

```json
{"entries": [{"key": "3f6c…", "url": "https://example.org/launch", "title": "Launch news",
  "content_sha256": "a1b2…", "topic": "web/news", "docs": [{"id": 240962, "partition": "p001315.nxdbp",
  "sha256": "a1b2…", "owned": true}], "fetched_at": 1797112800, "expires_at": 1799704800, "hits": 3}]}
```

## `research-hits.bin` (NXDB-38b hit log)

Append-only, 40-byte records: the link key (32 bytes, the raw SHA-256 behind `key`) and the epoch (u64
little-endian). A counted lookup appends one record and syncs it (`fdatasync`) instead of rewriting
`research.nxdbp`; the hits a lookup reports are the entry's `hits` plus its records of the current `epoch`. A
remember, or a log over 1 MiB, adds the current epoch's records to the entries, raises `epoch`, writes
`research.nxdbp` and removes the log. Records of another epoch (left by a crash after that write) are ignored; a torn
last record (crash during an append) is cut off by the next append and never counted. The log is read at most up to
2 MiB. Deleting it while no writer runs loses only the hits counted since the last remember.

## Other files the feature touches

* Partition lines (`docs/jsonl`) of taught documents carry `"source"` (the normalised link, `link#part-N`, or a
  file name for [document import](../features/document-import.md)); see
  [nxdb-store-layout.md](nxdb-store-layout.md).
* `.research.nxdbp.tmp-<pid>`: the file being written (NXDB-38b: synced, renamed over the old one, folder synced).
* `edit.lock`: the store's edit lock, held while the file is written.

## Changing it safely

Do not edit by hand: a changed byte fails the chunk check and the cache refuses to load. To empty the cache, delete
`research.nxdbp` while no writer runs (learned documents stay in the store; forget them by id). Back it up with the
rest of the store folder.

## Risks of misconfiguration

* Restoring an old `research.nxdbp` beside newer partitions makes some lookups report forgotten text (`text`
  empty) or a changed partition (an error); remember the links again.
* Copying it into another store: entries point at partitions of the first store; lookups then fail their checks.
