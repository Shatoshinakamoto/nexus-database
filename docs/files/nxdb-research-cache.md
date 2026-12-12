# `research.nxdbp`: the research cache file (NXDB-38)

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
| `research_format` | `nxdb-research-v1` |
| `entries` | number of cached links |

and one segment `research/entries` (kind meta), JSON `{"entries": [Entry, ...]}`, sorted by key, unknown keys
refused at every level:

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
forgotten when the page changes).

Example (shortened hashes are for reading only; real values are 64 hex characters):

```json
{"entries": [{"key": "3f6c…", "url": "https://example.org/launch", "title": "Launch news",
  "content_sha256": "a1b2…", "topic": "web/news", "docs": [{"id": 240962, "partition": "p001315.nxdbp",
  "sha256": "a1b2…", "owned": true}], "fetched_at": 1797112800, "expires_at": 1799704800, "hits": 3}]}
```

## Other files the feature touches

* Partition lines (`docs/jsonl`) of taught documents carry `"source"` (the normalised link, `link#part-N`, or a
  file name for [document import](../features/document-import.md)); see
  [nxdb-store-layout.md](nxdb-store-layout.md).
* `research.nxdbp.next`: the file being written (synced, then renamed over the old one).
* `edit.lock`: the store's edit lock, held while the file is written.

## Changing it safely

Do not edit by hand: a changed byte fails the chunk check and the cache refuses to load. To empty the cache, delete
`research.nxdbp` while no writer runs (learned documents stay in the store; forget them by id). Back it up with the
rest of the store folder.

## Risks of misconfiguration

* Restoring an old `research.nxdbp` beside newer partitions makes some lookups report forgotten text (`text`
  empty) or a changed partition (an error); remember the links again.
* Copying it into another store: entries point at partitions of the first store; lookups then fail their checks.
