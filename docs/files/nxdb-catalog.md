# Database catalog files: `catalog.nxdbp`, `catalogs/gNNNNNNNN.nxdbp`, `catalog.lock` (`nxdb-catalog-v1`, NXDB-59)

**What:** the root file of an NXDB database, a folder holding member stores (models with NXDB-60). The catalog lists
every file of every member with its size and Merkle root (partition files) or SHA-256 (other files), and chains each
generation to the one before it, back to the **genesis** catalog (generation 0). **Written by:** `nxdb db init`,
`nxdb db commit` (`crates/nxdb/src/catalog.rs`). **Read by:** `nxdb db verify / log / show`; the NXDB server
(NXDB-64) and replicas (NXDB-65) will open databases through it. Feature page:
[features/database-catalog.md](../features/database-catalog.md).

## Folder

| Path | What |
|---|---|
| `catalog.nxdbp` | the current catalog: the same bytes as the newest generation file |
| `catalogs/g00000000.nxdbp` | the genesis catalog (no members); its Merkle root is the database's lasting identity |
| `catalogs/gNNNNNNNN.nxdbp` | every later generation, eight digits, never rewritten |
| `catalog.lock` | empty file for an OS advisory lock while one process commits (released by the OS if it dies; deleting it while nobody commits is harmless) |
| member folders (for example `stores/wiki`) | each an `nxdb-store-v1` folder ([layout](nxdb-store-layout.md)) at the relative path the catalog names |

## Catalog partition

An ordinary partition ([format](nxdb-partition-format.md)): attribute `catalog_format` = `nxdb-catalog-v1`,
attribute `generation`, one `meta` segment `catalog/json` (1 MiB chunks, each SHA-256 checked when read), at most
256 MiB. Because it is a partition, `nxdb verify`, `nxdb ls` and `nxdb sign` work on it: signing the catalog signs
the whole database state it names.

## `catalog/json`

Strict JSON (unknown keys refused):

| Key | Type | Meaning |
|---|---|---|
| `format` | string | `nxdb-catalog-v1` |
| `database` | string | 1..64 of `[A-Za-z0-9._-]`, not starting with `.` |
| `generation` | u64 | 0 for genesis, then +1 per commit (below 1,000,000) |
| `created_unix_ms` | u64 | UTC milliseconds of the commit (the committing machine's clock) |
| `prev_root` | 64 hex or null | Merkle root of the previous generation's catalog; null only for genesis |
| `genesis_root` | 64 hex or null | Merkle root of generation 0; null only for genesis itself |
| `members` | array | at most 4,096, sorted by name |
| `members[].name` | string | 1..32 of `[a-z0-9_-]`, unique |
| `members[].kind` | string | `store` (other kinds refused until NXDB-60 adds `model`) |
| `members[].path` | string | relative, `/`-separated, 1..4 parts of `[A-Za-z0-9._-]`, no part starting with `.`, not `catalogs`, `catalog.nxdbp` or `catalog.lock`; no member inside another |
| `members[].router_root` | 64 hex or null | the store's router root when captured |
| `members[].files` | array | at most 1,000,000 per member, 4,000,000 in all, sorted by path, unique |
| `files[].path` | string | member-relative, 1..5 parts of `[A-Za-z0-9._-]`, no `.` or `..` |
| `files[].bytes` | u64 | file size |
| `files[].root` | 64 hex | partition Merkle root (`.nxdbp` files); exactly one of `root` and `sha256` |
| `files[].sha256` | 64 hex | SHA-256 of the bytes (every other file) |

Not listed by design: each member's `edit.lock` (no data) and `research-hits.bin` (a hit counter a read updates).

Example (placeholder roots):

```json
{"format":"nxdb-catalog-v1","database":"dbpedia-demo","generation":1,"created_unix_ms":1797152820000,
 "prev_root":"<64 hex: genesis root>","genesis_root":"<64 hex: genesis root>",
 "members":[{"name":"wiki","kind":"store","path":"stores/wiki","router_root":"<64 hex>",
   "files":[{"path":"edits-log.jsonl","bytes":2048,"sha256":"<64 hex>"},
            {"path":"parts/p000000.nxdbp","bytes":131072,"root":"<64 hex>"},
            {"path":"router.nxdbp","bytes":65536,"root":"<64 hex>"}]}]}
```

## Commit order

1. Take `catalog.lock`; read `catalog.nxdbp` and the newest generation file; refuse if they differ or a newer
   generation file already exists (no forked chains).
2. For each member: take the store's `edit.lock`, list its files (links, special files and folders deeper than 4
   levels refused; `.next` and temp files refused as unfinished writes), read every partition fully (every chunk
   checked) and hash every other file, release the lock.
3. Write `catalogs/g<next>.nxdbp` (no-clobber publish: temp file, sync, hard link), then replace `catalog.nxdbp`
   (temp file, sync, atomic rename, folder sync).

A crash before step 3 changes nothing; between the two writes `nxdb db log` reports `current_is_latest: false` and
commits stop until it is repaired (copy the newest generation file over `catalog.nxdbp`).

## Changing the format

A new format gets a new `format` name (`nxdb-catalog-v2`); readers refuse names they do not know. Adding member
kinds (`model`, NXDB-60) is a format change of this page and needs a CHANGELOG entry.

## Risks of misuse

* Editing `catalog.nxdbp` by hand breaks its chunk hashes (refused) or its chain (`nxdb db log` fails).
* A commit records what is on disk, verified: it does not judge whether the stores' content is wanted. Sign the
  catalog (`nxdb sign`) when its origin must be proven.
* Store edits rewrite files in place, so an older generation's files may be gone; `nxdb db verify --generation N`
  says which. Content-addressed snapshots that keep old files are a later step of NXDB-59.
