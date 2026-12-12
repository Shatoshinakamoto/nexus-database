# Routed store folder layout (`nxdb-store-v1`, NXDB-5b)

**What:** a folder holding documents and the router state as NXDB partition files. **Written by:** `nxdb store
build` (into a folder it creates). **Read by:** `nxdb store query`, `nxdb store batch`, `nxdb route-bench --store`
(`crates/nxdb/src/store.rs`). Feature page: [features/router.md](../features/router.md).

## Folder

| Path | What |
|---|---|
| `router.nxdbp` | partition with one segment `router/topics` (kind `meta`); attributes `store_format=nxdb-store-v1`, `sketch_bits`, `partitions`, and after a compaction `edits_generation` (the last edit folded in) |
| `parts/p000000.nxdbp` ... | one partition per shard (numbered in shard-name order); attributes `shard` (e.g. `Place/Stream/River/s000`, or `<topic>/nNNNNNN` for a partition `store teach` created) and `leaf` (its topic) |
| `sketch-sliced.nxdbp` (optional) | the sliced sketch written by `nxdb store slice` (NXDB-5c): every partition's sketch as rows, bound to this store state ([format](nxdb-sliced-sketch.md)) |
| `ids.nxdbp` | document id index (id -> partition), bound to the router root; written by `store build` (since NXDB-35), `store index-ids`, `store compact` ([format](nxdb-store-edits.md)) |
| `edits.nxdbp` (while edits are in force) | net teach / forget changes since the router was written; the commit point of each edit ([format](nxdb-store-edits.md)) |
| `edit.lock` | advisory lock file, one editor at a time ([format](nxdb-store-edits.md)) |

Only files named `p` + 6 digits + `.nxdbp` directly in `parts/` are opened; anything else is ignored. Every file is
an ordinary partition ([nxdb-partition-format.md](nxdb-partition-format.md)): chunk SHA-256s and a Merkle root, so
`nxdb verify`, `nxdb ls` and `nxdb sign` work on each of them.

## Segments inside a shard partition

| Segment | Kind | Content |
|---|---|---|
| `docs/jsonl` | table | one JSON object per line: `{"id": <u64>, "text": "<document>"}` |
| `router/sketch` | meta | the shard's word-pair Bloom filter (below); attributes `scheme=nxdb-wordpair-bloom-v1`, `bits_per_item` |

## `router/sketch` bytes (`nxdb-wordpair-bloom-v1`)

Little-endian: magic `NXDBWPB1` (8 bytes), bit count `m` (u64, a power of two, 64..2^34), hash count `k` (u32,
1..32), then `m / 64` u64 words. Items are word pairs: two lower-cased alphanumeric words joined by one space.
Hashes: FNV-1a 64 with seeds 1 and 2, double hashing `h1 + i * h2 mod m` for i in 0..k. Readers refuse a wrong
magic, out-of-range `m` or `k`, or a length that is not exactly `20 + m / 8` bytes.

## `router/topics` bytes

Little-endian: magic `NXDBTOP1`; word count (u32, at most 16 Mi); leaf count (u32, at most 1 Mi); each word as u16
length + UTF-8 bytes (at most 64 KiB); then per leaf: name (u16 length + bytes, allow-listed characters), document
count (u64), pair count (u32), pairs of (word id u32, count u32) with strictly increasing word ids. No trailing bytes.

## Edits (NXDB-35)

`store teach` and `store forget` replace one partition file copy-on-write and record the net change in
`edits.nxdbp`; `open` applies it to the topic counts and checks every edited partition's root
([features/store-edits.md](../features/store-edits.md)). `store compact` folds the edits into `router.nxdbp`.

## Changing the format

A new layout gets a new `store_format` value and a new magic; readers refuse values they do not know. Do not edit
files by hand: any byte change breaks the chunk hash and the store refuses to open.

## Risks of misuse

* Copying partitions between stores mixes topic counts from one store with sketches from another: rebuild instead.
  With edits in force, a replaced partition makes the store refuse to open.
* The store trusts whoever wrote the files. For stores from other people, check signatures (`nxdb verify --sig`)
  on `router.nxdbp` and every partition before opening.
* Document text is stored as given: do not build stores from data you may not redistribute when you plan to share
  them (DBpedia abstracts are CC BY-SA: keep attribution).
