# Routed store folder layout (`nxdb-store-v1`, NXDB-5b)

**What:** a folder holding documents and the router state as NXDB partition files. **Written by:** `nxdb store
build` (into a folder it creates). **Read by:** `nxdb store query`, `nxdb store batch`, `nxdb route-bench --store`
(`crates/nxdb/src/store.rs`). Feature page: [features/router.md](../features/router.md).

## Folder

| Path | What |
|---|---|
| `router.nxdbp` | partition with one segment `router/topics` (kind `meta`); attributes `store_format=nxdb-store-v1`, `sketch_bits`, `partitions` |
| `parts/p000000.nxdbp` ... | one partition per shard (numbered in shard-name order); attributes `shard` (e.g. `Place/Stream/River/s000`) and `leaf` (its topic) |
| `sketch-sliced.nxdbp` (optional) | the sliced sketch written by `nxdb store slice` (NXDB-5c): every partition's sketch as rows, bound to this store state ([format](nxdb-sliced-sketch.md)) |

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

## Changing the format

A new layout gets a new `store_format` value and a new magic; readers refuse values they do not know. Do not edit
files by hand: any byte change breaks the chunk hash and the store refuses to open.

## Risks of misuse

* Copying partitions between stores mixes topic counts from one store with sketches from another: rebuild instead.
* The store trusts whoever wrote the files. For stores from other people, check signatures (`nxdb verify --sig`)
  on `router.nxdbp` and every partition before opening.
* Document text is stored as given: do not build stores from data you may not redistribute when you plan to share
  them (DBpedia abstracts are CC BY-SA: keep attribution).
