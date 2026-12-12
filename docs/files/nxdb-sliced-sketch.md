# Sliced sketch file (`sketch-sliced.nxdbp`, `nxdb-sliced-bloom-v1`, NXDB-5c)

**What:** an optional file in a routed store folder that holds every partition's word-pair Bloom filter "on its side"
(one row per filter bit, one bit per partition in each row), so the hybrid router can run its sketch test from disk
or from a compact RAM copy. **Written by:** `nxdb store slice <store>` (new file only). **Read by:** `Store::open`
(`crates/nxdb/src/store.rs`) through `SlicedSketch::open` (`crates/nxdb/src/sliced.rs`), and by every command that
opens a store (`store query|batch|concurrency`, `compose`, `compose-batch`, `mcp`). Feature page:
[features/sliced-sketch.md](../features/sliced-sketch.md). Added 2026-12-12 for plan row NXDB-5c.

## Where it lives

`<store>/sketch-sliced.nxdbp`, next to `router.nxdbp` and `parts/` ([nxdb-store-layout.md](nxdb-store-layout.md)).
The name is fixed; it is never taken from file contents. A store without this file works exactly as before.

## Format

An ordinary partition file ([nxdb-partition-format.md](nxdb-partition-format.md)) with 64 KiB chunks (the smallest
the format allows, so each row read verifies as little as possible). `nxdb ls`, `nxdb verify`, `nxdb sign` and
`nxdb verify --sig` work on it like on any partition.

Partition attributes:

| Attribute | Value |
|---|---|
| `format` | `nxdb-sliced-bloom-v1` |
| `scheme` | `nxdb-wordpair-bloom-v1` (the filter scheme it was built from) |
| `parts` | number of partitions in the store |
| `groups` | number of groups, 1..64 |
| `parts_digest` | SHA-256 (hex) of `nxdb-sliced-parts-v1\n` followed by `<file name>\t<partition Merkle root>\n` for every partition file in store order |

Per group `i` (0-based):

| Segment | Kind | Attributes | Bytes |
|---|---|---|---|
| `router/sliced/g<i>/members` | meta | `members` | the member partitions' store indices, u32 little-endian, strictly ascending |
| `router/sliced/g<i>/rows` | meta | `m`, `k`, `members`, `words` | `m` rows of `words` u64 little-endian; row r, member j = bit (j mod 64) of word (j / 64) |

`m` is a power of two (64..2^34), `k` 1..32, `words` = ceil(members / 64). Row r of member j is bit (r mod m_j) of
partition j's own filter (m_j divides m), so the sliced test answers exactly like the original filters. Every
partition is a member of exactly one group.

## Checks on open (all before rows are read or trusted)

* format, scheme, `parts` equal to the store's partition count, and `parts_digest` equal to the digest of the
  store's current partition files and roots; otherwise the file is **stale** and not used. With a v2 router
  (NXDB-36) the roots are the ones the router lists, so this check opens no partition file; each partition read
  still checks its file's root against the same list;
* group count 1..64; per group: `m`, `k`, `members`, `words` in range and consistent, rows segment length exactly
  `m x words x 8` (checked multiplication), total of all groups at most 4 GiB;
* member lists ascending, in range, covering every partition exactly once;
* every chunk is checked against its SHA-256 when read (all at open in RAM mode, per query in disk mode).

## How to change it

Do not edit it. To refresh it after a store change, delete it and run `nxdb store slice <store>` again (the command
refuses to overwrite). Changing the layout means a new `format` value and a reader that accepts both; the old file is
then refused, never misread. Store owners decide whether a store ships with a sliced file; nothing in it needs a
separate approval because it is derived from, and bound to, the store's own verified files.

## Risks of misuse

* A stale file (store rebuilt or a partition replaced) is refused by the digest check, so the router falls back to
  the per-partition filters or to topics; the store reports why (`sliced: not used: stale ...`). Rebuild it.
* Copying a sliced file between stores does nothing harmful for the same reason.
* A changed byte is caught by the chunk hash: RAM mode refuses to open the store with `--sliced ram`, auto mode falls
  back; disk mode counts a read error and keeps every partition for that query (recall kept).
* The file costs disk space about equal to the filters it was built from (DBpedia bench: 19.4 MB for 18.1 MB of
  filters with the default `--max-groups 4`; 44 MB with `--max-groups 1`).
