# Routed store folder layout (`nxdb-store-v1`, NXDB-5b; router v2 since NXDB-36)

**What:** a folder holding documents and the router state as NXDB partition files. **Written by:** `nxdb store
build` (into a folder it creates). **Read by:** `nxdb store query`, `nxdb store batch`, `nxdb route-bench --store`
(`crates/nxdb/src/store.rs`). Feature page: [features/router.md](../features/router.md).

## Folder

| Path | What |
|---|---|
| `router.nxdbp` | the router. **v2** (NXDB-36, written by `store build` and `store compact`): segments `router/leaves`, `router/word-index`, `router/words`, `router/parts` and, since NXDB-38i, `router/word-sums` (all kind `meta`, below) and attribute `router_format=nxdb-router-v2`. **v1** (stores built before NXDB-36, still opened): one segment `router/topics`. Both: attributes `store_format=nxdb-store-v1`, `sketch_bits`, `partitions`, and after a compaction `edits_generation` (the last edit folded in) |
| `parts/p000000.nxdbp` ... | one partition per shard (numbered in shard-name order); attributes `shard` (e.g. `Place/Stream/River/s000`, or `<topic>/nNNNNNN` for a partition `store teach` created) and `leaf` (its topic) |
| `sketch-sliced.nxdbp` (optional) | the sliced sketch written by `nxdb store slice` (NXDB-5c): every partition's sketch as rows, bound to this store state ([format](nxdb-sliced-sketch.md)) |
| `ids.nxdbp` | document id index (id -> partition), bound to the router root; written by `store build` (since NXDB-35), `store index-ids`, `store compact` ([format](nxdb-store-edits.md)) |
| `edits.nxdbp` (while edits are in force) | checkpoint of the net teach / forget changes since the router was written (since NXDB-38e rewritten only by a fold) ([format](nxdb-store-edits.md)) |
| `edits.journal` (while edits are in force) | NXDB-38e: hash-chained records of the edits made after the checkpoint; appending one is the commit point of each edit ([format](nxdb-store-edits.md#editsjournal-nxdb-38e)) |
| `edit.lock` | advisory lock file, one editor at a time ([format](nxdb-store-edits.md)) |
| `research.nxdbp` (optional) | NXDB-38 research cache checkpoint: cached links (NXDB-38g v3: sorted binary index + one entry per line) and the documents learned from them ([format](nxdb-research-cache.md)) |
| `research.journal` (optional) | NXDB-38g: research cache writes since the checkpoint (one hash-chained record per remember; folded into `research.nxdbp` at 256 KiB) ([format](nxdb-research-cache.md)) |
| `research-hits.bin` (optional) | NXDB-38b: counted research lookups since the last fold (40-byte records) ([format](nxdb-research-cache.md)) |
| `imports.nxdbp` (optional) | NXDB-38b: finished document imports by key, so an unchanged file is not converted again, also one that was cut at 1,024 parts ([format](nxdb-store-edits.md#importsnxdbp-nxdb-imports-v1-nxdb-38b)) |

Only files named `p` + 6 digits + `.nxdbp` directly in `parts/` are considered; anything else is ignored. With a v2
router:

* open reads only `router.nxdbp` (and `edits.nxdbp` / `edits.journal` when edits are in force): a partition file is
  opened when a question reads it, and its Merkle root must equal the root the router (or the committed edits) lists
  for it, or it is refused and named in `partitions_unreadable`. A whole file swapped for another valid partition is
  caught this way. Edited partitions are the exception at a full open that uses the sliced sketch: their own
  `router/sketch` bytes are read there, at the offset the committed edit recorded, and used only when they match
  the recorded SHA-256 (NXDB-38j; else the file is opened and its root and chunks checked at open, as before);
  their root is checked when a question reads them ([nxdb-store-edits.md](nxdb-store-edits.md)).
* a `pNNNNNN.nxdbp` file that neither the router nor the edits list makes open fail (`not listed by the
  router`): a planted partition is never picked up.
* a listed file that is missing keeps its place and is reported unreadable when a question needs it.

Every file is an ordinary partition ([nxdb-partition-format.md](nxdb-partition-format.md)): chunk SHA-256s and a Merkle root, so
`nxdb verify`, `nxdb ls` and `nxdb sign` work on each of them.

## Segments inside a shard partition

| Segment | Kind | Content |
|---|---|---|
| `docs/jsonl` | table | one JSON object per line: `{"id": <u64>, "text": "<document>"}`; since NXDB-38 a taught document may add `"source": "<citation>"` (a normalised link, `link#part-N`, or a file name with `#part-N`; 1 to 4,096 bytes, no control characters). Readers ignore an unknown key, so older binaries still read these lines (they just do not cite) |
| `router/sketch` | meta | the shard's word-pair Bloom filter (below); attributes `scheme=nxdb-wordpair-bloom-v1`, `bits_per_item`, and since NXDB-38b `items` (the word pairs the filter was sized for: a teach that appends extends the filter when the size for the new count is unchanged; a missing or inconsistent value only causes a rebuild) |
| `docs/hashes` (NXDB-38b) | meta | one 16-byte record per line of `docs/jsonl`, in line order: the first 8 bytes of SHA-256 of the document's text, then the line's byte offset (both u64 little-endian); attribute `scheme=nxdb-text-sha256-64-v1`. Teach finds a duplicate text through it (a key match is confirmed against the stored text). Readers check that the length is a whole number of records, the offsets strictly increase and stay inside `docs/jsonl`, and (before an append) that there is one record per line; anything else is treated as absent. Partitions written before NXDB-38b have none and get one on their next rewrite |

## `router/sketch` bytes (`nxdb-wordpair-bloom-v1`)

Little-endian: magic `NXDBWPB1` (8 bytes), bit count `m` (u64, a power of two, 64..2^34), hash count `k` (u32,
1..32), then `m / 64` u64 words. Items are word pairs: two lower-cased alphanumeric words joined by one space.
Hashes: FNV-1a 64 with seeds 1 and 2, double hashing `h1 + i * h2 mod m` for i in 0..k. Readers refuse a wrong
magic, out-of-range `m` or `k`, or a length that is not exactly `20 + m / 8` bytes.

## `router/leaves` (v2)

JSON (at most 256 MiB, unknown fields refused): `{"format": "nxdb-router-v2", "leaves": ["<topic>", ...],
"docs": [<documents per topic>, ...]}`. Names are allow-listed, unique and have 1 to 6 non-empty levels (NXDB-37;
the bench corpus uses three); the two lists have the same length (at
most 1 Mi topics). Topic numbers in the other segments are positions in this list.

## `router/word-index` and `router/words` (v2, `crates/nxdb/src/words.rs`)

The topic counts, stored per word instead of per topic, so open reads them as they are:

* `router/words`: entries sorted by word bytes, no duplicates. Each entry: varint word length, the word (UTF-8, at
  most 64 KiB), varint n (number of topics holding the word, 1..1 Mi), then n pairs of varint topic delta (the first
  is the topic number itself, later ones the gap to the previous, so topics are strictly increasing) and varint count
  (at least 1). Varints are LEB128, at most 10 bytes, no overflow.
* `router/word-index`: magic `NXDBWRD2`, u32 block count, u64 length of `router/words`, then for every block of 64
  entries (the last may be shorter) its u64 byte offset in `router/words` and its first word (u16 length + bytes;
  length 0 stands for 65,536, the longest word, which does not fit the field). Offsets start at 0 and strictly increase.

Block checks: bounds, UTF-8, sort order across blocks, the first word equal to the index entry, exactly 64
entries except in the last block, topic numbers below the topic count, counts at least 1, at most 16 Mi words.
Per-topic word totals are summed with saturation.

* **Router with `router/word-sums` (NXDB-38i, lazy):** open parses and checks the index (magic, block count,
  offsets increasing and inside the data, first words sorted) and reads the stored totals; `router/words` is NOT
  read. When a query first needs a block, the file chunks it spans are read through the handle opened at open
  (positional reads), each chunk's SHA-256 is checked against the verified manifest, and the block gets the checks
  above, once. A failed chunk or block is a sticky router error: the query that met it and every later one return
  an error (`router_error` in `store query` output, `store_damaged` over MCP, an error from compose, batch and
  concurrency). `store compact` reads the whole table, runs every check and compares the recomputed totals with
  the stored ones before it writes anything.
* **Router without `router/word-sums`** (written before NXDB-38i), or a platform without positional reads: every
  block is checked at open (on up to 4 threads) and any failure refuses the store (`router word table is not
  valid: ...`). `store compact` adds the segment.

## `router/word-sums` (v2, NXDB-38i)

JSON (at most 64 MiB, unknown fields refused): `{"format": "nxdb-word-sums-v1", "words": <entries in
router/words>, "pairs": <(word, topic) pairs>, "leaf_total": [<sum of the counts per topic>, ...]}` with one total
per topic in `router/leaves` order. Written last by `store build` and `store compact` (computed from the table they
write). A lazy open refuses the store when the label or the list length is wrong, the word count does not fit the
index's block count (64 per block, the last block 1..64), it is above 16 Mi, or the pair count is not between the
word count and words x topics. These totals are the naive Bayes class totals, so a lazy open uses them instead of reading
the whole table; they are compared with the table only at compaction (see the accepted risk in the
[security log](../SECURITY-LOG.md)).

## `router/parts` (v2)

JSON (at most 512 MiB, unknown fields refused): `{"format": "nxdb-router-parts-v1", "parts": [{"file":
"p000000.nxdbp", "shard": "Place/Stream/River/s000", "leaf": <topic number>, "bytes": <docs segment bytes>,
"sketch_bytes": <sketch segment bytes>, "root": "<64 hex Merkle root>"}, ...]}`. File names follow the allow-listed
pattern and strictly increase; `leaf` is in range; the shard name starts with its topic's name; the root is 64
hex characters; the number of entries equals the `partitions` attribute.

## `router/topics` bytes (v1)

Little-endian: magic `NXDBTOP1`; word count (u32, at most 16 Mi); leaf count (u32, at most 1 Mi); each word as u16
length + UTF-8 bytes (at most 64 KiB); then per leaf: name (u16 length + bytes, allow-listed characters), document
count (u64), pair count (u32), pairs of (word id u32, count u32) with strictly increasing word ids. No trailing bytes.

## Edits (NXDB-35)

`store teach` and `store forget` replace one partition file copy-on-write and record the change: since NXDB-38e
one record appended to `edits.journal`, folded into the `edits.nxdbp` checkpoint when the journal outgrows it;
`open` keeps the checkpoint's and each record's word changes as word-major edit word tables (NXDB-38h; before, it
replayed every change into the word table), adds their per-topic totals to the class totals, and checks every
edited partition's root ([features/store-edits.md](../features/store-edits.md)). A query adds a word's changes when
it looks the word up. The smoothing vocabulary size stays the router table's word count until the next compaction. `store compact` folds the edits into a new
v2 `router.nxdbp`; on a v1 store, or a v2 router without `router/word-sums` (NXDB-38i), it also rewrites the router
when there are no edits.

## Changing the format

A new layout gets a new `store_format` value and a new magic; readers refuse values they do not know. The v2 router
is marked by `router_format`; a reader that sees a value it does not know refuses the store. Binaries older than
NXDB-36 cannot open a v2 store: they stop with `missing segment router/topics` (nothing is misread). New binaries
open v1 stores by converting the counts at open (slower: 0.68 s on the bench store); `nxdb store compact` writes the
v2 router once. Do not edit
files by hand: any byte change breaks the chunk hash and the store refuses to open.

## Risks of misuse

* Copying partitions between stores mixes topic counts from one store with sketches from another: rebuild instead.
  With edits in force, a replaced partition makes the store refuse to open.
* The store trusts whoever wrote the files. For stores from other people, check signatures (`nxdb verify --sig`)
  on `router.nxdbp` and every partition before opening.
* Document text is stored as given: do not build stores from data you may not redistribute when you plan to share
  them (DBpedia abstracts are CC BY-SA: keep attribution).
