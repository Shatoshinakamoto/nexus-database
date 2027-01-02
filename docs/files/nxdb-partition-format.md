# `nxdb-partition-v1` file format

**What it is:** the on-disk format of an NXDB partition (row NXDB-10). **Where:** any path, usual extension
`.nxdbp`. **Read by:** `nxdb::partition::PartitionReader` (`nxdb ls`, `verify`, `cat`, `gguf export`) and, in
a web page, `site/examples/apps/partition-reader/nxdbp.js`. **Written
by:** `PartitionWriter` (`nxdb pack`, `gguf import`). Feature page: [features/partitions.md](../features/partitions.md).

## Layout

All integers little-endian.

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 8 | magic | ASCII `NXDBPRT1` |
| 8 | 4 | version | `1` |
| 12 | 4 | flags | `0` (any other value is refused) |
| 16 | 8 | manifest length `M` | 1..=64 MiB, and `24 + M` <= file length |
| 24 | `M` | manifest | UTF-8 JSON, below |
| aligned | ... | segment data | each segment at a multiple of the segment alignment (4096, or the partition attribute `segment_align`, below), in manifest order, after the manifest, not overlapping |
| gaps | ... | padding | every byte that belongs to neither the header, the manifest nor a segment is zero, also behind the last segment |

## Manifest (JSON, unknown fields refused)

| Key | Type | Rule | Meaning |
|---|---|---|---|
| `format` | string | `"nxdb-partition-v1"` | format name |
| `chunk_bytes` | integer | power of two, 65,536..=67,108,864 | chunk size for every segment |
| `segments` | array | <= 65,536 entries | segment entries, below |
| `root` | hex string | 64 lower-case hex | partition root |
| `attrs` | object string->string | <= 32 entries; keys 1..1024 bytes of `[A-Za-z0-9._-]`; values <= 1024 bytes, no control characters | partition attributes |

Segment entry:

| Key | Type | Rule | Meaning |
|---|---|---|---|
| `name` | string | 1..256 bytes of `[A-Za-z0-9._/:+-]`; no leading `/`, no empty, `.` or `..` parts; unique | segment name |
| `kind` | string | one of `extent`, `postings`, `vectors`, `graph`, `spatial`, `table`, `cache`, `tool`, `meta` | what it holds |
| `offset` | integer | multiple of the segment alignment (4096 unless `segment_align` says otherwise) | absolute file offset |
| `length` | integer | `offset + length` <= file length | bytes |
| `chunks` | array of hex | exactly `ceil(length / chunk_bytes)` entries | SHA-256 leaf of each chunk |
| `root` | hex | must equal the tree root of `chunks` | segment root |
| `attrs` | object | same rules as partition `attrs` | segment attributes |
| `frames` | array of objects | only with the attribute `codec=zstd`, then one per chunk; absent otherwise | stored form of each chunk, below |

A compressed segment (`codec=zstd`, written by `nxdb store build --compress zstd`) stores its chunks one after another
from `offset`. `length`, `chunks` and `root` still describe the uncompressed bytes. Each entry of `frames`:

| Key | Type | Rule | Meaning |
|---|---|---|---|
| `n` | integer | raw chunk: exactly the chunk's length; zstd: 1..=`chunk_bytes + chunk_bytes / 128 + 1024` | stored bytes |
| `z` | boolean | | `true` = zstd frame, `false` = the raw chunk (compression did not help) |
| `h` | hex | 64 lower-case hex | SHA-256 over the byte `0x04` and then the stored bytes, checked before the decoder runs |

The partition root covers `chunks`, `length` and `codec`, but not `frames`. A reader that cannot decode zstd can
compare the stored bytes with `h`, and must not call that a full check.

## Hashes

- chunk leaf = `SHA-256(0x00 || chunk bytes)` (the last chunk may be short)
- node = `SHA-256(0x01 || left || right)`; an odd node at any level is carried up unchanged; root of no leaves =
  `SHA-256(0x01)`
- segment leaf = `SHA-256(0x02 || kind as JSON (the word with its quotes) || 0x00 || name || 0x00 || length (u64 LE) || segment root || attrs JSON)`
- partition root = `SHA-256(0x03 || tree root of segment leaves || chunk_bytes (u64 LE) || partition attrs JSON)`

"attrs JSON" is `serde_json` output of a key-sorted map (for example `{"a":"1","b":"2"}`).

## Segment alignment (`segment_align`, NXDB-58.33c, 2026-12-19)

| Key | Type | Default | Allowed | Meaning |
|---|---|---|---|---|
| `segment_align` (partition attribute) | decimal string | absent = 4096 | `64`, `128`, `256`, `512`, `1024`, `2048`, `4096` in canonical form (no sign, no leading zero) | boundary every segment offset is a multiple of |

Written by `PartitionWriter::set_segment_align` (the embodied body uses 64 for checkpoints under 1 MiB of data);
`finish` always records the alignment the segments were placed with, and the attribute is covered by the partition
root, so it cannot be changed without breaking the root. Any other value, or an offset off the recorded boundary, is
refused as damage. A file without the attribute is byte-for-byte the old layout. Readers older than NXDB-58.33c
refuse a file with a smaller alignment (they check 4096): upgrade readers first. Smaller alignments are meant for
small files read with positional reads; files that are memory-mapped for tensor data keep 4096.

## Attributes written by `nxdb gguf import`

| Where | Key | Value |
|---|---|---|
| partition | `source_format` | `gguf` |
| partition | `source_len` | byte length of the GGUF |
| partition | `source_sha256` | SHA-256 of the GGUF (lower-case hex) |
| partition | `gguf.alignment` | GGUF tensor alignment |
| partition | `architecture` | `general.architecture`, when it is a plain word |
| `gguf/header` | `gguf.version` | 2 or 3 |
| `tensor/<name>` | `ggml_type` | ggml type id |
| `tensor/<name>` | `dims` | dims joined with `x` |
| `tensor/<name>` | `gguf.offset` | offset inside the GGUF data area |
| `tensor/<name>` | `tensor_bytes` | exact bytes of the tensor (known types) |
| `tensor/<name>` | `tensor_name` | original tensor name |

A tensor whose name does not fit the name rules is stored as `tensor-idx/<index>`.

## Writing a file

`PartitionWriter::create` writes a new path only (an existing file is refused). NXDB-38b adds
`PartitionWriter::create_replacing` for store files that are replaced whole (`edits.nxdbp`, `research.nxdbp`,
`imports.nxdbp`): it writes `.<file>.tmp-<pid>` (created new, never followed), syncs it, renames it over the target and syncs the folder (Unix;
on Windows NTFS journals the rename and std cannot open a folder). A reader sees the old file or the new one. The
file format is the same either way.

## Changing the format

Any change to the layout or hashes needs a new `version` and `format` name, a reader that refuses what it does not
know, and an entry in [SECURITY-LOG.md](../SECURITY-LOG.md). Approver: the repository owner.

## Risks of misuse

A partition is not signed yet: a matching root proves consistency, not origin (see the feature page). Large
`chunk_bytes` make each verified read touch more bytes; small ones make the manifest larger.
