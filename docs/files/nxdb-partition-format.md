# `nxdb-partition-v1` file format

**What it is:** the on-disk format of an NXDB partition (row NXDB-10). **Where:** any path, usual extension
`.nxdbp`. **Read by:** `nxdb::partition::PartitionReader` (`nxdb ls`, `verify`, `cat`, `gguf export`). **Written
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
| aligned | ... | segment data | each segment at a multiple of 4096, in manifest order, after the manifest, not overlapping |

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
| `offset` | integer | multiple of 4096 | absolute file offset |
| `length` | integer | `offset + length` <= file length | bytes |
| `chunks` | array of hex | exactly `ceil(length / chunk_bytes)` entries | SHA-256 leaf of each chunk |
| `root` | hex | must equal the tree root of `chunks` | segment root |
| `attrs` | object | same rules as partition `attrs` | segment attributes |

## Hashes

- chunk leaf = `SHA-256(0x00 || chunk bytes)` (the last chunk may be short)
- node = `SHA-256(0x01 || left || right)`; an odd node at any level is carried up unchanged; root of no leaves =
  `SHA-256(0x01)`
- segment leaf = `SHA-256(0x02 || kind word || 0x00 || name || 0x00 || length (u64 LE) || segment root || attrs JSON)`
- partition root = `SHA-256(0x03 || tree root of segment leaves || chunk_bytes (u64 LE) || partition attrs JSON)`

"attrs JSON" is `serde_json` output of a key-sorted map (for example `{"a":"1","b":"2"}`).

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
