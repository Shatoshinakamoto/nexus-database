# Engram tables: texts or bytes kept under a number (NXDB-103)

## 1. Overview

An engram table is one file that keeps many small records under a whole number each. One record is read without reading
the others, so a table can stay on the drive. The idea comes from lookup memory for language models (DeepSeek's
"Engram", [arXiv 2601.07372](https://arxiv.org/abs/2601.07372)): facts that never change are looked up instead of being
computed. `nxdb` gives you the file and three commands. nexus-engine's converter from a dense to a three-tier model
(`nexus-ollama`, `moe_engram_converter.rs`) writes the same format, with vectors of 32-bit fractions as records. **No
program of this project reads such a table while a model runs**: [lookup-native.md](lookup-native.md) serves the tables
of a model from its own partitions, and the fact packs of nexus-engine's runtime are another format.

Module `crates/nxdb/src/engram_nvme_table.rs`, type `ColdNvmeEngramStore`.

## 2. How it works

```mermaid
flowchart LR
  A["engram put FILE KEY TEXT"] --> L["load and check the whole table"] --> N["write a new file, sync, rename"]
  G["engram get FILE KEY"] --> H["check the header"] --> B["binary search in the index"] --> R["read one record, check its hash"]
```

The file (format `NXENGM01`), all numbers little-endian:

| Part | Where | Content |
|---|---|---|
| Header | first 4,096 bytes | magic `NXENGM01`, version 1 (u32), page size 4096 (u32), record count, index offset, index length (u64 each), then the SHA-256 of `nxdb-engram-header-v1:` and these 40 bytes; the rest is zero |
| Records | from 4,096 | the bytes of each record, each starting on a new page of 4,096 bytes, sorted by key |
| Index | on a page of its own | 56 bytes a record, sorted by key: key, offset, length (u64 each), SHA-256 of the key's 8 bytes and the record |

* `get` reads the header and about log2(records) index entries (20 at most for a million records), then the one record. Before it says
  "not found" it checks the two records beside the place of the key, because their hashes cover the keys that led there.
* `put` reads the whole table, replaces or adds the record, and writes the table again under a temporary name beside it.
  After a sync the new file takes the old one's name, so a stop in the middle leaves the old table.
* Every record takes at least one page: a million records need 4 GB, which is more than the file limit. In practice a table
  holds up to about 130,000 short records.

| Limit | Value |
|---|---|
| One record | 16 MiB |
| Records | 1,000,000 |
| File | 512 MiB |

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Damaged header, index or record | The header hash is checked at every open, a record's hash before it is returned, every record before `put` writes the table again. A damaged record is an error, never a wrong answer, and a damaged key in the index is an error, never "not found" | NIST SI-7, CWE-345 |
| A file made to exhaust memory or to read outside its bounds | Sizes, counts and offsets are checked against the limits and the file length before memory is taken; loading a whole table refuses records that overlap and keys that do not rise, so it never takes more memory than the file is large | CWE-400, CWE-770, CWE-125, CWE-190 |
| Leaving the intended folder | A path with `..` in it is refused, for reading and for writing | CWE-22 |
| A half-written table after a stop | New file, sync, rename | CWE-459 |

`header_sha256_hex` in the answer of `inspect` covers the header only (the first 40 bytes: counts and places), not the records: two
tables with the same value can hold different texts. The hashes have no key: they find damage, not a person who changed the file on purpose and wrote new hashes. Nothing says
who made a table, so take one only from a place you trust. A table is written with the normal file rights of your
account; it is not encrypted. The commands write only the file that you name, and the folder above it when it is
missing. Following these standards is not a certification.

## 4. How to use it

```sh
nxdb engram put facts.nxengm 0x10 "Water boils at 100 C at sea level."   # key as hex or as a whole number
nxdb engram put facts.nxengm 17 @page.txt                                # the content of a file
nxdb engram get facts.nxengm 16                                          # the same key as 0x10
nxdb engram inspect facts.nxengm                                         # how many records, how many bytes
```

`get` prints `{found, key_hash, bytes_len, utf8}`. An unknown key is an answer (`"found": false`, exit 0), damage is an
error (exit 1), and a wrong key or a missing argument is a usage error (exit 2). For a record that is not text, `utf8`
is `null`: the command shows only its length, and a program reads the bytes with `ColdNvmeEngramStore::lookup_on_disk`.

## 5. Dependencies

None new: the standard library, `sha2` 0.10.9 and `serde` (both pinned in the workspace). CVE status: `cargo audit` of
2026-12-26 lists no advisory for the lock file.

## 6. Limitations & known risks

* **One writer at a time.** There is no lock: of two `put` commands at the same moment, one is lost. The file itself stays
  whole.
* `put` writes the whole table again, so filling a table record by record costs drive wear. A program should add all
  records in memory (`put_checked`) and call `save_to_path` once. These writes do not go to a wear ledger.
* There is no command to remove a record.
* A text on the command line can be seen in the process list of the computer. Use `@file` for anything private (CWE-214).
* Speed was not measured, and there is no comparison with the partitions of a store.

## 7. Troubleshooting

| Message | Meaning | What to do |
|---|---|---|
| `engram payload failed SHA-256 verification on disk` | this record is damaged | Take the table from a backup; other records can still be read |
| `the key was not found beside a damaged record, so it may be there: ...` | a record or index entry beside the place of this key is damaged, so "not found" would be a guess | Take the table from a backup |
| `engram record SHA-256 mismatch on load` | `put` found a damaged record and changed nothing | The same |
| `bad engram magic`, `invalid engram file size ...` | not an engram table, or cut off | Check the file name |
| `refused engram store path containing '..'` | the path leads upwards | Give the full path |
| `corrupt engram record bounds`, `corrupt engram data extent bounds`, `engram index bounds invalid` | the index names bytes that no table of `nxdb` can name | Do not use the file |
| `engram store exceeds 512 MiB cap` | the new table would be too large; nothing was written | Begin a second table |

Checked by `engram_nvme_table::tests` and `tests/fullstack_cli_persistence.rs`.
