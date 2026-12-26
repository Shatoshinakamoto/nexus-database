# Document import (`nxdb store import`, NXDB-38)

## 1. Overview

Teach a whole document to a topic of an NXDB store: office files (doc, docx, odt, rtf, ppt, pptx, odp, xls, xlsx,
ods, csv, ...), PDFs and e-books (epub) are converted to Markdown by nexus-engine's isolated `nexus-docconv`;
Markdown (`.md`, `.markdown`) and text (`.txt`) files are read directly. Sheets (`.nxs`) and table files are taught as one
sentence per row, so that numbers keep their units ([tables.md](tables.md)). The Markdown is split into heading-aware
parts of about 4,000 characters, each taught as one document with the file name as its source (`report.docx`,
`report.docx#part-2`, ...), so `compose` cites the file and part an answer came from.

This is catdb's document teach (nexus-engine NTI-71, `nexus-catdb teach --file`) on an NXDB store: same converter,
same format list, same part rules and citations. Importing the same document again writes nothing (teach's
duplicate rule, per part), and an unchanged file is answered from the import record without converting it again
(NXDB-38b), also one that was cut at 1,024 parts. All parts of one import are one committed edit. Measured against catdb:
[research/nxdb38-research-import.md](../research/nxdb38-research-import.md) and
[research/nxdb38b-one-shot-writes.md](../research/nxdb38b-one-shot-writes.md).

## 2. How it works

```mermaid
flowchart LR
  F[document file] --> H[import key: SHA-256 of topic, name, part size, label, converter identity, file hash]
  H -->|record in imports.nxdbp, every id still there| O
  H -->|no usable record| X{extension}
  X -->|md, markdown, txt| R[read as UTF-8, max 16 MiB]
  X -->|converter format| C[nexus-docconv - --format L --timeout S]
  C -->|stdin: bytes, stdout: Markdown| R
  R --> K[chunk_markdown: heading-aware parts, context line + Source line]
  K --> T[teach_many: all parts as ONE edit, source name / name#part-N]
  T --> I[record the import under its key]
  I --> O[report: topic, source, doc ids, new, parts, truncated]
```

* **Edit-only open**: the CLI opens the store with `EditStore` (no topic word table, no `parts/` listing, no
  sketches for topics of up to 64 partitions), see [store-edits.md](store-edits.md).
* **One edit**: every part goes through `teach_many`; each changed partition is written once, the log synced once
  and the edits file committed once. The result equals teaching the parts one by one.
* **Re-import fast path** (`imports.nxdbp`, layout in
  [files/nxdb-store-edits.md](../files/nxdb-store-edits.md#importsnxdbp-nxdb-imports-v1-nxdb-38b)): after a committed import the record
  `key -> (topic, name, ids, added ids, parts, truncated, cut)` is saved, bound to the router root, at most 10,000
  records (oldest dropped). The key is SHA-256 over length-prefixed fields: topic, citation name, part size, format
  label, converter identity (`text` for files read directly; else the converter's path, size and modification
  time) and the SHA-256 of the file. A later import with the same key answers from the record, but only when every
  id the record added is still in the edits' added ids and no other id it names was forgotten. Anything else (a
  forget, a compaction, a new router, a damaged record file) runs a normal import. The answer from the record says
  `truncated` as the first import did, so the command ends with exit 1 again. Only records that an nxdb before 2026-12-26
  wrote for a cut document are not used, because they could say `truncated` for a document that was whole: the next
  import converts it once more.

* **Converter**: `nexus-docconv` (nexus-engine, NTI-45) parses the document inside its own isolated helper
  (seccomp CPU-parser profile, rlimits, no network) and writes Markdown. NXDB finds it at the absolute path in
  `NEXUS_DOCCONV_BIN`, or next to the `nxdb` program; never on `PATH`.
* **Parts** (`chunk_markdown`, ported from catdb `chunk_capped`): a heading starts a new part once the current one
  holds a quarter of the part size; a part that would exceed the size is closed at a line boundary; one over-long
  line is cut. Each part starts with `title › heading` and `Source: name`, so a part says where it came from when
  shown alone and two documents never share a part (the duplicate rule cannot merge them). At most 1,024 parts
  (`truncated` is true only when text was left out; the command then warns and names the last document, so that you can
  import the rest as a second document). Part size 500 to 12,000 characters (default 4,000): at most 48,000
  bytes of text plus the context lines, under the 64 KiB document cap, so no part is ever cut (catdb allows 64,000
  characters and cuts parts at its 256 KiB cap).
* **Citation name**: the file name only (folders stripped, control characters removed, 512 characters), or
  `--name`; never a local path.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Parser exploits in hostile documents | NXDB never parses office formats; `nexus-docconv` parses in an isolated helper (Linux x86_64) started as a separate program | CWE-20, NIST SC-39 |
| Command injection | Fixed argument vector (`-`, `--format LABEL`, `--timeout S`), no shell; the label comes from an allow-list | CWE-78 |
| Planting a fake converter | Absolute operator-set path or the sibling of `nxdb`; a relative `NEXUS_DOCCONV_BIN` is ignored, `PATH` never searched | CWE-426, CWE-427 |
| Secrets reaching the converter | Its environment is cleared (only `SystemRoot` on Windows) | CWE-214 |
| Resource exhaustion | Input 32 MiB, Markdown 16 MiB (the converter is drained past the cap so it cannot block), error text 4 KiB, wall-clock limit with kill (1 to 600 s, default 120 s); the caller stops waiting at the limit even when a leftover process holds the pipes; at most 1,024 parts | CWE-400 |
| Document text leaking through errors | Only a sanitised refusal code leaves a failed conversion (`docconv-...`, `[a-z0-9:=,>_-]`, 96 characters); anything else becomes `docconv-failed` | CWE-209, CWE-532, CWE-117 |
| Local paths leaking into the store | Cited by file name only | CWE-200 |
| A secret in the citation name | A `--name` that is a link with a password, token, key or signature is refused before anything is stored | CWE-522, CWE-598 |
| Links and folders as input | The CLI reads regular files only (no symlink, no folder) | CWE-59 |
| Interleaved writers | The import holds the store's edit lock across all its parts | CWE-362 |
| A stale or forged import record answering for a changed file | The key covers the file's SHA-256, the converter's identity and every option; the record is bound to the router root; every id it names is checked against the committed edits before it answers | CWE-345, CWE-367 |
| A damaged or oversized import record file | Read with a size cap, strict JSON (`deny_unknown_fields`), at most 10,000 records; anything wrong is ignored and the import runs normally | CWE-20, CWE-400 |
| The converter's local path leaking | It is hashed into the key, never stored | CWE-200 |
| A crash between the import and its record | The record is written after the commit, best effort; a lost record only costs a normal re-import | CWE-662 |
| Prompt injection inside documents | Parts are shown by `compose` as reference data, with the source neutralised | OWASP LLM01 |

## 4. How to use it

```sh
# Converter: build nexus-engine's helper (Linux x86_64) and point NXDB at it
export NEXUS_DOCCONV_BIN=/opt/nexus/bin/nexus-docconv

nxdb store import ./store report.docx --leaf docs/finance
nxdb store import ./store notes.md --leaf docs/team --name team-notes.md --chunk-chars 2000
nxdb store import ./store manual.pdf --leaf docs/manuals --timeout 300 --wear-ledger ./wear.json

nxdb compose ./store 'When do the new laptops arrive?' --render   # cites report.docx#part-N
```

From Rust: `Store::import_document(topic, name, markdown, chunk_chars)` (or `EditStore::import_document_keyed`
with a key from `store::import_key`, checked first with `store::import_unchanged`) and
`ExternalConverter::from_env(timeout).convert(bytes, label)`. Every flag: [commands/nxdb.md](../commands/nxdb.md).

## 5. Dependencies

No new crate (std `process`, `thread`, `mpsc`). External program: nexus-engine `nexus-docconv` (feature `docconv`,
anydoc =0.2.5 inside its helper; OSV checked by nexus-engine on 2026-12-12, see its security log). The converter
client and the part splitter are ported from nexus-engine `crates/nexus-catdb/src/{docs,chunk}.rs` (same owner and
licence, MIT OR Apache-2.0).

## 6. Limitations and known risks

* Converter formats need `nexus-docconv`, which runs on Linux x86_64 only (Windows AppContainer path is nexus-engine
  NTI-70); elsewhere import reads Markdown and text files only.
* PDF tables: the converter can list table cells after the table text (nexus-engine NTI-72).
* Import speed (NXDB-38b, 2026-12-13, 241k-document store): 120 parts take 0.08 s (docx) and 0.20 s (pdf) against
  catdb's 1.0 s and 1.5 s; importing the same file again 4-5 ms against 35-177 ms.
* The converter's identity is its path, size and modification time, not a hash of the program: a converter
  replaced in place with the same size and time would answer from old records. Touch or move it when replacing it.
* A damaged record file, or one from before a compaction (another router root), is replaced by a new one holding
  only the next import: earlier files then take one normal re-import each.
* Re-importing a changed version adds the changed parts; the old parts stay until forgotten by id.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `nexus-docconv not found` | Set `NEXUS_DOCCONV_BIN` to its absolute path, or put it next to `nxdb` |
| `docconv-unavailable:platform` | The converter runs on Linux x86_64 only; convert elsewhere to Markdown and import the `.md` |
| `docconv-timeout` | Raise `--timeout` (max 600 s) or split the document |
| `docconv-needs-ocr:pages=...` | A scanned PDF: run OCR first |
| `docconv-failed` | The converter refused without a known code (its output is not shown, it may contain document text) |
| `store import takes .md, .markdown, .txt or a format nexus-docconv reads` | Unknown extension: convert first or rename a plain text file to `.txt` |
| `the document has no text` | Nothing with words after conversion |

## 8. Test evidence

* Unit tests: `store_import::tests` (part rules, citations, duplicate rule,
  `reimport_of_an_unchanged_file_skips_the_conversion`), `store_edit::tests::batch_teach_equals_one_by_one_and_edit_only_equals_full`.
* Benchmarks: [research/nxdb38-research-import.md](../research/nxdb38-research-import.md),
  [research/nxdb38b-one-shot-writes.md](../research/nxdb38b-one-shot-writes.md).
