# Document import (`nxdb store import`, NXDB-38)

## 1. Overview

Teach a whole document to a topic of an NXDB store: office files (doc, docx, odt, rtf, ppt, pptx, odp, xls, xlsx,
ods, csv, ...), PDFs and e-books (epub) are converted to Markdown by nexus-engine's isolated `nexus-docconv`;
Markdown (`.md`, `.markdown`) and text (`.txt`) files are read directly. The Markdown is split into heading-aware
parts of about 4,000 characters, each taught as one document with the file name as its source (`report.docx`,
`report.docx#part-2`, ...), so `compose` cites the file and part an answer came from.

This is catdb's document teach (nexus-engine NTI-71, `nexus-catdb teach --file`) on an NXDB store: same converter,
same format list, same part rules and citations. Importing the same document again writes nothing (teach's
duplicate rule, per part). Measured against catdb:
[research/nxdb38-research-import.md](../research/nxdb38-research-import.md).

## 2. How it works

```mermaid
flowchart LR
  F[document file] --> X{extension}
  X -->|md, markdown, txt| R[read as UTF-8, max 16 MiB]
  X -->|converter format| C[nexus-docconv - --format L --timeout S]
  C -->|stdin: bytes, stdout: Markdown| R
  R --> K[chunk_markdown: heading-aware parts, context line + Source line]
  K --> T[teach each part under one edit lock, source name / name#part-N]
  T --> O[report: topic, source, doc ids, new, parts, truncated]
```

* **Converter**: `nexus-docconv` (nexus-engine, NTI-45) parses the document inside its own isolated helper
  (seccomp CPU-parser profile, rlimits, no network) and writes Markdown. NXDB finds it at the absolute path in
  `NEXUS_DOCCONV_BIN`, or next to the `nxdb` program; never on `PATH`.
* **Parts** (`chunk_markdown`, ported from catdb `chunk_capped`): a heading starts a new part once the current one
  holds a quarter of the part size; a part that would exceed the size is closed at a line boundary; one over-long
  line is cut. Each part starts with `title › heading` and `Source: name`, so a part says where it came from when
  shown alone and two documents never share a part (the duplicate rule cannot merge them). At most 1,024 parts
  (`truncated` reports a longer document). Part size 500 to 12,000 characters (default 4,000): at most 48,000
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
| Links and folders as input | The CLI reads regular files only (no symlink, no folder) | CWE-59 |
| Interleaved writers | The import holds the store's edit lock across all its parts | CWE-362 |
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

From Rust: `Store::import_document(topic, name, markdown, chunk_chars)` and `ExternalConverter::from_env(timeout)
.convert(bytes, label)`. Every flag: [commands/nxdb.md](../commands/nxdb.md).

## 5. Dependencies

No new crate (std `process`, `thread`, `mpsc`). External program: nexus-engine `nexus-docconv` (feature `docconv`,
anydoc =0.2.5 inside its helper; OSV checked by nexus-engine on 2026-12-12, see its security log). The converter
client and the part splitter are ported from nexus-engine `crates/nexus-catdb/src/{docs,chunk}.rs` (same owner and
licence, MIT OR Apache-2.0).

## 6. Limitations and known risks

* Converter formats need `nexus-docconv`, which runs on Linux x86_64 only (Windows AppContainer path is nexus-engine
  NTI-70); elsewhere import reads Markdown and text files only.
* PDF tables: the converter can list table cells after the table text (nexus-engine NTI-72).
* Import speed: 120 parts take 0.94 s against catdb's 0.59 s, and a re-import that writes nothing 0.25 s against
  0.03 s: each part is its own committed edit (fix row NXDB-38b).
* Plain questions (not phrases) about a newly imported document may not route to it on a large store (fix row
  NXDB-38c).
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
