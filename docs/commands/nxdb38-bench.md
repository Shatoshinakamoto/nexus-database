# `scripts/bench/nxdb38_bench.py`: research cache and document import, NXDB vs catdb (NXDB-38)

## Purpose

Runs NXDB's research cache and document import against catdb's through each one's command line, on copies of two
stores holding the same corpus, and prints one JSON object: wall time and peak RAM per call, what each wrote,
whether a re-import writes nothing, whether a changed page keeps one copy, and whether the context for a question
holds the fact and cites its link or file. Results: [research/nxdb38-research-import.md](../research/nxdb38-research-import.md); the NXDB-38b rerun (one-shot
writes): [research/nxdb38b-one-shot-writes.md](../research/nxdb38b-one-shot-writes.md).

```
python3 -I scripts/bench/nxdb38_bench.py --nxdb BIN --catdb BIN --docconv /ABS/nexus-docconv \
  --nxdb-store STORE_COPY --catdb-file CATDB_COPY --work NEW_DIR [--sections N] [--pages N] [--paragraphs N] [--seed N]
```

**Privileges:** normal user. **Writes** to both store copies (never point it at stores you keep) and creates the work
folder (mode 0700, must not exist).

## Flags

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--nxdb BIN` | path | required | | The `nxdb` program |
| `--catdb BIN` | path | required | | The `nexus-catdb` program (nexus-engine) |
| `--docconv PATH` | absolute path | required | must be absolute | `nexus-docconv`, passed to both as `NEXUS_DOCCONV_BIN` |
| `--nxdb-store DIR` | path | required | a COPY of an NXDB store with `ids.nxdbp` | Written to |
| `--catdb-file FILE` | path | required | a COPY of a catdb file | Written to |
| `--work DIR` | path | required | must not exist | Generated documents, pages and the LibreOffice profile |
| `--sections N` | int | 120 | >= 1 | Handbook sections (one fact each; the first 40 are asked) |
| `--pages N` | int | 60 | >= 1 | Research pages (one fact each, all asked; the first 10 are changed) |
| `--paragraphs N` | int | 30 | >= 1 | Paragraphs per page (~600 characters each) |
| `--seed N` | int | 38 | any | Random seed of the generated text |

## What it runs

1. Generates a synthetic handbook (fixed word list, one fact per section) as Markdown, converts it to docx with
   `pandoc` and to PDF with LibreOffice (`soffice --headless --convert-to pdf`, throwaway profile in the work folder),
   and times `nexus-docconv` alone on both.
2. Imports each file twice into both databases (`nxdb store import`, `nexus-catdb teach --file`).
3. Asks every database about the first 40 facts in two forms (a plain question and a phrase lookup) through
   `nxdb compose --render` and `nexus-catdb context`, and counts answers and citations.
4. Remembers every page in both research caches, looks every link up, asks about every page in both forms, then
   remembers 10 changed pages and checks one copy is kept.

## Environment, exit codes, output

Reads no environment variable; children get only `PATH=/usr/bin:/bin` and `NEXUS_DOCCONV_BIN`. Exit 0 with the JSON
on stdout; a failing step raises (non-zero exit, Python traceback on stderr). The JSON holds numbers only, no
document text.

## Security

Commands run with argument lists (no shell, CWE-78); question text is one argument; the converter is passed by
absolute path; only files this script wrote are read back. Development tooling only; nothing here ships.
Dependencies: Python 3 standard library, `pandoc`, LibreOffice.

## Examples

```sh
cp -a ~/stores/dbpedia /tmp/nx-copy && cp ~/stores/full.catdb /tmp/cat-copy.catdb
python3 -I scripts/bench/nxdb38_bench.py --nxdb target/release/nxdb --catdb ../nexus-engine/target/release/nexus-catdb \
  --docconv "$PWD/../nexus-engine/target/release/nexus-docconv" --nxdb-store /tmp/nx-copy \
  --catdb-file /tmp/cat-copy.catdb --work /tmp/nx38-work > bench.json
# Smoke run: 8 sections, 4 pages
python3 -I scripts/bench/nxdb38_bench.py ... --sections 8 --pages 4
```
