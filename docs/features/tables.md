# Tables with formulas, units and exact numbers (`nxdb table`, `nxdb view`; OMS-D1 to D6)

## 1. Overview

A plain-text sheet (`.nxs`) is a Markdown table with column types, units and formulas. nxdb can now:

- keep a sheet with its calculated columns in one checked file, and give the same sheet back byte for byte;
- put formulas over rows that stay in a CSV or Parquet file (a *view*);
- say which cells a value was made from;
- teach a table to a store so that every number keeps its unit and its uncertainty.

The sheet format is specified once, in nexus-engine:
[nxs-sheet-format.md](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/files/nxs-sheet-format.md). nxdb has
its own reader for it (no new dependency). Both programs give the same answers for the worked example, which a test holds.

## 2. How it works

```mermaid
flowchart LR
  N[sheet.nxs] --> P[read: columns, units, formulas]
  C[rows.csv / rows.parquet] --> V[view: columns packed by type] --> P2[calculate]
  P --> P2
  P2 --> T[table file .nxdbp: cells, stored results, sheet text]
  T -->|export --nxs| N
  P2 --> E[table show / check / eval, explain --table]
  P2 --> S[store import: one sentence per row]
```

- **Numbers** are fractions of whole numbers with up to 38 digits, so `0.1 + 0.2` is `0.3`. A result that does not fit any
  more becomes a rounded number; it is shown with `~` in `explain` and counted as `rounded`.
- **Units** (`ms`, `MB`, `tok/s`, `%`, ...) are part of the column. `Tokens / Seconds` gives `tok/s`; adding seconds to
  bytes is an error at that cell.
- **Uncertainty** `21.3(4)` means ± 0.4 and goes through a formula to first order.
- **Order**: formulas are calculated by what they read. A formula may read its own row before (`prev(Total, 0s)`), which
  makes a running total. A real circle is refused, with its path.
- **Views** name their row file in a comment, `// rows: ops.csv`. Column types that the view leaves open come from the first
  10,000 rows. The first open packs the rows into a copy next to the view (`NAME.nxs.cache.nxdbp`); the next opens read
  the copy until the view or the row file changes. A column that only one side has is reported (*drift*).
- **Stores**: `nxdb store import` writes one sentence per row, for example `Ops row 2: Host = laptop; Latency = 21.3(4) ms.`
  A long table is cut into parts, and an answer keeps only the sentences that fit the question. The header line of a
  Markdown table, and with it the units, gets lost there; a sentence carries them itself.

File layout: [files/nxdb-table-format.md](../files/nxdb-table-format.md).

### Measured (2026-12-26, cloud computer with 4 cores, release build)

| What | Result |
|---|---|
| Answer from a stored table (100,000 rows, 3 formula columns) | 0.047 s, against 0.274 s from the sheet (5.8 times faster) |
| Size of that table | 1,826,816 bytes, against 2,952,216 bytes of the sheet. Making it takes 0.413 s |
| View on a CSV file with 1,000,000 rows (28.6 MB) | first open 0.403 s, second open 0.121 s, without the copy 0.248 s. The copy has 9.1 MB |
| 100 questions about one number, 512 tokens of context | the number is in the context 100 times both ways. One line with machine, name, value, uncertainty **and** unit: 100 times with sentences, 0 times with a Markdown table |

| 40 of these questions, answered by Qwen2.5-1.5B-Instruct (Q4_K_M) | number, uncertainty and unit right: 37 with sentences, 7 with a Markdown table. The number alone: 37 against 22 |

The times are best of five runs while other programs used the computer too. The model run is one run with one small model on
made-up values.

How: [commands/nxdb-tables-bench.md](../commands/nxdb-tables-bench.md).

## 3. How it is secure

| Threat | Control |
|---|---|
| A sheet, CSV, Parquet or table file made to exhaust memory or time (CWE-400, CWE-409, CWE-674) | Caps on file size, rows, columns, cells, formula length and depth; a compressed page may not grow past its stated size |
| Wrong lengths or offsets in a Parquet or table file (CWE-125, CWE-190, CWE-789) | Every length is checked against the file before memory is taken; a test changes every byte of four files in turn |
| A CSV cell such as `=cmd()` that turns into a formula (CWE-1236, CWE-94) | Cells from row files are text or numbers, never formulas. The formula language has no file, network or program access |
| A view that reads other files (CWE-22, CWE-59) | Only plain relative paths at or below the view's own folder, checked again after links are resolved |
| Changed or stale results (CWE-354, NIST SI-7) | Every chunk is checked by its hash; `nxdb table check` calculates the stored results again; `view check --verify` compares the SHA-256 of the row files |
| Work lost by overwriting (CWE-367) | Every output is a new file. Only a view's own copy is replaced |

Table text in an answer is treated as untrusted data by the composer, like every document
([composer.md](composer.md)).

## 4. How to use it

```sh
nxdb import runs.nxs runs.nxdbp --nxs            # says byte_identical, errors, rounded
nxdb export runs.nxdbp --nxs > review.nxs        # the same sheet, for a diff or an agent
nxdb table show runs.nxdbp --sheet Runs --rows 0..20
nxdb table eval runs.nxdbp "Runs.Rate.estimate()"
nxdb table check runs.nxdbp                      # exit 1 when something is wrong
nxdb explain runs.nxdbp "Runs.Total[3]" --table

nxdb view new ops.csv ops.nxs --sheet Ops        # then add formulas with an editor
nxdb view check ops.nxs                          # drift, errors, time, copy used or not

nxdb store import mystore runs.nxs --leaf bench/runs
```

A header such as `Latency (ms)` in a CSV file gives the column `Latency` with the unit `ms`.

## 5. Dependencies

None added. zstd, sha2, serde and serde_json are the ones nxdb already pins.

## 6. Limitations and known risks

- Parquet: flat columns only; pages plain or with a dictionary; not compressed, Snappy or Zstandard. Lists, nested
  columns, gzip, Brotli, LZ4, delta encodings, INT96 and encrypted files are refused by name.
- The copy of a view is trusted by the size and change time of the row file. A file changed without changing either is seen
  only with `--verify`, which reads the whole file.
- The copy holds the rows a second time on the disk. `--no-cache` leaves it out.
- Uncertainties are first order and treat all inputs as independent.
- Text cells that hold a full stop and a space can split a row's sentence in an answer.
- Error values are shown as `#ERROR`; `table check` says why.

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `a cycle` with a path | One of the named formulas has to read `prev(...)` or something else |
| `the view and its row file do not fit` | The lines below it name the columns; change the view or make a new one |
| `must be a file in the view's folder or below it` | Move the row file, or make the view next to it |
| `GZIP compression is not supported` | Write the Parquet file with Snappy or Zstandard |
| `byte_identical: false` after an import | The sheet's rows were not lined up; the export has the same values in tidy columns |

## 8. Test evidence

`crates/nxdb/tests/table_cli.rs` (the commands as a person uses them) and the unit tests in `crates/nxdb/src/table/`; results in
the [security log](../SECURITY-LOG.md), entry of 2026-12-26.
