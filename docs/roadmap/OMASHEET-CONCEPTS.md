# Omasheet concepts: rows for nexus-database (OMS plan)

Status: **Built** (2026-12-26): all six rows can be used from the command line; how, and how much each one gains, is in
[features/tables.md](../features/tables.md). The full plan, with the 17 concepts studied from
[omasheet](https://github.com/librasteve/omasheet) (MIT; ideas only, no code copied) and the rows of every repo, lives
in nexus-engine: [docs/roadmap/OMASHEET-CONCEPTS-PLAN.md](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/OMASHEET-CONCEPTS-PLAN.md). The shared `.nxs` sheet format (OMS-X1) is
specified once, in [nexus-engine docs/files/nxs-sheet-format.md](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/files/nxs-sheet-format.md); its first implementation is
`crates/nexus-sheet` in nexus-engine (OMS-E1, built 2026-12-21).

This page copies this repo's rows so they can be ticked here. Rule kept from the owner (2026-12-06, amended
2026-12-13): a row is built only where a measurement shows a gain on the speed / accuracy / usage triangle, and
anything kept that is slower is switchable.

## 3.2 nexus-database (OMS-D)

| Row | What | Measure | Status |
|---|---|---|---|
| OMS-D1 | Derived columns in NXDB pages: column formulas evaluated in strongly-connected order with row-direction (running totals OK, true cycles refused with the path) | Unit tests; derived page build time vs recomputing in the caller | **Built** 2026-12-26: `nxdb import --nxs`, `nxdb table`; stored columns answer 5.8 times as fast as calculating again |
| OMS-D2 | External views: NXDB store whose text manifest holds schema + formulas while rows stay in Parquet/CSV; schema drift reported both ways; CSV types inferred from a 10k-row sample into a cached columnar copy | Open time for a 1M-row CSV, first and second open | **Built** 2026-12-26: `nxdb view new`, `check`; drift is reported both ways; the measured opens are in the feature page |
| OMS-D3 | Exact `Decimal` and unit metadata per column ("value is not format") | Round-trip tests | **Built** 2026-12-26: exact fractions of up to 38 digits (`table/num.rs`), the unit is part of the column; round trip by test |
| OMS-D4 | `nxdb export --nxs` / `import --nxs`: a table as a diffable sheet for review and agent editing | Round-trip byte-identical | **Built** 2026-12-26: `nxdb import --nxs`, `nxdb export --nxs`, byte-identical by test |
| OMS-D5 | Compose/chat context keeps units and uncertainty on numbers (`21.3(4) ms`, not `21.3`) | Accuracy on a numeric QA set vs today's context (accuracy side of the triangle) | **Built** 2026-12-26: `nxdb store import` of a sheet, table or view; accuracy in the feature page |
| OMS-D6 | `nxdb explain` shows the precedents of a derived value (which rows/columns fed it) | Manual check | **Built** 2026-12-26: `nxdb explain FILE CELL --table`, checked by a test in `tests/table_cli.rs` |

## Shared rows

- OMS-X1: one `.nxs` format spec in nexus-engine; link it, don't fork it.
- OMS-X2: omasheet is credited as an idea source in [`CREDITS.md`](../../CREDITS.md) (**done** 2026-12-26).
- Agent checker loop (OMS-E6 / OMS-I3 / OMS-T2) is one shared registry; agree it with the Sheprd test rail (SHP-8)
  before building.
