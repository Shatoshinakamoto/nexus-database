# NXDB-53: site learning into NXDB stores (2026-12-19)

## Question

nexus-sitelearn (polite crawler, per-site refresh windows, SSRF guard, provenance ledger) wrote only into catdb.
Row NXDB-53 asks for an NXDB sink and for sitelearn's catdb tests to pass against an NXDB store, with learned
pages answered like NXDB-38 pages. Is NXDB a better target than catdb for the same pages?

## Audit of the earlier closure

The 2026-12-17 "done" named `nxdb_routes::handle_op` `sitelearn_sink` and `nxdb::knowledge::DocVersionStore`. No
`sitelearn_sink` exists on nexus-engine main, and sitelearn never called NXDB. The row was rebuilt.

## What was built (nexus-engine 8c6ff4b12)

- `crates/nexus-sitelearn/src/sink.rs`: `PageSink` (remember / teach / forget) with a catdb sink (unchanged) and
  an NXDB sink on `nxdb::store::EditStore` (`research_remember`, `teach_with_source`, `forget`). A new store is
  built from two seed documents (an NXDB router needs two topics) that are forgotten at once.
- `sitelearn.json` `sink` (`catdb` default, `nxdb`). Bundles and `.dbrt` export answer `catdb_only` under `nxdb`.
- Fixed error codes for NXDB text (`empty_text`, `not_found`, `nxdb`; CWE-209).

## Tests

`site_learning_e2e::learns_a_site_into_an_nxdb_store` runs sitelearn's catdb end-to-end flow (test site with
robots, secrets, noindex, oversize, redirect) with `sink: "nxdb"`: 5 pages learned, NXDB's composer answers the
turbopump question from the learned page, no secret or noindex text stored, a refresh after the window keeps one
copy per page, catdb-only features refused, `forget_site` empties the store. Whole sitelearn suite: 64 passed
(nexus-engine HistoryTest `2026-12-19_135143Z_sitelearn-nxdb53_1a07007`).

## Benchmark

Same pages through both sinks exactly as the learner writes part 1 (research cache, one copy per link), then one
question per page: a run of 8 plain words from the middle of the page; found = the returned context (4,096
characters for both) holds the run. Raw: [data/nxdb53/sink-bench.json](data/nxdb53/sink-bench.json).

| 541 pages | catdb | NXDB |
|---|---|---|
| found | 190 | **521** |
| write all pages | 4.04 s | **2.22 s** |
| store bytes | 11.6 MB | **5.9 MB** |
| question p50 / p95 | **1.91 / 2.58 ms** | 3.65 / 5.56 ms |

NXDB wins accuracy, write time and size; catdb answers faster (both are a few ms). Kept by the owner's triangle
rule (accuracy gain counts even when slower). catdb stays the default so nothing changes for existing setups.

## Limits

- Switching `sink` does not move pages already learned: re-learn or forget the site first.
- Bundles (SL-7) and `.dbrt` export (SL-9) stay catdb-only.
- Windows run: NXDB-PC-20.
