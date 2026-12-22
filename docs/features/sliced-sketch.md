# Sliced sketch: the sketch path when sketches pass the RAM cap (`nxdb store slice`, NXDB-5c)

## 1. Overview

The hybrid router ([router.md](router.md)) finds documents holding a known phrase by testing each partition's
word-pair Bloom filter ("sketch"). Before NXDB-5c a store kept those filters in RAM, and when they exceeded
`--sketch-ram-mb` it dropped all of them and routed by topics only: on the DBpedia bench a known-item lookup then read
186 partitions and took about 380 ms instead of reading 1.7 partitions in 2.5 ms.

The sliced sketch keeps the same filters in one extra file, laid out so a query reads only the few rows its word
pairs hash to. It gives **the same candidate partitions** as the per-partition filters (4,000 of 4,000 bench queries
identical) and works two ways:

* **from disk** when the filters do not fit the RAM cap: 43 verified row reads per lookup, 4.9 ms p50 end to end
  instead of 380 ms, 100 % of known items found instead of 92 %;
* **in RAM** when they fit: one sketch pass takes 13 us instead of about 255 us, for 7 % more RAM, so it is the
  default whenever a sliced file exists.

Evidence: [research/nxdb5c-sliced-sketch.md](../research/nxdb5c-sliced-sketch.md).

## 2. How it works

```mermaid
flowchart LR
  B[nxdb store slice] -->|reads every partition's verified sketch| G[group by filter size m, merge small groups]
  G --> F[sketch-sliced.nxdbp: per group m rows x members bits]
  O[Store::open] --> D{sliced file present and matches the store?}
  D -->|yes, fits the RAM cap| R[rows in RAM]
  D -->|yes, over the cap| K[rows read per query, chunk-verified]
  D -->|no / stale| P[per-partition sketches if they fit, else topics]
  Q[query word pairs] --> H[k row numbers per pair per group] --> A[AND of rows = partitions that pass]
```

* **Build** (`sliced::build`): opens every partition, reads its filter header (m, k), groups partitions by (k, m),
  merges a group into the next larger size while that costs no bytes or while there are more than `--max-groups`
  groups, then for each group fills an m x members bit matrix (a smaller filter is replicated: row r takes its bit
  r mod m_p, exact because sizes are powers of two) and writes it as a segment. One group at a time is in RAM.
* **Open** (`Store::open_with`, `--sliced auto|one-shot|off|ram|disk`): in `auto` (default for batches, servers and
  MCP) a present sliced file is preferred; its rows go to RAM if they fit `--sketch-ram-mb`, else they stay on disk
  unless the per-partition filters fit (then those are used). `one-shot` (NXDB-36; default for `nxdb compose` with
  one question and `nxdb store query`) decides the same way but always reads the rows from disk: a process that
  answers one question never earns back the 25 ms it takes to load all 19 MB of rows (0.5 ms to open from disk on
  the bench store; one-shot `compose` 46 ms vs 65 ms in `auto`,
  [research](../research/nxdb36-fast-open.md)). A stale or invalid file is not used and the reason is reported
  (`sliced` field).
* **Query** (`Index::sketch_pass`): for each word pair and group, the k row numbers are computed with the same
  hashes as the filters (`router::bloom_index`); the rows are ANDed (RAM slice or `PartitionReader::read_range`,
  which verifies the 64 KiB chunk); set bits name the partitions that pass. One pass per query
  (`router::select_hybrid`).

Key types: `sliced::SlicedSketch` (open, `pass`, counters `rows_read`, `read_errors`), `sliced::SlicedUse`,
`sliced::build`, `sliced::check`, `Store::sliced` (status string), `BatchReport.sliced*` fields.

## 3. How it is secure

| Threat | Control | Where | Standard |
|---|---|---|---|
| Tampered or corrupted rows | every chunk SHA-256-checked when read (all at open in RAM mode, per row read on disk); partition Merkle root on open | `partition.rs`, `sliced.rs` | NIST SI-7, CWE-345 |
| Stale file from an older or different store routes on wrong filters | `parts_digest` binds the file to every partition's name and Merkle root; mismatch = refused | `sliced.rs` | NIST SI-7, CWE-345 |
| A bad row silently loses results | a row that fails its check makes that query keep every partition (the router then reads more, never less) and counts `read_errors` | `sliced.rs`, `router.rs` | CWE-636 avoided (fail-safe for recall) |
| Hostile sizes cause huge allocations or overflow | group count 1..64, m power of two 64..2^34, k 1..32, `words` consistent, segment length checked with checked multiplication, total <= 4 GiB, member lists ascending and in range and covering each partition once, all before rows are read | `sliced.rs` | CWE-20, CWE-190, CWE-400 |
| Overwriting a file by accident | build writes through `PartitionWriter` (temp file + no-clobber publish) and refuses an existing file | `sliced.rs`, `partition.rs` | CWE-367 |
| Path tricks | fixed file name; partition files from the allow-listed `parts/` listing | `sliced.rs`, `store.rs` | CWE-22 |
| Unbounded CLI input | `--max-groups` 1..64, `--limit-queries` 1..100,000, `--sliced` allow-list | `bin/nxdb.rs` | CWE-20 |
| Disk wear | `store slice` takes `--wear-ledger` like other writers (planned charge settled to the real size) | `bin/nxdb.rs` | NXDB-25 |

The file holds only filter bits derived from the store; it contains no document text.

## 4. How to use it

```bash
# basic: build the sliced file for a store (once, after `store build`)
nxdb store slice ~/rb-store
# then every command uses it automatically (auto mode): in RAM if it fits the cap, else from disk
nxdb store query ~/rb-store "Tomichi Creek which takes a westward course" --sketch-ram-mb 0

# check parity and latency against the per-partition filters on a query file
nxdb store slice-check ~/rb-store ~/rb-data/s200/queries-known-eval.jsonl

# advanced: fewer groups = fewer row reads from disk, more bytes (rebuild: delete the old file first)
rm ~/rb-store/sketch-sliced.nxdbp && nxdb store slice ~/rb-store --max-groups 1
# force a mode (fails if the file is missing or unusable): ram | disk | off
nxdb store batch ~/rb-store queries.jsonl --sliced disk
# one-question commands default to one-shot (rows from disk); ask for auto to load the rows into RAM
nxdb compose ~/rb-store "rivers of colorado" --sliced auto
```

The store reports its state in `store batch` (`sliced`, `sliced_rows_per_query`, `sliced_read_errors`) and in the
MCP `nxdb_store_list` tool (`sliced_sketch`).

## 5. Dependencies

No new dependency. Uses `sha2` =0.10.9 (already pinned; OSV clean 2026-12-12) through the partition format and for
`parts_digest`, and `serde`/`serde_json` (pinned) for reports.

## 6. Limitations and known risks

* Measured with the file in the OS page cache; on a cold HDD each of the ~43 row reads is a seek (about 350 ms per
  lookup, close to the topics fallback). Cold NVMe/HDD runs are a PC check (NXDB-PC-6). Mitigation: keep the store
  (or at least this file) on NVMe, or use `--max-groups 1` (28 rows per lookup).
* Disk mode serialises the sketch pass of concurrent queries on one store (one reader behind a lock, ~2.5 ms each).
* Build RAM is about twice the largest group; a sliced form over 4 GiB is refused.
* The file stays usable after `store teach` and `store forget`: the new filter of an edited partition overrides its old
  rows. `store compact` folds the edits and rebuilds the file (unless `--no-slice` is given). Only a change made around
  these commands, such as replaced partition files, makes it stale; then delete it and run `nxdb store slice`.
* Different `k` values in one store (mixed `--sketch-bits`) form separate groups; this works but costs more rows.

## 7. Troubleshooting

| Message / symptom | Cause | Fix |
|---|---|---|
| `sketch-sliced.nxdbp exists; remove it first to rebuild` | the build never overwrites | delete the file, run `store slice` again |
| `sliced: not used: stale: built from a different store state ...` | the store changed after the slice was built | rebuild the slice |
| `sliced sketch: ...` with `--sliced ram|disk` | forced mode and the file is missing, stale or invalid | rebuild, or use `--sliced auto` |
| `sliced: unused: sliced rows do not fit the RAM cap` | auto mode: the per-partition filters fit but the sliced rows do not | raise `--sketch-ram-mb` a little or force `--sliced disk` |
| `sliced_read_errors` > 0 | a row failed its hash check (disk changed or damaged) | run `nxdb verify <store>/sketch-sliced.nxdbp`, rebuild |
| `per-partition sketches do not fit the largest RAM cap` (slice-check) | the comparison needs the old filters in RAM | run slice-check on a machine with more RAM |

## 8. Test evidence

* Unit tests: `sliced::tests::{plan_merges_free_and_down_to_max_groups, words_reader_streams_little_endian,
  replicated_rows_answer_like_each_filter}`, `store::tests::sliced_sketch_parity_stale_and_tamper` (parity in RAM
  and disk for 1/4/64 groups, stale refusal, tampered row in both modes); `cargo test -p nxdb` 79 + 2 pass, clippy
  `-D warnings` clean (2026-12-12).
* Bench: [research/nxdb5c-sliced-sketch.md](../research/nxdb5c-sliced-sketch.md), raw JSON in
  [research/data/nxdb5c/](../research/data/nxdb5c/).
