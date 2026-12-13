# NXDB-60a: a real model converted into keyed records, and what a verified row read costs

Plan row NXDB-60 ([plan](../roadmap/NXDB-ARCHITECTURE-PLAN.md), section 2.12). Raw numbers (numbers only):
[data/nxdb60/model-schema.json](data/nxdb60/model-schema.json). Feature page:
[features/model-schema.md](../features/model-schema.md); format: [files/nxdb-model.md](../files/nxdb-model.md).

## Question

Owner ask 2026-12-13 08:54Z: convert models into NXDB's own database-driven format (records read by key), not keep
model files as they are. Can a real GGUF become such records and come back byte for byte, and what does reading one
embedding row by key cost next to the memory-mapped file the runtime uses today?

## Setup

* Model: Qwen2.5-Coder-1.5B-Instruct Q4_K_M GGUF, 1,117,320,768 bytes, SHA-256 `cc324af0...933bb046` (the model of the
  NXDB-39 chat evaluation; Apache-2.0).
* Cloud box, 4 cores with SHA extensions, ext4. A 1.5B-model evaluation (NXDB-39) used about 3.4 of the 4 cores during
  every run here, so times are upper bounds and comparisons were interleaved (old / new alternated, six runs each).
* Commands: `nxdb model import / verify / show / row` (release build).

## Results

**Conversion.** 4.1 s, 42.7 MiB peak RSS. 31 partitions: 28 blocks (`layers/l00000..l00027`), `globals.nxdbp`
(output norm and head), `rows.nxdbp` (token embeddings: 151,936 rows of 864 bytes) and `model.nxdbp` (schema, 26
metadata keys including the 151,936-token vocabulary and 151,387 merges, padding). The folder is 1,118.5 MB, 0.1 %
over the source (chunk hashes and manifests).

**Byte identity.** `nxdb model verify` rebuilt the whole file from the records in 2.0 s (36 MiB RSS, nothing written)
with exactly the source's SHA-256. (A real `model export` to disk was not run because the box had 1.2 GB free while
the evaluation ran; export writes the same stream to a file and is covered by the unit tests.)

**Keyed row reads (1,000 random rows, seed 61).**

| Read | p50 | p90 | Checks |
|---|---|---|---|
| NXDB, table opened per read | 1,185 us | 1,211 us | chunk SHA-256 |
| NXDB, table held open, before the fix | 120 us | 142 us | chunk SHA-256 |
| NXDB, table held open, after the fix | 56 us | 69 us | chunk SHA-256 |
| The same rows straight from the GGUF (page cache, `pread`) | 0.5-0.9 us | 0.6-1.3 us | none |

All 1,000 rows were byte-equal to the GGUF's rows, before and after the fix.

**The fix (a finding that helps every store too).** `PartitionReader::read_range` and `copy_segment` cloned the
segment's manifest entry on every call, including its whole list of chunk hashes (2,003 strings for the row table).
They now find the segment by index and borrow it. Row reads went from 120 to 56 us p50 (2.1x). On the 241k-document
store, 300 composed contexts are identical before and after; warm compose time moved from 3.80-3.94 to 3.68-3.75 ms
median (small, within this box's noise).

## What this means

* Conversion works on a real model: NXDB now knows layers, roles, experts and row tables, and proves it can give back
  the exact source. This is the "true conversion" the owner asked for, for GGUF.
* A **verified** keyed read costs about 56 us per row: one 64 KiB chunk read and hashed (hashing 64 KiB is about
  40 us here). A memory map reads the same row in under 1 us but checks nothing. Per decoded token (one row) that is
  small next to decode time; for a 2,000-token prompt it would add about 0.1 s. NXDB-61 must close this before it can
  beat the memory-mapped path: a bounded cache of chunks already verified (hot tokens are few), prefetch by token id
  before the layer runs, or smaller chunks for row tables (a format change: 64 KiB is today's minimum).
* Nothing here makes inference faster yet; the runtime does not load model folders (NXDB-50 / 61).

## Reproduce

```sh
cargo build --release -p nxdb
nxdb model import qwen2.5-coder-1.5b-instruct-q4_k_m.gguf /tmp/m60/coder
nxdb model verify /tmp/m60/coder
nxdb model row /tmp/m60/coder token_embd.weight $(python3 -c "import random;r=random.Random(61);print(*(r.randrange(151936) for _ in range(1000)))")
```
