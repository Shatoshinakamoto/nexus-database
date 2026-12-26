# NXDB-82: Lookup rows (`NXDB-61`) read straight from low-bit blocks (2026-12-24)

**Question.** Plan row `NXDB-82`: can `NXDB-61`'s verified row lookup (`Lookup::read_row` and `Lookup::read_rows`) serve quantized low-bit blocks (`Q2_K` 84 B/row, `Q4_K` 144 B/row for `dim = 256`) directly without up-casting to `Q8_0` (272 B/row) or `F16` (512 B/row), and what does that save across partition size, chunk SHA-256 verification work, and throughput?

**Verdict.** **Yes — already supported natively in `nxdb::gguf::ggml_block` + `Lookup`, with clear batch and footprint gains.** Reading quantized blocks directly shrinks the verified `rows.nxdbp` partition to **1.45 MB** (`Q2_K`, **5.86x** smaller than `F16`, **3.13x** smaller than `Q8_0`) and **2.43 MB** (`Q4_K`, **3.49x** smaller than `F16`, **1.87x** smaller than `Q8_0`), cuts uncached 64-row batch verification time from **2.065 ms** (`F16`, `23.19` chunks) and **1.667 ms** (`Q8_0`, `19.06` chunks) down to **1.288 ms** (`Q4_K`, `15.12` chunks) and **0.997 ms** (`Q2_K`, `11.91` chunks), and raises warm cached `read_rows` throughput to **8.07M rows/s** (`Q2_K`) and **7.51M rows/s** (`Q4_K`) vs **6.29M** (`Q8_0`) and **5.63M** (`F16`).

## Method

- Runner: `cargo run --locked --release --example nxdb82_bench -- docs/research/data/nxdb82/study.json` (Windows x64 Ryzen 9 5900X).
- Table: synthetic `token_embd.weight` (`16,384 x 256`), imported via `model::import_gguf` into `rows.nxdbp` (64 KiB verified chunks).
- Workload: `20,000` single `Lookup::read_row` calls over a Zipf-distributed token stream (warm 64 MiB chunk cache + 400 uncached calls with `chunk_cache_bytes = 0`), plus `200` rounds of `Lookup::read_rows` (64 rows/batch).

## Measured Results (`docs/research/data/nxdb82/study.json`)

| Format | `ggml_type` | Row bytes | `rows.nxdbp` bytes | Warm `read_row` p50 / p95 | Warm batch-64 `read_rows` | Uncached `read_row` p50 / p95 | Uncached batch-64 mean | Uncached batch-64 verified |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `Q2_K` | `10` | **84 B** | **1,445,888 B** | 300 / 400 ns | **8,070,618 rows/s** | 44 / 49 us | **0.997 ms** | 11.91 chunks (`780,288 B`) |
| `Q4_K` | `12` | **144 B** | **2,428,928 B** | 300 / 400 ns | **7,507,331 rows/s** | 44 / 54 us | **1.288 ms** | 15.12 chunks (`991,232 B`) |
| `Q8_0` | `8` | 272 B | 4,530,176 B | 300 / 400 ns | 6,286,837 rows/s | 44 / 56 us | 1.667 ms | 19.06 chunks (`1,249,280 B`) |
| `F16` | `1` | 512 B | 8,466,432 B | 300 / 500 ns | 5,628,848 rows/s | 46 / 64 us | 2.065 ms | 23.19 chunks (`1,519,616 B`) |

## Takeaways

1. **Cold/uncached prefill batches scale linearly with chunk density:** because `Lookup::read_rows` verifies each distinct 64 KiB chunk once per window, packing `Q2_K` (84 B) or `Q4_K` (144 B) rows directly halves the number of chunks hashed on a 64-token batch compared to `F16` (**2.07x** faster uncached batch for `Q2_K`, **1.60x** for `Q4_K`), while avoiding lossy or memory-inflating transcodes.
2. **Isolated single-row uncached misses remain chunk-hash bound (~44-46 us):** on a completely cold single `read_row`, one 64 KiB chunk must still be read and SHA-256 verified regardless of row width (`84 B` vs `512 B`), so low-bit row storage pays off through **cache fit**, **storage footprint**, and **batched prefill**, not isolated uncached single-token lookups.
3. **Engine companion (`NXDB-80`):** keeping K-quant / low-bit weights natively on disk (`nexus-engine` `convert_repack` under `NEXUS_LOWBIT_NATIVE=1`) pairs directly with raw low-bit `Lookup` reads without adding a separate dequantization path inside `nxdb`.
