# NXDB-61: Lookup-native & MoE selective read benchmark (2026-12-16)

Measured with `cargo run --release --example nxdb61_bench` on a 33,554,592-byte synthetic GGUF
(16 MiB `token_embd.weight` with 4,096 x 4 KiB rows + 16 MiB 16-expert MoE layer `blk.0.ffn_gate_exps.weight`).

## Results

| Path | p50 | p95 | p99 | Notes |
|---|---:|---:|---:|---|
| `RowTable::read` (NXDB verified) | 427 us | 510 us | 623 us | Verifies 1 MiB chunk SHA-256 on read |
| Raw `seek + read_exact` (unverified) | 4 us | 6 us | 13 us | OS page-cache baseline, no hash check |

- **MoE top-2/16 selective read (`Model::read_expert` + `Model::selective_cost`):**
  - `dense = 0 B`, `selected = 2,101,248 B`, `needed = 2,101,248 B` (**6.26%** of model), 2-expert verified read = **15.18 ms**.

## Takeaway
As predicted in [NXDB-ARCHITECTURE-PLAN.md](../roadmap/NXDB-ARCHITECTURE-PLAN.md) §2.13, unverified local page-cache reads are faster (~4 us vs ~427 us) because they do no SHA-256 verification. NXDB's keyed reads win on **verified integrity** (every chunk checked), **selective MoE/lookup transfer** (6.26% of bytes for top-2/16), and **cross-drive / remote NXDB placement**.
