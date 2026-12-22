# Physics bounds for database-shaped model runtimes (NXDB-1)

2026-12-12. Produced with `nxdb bound` (crates/nxdb/src/feasibility.rs). These are **lower bounds on time**: real
runs are slower (attention over long context, kernel efficiency, scheduling). Raw JSON of every row was produced by
the commands below and can be regenerated at any time.

## Model

time per token >= max( 2 x active params / FLOP rate,
                       (always bytes + cached routed bytes) / RAM bandwidth,
                       uncached routed bytes / storage bandwidth )

The "no overlap" figure (sum of the three) is also reported. If the always-needed weights do not fit in the RAM
given to the model, the overflow is re-read from disk every token (`does_not_fit`).

## Presets

| Preset | Numbers | Source |
|---|---|---|
| `deepseek-v3` | always 16.6B, routed active 20.4B, routed total 653B | config: 58 MoE layers x 256 experts x (3 x 7168 x 2048); 8 routed experts per layer; 37B active total |
| `twil-8b` | 8.79B dense | Hugging Face card (GraniteForCausalLM) |
| `low-end-laptop` | 10 GB for the model, 40 GB/s, 3,000 MB/s NVMe, 150 GFLOP/s | typical 16 GB laptop (planning default, not measured) |
| `desktop-5900x` | 48 GB, 45 GB/s, 6,000 MB/s, 400 GFLOP/s | owner-class desktop; RTM PC runs measured memory-bound decode, eta 0.71-0.75 |
| `gpu-24gb` | 22 GB VRAM, 900 GB/s, 25,000 MB/s PCIe 4 x16, 80 TFLOP/s | typical 24 GB consumer GPU |

Bytes per parameter default 0.5625 (Q4_K, 4.5 bits). Use `--bpp 2.0` for bf16, `--bpp 1.0625` for Q8_0.

## Results (Q4, 32,768 generated tokens)

| Model | Machine | Bound by | Best-case tok/s | Best-case minutes per 32k tokens |
|---|---|---|---|---|
| deepseek-v3 | low-end-laptop | storage | 0.26 | 2,085 |
| deepseek-v3 | desktop-5900x | storage | 0.58 | 935 |
| deepseek-v3 | desktop-5900x, with an assumed hit rate of 0.9 (not measured; NXDB-PC-3) | memory | 2.29 | 238 |
| deepseek-v3 | gpu-24gb | storage (PCIe) | 2.26 | 242 |
| twil-8b | low-end-laptop | memory | 8.09 | 67.5 |
| twil-8b | desktop-5900x | memory | 9.10 | 60.0 |
| twil-8b | gpu-24gb | memory | 182 | 3.0 |

## What this means

* No file layout makes a 671B model instant on a laptop: it would read ~11.5 GB of experts per token.
* Skewed expert routing is the lever for big MoE models on a desktop. Its value depends on a measured hit rate.
* Reasoning benchmarks are generation-bound: a TwIL-8B LiveCodeBench problem (~19-33k reasoning tokens) costs about an
  hour on CPU and a few minutes on a 24 GB GPU. Plan LCB runs on the PC GPU (TWL-6).
* Retrieval is different: a routed query reads kilobytes to megabytes, so millisecond answers over terabyte stores are
  realistic. That is where NXDB aims "far fewer weights per answer".

## Reproduce

```sh
cargo build --release
for m in deepseek-v3 twil-8b; do for h in low-end-laptop desktop-5900x gpu-24gb; do
  target/release/nxdb bound --model "$m" --machine "$h" --tokens 32768; done; done
target/release/nxdb bound --model deepseek-v3 --machine desktop-5900x --hit 0.9
```
