# NXDB-62: how much disk sharing identical tensors saves

2026-12-26, cloud container (4 cores), release build, store and files on a memory drive.

Files: `HuggingFaceTB/SmolLM2-135M` and `-Instruct` (`model.safetensors`), and `bartowski/SmolLM2-135M-Instruct-GGUF`
revision `09816acd5d99df7be770d85ea30822623dab342c` (all Apache-2.0).

| File | SHA-256 |
|---|---|
| base safetensors | 80521b40281d6ce74e35c9282c22539e75aa0ac8578892b2a59955ef78d55da1 |
| instruct safetensors | 5af571cbf074e6d21a03528d2330792e532ca608f24ac70a143f6b369968ab8c |
| Q4_K_M | 2e8040ceae7815abe0dcb3540b9995eaa1fa0d2ca9e797d0a635ae4433c68c2d |
| Q5_K_M | 731d0c9cf598dada9712242ceddcca88aa0502fc8f9b8f773917df9f9113463a |
| Q8_0 | 5a1395716f7913741cc51d98581b9b1228d80987a9f7d3664106742eb06bba83 |

Identical tensors (counted by a script over each file's tensor bytes):

| Set | Bytes | Held once | Saved |
|---|---|---|---|
| base + instruct | 538,060,032 | 538,060,032 | 0 % |
| Q4_K_M + Q5_K_M + Q8_0 | 357,011,712 (tensors) | 283,117,824 | 20.7 % |

The same three GGUF files through `nxdb share add`:

| Step | File bytes | New | Shared | Time | Store on disk after |
|---|---|---|---|---|---|
| Q4_K_M | 105,454,432 | 105,454,432 | 0 | 0.56 s | 107,139,072 |
| Q5_K_M | 112,103,776 | 70,076,512 | 42,027,264 | 0.48 s | 178,266,112 |
| Q8_0 | 144,811,360 | 112,944,736 | 31,866,624 | 0.61 s | 292,560,896 |

362,369,568 bytes of files take 292,560,896 bytes of disk: 19.3 % less, after about 4.1 MB of per-blob overhead.
Export of the Q4_K_M file took 0.25 s and was identical to the source.

**Verdict:** built as `nxdb share`. It gains disk use for someone who keeps several quantisations. It gains nothing
for fine-tunes of one base, and nothing on speed or accuracy. One small family was measured; a larger model or a
vision tower shared across variants may give a different share.
