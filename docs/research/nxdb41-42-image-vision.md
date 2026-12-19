# NXDB-41 / NXDB-42 measurements (synthetic data, Linux cloud box, release build, shared 4 cores)

Run: `cargo test -p nxdb --release --test nxdb41_42_measure -- --ignored --nocapture` (2026-12-19). No real model.

| Measure | Result |
|---|---|
| safetensors import, 512 MiB (64 x 8 MiB F16) | 1.20 s = 427 MiB/s |
| export + SHA check | 1.25 s = 411 MiB/s; sha match true; file byte-identical true |
| single 8 MiB tensor read, chunk-verified | 8.5 ms |
| latent cache hit (4x64x64 F16, 32 KiB) | 37 us |
| frame cache hit (600 KiB PNG) | 0.50 ms |
| encoder output hit (576 x 1152 F16, 1.3 MiB) | 1.17 ms |
| image put, 500 x 100 KiB | 0.70 s (1.4 ms each; includes a folder count per put) |
| adapter routing, 120 labelled prompts (10 styles) | 88/100 named correct, 20/20 no-style correctly none, 0 wrong picks |
| image recall@10, 10,000 images (100 clusters x 100), f32 | d512 s0.8: 1.000; d32 s0.8: 0.982; d32 s1.2: 0.704; d16 s1.2: 0.328 |
| same, int8 | 1.000 / 0.982 / 0.701 / 0.326 (4x fewer vector bytes) |

Cache hit vs recompute. Recompute times are ASSUMED, not measured (no GPU / model here): an SD 2.1 UNet step about
50 ms on a desktop GPU, a 1.3 MiB SigLIP-class encoder pass about 30 ms, a Wan-class video frame several seconds.
Source of the assumption: typical published figures; real = PC-NXDB-41-3 / PC-NXDB-42-1. Under these assumptions a
hit is 1000x cheaper than a step for latents (37 us vs 50 ms) and about 25x for encoder output (1.17 ms vs 30 ms);
resuming from step k saves k steps. Disk read speed here is a cloud disk and probably cached by the OS.

Verdicts. Built (gain on speed/usage): partition import with byte identity (usage: one verified file instead of loose
files), caches, content-addressed images (dedup), routing. Int8 vectors: a usage gain (4x) at equal recall on
this data, so kept as a switch; f32 stays default. Recall numbers measure a clustering fixture, not real CLIP
embeddings (PC-NXDB-42-2). Studied, not built: embedding-based adapter routing (extra model call, keyword routing
already has 0 wrong picks), ANN index (exact scan of 10^4 x 512 takes about 4 ms per query).
