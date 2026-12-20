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

## NXDB-42 on a real model (2026-12-20)

nexus-engine `NexusEngine::attach_nxdb_encoder_cache(dir, max_bytes)` (engine d72d6e2a6) puts this crate's
`vision::EncoderCache` behind the engine's image encoder: key = (SHA-256 over the vision spec and every vision
tensor, SHA-256 of the decoded picture), value = the soft tokens as f32 bit patterns. Test
`crates/nexus-runtime/tests/nxdb_vision_cache_real.rs` with SmolVLM-256M-Instruct Q8_0 + its f16 projector:

| Check | Result |
|---|---|
| 8 generated pictures x 2 questions, greedy, vs the GGUF pair with no NXDB | 16/16 answers identical |
| First engine (question 1) | 0 hits, 8 puts |
| New engine over the same folder (restart), question 2 | 8 hits, 0 puts: the encoder did not run |
| Encoder vs cache hit, per picture | 1,543 ms vs 0.4 ms |
| All 8 entries corrupted, then asked again | counted as corrupt, re-encoded, same answer |
| `EmbeddingIndex` on mean-pooled real tokens, pictures + pixel noise (+-12) | recall@1 8/8 f32, 8/8 int8 |

Qwen2-VL (dynamic resolution) was not run: no such model in the cloud (PC-NXDB-42-2). Evidence: nexus-engine
`HistoryTest/runs/2026-12-20_212500Z_nxdb42-vision-cache_80d6b24`.
