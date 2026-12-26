---
name: arena-suggestions
description: Audit of arena-nexus-engine suggestions vs nexus-engine (AR ids), what was built 2026-12-06, NXWP codec facts
---

Thread "Adopt arena-nexus-engine suggestions and compression" (2026-12-06). Owner asked whether ALL arena-nexus-engine
outline suggestions (incl. the tested compression method) were adopted, and to improve compression.

- Audit page: nexus-engine docs/research/arena-suggestions-audit.md. Ids AR-01..AR-20, AR-C1..C5. Arena NX-01..14 +
  ch.37 backlog + ch.42-53 + compression ch.11-41 each marked done/partial/gap/not adopted.
- Built on main (commit 5e1e03d1 + docs): AR-01 model-load singleflight (server.rs LoadTurn, load_flight_stats),
  AR-02 late prefix-cache lookup (engine.rs, late_hits), AR-C2 opt-in crate crates/nexus-weightpack (NXWP v1, CLI
  nexus-weightpack pack/unpack/verify/range/bench, --min-gain 0|1).
- Measured on real weights (cloud 4 vCPU): BF16 exponent entropy 2.6 bits, sign+mantissa 7.97 -> ~66% is the order-0
  ceiling; contexts (left/up/row/col) gain <=0.05 bit. NXWP Qwen2.5-0.5B 988 MB -> 0.663; SmolLM2 BF16 0.663 vs
  zstd-19+shuffle 0.676, xz6 0.709; Q4_K_M 0.959 -> 0.943 with K-quant field split; decode ~400 MB/s on 4 threads
  vs arena Python NXME 0.74 MB/s at the same ratio. Arena NXMC rank predictor only ~0.4% smaller on real q/k_proj.
- Later 2026-12-06 (pushed, merge 4f2c1b91): codec 13 bf16c (archival --min-gain 0, = arena NXMC win), codec 14 ref
  (duplicate tiles), repetition probe -> deflate. stories15M F32 0.515, Q8_0 0.386 (beat xz/zstd); Q4_0 0.476 still
  loses to xz 0.441. Cost gate: packed loading pays only when disk B < D*(1-ratio) ~130 MB/s. Docs features/weightpack.md.
- Owner follow-up 2026-12-06: catalogue ALL arena markdown (181 files incl. references/biollm brainstorm) as
  concrete/possible/speculative and run small cloud tests on the non-concrete ones.
- Done 2026-12-06 (main a94cf43d): docs/research/arena-ideas-catalog.md, 189 rows (58 done/49 concrete/37 possible/
  6 speculative/39 rejected), BioLLM wet-lab out of scope. Lab scripts scripts/real/arena_idea_lab.py (numpy Qwen2
  forward) + task_vector_lab.py, venv ~/venv-bench (numpy, tokenizers 0.22.1). Promoted: FP16 KV lossless (RTM-8),
  AR-21 int8 KV with centered keys, Hadamard-64 before 4-bit, NXWP delta-vs-base (~21%), top-1-prob escalation
  AUROC ~0.87. Closed: NX-17, R4 page bounds, sign-bit/projection scores, Fibonacci pages, low-rank full-FT deltas, NX-31.
- Coordinator relay: build promoted items opt-in on main, then keep working the concrete list. Done (main 3452268e):
  kv_store.rs + engine KvPageBuf pages, NEXUS_KV_DTYPE=f32|f16|int8c (default f32), MLA stays f32. f16 same tokens
  12/12, KV 50%; int8c ~28%, long prompts same, short drift. Decode 0.89-0.91x Qwen, ~0.5x SmolLM2 (pages widened to
  f32 per step) -> AR-21b direct-read kernel next. int8c centre must be added back on read.
- AR-21b done (main a996129b): kv_attention.rs reads f16/int8 pages in place, bit-identical; long decode vs f32
  Qwen 0.97/1.03x, SmolLM2 0.79/0.96x (f16 table gather is the remaining gap). Real models now at
  /home/user/realmodels: set NEXUS_REAL_MODELS + NEXUS_REAL_REQUIRE=1 (HOME can change -> silent skips).
- OWNER RULE 2026-12-06: implement only items whose benchmarks showed real gains; measure others first, drop if no
  gain. Measured winners left: Hadamard-64 before 4-bit, NXWP delta-vs-base, top-1-prob escalation. AR-03/10/18
  need a benchmark before any build.
- Owner "Go" 2026-12-06, results (main abd8d451): Hadamard Q4_0H built then REVERTED (engine ppl +1.6/+1.9% vs
  GGML Q4_0; lab baseline absmax/7 was weaker). AR-C6 `nexus-weightpack --base` delta (-21% real, container v2).
  L9 GenerationResult.confidence (engine AUROC 0.84/0.82). AR-10 spec auto-off (24 proposed, <15% accepted;
  early-exit 0.21-0.51x -> 0.86-0.92x). AR-03 not built (~4 us/token). AR-18 NEXUS_BATCH_PREFILL_BUDGET opt-in
  (stream 71 s -> 41 s in 4-prompt burst). Lesson: lab wins must be re-checked against the engine's real baseline.
- Disk: debug target grows to 50+ GB; build tests with CARGO_PROFILE_DEV_DEBUG=0, clear target/debug if full.
  Known pre-existing test failures: desktop_tasks_cover_slices_gpu_updates_and_media, links_leading_outside_the_models_folder_are_not_listed.
- Not adopted on purpose: Russian-doll/target sizes/VRF/ledger compression (arena itself says no arbitrary shrink).

- 2026-12-06 evening (main 4920eaf3): LAT-1 made f32 attention multi-threaded, compressed KV fell to 0.47-0.74x.
  Fixed: attend_compressed_heads split by query head over matvec_pool, KV head decoded into per-thread block then
  f32 kernel (LAT-3 AVX2) reused, F16C half decode (fast_kernels::try_halves_to_f32). Now f16 0.93-0.97x, int8c
  0.88-0.92x of f32 on long prompts (run 205242Z). F16C alone measured as noise until block decode landed.
  Test binaries: real tests use target/release -> ALWAYS rebuild release before a real run (one run invalidated).
- AR-06 measured, NOT built: 6.5x page over-charge with shared prompt, but batch only 15% slower when KV budget
  binds (8K), 0 at default 64K. AR-C4 NOT built: cloud disk ~2 GB/s vs break-even ~155 MB/s
  (scripts/real/ar_c4_cost_gate.sh; run on a slow-disk host before building).

- AR-07 done opt-in (main fd60bc06): NEXUS_KV_SWA_RECLAIM=1 / set_swa_reclaim; sliding caches drop pages older
  than window+64 before each step (reclaim_sliding at forward_token_layers / embeddings_block_layers /
  forward_batch_layers start), kernels get shifted length via view_len (bit-identical); deep rewind/global read fail
  closed; freed caches not put in prefix cache/linger. Gemma 4 E2B 1,443 tok: KV -41%, same tokens (run 213732Z).
  Gemma 4 E2B GGUF at /home/user/realmodels/gemma-4-e2b-it-gguf (Apache-2.0; ~6 tok/s prefill, 3.8K prompt = 11 min).
  Gemma 3 270M fetch needs --accept-licence: auto-mode blocked accepting it for the owner -> ask owner first.

**How to apply:** next gaps: NEON half decode for ARM, AR-C4 only on a slow-disk host (both wait for hardware).
P2P-AI/ and nexus-develop/ folders of arena belong to the P2P restructure and Develop threads.
