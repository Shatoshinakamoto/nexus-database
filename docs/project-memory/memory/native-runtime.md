---
name: native-runtime
description: Native NEXUS runtime thread (NRT ids): what is native now, test model paths in the cloud box, open gaps, PC runs
metadata:
  type: project
  modified: 2026-12-01T14:55:00.000Z
---

Thread "Build full native NEXUS runtime" owns NRT-1..11 (plan docs/roadmap/NATIVE-RUNTIME-PLAN.md). Owner: Ollama/llama.cpp runs are mocks, not evidence.

Status 2026-12-01: NRT-3/4/7 + SkipHook merged in PR #431 (branch claude/project-thread-hn5ooy):
- NRT-4 batched MLA prefill (DeepSeek) bit-identical, 2.4-3.3x on DSC-V2-Lite. 671B from disk: batched SLOWER than token-by-token (260/346 s vs 176-197 s TTFT) and prefetch made it worse (472 s; token-by-token+prefetch no token in 25 min). So prefetch is opt-in (NEXUS_EXPERT_PREFETCH=1) and models > RAM/2 prefill token by token unless NEXUS_BATCHED_FORWARD=1. Faster 671B prefill needs fewer bytes read, not more readers. Run 2026-12-01_144858Z_runtime-deepseek-671b_169dfa6.
- NRT-7 SD 2.1-base multi-step (DDIM/UniPC, guidance, StepHook) native and wired into /v1/nexus/image/generate (feature docs/features/native-multistep-diffusion.md). Unblocks NNS-7 and OGEC samplers; SkipHook (pre-step U-Net skip) added at NNS's request. SDXL inexact in candle 0.11.1; SD 1.5 licence not on allow-list.
- NRT-3 Qwen3.5 Gated DeltaNet native (qwen35, qwen35moe); qwen3next still refused (grouped ssm_ba). docs/features/native-qwen35.md. Real 35B MoE not yet run (PC).

Cloud box model paths (not in repo): /home/user/models/deepseek/dsc-v2-lite.nexus, /home/user/models/real/sd21-base, /home/user/models/qwen35/Qwen3.5-0.8B-Q8_0.gguf. Disk is tight (~15 GB free); classifier refuses deleting model files.

NRT-5 (2026-12-02, PR #449 merged): SmolVLM (idefics3) + Qwen2-VL (qwen2vl_merger, M-RoPE) native; Qwen2.5-VL/Pixtral/LLaVA open. Models: /home/user/models/real/{smolvlm-256m-gguf,qwen2-vl-2b-gguf,voxtral-mini-3b-gguf}, pics /home/user/models/pics. Cloud disk ~6 GB free: training/growth tests need NEXUS_GROWTH_MIN_FREE_GIB=1 or they fail on the free-space floor (not a code fault).
NRT-8 (2026-12-02, PR #451 merged): Voxtral Mini 3B listens natively (audio_voxtral.rs, input_audio WAV parts, run --audio); clip /home/user/models/audio/jfk.wav; scipy wheel for refs in scratch pylib. Open: Qwen2-Audio/Ultravox/Gemma 3n audio, non-WAV.
Qwen3.5 35B-A3B on PC done 2026-12-02 (PR #452): passes natively, ~1 s/token, 52 GB peak; model at <pc-path> (unsloth Q4_K_M, sha 3b46d1...). '.cw' before </think> SETTLED 2026-12-06 (run 044324Z, main 92e4d639): llama.cpp writes it too on the same file; model quirk, not NEXUS. Owner allowed LM Studio's Vulkan llama-server CPU-only (-ngl 0 --device none) for that comparison. Trace tools: tests/qwen35_token_trace.rs + scripts/real/llamacpp_token_trace.py. No 35B float64 reference. PC had a rustc access violation once (plus earlier <drive> bit flip): possible hardware instability.
NRT-2b (2026-12-05, on main 128d675f): bert + nomic-bert embeddings native (nexus-ollama encoder.rs, runtime encoder_bert.rs, WordPiece via pinned tokenizers crate). Models: /home/user/models/embed/nomic-embed-text.gguf, fetch id all-minilm-l6-v2-gguf. Float64 ref tool bert_ref.py archived in run 201713Z. Open: cross-encoder rerank, nomic-bert-moe/Jina/ModernBERT, truncation not flagged in embeddings response.
LFM2 (NRT-3 short-conv) DONE on main 9e29c773 (2026-12-05): owner accepted LFM Open License v1.0 for testing only (fetch id lfm2-350m-gguf, --accept-licence lfm2-350m-gguf). Matches float64 ref (lfm2_ref.py in run 232729Z) within 2.1e-6. Open: LFM2-VL/MoE, 700M/1.2B unrun. Disk: stale target/release outputs (older than today) can be deleted to free space; full regression needs ~6 GB. Qwen2.5-VL 3B is qwen-research licence, 7B too big for cloud disk (~3 GB free).
Gemma 4 E2B/E4B + 26B-A4B native on main 2026-12-06 (533da8dd, docs/features/native-gemma4.md): E2B matches float64 ref 6.5e-7 (F16 transcode; default Q8_0 1.8e-3); 26B layout matches ref on synthetic fixture 3.5e-6. Ref tool gemma4_ref.py archived in run 110649Z (no K-quants). Real 26B DONE on PC 2026-12-06 (run 203606Z, CPU): Paris/42/Jupiter, same token ids as llama.cpp, ~2 s/token, 36 GiB peak, 3 min load; model at <pc-path> (fetch id gemma-4-26b-a4b-it-gguf). GPU run not done (no GPU path for it in the engine beyond one-tensor offload). Also fixed Ollama compat for 9router: /api/show for direct models, /api/generate with no prompt = load, keep_alive 0 = unload (7cb9901).
Remaining queue: desktop on native runtime + sweep benchmarks, hardening with dual cloud + PC runs. See [[long-runs]], [[rubiks-cube-runtime]], [[omnimodal-generative-cortex]].
