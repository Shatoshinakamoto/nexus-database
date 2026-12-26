---
name: neuro-synaptic
description: Neuro-Synaptic runtime (NNSR) and .nxn container plan, NNS ids, split with Rubik's Cube thread, results per task; NNS-1d partial (PR #389)
metadata:
  type: project
  modified: 2026-12-02T07:10:00.000Z
---

Owner asked 2026-11-30 to plan the Nexus Neuro-Synaptic Runtime and `.nxn` container (spec in
docs/architecture/rubiks-cube-runtime/nexus_neuro_synaptic_omnimodal_runtime_nxn_format_specification.md) against every
architecture and format, then start building. Thread "Plan Neuro-Synaptic runtime and container".

- Plan: `docs/roadmap/NEURO-SYNAPTIC-PLAN.md`. Ids NNS-<n> tasks (0..13), NNS-M mechanisms, NNS-D decisions, NNS-SR rules.
- Split agreed with Rubik's Cube thread (ids RCR-<n>, docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md): they own slice lattice,
  sessions, scheduler, mailbox, per-session adapters, cube folding, NUMA; NNSR owns gating, delta reuse, ThalamusMux,
  .nxn, fast paths, plasticity. Keep NNS engine edits inside run_dense_mlp_block / kernels to avoid conflicts.
- Decided: .nxn = profile-only signed sidecar; plasticity = .nxu overlay; gates off by default.
- PR #362 (NNS-0/NNS-1): gate in neuro_gate.rs, kernels in nexus-ternary-kernels/src/block_sparse.rs. Real Qwen2.5 0.5B
  Q8_0: block gating fails; element-level 50% holds quality, no speed. Merged.
- NNS-1b PR #370 (2026-11-30/12-01): input-major block-major Q8_0 FFN copies (sdown/sffn). Phi-4-mini: projections
  1.9x, whole token 8-15% faster, ppl +7-15% with one keep for all layers Merged. Each merge needs owner OK on a card.
- Split with OGEC thread 2026-12-01: OGEC owns output side (samplers, VAE, streaming); NNS keeps NNS-7, NNS-11, .nxn parser.
- NNS-4 PR #378 (merged): exact reuse caches (reuse_cache.rs; encode_image/embed_text), opt-in Whisper silent
  skip. Shipped ON by mistake; PR #380 (merged 2026-12-01) makes caches off by default (NNS-SR-1: every NNSR gate/cache off by default).
- NNS-6 PR #385 (merged): .nxn v1 in nxn.rs (Ed25519 via .nxu update key; kinds
  1/3/4/5 reserved+refused), engine.load_nxn, `nexus-runtime nxn profile|inspect`.
 
- PR #393 (2026-12-01): NNS-2 MoE expert gating,
  .nxn auto-load (NEXUS_NNS_NXN off|auto|path, NEXUS_NNS_NXN_TRUST),
  Merged. NNS-3 PR #395: NEXUS_NNS_EXPERTS=mass=f merged. PC: Qwen3-30B mass=0.8 40% faster, ppl flat (PR #400 docs).
- PR #405 (merged, card): NNS-13 GET/POST /v1/nexus/neuro(/set) + desktop Runtime->Speed tab; Granite 1,024-token mass 0.8 +2.6 %.
  PC Qwen3-30B: mass 0.8 safe / 0.7 fast (2.4x).
  NNS-5 PR #414 merged (2026-12-01, card): pred= gate-guided (Phi-4-mini 0.75 +4.2 %, 8.5 % faster),
  lpred= low-rank (negative).
  NNS-7 built (neuro_step_cache.rs, NEXUS_NNS_STEP_CACHE, off default), PR #426 merged 2026-12-01 with NNS-3 docs: SD2.1 512px 20 steps
  adaptive=0.1 1.95x, PSNR 25.7; 0.3 shows artefacts. 512px run ~85 min.
- Never commit a crate-wide `cargo fmt`. 
**How to apply:** start NNSR work from the plan's task table; measure quality vs gate off on a real model for every
gate. See [[native-runtime]], [[long-runs]].
- PR #447 (2026-12-02): NNS-10 matvec pool (NEXUS_MATVEC_POOL, 2-6%, identical) + NNS-11 frame reuse (NEXUS_NNS_FRAME_REUSE, SmolVLM 10fps tol16 1.36x) and exact Voxtral window reuse (1.95x). Cloud disk tight: training tests need 14 GiB free.
- PR #453 (2026-12-02): NNS-12 Hebbian write negative, not adopted (4/6 facts, wrecks general answers; LoRA lr 1e-3 6/6). 
- PR #454 (2026-12-02): NNS-8 ThalamusMux (neuro_thalamus.rs), duplex voice barge-in 17-34 ms; idle serve 0 CPU. Not wired to a route (no realtime socket yet).
- PR #455/#456 merged: NNS-9 elastic (NEXUS_NNS_ELASTIC=budget=G). #461 merged 2026-12-02: Q2A 2-bit copies (,bits=2) + .q2a sidecar (nexus-runtime elastic sidecar|verify, NEXUS_NNS_ELASTIC_SIDECAR); Granite 2 GiB ppl +9.9 %, 348 ms vs 574. 671B sidecar built+verified on PC (<pc-path>, 245 GB, 56 min); timed 2026-12-02: decode 2.2x faster, reads -40-65 %, first token +72 s, Windows WS still ~82 GB. PR #463 (VirtualUnlock; did not bound WS) open, waits behind multi-GPU PRs.
- 2026-12-05 NNS-9 part 3 on branch (commits 43c06de3, 477bd4b9, on PR #463 branch): Q2A LUT kernel 9.1->1.9 ms, Granite sidecar 249 ms (off 256), ppl unchanged; opt-in NEXUS_NNS_ELASTIC_COLD_START (ppl 12.40 vs 11.87, off by default). Merged to main 2026-12-05 (owner card; 5c997777; PR #463 auto-closed as merged). 671B PC re-run 2026-12-05 (run 212000Z_..._5c99777): not comparable (nexus-ollama held 16.5 GB, ~230 GB read); cold start -42 s first token but decode 2.4x slower. CLI now prints elastic counters (main, 2026-12-06). 2026-12-07 fair re-run blocked: owner deleted the fused 671B GGUF (fuse-671b\out) on 12-06; old sidecar ds671b.q2a is useless now. Next: new sidecar + off baseline + d/e against <pc-path> (~1.5 h PC; read the .nexus read-only, sidecar elsewhere on <drive>). Slotted last: 9router > drive-safety > NT verify > Develop > OGEC > NNS; OGEC thread messages NNS when free. After the NNS run, message "Restructure P2P-AI network for NEXUS nodes" (<internal-id>). PC permission guard needs a TYPED owner go-ahead to override an older typed pause (card taps don't count). desktop_tasks_server hard-link test fails pre-existing in cloud.
