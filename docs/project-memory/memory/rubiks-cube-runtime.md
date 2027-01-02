---
name: rubiks-cube-runtime
description: Rubik's Cube runtime thread: plan file, RCR ids, thread split, merged PRs through #443, next tasks
metadata:
  type: project
  modified: 2026-11-30T22:36:50.087Z
---

Owner specs live in docs/architecture/rubiks-cube-runtime/ (01-03 short + long forms, plus the NNSR/.nxn spec).
Plan: docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md, ids RCR-1..15, goals RCR-G1..G7. Feature page docs/features/rubiks-cube-runtime.md.

- Split agreed 2026-11-30: this thread owns the slice lattice, sessions, ring/work-stealing scheduler, mutation windows
  (mid-prompt inject), per-session adapters, cube folding, slice placement. Neuro-Synaptic thread owns sparse gating,
  predictive coding, ThalamusMux, .nxn (ids NNS-n, docs/roadmap/NEURO-SYNAPTIC-PLAN.md). "Load other model formats
  natively" thread owns direct GGUF/safetensors loading + desktop selector next to middleware proxy.
- RCR-1 (cube.rs: plan_layer_slices, CubeTile, cube_begin/advance/finish; engine forward_token_layers,
  forward_batch_layers, forward_batch_head) merged PR #360; RCR-2 part 1 cube_sched.rs merged PR #361.
- Owner decided 2026-11-30 (decision card): merge #361 AND every later RCR PR from this thread, lowest first, after
  rebase + local tests. Auto mode blocks gh merge without that; cite this decision.
- Honest stance in the plan: depth slicing alone adds no speed on one CPU; gains come from shared weight reads
  (forward_batch already does this), models > RAM (RCR-7), multi-device placement. Width sub-models are drafts only.
- RCR-2 benchmark #363: batched pass beat the sliced pipeline for dense; serving not switched to the ring.
 
  Real Qwen q8 in /home/user/models/qwen (ephemeral; from Ollama qwen2.5:0.5b blob).
- Cancel merged #381 (RunningRequest::cancel/Canceller, GenSession::cancel). Split 2026-12-01: "Add mid-prompt injection to every runtime" thread (MPI ids) owns turn markers, /api/chat inject, proxy + desktop inject box; "Plan the omnimodal generative cortex" thread (OGEC ids) owns barge-in, output rings, media samplers, using our inject/cancel.
- RCR-10 PC run 2026-12-01: batched whole pass fastest (52.5 vs 35.0 tok/s); pipeline gain only on NUMA/GPU/peers.
- PR #415 merged 2026-12-01: RCR-3 part 1 batched MoE + Gemma/Phi/Granite variants in forward_batch_layers + NNS gate honoured on batched prefill (per-item FFN when gate on).
- Merged also: #366/#369 inject mailbox + HTTP route, #371/#410/#420 per-session adapters + library + nexus_adapter on all chat routes, #419 image blocks in slices.
- PR #423 merged 2026-12-01: RCR-6 GenSession::checkpoint/rollback/fork (Clone of session, COW KV pages); HTTP undo + scheduler undo open.
- PR #427 merged 2026-12-01: RCR-8 early-exit self-speculation (NEXUS_SPECULATIVE=early-exit). Lossless on Qwen/Gemma2/Granite MoE but SLOWER than plain on CPU (verify costs as much as plain steps); off by default. NRT thread: 671B > RAM batched prefill slower, they gate it on RAM/2.
- PR #433 merged 2026-12-01: undo an injection (Injector::request_undo, POST /v1/nexus/sessions/{id}/undo, nexus_rollback frame; serial + scheduler, 8 checkpoints/request). MPI thread told (proxy/desktop undo theirs). Real test needs NEXUS_REAL_UNDO_MODEL.
- PR #436 merged 2026-12-01: RCR-14 report docs/reports/20261201-rubiks-cube-benchmarks.md, serve_bench, cube_bench_report.sh, KV telemetry in /api/ps. Granite MoE ring lead fixed by #438 (parallel experts in batch_moe_block, 15.7->28.7 tok/s).
- PR #439 merged 2026-12-01: RCR-13 part 1 desktop Runtime > Sessions tab (lanes, KV meter, /api/ps running/max_running). RCR-8 cheaper verify measured + parked (break-even at best).
- PR #443 merged 2026-12-02: serve --max-sessions N + desktop 'Chats served at once' (desktop never enabled batching before).
- Next: RCR-13 part 3 (slice/ring settings wait for ring serving), Windows click-through, RCR-7, RCR-9..12. Force-push is blocked: merge origin/main into the branch instead of rebasing.

**How to apply:** continue from the plan's task table; see [[native-runtime]], [[sweep-modes]].
