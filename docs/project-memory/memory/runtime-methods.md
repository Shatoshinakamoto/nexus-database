---
name: runtime-methods
description: Runtime methods plan (RTM ids), nexus-fit predictor, Q8 kernel lab, measured CPU efficiency facts
metadata:
  type: project
---

Thread "Brainstorm faster parallel runtime methods" (2026-12-05). Committed directly to main (owner rule 2026-12-05:
direct commits, unstable code in separate opt-in files).

- nexus-engine: docs/roadmap/RUNTIME-METHODS-PLAN.md (RTM-0..19, RTM-D/RTM-SR), registered in FEATURE_PLANS;
  research docs/research/runtime-methods-brainstorm.md; features/fit-predictor.md; commands/nexus-fit.md.
- Code (opt-in, delete file to remove): crates/nexus-runtime/src/bin/nexus-fit.rs (bandwidth probe + GGUF header
  facts -> fit + roofline tok/s, --eta), crates/nexus-ternary-kernels/examples/q8_kernel_lab.rs,
  tests/real/runtime/fit_predict_real.py.
- arena-nexus-engine: P2P-AI/08-runtime-fit-routing-and-assembly-lines.md (fit cards, host bandwidth budget,
  queue-sized clusters). P2P restructure thread told RTM-19 is theirs.

Measured (cloud 4 vCPU, runs 2026-12-05_142513Z_runtime-fit_66f341b, _143156Z_kernels-q8lab_66f341b):
- Native decode eta ~0.21 of bandwidth roofline (kernel-bound). Q8 kernel 9 GB/s vs 37 GB/s probe.
- Kernel variant A (exact, one hsum per row) 1.55x; B (int8 dot, llama.cpp style, 0.8% err) 1.8x. Not yet in engine (RTM-5 next).
- F16 models 3.9x slower than Q8_0; K-quants transcoded to Q8_0 (NFL-2); KV is f32.
- Batched width cost Qwen 0.5B: 2 tok 1.31x, 4 tok 2.04x, 8 tok 2.31x one step.
- One-eta cross-model prediction: median 16-18% error, worst 2.1x -> Auto must predict-then-confirm (RTM-D1).
- Test models fetched to /home/user/fitmodels via scripts/real/fetch_models.py (ephemeral).

- 2026-12-05 on main (03f40226, docs 84389097): fast_kernels.rs, NEXUS_CPU_KERNELS=classic|exact|fast|int8, default
  exact (bit-identical, 1.03-1.25x Q8, F16 4.1x -> RTM-7 done). fast 1.5-1.7x, same greedy tokens on 6 models but kept
  opt-in (RTM-D2); int8 1.7-1.95x, tokens differ 4/6. Batched multi kernel in engine matvec_tensor_batch: batch of 8
  costs 1.63x one step (was 2.98x). Runs 201459Z/203546Z/204149Z. Runtime suite 3 failures pre-existing (fourth-mode
  API 17v13, desktop_tasks_server, direct_load symlink test as root) - same with classic. Don't benchmark while compiling.

- 2026-12-06 latency thread (LAT ids, docs/roadmap/LATENCY-PLAN.md) owns spin_pool.rs (NEXUS_MATVEC_POOL default spin),
  attention_fast.rs, sampler top-k; it leaves fast_kernels.rs to RTM. Tok/s measured before its commit include old pool
  overhead. After it, q8_exact_multi is ~80% of prefill: batched-prefill kernel (RTM-6) is the biggest prefill lever.

- 2026-12-06 on main (c2d67a3d, merge ffa81903): transposed 8-way hsum in exact kernels (8 rows / 8 items per
  reduction, same add tree), NEXUS_EXACT_TRANSPOSED_HSUM=0 A/B. Decode 1.22-1.48x, prompt 1.19-1.30x, same tokens
  (run 201938Z). history_test.py run --kind must be unit|integration|e2e|eval|bench|scan|build|manual|other.
  master-roadmap-check currently fails on 15 pages from other threads (router9, weightpack, gemma4...) - not ours.

- Later 2026-12-06 (ff5e6742): PC 5900X found 8-rows decode slower. Switch now 0|1|rows, default 1 = decode sums 8 blocks
  of one row (in-order), batched keeps 8 items. PC: 1 = 0 within noise, rows -6-8 %; cloud: rows fastest. Default stays 1,
  rows per-machine via RTM-2 Auto later. Latency thread runs PC checks for us (exact_hsum_ab.py --settings 0,1,rows).

- 2026-12-07 (fbda864c, main 2c384db1): NEXUS_EXACT_TRANSPOSED_HSUM=auto + nexus-fit --kernel-pick (64 MiB synthetic,
  7 alternating rounds, 3 % guard toward 1). Cloud picks rows. PC slot requested from coordinator (owner rule 2026-12-07:
  coordinator schedules PC time; threads notify each other / coordinator instead of polling, keep working in cloud).

- PC run recipe (from latency thread): start_remote_control folder <pc-path> (never touch that tree);
  git worktree add --detach <pc-path> <sha>, remove after; CARGO_TARGET_DIR=<pc-path>;
  models <pc-path> (Qwen 0.5B Q8_0, SmolLM2 Q8_0); report as text, no names; archive in cloud with
  history_test.py add --machine pc --commit <sha> --redact <PC user> --when ... --passed/--failed --log, then
  scripts/bench_archive.py add --from-run <id> --category token-speed. Stop RC after. Wait for drive-safety thread's go.

**How to apply:** next code rows: PC check of auto pick, PC run of cpu_kernels_real.py, make auto default if PC agrees, RTM-6 c(W) in fit profile + scheduler, RTM-1 probe into
HardwareProfile, RTM-8 f16 KV, NEON/VNNI paths.
See [[native-runtime]], [[rubiks-cube-runtime]], [[mid-prompt-injection]].
