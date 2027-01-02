---
name: latency-audit
description: Latency audit (LAT ids): spin pool, thresholds, PC results, two idea lists, open backlog, gotchas
metadata:
  type: project
---

Thread "Find latency improvements across source code" (2026-12-06). Plan docs/roadmap/LATENCY-PLAN.md (LAT-0..23,
LAT-16b, D1/D2); feature docs/features/latency-fast-paths.md; harness examples/latency_lab.rs (LAT_ONLY=prefill|pool|decode).
Idea lists: docs/roadmap/LATENCY-IDEAS.md (PC audit, 137, ids LAT-A*/B*/C*/P*/DX*) and
docs/research/latency-candidates.md (cloud, LC-01..74). Owner rule: list, test, ship only measured winners.

- Round 1: spin_pool.rs default (rayon dispatch was 47-97 us), attention head split + AVX2 exact kernel, top-k select, BPE ranks.
- PC (Ryzen 5900X, run 080904Z): 1.35-2.16x decode, 2.3-3.7x long prefill vs main, same tokens.
- PC round 1 (branch dv1a3z, merged): no LM head on prompt tokens, RoPE cache, padded pool atomics,
  NEXUS_MATVEC_SHARDS_PER_THREAD default 2 (no gain on 4 vCPU, 1.14x on PC), TCP_NODELAY. 12 threads slower than default.
- Cloud round 2: LAT-21 matvec parallel from 32 Ki elems with spin pool (SmolLM2 decode 44->75), busy pool -> inline;
  LAT-22 attention split from 1<<14; LAT-8 grouped q/k/v + gate/up built but opt-in (NEXUS_GROUP_PROJECTIONS=1, no gain 4 vCPU).
- LAT-23: faster decode exposed batched MPX-11 branch hang (scheduler runs ahead of wait() callbacks); fixed with bounded
  20 ms catch-up + closing leftover branch channels. If a batched-mode test hangs after a speed-up, suspect run-ahead races.
- Known suite failures (pre-existing): desktop_tasks_cover_slices_gpu_updates_and_media, links_leading_outside_the_models_folder.
- HistoryTest: run 080904Z archived twice; fixed 2026-12-06 (owner tapped yes) via HistoryTest/CHAIN-CORRECTIONS.csv:
  verify accepts a broken link only with both exact hashes + Git proof commit, prints a note. Never edit manifests;
  new entries need the owner's own yes (classifier blocks it otherwise; coordinator relay is not approval).
- PC round 2 done (run 103500Z_4b2c92c): LAT-21 confirmed (Smol 160 vs 120.5), LAT-22 mixed (kept), grouped projections
  +5-9% Smol decode only (opt-in; candidate: size-based default), pacing free, LAT-10 GQA sharing no gain (dropped;
  patch at <pc-path>). Tests 1,036 pass. docs-tests has 2 pre-existing FAILs from
  other threads (roadmap index links, features seven sections).
- LAT-11 on main 2026-12-06 (92d821fd): prefill attention all items at once, shards (KV head group, strided items);
  kernel -25% Smol / -12% Qwen at 1,578 tok; NEXUS_PREFILL_ATTN_ITEMS=0 A/B; test lat11_prefill_attention.rs.
  Runtime-methods thread is doing the transposed 8-way hsum in fast_kernels.rs (theirs); it will message when on
  main -> then one PC run for LAT-11 + hsum together. DONE (run 210000Z_ffa8190-2): LAT-11 PC prefill 1536 -17.6%
  Smol / -6% Qwen; RTM transposed hsum speeds prefill 13-20% but SLOWS PC decode 12-29% -> told RTM to limit it to
  q8_exact_multi; they'll message back, then re-check decode on PC. Cloud models now only in /home/user/fitmodels.
- Merge gotcha: after `git merge` conflicts in HistoryTest README/INDEX, resolve markers BEFORE `index` + push.
- Stream gate CHECK_EVERY 160->32 is a safety-gate change: deferred to owner (LAT-17).
- r4 PC (221000Z_7cf0781): RTM hsum setting 1 = old on 5900X, rows 6-8% slower; RTM owns the per-machine pick.
- 2026-12-07: LAT-D1 memo done (claude-ui Chat.tsx MemoMessage; tests/chat-render-bench.mjs: 50-turn script/reply
  159->40 ms). Sampler parallel softmax tried, ~1%, dropped (lab LAT_ONLY=sampler kept). PC slots: ask coordinator.
- 2026-12-07: LAT-9 MLA heads on pool (beccd10d, NEXUS_MLA_POOL=0 A/B, lab examples/mla_pool_lab.rs), same logits.
  Fetching DeepSeek-V2-Lite in cloud (--accept-licence) was BLOCKED by classifier: needs owner's own yes. Asked
  coordinator for a PC slot instead: slotted after 9router GPU -> drive-safety -> runtime-methods; the
  runtime-methods thread messages me = go. When done, message thread "Plan passive and public network training"
  (<internal-id>). LAT-D2 reviewed: no change (polls visibility-gated, no events).
- Owner approved DeepSeek licence 2026-12-07 ("Yes go ahead"); DSC-V2-Lite Q4_0 now in /home/user/fitmodels.
  LAT-9 real: decode 3.23 -> 3.98 tok/s (+23%), run 040500Z_beccd10. PC slot released.
- Open: LAT-9 MoE expert loop, LAT-14 server hop, buffers per token.
- Cloud box short decode varies ~30%: interleave A/B with env switches on one build.
See [[runtime-methods]], [[native-runtime]], [[long-runs]].
