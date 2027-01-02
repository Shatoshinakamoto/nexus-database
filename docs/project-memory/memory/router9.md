---
name: router9
description: 9router port into nexus-engine (new 9router tab + nexus-router9 crate); root causes found, decisions, status
---
Thread "Port 9router routing into NEXUS Engine" (2026-12-06).

- Owner 2026-12-06: KEEP the existing desktop Router tab as is; add a NEW separate "9router" tab. The old Router tab
  was only "9router-style" (combos in localStorage, no enforcement), not a real port.
- Upstream studied: decolua/9router v0.5.128 (MIT), clone in /tmp/upstream/9router (cloud box, not kept).
- Root causes reproduced in cloud (Ollama 0.40.21 + real 9router + real Claude Code 2.1.337):
  1. 9router sends no num_ctx/keep_alive to Ollama -> Ollama default ctx (4096 when VRAM<24 GB) -> Claude Code's
     ~12k-token prompt cut to ~2k: model never sees tools, answers nonsense, every prompt "fails".
  2. FETCH_CONNECT_TIMEOUT_MS=60 s for response headers; Ollama sends headers only after load+prefill -> big model
     cold load aborted at 60 s, retried 4x, account locked 30 s, next combo model loads (evicting) -> load/stop loop,
     client sees nothing for minutes (6m40s measured).
  3. Round robin over local models with one fitting in memory unloads/loads every request.
  4. Smart combo uses a cloud router model by default; local-only setups silently fall back to order.
- Plan: crate crates/nexus-router9 (lib + bin), opt-in nest in nexus-proxy under /r9 when NEXUS_ROUTER9=1.
  Provider registry registry/router9-providers.json (API-key providers only; OAuth/web-cookie impersonation left out).
- Develop thread keeps the Claude connectors list; told them registry is on main.
- 2026-12-06 DONE on main 311e1e0a (+ runs 691a7a1d): crate, /r9 nest, 68-provider registry, 9router tab
  (views/Router9.tsx, bridge r9* actions, r9ConfigSet approval). Runs HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0
  (-2..-6): Claude Code A/B (9router fail, NEXUS pass), slow-load, round robin, modes, Hermes (3B passes only via NEXUS;
  1B fails both = model quality). Hermes needs >=64K ctx: set max_num_ctx 65536, models trained >=64K (llama3.2 ok,
  qwen3 40K refused). Harness scripts archived in those runs' artifacts/tools.
- Owner 2026-12-06 (2nd ask): warm pool of N local models kept loaded (planned from RAM/VRAM), jev-like router
  model, big models delegating to small ones (swarm), benchmark series saying could/couldn't, plus NEXUS Engine
  servers + model-list auto-fill in the 9router tab. Built: pool.rs (planner+keeper), orchestra.rs (router model,
  swarm with nexus_delegate tool, /api/discover, /api/models), bench.rs; tab section "Warm pool & benchmark";
  bridge r9Discover/ProviderModels/PoolGet/Plan/Apply/Release/BenchGet/Start/Stop (Apply/Release/BenchStart sensitive).
  nexus-runtime registry entry now format ollama @11436 (+ nexus-runtime-openai). jev = 9router's hosted "System One"
  classifier (oc/jev-1.13-free), not a chat API.
- Gotchas found by real runs: Ollama refuses keep_alive "-1" as string (send number); llama3.2:3b is a poor swarm lead
  (token-repeat 500 / JSON-as-text) - lead is chosen by bench score + tools; helpers get the user's text so the lead
  needn't copy long docs; keeper pauses while benchmark runs; OLLAMA_MAX_LOADED_MODELS must be >= pool size.
- Phase 2 DONE on main b170001f (runs commit 294024fa, merge bed6b3a4). Runs 2026-12-06_080955Z_router9_b170001 (unit
  620), _073920Z_router9-bench (run 1 fail, bugs), _080039Z_router9-bench (pass: pool 3 warm 0 reloads; lead alone 1/2,
  swarm 1/2, smallest 0/2; no model passed code task), _075800Z_router9-swarm (swarm 45 correct, 1 delegation).
  nexus-runtime as 9router provider NOT live-tested (no runtime binary/model in cloud).
- 2026-12-06 PC run started (owner "continue with runs on my pc"): build+29 tests OK on <drive>, discover found 49 local
  Ollama models (11 cloud-only skipped). Owner chose "wait for 671B compile" before GPU bench (= approval after it).
  Bench now queued behind NT-14 671B training (nexus-runtime ~70 GB, thread "Plan passive and public network
  training" will message when done; don't run alongside). Planned 8 models: llama3.2:1b, qwen2.5:3b, qwen2.5-coder:7b,
  llama3.1:8b, gemma3:12b, qwen2.5:14b, gpt-oss:20b, qwen3-coder:30b; 7900 XT 20 GB, 96 GB RAM, MAX_LOADED=3.
  Outputs <pc-path>. Fix d1d10a74: Windows counts mapped file pages as used -> ram_cache + use_cache.
- PC GPU bench DONE 11:26Z (owner typed yes; PC safety check needs a TYPED yes for GPU, card taps relayed don't
  pass). Run 2026-12-06_112300Z_router9-bench_8b94fd5 partial: gpt-oss:20b 6/6 best (only one passing code), swarm
  2/2 in 3.4 s; pool NOT kept: Ollama on 20 GB GPU unloads instead of spilling, OLLAMA_NUM_PARALLEL=3 triples KV.
  Fixed 3b5b996c: 2+ model pools fit vram_gb alone, bench-measured bytes win, pool.ollama_parallel, apply saves vram_gb.
  Owner's PC env: OLLAMA_MAX_LOADED_MODELS=3, OLLAMA_NUM_PARALLEL=3 (not changed). PC rerun of the fix pending.
  PC queue etiquette: tell waiting threads (drives archive, native runtime, NT-14 retrain) when done.
- 2026-12-06 20:15Z nexus-runtime as provider WORKS (d5dcfb6e, run _201513Z_router9-runtime): runtime /api/show 404s
  direct-load models (router falls back to tags) and /api/generate needs prompt (router sends prompt "", num_predict 0).
  Told native-runtime thread. OSV check of router9 tree: 119 crates, 0 advisories.
- 2026-12-07 03:27Z owner typed "Yes" in thread (msg <internal-id>) for the GPU
  rerun; pass that message_id to start_remote_control. Prep on PC: <pc-path> @2c7dc1b2, out3\. Runs after
  Neuro-Synaptic 671B timing (they message me). When my rerun ends, message "Archive benchmarks and protect drives"
  (<internal-id>), not Neuro-Synaptic.
- 2026-12-07 03:39Z: even with a fresh typed yes, the PC's auto-mode classifier blocked POST /api/bench/start
  (confirm_gpu). Owner chose to approve at the PC: they set /permissions to ask-per-command and reply "retry" in
  thread; then tell coordinator to slot me, start RC with the retry message_id. PC released meanwhile.
- 2026-12-07 03:44Z PC GPU rerun PASSED (run _034406Z_router9-bench_2c7dc1b): pool gpt-oss:20b + qwen2.5:3b stayed in
  VRAM, 0 reloads, chats correct. Fixes e23c0140: small-helper candidate slots, keeper sizes after load. A fresh RC
  session needs a yes typed AFTER it starts, and the owner approving the bench prompt at the PC (auto mode blocks it).
- DONE (was open): PC rerun of 3b5b996c (queued 4th: Gemma, 671B retrain, drive-safety -> drive-safety thread pings me; needs
  owner's TYPED yes in thread). AFTER it: message "Plan Neuro-Synaptic runtime and container"
  (<internal-id>) that the PC is free; Develop thread runs after them. with owner's real Ollama/LM Studio models; real cloud vendors untested; fusion panel attempts not
  in status; OpenAI response `model` shows requested name; cargo audit not run (no new crates).
