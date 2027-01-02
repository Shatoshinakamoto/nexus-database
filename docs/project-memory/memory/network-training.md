---
name: network-training
description: Passive + opt-in public network training (NT roadmap): what is merged (NT-00..09 partly, 13, 15), split with the peering thread, next tasks
metadata:
  type: project
  modified: 2026-12-02T02:00:00.000Z
---

Owner asked 2026-11-30 (thread "Plan passive and public network training"): models (.nxm, GGUF, safetensors) train/grow
passively; opt-in public network mode shares trained updates; desktop shows it all. Roadmap status column in
docs/roadmap/NETWORK-TRAINING-ROADMAP.md is the source of truth; keep it true.

Merged (all 2026-11-30/12-01):
- #334 design; #335 `.nxu` (nxu.rs, `update sign/verify/inspect`); #343 fuzz; #337/#340 passive trainer + serve loop/routes (MLP only);
  #342 aggregator; #344/#346 MLA + factored aggregation; #349 `.nxz` compression; #374 auto-tuning (auto_tune.rs, NT-15).
- #416 NT-06 DP: dp.rs RDP accountant equals Google dp-accounting 0.4.4;
  DP-SGD in train_native; passive `dp` {noise_multiplier, clip_norm, delta, max_epsilon} with
  composed budget in ModelState.dp_runs; `VerifyPolicy.max_dp_epsilon` -> refusal `dp_required`.
- Runtime thread did NT-07 (train-lora, BF16 .nxu, DeepSeek MLA+MoE #367, `--lr auto` #375).

Split (2026-12-01): peering thread "Add automatic peering and model slice swarms" owns STUN/rendezvous/transport
(no P2P-AI helpers). Its #407 gives nexus-swarm `SwarmManager::publish_blob/subscribe_blobs/report_bad_blob`
(256 MiB cap, 3 strikes, `share_nxu` switch, own blobs not echoed, subscribers don't re-share). This thread owns
quarantine, .nxz unpack, verify vs local base, aggregator inbox, verdicts, reputation, training status (NT-08 consumer side).

- #421 NT-05: adapter_generations.rs store `<models_dir>/.nexus-generations/<sha(name)[..32]>/`, serve applies the
  enabled one at load (hash pin, base hash, re-verify at added_at), routes GET/POST /v1/nexus/adapters/generations, CLI `generations`.
- #428 NT-08a: network_training.rs inbox (quarantine, strikes only for provable faults, rounds stored DISABLED with
  Source::Network, opt-in publish), routes /v1/nexus/network/training, CLI `network-training`, network-training.json;
  swarm_node::with_manager (keep closures short: peering thread asked, publish hashes under the slot lock).
- #444 NT-09 (2026-12-02): components/NetworkTraining.tsx (Swarm page card + Model Workshop Adapter generations card),
  lib/networkTraining.ts, bridge actions networkTrainingGet/Set + generationsGet/Set (Set ones sensitive; generationsSet
  only enable/disable/delete, chain computed in UI). New runtime actions touch: types.ts, endpoints.ts, mock.ts,
  core/src/{methods,endpoints,describe,bridge(test body)}.rs, generate-fixtures.ts POST_FREEZE list, then regenerate
  fixtures; endpoints.test.ts hostile body needs fields validators require. Demo with runtime on: `?left-running`.
- #448 NT-10 (2026-12-02): Sybil controls in network_training.rs (max_new_signers, established_hours, signer
  records in status.json, new_signer_limit), status.json own 1 MiB cap (was 256 KiB bug), tests/network_training_sybil_lab.rs.
  Not done: proof-of-work on adverts + project directory entry (swarm side).
- #450 LLM LoRA DP (2026-12-02): LoraTrainer::step_dp + LoraDp (lora_train.rs), train-lora --dp-noise/--dp-clip/--dp-delta,
  lora-train job dp_* fields, desktop switch. Per-run ε only (no composed budget for LLM runs). Real Qwen 2.5 0.5B, 32 rows:
  noise 1.0 ε 8.26 held-out 2.57->2.13 vs no-DP 0.0007 (DP needs more rows). Qwen GGUF downloads from HF in the cloud work
  (compile with `nexus-ollama compile X.gguf -o X.nexus --policy f16`, ~13 s).
- 2026-12-05 (on main): dp_ledger.rs per-data privacy budget for DP train-lora (--dp-max-epsilon, default 8).
  tests/real/runtime/test_network_serve_real.py (5 serve procs, LAN discovery) PASSED on PC <pc-path>
  (q8_0 model compiled f16); cloud box can't run it (IP 192.0.2.2 not LAN) -> skips. Windows made inbound Block rules for that test exe.
  Pre-existing failure on main: server test_fourth_mode... expects 13 safeguards, gets 17 (not ours).
- NT-14 (2026-12-06): <pc-path> (q4_0, 380 GB, compression cleared on that folder)
  converted + load-checked; train-lora step 1 took 2,745 s, 26.6 GB peak; .nxu refused header_too_large (488 targets).
  Header cap raised 64 KiB -> 512 KiB on main a1c90299. Retrain DONE 2026-12-06 (run 205646Z): 488 targets,
  .nxu 126,479,536 B, .nxz 46,227,871 B, step 2,446 s, 25.4 GB peak; outputs kept in <pc-path> (model sha 9e81fae9...).
  `update verify --base X.nexus` added (c4d4c315). Still to do: standalone re-verify of nt14.nxu on the PC after
  the drives thread's slice-run check (it will notify). NT-14 roadmap [x].
- NT-12: secure aggregation measured (docs/research/nt12-secure-aggregation.md): not for public swarm. Open: DiLoCo, verifiable training, vision/audio adapters.
Next: NT-12 research (DiLoCo next).

Habits: GitHub MCP retired, use `gh api` REST; owner rule: merge own ready PRs lowest number first after tests.
DP passive test is random: assert on the run actually kept.

**Why:** high-risk networked feature; ASVS L3 target. **How to apply:** see [[growth-limits]], [[auto-tuning]], [[peer-swarm]].
