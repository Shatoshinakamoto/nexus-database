---
name: model-growth
description: "Grow .nxm models" feature (PR #325 merged 2026-11-29): nexus-runtime grow/grow-scan, depth/widen/moe, .nxm in-place growth, measured quality, PC run status
metadata:
  type: project
  modified: 2026-11-29T09:04:44.205Z
---

Owner asked 2026-11-29 to "grow" .nxm models by adding params from smaller models, toward a real 600B.

- Code: `crates/nexus-runtime/src/grow_native.rs` (depth, widen = Net2Net FFN concat, moe = sparse up-cycling),
  `grow_nxm.rs` (`nxm:<file>#<component>` linked sources, sha256-checked; `--into` adds a linked generation or
  creates the .nxm). CLI `nexus-runtime grow --plan P.json --out X.gguf`, `grow-scan --ollama --lmstudio --target-b 600`.
  Docs: docs/features/model-growth.md, docs/commands/grow.md.
- MoE bases: llama, qwen3 -> qwen3moe, qwen2/2.5 -> llama MoE with Q/K rope row re-order. Others refused for moe.
- Output is GGUF (native .nxm v2 compiler holds whole model in RAM; grown models are LINKED into v2.1 composites).
- Measured (cloud, llama.cpp via llama-cpp-python 0.3.16 in a venv): copy-based growth within 1% ppl of parent;
  mixed experts land between parents; depth stacking much worse until trained. Always say grown capacity is untrained.
- Kinship check (PR #327 merged 2026-11-29): grow refuses sources with weight cosine < 0.8 vs base unless plan
  `allow_unrelated`. Cause: Qwen2.5-Coder vs Qwen2.5-Instruct cosine ~0.5 -> every 14B mix 0/8 answers on PC.
  Only mix fine-tunes of ONE parent (or repeat the base). Quant variants of one model are fine (0.999).
- Real-run scripts: tests/real/production/live_grow_models.py (RR-GROW-FP check) and live_grow_quality.py, live_grow_probe.py (llama-server 8-question probe).

- 603B result (2026-11-29): Coder-32B x22 MoE built on PC (603.5B, 365.5 GB, 2h11m, family.nxm gen 1, <pc-path>).
  llama-server CPU can't load it (CPU_REPACK buffer 282 GB > 96 GB RAM). With --no-repack (mmap) it loads in 131 s, 2/2 correct, 0.07 tok/s, 1.4 GiB private (PR #329). Use --no-repack for models bigger than RAM. <pc-path> deleted by owner 2026-11-30 (603B file gone; rebuild from big.json plan if needed).

**Why:** owner wants a real 600B; honest framing matters (params real, quality needs training).
**How to apply:** PC runs go under <pc-path> (phase 1 started 2026-11-29 08:49Z: build, scan, small mix
MoE). Before a ~600B grow, check <drive> free space and don't starve the 600B thread's downloads. See [[long-runs]],
[[universal-nxm-plan]].
