---
name: auto-tuning
description: Per-model automatic training settings (auto_tune.rs) asked by owner 2026-11-30; PR #374 merged; runtime thread wires train-lora
metadata:
  type: project
---

Owner asked 2026-11-30 (thread "Plan passive and public network training"): the engine must determine, per model, the
best learning rate and training settings by itself and keep improving them over time.

- PR #374 merged 2026-12-01: crates/nexus-runtime/src/auto_tune.rs (Profile, prior by kind/size, probe sweep low->high,
  refine half-steps, exploit + explore every 4 runs, norm-growth bound lr <= 0.8*cap/(k*steps), ceiling 0.7x failing lr).
  Passive: `auto_tune` key, `passive enable --auto-tune`, `passive tune ID [--reset]`, profile tune.json per model.
  Roadmap row NT-15 `[~]`. Docs: docs/features/auto-tuning.md.
- train-lora --lr auto merged #375 (lora_tune.rs, profile <config>/nexus/lora-tune/<sha>.json); NT-15 [x] (#376).
- Measured: toy MLP is norm-cap bound (~2e-4); DeepSeek 16B+ prior lr_max 5e-4.

**Why:** different models need very different rates (DeepSeek broke the 5 % cap at 1e-3).
**How to apply:** see [[network-training]].
