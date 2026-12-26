---
name: desktop-features
description: 2026-11-30 thread "Bring all new features into the desktop app": PR #351 (drag/drop + browse intake, merge/fuse split, chat pictures) and the remaining desktop gaps
metadata:
  type: project
  modified: 2026-11-30T11:35:22.436Z
---

Owner asked 2026-11-30 that NEXUS Desktop (claude-ui + claude-rust Tauri) expose every runtime capability graphically, with real click-through tests on the native runtime in cloud AND on the PC (<drive>).

PR #351 (merged 2026-11-30): model intake (drag/drop files+folders recursive, Browse files/folder via native dialog, bridge method `models.pick`, 50 methods), Ollama GGUF blobs listed with manifest names, sharded safetensors collapse, Merge and Fuse separate pages, Convert queue with `.nexus` output, real chat pictures (PNG 896px), approvals event fix, proxy 24 MiB chat body. Doc: docs/features/desktop-model-intake.md.

PR #353 (merged 2026-11-30): proxy `--runtime-url` (desktop chat reaches native runtime models; launch passes it when runtime enabled); runtime `POST /v1/nexus/jobs/lora-train` (lora_job.rs, NativeWork::LoraTrain), `GET/POST /v1/nexus/adapters` (per-loaded-engine adapter, lost on restart), `POST /v1/nexus/updates/inspect`; Workshop 'Train LoRA' page; doc docs/features/desktop-native-runtime.md.

Auto mode blocks `gh api .../merge` even with the owner's automerge rule: post a request_decision card per PR.

PR #355 (merged 2026-11-30 19:54Z, merge 46a9ba7): Workshop Grow + Passive training steps, Settings runtime memory budget (--ram-budget-mb); later commits on the same branch add the .nxu tools: POST /v1/nexus/updates/verify, aggregate job (NativeWork::Aggregate, aggregate_job.rs shared with `update aggregate`), Workshop 'Updates (.nxu)', test-only example peer_updates (throwaway keys; aggregator counts one update per key, so self-trained updates alone never reach min 3).

Still open: nexus-ollama slice-plan/run/fuse pages, GPU single-tensor offload, .nxu sign/pack (CLI only, safetensors base), fold main.rs train_lora_command onto lora_job. PC (<drive>) click-through PASSED 8/8 at bd58fb6 (Windows harness: CDP + scripts/win/dialog.ps1, --work on <drive>; folder picker not driven); PR #356 archives it + docs. Kept on PC: <pc-path> (screens), target + target-desktop (~5.3 GB). aggregate.rs fix: path chosen from whole-round dense work (real 0.5B rounds hit the 512Mi cap before).
- PR #354 (merged 2026-11-30): claude-rust/tests/e2e/tauri-native-clickthrough.mjs, real window + native runtime + Qwen2.5 0.5B GGUF, 6/6 pass (run 2026-11-30_123103Z). Run as non-root user (cloud: /home/e2e/ct staging, model in /home/user/models-e2e). Pitfalls: Button default variant has no 'primary' class (harness XPath uses primary for main actions, so set variant="primary"); Workshop step buttons share labels with action buttons (click the .primary one); runtime serves models by bare name without .nexus; 'Held-out' label matches /Held/.

Related: [[sweep-modes]], [[network-training]], [[growth-limits]], [[desktop-redesign]].
