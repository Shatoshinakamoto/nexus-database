---
name: desktop-parity-2
description: Desktop parity part 2 (PR #417, 2026-12-01): CLI-only tools moved into NEXUS Desktop via runtime desktop tasks; what is covered, what is still CLI-only, how the click-through is run
metadata:
  type: project
  modified: 2026-12-01T10:40:34.484Z
---

PR #417 (branch claude/project-thread-7r2735, 2026-12-01) brought into NEXUS Desktop: Peer swarm card (Swarm & Graph),
Model Workshop "Big models" (slice plan/run/fuse), Runtime › GPU tab, Updates "Sign and send updates" (sign/pack/unpack
.nxu/.nxz), new Studio page (MusicGen music, Parler-TTS speech). Runtime side: `desktop_tasks.rs` registry +
`server/desktop_task_routes.rs`; the page polls tasks (bridge caps 30 s / 8 MiB, NDJSON can't pass the bridge).
Feature page docs/features/desktop-command-line-tools.md.

**Still CLI-only / not done:** `nxn profile`, `shard-plan`, plain `bench`, nexus-ollama compile-nxm/synth/composite-*,
many runtime routes (production, datasets, image/video). STUN/rendezvous/trusted peers stay CLI-only on purpose.
Per-session adapters over HTTP (RCR-5 part 2) don't exist yet (RCR thread owns it).

**Click-through:** claude-rust/tests/e2e/tauri-native-clickthrough.mjs now takes `--lora`, `--lora-base`,
`--audio-models`; 14 checks, ~12 min in the cloud. Run as non-root user e2e (staged /home/e2e/ct). Gotchas found:
fetch_models `--accept-licence ID` consumes the next id (repeat the id); grow refuses when free disk < 10 GiB floor
(delete target/debug ~30 GB); CodeBlock `label` is not visible text (match the JSON instead); only adapters with
status "passed" can run the GPU bench (cloud has only llvmpipe, so bench is skipped there).

**How to apply:** new desktop actions for long work should reuse desktop tasks + `useRuntimeTask`. See
[[desktop-redesign]], [[long-runs]], [[peer-swarm]].

Merged 2026-12-01 (merge 264e7506) after cloud 15/15 and Windows PC 15/15 on the GPU-safe code. Open follow-ups: RX 580 fails strict GPU parity (cause unknown); GPU check detail regex in the click-through captures 'no_hardware_compute_testedNo' on cloud (cosmetic).
