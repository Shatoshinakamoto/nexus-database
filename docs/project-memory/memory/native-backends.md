---
name: native-backends
description: Real in-process merge, LoRA merge, quantise and CPU train backends in nexus-runtime (PR #274, merged 2026-11-28): where, route, limits
metadata:
  type: project
  modified: 2026-11-28T16:09:03.697Z
---

Real backends live in `crates/nexus-runtime/src/` as `native_io.rs`, `merge_native.rs` (linear, slerp, TIES, DARE; byte-identical to `research/merge-reference/merge_reference.py`), `lora_native.rs`, `quantize_native.rs` (bundled nexus-ollama compiler + UNX-QA-12 gate + lineage), `train_native.rs` (CPU train / LoRA fine-tune), `native_work.rs`. Submit with `POST /v1/nexus/jobs/native`; merge and quant-convert routes also use them. Page: docs/features/native-production-backends.md. Tests: tests/native_backends.rs (14); evidence run 2026-11-28_153706Z_native-backends_3d44f22.

**Why:** closes W3-F1 / RRB-008 (scaffolds fabricated scores).
**How to apply:** connector training is real too (`connector_native.rs`, PR #284: projector/adapter on precomputed feature/target pairs via the connector route `native` field; `produce_connector` in connector_training.rs stays a labelled scaffold). E2E needs `npm ci && npm run build`, release builds of nexus-ir/nexus-proxy/nexus-ternary-kernels, and pip scipy+safetensors+numpy; cargo-audit is installed with `cargo install cargo-audit --locked` (only `paste` unmaintained warning). The real SmolLM2 test needs models + numpy, skips otherwise, and takes ~8 min in a debug build. See [[unx-implementation]].
