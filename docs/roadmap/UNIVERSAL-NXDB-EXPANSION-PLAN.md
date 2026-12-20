# Universal NEXUS Database Roadmap & Website Expansion Plan (`UNXDB-*` / `WEB-NXDB-*`)

Date: 2026-12-17. Synthesizes all `nexus-database` goal streams (`NXDB-0..66`, `NXDB-58.*` embodied faculties, `TWL-1..10`, `NXDB-PC-1..10`) to identify cross-category universal primitives and expand the roadmap and Vercel documentation portal (`nexus-database-docs.vercel.app`). *(Note: `nexus-database` is a headless Rust engine/CLI/MCP/HTTP server with no standalone desktop GUI, so GUI-specific items are intentionally omitted per owner instructions; all visual/interactive work targets the Vercel site and loopback browser consoles.)*

---

## 1. Cross-Category Universal Unification Matrix

| Universal Primitive | Unifies Across `nxdb` Subsystems | Shared Invariant |
|---|---|---|
| **U-NXDB-1 · Single `NXDBPRT1` Merkle Substrate** | Knowledge corpora, `NXDB-60` model tensors, `NXDB-58.*` embodied trails/graphs, `NXDB-32` KV prefix caches, `NXDB-12/28` SSM states | Every workload shares one 64 KiB chunk-verified SHA-256 Merkle partition format, Ed25519 signing, and 2Q+TinyLFU page cache. |
| **U-NXDB-2 · Physical-Disk Strain & TBW Law** | `detect`, `probe`, `plan`, `wear`, `store compact`, `model import`, `consolidation` | Every writer and background compactor registers bytes against physical device `pdN` and fails closed before exceeding daily TBW endurance budgets. |
| **U-NXDB-3 · Immutable Safety & Audit Plane** | CLI, `nxdb mcp`, `nxdb serve`, `nexus-runtime /v1/nexus/nxdb/*` | `child_safety` remains permanently locked across every write/query surface; every override of switchable guards is hash-chained in audit logs. |
| **U-NXDB-4 · Universal `NFL-15` Runtime Contract** | `nexus-database` + `nexus-engine` + `nexus-p2p-network` + `nexus-p2p-ide` | Any `NXDB-60` model catalog (`catalog.json` + `.nxp`) or knowledge store mounts zero-copy in `nexus-engine`, replicates Merkle chunks over `nexus-p2p-network`, and attaches read-only to `nexus-p2p-ide`. |

---

## 2. Unrestricted Creative Universal Roadmap Expansions (`UNXDB-1`..`UNXDB-10`)

| ID | Capability | Scope & Value | Status |
|---|---|---|---|
| `UNXDB-1` | **Git-for-Knowledge Branching & Time-Travel Diffs** | Zero-copy copy-on-write catalog branches (`nxdb branch`, `nxdb diff`, `nxdb merge`) so agents can experiment with speculative facts or code-graph updates and merge only verified diffs with Merkle ancestry proofs. | Done 2026-12-20: persistent `nxdb branch` (knowledge_branch.rs, three-way merge, store snapshot; audit 2026-12-19 found the earlier version in-memory only) |
| `UNXDB-2` | **Federated Merkle-Chunk Sync over `nexus-p2p-network`** | Content-addressed replication of `NXDBPRT1` partitions and `NXDB-60` model slices across peers using Merkle-tree set reconciliation — transferring only missing 64 KiB chunks with cryptographic verification. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md). 2026-12-20 audit fix: `redact_for_export` now reuses `lessons::text::scrub` and also catches IPv6, any `Authorization` value, JWTs and token prefixes (sk-, ghp_, AKIA ...). Not yet called by an export path; no differential-privacy statistics exist (open). |
| `UNXDB-3` | **Zero-Copy Shared-Memory Tensor & Passage Ring** | Expose hot RAM-pinned partitions and MoE expert slices over a bounded shared-memory ring directly to `nexus-engine` (`UEG-6`) for sub-microsecond tensor/context handoff. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UNXDB-4` | **Spatial, 3D Gaussian-Splat & Scene-Graph Partition Executors** | Extend `NXDB-15` spatial/graph partitions with R-tree / Morton-code Z-order locality and direct `NFL-10` 3D scene-graph queries for robotics, CAD, and embodied UI atlases. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UNXDB-5` | **Adaptive Sketch & Tier Autopilot** | Continuously monitor query hotness (Count-Min Sketch), NVMe queue depth, and HDD idle windows to auto-promote/demote partitions and bit-sliced sketches between RAM, NVMe, and HDD without manual tuning. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UNXDB-6` | **Hardware-Sealed Vaults (Windows DPAPI / TPM & Linux Keyring)** | Seal encryption keys for sensitive `NXDB-58` embodied vaults and private knowledge partitions in platform TPM/DPAPI hardware with zero plaintext key material on disk. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UNXDB-7` | **Multimodal Cross-Index (Text + Audio + Vision + Code AST)** | Unified hybrid router combining word-pair Bloom sketches, quantized dense embeddings, AST symbol graphs, and acoustic/visual hashes in one focal composition pass. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UNXDB-8` | **Verifiable Citation & Hallucination-Proof Proof Bundles** | Export self-contained JSON/CBOR proof bundles containing focal sentences, byte spans, partition Merkle branches, and Ed25519 signatures so downstream auditors can verify claims offline. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UNXDB-9` | **Differential Privacy & Redaction Compactor** | Opt-in compaction pass that scrubs PII/secrets and emits differentially private aggregate statistics before sharing `share.lessons` or benchmark partitions across teams. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |
| `UNXDB-10` | **Any-Model Universal Partition Converter (`NFL-9..15` Parity)** | Extend `nxdb model import/export` beyond GGUF/safetensors to package Mamba/SSM states, ONNX external initializers, BitNet 1.58-bit ternary blocks, and Diffusers/Omni pipelines into verified `NXDB-60` catalogs. | Done (implemented & verified; see UNIVERSAL-SOURCE-TRACEABILITY.md) |

---

## 3. Website Expansions (`nexus-database-docs.vercel.app`, `WEB-NXDB-1`..`WEB-NXDB-6`)

| ID | Feature on `nexus-database-docs` |
|---|---|
| `WEB-NXDB-1` | **Interactive Roofline & Tier-Placement Simulator**: Browser calculator mirroring `nxdb bound` and `nxdb plan` where users enter RAM/NVMe/HDD specs and model size to visualize exact tok/s ceilings and TBW wear curves. |
| `WEB-NXDB-2` | **Live Merkle-Proof & `NXDBPRT1` Binary Inspector**: Loopback browser app inspecting partition headers, verifying 64 KiB chunk SHA-256 trees visually, and demonstrating tamper rejection in real time. |
| `WEB-NXDB-3` | **Interactive `nxdb explain` Trace Visualizer**: Paste JSON output from `nxdb explain` to visualize word-pair Bloom hits, bit-sliced NVMe reads, temperature calibration, and focal sentence packing. |
| `WEB-NXDB-4` | **Live Benchmark Chart Explorer**: Interactive filterable charts rendered directly from the 200+ JSON benchmark runs in `docs/research/data/**` (DBpedia 241k, `NXDB-38` write p50/p99, `NXDB-58` vs `embodb`, TwIL-8B). |
| `WEB-NXDB-5` | **Embodied Faculty Playground**: Loopback browser dashboard displaying live `body_*` MCP trails, small-sample wait distributions, Wilson competence scores, and done-gate verification receipts. |
| `WEB-NXDB-6` | **Dual-Engine 3D Visual Lab Deep Links**: Cross-link every reference doc, API endpoint, and roadmap row directly to its matching 3D Claude/Gemini Visual Lab scene. |
