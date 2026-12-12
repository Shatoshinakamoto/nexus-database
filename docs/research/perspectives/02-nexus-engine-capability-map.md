# 02. Everything nexus-engine offers, and its place in NXDB

2026-12-12. The owner: if NXDB becomes a new database architecture, it must "fully capture all the things and I mean
everything that nexus-engine is and was offering". This page goes through all 150 feature pages in nexus-engine
`docs/features/` (listed 2026-12-12 at main `ceede496`) and gives each a role in NXDB. The rule this page sets:
**NXDB reuses nexus-engine code through opt-in bridges; it does not fork or re-implement it.** A feature lands in one
of four roles:

* **Core**: NXDB depends on it (the same crate is called, or its format is the NXDB format).
* **Partition kind**: its data becomes a typed NXDB partition so it can be routed, tiered and sealed.
* **Executor**: it runs a model family over NXDB partitions.
* **Around**: product surface (desktop, CLI, website, signing) that talks to NXDB through routes; nothing changes.

## 1. Containers, formats and loading

| Feature pages | Role | What NXDB uses |
|---|---|---|
| unified-container-loader, dbrt-container, nexus-ollama, direct-model-loading, native-prequant-safetensors, native-kquant-kernels, nexus-detect, nexus-ir, weightpack, nxm-segment-encryption | Core | `.nxm` v2 segments carry NXDB partitions (DBA-8); `.dbrt` stays the "whole model in one file" kind; nexus-detect sniffs every incoming file before NXDB touches it; NXWP exact packing and per-segment encryption apply per partition |
| unx-composite-and-production, unx-tag-routes | Core | Composite `.nxm` = one NXDB "store" holding several models; capability tags become router metadata |
| licence-detection-and-pools | Core | Every partition carries a licence id; the router honours licence pools (TwIL: non-commercial) |
| c2pa-content-credentials, real-media-production | Around + guards | Output provenance and content gate stay; NXDB guards (NXDB-9) sit before them |

## 2. Runtimes and model families

| Feature pages | Role | NXDB view |
|---|---|---|
| nexus-runtime, serving-runtime, latency-fast-paths, cpu-kernel-modes, cpu-topology-and-bandwidth, fit-predictor, model-residency-budget, model-load-singleflight, idle-suspension, ram-ceiling | Executor + Core | The dense executor. `fit-predictor` and measured bandwidth feed `nxdb bound`; residency budget and RAM ceiling become the RAM tier's capacity in `nxdb plan` |
| native-deepseek, neuro-synaptic-elastic, big-model-slicing, drive-safeguards, rubiks-cube-runtime | Executor | MoE experts as extent partitions; elastic 2-bit expert sidecar = a cheaper "cold" copy of a partition on slow tiers; drive safeguards = the strain guard's source |
| native-qwen35, native-lfm2, native-gemma4, native-vision, native-clip-vision, native-audio-input, native-embeddings, native-ocr, video-input, native-multistep-diffusion, native-image-editing-and-adapters, native-video-generation, realtime-voice, omnimodal-generative-cortex, mirage-vision | Executor | One executor per family; NXDB adds only the partitions around them (voices, styles, LoRAs, latent caches, OCR text) |
| nexus-ternary-kernels, gpu-backends, gpu-safety | Executor | Ternary partitions; GPU rules unchanged (never stall the display GPU) |
| draft-model-speculation, kv-store, answer-confidence, structured-output, native-tool-calls | Core | Focal execution uses speculation, compressed KV pages, confidence to decide escalation, typed output, tool calls |
| neuro-synaptic-gate, neuro-synaptic-nxn, neuro-synaptic-reuse-cache, neuro-synaptic-step-cache, neuro-synaptic-thalamus, neural-firing-view | Core (key) | These are NEXUS's existing "brain-like" pieces: activation gate (sparse reads of dense FFNs, see [03](03-storage-for-compute.md)), exact reuse caches (memoization), diffusion step cache, wake-on-packet intake, firing view. NXDB stores their profiles and caches as partitions |

## 3. Learning and growth

| Feature pages | Role | NXDB view |
|---|---|---|
| native-training, native-production-backends, auto-tuning, adapter-generations, nxu-updates, compressed-updates, robust-aggregation, differential-privacy, network-training, passive-training, model-growth, growth-limits | Core | Category adapters (DBA-9) and research-cache learning (DBA-10) ship as signed `.nxu` generations; growth limits cap total partition bytes; DP-SGD applies when a partition holds personal data |
| sleep-cycle-dreaming | Core | Offline consolidation: the "sleep" pass that compacts the teach journal into adapters (see [07](07-brain-and-nature.md), complementary learning systems) |

## 4. Databases, retrieval and memory (NXDB's direct ancestors)

| Feature pages | Role | NXDB view |
|---|---|---|
| catdb-context, site-learning, experience-memory, embodied-databases, knowledge-mesh, nexus-store, sqlite-nx, federation, cognitive-workspace, document-embedding, sweep-modes, nexus-packer, nexus-airlock | Core | catdb = category tree + routing; sitelearn = web ingest; LRN = lessons; embodb = atlas, ledger, code graph, skills; mesh = shared private knowledge; SQLite-NX = catalog/ledger engine; federation = external tables (Postgres, MySQL, DuckDB, Parquet, Arrow) mounted read-only as partitions; cognitive workspace = branchable DB + KV anchors (versioned partitions); packer = context packing (focal composer); airlock = every external result passes through it |

## 5. Agents, orchestration, tools

| Feature pages | Role | NXDB view |
|---|---|---|
| mcp-nx, mcp-gateway, agent-guardrail, agent-coordination, stagnation-escape, coordinator-workflows, develop-tab, nexus-agent-cli, nexus-cli, documenter, quality-hub, nexus-cogentic, router9, p2p-flows-and-tool-calling, tool-share-connector, latent-thought-bus, user-interrupt, mid-prompt-injection, mid-prompt-extensions, qos-lanes, sla-contract-envelope | Around + Core | MCP-NX and the gateway expose `nxdb.*` tools; QoS lanes and SLA envelopes become per-query budgets in the router (a high-priority query may use the NVMe tier's reserved share); cogentic proof discovery and the latent thought bus are consumers of focal execution |

## 6. Network and swarm

| Feature pages | Role | NXDB view |
|---|---|---|
| peer-swarm, swarm-grants, p2pg-stage-worker, nexus-p2p-core, p2p-ai-profile, mesh-egress, public-diagnostics, fourth-mode-ring-ipc | Core (tier) | The "peer / remote" tier: partitions fetched by slice, verified per extent; mesh egress check on anything leaving the machine |

## 7. Fourth mode (Domains I-XIV)

| Feature pages | Role | NXDB view |
|---|---|---|
| fourth-mode-* (17 pages), kernel-mount-probe, proprioception-vector, power-budget, telemetry-stream, tenant-isolation, divergence-scoring, nxrepro-capsule, zk-audit-disclosure | Core | Hardware proprioception and power budget feed the strain guard and placement; tenant isolation = per-tenant partition keys; divergence scoring = disagreement across partitions as an uncertainty signal; typed output, traps and proof receipts = the verifier step of focal execution; replay capsules = reproducible NXDB queries; telemetry bus gets NXDB events |

## 8. Product surface

| Feature pages | Role | NXDB view |
|---|---|---|
| claude-desktop, desktop-app, desktop-command-line-tools, desktop-model-intake, desktop-native-runtime, settings-export-and-share, local-diagnostics, benchmark-archive, baseline-runner, public-website, branding, signpath-signing, project-memory-snapshot, nexus-proxy | Around | Desktop gets an NXDB card (stores, tiers, guards) once NXDB-9b/NXDB-20 land; benchmark archive and HistoryTest hold NXDB evidence |

## 9. What this map changes in the plan

1. NXDB-20 (bridge into nexus-engine) becomes the main integration row: NXDB is a library catdb, embodb, sitelearn,
   LRN and the runtime call, not a parallel engine.
2. Three nexus-engine features are closer to the owner's "neural-like" ask than pass 1 credited: the Neuro-Synaptic
   activation gate (sparse dense-FFN reads), the exact reuse caches (memoization), and sleep-cycle dreaming
   (offline consolidation). Pages [03](03-storage-for-compute.md) and [07](07-brain-and-nature.md) build on them.
3. Federation already mounts Postgres, MySQL, DuckDB, Parquet and Arrow read-only. NXDB treats those as partitions
   on a "remote / external" tier rather than importing data.
