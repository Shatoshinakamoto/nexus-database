// =============================================================================
// File: crates/nxdb/src/lib.rs
// Purpose: Library root of `nxdb`, the first code of the NEXUS Database (NXDB)
//          architecture (docs/roadmap/NXDB-ARCHITECTURE-PLAN.md). It holds the
//          pieces every later NXDB row depends on:
//            - storage:     what kind of drive holds a partition, how fast it is
//            - placement:   which partition goes on which tier (RAM/NVMe/SSD/HDD)
//            - feasibility: physics lower bounds for routed / MoE / dense models
//            - guards:      toggleable safety guards outside the weights
//            - partition:   nxdb-partition-v1 chunk-verified segment files (NXDB-10)
//            - gguf:        GGUF <-> partition split/join, byte-identical (TWL-4)
//            - decision:    calibration + speed report for decision primitives (NXDB-27)
//            - escalate:    escalate-once policy on calibrated confidence, stored temperatures (NXDB-7)
//            - router:      branching topic router + storage-aware read order (NXDB-5)
//            - sign:        Ed25519 signatures over partition roots (NXDB-10b)
//            - sliced:      sliced word-pair sketch: sketch path from disk when sketches pass the RAM cap (NXDB-5c)
//            - store:       routed document store on partition files, router in the read path (NXDB-5b)
//            - cache:       shared parsed-partition cache: single-flight loads, byte cap, use-count admission (NXDB-18)
//            - compose:     focal context composer: route, rank, dedupe, compress, provenance, token budget (NXDB-6)
//            - explain:     why a question got its context: sketch, runs, topics and word pushes (NXDB-40a)
//            - catalog:     database catalog over split files: genesis, generations, verify, chain log (NXDB-59)
//            - model:       native model schema: GGUF converted into keyed NXDB records and back, byte-identical (NXDB-60a)
//            - lookup:      lookup-native reads by key: verified-chunk cache, batch, prefetch, MoE experts, placement (NXDB-61)
//            - hetero:      kinds sidecar, executor picking, bundles of many models and families (NXDB-45)
//            - nxm_interop: NXDB folders as declared `.nxm` v2.1 components, `.nexus` read-only extent view (NXDB-44)
//            - growth_caps: the two growth caps (parameters, storage) and the free-disk floor (NXDB-47/48)
//            - lineage:     Merge / Grow kept by reference: lineage records, shared partitions, caps (NXDB-47)
//            - selftrain:   Self-train store side: training data, signed reversible adapter generations under caps (NXDB-48)
//            - distil:      a teacher's checked answer stored as a page through the teach path, under caps (NXDB-49)
//            - mcp:         read-only MCP server over stores, partitions, guards and bounds (NXDB-19)
//            - notebook:    answers from picked sources with system-checked citations (NXDB-54)
//            - roles:       specialist role roster import and role picks (NXDB-54)
//            - wear:        per-drive daily write-wear budget and ledger (NXDB-25)
//            - safeguards:  card and dataset safeguard detectors (NXDB-9f)
//            - write_probe: bounded write probe on a scratch file (NXDB-26)
//            - safetensors: hardened safetensors reader + byte-identical partition converter (NXDB-41/42)
//            - imagegen:    adapters, latent / frame caches, diffusers folders (NXDB-41)
//            - vision:      content-addressed images, encoder-output cache, image-embedding lookup (NXDB-42)
// Trust boundaries: operator JSON and paths (CLI), prompt text (guards).
// Security: each module documents its own controls. Network connections are
//           made in serve.rs, snapshot.rs and snapshot_server.rs only, and
//           only when a caller asks for them. `unsafe` stands in storage.rs
//           (page-aligned probe buffer), winacl.rs and windisk.rs
//           (Win32 calls), growth_caps.rs, keyseal.rs, partition_map.rs and
//           body_pack.rs.
// Dependencies: serde, serde_json, sha2, ring; windows-sys on Windows (pinned in Cargo.toml).
// =============================================================================

/// Pillar C: Storage-physics adaptive I/O (NVMe/SSD/HDD), toggleable topic guards, license/REA ingestion filter.
pub mod adaptive_io_and_guards;
pub mod audit_chain;
/// UNXDB-5 & UNXDB-9: adaptive RAM/NVMe/HDD tier autopilot and PII/secret redaction compactor.
pub mod autopilot_redact;
/// Bandwidth-over-capacity partition planner (Video 26oVpZpUFmg).
pub mod bandwidth_aware_planner;
/// NXDB-58.0: the body spine (one hash-chained journal + checkpoint over every embodied faculty).
pub mod body;
pub mod body_affordance;
/// NXDB-58.1: screen atlas faculty (EMB-1 carried into NXDB).
pub mod body_atlas;
/// NXDB-58.3: code graph (EMB-3 carried into NXDB); its edits are journaled in the body.
pub mod body_code;
/// NXDB-58.10: the competence ledger of a body (EMB-10).
pub mod body_competence;
pub mod body_curiosity;
pub mod body_demo;
/// NXDB-58.W2: signed body adverts from the body schema, and the directory that finds them (ENW-2).
pub mod body_directory;
pub mod body_doctwin;
/// NXDB-58.32: done criteria of a body (EMB-32): proof rules per task type, checked finishes.
pub mod body_done;
pub mod body_effector;
pub mod body_episodes;
/// NXDB-58.34: explain one task in one read-only call (EMB-34 of nexus-embodb), with its journal events, done
/// criteria and closing proof, also as of a past moment.
pub mod body_explain;
/// NXDB-67: "cannot do yet" counts per app and intent, and ready gap reports for the embodied network (ENW-8).
pub mod body_gaps;
/// NXDB-58.5c keyed blocks: a sorted map as small JSON blocks behind an index (one key read = one block).
mod body_kb;
/// NXDB-58.2: task ledger faculty (EMB-2 carried into NXDB).
pub mod body_ledger;
pub mod body_pack;
pub mod body_preferences;
pub mod body_prospective;
pub mod body_receipts;
/// NXDB-58.5: the skill library of a body (EMB-5).
pub mod body_records;
pub mod body_rehearsal;
/// NXDB-58.W13: reputation from outcomes whose receipts are proven in the receipt log (ENW-13).
pub mod body_reputation;
/// ENW-34: closest-name stand-in for a replayed skill step whose control is missing.
pub mod body_resolve;
pub mod body_saga;
pub mod body_saga_fs;
pub mod body_schema;
pub mod body_skills;
/// NXDB-58.11: associative trails of a body (EMB-11): learned links and named trails.
pub mod body_trails;
pub mod body_turn_taking;
pub mod body_vault;
pub mod body_vocal;
pub mod body_voice;
/// NXDB-58.30: learned settle waits of a body (EMB-30): per (app, edge) settle samples, p95 + margin.
pub mod body_waits;
/// NXDB-58.W5: witness verdicts co-signing a body's receipts (P2P-AI ENW-5 bytes).
pub mod body_witness;
pub mod body_world;
/// Applies a knowledge-branch catalog to a routed store (UNXDB-1 follow-up).
pub mod branch_apply;
/// UNXDB-1 & UNXDB-8: Git-for-Knowledge catalog branching/diff/merge and offline Merkle citation proofs.
pub mod branch_proof;
pub mod bundle;
pub mod cache;
/// NXDB-59: the database catalog, one root file over a database's split files.
pub mod catalog;
/// NXDB-20: catdb / .dbrt read-only bridge over NXDB stores.
pub mod catdb_bridge;
/// The options and words each command of the `nxdb` program takes, checked before a command starts.
pub mod cli_options;
/// NXDB-58.3: source scanners of the code graph (copy of nexus-engine `nexus-codescan`).
pub mod codescan;
/// Colibri 3-tier Hot-GPU / Warm-RAM / Cold-NVMe residency & NorthPole batch-amortization math.
pub mod colibri_northpole_tiering;
pub mod compose;
/// Decentralized Merkle partition sync with central fallback (mutual opt-in) & ecosystem ingestors.
pub mod decentralized_sync_and_interop;
pub mod decision;
/// FLM-06: opt-in sector-aligned async overlapped direct I/O wave reader with buffered fallback.
pub mod direct_io;
pub mod distil;
/// NXH-PROD-02 & NXH-ENT-06: 40h+ durable fault-injection journal soak & scrubbed hash-chained audit log.
pub mod durable_fault_audit;
/// NXDB-38h word-major edit word tables (checkpoint v3 and journal records).
mod edit_table;
/// Cold-NVMe O(1) SHA-256 verified Engram hash-table store (Video 26oVpZpUFmg).
pub mod engram_nvme_table;
pub mod escalate;
/// NXDB-40a: explain a routing decision (read-only).
pub mod explain;
pub mod families;
pub mod feasibility;
pub mod formats;
/// Honest 4-bucket KV byte accounting, `FLM-05` 1024 MiB RAM floor, and `DRV-13` 16 GiB NVMe floor guard.
pub mod four_bucket_ram_guard;
pub mod gguf;
pub mod growth_caps;
pub mod guards;
/// NXDB-45: per-partition family / modality / executor / layer-kind records, executor picking, multi-model bundles.
pub mod hetero;
/// NXDB-41: adapters picked by prompt, latent and frame caches, diffusers folder import.
pub mod imagegen;
/// Signing-key rotation statements and retired keys for signed partitions (audit 2026-12-19).
pub mod key_rotation;
/// Audit 2026-12-19 item 12: OS sealing of small secrets (Windows DPAPI) for the body vault key.
pub mod keyseal;
pub mod knowledge;
/// UNXDB-1: persistent Git-for-Knowledge branches over document catalogs (`nxdb branch`, three-way merge).
pub mod knowledge_branch;
/// NXDB-55: experience memory (lessons from tool and test failures; catdb LRN parity).
pub mod lessons;
/// Pillar C Unified Bundle: neural/lightning-path branching router and repo/REA ingestion classifier.
pub mod lightning_route;
pub mod lineage;
/// NXDB-73: `nexus-bench evidence` lines beside a merged or grown model, and fair comparisons.
pub mod lineage_evidence;
/// NXDB-61: lookup-native execution: keyed row / expert reads with a verified-chunk cache, batch and prefetch.
pub mod lookup;
pub mod mcp;
/// NXDB-58.4: the embodied body's MCP tools (atlas, ledger, code graph; nexus-embodb names).
pub mod mcp_body;
/// NXDB-55: the experience memory's MCP tools (catdb lesson tool names).
pub mod mcp_lessons;
/// NXDB-60a: native model schema (model, layer, global and row-table records).
pub mod model;
/// NXH-W5-02 / MATH-3D-05: 63-bit 3D Morton Z-order codec and exact-AABB 3D Morton-Octree index.
pub mod morton_octree_3d;
/// NXDB-100: records of other computers are read from named fields only, never from bare lists. Public so that
/// nexus-engine's `nexus-embodb`, which reads the same pack format, takes exactly the same texts (NXDB-101).
pub mod named_json;
/// NXDB-54: notebook: answers from picked sources only, citations attached by the system (catdb NTI-107).
pub mod notebook;
/// NXDB-44: declared polyglot `.nxm` v2.1 composite (NXDB folders as components) and read-only `.nexus` extent view.
pub mod nxm_interop;
/// NXDB-52: `nxdb store op`, one JSON store operation per process (the runtime's jailed helper interface).
pub mod op;
pub mod partition;
pub mod partition_map;
/// HWOPT-17: compact binary manifest (`nxdb-partition-v2`) with raw 32-byte hashes & 1–4 MiB presets.
pub mod partition_v2;
pub mod placement;
/// Polyglot zero-port-forwarding Merkle replication & TandemForge Dreaming checkpoint ledger.
pub mod polyglot_replication_and_dream_store;
pub mod replica;
/// NXDB-54: specialist roles: import an agent roster, pick roles for a task (catdb NTI-12).
pub mod roles;
pub mod router;
/// Audit 2026-12-19 item 16: Ed25519-signed safeguard reports bound to their input bytes.
pub mod safeguard_signing;
pub mod safeguards;
/// NXDB-41/42: hardened safetensors reader and byte-identical converter into partitions.
pub mod safetensors;
pub mod self_train;
pub mod selftrain;
pub mod serve;
/// NXDB-58.W3: skills and recipes k publishers agree on, over the pack commons (ENW-3).
pub mod serve_consensus;
/// NXDB-58.W2/W13 and NXDB-68 routes of `nxdb serve --embodied`: body directory, reputation and gap board.
pub mod serve_embodied;
/// NXDB-68: the gap board: what agents cannot do yet, reported by machines in the P2P-AI gateway's format.
pub mod serve_gaps;
pub mod serve_intents;
pub mod serve_packs;
/// Audit 2026-12-19: per-tenant isolation and quotas for `nxdb serve` (tenants file of token digests).
pub mod serve_tenants;
pub mod serve_votes;
pub mod serve_witness;
pub mod sharing;
pub mod sign;
pub mod sliced;
/// NXDB-57: read-only snapshots of a store, remote range-read mirrors, pulls (peer / replica import).
pub mod snapshot;
/// NXDB-57: snapshot benchmark (local vs range mirror vs context route vs full pull).
pub mod snapshot_bench;
/// NXDB-57: the read-only snapshot endpoint (`nxdb snapshot serve`).
pub mod snapshot_server;
/// NXH-ENT-04 & NXH-OSS-08: monotonic `.nxskill`/`.nxbundle` revocation store & cold/warm benchmark paired CI.
pub mod sneakernet_and_bench_index;
/// NXH-W8-09 & NXH-W8-10: 4-Corner Square Gate scorecard, Dory 2.0 k-pool isolation, and Black-Hole v7.1 verifier.
pub mod square_gate_and_v71;
pub mod storage;
pub mod store;
/// NXDB-46: partitions as sweep slices: router order, hash-chained signed full-audit receipt, incremental sweep.
pub mod sweep_slices;
pub mod table;
pub mod tiers;
/// NXDB-43: tool cards as `tool` segments, per-request tool routing with a recall mode, tool-result cache.
pub mod tools;
/// Pure NEXUS-UMFS-v1 detached model sidecar validator & RS(k,m) shard overhead planner.
pub mod umfs_sidecar;
/// Native 622,200-goal Universal Expansion Matrix contract verifier (10K + 100K + 500K).
pub mod universal_matrix;
/// NXDB-42: images as content-addressed partitions, encoder-output cache, image-embedding lookup.
pub mod vision;
/// NXH-W9-01/05 & NXH-W8-12: shared-prefix swarm 4-bucket planner, paired compression gate, and OpenLife quarantine ledger.
pub mod wave_n10_prefix_swarm_quarantine;
/// NXH-W12-02/03/04: Nexus-KV2 asymmetric 2-bit KV + exact-span anchor, Kai's 4-question physics, and arena anti-thrash.
pub mod wave_n11_kv2_and_physics;
/// NXH-W9-03/07/08: opt-in LastKV 4-bucket planner, clean-room Trellis feasibility, and R&D 3D hyperplane-sector index.
pub mod wave_n9_kv_quant_geometry;
pub mod wear;
#[cfg(windows)]
mod winacl;
/// Windows physical-disk detection for storage::detect_class (NXDB-PC-8 findings).
#[cfg(windows)]
pub mod windisk;
pub mod words;
pub mod write_probe;
