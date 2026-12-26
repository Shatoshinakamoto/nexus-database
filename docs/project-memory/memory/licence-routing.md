---
name: licence-routing
description: Licence detection, accepted-licence selector and licence-pool routing (LIC ids) across nexus-engine + P2P-AI
---

Owner brainstorm 2026-12-05 (thread "Add license-aware routing and detection"): users tick accepted licences,
optionally auto-detected from their project; P2P-AI routes only to models whose licences fit; detection for all
formats incl. .nxm; merged/grown .nxm parts keep per-part licences so runtime can route to licence pools.

- Plan: nexus-engine docs/features/licence-detection-and-pools.md §9 (LIC ids); P2P-AI docs/features/licence-routing.md §9.
  Registry registry/unx-license-flags.json = 25 ids + unknown (LIC-11 added llama3.1/3.3/4, qwen, qwen-research,
  stabilityai-ai-community, deepseek, mrl; flags from published texts; user/revenue-threshold licences NOT
  commercial-allowed). Mirrored in gateway internal/licence, CLI, desktop, web; scripts/licence_mirror_sync_check.py
  diffs ids + fingerprints (EXPECTED_IDS constant must be raised with the registry).
- Done on main 2026-12-05: LIC-1..9, LIC-11, LIC-6 (opt-in NEXUS_LICENCE_ACCEPTED / NEXUS_LICENCE_ALLOW_UNKNOWN,
  nexus-runtime licence_gate.rs), LIC-7 advisory (/api/show nexus_licence -> node licence_hint -> gateway
  licence_advisory routes:false), LIC-10 gateway side (manifest optional units, GATEWAY_LICENCE_POOLS default off,
  only licence_pool_v1 nodes; nodes refuse pool jobs). Last commits: nexus-engine f1cd18f4, P2P-AI cfab680d.
- Done on main 2026-12-06: LIC-10b (shared parser nexus_p2p_profile::parse_licence_pool; proxy refuses
  nexus_licence_pool for Ollama models; runtime allows only optional v2.1 composite components; Go node lists
  licence_pool_v1 only with a FORCED nexus-proxy listing it, re-checks at send). LIC-7b (GATEWAY_LICENCE_ATTESTERS,
  licence_attest.go: fresh report from listed peer, pinned digest, fills only a MISSING catalogue licence, audited).
  Desktop per-project store (licenceProfiles.ts, remembers detected project licence). Commits: nexus-engine
  4233c8d5, P2P-AI a6400610 / 400846d3 / 749f6752.
- Nothing open in the LIC plan. Possible follow-ups: Python/TS/Rust/C++ nodes still refuse pool jobs; chat runs
  only a composite's compiled text weights. Desktop ui-smoke.mjs fails at its first test independent of licence work.
- Rules: unknown or conflicting licence = fail closed; gateway catalogue is the routing authority.
- Split: restructure thread owns node_attach.go/core.go/config.go; licence thread added small LIC-10 hooks there
  (told them). internal/licence, licence lane, node model_info, plan()'s licence filter belong to licence work.
- Gotchas: other threads committed conflict markers into P2P-AI docs/CHANGELOG.md; grep after merges.
  `cargo fmt -p` reformats ~100 unformatted nexus-engine files: use rustfmt on single new files only.
