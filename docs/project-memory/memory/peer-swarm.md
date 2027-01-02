---
name: peer-swarm
description: Automatic peering + model slice swarms thread (2026-12-01): plan PEER-SWARM-PLAN.md, SWM ids, NEXUS-owned STUN separate from P2P-AI, status
metadata:
  type: project
  modified: 2026-12-01T06:26:32.948Z
---

Owner asked 2026-12-01: automatic peering, model sharing, auto-join of "dynamic slice swarms", and NEXUS's own
public STUN communication separate from the P2P-AI network.

- Plan: docs/roadmap/PEER-SWARM-PLAN.md (PR #392), ids SWM-0..14, decisions SWM-D1..D10, rules SWM-SR-1..10.
- Key decisions: native Rust crate `crates/nexus-swarm`; NO P2P-AI runtime dependency (supersedes NTD-04/NTD-09;
  NT-08 rewired to SWM-14, NT-11 absorbed); signing domain `NEXUS-SWARM-V1\n`; own STUN codec (RFC 8489 Binding only);
  QUIC+TLS1.3 (quinn/rustls) for sessions at SWM-6; discovery listens on LAN by default, everything else after one
  consent (`swarm.enabled`), then auto-join; distributed inference separate trusted-only switch (SWM-11).
- Owner approved 2026-12-01 (decision card): merge #392 and every later SWM PR from this thread, lowest first, after rebase + local tests. #392 merged.

- Owner 2026-12-01: all peer traffic compressed then encrypted (SWM-D11); prompts shared with peers is OK; add switch `swarm.inference.peers = all` (trust every authenticated peer), default `trusted` (SWM-D7).

- PR-by-PR build history (SWM-1..SWM-12, pitfalls) is in [[peer-swarm-history]]. Each merge needs a fresh owner card (auto mode). Never run `cargo fmt` on nexus-runtime / nexus-swarm.

- 2026-12-07 PC queue rule: after the SWM-13 two-NAT run stops, message the Neuro-Synaptic thread (<internal-id>) and start no PC builds/runs until it reports done. Pushing to main from cloud is blocked by auto mode without a fresh owner card.

**How to apply:** follow the plan's order (SWM-1 STUN → SWM-3 identity → SWM-4 swarm ids → ...). Related:
[[network-training]], [[rubiks-cube-runtime]], [[growth-limits]].
