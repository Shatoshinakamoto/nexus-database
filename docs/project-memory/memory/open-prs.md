---
name: open-prs
description: Which open PRs were left unmerged on purpose and why; how merge sweeps are done
---

Merge sweep 2026-12-05 (thread "Merge ready open pull requests"):
- Merged P2P-AI #650/#651/#652 (dependabot) and #656 (pushed main-merged branch straight to main; GitHub marks it merged).
- P2P-AI #658 (Arena passes 6-10): owner chose "strip the private copy, then merge". Squashed to main 78c8dc5f
  WITHOUT `P2P-AI-Private/` (never put private code in public P2P-AI). PR ids renumbered vs main's parallel ids:
  pages 09-14->15-20, ADR-046..054->048..056, D23..D55->D31..D63, queue rows 11..21->16..26. Main's ADR-046/047 are licence.
  Follow-up: port mirror's private changes (P7-S2, P7-F2, routing studio) from branch arena/ba6119b1-p2p-ai to P2P-AI-Private.
- Pitfall: Arena branches number ids in parallel with main; check ADR/page/D/queue-row collisions before merging.
- nexus-engine #457 (MDC/GPU backends) waits on owner in its own thread (RX 580 vs merge now); conflicts in docs/HistoryTest.
- Sweep method: test locally, archive with scripts/history_test.py run, merge lowest first; for conflicts only in
  HistoryTest INDEX/README + CHANGELOG, merge main into the PR locally, take main's index then `history_test.py index`.
- scripts/test_volunteer_upstreams.py must be run as `python3 -I <file>` (unittest mixins break pytest collection).
- Follow-up: P2P-AI-Nodes/Python/requirements-punch.txt still pins aioquic 1.8.0 (deploy lock is 1.9.2).
