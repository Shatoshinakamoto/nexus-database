---
name: real-run-test-plan
description: Plan for real-model/runtime/desktop testing (PR #247): where it lives, the 8 workstreams W1-W8, rules for parallel threads
metadata:
  type: project
  modified: 2026-11-28T12:27:58.379Z
---

Owner asked 2026-11-28 for thorough real-run testing of engine and both desktop apps (experimental = production,
safeguards must not block legitimate use), run by many Sonnet 5.5 medium threads with load balancing.

Plan: `docs/qa/real-run-test-plan.md` (PR #247, branch claude/project-thread-2vq3oo). Workstreams: W1 runtime,
W2 formats/conversion, W3 merge/fuse/train, W4 proxy/gateway/CLI/E2E, W5 production/Fourth Mode/safeguards,
W6 desktop Linux + safeguard friction, W7 Windows PC + hardware (only one using the PC), W8 roadmap row verification
and bug ledger (only W8 edits REVIEWED_ROWS).

**Why:** only 3 of 17,718 roadmap entries are independently verified; main once had 191 rows "done" without compiling.
**How to apply:** each thread edits only its Touches list; shared docs edited last after rebase; max 4 cloud builds at
once; regenerate HistoryTest INDEX with `history_test.py index`. See [[long-runs]], [[unx-implementation]].
