---
name: w8-roadmap-verification
description: W8 (roadmap row verification) state: PR #250, F-32..F-38 registration trick, triage script, rows reviewed but not marked
metadata:
  type: project
  modified: 2026-11-28T12:36:58.155Z
---

W8 thread of [[real-run-test-plan]], PR #250 (branch claude/project-thread-9hh6zi), 2026-11-28.

- UNX-DOC-04 registration: PROJECT.md rows F-32..F-38 with milestone text containing "PLANNED"; coverage-audit then skips the test check. Remove PLANNED only when a real-run test names the id. coverage-audit only counts git-tracked files, so `git add` new docs before running it.
- `scripts/master-roadmap-evidence.py` (+ MASTER-ROADMAP-EVIDENCE.txt) is a triage only, never marks rows. `--check` compares.
- Reviewed, NOT marked: UNX-CMP-06 (test covers 3 of 10 generation changes), UNX-FMT-14, UNX-DET-03. Verified count still 3.
- The plan page docs/qa/real-run-test-plan.md is not on main until PR #247 merges; do not link it (docs-tests fails on broken links).
- GitHub MCP update_pull_request cannot set assignees.

**How to apply:** continue W8 passes as W1..W7 report; add REVIEWED_ROWS only after whole acceptance ran. See [[unx-implementation]].
