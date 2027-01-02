---
name: universal-nxm-plan
description: Unified multi-modal .nxm plan (docs only, 2026-11-23) - where it lives, UNX id naming and why, the owner decisions (all 18 decided 2026-11-24), traceability and merge pitfalls
metadata:
  type: project
  modified: 2026-11-24T03:05:39.873Z
---

Docs-only plan for one combined `.nxm` that holds text, image, voice and video models and works out its own
tags as it grows. Asked for by the owner on 2026-11-23 as planning only: nothing is built, no source changed.

- **Where:** `docs/roadmap/universal-nxm/` in nexus-engine (hub `README.md` plus pages 01 to 10; page 10 `10-handoff-and-next-steps.md` is the START POINT for a new agent: state, rules, ordered to-do, merge steps). Reading copy in
  the project files folder `universal-nxm-plan/`. Branch `claude/project-thread-z14dja`, PR #18 merged; review follow-up PR #20 MERGED 2026-11-24 (a356a9d; follow-up link/route fix PR #22 merged d0c8786; all A/E/B/C findings applied; critic list F applied by d88646f, 2026-11-24, medium/low software done in 1c252b3: 106 tools in page 06 sections 2.9/3.4/4.8/5.2/6.5, sources in review/2026-11-24-doc08-sources.md; whole critic list applied). Owner decided 2026-11-24 that producing models IS in scope (UNX-RSH-08); added in d82f3da as phase P9, goal G11, decision D11, PAR-L1..L9, BR-45..54, DR-41..47, UNX-SR-20..25, GAP-19..22; 191 tasks now. Checks now live in the repo (PR #24 MERGED 2026-11-24, d2f571f): `python3 -I scripts/unx-plan-check.py` (plan consistency) and `python3 -I scripts/docs-tests.py` (five docs tests); raw research records in `review/data/`.
- **Ids:** prefix `UNX` (goals `G1..G11`, decisions `D1..D18`, phases `P0..P9`, gaps, invariants, security rules
  `UNX-SR-01..25`, tasks `UNX-<workstream>-NN`), plus `PAR-*` parity rows, `BR-*` backend and `DR-*` desktop
  requirements. **Why:** `scripts/coverage-audit.py` matches feature ids by substring, so any id containing `F-NN`
  changes the generated coverage matrix. `N7` to `N24` are research hypothesis numbers in `docs/track2/`, and `U1`
  to `U4` belong to the desktop redesign ([[desktop-redesign]]).
- **Owner decisions:** D11-D18 (model production) DECIDED 2026-11-24, owner said "go with recommended for all": wrap tools, order text>image/video>speech, copyleft only as user-installed connections, no RVC training in P9, task-level fidelity measure, EU record on every export, ledger rows opt-in (UNX-FMT-19), no pickle-resume exception. D1-D10 also DECIDED 2026-11-24 via decision card (accept all recommendations: additive v2.1 + store, linked default, isolated backends first, ECDSA P-256, pickle refused + sandbox conversion, permissive native engines bundled, Hub lookups on request, speech before image, PROJECT.md rows at P1 start, safe content defaults). D10 locked set DECIDED 2026-11-28 (PR #248): only the child-safety block is locked; the other media rules are switchable safe defaults with legal warnings. P4 is unblocked.
- **Desktop:** page 07 only states requirements; the desktop redesign thread owns the apps.
- **Traceability:** page 07's backend table names the page 09 tasks for each `BR-*`; the `UNX-DSK-*` tasks hand
  over every `DR-*` once; new ids go at the end of their table. The totals are repeated in `docs/README.md`
  (subsection 0.1), the `docs/CHANGELOG.md` bullet and the PR body: update all three when a row or task is added.

**How to apply:** start work on model formats, tags, the composite `.nxm` or media backends from the tasks on
page 09 and record decisions there. Re-check live facts (versions on page 06, advisories on page 08, the Hugging
Face task list on page 03) before code depends on them. Advisory ids go into docs only after a live database
lookup returns them ([[security-scans]]). Large review runs: see [[workflow-usage-limit]].

Merge-friendly spots in shared docs, because other open branches insert at the top of the same files: changelog
entry after the v2.9.0 block, security-log entry above the first rule, docs index subsection 0.1.
