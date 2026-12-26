---
name: desktop-redesign
description: Owner's 2026-11-23 request to build new claude-electron/ and claude-rust/ desktop apps in nexus-engine; decisions, constraints and status
metadata:
  type: project
  modified: 2026-11-24T10:20:00.000Z
---

Owner (<redacted-name>) asked on 2026-11-23 for new redesigned NEXUS desktop apps in nexus-engine top-level folders
`claude-electron/` and `claude-rust/`, keeping `desktop/` and `packages/nexus-desktop` untouched.
P2P-AI-IDE, TandemForge, P2P-AI, P2P-AI-Private are read-only references (no pushes/PRs there).

**Why:** owner wants a modern, sleek, production-ready rewrite informed by features in the other repos.
**How to apply:**
- Plan: `docs/architecture/claude-desktop-redesign-plan.md` on branch `claude/project-thread-4nhwej`.
- Shared React UI in `claude-ui/` (owner decision). Preview ids `dev.nexusengine.claude-electron` /
  `dev.nexusengine.claude-rust` (final: see N2). Do NOT use `dev.nexusengine.desktop` or the `nexus-desktop` folder.
- One push branch, one draft PR #19 (owner: keep it updated, push before usage runs out).
- Code-signing certs and update-signing keys must come from the owner (signing + update feed wait on them).
- Facts: gateway is Node (`node:sqlite`), desktop passes port 11437. See [[long-runs]], [[security-scans]].
- Done: PR 4a/4b/4c, PR 5 packaging (`claude-rust/scripts/package.mjs`, `scripts/desktop-sbom.mjs`,
  `.github/workflows/claude-desktop.yml`), plan 11.2 N1-N5 (owner 2026-11-24: Tauri app is the universal app).
  N1 gateway SEA; N2 id `dev.nexusengine.nexus-desktop`, `/usr/bin/nexus-desktop`, imports preview settings only;
  N3 NSIS+MSI ok on PC; N4 `--sign` via signing.mjs (owner: build both paths, token thumbprint AND Azure Trusted
  Signing; real run waits for owner's cert; CI signing TODO); N5 claude-electron/ deleted (answers frozen in
  claude-rust/parity/frozen-electron.json).
- Update feed (plan 10.4) built 2026-11-24 (3489f58, 7730df1): updates.check/install, tauri-plugin-updater 2.14.1,
  `package.mjs --update-pubkey/--update-endpoint` (scripts/update-signing.mjs). Throwaway key only; owner must give
  key + feed host. Still TODO: latest.json publish step, channels.
- 2026-11-24 owner: do PR 6 + phases 7-10 incl. all optionals. PR 6 done+pushed (17144ba): ideas 9-14, 57-60;
  new crate nexus-p2p-profile; services now refuse non-loopback --host without --profile p2p-ai; C2 still open.
  Phase 10 gateway side missing in P2P-AI: build desktop side with Planned badge.
- Phases 7-10 done+pushed 2026-11-24: 7 API view + Chat Workspace (cde528c), 8 Connections + node helper (d2c04e2),
  9 Missions (84c67bb), 10 Tools > Share planned (520397d); docs b181ead. Bridge methods 49. Sandboxed runs (P23)
  and tool sharing (P28) are disabled switches until a sandbox adapter / P2P-AI gateway side exist. Using a
  connection as a chat model is not built yet. Parity: new proxy actions go in POST_FREEZE_ACTIONS (fixed bodies).
- PR #19 MERGED into main 2026-11-24 (merge 23df4fc, owner asked). New work: restart branch claude/project-thread-4nhwej
  from main, new PR. Windows run 7-10 done (archived); fixes in PR #21 (merged 2026-11-24, b1755cd; next work restarts the branch from main). Owner asked about signing with a <redacted-name>
  FIDO key: FIDO-only keys can't sign; offered a throwaway self-signed test cert (waiting for OK + key model).
- RC sessions on the PC must only test; one RC once proposed starting N5 itself on another branch: stop RC after report.
- On the PC cargo test needs claude-ui\dist built first (tauri generate_context!).
- Gateway bundle: `node scripts/build-gateway-bundle.mjs <empty out>` (root `npm ci --ignore-scripts` first). The
  gateway refuses to start with no MCP server/tool allowed (tests use claude-ui/tests/support/mcp-echo-server.mjs).
- Owner, 2026-11-23: after PR 4, PR 5 and the PR, merge both variants into ONE universal app (plan 11.2: Tauri
  shell + Rust core, 5-check gate, steps U1-U4).
- Owner's PC holds <pc-temp-path> folders (offered to delete, no answer yet; don't delete unasked).
- 2026-11-24 PR #23 MERGED (f49df18): old desktop apps moved to deprecated/ (desktop-electron, desktop-rust, nexus-desktop; map in deprecated/README.md); NEXUS Desktop (claude-ui + claude-rust) is the default. Owner chose to KEEP folder names claude-rust/claude-ui (no rename to claude-desktop) for now.
