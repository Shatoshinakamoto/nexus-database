---
name: security-scans
description: How the secret, dependency and hidden-character scans in nexus-engine are run and archived, and three pitfalls that produced false results on 2026-11-23
metadata:
  type: reference
  modified: 2026-11-23T20:19:00.158Z
---

Scans before every push of the desktop redesign branch (see [[desktop-redesign]]), each recorded with
`scripts/history_test.py run` from the repository root:
- osv-scanner 2.7.1 over `claude-rust/Cargo.lock`, `claude-ui/package-lock.json`, `claude-electron/package-lock.json`;
  the six accepted Rust advisories are listed in `docs/SECURITY-LOG.md` (glib RUSTSEC-2024-0429 and five unmaintained).
- gitleaks 8.30.1 `git --log-opts=origin/main..HEAD --redact` (no prebuilt binary in the cloud: built from source
  with Go into the scratchpad, so it prints no version).
- hidden/bidi character scan over claude-rust, claude-ui, claude-electron, docs, scripts, HistoryTest.
- `history_test.py verify --base origin/<branch>` last, with gitleaks on PATH.

Pitfalls (each caused a wrong result that is now kept in HistoryTest with a note):
1. gitleaks always reads `<scanned folder>/.gitleaksignore` as well as `--gitleaks-ignore-path` (cmd/root.go).
   `--gitleaks-ignore-path /nonexistent` does NOT turn the list off for a scan of the repo's commits; scan a
   `git clone --no-checkout --shared` copy instead. Commit-less entries hide the finding in every commit.
2. `\uXXXX` written in tool input (Write/Edit/Bash) is decoded into the raw character. Build such characters
   in code with `chr(0x202E)`; never type the escape.
3. Four archived scanner copies hold raw hidden characters in their pattern and cannot change (append-only):
   pass them as `--known` (153520Z_d0a5f67, 192239Z_4eeb097, 200022Z_0a5d877, 200151Z_0a5d877 artifacts).

**How to apply:** reuse the commands in `docs/files/gitleaks-ignore.md` (Verify) and the run folders
2026-11-23_200013Z, 201231Z, 201735Z (scanner + controls in artifacts/) as templates.
- 2026-11-24: never `git add HistoryTest` while a recorder run is in progress: its working folder
  `HistoryTest/runs/.packing-*/` (raw, unredacted output) got committed once (b181ead). Now in .gitignore (fa89f70).
  Removing such a folder makes `history_test.py verify` fail append-only until the branch is pushed.
