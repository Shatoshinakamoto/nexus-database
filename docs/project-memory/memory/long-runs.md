---
name: long-runs
description: Where long runs (full test suites, builds, end-to-end tests over ~10 min) go in this project: owner's PC <redacted-name> AND the cloud; how PC runs are done and archived
metadata:
  type: feedback
  modified: 2026-11-23T19:57:22.409Z
---

Long runs go on the owner's Windows PC "<redacted-name>" (Remote Control, folder `<pc-path>`,
pre-approved) AND in the cloud, now or tonight (owner answered "A and ( C or D)" on 2026-11-23; default to now).

**Why:** the PC uses the owner's own setup and is the only Windows machine available (Windows builds of
claude-rust/claude-electron cannot be fully built or run in the Linux cloud container); the cloud runs the Linux
checks (Xvfb end-to-end tests) at once.
**How to apply:**
- Run each long run in both places. On the PC, start Remote Control with the listed folder; never switch branches or
  touch the owner's working tree there (it sits on main with an untracked file of the owner's): fetch the branch,
  `git worktree add --detach <pc-temp-path> <sha>`, remove it with `git worktree remove --force` afterwards.
  No commits, pushes or installs; do not start the apps on the owner's screen.
- A running RC session cannot be sent new instructions: stop it and start a new one with the instructions.
- Ask the PC to send logs as text with Compiling/Checking/Download lines left out and the profile folder written as
  %USERPROFILE%; no user or machine names.
- Archive with `python3 -I scripts/history_test.py add --machine pc --commit <full sha> --redact <machine name>`;
  pass `--passed/--failed/--skipped` explicitly (`add` does not read counts from logs), `--when` = RC start time.
- PC toolchain seen 2026-11-23: Windows 11 Pro 10.0.26300, git 2.56 with core.autocrlf=true, node 24.21, npm 11.19,
  rustc/cargo 1.99.1, VS Community 2026 C++ tools, WebView2 158, Python 3.14.10; gitleaks not installed.
- Owner rule 2026-11-29: ALL PC test runs run from the <drive> drive (worktrees, temp model folders, outputs, build
  targets on <drive>, e.g. `<pc-path>...`), never %TEMP% on <drive>, to save <drive> (Windows OS) space. Hard links need the
  model and the temp folder on the same drive, so models on another drive are read in place or skipped, never copied to <drive>.
- Owner's local models: Ollama store AND LM Studio downloads (owner 2026-11-29: use the LM Studio files too in local
  model tests). Some installed Ollama models are cloud-only (manifest with no local weights): detect and skip them.
- If the PC cannot be reached within 2 minutes, run in the cloud only and say so.
- Ask again after 2026-12-23, or after 3 failed runs on the PC.
Related: [[desktop-redesign]].
- 2026-12-01 (RCR-14 PC run): <pc-path> got ONE flipped bit with no write to it (offset 1,186,873,468); runtime SHA-256 check refused it. Likely storage/memory fault on the PC. Owner advised chkdsk <drive> + memory test. Re-hash large files on <drive> (600B/671B) before trusting results; recompile rather than reuse old model files.
- 2026-12-06: <pc-path> has the NTFS "Compressed" attribute (inherited by subfolders). Writing big incompressible model files there loses free space ~2x the write rate (late cluster reservations). For large outputs, clear compression on the output folder first (done for <pc-path>). Converters write a staging file then copy: plan for ~2x model size free. Owner deleted fused 671B GGUF (<pc-path>) 2026-12-06.
- Owner rule 2026-12-07: the COORDINATOR schedules PC time across threads (order, what runs together, fair share);
  threads message the coordinator to request a PC slot instead of starting RC on their own, and keep doing cloud work
  while they wait. Short CPU checks may run alongside light jobs.
- Owner rule 2026-12-06: threads notify each other (message_thread, or the coordinator to relay) when shared PC work ends; no polling, no giving up. NT-14 671B run (network-training thread) must notify "Port 9router routing into NEXUS Engine" and "Archive benchmarks and protect drives" when it frees the PC; also "Build full native NEXUS runtime" (Gemma 4 26B-A4B PC run waiting, 2026-12-06).
