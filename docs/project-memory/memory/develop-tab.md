---
name: develop-tab
description: Develop tab + nexus-develop board/MCP + NEXUS CLI plan (DEV/CLI ids), built 2026-12-05; status and gotchas
---
Thread "Build Develop tab and NEXUS CLI" (2026-12-05), committed DIRECTLY to main (a62f4b39, owner rule).

- Plan: docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md (DEV-1..12, DEV-2b, CLI-1..10), registered in
  scripts/master-roadmap-inventory.py FEATURE_PLANS. Docs: features/develop-tab.md, commands/nexus-develop.md,
  files/develop-board.md. Credits for FocusQueue, Hermes Kanban, Kimi Code CLI etc. in CREDITS.md.
- Code: claude-rust/core/src/develop.rs (board, one file <data>/develop/board.json, O_EXCL lock), develop_bridge.rs
  (bridge develop.get/act, 54 methods), src/bin/nexus-develop.rs (show/act/mcp/actions). UI: claude-ui views/Develop.tsx,
  components/develop/*, lib/develop.ts. Models drive it with ```nexus-develop JSON blocks in chat or MCP.
- Person vs model actor: model can't approve/run checks, routingSet, projectRemove, force done, confirm credits.
  Check approval bound to SHA-256 of argv+workdir.
- Done: DEV-1,2b,4,5,6,9, CLI-1. Open: DEV-2 real model run, DEV-3 save in real app, DEV-7 real scan + AI review,
  DEV-8 gateway side (P2P-AI), DEV-10 small-model work loop, DEV-11 Tauri click-through cloud+PC, DEV-12 scraping, CLI-2..10.
- Gotchas: itemAdd needs projectId (create a project first); gitleaks not installed in cloud (build v8.30.1 with go);
  repo not rustfmt-clean, format only new files; screenshots in /mnt/project-files/develop-tab/.
- 2026-12-05 owner asked: style Develop around the Claude desktop layout + all its display features (first build
  only did Threads that way). Redesign on main 0b589c4f: DevelopRail (rail on every section, tree filtered by section),
  mode bar, DevelopHome (project page, knowledge, ProjectsGrid, artifacts), artifacts pane in DevelopThreads.
  Board: project instructions/knowledge/archived are PERSON-ONLY (persistent prompt-injection risk); artifacts = notes
  kind "artifact" + format, shown as text only. Still not done: the other platforms' extras (ChatGPT/Grok/AI Studio/
  Codex/Hermes/OpenClaw) beyond Claude's layout. Click-through script: /tmp/devshots2/shoot.mjs, archived in HistoryTest.
- 2026-12-05 owner OK'd the redesign; wants it "as sleek as Claude desktop" (context window + environment display) plus
  well-chosen features from other apps. Main a7aceda0: context ring + /context panel, Compact, Ask/Plan/Auto (Plan Apply
  still as model actor), run settings, add-to-answer (MPI), edit/resend. Feature map = plan §3a, rows DEV-13..20
  (open: DEV-17 compare, DEV-18 Think/Research, DEV-19 Codex diff cards, DEV-20 channels via MCP).
- 2026-12-06 owner: Claude-like dark colours for Develop, port all Claude desktop features, Bypass permissions, and
  several side panels at once. Main 81033409 (DEV-21..24): theme-claude vars on .dev-shell (default on, toggle),
  DevelopSidePanels (context/subthreads/artifacts/progress/environment, stack|columns, localStorage), styles, Think,
  attachments, slash cmds, Stop, rename/export/delete, thumbs, shortcuts. Bypass = person-only bridge action bypassSet
  (dialog, 15/30/60 min, project.bypassUntil), model may checkApprove/Run; bypass_refusal blocks shells/-c/sudo; MCP never.
  Click-through /tmp/devshots3/shoot.mjs (25 checks). Not built: web search, MCP connector picker, voice, share links.
- 2026-12-06 owner: "need this + github repository support + connections support". Main 6318e3e1 (DEV-25..28):
  github.rs/github_bridge.rs (api.github.com only, key GITHUB_TOKEN), web.rs/web_bridge.rs (SearXNG/Brave connection
  kinds; web.fetch SSRF-checked + pinned DNS), remote_chat_bridge.rs connections.complete (asks once per conn per run,
  non-streaming). Bridge now 60 methods. Board project.repos person-only. UI DevelopConnectors.tsx (menu, GitHub card +
  picker), remote model ids conn:<id>/<model>, ATTACH_MARK folds attachments, Share = no-script HTML file.
  Click-through /tmp/devshots4/shoot.mjs (20 checks, needs Connections on + demo conns). Open: DEV-29 voice (bridge
  lacks multipart; mic permissions per OS), per-chat MCP server picker, real-app check of all of this (DEV-11).
- 2026-12-06 owner: "all the default connections Claude supports + what 9router supports". Main 66134f64 (DEV-30..32):
  Browse providers (lib/providerCatalog.ts from scripts/gen-provider-catalog.py; 9router API-key list + models.dev;
  subscription-login providers excluded), connection kind mcp + Browse connectors (lib/connectorCatalog.ts; Claude's
  Google connectors have no public MCP URL), mcp_client/mcp_oauth/mcp_bridge (OAuth 2.1 PKCE+DCR+loopback; every
  mcp.call asks), Develop per-chat connector switches + ```nexus-tool blocks. Bridge 64 methods. Not tested against
  real vendors yet. Thread "Port 9router routing into NEXUS Engine" owns registry/router9-providers.json + Router9 tab;
  generator could read that registry later. Click-through /tmp/devshots5/shoot.mjs (17 checks).
- 2026-12-06 owner: "connections Antigravity/AnythingLLM/LM Studio support + open source GitHub alternatives". Main
  6b74506a (DEV-33..35): kind local (http only to loopback/private IP literals; key over http only to loopback;
  fetcher client_for uses a no-proxy client for local hosts), forge.rs (gitlab.com, codeberg.org, gitea.com or a
  saved gitlab/gitea code-server connection; repos named host/path; same github.* methods), 31 more connectors
  probed live (alsoIn labels), gen-provider-catalog.py reads registry/router9-providers.json (56 featured).
  Click-through /tmp/devshots6/shoot.mjs.
- 2026-12-06 coordinator relay of owner "continue on all open threads" -> DEV-36 done, main 73a3a26b: mcp_stdio.rs +
  local_mcp_bridge.rs, localMcp.list/save/remove/stop (68 methods), vault shell slot local-connectors, stdio- ids
  route mcp.tools/call. Linux bwrap sandbox (fixed paths; ro /, tmpfs home+/tmp, ro-bind PATH toolchains under home
  + ~/.local/share/uv + CA files when network on). Win/macOS UNISOLATED (accepted risk, SECURITY-LOG). Real test:
  NEXUS_REAL_LOCAL_MCP=1 cargo test --lib real_reference_servers (needs proxy env passed: NET_ENV only with network).
  UI: components/LocalConnectors.tsx, lib/localConnectors.ts (9 pinned presets). Click-through /tmp/devshots7.
  Next open: Windows sandbox (P2P-AI vendored Codex sandbox?), DEV-29 voice, DEV-11 real desktop/PC check.
- 2026-12-06 DEV-36b (main 1288574a): macOS Seatbelt profile (paths only as -D params, untested, no Mac) + Windows Job
  Object (kill on close, 64 procs, 4 GiB; NO file isolation, accepted risk). P2P-AI Codex sandbox is one-shot/offline,
  unfit for long-running MCP. Windows type-check via scratch crate /tmp/wjcheck (full core cross-check needs C compiler).
- 2026-12-06 DEV-29 dictation (main eb52584d): voice.rs/voice_bridge.rs, voice.arm (130 s mic window, native dialog once
  per run) + voice.transcribe (WAV check, raw audio/wav to runtime /v1/audio/transcriptions; HttpRequest.raw). 70 methods.
  window.rs grants Microphone only when armed + app page; Permissions-Policy microphone=(self); Info.plist. UI Dictate
  button hidden without navigator.mediaDevices (Linux WebKitGTK). Read aloud NOT built. Click-through /tmp/devshots8
  (Chromium fake mic). src-tauri check needs apt libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev.
- DEV-11 PC check queued: Neuro-Synaptic thread (<internal-id>) messages when PC
  is free; then test Windows job, dictation (needs Whisper in runtime) and local connectors on the PC window.
  2026-12-07 coordinator re-ordered PC queue: network-training thread messages me (I'm 5th); AFTER DEV-11 message
  "Build full native NEXUS runtime" (<internal-id>) (03:44Z update; NOT OGEC,
  NOT drive-safety). Meanwhile build in cloud: read-aloud, Windows file isolation.
- 2026-12-07 DEV-29b read aloud (main 74be2719): voice.speak (71 methods) -> runtime /v1/audio/speech voice default wav,
  HttpRequest.binary_reply (base64), WAV checked <=5 MiB/300 s, UI speechPieces (no code) + Web Audio (no CSP change).
  Runtime TTS = Piper worker or native VITS; transcription accepts raw audio/wav (not only multipart). /tmp/devshots9.
- 2026-12-07 DEV-36c (main 95903629): win_sandbox.rs (Job moved here) + opt-in NEXUS_LOCAL_MCP_WIN_LOW_INTEGRITY=1:
  restricted low-IL token, CREATE_SUSPENDED, HANDLE_LIST, job before resume, workdir labelled low; .cmd/.bat refused,
  npx.cmd -> node.exe + npx-cli.js. Blocks writes only (not reads/network). Windows check: scratch /tmp/wscheck.
  Recorder --env does NOT reach tests: export NEXUS_REAL_LOCAL_MCP=1 first (one run marked invalid for this).
  PC DEV-11 list: dictation, read aloud, job + low-IL connectors (npx/uvx presets) on the real window.
