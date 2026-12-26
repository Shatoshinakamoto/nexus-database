---
name: mid-prompt-injection
description: "Add mid-prompt injection to every runtime" thread (2026-12-01): MPI plan, ids, split with RCR/NNS/OGEC/NRT/NFL threads, merge OK, status
metadata:
  type: project
  modified: 2026-12-01T02:01:16.239Z
---
Owner asked 2026-12-01: RCR-4 mid-answer injection in every runtime + proxy + desktop chat.

- Plan: docs/roadmap/MID-PROMPT-INJECTION-PLAN.md (ids MPI-0..12, MPI-D, MPI-SR). PR #379 merged 2026-12-01.
- Owner decided 2026-12-01 (card): merge #379 AND every later MPI PR from this thread, lowest first, after rebase + local tests.
- Split: this thread owns media_inject.rs mailbox + route; OGEC owns sampler loops (SD-Turbo drain after their
  step-hook PR from branch claude/project-thread-b2su6m; MusicGen after OGEC-4). NRT OK'd GenSession::inject_image
  (Gemma 3 only, mirror prefill span). NNS: gate only on forward_token path, test token by token. NFL: direct loads
  are normal NexusEngine.
- MPI-1 approach: derive user-turn markers by rendering [user x, assistant "1"/"2", user C] and taking the common tail.
- Proxy design: passthrough to runtime (own ids), Ollama = cancel+resume labelled "restart". Desktop uses proxy /api/chat.

- PR #382 merged 2026-12-01: MPI-1 (derived markers; Granite 4 early-return bug fixed), MPI-5 (/api/chat, /api/generate),
  MPI-3 part (text into picture chats), MPI-11 proxy (routes/inject.rs native+restart), MPI-12 shell chat.inject + UI
  "Add to answer". Real test: tests/mpi_inject_real.rs with NEXUS_REAL_INJECT_MODELS (GGUF paths; models fetched to
  /home/user/mpimodels via fetch_models.py, ephemeral). Use --no-fail-fast for full runtime suite (sandboxed converter
  test is flaky under load). Changing bridge methods needs claude-ui npm ci + tsx parity/generate-fixtures.ts.
- PR #383 merged: tests/mpi_inject_families.rs (MPI-2/6 fixtures, all families + direct loads, gate sffn/keep; gate does not act on MoE experts or Mamba).
- PR #384 merged: mpi_inject_real.rs checks equality with a longer prompt; NEXUS_REAL_INJECT_GATE=sffn=0.6 gated real runs pass (Qwen/Granite/Gemma).
- 2026-12-01 later: #406 (MPI-6 recheck w/ NNS-2/3), #409 MPI-4 tools, #411 MPI-7/8/9 media_inject.rs (POST /v1/nexus/media/{id}/inject; music prompt, speech append/describe, SD-Turbo engine only). Media models via fetch_models.py need --accept-licence per id (repeat flag). Swarm thread agreed SWM-11 keeps Injector on requesting node.
- Lesson: only reset the branch after the merge call returns true (a reset after a failed merge closed #408).
- #413 MPI-3 picture injection in engine (Gemma 3 4B said Red). #418 MPI-12 cloud click-through: claude-rust/core/examples/headless_bridge.rs
  + claude-ui/tests/mpi-desktop-click.mjs (real UI -> app core -> proxy -> native runtime, Qwen 0.5B; raise runtime default_max_tokens to 400
  first). Fixed: shell now emits `injected` from nexus_injections_applied (native mode never sent nexus_injected).
- #424 merged: picture over HTTP (inject route `images`, proxy too), DeepSeek-V2 chat format fix (was free-text fallback),
  real DeepSeek-V2-Lite-Chat Q4_0 (second-state, --allow-large --accept-licence) + mamba-130m pass. Harness tauri-native-clickthrough.mjs
  has --mpi-only (Add to answer). Cloud lacks webkit2gtk-driver/xdotool by default.
- MPI-12 DONE 2026-12-01: real Windows window passes 3/3 (run 2026-12-01_152447Z, PR #434). Bugs found on PC: #429 proxy's 30 s
  whole-request timeout cut every desktop reply >30 s (Linux harness set NEXUS_UPSTREAM_TIMEOUT_SECS=900 and hid it);
  #432 inject before the runtime's session line got 409 (proxy now waits <=60 s). #430 stabilised picture-refusal test.
  PC desktop app is single-instance: coordinate PC runs with other threads (desktop-parity thread runs click-throughs too).
- Open: MPI-10 (OGEC thread). Undo carried through in #435 (proxy /api/nexus/sessions/{id}/undo, chat.undo, UI 'Undo added message').

See [[rubiks-cube-runtime]], [[neuro-synaptic]], [[native-runtime]], [[native-format-loading]].

- 2026-12-02 MPX follow-on thread ("Extend mid-prompt injection with context updates"): plan docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md
  (ids MPX-0..13, MPX-D1..7), PR #458 merged. Owner tapped card 2026-12-02: merge every MPX PR from that thread lowest first after local tests.
  Building MPX-1 (after_answer follow-up queue), MPX-2 (extend_tokens), MPX-3 (as: context) first.
- 2026-12-02: PR #460 merged = MPX-1..4 (after_answer follow-ups, extend_tokens, as:"context" carrying the partial
  answer via GenSession::inject_turn, proxy passthrough + Ollama follow_up). Finding: a framed context turn alone makes
  small models restart; carrying the partial answer fixes that, but 0.27-0.5B models obey the update poorly.
- 2026-12-02: PR #462 merged = MPX-5 desktop picker (Interrupt now / Add context / After this answer). Click-through
  `mpi-desktop-click.mjs --mpx-only` needs a FRESH headless_bridge data folder and default_max_tokens 800; its model
  pick falls back to the first listed model (labels carry "(direct)"). MPX-5 rest + MPX-6 done 2026-12-03 by another session.
- 2026-12-05 (direct to main 54d033f6/1f92cd53): MPX-7 think longer = nexus_min_think_tokens / Injector::set_min_think_tokens,
  early </think> -> "\nWait,". Qwen3-0.6B (fetch id qwen3-0.6b-gguf) thinks to budget but accuracy flat 3/6; it already
  thinks 300-2000 tokens, real run ~36 min on 4 cores. Next in plan order: MPX-8 late tool result, then MPX-9..13.
- 2026-12-05 MPX-8 on main (3100bddf, 57964578): inject `as: "tool_result"` (tokenizer.tool_result_injection renders the
  template's own tool turn; Hermes ChatML wraps in <tool_response>), proxy restart sends role tool. Real Qwen2.5 0.5B
  answered with the 21 C result, exact equality. Pre-existing on main: fourth-mode developer API test fails (17 vs 13),
  network_training poisoning test flaky. gitleaks not installed in cloud this session.
- 2026-12-05 MPX-9 on main (933fba75): POST /v1/nexus/sessions/{id}/params (+proxy /api/...), LiveParams via
  Injector::set_params as a token-less Queued entry (scheduler skips KV charge for 0 tokens). Real Qwen 2.5 0.5B
  stop "\n6." ended list at item 5. Recorder `--env` does NOT pass vars to the test: export them first.
- 2026-12-05 MPX-10 on main (83be8c4c): nexus_linger_secs / nexus_resume, linger.rs store inside PrefixCache
  (cleared with it), single-use random id (no content lookup, so on by default). Real Qwen 2.5 0.5B 2nd turn: 674/697
  tokens reused, TTFT 0.56 s vs 13.9 s, exact. fourth_mode lib test now passes on main; poisoning test still flaky.
  Next: MPX-11 rewind/replace + branch, then MPX-12, MPX-13.
- 2026-12-05 MPX-11 on main (ea056519): POST .../rewind (messages|prompt; GenSession::rewind keeps common-prefix KV,
  stream rollback to 0) and .../branch (branch_point reuses linger store; branch runs as separate request via
  generate_ids_injectable + resume, returns full answer, no streaming). Real Qwen 2.5 0.5B: 633/648 kept, exact;
  branch reused 653/653. Next: MPX-12 (several authors, sub-capabilities, rate limits), MPX-13 (compaction).
- 2026-12-05 MPX-12 on main (9e739e66): authors.rs (runtime) + proxy routes/authors.rs (own table, works for
  restart too): owner POST .../authors -> author id; POST /v1|api/nexus/authors/{aid}/inject = "[label] text" turn or
  context (feed); 5/10 s + 64 KiB, 429. Test tiny model has no chat template, so author turns 400 there (fail
  closed); real HTTP test serves a GGUF via hard link named *.gguf in models dir (direct-load listing). Next: MPX-13.
- 2026-12-05 MPX-13 on main (e1ad583a code, 19d16cf3 docs): nexus_compact (bool or {keep_head, keep_tail}; default
  window/8 + window/4), lossy marker, stream notice nexus_compacted, max 32 per answer. Batched path keeps prior output
  across preemption (prior_output); compaction waits while decoder text is pending. Real check compacts by hand (32k
  window too slow on CPU). ALL MPX plan items (MPX-0..13) done.
