---
name: p2p-nexus-restructure
description: P2P-AI restructure for NEXUS nodes (NR ids): plan file, what's built, rules, split with licence thread
---

Thread "Restructure P2P-AI network for NEXUS nodes" (started 2026-12-05).

- Plan + status of every owner ask: P2P-AI `docs/restructure/NEXUS-NODES-RESTRUCTURE.md` (NR-1..NR-14). Designs it links:
  docs/brainstorm/04 (NX engine routing), 05 (ADR-042 auto clusters), 06 (Private split), 07 (tool-only + sync), 08 (routing studio), 13 (barebone node).
- Built + pushed to P2P-AI main 2026-12-05 (commits 37f62c3d, 38a590cf): NR-1 engine lanes (`engines` caps), NR-2 engine routing
  (GATEWAY_ENGINE_ROUTING=auto, X-P2P-Engine-Policy), NR-3 routes (X-P2P-Route climb-up/down/custom), NR-4 auto clusters
  (GATEWAY_AUTO_CLUSTERS=engine|total). All off by default. Files: gateway engine_lanes.go, engine_routing.go, route_ladder.go,
  autocluster.go, nexus_fabric_config.go, nexus_fabric_test.go; node engine_lanes.go.
- Design choice: tier stays Node.Cluster; shard is separate Node.Shard (tier routing untouched). Engine routing only in chat path (server.go after plan()).
- Owner said (2026-12-05 message, own words): direct commits to the repos' main instead of PRs; unstable code in separate opt-in files.
- Licence thread ("Add license-aware routing and detection") owns internal/licence, routing_profile licence lane, model_info; agreed to stay out of each other's files.
- Also pushed 2026-12-05: NR-11 `internal/syncfabric` package (HLC, CRDT board, Merkle, signed envelopes; not wired yet);
  NR-5 run_route.go (run-start headers; until-solved / ladder-bounce move rung on run_tests is_error; event route.climbed).
- NR-6 part 1 pushed (agent runs stick to home shard, run_route.go). NR-15 added: route on measured fit cards
  (nexus-engine RTM-19, `nexus-fit --json`, arena P2P-AI/08), suggested by the runtime-methods thread.
- NR-6 part 2 pushed 2026-12-05 (267c79b1): tools_pairing.go (project copy prefers idle peer in run's home shard, then paired
  tools shard), federation_shards.go (hello feature shards_v1, capacity field `shards`, counts only). Test configs built in code:
  set `c.Fabric = defaultFabric()` before switching a mode on; hub capacity tests need jsonRoundTrip (ints refused).
- NR-11 step 1 pushed 2026-12-05 (35ec6164): federation_inventory.go, GATEWAY_FABRIC_INVENTORY_SYNC=on (hub feature
  inventory_v1, record inventory_root + models_unchanged, 409 inventory_resync). Shared boards still open.
- NR-9 done 2026-12-05 (50c0b201): Python/Rust/TS/C++ nodes send engines=[ollama] (deprecated nodes, ADR-034).
  C++ build can't run in the cloud: proxy 403s github.com archive downloads (FetchContent) -> mark such runs invalid.
- NR-10 part 1 pushed 2026-12-05 (717cc2fd): foreman.go, GATEWAY_FOREMAN=on, /v1/foreman/grants, node cmd run_grant,
  node route /v1/node/model_call. Part 2 = Go node loop + project binding. Pitfall: use quoted heredocs ('EOF') for
  doc-editing python scripts, backticks in unquoted heredocs run as commands.
- NR-10 part 2 pushed 2026-12-06 (b172e9cf): Go node foreman.go (config foreman, feature foreman_v1, loop with 5 fs
  file tools, /v1/node/foreman_report); gateway grants need goal, optional project_id (copy holder). Node tests use
  MockGateway.Handle hook for extra routes. NR-10 done; follow-ups: grant-scoped test runs, shard pairing.
- NR-11 step 2 pushed 2026-12-07 (cb67e5bd): GATEWAY_FABRIC_BOARDS=off|local|shared (+ _FILE), fabric_boards.go
  (admin /v1/admin/fabric/boards), federation_boards.go (POST /v1/member/boards, boards_v1, trusted members only),
  syncfabric/board_checked.go. NR-11 step 3 pushed 2026-12-07 (5670c1a1): foreman_boards.go, grant field board_task (admin keys),
  assignee grant@writer, report writes status word only. Next for NR-11: master anti-entropy.
- NR-14 pushed 2026-12-07 (2c542237): GATEWAY_ENGINE_ROUTING=shadow + GATEWAY_ENGINE_SHADOW_FILE (engine_shadow.go,
  GET /v1/admin/engine/shadow), engine_replay.go + cmd/engine-replay (held-out EV-1 proposal only). Needs a PC slot
  later: real shadow trace + measured fleet speeds. Next: NR-15 fit-card routing.
- NR-15 pushed 2026-12-07 (47089352): fit_routing.go, GATEWAY_FIT_ROUTING=on, node caps fit_card, GET /v1/admin/fit,
  measured tps replaces card after 3 samples; engine-replay gains a "fit" policy. Go node card pushed (fa54edc4):
  fit_card.go, config fit_report (nexus-fit --eta X --json) + fit_models (GGUF base name -> tag); no --eta = start error.
  nexus-fit builds in the cloud (~8 min, cargo build --release -p nexus-runtime --bin nexus-fit). Next: signed cards (RTM-4), host bandwidth budget. NR-14 PC run queued by coordinator (last, after NNS 671B re-time; it messages us).
- NR-11 closed 2026-12-07 (b6950d90): board window rotates past 8; bucket anti-entropy for member<->hub/master measured
  (no gain at 256-model cap) and NOT built. Left: boards admin/desktop page. Open now: NR-12, NR-13, NR-7/NR-8 (PC), NR-14 PC run, NR-15 signed cards/bandwidth budget.
  Pitfall hit again: unquoted heredoc with backticks runs them; use <<'EOF' + os.environ.
- Open after that (older note, NR-11 boards now done): NR-12..NR-15, NR-7/NR-8 (PC). Was: NR-10 part 2, NR-11 shared boards, NR-7/NR-8 (PC), NR-12, NR-13, NR-14, NR-15.
- Old next list: NR-9 engines in Python/Rust/TS/CPP nodes, NR-11 wiring, NR-8 native lane (PC).
- Desktop ui-smoke (P2P-AI-Desktop/app/tests/ui-smoke.mjs) fixed 2026-12-06 (c0456b6c, 78/78): the mock must answer
  every new IPC command a page calls at load, or checks cascade. Use SMOKE_TIMEOUT_MS=3000 while fixing; run takes ~10 min at 30 s.
- Pitfalls: `history_test.py verify` reports 3 old desktop runs with missing screenshots (pre-existing). New agent run events
  must be added to agentEventTypes (agent_runs.go) or TestAgentEventTypesCoverEveryEmit fails. Run `go vet` (go test's vet
  misses copylocks). Other threads push to P2P-AI main often: on merge conflicts in HistoryTest INDEX.csv/README.md take theirs, then `history_test.py index`.
