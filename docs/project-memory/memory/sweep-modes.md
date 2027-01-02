---
name: sweep-modes
description: native sweep modes (till answered, N cycles, incremental, full) + three-level retrieval config; PR #338 merged 2026-11-30; files, benchmark status, gh api PR recipe
metadata:
  type: project
  modified: 2026-11-30T08:01:26.599Z
---

Owner asked 2026-11-30 for sweep modes on the sliced runtime and configurable retrieval in runtime, .nxm and desktop. PR #338 merged 2026-11-30.

- Code: `crates/nexus-runtime/src/sweep_exec.rs` (modes, BM25/sequential/stratified order, doubling, confirm, notes, grounded stop rule: evidence >= 12 chars verbatim in a shown slice), `retrieval_settings.rs` (merge request > runtime file > model manifest `retrieval` block > built-in; `allow_model_defaults` switch). `NexusManifest.retrieval` + `rewrite_manifest` in nexus-ollama.
- CLI `sweep`, `retrieval-defaults`, `retrieval-settings`; HTTP `/v1/nexus/sweep/run`, `/v1/nexus/retrieval/{settings,resolve}`. Desktop: Runtime → Retrieval tab (`claude-ui/src/views/RuntimeRetrieval.tsx`).
- Roadmap ids SWP-* in `docs/roadmap/SWEEP-MODES-ROADMAP.md`; research plan `docs/research/selective-retrieval-plan.md` (EXP-SWP-01..06).
- Benchmark `tests/real/runtime/sweep_bench.py`. Cloud run (Phi-4-mini Q4) was very slow on CPU (~1.3 prompt tok/s); PC run on <pc-path> started via Remote Control. Results go in a follow-up docs/HistoryTest PR (SWP-13, SWP-B2, SWP-B3).
- PC result (PR #345, 2026-11-30): Llama 3.1 8B q4_0, 26/28, 0 wrong stops; ranked till-answered/doubling/incremental ~1/3 tokens of one-shot. Model kept at <pc-path>. Cloud container restarts kill long background runs; keep cloud runs small. Fixed: evidence with trailing '(s03)' (PR #339); Windows debug exe main-stack overflow (CLI now on 16 MiB thread). Next: SWP-B4 paraphrased/two-hop questions.
- Small models (Qwen 0.5B, Granite 1B) follow the ANSWER/EVIDENCE format poorly.
- GitHub MCP server is retired for this org: create PRs with `gh api -X POST repos/Shatoshinakamoto/nexus-engine/pulls -f head=... -f base=main -F title=@file -F body=@file`, merge with `gh api -X PUT .../pulls/N/merge -f sha=<full sha>`. Main moves fast; expect to re-merge main 1-2 times (HistoryTest INDEX/README: take theirs, then `history_test.py index`).

Related: [[long-runs]], [[mock-audit]]
