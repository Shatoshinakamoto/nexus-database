# NXDB documentation index

| Page | What it covers |
|---|---|
| [roadmap/BUILD-GUIDE.md](roadmap/BUILD-GUIDE.md) | How to build the open roadmap goals and how each is checked |
| [files/site-ecosystem.md](files/site-ecosystem.md) | `site/tools/ecosystem.json`: the list of public NEXUS sites every page links to, every entry and both allow-lists |
| [commands/site-browse.md](commands/site-browse.md) | `site/tools/browse.mjs`: opens every page of the site in a real browser, desktop and phone, and reports what does not work or does not fit; `serve.mjs` shows the site on your own computer |
| [commands/site-check-ecosystem.md](commands/site-check-ecosystem.md) | `site/tools/check-ecosystem.mjs`: checks the links between the NEXUS sites, offline or with `--live` |
| [configuration/site-vercel.md](configuration/site-vercel.md) | `site/vercel.json`: which branches deploy, when a deployment is skipped, redirects and every security header |
| [configuration/site-live-workflow.md](configuration/site-live-workflow.md) | `.github/workflows/site-live.yml`: moves the branch Vercel deploys, only when `site/` changed on `main` |
| [features/site-home-and-roadmap.md](features/site-home-and-roadmap.md) | Home and roadmap pages of the documentation site: read from the plan, the studies and the sources, with a build that stops when a figure loses its source |
| [features/site-pages.md](features/site-pages.md) | Guides, tutorials, examples and API pages of the documentation site: text files that take commands, tools, constants and figures from the source |
| [features/partition-reader-web.md](features/partition-reader-web.md) | Web page and JavaScript module that open a partition file, draw it and check its hashes in the browser |
| [commands/site-check-pages.md](commands/site-check-pages.md) | `site/tools/check-pages.mjs`: checks a page's commands, links, figures and wording |
| [files/site-example-programs.md](files/site-example-programs.md) | The Python and Rust programs a reader copies from the site: what they do, options, security |
| [configuration/gitattributes.md](configuration/gitattributes.md) | `.gitattributes`: the same line ends on every system, and files that git never converts |
| [configuration/site-tools-package.md](configuration/site-tools-package.md) | `site/tools/package.json`: the pinned packages of the site builder and their check |
| [configuration/site-vercelignore.md](configuration/site-vercelignore.md) | `site/.vercelignore`: what is not published, and why |
| [features/site-visual-lab.md](features/site-visual-lab.md) | Visual Lab: labs that run a model taken from the code, with source links, an honest status and a checker |
| [files/site-lab-specs.md](files/site-lab-specs.md) | `site/assets/lab/specs/<id>.js`: the lab spec format, every field and limit, and every lab that has a spec |
| [commands/site-check-labs.md](commands/site-check-labs.md) | `site/tools/check-labs.mjs`: checks every lab's model, worked examples and cited source files |
| [roadmap/NXDB-ARCHITECTURE-PLAN.md](roadmap/NXDB-ARCHITECTURE-PLAN.md) | The architecture, honest limits, science base, TwIL-8B track, NXDB and TWL rows, PC checks |
| [`roadmap/OMASHEET-CONCEPTS.md`](./roadmap/OMASHEET-CONCEPTS.md) | Omasheet concepts plan (OMS): this repo's six rows, built 2026-12-26; full plan and `.nxs` format in nexus-engine. |
| [features/knowledge-branches.md](features/knowledge-branches.md) | Persistent knowledge branches: zero-copy branch, store snapshot, diff, three-way merge (UNXDB-1) |
| [features/command-options.md](features/command-options.md) | How `nxdb` checks the options of every command before it starts, so that a mistyped one is never lost |
| [features/network-server.md](features/network-server.md) | `nxdb serve` over HTTPS (TLS 1.3), tokens, limits, audit log, verified partition fetch, `NxdbClient`, signed body pack commons (NXDB-64 / 64b, NXDB-58.40), isolated tenants with quotas (`--tenants`) |
| [research/nxdb88-body-read-replicas.md](research/nxdb88-body-read-replicas.md) | NXDB-88 design only: body read replicas in one owner's fleet by journal shipping, and what must land first |
| [research/nxdb24-learned-index.md](research/nxdb24-learned-index.md) | NXDB-24: a learned index pays only from about 100,000 evenly spread keys, and no lookup here is that big |
| [research/nxdb21-mathlib-store.md](research/nxdb21-mathlib-store.md) | NXDB-21: 187,997 Mathlib statements as a store, against SQLite FTS5 |
| [research/nxdb62-shared-tensors.md](research/nxdb62-shared-tensors.md) | NXDB-62: disk saved by sharing identical tensors, measured on one model family |
| [research/nxdb81-latent-prefix-bytes.md](research/nxdb81-latent-prefix-bytes.md) | NXDB-81: prefix files in the KV cache's own format: what was wrong, what is written now, bytes and times for each format |
| [research/nxdb-relevance-floor.md](research/nxdb-relevance-floor.md) | `compose --min-overlap`: 0.5 keeps every on-topic hit, off-topic context 974 -> 159 tokens (PC-20 finding); runtime chat default |
| [research/nxdb-word-variants.md](research/nxdb-word-variants.md) | Opt-in query-time word variants (`store query --variants N`): plural swaps found 179 / 175 of 200, `loader` for `loading` 136 / 150 with 8 variants and 192 / 189 with 16, exact queries unchanged, 15 to 20 ms more only on non-exact queries |
| [research/nxdb-chunk-compression.md](research/nxdb-chunk-compression.md) | Per-chunk zstd: document text 87 % smaller, f16 weights 24 %, Q8 weights ~1 %; real-docs store 43 % smaller, same 300/300 answers, same query time |
| [research/nxdb-verified-map-bench.md](research/nxdb-verified-map-bench.md) | Zero-copy verified memory map: warm verified reads at unchecked-mmap speed, 9-210x the verified chunk cache, each chunk hashed once |
| [research/nxdb64b-https-cost.md](research/nxdb64b-https-cost.md) | NXDB-64b: TLS 1.3 costs about 0.4 ms per request; query 3.3-3.6 ms over HTTPS vs 117.6 ms for the old server |
| [research/nxdb55-lessons-vs-catdb.md](research/nxdb55-lessons-vs-catdb.md) | NXDB-55: experience memory vs catdb's lessons on 300 error shapes: 1.5-5.1x faster per call, same 300/300 lookups, 17 % more bytes |
| [research/nxdb56-tiers.md](research/nxdb56-tiers.md) | NXDB-56: use-based tiers on a skewed load: 62 % of bytes off the hot tier, same answers, archive attach checks every byte |
| [research/nxdb53-sitelearn-sink.md](research/nxdb53-sitelearn-sink.md) | NXDB-53: site learning into NXDB stores vs catdb: page phrase found 521 vs 190 of 541, half the bytes, faster writes |
| [research/nxdb54-notebook-roles.md](research/nxdb54-notebook-roles.md) | NXDB-54: notebook and roles vs catdb: same citations 123/123, same role division 234/234 (search), import 7x faster |
| [research/nxdb91-notebook-retrieval.md](research/nxdb91-notebook-retrieval.md) | NXDB-91: notebook ranking and shown part after catdb's NTI-146/148: asked fact readable for 86 of 88 questions (73 before), same passages as catdb's newest build 263/263 |
| [features/notebook-and-roles.md](features/notebook-and-roles.md) | Notebook answers with system citations; specialist roles import and pick (catdb NTI-107/12 parity) |
| [commands/nxdb-notebook.md](commands/nxdb-notebook.md) | `nxdb notebook` prompt, check and passage |
| [research/nxdb97-notebook-inflections.md](research/nxdb97-notebook-inflections.md) | NXDB-97: other forms of the question's words in the notebook ranking: with two of four words changed the right passage comes first for 697 of 900 questions (389 before), plain questions 839 (845 before) |
| [commands/nxdb97-word-forms.md](commands/nxdb97-word-forms.md) | `scripts/bench/nxdb97_known_item.py` and `nxdb_word_variants.py`: do word forms find what the plain words find? Independent word families, known passages |
| [research/nxdb77-paraphrase-hits.md](research/nxdb77-paraphrase-hits.md) | NXDB-77: stored teacher answers for reworded questions: 10 of 12 found, but a wrong page for close opposites, so not built |
| [commands/nxdb77-paraphrase-study.md](commands/nxdb77-paraphrase-study.md) | `scripts/bench/nxdb77_paraphrase_study.py`: the measurement behind it |
| [commands/nxdb91-notebook-retrieval.md](commands/nxdb91-notebook-retrieval.md) | `scripts/bench/nxdb91_notebook_retrieval.py`: model-free measure of whether the notebook shows the asked fact, for one or more builds |
| [commands/nxdb54-notebook-vs-catdb.md](commands/nxdb54-notebook-vs-catdb.md) | `scripts/bench/nxdb54_notebook_vs_catdb.py`: `nxdb notebook` against `nexus-catdb notebook` on the same passages with a mock model |
| [commands/nxdb21-mathlib.md](commands/nxdb21-mathlib.md) | `nxdb21_prepare_mathlib.py` and `nxdb21_score.py`: the NXDB-21 Mathlib benchmark |
| [commands/nxdb-share.md](commands/nxdb-share.md) | `nxdb share`: several model files with each identical tensor kept once (NXDB-62) |
| [commands/nxdb-roles.md](commands/nxdb-roles.md) | `nxdb roles` import, pick and eval |
| [features/experience-memory.md](features/experience-memory.md) | Experience memory of a store (catdb LRN parity) |
| [features/tiers.md](features/tiers.md) | Hot / warm / archive tiers, sealed archives, detach and re-attach |
| [commands/nxdb-lessons.md](commands/nxdb-lessons.md) | `nxdb lessons` subcommands |
| [commands/nxdb-store-tiers.md](commands/nxdb-store-tiers.md) | `nxdb store tiers` subcommands |
| [research/nxdb57-sharing.md](research/nxdb57-sharing.md) | NXDB-57: snapshot sharing: 300/300 contexts identical in every mode; range mirror first answer 68 vs 1,072 ms for a pull with 16 % of the bytes; context route 7 % of the bytes |
| [features/snapshot-sharing.md](features/snapshot-sharing.md) | Read-only snapshots, remote range mirrors, pulls and the snapshot endpoint |
| [commands/nxdb-snapshot.md](commands/nxdb-snapshot.md) | `nxdb snapshot` subcommands and flags |
| [commands/nxdb-branch.md](commands/nxdb-branch.md) | `nxdb branch` subcommands and flags (UNXDB-1) |
| [commands/ci.md](commands/ci.md) | CI gates (tests, clippy, RustSec audit, gitleaks) and how to run them locally (also the release: SBOM, signed provenance, reproducible build) |
| [commands/win-cross-check.md](commands/win-cross-check.md) | `scripts/win_cross_check.py`: checks from Linux that the crate still builds for Windows (NXDB-94) |
| [research/nxdb-physics-bounds.md](research/nxdb-physics-bounds.md) | Per-token lower bounds for 671B MoE and TwIL-8B on laptop, desktop and GPU |
| [research/twil-8b.md](research/twil-8b.md) | TwIL-8B facts, licence, verified hash, conversion and parity results |
| [research/nxdb27-decision-primitives.md](research/nxdb27-decision-primitives.md) | NXDB-27 decision primitives: accuracy, calibration and speed vs generation (ARC-Easy, BoolQ) |
| [research/nxdb5-router-bench.md](research/nxdb5-router-bench.md) | NXDB-5 router benchmark on 1,313 partitions: hybrid sketch + topics beats the gate; tree beam is a negative result |
| [research/nxdb9f-safeguard-detectors.md](research/nxdb9f-safeguard-detectors.md) | NXDB-9f: card and dataset safeguard detectors on 11 real cards and 4 datasets; precision hand check |
| [research/nxdb27b-router-temperature.md](research/nxdb27b-router-temperature.md) | NXDB-27b: a fitted temperature calibrates the topic router but does not route better than flat top-k (negative) |
| [research/nxdb18-partition-cache.md](research/nxdb18-partition-cache.md) | NXDB-18: shared partition cache, 1-4 agents, cache sizes, plain LRU vs admission, parity |
| [research/nxdb6-composer.md](research/nxdb6-composer.md) | NXDB-6 composer: ranking + topic spread 90 % vs 79 % topic hit, compression at tight budgets, dedupe no gain here |
| [research/nxdb7-escalation.md](research/nxdb7-escalation.md) | NXDB-7: escalate-once policy; confidence catches wrong answers at ~2x random; temperatures make thresholds honest but do not rank better |
| [research/nxdb9c-guard-model.md](research/nxdb9c-guard-model.md) | NXDB-9c: native Qwen3Guard-Gen-0.6B on 4,158 public guard prompts, F1 within 1 point of its report, 1.7 s per prompt on CPU, why it does not feed the built-in guards |
| [research/nxdb38i-lazy-router.md](research/nxdb38i-lazy-router.md) | NXDB-38i: router word totals stored, word table read and checked per block when a query needs it: one-shot compose fresh 34.1 -> 18.1 ms p50 (catdb 42.1), after 2,000 learned pages 45.6 -> 29.1 (catdb 41.1), peak RAM 17.4 -> 9.1 MiB (catdb 9.0); same answers |
| [research/nxdb58-network-records.md](research/nxdb58-network-records.md) | NXDB-58.W2/W3/W5/W13: directory, consensus, witnessed done and reputation measured: writes 0.1-0.2 ms, whole-list consensus finds 100 % of simulated agreements vs 76 % for the gateway's old rule at 10 % slips |
| [research/nxdb58-body-wave1.md](research/nxdb58-body-wave1.md) | NXDB-58.0..58.2: the body spine against nexus-embodb on the same workloads (writes, routes, picture states, tasks, open, bytes, verify); same ids, routes and checklists |
| [research/nxdb58-mcp-body.md](research/nxdb58-mcp-body.md) | NXDB-58.4: the body tools in `nxdb mcp` against nexus-embodb's MCP server: same 18 tools and answers, every tool 2.0-14.9x faster per call, start 8.8 vs 174 ms |
| [research/nxdb58-explain.md](research/nxdb58-explain.md) | NXDB-58.34: explain a task on the body against nexus-embodb: 300 / 300 reports equal, competence advice 300 vs 0 until embodb's bare-app-name bug was fixed (then equal 300 / 300), explain 7.6 vs 19.3 ms, reopen to the first explain about 2x faster, plus journal events, closing proof and past moments embodb cannot give |
| [research/nxdb58-stores-wave3a.md](research/nxdb58-stores-wave3a.md) | Saga, prospective, receipts, effector stores vs nexus-embodb: equal answers, timings, disk |
| [research/nxdb58-history-keep.md](research/nxdb58-history-keep.md) | Bounded journal history (trim --keep, set_history_keep): folders -45..-85 %, writes level; fixed checkpoint cost left |
| [research/nxdb58-compact-checkpoints.md](research/nxdb58-compact-checkpoints.md) | Compact small checkpoints (64-byte segment alignment): trimmed turn 112 -> 18 KB (embodb 20 KB), bschema 168 -> 75 KB; reads level |
| [research/nxdb58-packs.md](research/nxdb58-packs.md) | NXDB-58.14 packs vs nexus-embodb: byte-identical segments, equal imports and 1,200/1,200 equal plans on seeds 59-61, export 22-25 vs 32-33 ms; Go reader reads Ed25519 packs only |
| [research/nxdb58-blackboard-retest.md](research/nxdb58-blackboard-retest.md) | NXDB-58.9 blackboard retest on LiveCodeBench (board 27/80 vs best-of-4 34/80) and NXDB-58.12 cliché retest on fitting tasks (16 vs 15 of 16): neither built |
| [research/nxdb58-voice.md](research/nxdb58-voice.md) | Voice bank and singing score vs nexus-embodb: equal answers and guide tones, add 4x faster |
| [research/nxdb58-episodes.md](research/nxdb58-episodes.md) | Visual episodes and sound events vs nexus-embodb: equal answers, see 5x and recall 4x faster, disk gap |
| [research/nxdb58-wave2a.md](research/nxdb58-wave2a.md) | Vocal gestures, body schema, turn-taking vs nexus-embodb: equal answers, 5-6x faster writes, disk gap |
| [research/nxdb58-stores-wave3e.md](research/nxdb58-stores-wave3e.md) | Document twin vs nexus-embodb: equal outlines, reads, edits, undos and files; timings, disk |
| [research/nxdb58-stores-wave3d.md](research/nxdb58-stores-wave3d.md) | Demo capture, world atlas, curiosity vs nexus-embodb: equal answers, timings, disk |
| [research/nxdb58-stores-wave3c.md](research/nxdb58-stores-wave3c.md) | File-acting saga journal vs nexus-embodb: equal steps, undos and final file trees, timings, disk |
| [research/nxdb58-stores-wave3b.md](research/nxdb58-stores-wave3b.md) | Vault, affordance, rehearsal, preference stores vs nexus-embodb: equal answers, timings, disk |
| [research/nxdb58-done.md](research/nxdb58-done.md) | NXDB-58.32: done criteria on the body against nexus-embodb: 5,000 / 5,000 check reports equal, 1,000 / 1,000 unproven "done" claims refused (embodb closes them as done), `done_check` 3.5-3.9 vs 24 us, checked finish 109-113 vs 1,192-1,233 us, reopen to the first check 35-40 vs 53-56 us after a fold (keyed blocks; the first JSON layout lost) |
| [research/nxdb58-waits.md](research/nxdb58-waits.md) | NXDB-58.30: learned waits on the body against nexus-embodb: every recommendation equal (61,200 / 61,200), flaky steps 29-35 / 400 vs 190-211 with a fixed 150 ms sleep, recommend 1.7-2.4 vs 20-25 us, reopen about half embodb's; level at the worst live tail and observe p99 (rows 58.11b, 58.5d); embodb's published 400/400 is an RNG artifact |
| [research/nxdb58-trails.md](research/nxdb58-trails.md) | NXDB-58.11: trails on the body against nexus-embodb: 1,500 / 1,500 recalls in the same order, touch 130 us vs 14 ms, recall 5.3 vs 17 us; reopen 56-59 vs 78 us folded / as left, keyed blocks v2; NXDB-58.11b paged keyed blocks (KB4) and a cheaper open: live tail now under embodb on 5 of 6 runs, worst live tail still behind (102-133 vs 62-122 us); NXDB-58.11d indexed tail (`body.tail`): worst live tail 51 / 49 / 76 us median vs embodb 60 / 74 / 85 (A/B without the index 106-127), same answers, write p99 level, touch p90 +110 us; NXDB-58.11c session end written with the next record: 8.8-9.6 us p50 (was 120-130, embodb 3) |
| [research/nxdb58-folds.md](research/nxdb58-folds.md) | NXDB-58.5d: the fold rule follows the faculties in the tail and a fold encodes only what changed: J compile 318-414 us vs 578-741 before (embodb 876-1,120), 1k atlas record 138-140 vs 177-182 (p99 0.66 vs 3.3 ms); every reopen kept, J live and worst live reopens under embodb (bench J now median of 7) |
| [research/nxdb58-write-p99.md](research/nxdb58-write-p99.md) | NXDB-58.5e: the tail index covers competence, waits and done, so those bodies fold about 10 times less often: write p99 K 652-701 us vs embodb 1,982-2,371, M 565-642 vs 1,204-1,403, N 970-1,291 vs 2,140-2,769 (main 1.5-3.1 ms); worst live reopens about half of main's; same answers, L and O level, p90 +40-80 us |
| [research/nxdb58-journal-bytes.md](research/nxdb58-journal-bytes.md) | NXDB-58.0b: journal lines v2 (previous hash carried by the reader, record hash in base64url): bytes per record 222 -> 136 on bench M, 269 -> 183 on the 1k atlas; folders a fifth to a third smaller, the trails body now under embodb's; same chain, v1 lines still read; writes, reopens and verify level |
| [research/nxdb58-two-end-plan.md](research/nxdb58-two-end-plan.md) | NXDB-58.1c: atlas plans search from both ends, then finish the start's search inside the band of best routes, so routes stay identical to embodb's (ties included); 10k plan p50 85-91 us vs main 2.0 ms and embodb 56-59 ms, 1k 20-22 vs 81 us |
| [research/nxdb58-small-sample-waits.md](research/nxdb58-small-sample-waits.md) | NXDB-58.30b study (not built): small-sample wait estimators against p95 + 15 ms on five settle-time shapes; they win only on bench M's bounded jitter and lose on skewed times at the same total wait; a larger margin is the efficient trade |
| [research/nxdb58-keyed-blocks.md](research/nxdb58-keyed-blocks.md) | NXDB-58.5c: competence as keyed blocks (format v5), tail records parsed on use, fold at close and every 16 KiB / 32nd: one assessment after a reopen 0.25 ms vs embodb 0.43 (was 2.0), worst live tail 0.33 vs 0.37; writes still 1.7-7x faster |
| [research/nxdb58-fast-open.md](research/nxdb58-fast-open.md) | NXDB-58.5b: a body decodes each faculty and its journal-tail records on first use and folds by bytes: skill list after a reopen 2.4 ms vs embodb 2.8 (was 6.3-14.4); one competence domain 2.0 vs 0.38 ms still behind (fix row 58.5c) |
| [research/nxdb58-competence.md](research/nxdb58-competence.md) | NXDB-58.10: competence on the body against nexus-embodb: every assessment equal bit for bit; record 10.7x, assess 27x, report 31x faster; reopen 4.1 vs 0.38 ms still behind (fix row 58.5b) |
| [research/nxdb58-skills.md](research/nxdb58-skills.md) | NXDB-58.5: skills on the body against nexus-embodb's skill library: same skills, runs, replans and exports both ways; compile 4.5x, begin 11x, import 7x, suggest 47x faster; reopen 6.3 vs 2.9 ms still behind (fix row 58.5b) |
| [research/nxdb58-code-graph.md](research/nxdb58-code-graph.md) | NXDB-58.3: code graph against nexus-embodb on a 1,155-file tree: same outlines and refs; index 1.1 vs 23 s, find 3 vs 26 us, replace 4.8 vs 32 ms, undo 3.4 vs 30 ms; reopen 146 vs 0.3 ms behind. NXDB-58.3b lazy index (1,167 files, 3 seeds): one-shot open + find 310-319 vs 423-441 us, peak memory 5.8 vs 6.2 MB, outline / find / refs / read all faster at p50. NXDB-58.3c lazy writes + delta: one-shot replace 10.5-16.9 vs 28.4-34.7 ms, undo 8.6-11.1 vs 27.3-34.8 ms, in-process edit p50 7 vs 29 ms. NXDB-58.3d new base in the background: slowest of 400 edits 57-68 vs 68-69 ms (58.3c: 736 ms) |
| [research/nxdb60-model-schema.md](research/nxdb60-model-schema.md) | NXDB-60a: Qwen2.5-Coder-1.5B GGUF converted into keyed records in 4.1 s and rebuilt with the exact SHA-256; verified row read 120 -> 56 us p50 after a partition-reader fix (memory map: under 1 us, unchecked) |
| [research/nxdb39-chat-hook.md](research/nxdb39-chat-hook.md) | NXDB-39: `compose - --chat` for the NEXUS runtime's `nexus_nxdb` chat hook; chat messages (options, small talk) find the asked-about page 5.8 / 4.8 -> 97.2 / 97.1 % (catdb 16.3 / 1.3 %), bare and known questions unchanged; chat eval through the runtime |
| [research/nxdb38j-lazy-edit-tables.md](research/nxdb38j-lazy-edit-tables.md) | NXDB-38j: edit word tables store their totals and are read per block; edited partitions' sketches read where the edit wrote them: compose after 2,000 learned pages 29.0 -> 25.8 ms p50 (catdb 38.3, fresh 18.2), remember unchanged; same answers; what is left = NXDB-38k |
| [research/nxdb38h-lazy-edit-words.md](research/nxdb38h-lazy-edit-words.md) | NXDB-38h: word-major edit word tables looked up per query word + fixed vocabulary between compactions: one-shot compose after 2,000 learned pages 123 -> 45.5 ms p50 (catdb 42.9, mean 55.5 vs 62.5); same known and plain answers, topical 87.9 -> 88.65 % |
| [research/nxdb38g-flat-remember.md](research/nxdb38g-flat-remember.md) | NXDB-38g: keyed research cache with a journal + edit-only open without edited partitions: remember at 2,000 learned pages 38.4 -> 14.7 ms (catdb 26.6), 400 pages 12.1 ms (catdb 25.1); NXDB-38 bench unchanged or better |
| [research/nxdb38e-commit-journal.md](research/nxdb38e-commit-journal.md) | NXDB-38e: append-only commit journal + 64 KiB learned partitions: NXDB ahead of catdb on every NXDB-38 bench measure (remember 11.0-11.3 vs 11.9-12.2 ms, learned-page questions 38 vs 50 ms, phrase 32 vs 34 ms); 400-page remember 14.8 vs 24.8 ms (was 47) |
| [research/nxdb38b-one-shot-writes.md](research/nxdb38b-one-shot-writes.md) | NXDB-38b: edit-only open, one commit per batch, hash-record duplicate check, re-import fast path: import 0.08 s vs catdb 1.0 s, re-import 4 vs 35 ms, lookup 2.7 vs 4.0 ms; remember 14.8 vs 13.4 ms still behind, and grows with what the store learned (fix row 38e) |
| [research/nxdb38d-long-documents.md](research/nxdb38d-long-documents.md) | NXDB-38d: long documents that hold the question are cut to their answer instead of dropped: research pages 0 / 60 -> 60 / 60 (catdb 8 / 60), DBpedia unchanged |
| [research/nxdb38c-plain-questions.md](research/nxdb38c-plain-questions.md) | NXDB-38c: plain questions ("Who is X?") found through their rarest run of words: 97.6 % vs catdb 41.2 % (was 10.2 %), known and topical not lower |
| [research/nxdb38-research-import.md](research/nxdb38-research-import.md) | NXDB-38: research cache and document import vs catdb: same contract tests pass; catdb still wins one-shot writes and plain questions (fix rows 38b-38d) |
| [research/nxdb36-fast-open.md](research/nxdb36-fast-open.md) | NXDB-36: router v2 opens the 241k store in 0.056 s (was 0.51 s); one-shot question 46 ms vs catdb 104 ms, same answers |
| [research/nxdb34-vs-catdb.md](research/nxdb34-vs-catdb.md) | NXDB-34: NXDB vs catdb on the same 240,942 documents and 4,000 questions: build, size, recall, precision, latency, edits, tamper test, capability gaps |
| [research/nxdb5c-sliced-sketch.md](research/nxdb5c-sliced-sketch.md) | NXDB-5c: sliced sketch keeps the sketch path from disk (4.9 ms vs 380 ms per lookup over the RAM cap, identical candidates) and is 20x faster in RAM |
| [research/perspectives/01-ask-inventory.md](research/perspectives/01-ask-inventory.md) | Second pass: every ask in the prompt and where it is answered |
| [research/perspectives/02-nexus-engine-capability-map.md](research/perspectives/02-nexus-engine-capability-map.md) | All nexus-engine features and their role in NXDB |
| [research/perspectives/03-storage-for-compute.md](research/perspectives/03-storage-for-compute.md) | What compute can honestly be traded for storage |
| [research/perspectives/04-filesystems-and-writes.md](research/perspectives/04-filesystems-and-writes.md) | Filesystem types, write behaviour, wear budgets |
| [research/perspectives/05-model-families.md](research/perspectives/05-model-families.md) | About thirty model families; "jev" = TypeSafe's Jev; tokens per weight pass |
| [research/perspectives/06-formats.md](research/perspectives/06-formats.md) | Adapters, datasets, indexes and caches |
| [research/perspectives/07-brain-and-nature.md](research/perspectives/07-brain-and-nature.md) | Brain, nervous system and nature designs with tests |
| [research/perspectives/08-math-and-cs.md](research/perspectives/08-math-and-cs.md) | Cost models, sketches, distribution, information theory, the math news |
| [research/perspectives/09-safety-guards.md](research/perspectives/09-safety-guards.md) | Guard training, safeguard detection, topic toggles, guard models |
| [research/perspectives/10-link-groups.md](research/perspectives/10-link-groups.md) | Every link group seen from the database |
| [research/perspectives/11-debate-lessons.md](research/perspectives/11-debate-lessons.md) | Design rules taken from the LLM debate |
| [research/perspectives/12-twil-8b-deep.md](research/perspectives/12-twil-8b-deep.md) | TwIL-8B runs, parity, thinking gap, run costs |
| [research/nxdb44-real-model.md](research/nxdb44-real-model.md) | NXDB-44 on real models: loading from a `.nxm` component (logits), real `.nexus` through NexusView |
| [features/storage-planner.md](features/storage-planner.md) | Drive detection, read probe, tier placement with strain guard |
| [features/safeguard-detectors.md](features/safeguard-detectors.md) | Card and dataset safeguard detectors (`nxdb safeguards card / data`) |
| [features/safety-guards.md](features/safety-guards.md) | Guards outside the weights; locked child-safety guard; audit chain |
| [features/partitions.md](features/partitions.md) | Partition files (chunk-verified segments, Merkle root) and GGUF split/join |
| [features/router.md](features/router.md) | Partition router: word-pair sketches, topic fallback, read order by probability / cost |
| [features/mcp-server.md](features/mcp-server.md) | `nxdb mcp`: MCP tools for agents: read-only store search, partition verify, guards, bounds; embodied body tools (atlas, tasks, code; writes only with `--allow-write`, NXDB-58.4) |
| [features/wear-budget.md](features/wear-budget.md) | Per-drive daily write-wear budget and the bounded write probe (`nxdb wear`, `probe-write`) |
| [features/partition-cache.md](features/partition-cache.md) | Shared partition cache for concurrent agents (`--cache-mb`, `nxdb store concurrency`) |
| [features/composer.md](features/composer.md) | Focal context composer: route, rank, compress, budget, provenance (`nxdb compose`) |
| [features/research-cache.md](features/research-cache.md) | Research cache: links already read and learned are not fetched again (`nxdb store research-lookup / research-remember`, MCP `nxdb_research_lookup`) |
| [features/document-import.md](features/document-import.md) | Document import: office files, PDFs, e-books (via nexus-docconv) and Markdown taught as cited parts (`nxdb store import`) |
| [features/tables.md](features/tables.md) | Tables with formulas, units and exact numbers: sheets, table files, views on CSV and Parquet, answers that keep units (`nxdb table`, `nxdb view`) |
| [features/sliced-sketch.md](features/sliced-sketch.md) | Sliced sketch: the router's sketch test from disk or a compact RAM copy (`nxdb store slice`, `--sliced`) |
| [features/store-edits.md](features/store-edits.md) | Teach and forget one document in a store; append-only commit journal (NXDB-38e); compaction; crash recovery (`nxdb store teach / forget / compact`) |
| [features/explain-and-history.md](features/explain-and-history.md) | Why a question got its context (`nxdb explain`) and what a store had learned at a moment (`nxdb store history --at`) |
| [features/model-schema.md](features/model-schema.md) | Native model schema: a GGUF converted into keyed records (blocks, experts, row tables) and rebuilt byte for byte; keyed row reads (`nxdb model`) |
| [features/embodied-body.md](features/embodied-body.md) | Embodied body: an agent's screen map, task list and code edits, skills and competence in one hash-chained journal with checkpoints, time travel and verify (`nxdb body`; NXDB-58.0..58.10) |
| [features/body-competence.md](features/body-competence.md) | Competence ledger: measured success per domain, aged, with a conservative bound and act / check / ask advice; readable as of any moment (`nxdb body competence`, MCP `competence_*`; NXDB-58.10) |
| [features/body-waits.md](features/body-waits.md) | Learned settle waits: the last 64 settle times per (app, atlas edge) and a recommended wait (p95 + 15 ms) instead of a fixed sleep, as embodb's EMB-30, journaled and readable as of any moment (`nxdb body wait`, MCP `wait_*`; NXDB-58.30) |
| [features/body-explain.md](features/body-explain.md) | Explain a task: embodb's EMB-34 report in one read-only call plus the task's journal events, its done rules and closing proof, and the same report as of a past moment (`nxdb body explain`, MCP `explain_task`; NXDB-58.34) |
| [features/body-saga.md](features/body-saga.md) | Saga journal (NXDB-58.18): reversibility classes, person-only irreversible steps, reverse rollback, checked saga files |
| [features/body-prospective.md](features/body-prospective.md) | Prospective memory (NXDB-58.19): signed, rate-limited triggers that add ledger tasks |
| [features/body-receipts.md](features/body-receipts.md) | Signed action receipts and RFC 6962 daily digests (NXDB-58.23), byte-equal to embodb |
| [features/body-effector.md](features/body-effector.md) | Effector ladder (NXDB-58.24): cheapest rung that works, cli to pixels |
| [features/body-vault.md](features/body-vault.md) | Fact vault (NXDB-58.17): AES-256-GCM fields, blind form filling with handles, policies, leak scan; key sealed with DPAPI (Windows) or a TPM-sealed systemd credential |
| [features/body-affordance.md](features/body-affordance.md) | Affordance manual (NXDB-58.20): observed control effects and reversibility predictions |
| [features/body-doctwin.md](features/body-doctwin.md) | Document twin (NXDB-58.25): CSV / JSON / INI / Markdown units as handles, hash-checked replace, exact undo |
| [features/body-voice.md](features/body-voice.md) | Voice bank and singing score (NXDB-58.7): signed speaker consent re-checked on every use, YIN range, score fit |
| [features/body-episodes.md](features/body-episodes.md) | Visual episodes and sound events (NXDB-58.6 / 58.8): surprising keyframes with links, labelled sounds by band masks |
| [features/body-turn-taking.md](features/body-turn-taking.md) | Turn-taking memory for voice (NXDB-58.33): per-speaker pause ceilings, hold-or-yield verdict |
| [features/body-gaps.md](features/body-gaps.md) | "Cannot do yet" counts and gap reports (NXDB-67): per app and intent, closed by tagged skills, ready report bodies for the embodied network's gap board (printed, never sent) |
| [features/body-vocal.md](features/body-vocal.md) | Vocal gestures (NXDB-58.28): parametric laugh/hum/sigh/whistle/click programs rendered to PCM |
| [features/body-schema.md](features/body-schema.md) | Body schema (NXDB-58.29): hardware profiles, measured click error and latency, point and wait adaptation |
| [features/body-curiosity.md](features/body-curiosity.md) | Budgeted curiosity in a sandbox (NXDB-58.31): least-visited frontier, hard sandbox gate, step budget |
| [features/body-world.md](features/body-world.md) | World atlas over devices (NXDB-58.27): device states, transitions, cheapest action routes |
| [features/body-demo.md](features/body-demo.md) | Demonstration capture to skill (NXDB-58.26): consent, vault values scrubbed to handles, compile to a skill |
| [features/body-pack.md](features/body-pack.md) | Signed embodied packs (NXDB-58.14): nexus-embodb's pack format read and written by the body (Ed25519 + ML-DSA-65), peer import rules, `nxdb body pack` |
| [features/body-saga-fs.md](features/body-saga-fs.md) | File-acting saga journal (NXDB-58.18): performs file / settings actions, exact undo, stops at the person's change, approval-gated irreversible steps |
| [features/body-rehearsal.md](features/body-rehearsal.md) | Overlay rehearsal (NXDB-58.21): dry run, exact diff, digest-bound approval, single commit |
| [features/body-preferences.md](features/body-preferences.md) | Preference ledger (NXDB-58.22): corrections with evidence and decay, exact forgetting |
| [features/embodied-network.md](features/embodied-network.md) | Network records of embodied bodies: machine directory, consensus skills, witnessed done, reputation (`nxdb serve --embodied`, `nxdb body advert`, `nxdb body witness`; NXDB-58.W2/W3/W5/W13) |
| [features/body-done.md](features/body-done.md) | Done criteria: proof rules per task type, as embodb's EMB-32; a typed task is finished as done only with a passing proof (also over MCP and on replay) and the proof fields the rules read are kept (`nxdb body done`, `task finish --proof`, MCP `done_check`; NXDB-58.32) |
| [features/body-trails.md](features/body-trails.md) | Associative trails: links learned between items touched in one session, recall, named trails and forget, as embodb's EMB-11 with fixed-point strengths and sessions that survive a restart (`nxdb body trail`, MCP `trail_*`; NXDB-58.11) |
| [features/body-skills.md](features/body-skills.md) | Skills: proven screen routes become named, parameterised skills run one checked step at a time, with embodb-compatible export / import (`nxdb body skill`, MCP `skill_*`; NXDB-58.5) |
| [features/code-graph.md](features/code-graph.md) | Code graph: outline, find, read, refs and callers of symbols, symbol replace with a SHA-256 precondition and journaled undo (`nxdb code`; NXDB-58.3); stored index read lazily from checked keyed blocks (NXDB-58.3b); edits stay lazy, the log folds into a delta partition (NXDB-58.3c); the new base is built in the background (NXDB-58.3d) |
| [features/convert.md](features/convert.md) | `nxdb convert`: any public model format into one partition and back, byte for byte |
| [research/nxdb61-lookup-native.md](research/nxdb61-lookup-native.md) | NXDB-61: keyed verified row reads against the memory map |
| [research/nxdb61-lookup-bench.md](research/nxdb61-lookup-bench.md) | NXDB-61: row and expert reads on a synthetic 32 MiB model (p50, p95, p99) |
| [research/nxdb82-lowbit-lookup.md](research/nxdb82-lowbit-lookup.md) | NXDB-82: rows read straight from Q2_K and Q4_K blocks: partition 5.9x and 3.5x smaller than F16 |
| [research/nxdb41-42-image-vision.md](research/nxdb41-42-image-vision.md) | NXDB-41 / 42: safetensors import and export speed, image caches (synthetic data) |
| [research/nxdb43-tool-routing.md](research/nxdb43-tool-routing.md) | NXDB-43: tool cards chosen per request, on a made-up catalog of 120 tools |
| [research/nxdb44-45-polyglot-hetero.md](research/nxdb44-45-polyglot-hetero.md) | NXDB-44 / 45: `.nxm` members and executor picking on tiny made-up models |
| [research/nxdb46-sweep-slices.md](research/nxdb46-sweep-slices.md) | NXDB-46: partitions as sweep slices: how early the answering slice is shown |
| [research/nxdb49-build-from-existing.md](research/nxdb49-build-from-existing.md) | NXDB-49: building a model from existing ones: what a store can add, and what it cannot |
| [integration/nexus-workflow-storage-adapter.md](integration/nexus-workflow-storage-adapter.md) | Proposal, not built: NXDB as storage for NEXUS workflow artifacts |
| [features/engram-table.md](features/engram-table.md) | Engram tables: small records under a number in one file (`nxdb engram`), the file format, limits and what does not use it (NXDB-103) |
| [features/lookup-native.md](features/lookup-native.md) | Keyed row and expert reads: verified-chunk cache, batch, prefetch, placement (NXDB-61) |
| [features/image-vision-stores.md](features/image-vision-stores.md) | safetensors converter, image-generation caches and adapters, vision inputs and encoder cache (NXDB-41/42) |
| [features/tool-routing.md](features/tool-routing.md) | Tool cards routed per request and operator-flagged tool-result cache (NXDB-43) |
| [features/sweep-slices.md](features/sweep-slices.md) | Partitions as sweep slices, signed full-audit receipts, incremental sweeps (NXDB-46) |
| [features/nxm-interop-and-bundles.md](features/nxm-interop-and-bundles.md) | `.nxm` v2.1 declared interop, `.nexus` view, kinds sidecar, executor picking, bundles (NXDB-44/45; `nxdb nxm`) |
| [features/lineage.md](features/lineage.md) | Merge and Grow by reference, growth caps, Self-train generations, Distil (NXDB-47/48/49) |
| [features/database-catalog.md](features/database-catalog.md) | Database catalog: one root file over a database's split files, genesis and generations, verify and chain log (`nxdb db`) |
| [features/escalation.md](features/escalation.md) | Escalation policy on calibrated confidence and stored temperatures (`nxdb escalate`) |
| [files/nxdb-serve-tenants.md](files/nxdb-serve-tenants.md) | `nxdb serve --tenants` file: tenant folders, token SHA-256 digests, quotas; how to change it safely |
| [files/nxdb-partition-signature.md](files/nxdb-partition-signature.md) | Partition signature (`.sig`), signing key and trust files |
| [files/nxdb-store-layout.md](files/nxdb-store-layout.md) | Routed store folder: shard partitions, sketch and topic-count encodings |
| [files/nxdb-table-format.md](files/nxdb-table-format.md) | Table files (`nxdb-table-v1`): a calculated sheet as a partition file |
| [files/nxdb-sliced-sketch.md](files/nxdb-sliced-sketch.md) | Sliced sketch file (`sketch-sliced.nxdbp`, `nxdb-sliced-bloom-v1`): groups, rows, store binding |
| [files/nxdb-research-cache.md](files/nxdb-research-cache.md) | `research.nxdbp` (v3 checkpoint: binary index + entry lines), `research.journal` and `research-hits.bin`: research cache entries (link, title, topic, document references, times, hits) and the store stamp |
| [files/nxdb-store-edits.md](files/nxdb-store-edits.md) | Store edit files: `edits.journal` (NXDB-38e), `edits.nxdbp` checkpoint (`nxdb-edits-v2`, v1 read), `ids.nxdbp` (`nxdb-ids-v1`), `edits-log.jsonl`, `edit.lock`, `imports.nxdbp`, `.next` files |
| [files/nxdb-model.md](files/nxdb-model.md) | Model folder (`nxdb-model-v1`): `model.nxdbp` schema / metadata / padding, `layers/lNNNNN.nxdbp`, `globals.nxdbp`, `rows.nxdbp` |
| [files/nxdb-embodied.md](files/nxdb-embodied.md) | Body folder (`nxdb-embodied-v12`, v1..v11 read; compact small checkpoints NXDB-58.33c; `records/kb` store faculty NXDB-58.0c; journal lines v2, v1 read): `body.nxdbp` checkpoint, `body-<seq>.journal` chained lines and operations, `base-<seq>.nxdbp`, `body.tail` tail index (NXDB-58.11d), `code-before/`, `body.lock`; code index partition + `.log`, `.delta`, `.next` (`nxdb-codegraph-v2` keyed blocks, v1 read) |
| [files/nxdb-catalog.md](files/nxdb-catalog.md) | `catalog.nxdbp`, `catalogs/gNNNNNNNN.nxdbp`, `catalog.lock` (`nxdb-catalog-v1`): members, files, roots, generation chain |
| [files/nxdb-wear-ledger.md](files/nxdb-wear-ledger.md) | Wear ledger format: drive ratings, shares, bytes per day |
| [files/nxdb-temperatures.md](files/nxdb-temperatures.md) | Temperatures file (`nxdb-temperatures-v1`): one temperature per model and decision kind |
| [commands/nxdb.md](commands/nxdb.md) | Every `nxdb` subcommand and flag |
| [commands/body-vs-embodb.md](commands/body-vs-embodb.md) | `scripts/bench/body_vs_embodb`: NXDB body vs nexus-embodb on the same embodied workloads (NXDB-58.0..58.4) |
| [commands/prepare-dbpedia.md](commands/prepare-dbpedia.md) | Builds the router benchmark store and queries from DBpedia |
| [commands/concurrency-grid.md](commands/concurrency-grid.md) | Runs the NXDB-18 cache benchmark grid (`scripts/bench/concurrency_grid.sh`) |
| [commands/guard-eval-scripts.md](commands/guard-eval-scripts.md) | NXDB-9c guard-model evaluation scripts (`scripts/guards/`: prepare sets, score, tokenizer parity) |
| [commands/nxdb58-30b-waits-study.md](commands/nxdb58-30b-waits-study.md) | `scripts/research/nxdb58_30b_waits_study.py`: NXDB-58.30b simulation of learned-wait estimators (flaky steps vs total wait) |
| [commands/nxdb34-score.md](commands/nxdb34-score.md) | Scores the NXDB-34 NXDB vs catdb runs (`scripts/bench/nxdb34_score.py`) |
| [commands/nxdb39-chat-forms.md](commands/nxdb39-chat-forms.md) | `scripts/bench/nxdb39_chat_forms.py`: the NXDB-38c plain questions as chat messages (lettered options; small talk) for NXDB and catdb |
| [commands/nxdb38c-plain.md](commands/nxdb38c-plain.md) | `scripts/bench/nxdb38c_plain.py`: plain-question set (plus bare-name control) from the DBpedia corpus for NXDB and catdb |
| [commands/nxdb38b-scale.md](commands/nxdb38b-scale.md) | `scripts/bench/nxdb38b_scale.py`: research remember cost as a store learns 400 pages, NXDB vs catdb |
| [commands/nxdb38-bench.md](commands/nxdb38-bench.md) | `scripts/bench/nxdb38_bench.py`: research cache and document import, NXDB vs catdb through their CLIs |
| [commands/nxdb-tables-bench.md](commands/nxdb-tables-bench.md) | `scripts/bench/nxdb_tables.py`: stored tables, views and answers with units; `make_table_fixtures.py`: Parquet test files |
| [commands/nxdb36-oneshot.md](commands/nxdb36-oneshot.md) | Times one-shot NXDB and catdb commands (`scripts/bench/nxdb36_oneshot.py`) |
| [commands/mcp-conformance-client.md](commands/mcp-conformance-client.md) | Checks `nxdb mcp` with the official MCP Python SDK |
| [commands/fetch-rows.md](commands/fetch-rows.md) | Fetches a spread sample of a public Hugging Face dataset for `nxdb safeguards data` |
| [commands/prepare-fact-eval.md](commands/prepare-fact-eval.md) | Builds the NXDB-8 entity questions (with and without composed context) |
| [files/nxdb-safeguard-report.md](files/nxdb-safeguard-report.md) | Signed safeguard report (`nxdb-safeguard-report-v1`): fields, signed message, how to verify |
| [files/safeguard-terms.md](files/safeguard-terms.md) | Term lists of the safeguard detectors: every entry, why, source, date |
| [files/guards-json.md](files/guards-json.md) | Guard definition file format and sample entries |
| [files/placement-input.md](files/placement-input.md) | `nxdb plan` input format |
| [files/nxdb-partition-format.md](files/nxdb-partition-format.md) | `nxdb-partition-v1` byte layout, manifest keys, hashes, GGUF attributes |
| [CHANGELOG.md](CHANGELOG.md) | Changes, newest first |
| [SECURITY-LOG.md](SECURITY-LOG.md) | Security-relevant changes and dependency checks |
