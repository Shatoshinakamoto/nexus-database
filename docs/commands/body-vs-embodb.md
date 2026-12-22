# `body-vs-embodb`: the NXDB body against nexus-embodb on the same workloads (NXDB-58.0..58.10)

**Purpose:** measures wave 1 of plan section 2.16 the way its rows say ("each faculty measured against
nexus-embodb on the same task"): the same inputs go to the NXDB body (`crates/nxdb/src/body*.rs`) and to
nexus-embodb (SQLite) in one process, on one drive, and the program checks that both give the same state ids, the
same routes and the same checklists while it times them.

**Synopsis:**

```sh
cd scripts/bench/body_vs_embodb
CARGO_TARGET_DIR=/tmp/bodybench-target cargo build --release --offline
/tmp/bodybench-target/release/body-vs-embodb --dir NEW_SCRATCH_DIR [--screens N] [--pix M] [--tasks T] [--seed S] \
    [--code-tree DIR [--code-only]] [--mcp ROUNDS [--mcp-only]] [--skills CHAINS [--skills-only]] \
    [--competence OUTCOMES [--competence-only]] [--trails TOUCHES [--trails-only]] \
    [--waits EPISODES [--wait-edges E] [--waits-only]] [--no-tail-index] > result.json
```

**Privileges:** an ordinary user; writes only inside the new scratch folder (it refuses an existing one). No network.

**Layout needed:** a nexus-engine checkout next to nexus-database (`../nexus-engine`), because the bench builds
`nexus-embodb` from it by path. The crate has its own `[workspace]` table and lockfile (copied from nexus-engine's,
so SQLite and the other shared crates are the versions nexus-engine pins); it is never shipped.

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--dir DIR` | path | required | New scratch folder (created; refused if it exists) |
| `--screens N` | int | 1000 | Screens of the simulated app (3 children each, back edges, a flaky shortcut from home to every 5th screen, every 7th child edge also failed once) |
| `--pix M` | int | 1000 | Random 18x16 frames stored as picture states, then each seen again with one pixel changed |
| `--tasks T` | int | 500 | Tasks (every 10th a group, the rest its children; every 3rd child needs the one before), run in ready order, every 11th first try failing |
| `--seed S` | int | 58 | Seed of the plan pairs and frames (xorshift; test data only) |
| `--code-tree DIR` | path | none | NXDB-58.3: also run workload `H_code` on a COPY of this source tree (copied into the scratch folder first, links, dot folders, `target` and `node_modules` skipped; the original is never edited) |
| `--code-only` | switch | off | With `--code-tree`: run only `H_code` |
| `--code-probe SIDE WORK STORE NAME` | internal | none | NXDB-58.3b: the child mode `H_code` starts for its one-shot rows (first argument; `SIDE` = `nxdb`, `embodb` or `none`): opens the stored index `STORE` for the tree `WORK`, answers `find NAME`, prints `{us, peak_rss_kb, handles}` and exits. Read-only; not meant to be run by hand |
| `--code-edit-probe SIDE replace WORK STORE BODY HANDLE SHA TEXTFILE` / `--code-edit-probe SIDE undo WORK STORE BODY ID` | internal | none | NXDB-58.3c: the child mode `H_code` starts for its one-shot edit rows (first argument; `SIDE` = `nxdb` or `embodb`): opens the stored index `STORE` for the tree `WORK` (nxdb: and the body `BODY` for writing; embodb journals in `STORE`), makes one `replace` (text read from `TEXTFILE` before the clock starts) or one `undo`, prints `{us, peak_rss_kb, edit, symbol, lazy}` (or `{error}`) and exits. **Writes the tree, the index and the body**: only ever pointed at the bench's own copies; not meant to be run by hand |
| `--mcp ROUNDS` | int | none | NXDB-58.4: also run workload `I_mcp` with this many rounds (300 in the published run) |
| `--mcp-only` | switch | off | With `--mcp`: run only `I_mcp` |
| `--skills CHAINS` | int | none | NXDB-58.5: also run workload `J_skills` with this many skills (200 in the published run) |
| `--skills-only` | switch | off | With `--skills`: run only `J_skills` |
| `--competence OUTCOMES` | int | none | NXDB-58.10: also run workload `K_competence` with this many outcomes (20,000 in the published run) |
| `--competence-only` | switch | off | With `--competence`: run only `K_competence` |
| `--trails TOUCHES` | int | none | NXDB-58.11: also run workload `L_trails` with this many touches (3,000 in the published run) |
| `--trails-only` | switch | off | With `--trails`: run only `L_trails` |
| `--no-tail-index` | switch | off | NXDB-58.11d A/B: the `L_trails` writers turn the tail index off (`Body::set_tail_index(false)`), so readers scan the whole journal tail as before 58.11d; since NXDB-58.5e also the `K_competence`, `M_waits` and `N_done` writers (their fold rule then falls back to the tight 58.5d one, so this is also the write-p99 A/B); compare against a run without it in the same session |
| `--waits EPISODES` | int | none | NXDB-58.30: also run workload `M_waits` with this many episodes (400 and 20,000 in the published runs) |
| `--wait-edges E` | int | 10 | With `--waits`: edges the episodes spread over (1,000 in the larger published run) |
| `--waits-only` | switch | off | With `--waits`: run only `M_waits` |
| `--done TASKS` | int | none | NXDB-58.32: also run workload `N_done` with this many tasks (5,000 and 3,000 in the published runs) |
| `--done-only` | switch | off | With `--done`: run only `N_done` |
| `--explain TASKS` | int | none | NXDB-58.34: also run workload `O_explain` with this many tasks (3,000 in the published run) |
| `--explain-only` | switch | off | With `--explain`: run only `O_explain` |
| `--code-only` | switch | off | With `--code-tree`: run only `H_code` |

**Workloads and output** (one JSON object of numbers; no screen or task text):

| Key | What |
|---|---|
| `A_write` | observe + record latency (p50 / p90 / p99 / max / mean us), distinct states, state-id mismatches |
| `B_plan` | plans from home to up to 1,000 screens plus 1,000 random pairs: identical / different routes (steps and probability), latency |
| `C_open_plus_first_plan` | reopen + one plan: NXDB replaying its tail, NXDB after a fold, embodb |
| `D_pixels` | picture states: new, seen again (lookup + sighting), NXDB lookup alone; id mismatches; frames seen again as the same state |
| `E_ledger` | add / dep / start / finish latency; steps run; same checklist |
| `F_bytes` | NXDB folder, checkpoint and journal; embodb atlas and ledger files |
| `G_verify` | NXDB full verify (chain + replay) vs embodb ledger chain check (embodb's atlas has no chain) |
| `I_mcp` | MCP servers: `nxdb mcp`'s server (body + code root, `--allow-write`) and `nexus-embodb mcp`'s server (atlas + ledger + code, `allow_write`) built in process over two copies of one generated 40-file Rust project; per round the same JSON-RPC calls (`atlas_observe`, `atlas_record`, `atlas_plan`, `task_add`, `task_next`, `task_start`, `task_finish`, `code_find`, `code_read`, `code_replace`, `code_undo`), whole-call latency per tool (parse, validate, act, answer), answers compared (state ids, routes, task ids, ready lists, handles, symbol text, final checklist), both trees checked back to the original; start time (open + index) |
| `J_skills` | skills: CHAINS chains of 9 screens recorded on both atlases (every edge 2 successes, every fourth also a failure; every third step a `type` step), one skill compiled per chain (`min_successes` 2), `suggest` over 20 labelled pairs, every skill run once (every tenth reports its start screen at step 2: diverged + replan), every skill exported, every fifth forgotten and cross-imported (NXDB takes embodb's export, embodb NXDB's), reopen to the first list, each the median of 7 fresh opens (since NXDB-58.5d; before, one open): writers still open (`nxdb_live_tail`, `tail_records_live`; `embodb_live` = its library opened beside its open writer), as the writer left it after `close` (`nxdb_as_left`, `tail_records_as_left`), after a fold, and the worst live tail (NXDB-58.5d: `nxdb_live_tail_worst`, a writer one record short of its in-session fold with skill records only, forgetting and importing its own skills; `tail_records_live_worst`); embodb skills only and skills + atlas; `skills_*` = the skills each list returned; `close_us` = the writer's close (its fold); everything compared (0 mismatches expected); latency per call; bytes |
| `K_competence` | competence: OUTCOMES outcomes over 200 domains (whole weights 1..5, times over 400 days, a success rate per domain) recorded on both; every domain assessed (every field compared bit for bit); report order compared; a 1,000-screen atlas recorded on both and `app:sim` seeded from it (counts compared); reopen to the first assessment: both writers still open (`nxdb_live_tail`, `embodb_live`), as the writers left the stores (`nxdb_as_left` after `close`, `embodb`), after a fold, and the worst live tail (`nxdb_live_tail_worst`: a writer one record short of its in-session fold, its outcomes in another domain; `tail_records_live_worst`; NXDB-58.5e: `tail_bytes_live_worst`, the loop stops before the record that would reach `Body::fold_limit`, read again after every record); each reopen time is the median of 7 fresh opens (since NXDB-58.11; before, one open); `close_us`; `same` = every reopen's answer equals embodb's bit for bit; latency per call; bytes |
| `L_trails` | trails: 600 items over 30 topics, sessions of 20..80 touches mostly inside one topic until TOUCHES touches, 200 named trails (3..10 annotated steps), on both with the same timestamps; 500 recalls (some by kind) compared (`recall_same_order`, `max_strength_diff_at_rank`, `max_strength_diff_same_item`), 500 `trails_through` compared; reopen to the first recall, each the median of 7 fresh opens: writers still open (`nxdb_live_tail`, `embodb_live`, `tail_records_live`), as left after `close` (`nxdb_as_left`, `embodb`), after a fold, and the worst live tail (`nxdb_live_tail_worst`: a writer one record short of its in-session fold, touching new items in a new session; `tail_records_live_worst`); NXDB-58.11d: `tail_records_live_unindexed` / `tail_records_live_worst_unindexed` = the records the reader still scanned (after the tail index's record; all of them with `--no-tail-index`); `same` = every reopen's answer equals embodb's; then 50 forgets (counts compared) and 100 recalls again (`recall_same_after_forgets_of_100`); `close_us`; latency per call; bytes |
| `M_waits` | learned waits: the EMB-30 study on both real stores; EPISODES actions over E edges (half settle in 45 ms + 0..90 jitter, half in 380 ms + 0..90; apps by edge number mod 4); each asks both stores for a wait (compared field by field: `recommend_same`), counts a flaky step when the screen settles later (`flaky_steps.learned`, beside `fixed_150ms` and `fixed_500ms`), then records the settle time on both; `total_wait_s`; reopen to the first recommendation, each the median of 7 fresh opens: writers still open, as left after `close`, after a fold and the worst live tail (`nxdb_live_tail_worst`: a writer one record short of its in-session fold, observing other edges; NXDB-58.5e: `tail_records_live_worst`, `tail_bytes_live_worst`, stopped by `Body::fold_limit`); `same` = every reopen's answer equals embodb's; `close_us`; latency per call (`recommend`, `observe`); bytes |
| `N_done` | done criteria (NXDB-58.32): 20 task types with 1..4 rules each (the five rule kinds) registered on both; TASKS tasks added, started and finished on both (NXDB `task_add_typed` + `task_finish_checked`, embodb ledger + `DoneCriteria::evaluate`); each first checked with a passing proof (`checks_same` of `checks_compared`); every third a lazy "done" with no proof (`lazy_claims`: NXDB's plain finish refuses it with `proof_required`, embodb's ledger finish closes it), every fourth of the rest a failing proof first (`unmet_refused_both`); `done_verified`, `evidence_kept`; reopen to the first `done_check` (`reopen_to_check_us`, each the median of 7 fresh opens): writer still open (`nxdb_live_tail`, `tail_records_live`), as left after `close`, after a fold, embodb; NXDB-58.5e: the worst live tail (`nxdb_live_tail_worst`: a writer adds, starts and finishes tasks with proof until the next record would reach `Body::fold_limit`; `tail_records_live_worst`, `tail_bytes_live_worst`); `same` = every reopen's report equals embodb's; `verify`; latency per call (`register`, `done_check`, `finish`, ...); bytes |
| `O_explain` | explain (NXDB-58.34): TASKS tasks in groups of 10 (every third depending on the one before) on both ledgers, run in ready order (every 11th fails; every 7th success also records an `app:mail` competence outcome on both); 300 random tasks explained (`reports_same` = task, parent, dependencies and events equal to embodb's `explain_task`; `competence_advice_given` / `competence_advice_same`: same domain and advice, decayed totals within 0.1 %); `events_per_report_mean`; reopen to the first explain (`reopen_to_explain_us`: writer open, as left, after a fold, embodb); `nxdb_explain_at_past_moment_us` (NXDB only: the same explain as of the run's midpoint, `explain_task_at`); latency per call (`calls_us`) |
| `H_code` | code graph: index time; every file's outline (handle, kind, spans, hash) and 300 sampled names' references compared; reopen (`nxdb_open_us` / `embodb_open_us` = the first open after the build; NXDB-58.3b: `reopen_us_median_of_7` = 7 more fresh opens per side in turn); NXDB-58.3b: `one_shot_open_find_us_median_of_7` (a fresh child process per side opens the stored index and answers one `find`, time inside the child, 7 random names, `same_answers` = equal handles) and `one_shot_peak_rss_kb_median_of_7` (VmHWM of those children, beside `process_baseline`, a child that does nothing), `nxdb_lazy_open` / `nxdb_lazy_after_queries` (the index stayed lazy), `nxdb_open_and_decode_whole_us` (open + decode of the whole index: what the first write after an open paid until NXDB-58.3c; now what `bench` and a new base pay); outline / find / refs / read latency on 1,000 random picks (reads asserted equal); 200 replace + undo pairs (each side's edits journaled; NXDB-58.3c: on the lazily opened index, which folds its log into the delta every 512 KiB); bytes of each index; NXDB verify of the edit journal and undo files; NXDB-58.3c: `one_shot_edit` = 7 random symbols edited each in a fresh child per side (open + replace, then open + undo; time inside the child; NXDB's edit undone before embodb's): `same_bytes_answers_symbol` (the same file bytes after the edit, the same outline of the file and refs of the name from a fresh open, the same symbol back), `nxdb_stayed_lazy`, `nxdb_journal_ok` (the journal record names the path, handle and file hashes), `restored` (the file is back after both undos), `replace_us_median` / `undo_us_median`, `replace_peak_rss_kb_median`, `nxdb_verify_records_after` |

Both sides write durably on every call: NXDB one journal line + `fdatasync`; embodb SQLite autocommit with its
defaults (rollback journal, `synchronous=FULL`).

**Exit codes:** 0 done; non-zero (a panic message) when a workload fails or the two sides disagree on the next ready
task. **Environment variables:** none read.

**Examples:**

```sh
/tmp/bodybench-target/release/body-vs-embodb --dir /tmp/bb-small --screens 300 --pix 300 --tasks 100
/tmp/bodybench-target/release/body-vs-embodb --dir /tmp/bb-1k --screens 1000 --pix 1000 --tasks 500 > bb-1k.json
/tmp/bodybench-target/release/body-vs-embodb --dir /tmp/bb-10k --screens 10000 --pix 2000 --tasks 1000 > bb-10k.json
/tmp/bodybench-target/release/body-vs-embodb --dir /tmp/bb-code --code-tree ../nexus-engine/crates --code-only > bb-code.json
# NXDB-58.4: the two MCP servers, 300 rounds
/tmp/bodybench-target/release/body-vs-embodb --dir /tmp/bb-mcp --mcp 300 --mcp-only > bb-mcp.json
# NXDB-58.5: skills, 200 chains, three seeds
for s in 59 60 61; do /tmp/bodybench-target/release/body-vs-embodb --dir /tmp/bb-sk-$s --skills 200 --skills-only --seed $s > bb-sk-$s.json; done
# NXDB-58.10: competence, 20,000 outcomes, three seeds
for s in 59 60 61; do /tmp/bodybench-target/release/body-vs-embodb --dir /tmp/bb-co-$s --competence 20000 --competence-only --seed $s > bb-co-$s.json; done
# NXDB-58.11: trails, 3,000 touches, three seeds
for s in 59 60 61; do /tmp/bodybench-target/release/body-vs-embodb --dir /tmp/bb-tr-$s --trails 3000 --trails-only --seed $s > bb-tr-$s.json; done
# NXDB-58.11d: the tail index on and off, back to back, three seeds (new scratch folder per run)
for s in 59 60 61; do for x in "" --no-tail-index; do p=$(mktemp -d); /tmp/bodybench-target/release/body-vs-embodb --dir "$p/run" --trails 3000 --trails-only --seed $s $x > "bb-tr-$s${x:+-off}.json"; rm -rf "$p"; done; done
# NXDB-58.30: learned waits, the EMB-30 study size and a larger one, three seeds
for s in 59 60 61; do /tmp/bodybench-target/release/body-vs-embodb --dir /tmp/bb-wa-$s --waits 400 --waits-only --seed $s > bb-wa-$s.json; done
for s in 59 60 61; do /tmp/bodybench-target/release/body-vs-embodb --dir /tmp/bb-wb-$s --waits 20000 --wait-edges 1000 --waits-only --seed $s > bb-wb-$s.json; done
```

**Second binary `packs` (NXDB-58.14):** signed embodied packs written and read by both sides on one learned atlas
(both learn the same screens, actions, labels and skills; one key folder gives both the same publisher key).
Output: `segments_byte_identical`, `verify_across_ok` (hybrid, post-quantum required), four `imports` with their
reports and times (`import_reports_equal`), `plans` (sampled pairs planned on all four importers: `mismatch`),
`reexport_empty`, `nxdb_bodies_verify`, `export_ms`, `pack_bytes`. Flags: `--dir NEW` (required), `--seed` 59,
`--states` 3000, `--edges` 12000, `--skills` 50, `--plans` 400.

```sh
CARGO_TARGET_DIR=/tmp/bodybench-target cargo build --release --offline --bin packs
for s in 59 60 61; do p=$(mktemp -d); /tmp/bodybench-target/release/packs --seed $s --dir "$p/run" > packs-$s.json; done
```

Results: [research/nxdb58-packs.md](../research/nxdb58-packs.md).

**Binary `network` (NXDB-58.W2/W3/W5/W13):** directory, consensus, witnessed finish and reputation (no embodb side; the
gateway's old consensus rule is rebuilt for the accuracy part). Flags: `--dir NEW-FOLDER` (required, removed at the end),
`--seed N` (59), `--bodies N` (4096, the most), `--packs N` (2000), `--outcomes N` (4096), `--trials N` (20000 per slip
rate). `--index ROOT` is used by the program itself to read the index's memory in a fresh process. JSON on stdout.
Results: [research/nxdb58-network-records.md](../research/nxdb58-network-records.md).

**Security of `--code-tree`:** the tree is copied (regular files only) into the new scratch folder and every edit and
undo runs on the copy; the output holds counts and timings only, never source text or symbol names.

Results: [research/nxdb58-body-wave1.md](../research/nxdb58-body-wave1.md),
[research/nxdb58-code-graph.md](../research/nxdb58-code-graph.md),
[research/nxdb58-mcp-body.md](../research/nxdb58-mcp-body.md), [research/nxdb58-skills.md](../research/nxdb58-skills.md),
[research/nxdb58-competence.md](../research/nxdb58-competence.md), [research/nxdb58-trails.md](../research/nxdb58-trails.md),
[research/nxdb58-waits.md](../research/nxdb58-waits.md).
