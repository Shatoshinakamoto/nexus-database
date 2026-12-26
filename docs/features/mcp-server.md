# MCP server (`nxdb mcp`, NXDB-19; body tools NXDB-58.4)

## 1. Overview

`nxdb mcp` lets any MCP client (Claude Code, the NEXUS CLI, P2P-AI-IDE, NEXUS Desktop, or any other agent that
speaks the [Model Context Protocol](https://modelcontextprotocol.io)) use NXDB as a tool. An agent can search a routed
store, describe and verify partition files and their signatures, list the safety guards, and compute the physics
bound for a model on a machine. By default every store tool is **read-only**: nothing an agent sends can write or delete.
Four tools that change a store (`nxdb_teach`, `nxdb_forget`, `nxdb_research_remember`, `nxdb_import`) exist only when the
operator starts the server with `--allow-store-write`. Since NXDB-58.4 the server also offers the **embodied body tools** (screen atlas, task ledger, code graph)
when the operator names a body folder or a code root; their write tools exist only with `--allow-write`
(see [Body tools](#body-tools-nxdb-584)).

It is layer 6 of the [architecture plan](../roadmap/NXDB-ARCHITECTURE-PLAN.md) (row NXDB-19). Switching
guards on and off is not part of this server; it stays with the command line.

## 2. How it works

```mermaid
flowchart LR
  C[MCP client / model] -- "JSON-RPC 2.0, one line per message (stdin)" --> S[nxdb mcp]
  S -- "replies (stdout)" --> C
  S -- "audit lines (stderr)" --> L[operator log]
  S --> ST[(stores named by --store)]
  S --> P[(partition folder --partitions)]
  S --> K[trusted keys --trust / --trust-file]
  S --> G[guard registry, child-safety locked]
```

- **Transport:** stdio, one JSON-RPC 2.0 message per line, lines up to 4 MiB. Requests get one reply each, in order;
  notifications (no `id`) get none. Methods: `initialize`, `ping`, `tools/list`, `tools/call`; anything else gets
  `-32601`. A line that is not a JSON object gets `-32700`; a request without `"jsonrpc": "2.0"` or a line over
  4 MiB gets `-32600` (the rest of the long line is skipped in 64 KiB pieces).
- **Protocol version:** the server answers `initialize` with `2025-06-18`, the version nexus-engine's MCP servers use.
  A client that asked for another handshake version decides whether to continue (the MCP rules); the official Python
  SDK 2.3.0 offers `2025-11-25` and accepts `2025-06-18`. The stateless `2026-07-28` protocol (`server/discover`) is
  not spoken: such a client gets `-32601` and falls back to the handshake.
- **Start-up:** every store named by `--store` is opened before the first message is read (all router state is
  chunk-verified, see [store layout](../files/nxdb-store-layout.md)); about 0.5 s for the 1,313-partition DBpedia
  store.
- **Results:** a tool result carries the JSON both as `structuredContent` (always a JSON object; lists are wrapped as
  `{"stores": [...]}` / `{"guards": [...]}`) and as one text item, with `isError: false`. A refusal is a tool result
  with `isError: true` and the text `{"error": "<code>"}`.

### Tools

| Tool | Arguments (all others refused) | Returns |
|---|---|---|
| `nxdb_store_list` | none | `{stores: [{name, partitions, topics, sketch_mb, sketches_in_ram, drive_class}]}`, or `{name, error: "store_unavailable"}` for a store that does not open any more |
| `nxdb_store_query` | `store` (one of the configured names), `query` (<= 4,096 characters), `k` 1..100 (20), `max_sketch` 1..1,000 (64), `limit` 1..50 (10), `read_topics` (false) | Same report as `nxdb store query`: path (`sketch`, `topics`, `sketch+topics`, or `span` with `span_words` since NXDB-38c, when a plain question's rarest run of words is found as written), read order, partitions and bytes read, route / read / modelled ms, matches with up to 200 characters of each text: its beginning, or the text around the match with `... ` in front when that is further behind |
| `nxdb_partition_ls` | `file` (relative to `--partitions`, `.nxdbp`) | Format, root, chunk size, attributes, segment count, first 1,000 segments (name, kind, length) |
| `nxdb_partition_verify` | `file`, optional `signature_file` (`.sig`) | `{ok, root, segments, bytes, signature}` after reading every chunk; with `signature_file`, the verified signer (public key, label, time) |
| `nxdb_guards_list` | none | `{guards: [{id, lock, on}]}` (built-in guards, plus `--guards` file) |
| `nxdb_research_lookup` | `store` (a configured name), `url` (<= 2,048 bytes) | NXDB-38, read-only (no hit counted): `fresh` (title, topic, learned text, document ids, times, hits), `stale` or `missing` for a link ([feature](research-cache.md)); `bad_url` for a refused link, `research_unavailable` for a damaged cache or page |
| `nxdb_bound` | `model` (`deepseek-v3`, `twil-8b`), `machine` (`low-end-laptop`, `desktop-5900x`, `gpu-24gb`), `bytes_per_param` 0.05..8, `hit` 0..1, `tokens_per_pass` | The [physics bound](../research/nxdb-physics-bounds.md) |

Every store tool is announced with `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`,
`openWorldHint: false`.

### Store read and write tools (NXDB-52)

| Tool | Arguments (all others refused) | Returns |
|---|---|---|
| `nxdb_store_stats` | `store` | topics, documents, partitions, edits generation, cached links |
| `nxdb_passages` | `store`, optional `topic` (sub-tree), `limit` 1..page cap, `offset` | one page of documents: id, topic, citation, 200-character preview (control characters replaced) |
| `nxdb_teach` (write) | `store`, `topic` (1-6 levels), `text` (<= 64 KiB), optional `source` (<= 4 KiB; a link with a secret in it is refused, `bad_source`) | the teach report (document id, partition) |
| `nxdb_forget` (write) | `store`, `id` | the forget report; `text_may_remain_in` names older copies that may still hold the text ([tiers](tiers.md#forgetting-a-document)) |
| `nxdb_research_remember` (write) | `store`, `url` (http/https; with a secret in it refused, `bad_url`), `title`, `text` (<= 256 KiB), `topic`, optional `ttl_days` | the research report |
| `nxdb_import` (write) | `store`, `topic`, `name` (`[A-Za-z0-9._-]{1,64}`), `markdown` (<= 1 MiB in bytes), optional `chunk_chars` | parts taught, new / unchanged |

The four write tools exist only with `--allow-store-write` (a separate switch from the body's `--allow-write`: least
privilege, NIST AC-6); without it they are not listed and a call answers `unknown_tool` before its arguments are
read. A session makes at most `--max-writes` writes (default 1,000, 1..100,000; CWE-400). Write tools are announced
with `readOnlyHint: false`.

The same operations are offered to nexus-engine's runtime through `nxdb store op <store-dir> [--write]` (one JSON
request on stdin, one `nxdb-op-v1` answer on stdout, fixed error codes): the runtime runs the helper in a jail that
may change files only inside the store folder (nexus-engine `isolation::pre_exec_plan_store_writer`, Landlock).

### Body tools (NXDB-58.4)

38 tools since 2026-12-26 (35 since NXDB-58.34, `skill_resolve` with ENW-34, `atlas_a11y` with NXDB-58.W7, `skill_resume` with NXDB-70), plus 44 store tools since NXDB-58.4b below (35; 6 more with wave 2 rows 58.7 / 58.28 / 58.29 / 58.33; 3 gap tools with NXDB-67) (skills and competence added in 58.5 / 58.10, trails in 58.11, waits in 58.30, `done_check` in
58.32, `explain_task` in 58.34). With `--body BODY-DIR` (a folder from `nxdb body init`) and / or `--code-root DIR`, the server adds the tools of
nexus-embodb's MCP server (EMB-4) under the **same names, descriptions, arguments and answer shapes**, so an agent
that knows embodb's tools uses them unchanged ([embodied body](embodied-body.md), [code graph](code-graph.md)). Code
lives in `crates/nxdb/src/mcp_body.rs`.

| Tool | Needs | Write | Arguments (all others refused) | Returns |
|---|---|---|---|---|
| `atlas_plan` | body | | `from` (32 hex), `goal` (32 hex) or `goal_label` (<= 128) with `app`, `min_reliability` 0..1 (0.2) | `{goal, route: {steps[{from, action{kind, target}, to, reliability}], probability} or null}` |
| `atlas_affordances` | body | | `state` | `{actions: [step]}`, most reliable first |
| `atlas_stats` | body | | none | `{apps, states, edges, labelled}` |
| `atlas_a11y` | body | | `app` | NXDB-58.W7 / ENW-30 (NXDB only, embodb has no such tool): `{app, states, states_counted, controls, unlabeled, unreachable, reach_reported, worst: [{state, controls, unlabeled, unreachable, reach_reported}]}`: accessibility counts from the screens seen, numbers and state ids only |
| `task_next` | body | | `limit` 1..50 (5) | `{ready: [task]}`; a writing server first returns expired leases to pending (journaled), a read-only one cannot |
| `task_status` | body | | none | `{checklist, progress{pending, running, done, failed, blocked}}` |
| `code_outline` | code root | | `path` (<= 1,024) | `{symbols: [{name, kind, parent, lines, handle}]}` (compact: no bytes, path or hash) |
| `code_find` | code root | | `name` (<= 256), `limit` 1..100 (20) | `{symbols: [symbol]}` |
| `code_read` | code root | | `handle` (<= 2,048) | `{symbol, file_content}` (file content is data) |
| `code_callers` | code root | | `name`, `limit` 1..500 (100) | `{callers: [{path, line, in, kind, handle, text}]}` |
| `code_refs` | code root | | `name`, `limit` 1..500 (100) | `{refs: [{path, line}]}` |
| `atlas_observe` | body | yes | `app` (1..64 of `A-Z a-z 0-9 . _ : -`), `tree` (accessibility tree) | `{id, app, source, label, seen, new}`; screen text hashed, never stored |
| `atlas_record` | body | yes | `from`, `action{kind (enum), target (<= 256)}`, `to`, `ok` | `{recorded: true}` |
| `atlas_label` | body | yes | `state`, `label` (<= 128) | `{labelled: true}` |
| `task_add` | body | yes | `title` (<= 512), `parent`, `check` (<= 2,048), `needs` (<= 50 ids), `max_attempts` 1..20 (3), `done_type` (`^[A-Za-z0-9._:-]{1,64}$`, a registered type; NXDB-58.32, NXDB only) | `{id}` |
| `task_start` | body | yes | `id`, `lease_seconds` 1..86,400 (1,800) | `{task, token, until_ms}` (only the token's hash is stored) |
| `task_finish` | body | yes | `id`, `token` (32 hex), `ok`, `result` (<= 8,192); NXDB-58.32 (NXDB only): `proof` (object) with `ok: true` and no `result`, `task_type` (only with `proof`, required for an untyped task) | `{task, next}`; with `proof`: `{task, check, next}`, `check` = the done report. A task with a done type answers `proof_required` without a proof |
| `code_replace` | code root + body | yes, destructive | `handle`, `sha256` (64 hex), `text` (<= 1 MiB) | `{edit, path, symbol}`; journaled in the body |
| `code_undo` | code root + body | yes, destructive | `edit` | `{restored: path}`; journaled |
| `skill_list` | body | | `app`, `intent` (one menu word, NXDB-69) | `{skills: [{name, app, steps (count), params, reliability, ok, fail, intent (when tagged)}]}` (NXDB-58.5); `intent` narrows the list to skills tagged so. `unfinished: [{run, skill, index, of, since_ms}]` is added when runs were cut and can be resumed (NXDB-70) |
| `skill_suggest` | body | | `app`, `min_successes` 1..1,000 (3) | `{candidates: [{from_label, to_label, steps}]}`; nothing stored |
| `skill_compile` | body | yes | `name` (1..64 of `A-Z a-z 0-9 . _ -`), `from`, `goal` (32 hex), `min_successes` 1..1,000 (3), `typing` (`include` or `skip`) | `{name, steps (count), params}`; journaled. `typing_left_out`: text was typed on a screen of the route that the route does not hold, so ask the person and call again with `typing`. `left_out` in the answer lists what the skill does not do (`state`, `action`, and `to` for a step that opened another screen, which no skill can hold), typed text first and at most 64, and `left_out_more` counts the rest: tell the person |
| `skill_begin` | body | yes | `name` (<= 64), `current` (32 hex), `args` (object of strings, each <= 4,096) | `{run, index, of, action{kind, target}, text, expect}`; the run and its typed text stay in memory. `irreversible_step`: the skill sends, pays or deletes and comes from someone else ([rule](body-pack.md#irreversible-steps-are-never-imported-or-served-nxdb-58w12-enw-12)) |
| `skill_observe` | body | yes | `run` (32 hex), `observed` (32 hex) | `{status: next, ...step}`, `{status: done, run, skill}` or `{status: diverged, run, expected, observed, replan}`; the end of a run is journaled as a count. `run_moved`: another program was handed a step of this run since, no step is handed out |
| `skill_resolve` | body | yes | `run` (32 hex), `visible` (<= 512 selectors of <= 256 bytes) | `{resolution: matched, target, ratio, runner_up, next}`, `{resolution: ask_model, reason, candidates}` or `{resolution: stop, reason}` (ENW-34; never picks an irreversible control; nothing journaled) |
| `skill_resume` | body | yes | `run`, `observed` (32 hex: the screen as it is now), `args` (object of strings, each <= 4,096: the texts that the remaining steps type) | as `skill_observe`; `maybe_done: true` when the screen cannot tell whether the step was carried out; `{status: ask_person, run, index, of, action}` when the run was cut at a step that sends, pays or deletes. When that step does not change the screen, the person ends it with `nxdb body skill step-done`; there is no tool for it ([rules](body-skills.md#2-how-it-works), NXDB-70) |
| `skill_abort` | body | yes | `run` (32 hex) | `{aborted: true}`; counted as a failure |
| `competence_assess` | body | | `domain` (<= 128) | `{domain, successes, total, rate, lower, advice}` (NXDB-58.10); advice `act`, `act_with_checks` or `ask_person` |
| `competence_report` | body | | none | `{domains: [assessment]}`, weakest first |
| `competence_record` | body | yes | `domain` (<= 128), `ok` | `{recorded: true}`; journaled |
| `trail_recall` | body | | `item` (reference, <= 1 KiB), `kind` (a reference kind), `limit` 1..100 (10) | `{associates: [{item, strength}], trails: [{name, title}]}` (NXDB-58.11, [trails](body-trails.md)) |
| `trail_get` | body | | `name` (1..64 of `A-Z a-z 0-9 . _ -`) | `{title, steps: [{item, note}]}` (`note` null when absent); `unknown_trail` |
| `trail_touch` | body | yes | `session` (name), `item` (reference) | `{touched: true}`; journaled |
| `trail_save` | body | yes | `name`, `title` (1..256), `steps` 1..200 of `{item, note?}` | `{saved: true}`; journaled; `bad_trail`, `too_many_trails`, `record_too_large` |
| `wait_recommend` | body | | `app` (`^[A-Za-z0-9._:-]{1,64}$`), `edge_key` (<= 256) | `{app, edge_key, wait_ms, p50_ms, p95_ms, sample_count}`: p95 + 15 ms, 40..10,000; 250 with no samples (NXDB-58.30, [waits](body-waits.md)) |
| `wait_observe` | body | yes | `app`, `edge_key`, `settle_ms` 1..10,000 | `{recorded: true}`; journaled; `bad_edge`, `too_many_waits` |
| `done_check` | body | | `task_type` (<= 64), `proof` (object) | `{task_type, passed, satisfied: [label], missing: [label]}` (NXDB-58.32, [done criteria](body-done.md)); nothing written; `unknown_task_type`, `bad_task_type` |

| `explain_task` | body | | `task_id`, `app`, `session` (<= 64), `pref_scope` (<= 64), `at` (NXDB: `YYYY-MM-DDTHH:MM:SSZ` or ms, <= 32) | embodb's `{task, parent_title, children, competence_advice, matching_skills, relevant_preferences, affordances, saga_steps, receipts, summary}` plus `{events, events_truncated, done, at, not_on_body}` (NXDB-58.34, [explain](body-explain.md)); `unknown_task`, `history_trimmed` |

No tool registers or changes done criteria: what "done" means for a task type is the operator's
(`nxdb body done register`), so a model cannot loosen the rules of its own tasks.

Read tools carry `readOnlyHint: true`; atlas and task writes `readOnlyHint: false, destructiveHint: false`;
`code_replace` and `code_undo` `destructiveHint: true` (they overwrite source files; embodb marks them
non-destructive because they can be undone, NXDB is stricter so clients that confirm destructive tools ask the
person). Body tool errors: `unknown_tool` (a write tool without `--allow-write`, or no body / code root configured),
`not_configured` (the tool's faculty was not named, e.g. `code_replace` without `--body`), `bad_arguments`, and the
faculty codes `unknown_state`, `unknown_label`, `bad_tree`, `bad_action`, `tree_too_deep`, `tree_too_big`,
`label_taken`, `cross_app`, `bad_label`, `bad_app`, `unknown_task`, `bad_text`, `bad_lease`, `bad_attempts`,
`too_many_tasks`, `self_dependency`, `ancestor_dependency`, `cycle`, `parent_not_open`, `not_running`, `not_ready`,
`unknown_symbol`, `index_damaged` (NXDB-58.3b: a block of the stored code index does not match its hash; rebuild
with `nxdb code index`), `unknown_file`, `unknown_edit`, `already_undone`, `changed_since`, `file_too_big`,
`bad_path`, `bad_name` (also `code_refs` / `code_callers` since NXDB-58.3b), `undo_expired`, `undo_damaged`, the skill
codes (NXDB-58.5) `skill_exists`, `no_route`, `not_proven`, `irreversible_step`,
`too_long`, `already_there`, `too_many_skills`, `bad_min`, `unknown_skill`, `wrong_start`, `missing_argument`,
`bad_argument`, `too_many_runs`, `unknown_run`, `bad_export`, `digest_mismatch`, the competence codes (NXDB-58.10)
`bad_domain`, `bad_weight`, `too_many_domains`, `too_many_outcomes`, the trails codes (NXDB-58.11) `bad_ref`, `link_secret`,
`bad_trail`, `too_many_trails`, `unknown_trail`, the waits codes (NXDB-58.30) `bad_edge`, `bad_settle_ms`,
`too_many_waits`, the done codes (NXDB-58.32) `bad_task_type`, `bad_criteria`, `too_many_criteria`,
`unknown_task_type`, `criteria_unmet`, `proof_required`, `task_type_mismatch`, `bad_proof`, `history_trimmed`
(NXDB-58.34: `explain_task` `at` before the last trim), `body_damaged` (NXDB-58.5b: the checkpoint chunks or
journal-tail records of the faculty a tool needed do not check; other tools still answer), and `read_only`, `body_poisoned`,
`record_too_large`, `journal_full`, `io`, `body_busy` (another program was writing the body for more than 5 seconds;
nothing was changed, call again); any other faculty error is answered `refused`.

Skill runs live in the writing server's memory only (as in embodb): the text an agent types reaches the run through
`args` and comes back in the step that types it, and is never written to the journal, a checkpoint or a log
(CWE-359). A run goes on after another program wrote the body, as long as its skill is unchanged; a run of a skill that was
removed or changed answers `unknown_run`. The tool texts tell the model to replay a skill one step at a time in its executor rather than paste whole
skills into a prompt.

Without `--allow-write` the body is opened **read-only** (no writer lock, no journal write) and reopened whenever its
checkpoint or journal changes on disk, so a read-only server sees what another writer (the CLI, the runtime) did.
With `--allow-write` the server takes the body's writer lock for each tool call and gives it back when the call is done.
Between two calls others can write: the person's `nxdb body journal approve`, `body task add` or `db commit`, and a second
writing server. Each call first looks whether the checkpoint or the journal changed and reads the body again if so. All
writers add to one hash chain, one at a time. A call waits up to 5 seconds for another writer and then answers
`body_busy`. (Until 2026-12-26 the server kept the lock until it ended, so an approval meant stopping the agent.) Taking
turns costs about 0.1 ms for a reading call and 0.2 to 0.3 ms for a writing one (release build in the cloud, 1,500 tasks:
`task_add` 0.55 to 0.8 ms, `atlas_stats` 0.3 to 0.4 ms at the median).
The code root is indexed at start (as embodb does), into memory or into `--code-index FILE`. The server does not start when
FILE is there already and is no code index.

### Store tools (NXDB-58.4b, 2026-12-19)

35 more tools of nexus-embodb's MCP server (its wave 3 stores; 6 more since wave 2 rows 58.7 / 58.28 / 58.29 / 58.33) under the **same names, descriptions, arguments and
answer shapes**, served from the body's journal instead of one SQLite file per store, and 3 gap tools of NXDB's own (NXDB-67, no embodb twin). Each store is **off unless the
operator names it** at start; all need `--body`:

| Flag | Turns on | Tools (write tools only with `--allow-write`) |
|---|---|---|
| `--stores saga` | action saga ([feature](body-saga.md)) | `saga_list`; write `saga_record`, `saga_rollback` |
| `--stores prospective` | signed triggers ([feature](body-prospective.md)) | `prospective_list` |
| `--stores affordance` | per-control manual ([feature](body-affordance.md)) | `affordance_predict`; write `affordance_observe` |
| `--stores rehearsal` | overlay rehearsals ([feature](body-rehearsal.md)) | `rehearsal_list`, `rehearsal_get` |
| `--stores preferences` | scoped preferences ([feature](body-preferences.md)) | `pref_get`, `pref_list`; write `pref_learn` |
| `--stores receipts` | signed receipts ([feature](body-receipts.md)) | `receipts_list` (`day` YYYY-MM-DD or `task_id`), `receipts_verify` |
| `--stores effector` | effector ladder ([feature](body-effector.md)) | `effector_recommend`; write `effector_record` |
| `--stores world` | world device atlas ([feature](body-world.md)) | `world_states`, `world_route` |
| `--stores curiosity` | sandboxed curiosity ([feature](body-curiosity.md)) | `curiosity_stats`, `curiosity_next` |
| `--stores vocal` | vocal gestures ([feature](body-vocal.md)) | `vocal_list` |
| `--stores body_schema` | hardware profiles ([feature](body-schema.md)) | `body_profile`, `body_adapt` |
| `--stores turn_taking` | turn-taking memory ([feature](body-turn-taking.md)) | `turn_classify`; write `turn_record` |
| `--stores voice` | voice bank and scores ([feature](body-voice.md)) | `vox_check` |
| `--stores gaps` | "cannot do yet" counts and gap reports ([feature](body-gaps.md), NXDB-67) | `gap_list` (`app`), `gap_reports` (`app`, `app_version`, `min_count` 1..1,000,000): ready report bodies, nothing is sent; write `gap_note` (`app`, `intent` and `reason` from fixed lists) |
| `--stores all` | all fourteen above | |
| `--vault-key-dir DIR` | fact vault ([feature](body-vault.md)); key file `nxdb-vault.key`, refused inside the body; a new key is made (owner-only) only for a body without vault fields, else `no_key` | `vault_list`, `vault_check` (names, policies, handle states; **never values**) |
| `--journal-root DIR` | file journal ([feature](body-saga-fs.md)), confined to DIR | `journal_status`; write (destructive) `journal_begin`, `_write`, `_mkdir`, `_move`, `_delete`, `_set`, `_external`, `_undo`, `_compensated` |
| `--doctwin-root DIR` | document twin ([feature](body-doctwin.md)), confined to DIR, indexed at start by a writer | `doctwin_outline`, `doctwin_read`; write (destructive) `doctwin_replace`, `doctwin_undo` |

Human gates stay with the person: an irreversible journal step answers `needs_approval` and lists a request in
`journal_status.pending_approvals`; only `nxdb body journal approve <body> <step> --root DIR` (the person's
terminal) approves it, for that saga and exact intent, once. `saga_record` refuses `approved_by_person: true` from a
model (`approval_not_from_model`); the person records an approved irreversible step with
`nxdb body saga record ... --approved-by-person`. Vault values are stored with `nxdb body vault put` (value read
from a file) and filled only by the executor. A read-only server answers `read_only` when a document twin file
changed since it was indexed (a writer re-indexes it on its next read). `journal_set`'s `value` takes any JSON value
(empty schema); its size is bounded by the 4 MiB line cap and the journal's `too_large`.

Error codes: `bad_arguments` (schema check failed: unknown or missing key, wrong type, out of range, too long, not in
the enum), `unknown_tool`, `unknown_store`, `bad_file_name`, `outside_folder` (a symlink leads out of the folder), `not_found`,
`no_partition_folder`, `bad_partition`,
`integrity_failed`, `no_trusted_keys`, `root_mismatch`, the [signature codes](../files/nxdb-partition-signature.md),
`unknown_model`, `unknown_machine`, `store_unavailable` (the store changed on disk and does not open again; the old state
is not used, because it could show a forgotten text), `store_damaged` (NXDB-38i: `nxdb_store_query` met a router word-table chunk
or block, or since NXDB-38j an edit word-table block, that failed its hash or checks, read lazily after open; the store answers no query until it is reopened
from good files), `internal`.

## 3. How it is secure

**Threat model.** The client is driven by a model, and the model's context can hold prompt-injection text (from a
web page, a document, or the snippets this server returns). So every argument is untrusted. Assets: files on the
operator's machine, the stores' contents beyond what a query returns, the operator's keys, and the server's
availability. The operator who starts the process is trusted.

| Control | How | Standard |
|---|---|---|
| Least agency | No tool writes, deletes or executes; the tool list is fixed at build time | OWASP LLM06 (excessive agency), NIST AC-6 |
| Deny by default for resources | Stores, the partition folder and trusted keys come only from command-line flags; a model can only name them | NIST AC-3, CISA Secure by Design |
| Path containment | `file` / `signature_file`: at most 8 `/`-separated parts, each 1..128 of `[A-Za-z0-9._-]`, not `.` or `..`, allowed extension required; then canonicalised (symlinks resolved) and refused unless still inside the canonical folder and a regular file | CWE-22, CWE-59 |
| Schema validation server-side | Every argument is checked against the tool's own schema; unknown keys refused | CWE-20, OWASP ASVS V5.1 |
| Bounded work and output | 4 MiB lines, 4,096-character queries, k <= 100, at most 50 matches of 200 characters, 1,000 segments listed, 64 stores | CWE-400, NIST SC-5 |
| No internals in errors | Fixed codes only; no paths, file contents or stack traces | CWE-209 |
| Signatures deny by default | `signature_file` with no trusted keys is refused (`no_trusted_keys`); the signed root must equal the recomputed root | CWE-347, NIST SI-7 |
| Two writers of one body | each call holds the OS lock on `body.lock` and starts from the state on disk, never from an old one in memory; a skill run is dropped when its skill changed meanwhile, so a skill that the person removed is not replayed any further | CWE-362, CWE-667, OWASP LLM06 |
| Integrity of data served | Store router state and partition chunks are read only through the chunk-verified reader | NIST SI-7 |
| Audit trail | Each refused call writes one JSON line to stderr: `ts_ms`, `event: nxdb_mcp_tool_refused`, the tool (our own name or `unknown`) and the code; never arguments, paths or query text. A refused store write (`nxdb_teach`, `nxdb_forget`, `nxdb_research_remember`, `nxdb_import`) leaves one `nxdb_mcp_store_write` line instead, with the store name and the code in `refused` | NIST AU-2, AU-3; CWE-117, CWE-532 |
| Guards stay locked | `nxdb_guards_list` only reads; the locked `child-safety` guard (D10) cannot be changed through MCP | Plan D10 |
| Protocol hygiene | stdout carries only protocol messages; notifications get no reply; unknown methods `-32601` | MCP 2025-06-18 |

Snippets returned by `nxdb_store_query` are stored data, and the tool description says so; clients should still treat
them as untrusted text.

## 4. How to use it

1. Build a store (see [router](router.md)) and, if you want signature checks, get the publisher's public key.
2. Start the server from your MCP client's configuration. Example for a client that reads an `mcpServers` JSON map
   (paths are placeholders):

   ```json
   {
     "mcpServers": {
       "nxdb": {
         "command": "/opt/nxdb/bin/nxdb",
         "args": ["mcp", "--store", "dbpedia=/data/stores/dbpedia",
                  "--partitions", "/data/stores/dbpedia",
                  "--trust-file", "/etc/nxdb/trusted-keys.txt"]
       }
     }
   }
   ```

3. Ask the agent, for example: "Use nxdb_store_query on dbpedia for 'is a football club based in'".

By hand, one request per line:

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"sh","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nxdb_store_query","arguments":{"store":"dbpedia","query":"is a football club based in","limit":3}}}' \
  | nxdb mcp --store dbpedia=/data/stores/dbpedia
```

For long agent sessions, add `--cache-mb 512` (or another size): repeated `nxdb_store_query` calls then reuse
verified, parsed partitions from RAM ([partition cache](partition-cache.md)). It uses up to that much RAM per store.

All flags are on the [command page](../commands/nxdb.md).

## 5. Dependencies

No new dependency. The server uses `serde_json` =1.0.157 (already pinned) and the crate's own modules. The
independent conformance check uses the official MCP Python SDK in a throwaway virtualenv (test-only, never shipped);
see [mcp-conformance-client](../commands/mcp-conformance-client.md). OSV check 2026-12-12: `mcp` 2.3.0, `anyio`
4.16.0, `httpx` 0.29.0, `pydantic` 2.14.4, `pydantic-core` 2.50.5: no known advisories.

## 6. Limitations and known risks

- stdio only. There is no HTTP transport, so there is no network exposure, and no remote clients either.
- Store tools are read-only unless the server is started with `--allow-store-write`; then an agent can add and remove
  texts, at most `--max-writes` times (1000) per session, and nobody is asked first. Guard toggles are not offered. Body
  write tools exist only with `--allow-write`; give the narrowest code root that covers the task.
- A read-only body server does not return expired leases to pending (it cannot write): a step whose lease expired
  shows again after a writer's `task_next` or `nxdb body task recover`.
- A writing body server and other writers of the same body take turns, one call at a time. While another program holds the
  lock for long (a big `body trim`, a `db commit` of a large body), the server's calls answer `body_busy`.
- Guard evaluation is not a tool yet: locked guards fail closed without classifier scores, which an MCP caller cannot
  be trusted to supply. NXDB-9c adds the classifier, after which `nxdb_guards_eval` can run on the server side.
- Stores are opened at start and opened again when another program taught, forgot, compacted or rebuilt them (the server
  looks at three files before each call). The memory of a store's cache starts empty then.
- Matches are snippets of stored documents. If a store holds injected instructions, the client model sees them as
  text; keep untrusted corpora in their own store and tell the client what each store holds.
- One request at a time (the stdio model). A slow `nxdb_partition_verify` on a multi-GB partition (8.9 s for the
  TwIL-8B partition) delays the next reply.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Client says the server closed at start | A `--store` folder failed to open (missing, not an `nxdb-store-v1` folder, or a chunk failed its hash). The last line on stderr names the store: `--store NAME=DIR: no nxdb store there: ...` |
| `bad_arguments` | An argument is missing, unknown, out of range or too long; compare with `tools/list` |
| `bad_file_name` / `outside_folder` | Absolute path, `..`, a disallowed character or a wrong extension; `outside_folder` when a symlink leads out of the folder |
| `no_partition_folder` | Start the server with `--partitions DIR` |
| `no_trusted_keys` | Start with `--trust HEX` or `--trust-file F` to check signatures |
| `-32601` on `server/discover` | The client tried the `2026-07-28` protocol; it should fall back to `initialize` |
| Nothing on stdout, lines on stderr | stderr carries only the audit lines; replies always go to stdout |

## 8. Test evidence

- Unit tests (`crates/nxdb/src/mcp.rs`): `protocol_conformance` (initialize, notifications get no reply, ping,
  unknown method, bad jsonrpc, oversized and malformed lines) and `tools_work_and_refuse_bad_input` (every tool,
  structuredContent always an object, unknown keys, ranges, enum, traversal, absolute paths, a symlink that leads out
  of the folder, `no_trusted_keys`, signature check).
- Process test (`crates/nxdb/tests/mcp_stdio.rs`): spawns `nxdb mcp`, sends seven messages over real pipes, checks six
  in-order replies, the traversal refusal, the `-32601`, and exactly one audit line holding only fixed strings.
  Since NXDB-38 both tests also expect `nxdb_research_lookup`; `tools_work_and_refuse_bad_input` also checks `nxdb_research_lookup`
  (a normalised `missing` answer, no file written, `bad_url` for a `file:` link and for a link with credentials).
- Independent client, 2026-12-12: the official MCP Python SDK 2.3.0 drove `nxdb mcp` on the 1,313-partition DBpedia
  store: **11/11 checks passed** (initialize, tools/list with six read-only tools, the count before NXDB-38, store list, a store query through
  the sketch path reading 17 partitions in 29 ms with 3 matches, five refusals, chunk verify, alive after refusals).
  Again on 2026-12-22 with SDK 2.3.0 and a store of four texts, now with nine read-only tools listed: 11/11 checks passed.
  Raw report of the first run: [data/nxdb19/conformance-official-sdk.json](../research/data/nxdb19/conformance-official-sdk.json).
  The first run of this check failed: `nxdb_store_list` returned a JSON array as `structuredContent`, which the SDK
  rightly rejects (the spec requires an object). Fixed before the first commit; a unit test now checks that every
  result is an object.
