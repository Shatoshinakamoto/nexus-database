# Explain a task (NXDB-58.34)

## 1. Overview

"Why did you do that?" should have one answer, from the agent's own records, not a model's after-the-fact story.
`explain_task` joins what the body knows about one task in one read-only call. It is EMB-34 of nexus-embodb carried
into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16), with embodb's tool name, arguments, answer fields and
summary line:

* the task, its parent's title and its children (`[id, title, status]`);
* the competence advice for the app, and the app's skills;
* preferences, affordances, saga steps and receipts. These are empty lists on the body until those faculties arrive
  (waves 2-4); `not_on_body` names them.

What NXDB adds:

* **The task's history** (`events`): every journal record about it, oldest first, with sequence and time: added,
  dependencies (either side), each start, each finish (a failed try and its result), a checked finish, a recovery
  after an expired lease. embodb's ledger keeps only the current row.
* **The proof** (`done`, NXDB-58.32): for a typed or checked task, the done rules, the rule labels met and the proof
  fields that closed it.
* **A past moment** (`at`): the same report as the body knew it then (task state, events, rules, competence as of
  that moment).
* **Competence advice for the app.** NXDB assesses `app:mail`, the domain atlas seeding records under. embodb
  assessed the bare app name (`mail`), never a valid competence domain, so its advice was always empty; this bench
  found it and embodb was fixed the same day (nexus-engine row EMB-34b). Both now give equal advice.
* **Faster:** 7.6 ms against embodb's 19.3 ms on a 3,000-task ledger (after the embodb fix), and a reopen to the first answer about
  2x faster ([research](../research/nxdb58-explain.md)).

## 2. How it works

```mermaid
flowchart LR
  Q[explain_task id, app?, at?] --> H{at given?}
  H -->|no| B[the open body]
  H -->|yes| R["Body::history_at(at)<br/>replay to the moment"]
  B & R --> L[ledger: task, parent, children index]
  B & R --> C["competence app:&lt;app&gt;<br/>(one keyed block)"]
  B & R --> S[skills of the app]
  B & R --> J["journal pass from the base<br/>(chain + SHA-256 checked;<br/>task records parsed after creation)"]
  J --> E[events + closing proof]
  B & R --> D["done rules of the type<br/>(one keyed block)"]
  L & C & S & E & D --> X[ExplainReport]
```

* Read-only: no record is written and no lock is taken, so a read-only MCP server offers the tool.
* The journal pass stops at the body's last record. A history body stops at its moment.
* Answer fields: `task`, `parent_title`, `children`, `competence_advice`, `matching_skills`, `relevant_preferences`,
  `affordances`, `saga_steps`, `receipts`, `summary` (embodb's), then `events` (`[{seq, t, op}]`),
  `events_truncated`, `done` (`{task_type, rules, satisfied, evidence}` or null), `at` and `not_on_body`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A model rewriting history to justify an action | The trace comes from the hash-chained journal: every line is chain- and SHA-256-checked on the pass, and a damaged line fails the call | NIST SI-7, AU-10, CWE-345 |
| Explaining changes state | Read-only (no record, no lock); offered without `--allow-write` | NIST AC-6 |
| Hostile ids, apps or moments | id must name a task (`unknown_task`); app allow-listed (`^[A-Za-z0-9._:-]{1,64}$`) before it forms a domain; a moment must parse (else `bad_arguments` / usage error); a moment before the last trim is `history_trimmed` | CWE-20 |
| Leaking secrets in the answer | Lease ids (hashes of lease tokens) are left out of events; tokens are never stored; kept proof fields are only those the rules read | CWE-200 |
| Unbounded answers | At most 500 events per report (`events_truncated`) | CWE-400 |
| Leaking internals in errors | Allow-listed codes only | CWE-209 |

Accepted risk: the answer holds task titles, results and kept proof fields in clear text, as the journal does
(owner-only files). Keep secrets out of task text and proofs.

## 4. How to use it

```sh
nxdb body explain ~/agent-body 7 --app mail                        # now
nxdb body explain ~/agent-body 7 --at 2026-12-13T09:00:00Z          # as the body knew it then
```

MCP (`nxdb mcp --body ~/agent-body`, read tool): `explain_task {task_id, app?, session?, pref_scope?, at?}`.
`session` and `pref_scope` are embodb's scopes for saga steps and preferences: they are accepted and have nothing to
select yet. From Rust: `Body::explain_task(id, app)`,
`Body::history_at(dir, at)?.explain_task_at(id, app, at)`, `Body::task_events(id, limit)`,
`Body::done_rules(task_type)`.

## 5. Dependencies

No new dependency: `serde` / `serde_json` as pinned in `crates/nxdb/Cargo.toml` (OSV check 2026-12-12, clean).

## 6. Limitations and known risks

* The events pass costs about 0.75 us per journal record it reads. Since NXDB-58.34b a journal of 256 KiB or more is
  read from the last record older than the task (found by bisecting line starts), checked forward to the body's own
  head: a recent task in a 60,000-record journal explains in 0.98 ms instead of 25.8 ms, a task in the middle in 14 ms
  instead of 27, an old one as before. The pass must still reach the head, so old tasks pay for the whole journal
  until `nxdb body trim`. Damage before the task's add record no longer fails its explain (the answer does not
  depend on those lines); `nxdb body verify` and `history` still check every line.
* Preferences, affordances, saga steps and receipts stay empty until those faculties are on the body.
* `competence_advice` is for `app:<app>`. An agent that records outcomes under other domains (`tool:cargo`,
  `skill:<name>`) gets them from `competence_assess`.

## 7. Troubleshooting

| Code | Cause | Fix |
|---|---|---|
| `unknown_task` | no task with that id (at that moment, for `at`) | `task_status` lists the plan |
| `bad_app` | an app outside the allow-list | Use the atlas app name |
| `bad_arguments` | `at` that is not `YYYY-MM-DDTHH:MM:SSZ` or ms since 1970, or a bad `task_id` | Fix the argument |
| `history_trimmed` | `at` before the body's last `trim` | History before a trim is gone; ask for a later moment |
| `body_damaged` | a journal line does not chain or hash | `nxdb body verify`; restore the body from a copy |

## 8. Test evidence

* `cargo test -p nxdb` (2026-12-13): `body::tests::explain_traces_a_task_to_its_evidence_and_back_in_time`
  (embodb's `tests/part2.rs` EMB-34 assertion, children, `app:` competence, events in order without lease ids, done
  rules and kept proof, refusals, the trace at a past moment), `body_explain::tests`, `tests/body_explain.rs` (embodb's
  answer fields over MCP, read-only server, `at`, refusals, no write, CLI), `tests/mcp_body.rs` (35 tools).
* Bench O against nexus-embodb, 3 seeds: 300 of 300 reports equal; competence advice 300 vs 0 before embodb's fix,
  then given and equal 300 of 300; explain 2.5x faster: [research/nxdb58-explain.md](../research/nxdb58-explain.md),
  [data](../research/data/nxdb58/explain-58.34-rerun.json) (first run
  [data](../research/data/nxdb58/explain-58.34.json)).
