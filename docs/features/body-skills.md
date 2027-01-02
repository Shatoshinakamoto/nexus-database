# Skills on the body (NXDB-58.5)

## 1. Overview

A skill is a route through the screen atlas that has proven itself, kept under a name so an agent can repeat it:
"open the export dialog and save as PDF" becomes `export_pdf`, with the text it types as parameters. It is EMB-5 of
nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16), in the spirit of Soar's
"chunking": experience that worked becomes one reusable unit.

* **Compile** only what is proven: every edge of the route succeeded at least `min_successes` times (1..1,000) with
  reliability >= 0.5, **on this machine**. Counts that came in a pack from another machine help the planner find a
  route, but they are that machine's word, not proof here.
* **Run** one step at a time: the library hands out an action, the agent acts and reports the screen it sees; the
  next step comes only if that screen is the expected one. A different screen ends the run (`diverged`) with a fresh
  route from where the agent really is.
* **Count** whole runs: a skill that stops working loses reliability (Laplace (ok+1)/(ok+fail+2)).
* **Move** skills between machines: the export format and digest are nexus-embodb's, so a skill exported by either
  imports into the other.

What NXDB changes: the library lives in the agent's body ([embodied-body.md](embodied-body.md)). Adding, counting and
forgetting a skill are records of the body's hash-chained journal (verify, time travel, re-checked on every replay)
instead of rows in a separate SQLite file. Code: `crates/nxdb/src/body_skills.rs`, `body.rs` (`skill_*`),
`mcp_body.rs` (six tools), `nxdb body skill ...`.

## 2. How it works

```mermaid
flowchart LR
  A[atlas: states + edges<br/>ok / fail counts] -->|compile: most reliable route,<br/>every edge proven| S[skill_add record<br/>journal]
  E[export from embodb or NXDB<br/>sha256 checked] -->|import| S
  S --> L[skill library<br/>in memory]
  L -->|begin: start screen + args| R[run in memory<br/>typed text here only]
  R -->|next step| G[agent / executor]
  G -->|observe: screen seen| R
  R -->|done / diverged / abort| C[skill_count record]
  R -->|diverged| P[fresh atlas route<br/>from the seen screen]
```

* **Compile** (`skill_compile`, `nxdb body skill compile`): plans the most reliable route `from` -> `goal` in the
  atlas (the same planner as `atlas_plan`), checks every edge against the bar and turns `type` steps into slots
  `text_1`, `text_2`, ... The skill stores the slot name, never text.
* **Typing that does not change the screen** (2026-12-26): a route holds only the steps that lead from one screen to the next.
  Text that this machine typed on one of its screens without changing the screen (often: a field was filled in) is therefore not on
  the route, and a skill without it would press "Save" on an empty form. `skill_compile` stops with `typing_left_out`, and you say what
  you want: `include` (CLI `--typing include`, MCP `typing`) puts these texts on their screen, in the order in which they were first
  recorded, each with a parameter; they need the same number of successes as the route (`not_proven` otherwise). A step that an imported
  pack brought first keeps the place it has in the pack. `skip` leaves them out and lists them in `left_out` (`state`, `action`; typed
  text first, at most 64, and `left_out_more` counts the rest). Text on the goal screen is not asked about, because it comes after the
  skill, but it is listed.
* **Typing that opens another screen for a moment** (2026-12-26): a list of suggestions opens under the field, one is picked, and the first
  screen is back. The route does not hold this text either, so `skill_compile` asks as above. No skill can hold it: it is listed in
  `left_out` with `to`, the screen that it opened, also with `include`, and the command warns on stderr. Make two skills then, one up to the
  list and one from it, or fill the field in before the skill goes on. When the way back has more than one step (pick, then confirm),
  `skill_compile` does not stop, because a search that opened its results looks the same; the text is listed in `left_out` and the
  command warns in the same way. Text that no own step led back from is another way and is not named.
* **Suggest** (`skill_suggest`): proven multi-step routes between labelled screens of an app; nothing is stored.
  As for compile, only this machine's own counts make a route proven.
* **Begin** (`skill_begin`): the agent must be on the start screen (`wrong_start` otherwise) and must give every
  parameter (`missing_argument`); unknown names, values over 4 KiB or with a NUL byte are refused (`bad_argument`).
  The run id is 128 bits from the OS random source. At most 256 runs at once.
* **Observe** (`skill_observe`): the expected screen -> the next step (or `done` at the goal, counted as a success);
  another screen -> `diverged` with `expected`, `observed` and `replan` (a fresh route to the goal, or `null`),
  counted as a failure. **Abort** (`skill_abort`) ends a run as a failure, also one that was cut.
* **Two programs, one body** (2026-12-26): two MCP servers can open the same body in turn. A run belongs to whoever moved it last:
  before every step the program compares its own copy with the position in the journal. When another program was handed a step of the run
  since, also the same one again, the answer is `run_moved` and no step is handed out; when it ended there, `unknown_run`. The body does
  not know whether the other program still works: a program that takes the run over with `skill_resume` gets the step that the run waits
  at once more, except one that sends, pays or deletes. Take a run over only when the other program has stopped.
* **Resume** (`skill_resume`, NXDB-70, 2026-12-26): a run that was cut (the program was restarted, or the person took
  over) goes on. The body journals the position of every open run before it hands out a step: the skill, the digest of
  its content, the number of the step and the time. Typed text is never in it. `skill_list` lists `unfinished` runs when
  there are any. The agent reads the screen again and reports it with the run id:

  | Screen now | Answer |
  |---|---|
  | the one the last step starts on | the same step again. `maybe_done: true` when the step does not change the screen (typing, for example), so nobody can tell from the screen whether it was carried out |
  | the same, and the step sends, pays or deletes | `ask_person` with the step and without its text. A person looks whether it was done, and does it if not; the run goes on when the screen after it is reported. When the step does not change the screen (text typed into "Send to"), the person says that it is done (`step-done`, below) |
  | the one the last step leads to | the step was carried out: the next step, or `done` |
  | any other | `diverged` with a fresh route, as in observe |

  **A step that the screen does not show** is ended by the person: `nxdb body skill runs <body-dir>` lists the runs that were cut, each with
  the `index` and the `action` that it stands at, and `nxdb body skill step-done <body-dir> <run> <index>` says that this step is done. The
  run then waits at the step after it, and `skill_resume` hands that one out as always. The index makes sure that the same command, given
  twice, does not pass over the next step. There is no tool for it, so an agent cannot confirm its own payment.

  Texts that the remaining steps type have to be given again in `args`. Forgetting a skill ends its open runs, so a run whose
  skill was forgotten answers `unknown_run`, also when a skill of the same name was compiled since. `skill_changed` says that a
  position in the journal names another content of the skill than the body holds.
* **Intent tag** (ENW-29, 2026-12-22): `skill_compile` (MCP `intent`, CLI `--intent`, Rust
  `Body::skill_compile_tagged`) can tag a skill with what it does, one word of the P2P-AI remote-hands intent menu
  (`navigate, read, click, type_handle, select, scroll, edit_document, create_file, move_file, rename_file, print,
  capture, move_robot, wait`; no pay, send, publish, delete or credential intent). The export carries `intent` inside
  the digested content only when present, so untagged exports and packs keep their bytes and digests, and a peer
  cannot add or change a tag without `digest_mismatch`. Imports keep the tag; a word off the menu is `bad_intent`.
  Lets the network decide from signed data that a pack's skill closes a published gap (ENW-29 gap bounties). Shared
  vector `tests/data/enw29-intent-pack-vectors.json`. An existing skill gets a tag only by forgetting and compiling it
  again.
* **Found by intent** (NXDB-69, 2026-12-22): `skill_list` takes an optional `intent` (MCP argument, CLI
  `--intent WORD`, Rust `body.skills().list_by(app, intent)`), so an agent that needs "print" reads the few skills
  tagged so instead of every skill name; each listed skill shows its `intent` when it has one. A word off the menu
  is refused (`bad_intent` from Rust and the CLI, `bad_arguments` over MCP) instead of answering an empty list that
  would read as "no such skill". Suggestions (`skill_suggest`) are routes, not skills, and carry no intent yet.
  `body.skills().tagged()` gives the `(app, intent)` pairs the library covers with the time each newest tagged
  skill arrived; the gap counts ([body-gaps](body-gaps.md)) use it to tell when a gap may be closed.
* **Resolve** (`skill_resolve`, ENW-34, 2026-12-22): the current step's control is not on the screen (an app update
  renamed it). The agent sends the visible control selectors; the body picks the one whose name is most similar
  (same role only; difflib-style ratio of the lower-cased names of the last selector element) when the ratio is at
  least 0.6 **and** at least 0.15 ahead of the runner-up. The run then continues with that target; the stored skill
  is not changed. Otherwise the answer is `ask_model` with the best five candidates, or `stop` when the missing step
  or the best candidate names an irreversible action (the ENW-12 list: send, pay, delete, ...) or the step is not a
  control (keys, waits). Measured on the 217 ENW-23 renamed-control items (P2P-AI
  `docs/research/enw23-hands-benchmark-measurement.md`): closest name alone solved 88 % against 42 % (3B model) and
  32 % (1.5B) but was wrong on 12 %; with the two thresholds it picks 156 items with 0 wrong, stops 1 ("Print" ->
  "Send to printer") and hands the other 60 to the model. The thresholds were chosen on that same set, so a wrong
  pick is still possible: the screen check after the step ends such a run as `diverged`.
* **Export / import**: `{skill: {kind: "nexus-embodb-skill-v1", name, app, start_state, goal_state, steps, params},
  sha256}` where `sha256` is over the canonical JSON of `skill` (keys sorted at every level, as serde_json writes it
  in nexus-embodb). Import checks the digest, names, caps, that steps chain from start to goal, that `param` appears
  only on `type` steps, and that every state is known to this atlas; counts start at zero; `--peer` marks a skill
  from a peer pack so packs never re-share it, and refuses one with a step that sends, pays, publishes, deletes or
  touches passwords (`irreversible_step`). `skill_begin` refuses such a step too when it is known only from others
  ([rule](body-pack.md#irreversible-steps-are-never-imported-or-served-nxdb-58w12-enw-12)).
* **Journal**: `skill_add {name, app, start_state, goal_state, steps, params, peer}`, `skill_count {name, ok}`,
  `skill_forget {name}`, and one store record of the kind `skill_run` per open run (its position, removed when the run
  ends); checkpoint segment `skills/json` (format `nxdb-embodied-v3`;
  [format page](../files/nxdb-embodied.md)). Replays re-run every check against the atlas as it was at that record.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Typed text (names, addresses, secrets) leaking into files | Skills store parameter slots; the text comes in with `begin` or `resume`, lives only in the in-memory run and leaves only in the step that types it; never journaled, checkpointed or logged, also not in the position of an open run; `Debug` of the runs prints only their count | CWE-359, CWE-532, CWE-312 |
| Something sent, paid or deleted twice after an interruption | Such a step is not handed out a second time: `ask_person`, and the run waits until the screen after it is reported, or until the person ends the step on the command line (`step-done`; no tool for agents) | OWASP LLM06 |
| Two programs carry out the same step of one run | the journal holds the only valid position and its time; both are read again under the body's lock before a step is handed out, and a program that resumes writes them anew (`run_moved` for the other one) | CWE-362, CWE-367 |
| A skill that leaves out what was typed, and nobody notices | `typing_left_out` until the person says `include` or `skip`; `left_out` lists the steps, with a warning for typed text | CWE-754 |
| A position used for another skill than it was made for | it names the digest of the skill's content (`skill_changed` when it differs), and the irreversible-step rule is applied again at every resume | CWE-345 |
| A tampered or forged export | SHA-256 over canonical content must match; strict fields (unknown keys refused); every state must already be known to this atlas; steps must chain from start to goal | CWE-345, CWE-20 |
| A skill that clicks on in the wrong place | Steps are handed out one at a time and the screen is checked after each; a different screen ends the run | CWE-841 |
| An unproven or flaky route replayed blindly | Compile needs `min_successes` successes and reliability >= 0.5 on every edge; whole-run counts lower a skill that stops working | NIST SI-10 |
| Another machine's claim taken as this machine's proof | Compile and suggest read `Atlas::local_edge_counts`: an edge whose counts still come from a pack counts as 0 of 0, so a pack cannot make a skill appear here as "compiled here" (and exportable as this body's own). The first local try of the edge replaces the peer's counts | CWE-345, NIST SI-7, EMB-15 |
| A guessed control pressing something irreversible (ENW-34) | `skill_resolve` never picks when the step or the candidate names an irreversible action, below similarity 0.6 or without a 0.15 lead; only the same role; at most 512 controls of <= 256 bytes, no control characters | OWASP LLM06, CWE-20, CWE-400 |
| Guessing or taking over another run | Run ids are 128 bits from the OS CSPRNG (ring `SystemRandom`) | CWE-330 |
| A forged journal record (a skill over unknown states, a slot on a click) | Every `skill_*` record is re-checked on open, `verify` and `history --at`; the body refuses to open | CWE-20, NIST SI-7 |
| Hostile sizes | <= 64 steps, <= 16 parameters, argument <= 4 KiB, <= 10,000 skills, <= 256 open runs and 256 kept positions (the oldest one without an open run gives way), record <= 32 KiB, export file <= 1 MiB (CLI) | CWE-400, CWE-770 |
| A model approving its own writes | Over MCP, compile / begin / observe / resolve / resume / abort need `--allow-write`; a read-only server offers only `skill_list` and `skill_suggest` | NIST AC-6 |
| Leaking internals in errors | Allow-listed short codes only (`not_proven`, `wrong_start`, `digest_mismatch`, ...) | CWE-209 |

The library never acts on the computer: it hands out steps; executors and their approvals stay outside NXDB.

## 4. How to use it

```sh
# After an agent has recorded the same route a few times (nxdb body record ... --ok):
nxdb body skill suggest ~/agent-body --app editor --min-successes 3
nxdb body skill compile ~/agent-body export_pdf --from HOME_ID --goal SAVED_ID --min-successes 3
nxdb body skill compile ~/agent-body fill_form --from FORM_ID --goal SENT_ID --typing include   # with the texts typed on the way
nxdb body skill list ~/agent-body --app editor
nxdb body skill list ~/agent-body --intent print        # NXDB-69: only skills tagged with that intent

# Move it to another machine (nexus-embodb imports the same file):
nxdb body skill export ~/agent-body export_pdf > export_pdf.json
nxdb body skill import ~/other-body export_pdf.json --peer
nxdb body skill forget ~/agent-body export_pdf

# A run was cut at a step that sends or pays and that does not change the screen: look, do it if needed, then say so.
nxdb body skill runs ~/agent-body
nxdb body skill step-done ~/agent-body RUN_ID 2
```

Runs are agent work and go through the MCP tools (`nxdb mcp --body ~/agent-body --allow-write`):
`skill_begin {name, current, args: {text_1: "report.pdf"}}` -> first step; after each action
`skill_observe {run, observed}` -> next step, `done` or `diverged` (+ `replan`); when the step's control is missing,
`skill_resolve {run, visible: ["button:Export...", ...]}` -> `{resolution: matched, target, ratio, runner_up, next}`,
`{resolution: ask_model, reason, candidates}` or `{resolution: stop, reason}`; `skill_abort {run}`. After a restart:
`skill_list {}` -> `unfinished: [{run, skill, index, of, since_ms}]`, then
`skill_resume {run, observed, args: {text_2: "again"}}` -> as `skill_observe`, or `ask_person`. From Rust:
`Body::{skill_compile, skill_import, skill_forget, skill_suggest, skill_begin, skill_observe, skill_resolve, skill_resume,
skill_unfinished, skill_step_done, skill_abort}` and `body.skills().{list, get, export}`.

## 5. Dependencies

No new dependency: `serde` / `serde_json` (=1.0.157), `sha2` (=0.10.9), `ring` (`SystemRandom`) as pinned in
`crates/nxdb/Cargo.toml` (OSV check 2026-12-12, clean).

## 6. Limitations and known risks

* **Texts are memory only**: after a restart the caller has to give the texts of the remaining steps again. A control
  that `skill_resolve` renamed for the open run is forgotten too; ask it again.
* **A position is a journal record per step.** Measured with 32 steps (debug build, cloud): 279 bytes per step, `skill_observe`
  158 microseconds (median) and 460 (99th percentile), where an atlas record takes 200 bytes and 156 microseconds.
* **Open cost**: a body parses every faculty at open; with 200 skills over a 1,800-screen atlas a folded body opens
  in 6.3 ms against embodb's 2.9 ms (fix row NXDB-58.5b, [research](../research/nxdb58-skills.md)).
* **Same atlas needed for imports**: an import is refused (`unknown_state`) until this machine has seen the skill's
  screens; packs that carry atlas and skills together come with NXDB-58.14.
* Skill names and the app are stored in clear text (owner-only files): do not put secrets in skill names.

## 7. Troubleshooting

| Code | Cause | Fix |
|---|---|---|
| `no_route` | no route from `from` to `goal` in the atlas | Record the steps first (`body record ... --ok`) |
| `not_proven` | an edge has fewer than `min_successes` successes of this machine's own, or reliability < 0.5. Counts imported in a pack do not count | Repeat the route here, or lower `--min-successes` |
| `already_there` | `from` = `goal` | Pick another goal |
| `typing_left_out` | text was typed on a screen of the route that the route does not hold, because the screen stayed as it was or opened another one for a moment; nothing was compiled | compile again with `--typing include`, or with `--typing skip` when the skill shall not type it |
| `bad_typing` | another word than `include` or `skip` | use one of them, or leave the argument out |
| `skill_exists` | the name is taken | `skill forget` it first, or pick another name |
| `wrong_start` | the agent is not on the skill's start screen | Plan to the start screen first (`atlas_plan`) |
| `missing_argument` / `bad_argument` | a parameter missing, unknown, over 4 KiB or with a NUL byte | Give exactly the skill's `params` |
| `unknown_state` (import) | this atlas has not seen one of the skill's screens | Observe those screens first, or import a pack with the atlas |
| `digest_mismatch` / `bad_export` | the export was changed or is not a skill export | Export it again from the source |
| `too_many_runs` | 256 runs open | Finish or `skill_abort` old runs |
| `irreversible_step` | a skill of someone else holds a step that sends, pays or deletes, or your own skill uses such a step that only others have shown | do the task on this machine yourself, then compile your own skill |
| `unknown_run` | the run ended (done / diverged / aborted), or the server restarted and the run was not resumed yet | `skill_list` shows unfinished runs: `skill_resume`; otherwise `skill_begin` again |
| `run_moved` | another program was handed a step of this run since; or, from `skill step-done`, the run does not wait at that step any more | look at the screen; then `skill_resume` with it to take the run over, or leave it to the other program. For the command: `nxdb body skill runs` |
| `screen_shows_it` (`skill step-done`) | the step leads to another screen, so the screen tells whether it was done | let the agent report the screen with `skill_resume` |
| `skill_changed` | the position of the run names another content of the skill than the body holds | `skill_abort` the run, then `skill_begin` |
| `ask_person` (a status) | the run was cut at a step that sends, pays or deletes | A person looks whether it was done and does it if not; then report the screen after it with `skill_resume`. When the screen is the same before and after, the person runs `nxdb body skill step-done` first |
| `damaged_skill_run` | a stored position does not decode | `nxdb body verify`; restore the body |

## 8. Test evidence

* 2026-12-26: `typing_that_does_not_change_the_screen_is_never_left_out_without_a_word`,
  `typing_that_opens_another_screen_for_a_moment_is_named_too`, `typing_that_comes_back_after_more_steps_is_named` and
  `nxdb70_the_person_ends_a_step_that_the_screen_does_not_show` (`tests/body_skills.rs`, 19 / 19), and `two_servers_never_both_hand_out_the_steps_of_one_run` (`tests/mcp_body.rs`, 6 / 6).
* 2026-12-26 NXDB-70: `tests/body_skills.rs` 15 / 15, five of them about cut runs (goes on at the right step after a
  restart, typed text in no body file, no second time for a step that cannot be undone, a changed or forgotten skill, the
  limit of kept positions); `tests/mcp_body.rs` 4 / 4 (38 tools); `tests/fuzz_network_records.rs` cuts and resumes runs
  at random.
* 2026-12-22 NXDB-69: `tests/body_pack.rs` `enw29_intent_tag_in_packs` (`list_by` by app and intent, `bad_intent`
  for an off-menu word, `skill_intents` of a pack) 11 / 11; `tests/mcp_body.rs` 4 / 4 (`skill_list {intent}`);
  full CI command `cargo test --locked -p nxdb --tests --examples`: lib 505 pass, every suite passes.
* 2026-12-22 ENW-34: `cargo test -p nxdb --lib body_resolve` 5 / 5 (ratio equals Python difflib, clear lead, unsure,
  irreversible stop, hostile input); `tests/body_skills.rs` `enw34_resolve_renamed_control_in_run_only` and
  `enw34_resolve_vectors` (shared vector `tests/data/enw34-resolve-vectors.json`: 156 picked, 0 wrong); lib 500 pass;
  `tests/mcp_body.rs` 4 / 4 (36 tools).
* `cargo test --release -p nxdb` (2026-12-13): `tests/body_skills.rs` 7 / 7 (embodb's skill tests mirrored: compile
  only proven routes, a full run with the typed text absent from every body file, divergence + replan + abort,
  export / import digest and peer flag, skills in the journal with verify and time travel, the six MCP tools, and
  the CLI: compile / export / forget / import `--peer` / list, a tampered export and a file over 1 MiB refused),
  `body::tests::older_checkpoints_still_open_and_the_next_fold_writes_the_current_format`,
  `body_skills::tests::canonical_json_sorts_keys_at_every_level`, `tests/mcp_body.rs` 4 / 4 (24 tools).
* Bench J against nexus-embodb, same answers and exports both ways:
  [research/nxdb58-skills.md](../research/nxdb58-skills.md).
