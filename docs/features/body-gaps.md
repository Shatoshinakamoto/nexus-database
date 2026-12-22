# "Cannot do yet" counts and gap reports (NXDB-67)

## 1. Overview

An agent that cannot do something in an app (no skill for it, no known route, a replay that left its path) usually
just fails, and the failure is forgotten. This store counts it: per app and per **intent** (one word of a fixed
menu, such as `print` or `rename_file`), how often and why. The owner sees what the body should learn next, and the
embodied network can be told about it: `reports` builds the exact request bodies the P2P-AI gateway's gap board
takes (`POST /v1/embodied/gaps`), a `cannot_do` body per open gap and one `a11y` body from the atlas'
accessibility counts ([embodied-body](embodied-body.md), NXDB-58.W7).

It is row NXDB-67 of the plan (section 2.17), the body side of NXDB-58.W8 and of the network's ENW-8 (gap board)
and ENW-29 (gap bounties: "which pack closes this gap" needs gaps and skills that name the same intent words).
**Nothing is sent by this code.** It counts and prints; posting a report stays the node helper's job and the
person's choice.

## 2. How it works

Code: `crates/nxdb/src/body_gaps.rs`, on the body's store faculty (NXDB-58.0c). One record kind:

* `gap` `<app>|<intent>` -> `[no_skill, no_route, diverged, gave_up, first_ms, last_ms]`

```mermaid
flowchart LR
  A[agent or executor] -- gap_note app, intent, reason --> G[(gap rows in the body journal)]
  S[(skill library: intent tags)] --> L
  G --> L[gap_list: counts, have_skill, open]
  L --> R[gap_reports]
  AT[(atlas: accessibility counts per screen)] --> R
  R -- ready JSON bodies, printed only --> N[node helper, by the person's choice]
  N -- POST /v1/embodied/gaps --> GW[P2P-AI gateway gap board]
```

* **Note** (`note`, MCP `gap_note`, CLI `body gap note`): one more "could not do `intent` in `app`", with one of
  four reasons: `no_skill` (no compiled skill carries the intent), `no_route` (the atlas has no route to the goal),
  `diverged` (a replayed skill left its expected path), `gave_up` (tried and gave up). One journal record per note.
* **List** (`list`, MCP `gap_list`, CLI `body gap list`): the rows, most counted first, each with `have_skill` (the
  skill library holds a skill of that app tagged with that intent, compiled here or imported from a pack) and
  `open`.
* **Open or closed**: a gap is closed while a tagged skill was added **at or after** its last note: nothing failed
  since a skill for it arrived. The next note opens it again (the skill did not help). An untagged skill, or one
  tagged with another intent or of another app, closes nothing. Forgetting the skill opens the gap again.
* **Reports** (`reports`, MCP `gap_reports`, CLI `body gap reports`): for one app and a version label,
  * `{"kind":"cannot_do","app":..,"app_version":..,"intent":..}` for every **open** gap noted at least
    `min_count` times (default 1); closed gaps are listed under `closed` instead;
  * `{"kind":"a11y","app":..,"app_version":..,"controls":..,"unlabeled":..,"unreachable":..}` summed over the
    screens whose **every** control reported keyboard reachability (`Atlas::a11y_measured`). A screen that reported
    it for none or only some of its controls is left out whole, because its `unreachable` would be a lower bound and
    not a count. Screens are taken in state-id order (ids are digests, so no screen is favoured) while the sum of
    controls stays within the gateway's cap of 100,000; `a11y_screens` and `a11y_screens_over_cap` say how many were
    counted and left out. When no screen qualifies, `a11y_skipped` says why (`no_counted_screens` or
    `reachability_not_measured`).
* **Forget** (`forget`, CLI `body gap forget`): removes a row (solved, or noise). Person's command only; there is no
  MCP tool for it.

The report bodies match P2P-AI `embodied_gaps.go` exactly: four keys for `cannot_do`, six for `a11y`, the app
pattern `[A-Za-z0-9._:-]{1,64}`, the version pattern `[A-Za-z0-9][A-Za-z0-9._+-]{0,39}`, `controls` 1..100,000 and
both parts within it.

## 3. How it is secure

Threat model: the agent (a model) and the screens it reads are untrusted, so every argument of a note is
attacker-influenced; a report is text that leaves the machine if the person sends it, so it must not carry what a
screen showed; the stored rows could be forged by someone with write access to the body folder.

| Threat | Control | Standard |
|---|---|---|
| Free text or a hostile string stored as a gap and later published | App by the atlas' allow-list, intent from the fixed 14-word menu, reason from four words, version by the gateway's pattern; fixed error codes; a refused note writes no record | CWE-20, OWASP LLM01 |
| A gap that names a dangerous act | The menu has no pay, send, publish, delete or credential word, so no such gap can be stated | CWE-20 |
| Screen text leaving in a report | A row holds an app id, a menu word, four counts and two times; a report holds ids, menu words and numbers. No screen name, control name, typed value or task text is read or written | CWE-359, CWE-200 |
| Numbers that are false as published | The accessibility report sums only fully measured screens; a closed gap is withheld; counts saturate instead of wrapping | CWE-682, CWE-190 |
| Forged rows reaching the network board | Stored keys and values are checked again on every read; anything a note could not have written refuses the list and the reports (`damaged_gap`), never repaired silently | CWE-20, CWE-345 |
| Unbounded growth | At most 4,096 rows per body (`too_many_gaps`); an existing row can still be counted | CWE-770 |
| A model writing without leave | MCP tools exist only under `--stores gaps`; `gap_note` only with `--allow-write`; no MCP tool forgets a row or sends anything | NIST AC-6, OWASP LLM06 |
| Tampering with history | Every note is a record of the body's hash-chained journal, verified with the body | NIST AU-10, SI-7 |

Formal compliance with any of these standards needs an assessment; this lists the controls the code applies.

## 4. How to use it

```sh
# The agent could not print from the editor: no skill for it.
nxdb body gap note ~/agent-body --app editor --intent print --reason no_skill
nxdb body gap list ~/agent-body                      # every gap, most counted first
nxdb body gap list ~/agent-body --app editor

# Ready report bodies for the network's gap board (printed, not sent). The version is the app's own label.
nxdb body gap reports ~/agent-body --app editor --app-version 17.4.1 --min-count 3

# Solved or noise: remove the row.
nxdb body gap forget ~/agent-body --app editor --intent print
```

Over MCP (`nxdb mcp --body DIR --stores gaps [--allow-write]`): `gap_list {app?}` and
`gap_reports {app, app_version, min_count?}` (read), `gap_note {app, intent, reason}` (write). From Rust:

```rust
use nxdb::{body::Body, body_gaps};
let mut b = Body::open_rw(&body_dir)?;
let row = body_gaps::note(&mut b, "editor", "print", "no_skill")?;   // row.count, row.open, row.have_skill
let out = body_gaps::reports(&b, "editor", "17.4.1", 3)?;            // out.reports: Vec<serde_json::Value>
```

A gap closes by itself when a skill tagged with its intent is compiled
(`nxdb body skill compile ... --intent print`) or imported in a pack ([body-skills](body-skills.md),
[body-pack](body-pack.md)).

## 5. Dependencies

serde and serde_json, already pinned in `crates/nxdb/Cargo.toml`. No new dependency (checked 2026-12-22; pins and
audit status in [SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* **The agent has to say so.** The body does not note a gap by itself when a plan or a skill run fails; the agent or
  the executor calls `gap_note`. Notes from a model can be wrong; `min_count` on the reports keeps one stray note
  off the board.
* **One count per gap, not per app version.** A row does not know which app version failed; the version label is
  given when the reports are built. After an app update, forget rows that no longer apply.
* **Closed means "a skill arrived", not "it worked".** A gap closes when a tagged skill is added and opens again
  on the next note. Between those two moments the body has no proof the skill works here.
* **Accessibility reports need full reachability.** A tree source that never reports `focusable` gives no `a11y`
  report at all, although its unlabeled counts are known (`nxdb body a11y` still shows them): the gateway's shape
  has no way to say "reachability unknown".
* Disk: every note is a journal record; `nxdb body trim` drops the history.

## 7. Troubleshooting

| Code | Cause | Fix |
|---|---|---|
| `bad_app` | the app id is not 1..64 of `A-Z a-z 0-9 . _ : -` | Use the app id the atlas uses |
| `bad_intent` | the word is not on the menu | One of `navigate, read, click, type_handle, select, scroll, edit_document, create_file, move_file, rename_file, print, capture, move_robot, wait` |
| `bad_reason` | not one of the four reasons | `no_skill`, `no_route`, `diverged` or `gave_up` |
| `bad_app_version` | the version label is not 1..40 of `A-Z a-z 0-9 . _ + -` starting with a letter or digit | Give the app's version, such as `17.4.1` |
| `bad_min_count` | `min_count` is 0 | 1 or more |
| `too_many_gaps` | 4,096 rows | `body gap forget` rows that no longer matter |
| `damaged_gap` | a stored row does not decode or names an off-menu word | `nxdb body verify`; forget the row with `body gap forget` if its key is valid, else restore the body |
| `a11y_skipped: reachability_not_measured` | no screen reported `focusable` for every control | Observe the screens again with a tree source that reports it |
| `a11y_skipped: no_counted_screens` | the atlas has no tree screen of the app with counts | Observe the app's screens (`nxdb body observe ... --tree`) |

## 8. Test evidence

2026-12-22, rustc 1.97.0, `cargo test --locked -p nxdb --tests --examples` (the CI command): lib 505 pass, 2
ignored; every integration suite passes. For this feature: `tests/body_gaps.rs` 3 / 3 (counts in the journal across
a reopen and a fold, open and closed by skill time, the gateway's shapes, measured-only accessibility numbers, the
cap, forged rows, hostile input), `tests/mcp_body_stores.rs` `gap_tools_count_and_report_and_keep_the_gates` (MCP
gates, schema refusals, the CLI), 3 unit tests in `body_gaps.rs`. `cargo clippy --locked -p nxdb --all-targets --
-D warnings` passes.
