# "Cannot do yet" counts, gap reports and the gap board (NXDB-67, NXDB-68)

## 1. Overview

An agent that cannot do something in an app (no skill for it, no known route, a replay that left its path) usually
just fails, and the failure is forgotten. This store counts it: per app and per **intent** (one word of a fixed
menu, such as `print` or `rename_file`), how often and why. The owner sees what the body should learn next, and the
embodied network can be told about it: `reports` builds the exact request bodies that a gap board takes
(`POST /v1/embodied/gaps`), a `cannot_do` body per open gap and one `a11y` body from the atlas'
accessibility counts ([embodied-body](embodied-body.md), NXDB-58.W7).

There are two gap boards with the same report bodies and the same answers: the P2P-AI gateway's (ENW-8) and, since
NXDB-68, the one of `nxdb serve --embodied` for a group of machines that runs its own server. A board shows what at
least k machines (5 by default) could not do in an app version, or how accessible they found it, so that others know
what to explore next.

These are rows NXDB-67 and NXDB-68 of the plan (section 2.17), the body side of NXDB-58.W8 and of the network's ENW-8
and ENW-29 (gap bounties: "which pack closes this gap" needs gaps and skills that name the same intent words).
**The body sends nothing.** It counts and prints; posting a report stays the node helper's job and the person's choice.

## 2. How it works

Code: `crates/nxdb/src/body_gaps.rs` (counts and reports, on the body's store faculty, NXDB-58.0c) and
`crates/nxdb/src/serve_gaps.rs` (the board). One record kind in the body:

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
  N -- the same, signed by this machine --> SV[nxdb serve --embodied gap board]
  GW --> V[rows from k machines on]
  SV --> V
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
  * `{"kind":"a11y","app":..,"app_version":..,"controls":..,"unlabeled":..}` summed over the app's screens that have
    controls (`Atlas::a11y_measured`), with `"unreachable":..` as a sixth field only when it was measured. Many tree
    sources write `focusable` only where it is true (Chrome does), so silence about a control may mean "out of reach".
    The app's tree source tells when it said "not reachable" at least once, or left no control of the app unanswered.
    Then the sums cover the screens in which every control has an answer; a screen with only some answers is left out
    whole. Otherwise the field is missing, which says "not measured"; it is never sent as 0.
  * Screens are taken in state-id order (ids are digests, so no screen is favoured) while the sum of controls stays
    within the boards' cap of 100,000; `a11y_screens` and `a11y_screens_over_cap` say how many were counted and left
    out. Without a screen that has controls there is no `a11y` body, and `a11y_skipped` says `no_counted_screens`.
  * With `--key-dir DIR` the answer also holds `signed`: every report signed with this machine's key, ready to post to
    `nxdb serve`.
* **Forget** (`forget`, CLI `body gap forget`): removes a row (solved, or noise). Person's command only; there is no
  MCP tool for it.

The report bodies match P2P-AI `embodied_gaps.go` exactly: four keys for `cannot_do`, five or six for `a11y`, the app
pattern `[A-Za-z0-9._:-]{1,64}`, the version pattern `[A-Za-z0-9][A-Za-z0-9._+-]{0,39}`, `controls` 1..100,000 and
both parts within it.

### The gap board of `nxdb serve --embodied` (NXDB-68)

The gateway knows its callers by an API key of their own. A server here gives one token to many machines, so a report
is **signed by the machine** (Ed25519), as a replay vote and an advert are:

`{"report":"<the exact JSON text of the body>","node_key":"<64 hex>","signed_at":<Unix ms>,"sig":"<128 hex>"}`, signed over
`NXDB-GAP-REPORT-V1\n<node_key>\n<signed_at>\n<report>`.

| Route | Token | Answer |
|---|---|---|
| `POST /v1/embodied/gaps` | any | `{"recorded":true,"reporters_needed":k}`. Says what a row needs, never how many it has |
| `GET /v1/embodied/gaps?kind=&app=` | any | `{"object":"list","data":[...],"min_reporters":k}`: rows that at least k machines reported, most reported first, at most 200. `kind` is `cannot_do` or `a11y` |

A `cannot_do` row holds `kind, app, app_version, reporters, intent`. An `a11y` row holds `kind, app, app_version,
reporters, median_controls, median_unlabeled_share` and, only when k machines measured it, `reach_reporters` and
`median_unreachable_share`. One entry counts per machine and row: a newer report replaces the older one. An entry counts
for 90 days. k is the server's `--warn-k` (5 unless set, at least 3).

| Refusal | Status | Meaning |
|---|---:|---|
| `bad_gap` | 400 | not a report this board takes, a signature that does not fit, or `signed_at` more than 30 days back or 5 minutes ahead |
| `bad_filter` | 400 | an unknown `kind`, or an `app` that is no app id |
| `revoked` | 403 | the machine's key is on the mirrored revocation list |
| `stale_report` | 409 | this machine already reported on this row at that time or later |
| `daily_limit`, `gap report budget exceeded` | 429 | 200 reports per machine and day; the token's hourly budget |

The board is a body of its own under `<store>/embodied/gaps`; its rows are records of the kind `gapboard`.

### Which pack closed a gap (NXDB-104, 2026-12-26)

An asked row is only half the story: the other half is whether a published pack now answers it. A node that replayed
a pack's skill for one asked intent reports whether it worked, and a gap counts as **closed** once at least k distinct
keys say it worked on that app version and the keys that say it failed do not outnumber them. The rules are the
gateway's (`embodied_gap_board.go`, ENW-29); as everywhere on this server, a report is signed by the node's own key,
because one server token is held by many machines.

| Route | Token | Answer |
|---|---|---|
| `POST /v1/packs/{id}/replays` | any | The tally of the pair named: `{"pack","publisher","ok_reporters","fail_reporters","closed_since"}` |
| `GET /v1/packs/{id}/replays` | any | The pairs of that pack that have reports, with counts only |
| `GET /v1/embodied/gaps/board?app=&intent=&status=` | any | `{"object":"list","data":[...],"min_reporters":k}`: the asked `cannot_do` rows with their answers |

A report body is `{"pack","app","app_version","intent","ok","fail","signed_at","voter","signature"}`, signed over
`nxdb-intent-replay-v1\n<pack>\n<app>\n<app_version>\n<intent>\n<ok>\n<fail>\n<signed_at>`. A board row holds
`app, app_version, intent, reporters, status` (`open` or `closed`) and at most five `answers`, the pack that closed it
first in front. k is `--warn-k` here too, also in the answers of `/replays`. `closed_since` is the moment the k-th key called it working: repeating a report does not move it, and
changing the answer resets it.

Why a report must name the intent: a pack holds many skills, and its overall replay score (`/votes`) says nothing
about one of them. In the gateway's simulation, closing gaps on overall votes closed 13 to 23 of 100 gaps with a
skill that does not work; closing them on reports that name the intent closed none.

A pack can only be reported on for a pair its **publisher signed**: the intent tag sits inside the skill, inside the
signed segment, and the skill's app must be one the head lists (`body_pack::skill_pairs`, kept in the pack summary as
`pairs`). Summaries written before this date have no `pairs` field and answer no gap until the pack is published
again, which rewrites the summary.

| Refusal | Status | Meaning |
|---|---:|---|
| `bad_report` | 400 | not a report this board takes, a signature that does not fit, a word off the intent menu, or a time more than 30 days back or 5 minutes ahead |
| `no_such_pair` | 409 | the pack carries no signed skill for that app and intent |
| `own_pack` | 403 | the pack's publisher key cannot close its own gap |
| `stale_report` | 409 | this machine already reported on that pair at that time or later |
| `limit_reached` | 409 | 32 entries per machine and pack, 4,096 per pack, 200,000 in all |

## 3. How it is secure

Threat model: the agent (a model) and the screens it reads are untrusted, so every argument of a note is
attacker-influenced; a report is text that leaves the machine if the person sends it, so it must not carry what a
screen showed; the stored rows could be forged by someone with write access to the body folder.

| Threat | Control | Standard |
|---|---|---|
| Free text or a hostile string stored as a gap and later published | App by the atlas' allow-list, intent from the fixed 14-word menu, reason from four words, version by the gateway's pattern; fixed error codes; a refused note writes no record | CWE-20, OWASP LLM01 |
| A gap that names a dangerous act | The menu has no pay, send, publish, delete or credential word, so no such gap can be stated | CWE-20 |
| Screen text leaving in a report | A row holds an app id, a menu word, four counts and two times; a report holds ids, menu words and numbers. No screen name, control name, typed value or task text is read or written | CWE-359, CWE-200 |
| Numbers that are false as published | `unreachable` is left out unless the app's tree source tells it, and then sums only fully answered screens; a closed gap is withheld; counts saturate instead of wrapping | CWE-682, CWE-190 |
| A machine that reports in another machine's name | The board of `nxdb serve` takes only reports signed with the machine's own key; the signature covers the key, the time and the exact text | CWE-347, CWE-290 |
| A report sent twice, or an old one sent again | One entry per machine and row, only a newer `signed_at` replaces it, 30 days back to 5 minutes ahead | CWE-294 |
| One hostile machine that moves a row | Medians, not means; k distinct machines before a row shows. A holder of a token can still make many keys: rows are advice about where to look, never a permission | CWE-345 |
| Learning who reported what | Keys are never listed; the reachability median has fewer reporters than its row, so it needs k of its own | CWE-359 |
| A board flooded with reports | Report text 2 KiB, 200 reports per machine and day, an hourly budget per token, 20,000 entries (the oldest goes first), 200 rows in an answer | CWE-400, CWE-770 |
| Old reports kept for ever | An entry stops counting after 90 days and is then removed from the disk with the journal that held it, at the next start or the first report of a new day | CWE-359 |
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

# Send them to your own server (`nxdb serve ~/store --embodied`): sign with this machine's key, then post each one.
nxdb body gap reports ~/agent-body --app editor --app-version 17.4.1 --min-count 3 --key-dir ~/keys > gaps.json
jq -c '.signed[]' gaps.json | while IFS= read -r report; do
  curl -s -H "Authorization: Bearer $NXDB_SERVE_READER_TOKEN" --data-raw "$report" http://127.0.0.1:8787/v1/embodied/gaps
done
curl -s -H "Authorization: Bearer $NXDB_SERVE_READER_TOKEN" 'http://127.0.0.1:8787/v1/embodied/gaps?app=editor'
```

Over MCP (`nxdb mcp --body DIR --stores gaps [--allow-write]`): `gap_list {app?}` and
`gap_reports {app, app_version, min_count?}` (read), `gap_note {app, intent, reason}` (write). From Rust:

```rust
use nxdb::{body::Body, body_gaps};
let mut b = Body::open_rw(&body_dir)?;
let row = body_gaps::note(&mut b, "editor", "print", "no_skill")?;   // row.count, row.open, row.have_skill
let out = body_gaps::reports(&b, "editor", "17.4.1", 3)?;            // out.reports: Vec<serde_json::Value>
client.report_gap(&machine_key, &out.reports[0])?;                   // NxdbClient: signs and posts one
let rows = client.gaps(Some("cannot_do"), Some("editor"))?;          // the board, from k machines on
```

A gap closes by itself when a skill tagged with its intent is compiled
(`nxdb body skill compile ... --intent print`) or imported in a pack ([body-skills](body-skills.md),
[body-pack](body-pack.md)).

## 5. Dependencies

serde, serde_json and ring (Ed25519), already pinned in `crates/nxdb/Cargo.toml`. No new dependency (2026-12-26; pins and
audit status in [SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* **The agent has to say so.** The body does not note a gap by itself when a plan or a skill run fails; the agent or
  the executor calls `gap_note`. Notes from a model can be wrong; `min_count` on the reports keeps one stray note
  off the board.
* **One count per gap, not per app version.** A row does not know which app version failed; the version label is
  given when the reports are built. After an app update, forget rows that no longer apply.
* **Closed means "a skill arrived", not "it worked".** A gap closes when a tagged skill is added and opens again
  on the next note. Between those two moments the body has no proof the skill works here.
* **Reachability is often not measured.** A tree source that never says which controls the keyboard cannot reach gives a
  report with labels only. The board then has no reachability share for the app until k machines measured it.
* **A signed report can still be wrong.** The signature says which key reported, not that the report is true, and the
  board cannot tell two machines from one machine with two keys.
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
| report without `unreachable` | the tree source never said which controls the keyboard cannot reach | Nothing to fix; use a tree source that reports `focusable` for every control to measure it |
| `bad_gap` from `nxdb serve` for a report the gateway takes | the report was posted unsigned | Print it with `--key-dir` and post what is under `signed` |
| `a11y_skipped: no_counted_screens` | the atlas has no tree screen of the app with counts | Observe the app's screens (`nxdb body observe ... --tree`) |

## 8. Test evidence

`cargo test --locked -p nxdb --tests --examples` (the CI command). For this feature:

* `tests/body_gaps.rs` 4 / 4: counts in the journal across a reopen and a fold, open and closed by skill time, the shapes
  of the bodies, only measured numbers, silence about reachability is not sent as 0, forged rows and the row cap.
* `serve_gaps::tests` 6 / 6: k machines and one entry each, no report for another machine or twice, the daily limit and a
  full board, retention on disk, a damaged entry stops the board, medians rounded as in the gateway.
* `tests/embodied_network.rs`: `the_gap_board_names_the_pack_that_closed_a_gap` over real sockets: the pairs kept at
  publish, a row open below k and closed at k with the pack and the moment named, the publisher refused (`own_pack`),
  a pair the pack has no skill for refused (`no_such_pair`), one key one voice however often it reports, three
  failing reports reopening the gap, a report about another app version counting for that version only, and both
  filters refused for a word off the menu.
* `tests/embodied_network.rs`: `gap_vector_with_the_p2p_ai_gateway` (the shared file `tests/data/embodied-gaps-vector.json`,
  which the Go gateway's test `TestNXDBGapsVector` in P2P-AI reads too) and `gaps_over_the_network` (server and client).
* `tests/mcp_body_stores.rs` `gap_tools_count_and_report_and_keep_the_gates` (MCP gates, schema refusals, the CLI) and
  `tests/fuzz_network_records.rs` (random and damaged signed reports).
