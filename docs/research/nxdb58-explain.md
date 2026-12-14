# NXDB-58.34: explain a task on the body, against nexus-embodb (2026-12-13)

Row NXDB-58.34 (plan section 2.16) carries embodb's EMB-34 `explain_task` (`crates/nexus-embodb/src/explain.rs` in
nexus-engine) into the NXDB body: "why did you do that?" for one task, in one read-only call. Done when there is a
trace test and a trace at a past moment. Code: `crates/nxdb/src/body_explain.rs` (report types),
`crates/nxdb/src/body.rs` (`Body::{explain_task, explain_task_at, task_events, done_rules}`),
`crates/nxdb/src/mcp_body.rs` (`explain_task`), `crates/nxdb/src/bin/nxdb.rs` (`nxdb body explain`). Feature page:
[features/body-explain.md](../features/body-explain.md). Data (numbers only):
[data/nxdb58/explain-58.34-rerun.json](data/nxdb58/explain-58.34-rerun.json) (after the embodb fix below; first run
[data/nxdb58/explain-58.34.json](data/nxdb58/explain-58.34.json)).

## What the two answer

| Part of the report | embodb | NXDB |
|---|---|---|
| task, parent title, children, summary line | yes | the same (compared below) |
| competence advice for the app | before its fix (nexus-engine, 2026-12-13): **never for a plain app name**, because it assessed the bare app (`mail`), which is not a valid competence domain (a domain needs a `:`), so the lookup failed and the field was empty. Now `app:mail`, as NXDB | assesses `app:mail`, the domain both stores' atlas seeding writes |
| skills of the app | yes | yes |
| preferences, affordances, saga steps, receipts | from their own databases | empty lists (those faculties reach the body in waves 2-4); `not_on_body` names them |
| the task's history: added, dependencies, each start, finish, checked finish, recovery, with sequence and time | no (the ledger keeps only the current row) | `events`, from the hash-chained journal (lease ids left out) |
| the done rules and the proof that closed the task | no | `done` (NXDB-58.32): rules, rule labels met, kept proof fields |
| the same report as of a past moment | no | `at` (CLI `--at`, MCP `at`) |

## Bench O

`scripts/bench/body_vs_embodb --explain 3000 --explain-only --seed S` (S = 59, 60, 61), release builds, the cloud box
(4 cores, shared). The ledger flow of workload E on both stores: 3,000 tasks in groups of 10 (a parent and 9
children), every third child needing the one before, every task started and finished in ready order (every 11th
first try fails and is retried), and an `app:mail` competence outcome every 7th step. That makes 10,127 journal
records on the body. Then 300 `explain_task` calls on random tasks with app `mail` on both. embodb is given its
ledger, competence and an (empty) skill library. Compared: the task (id, parent, title, status, attempts, result),
the parent title, the children, and embodb's summary line (NXDB's summary is embodb's plus `; N journal event(s)`).
A reopen is the median of 7 fresh opens of everything the call needs, plus one explain.

| Check (seeds 59 / 60 / 61) | NXDB | embodb |
|---|---|---|
| reports equal (task, parent title, children, summary) | 300 of 300 each | |
| competence advice given (outcomes exist for `app:mail`) | 300 of 300 | 0 of 300 |
| journal events per report (mean) | 3.47 / 3.58 / 3.58 | none |

| Latency (us) | NXDB | embodb |
|---|---|---|
| explain on an open store, p50 | 8,490 / 7,675 / 7,552 | 24,184 / 19,264 / 19,303 |
| explain on an open store, p99 | 11,293 / 10,315 / 9,649 | 33,370 / 25,194 / 24,432 |
| reopen to the first explain, after a fold | 13,912 / 9,979 / 10,312 | 27,904 / 19,478 / 19,799 |
| reopen, as the writer left it / writer still open | 9,980-13,961 | |
| explain as of the moment halfway through the run | 19,745 / 13,990 / 15,185 | (not possible) |

NXDB answers explain about 2.5-2.8x faster and reopens to the first answer about 2x faster. embodb's cost is its
`ledger.list()`: it loads every task, with its dependency state, to find the children. NXDB reads the children from
its index. NXDB's own cost is the events. They come from one pass over the journal from its base. Every line is
chain- and SHA-256-checked, and only the task records after the task was added are parsed. That pass is about
0.75 us per journal record: 7.5-8.5 ms for 10,127 records. It grows with the journal until `nxdb body trim`. Row
NXDB-58.34b would start the pass near the task's creation instead (study first; only if real bodies need it,
because NXDB already wins here).

**NXDB-58.34b, built 2026-12-14.** A body keeps all history until `trim`, so a long-lived agent's journal keeps
growing and every explain paid for all of it. In a journal of 256 KiB or more the pass now starts at the last record
older than the task, found by bisecting byte offsets on line starts (`Body::anchor_before`). That record is only a
hint: the pass checks every later record's chain and hash from it (a wrong anchor fails the next record), and its
answer is used only if it saw the task's add record and ended on the body's own head (checkpoint-attested). Any
other outcome falls back to the full pass, so the answer and any refusal of damage after the anchor are the same.
A throwaway probe (60,000 records, 3,000 tasks, release build, explain with app competence, p50):

| Task | Full pass (before) | Anchored pass |
|---|---|---|
| Recent (last 5 %) | 25.8 ms | 0.98 ms (26x) |
| Middle (45-55 %) | 26.9 ms | 14.0 ms |
| Old (first 5 %) | 27.8 ms | 26.8 ms |

Bench O (3,000 tasks, 10,127 records, tasks drawn from the whole journal; 3 seeds, same session as the probe):
explain p50 5.4-5.7 ms (was 7.6 ms on 2026-12-13; embodb 16.7-17.1 ms this session, 19.2-19.3 then), 300 / 300
reports equal. The pass must still reach the head, so the gain is for recent tasks, which is what "why did you do
that?" usually asks about. Test: `body::tests::events_start_near_the_task_in_a_long_journal_and_equal_the_full_pass`
(anchored events equal the full pass; a changed byte after the anchor is refused).

## Re-run after the embodb fix (same day)

This bench found the embodb bug above. It was fixed in nexus-embodb (explain asks `app:<app>`; regression test
`emb34_explain_asks_competence_for_the_app_domain` in `crates/nexus-embodb/tests/part2.rs`). The bench had a bug of
its own: it recorded mixed competence outcomes on the body but only successes in embodb. Nothing compared the advice
then, because embodb gave none. Now one outcome goes to both, and the bench also compares the advice (same domain and
advice label, decayed totals within 0.1 %). The same 3 seeds, same tasks and calls:

| Check (seeds 59 / 60 / 61) | NXDB | embodb |
|---|---|---|
| reports equal (task, parent title, children, summary) | 300 of 300 each | |
| competence advice given | 300 of 300 | 300 of 300 |
| competence advice equal | 300 of 300 each | |
| explain on an open store, p50 (us) | 7,566 / 7,605 / 7,588 | 19,221 / 19,316 / 19,279 |
| explain on an open store, p99 (us) | 8,530 / 8,379 / 8,685 | 21,184 / 20,688 / 21,680 |
| reopen to the first explain, after a fold (us) | 11,124 / 9,904 / 10,103 | 19,513 / 20,228 / 20,240 |
| explain as of the halfway moment (us) | 15,803 / 13,860 / 13,858 | (not possible) |

With embodb fixed, the advice is equal on every call, and NXDB still answers 2.5x faster and reopens about 1.9x
faster. The first run's figures (above) stay as they were measured.

## Verdict

Built. Every compared field is equal to embodb's, competence advice included once embodb's bug was fixed. The gain
is accuracy: the task's real history and the proof that closed it (and, until the fix, competence advice that embodb
never gave for a plain app name). Explain is also 2.5-2.8x faster, a
reopen to the first answer about 2x faster, and a past moment can be explained at all.
