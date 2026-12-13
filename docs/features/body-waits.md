# Learned settle waits on the body (NXDB-58.30)

## 1. Overview

After a click or a key press, a desktop agent has to wait for the screen to settle before it reads the next state.
A fixed sleep is either too short on slow screens (the agent reads a half-drawn window: a flaky step) or too long on
fast ones (wasted time). Learned waits keep the last 64 measured settle times of every (app, atlas edge) and
recommend p95 + 15 ms for the next time. They are EMB-30 of nexus-embodb carried into NXDB (owner ask 2026-12-13
09:32Z, plan section 2.16), with the same rules, limits, tool names and answers:

* **Observe.** `wait_observe(app, edge_key, settle_ms)`: one measured settle time, clamped to 1..10,000 ms; the
  oldest past 64 per edge goes.
* **Recommend.** `wait_recommend(app, edge_key)`: p50 = sorted[(n-1)/2], p95 = sorted[(n-1)*95/100], wait = p95 + 15
  clamped to 40..10,000 ms; with no samples 250 ms.

What NXDB changes:

* Every sample is one record of the body's hash-chained journal ([embodied-body.md](embodied-body.md)): it verifies
  with the rest of the body and can be read as of any moment (`recommend --at`: "what wait was used then?").
* After a reopen a recommendation reads only the block that holds its edge and the waiting records for that edge:
  1.7-2.4 us on an open store against embodb's 20-25 us, and the reopen to the first answer about half embodb's
  ([research](../research/nxdb58-waits.md)).
* At most 100,000 edges per body (embodb has no cap); past it a new edge is refused with `too_many_waits`.

## 2. How it works

```mermaid
flowchart LR
  A[agent / MCP client] -->|wait_recommend app edge| K{faculty decoded?}
  K -->|no| B["read the edge's block (waits/kb)<br/>+ waiting tail records for that edge"]
  K -->|yes| F[faculty in memory]
  B --> R["p95 + 15 ms, 40..10,000<br/>(250 with no samples)"]
  F --> R
  A -->|act, then measure settle time| O[wait_observe app edge ms]
  O -->|check app, edge, ms, cap| J[body journal record]
  J -->|fold| C["checkpoint waits/kb<br/>key app\\nedge -> last 64 ms"]
```

* State: a map `"<app>\n<edge>" -> [ms; <= 64]`, oldest first (a newline is refused in both names, so the key is
  unambiguous).
* Checkpoint segment `waits/kb` (format `nxdb-embodied-v7`): keyed blocks (KB2; since v9 paged, KB4, NXDB-58.11b) of that map. Layout and checks:
  [files/nxdb-embodied.md](../files/nxdb-embodied.md).
* Journal operation: `{"k":"wait_observe","app":...,"edge":...,"ms":...}`. A keyed read skips a waiting record that
  names another edge by reading its leading text (exact: serde refuses a second `app`, `edge` or `k`); any record in
  another form (fields reordered, escapes) is parsed.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Hostile app names or edge keys (from a model or a screen) | 1..128 / 1..256 bytes, no control characters (a newline would break the key); over MCP the app must also match `^[A-Za-z0-9._:-]{1,64}$`; checked before anything is written and again on every checkpoint read | CWE-20 |
| Out-of-range times | Clamped to 1..10,000 ms on write (as embodb); MCP schema refuses outside 1..10,000; a checkpoint or tail sample outside the range is refused as damage | CWE-20, CWE-1284 |
| Memory or disk exhaustion | <= 64 samples per edge, <= 100,000 edges, one journal record <= 32 KiB, the journal tail a faculty holds undecoded <= 1 MiB | CWE-400, CWE-770 |
| Forged or edited samples, forged checkpoint | Hash-chained journal (every tail record chain- and SHA-256-checked at open); each block SHA-256-checked against an index that is itself checked against a manifest attribute covered by the partition root; `verify` replays every record | NIST SI-7, AU-10, CWE-345 |
| A model rewriting the agent's timings | Over MCP `wait_observe` exists only with `--allow-write`; a read-only server offers `wait_recommend` | NIST AC-6, OWASP LLM06 |
| Leaking internals in errors | Allow-listed codes only (`bad_app`, `bad_edge`, `bad_settle_ms`, `too_many_waits`) | CWE-209 |

A recommended wait is advice: the executor still confirms the screen state before it acts, so a wrong wait costs time
or a retry, never an unchecked action.

## 4. How to use it

```sh
nxdb body wait observe ~/agent-body mail "click:button:Send" 230     # prints the new recommendation
nxdb body wait recommend ~/agent-body mail "click:button:Send"       # {app, edge_key, wait_ms, p50_ms, p95_ms, sample_count}
nxdb body wait recommend ~/agent-body mail "click:button:Send" --at 2026-12-01T00:00:00Z   # as it was then
```

MCP (`nxdb mcp --body ~/agent-body [--allow-write]`), same as embodb: `wait_recommend {app, edge_key}` -> the
recommendation, `wait_observe {app, edge_key, settle_ms}` (write) -> `{recorded: true}`. From Rust:
`Body::{wait_observe, wait_recommend, waits}`; `body.status().wait_edges` counts the edges with samples.

## 5. Dependencies

No new dependency: `serde` / `serde_json` as pinned in `crates/nxdb/Cargo.toml` (OSV check 2026-12-12, clean).

## 6. Limitations and known risks

* With few samples p95 is close to the largest seen, so new or rarely used edges are still flaky about 13 % of the
  time at 20 samples per edge (same as embodb; row NXDB-58.30b studies a better small-sample estimate).
* The body keeps every sample in its journal until `nxdb body trim` (history costs about 220 bytes per sample; 4.5 MB
  for 20,000 samples against embodb's 1.55 MB without history, 0.3 MB after a trim).
* A writer folds every 16 KiB of journal; each fold rewrites the checkpoint, so the slowest observes (p99 1.3 ms at
  1,000 edges) are about level with embodb's (row NXDB-58.5d).
* Reopening while a writer has nearly a fold's worth of unfolded records (74) was level with embodb (71-84 us against
  67-81); since NXDB-58.11b (paged keyed blocks, a cheaper open) it is 66-80 us against embodb's 80-96 (one run of 3
  seeds), and 26-28 us after a fold.

## 7. Troubleshooting

| Code | Cause | Fix |
|---|---|---|
| `bad_app` | empty, longer than 128 bytes or a control character (MCP: outside `A-Z a-z 0-9 . _ : -`, 64) | Use the app name the atlas uses |
| `bad_edge` | empty, longer than 256 bytes or a control character | Use the edge key (for example `click:button:Send`) |
| `bad_settle_ms` | a time outside 1..10,000 reached the faculty (the CLI and MCP refuse it first) | Measure in ms |
| `too_many_waits` | 100,000 edges already (far past one desktop's atlas) | Look for a caller inventing edge keys (each should name an atlas edge); the cap is `body_waits::MAX_EDGES` |
| `read_only` | the body was opened read-only (or the MCP server lacks `--allow-write`) | Write through a writer |

## 8. Test evidence

* `cargo test -p nxdb` (2026-12-13): `body_waits::tests` (embodb's percentiles, checks and caps, hostile checkpoint
  entries), `body::tests::learned_waits_answer_as_embodb_on_the_body` (embodb's `tests/part2.rs` EMB-30 assertions on
  a body, clamps, refusals before a record, the 64-sample window, history, verify),
  `body::tests::keyed_wait_reads_equal_the_decoded_faculty`, `body::tests::every_operation_tag_names_its_faculty`,
  `tests/body_waits.rs` (embodb's MCP waits flow and answers, read-only server, CLI), `tests/mcp_body.rs` (33 tools).
* Bench M against nexus-embodb, 3 seeds at two sizes: every recommendation equal, flaky steps 29-35/400 learned vs
  190-211 fixed 150 ms: [research/nxdb58-waits.md](../research/nxdb58-waits.md),
  [data](../research/data/nxdb58/waits-58.30.json).
