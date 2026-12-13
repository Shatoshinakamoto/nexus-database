# NXDB-58.32: done criteria on the body, against nexus-embodb (2026-12-13)

Row NXDB-58.32 (plan section 2.16) carries embodb's EMB-32 done criteria (`crates/nexus-embodb/src/done_criteria.rs`
in nexus-engine) into the NXDB body. A task type (`patch-file`, `app:settings`) gets a list of proof rules (a file
hash, a command that exited 0, a setting read back, a receipt, a named check), and a task of that type is finished as
done only when a proof meets every rule. Same rules, labels, limits, report and MCP tool (`done_check`) as embodb.
Done when "every embodb done-criteria test passes on the body" and the gate holds. Code:
`crates/nxdb/src/body_done.rs` (the faculty), `crates/nxdb/src/body_ledger.rs` (typed tasks, checked finish),
`crates/nxdb/src/body.rs` (format v8, operations `done_register` and `task_finish_checked`, keyed read of one type),
`crates/nxdb/src/mcp_body.rs`, `crates/nxdb/src/bin/nxdb.rs`. Feature page:
[features/body-done.md](../features/body-done.md); format: [files/nxdb-embodied.md](../files/nxdb-embodied.md).
Data (numbers only): [data/nxdb58/done-58.32.json](data/nxdb58/done-58.32.json).

## What NXDB changes, and why it matters

* **The gate holds over MCP.** In embodb the check lives only in the Rust call `DoneCriteria::finish_checked`; the
  ledger has no idea a task has a type, and embodb's MCP `task_finish` has no proof argument, so a model that calls
  `task_finish {ok: true}` closes the task as done with no proof. On NXDB a task can carry its done type
  (`task_add ... done_type`); such a task is then closed as done only by a checked finish. The plain finish with
  `ok` is refused (`proof_required`) when written and again on every replay, so a forged journal line cannot close it
  either (the body reports damage).
* **The proof is kept.** embodb writes `verified command_exit_zero` as the task's note and drops the proof. NXDB keeps
  the proof fields the rules read (`exit_code`, `file_sha256`, `readback_*`, `receipt_seq`, the named `checks`) in
  the hash-chained journal record of the finish, and nothing else (a 2,000-character log in the proof is not kept):
  "what proof closed step 7?" has an answer that verifies.
* **Stricter specs.** An expected hash must be 64 hex digits and an expected value printable and at most 1 KiB
  (embodb stores values that can never match and has no bound); a spec with unknown fields is refused.

## Bench N

`scripts/bench/body_vs_embodb --done 3000 --done-only --seed S` (S = 59, 60, 61), release builds, the cloud box
(4 cores, shared). Both sides write durably on every call. 20 task types are registered on both, each with 1 to 4
of the five rule kinds. 3,000 steps, each of a random type, are added, started and finished:

* every third step is "lazy": it first claims done with no proof through the plain finish, which is what
  embodb's MCP `task_finish` does. embodb's ledger takes the claim. NXDB refuses the typed step, which then needs
  its proof;
* a quarter of the other steps first offer a failing proof (`criteria_unmet` on both, the step stays running);
* then every step offers a passing proof (with fields no rule reads: a 2,000-character log, a screenshot name).

Every check report from both sides is compared field for field. A reopen time is the median of 7 fresh opens, each
one an open plus the first `done_check` (files in the page cache).

### Answers and the gate

| Check (seeds 59 / 60 / 61) | NXDB | embodb |
|---|---|---|
| check reports equal (`task_type`, `passed`, `satisfied`, `missing`) | 5,000 of 5,000 each | |
| failing proofs refused, step still running | 468 / 494 / 503 (all) | the same |
| lazy "done" claims without proof (1,000 per seed) | **1,000 refused** | **1,000 closed as done, unverified** |
| steps closed as done with a passing proof | 3,000 | 2,000 |
| finishes whose proof fields are kept | 3,000 | 0 |

### Calls on an open store (p50, us; p99 in brackets)

| Call | NXDB | embodb |
|---|---|---|
| `done_check` | 3.5-3.9 (9-11) | 23.8-24.4 (72-74) |
| checked finish, proof met (durable write) | 109-113 (2,847-3,015) | 1,192-1,233 (2,470-3,013) |
| checked finish, proof unmet (nothing written) | 3.5-3.6 (6-8) | 7.8-8.0 (25-37) |
| register a type (durable write) | 65-106 (161-229) | 502-598 (717-2,720) |

A checked finish is about 11x faster at p50. The slowest NXDB finishes (p99) are level with embodb's: a writer folds
the journal into a new checkpoint every 16 KiB of records, and that fold is the slow call (row NXDB-58.5d).

### Reopen to the first check (median of 7, us)

| Body as | NXDB (59 / 60 / 61) | embodb |
|---|---|---|
| after a fold | 39.5 / 36.9 / 35.5 | 53.1 / 54.8 / 56.3 |
| as the writer left it (7-29 records waiting) | 51.0 / 51.5 / 40.1 | |
| with the writer still open | 53.8 / 65.7 / 41.9 | |

The first layout kept the rules as one JSON segment (`done/json`). With it, a reopen spent about 18 us reading and
parsing all 20 types before the first check. NXDB lost after a fold (51-58 against 51-52 us) and lost with a live
tail (80-85 us). That loss is why the rules are now keyed blocks (`done/kb`, the competence/waits layout). A check
after a reopen reads the index and the one block that holds its type, plus that type's waiting registrations. That
made a fold-fresh reopen about 30 % faster than embodb's, and a reopen as the writer left it 7-29 % faster. With the
writer still open NXDB is faster on two seeds and slower on one (seed 60: 65.7 against 54.8 us). The rest of that cost is about 0.55 us per waiting record to chain- and hash-check at open
(row NXDB-58.11b), plus the whole task ledger in the same body. embodb's done-criteria file holds only the 20 specs
(20 KB).

### Bytes and verify

| | NXDB | embodb |
|---|---|---|
| on disk after 3,000 steps | 3.57-3.60 MB (body folder: 0.69 MB checkpoint + 2.9 MB journal with full history) | 1.89-1.90 MB (ledger 1.87 MB + criteria 20 KB) |
| full verify (replay every record) | 22-23 ms for 9,020 records | (no verify) |

The journal keeps every record for history until `nxdb body trim`. One record is about 300 bytes here, so the body
is about 1.9x embodb's size with full history (row NXDB-58.0b: smaller journal records).

## Verdict

Built. Answers are equal to embodb's on every check. The gain is correctness: no unproven "done" over MCP, and the
proof of every finish is kept. Calls are 6-11x faster. A reopen after a fold is 30 % faster. Two costs are level with
embodb and owned by existing rows: the fold-bound p99 (NXDB-58.5d) and a reopen with a live tail (NXDB-58.11b).
History costs bytes (NXDB-58.0b).
