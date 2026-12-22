# Done criteria on the body (NXDB-58.32)

## 1. Overview

An agent that says "done" is not proof that the work is done. Done criteria give each task type a list of proof
rules, and a task of that type is finished as done only when a proof meets every rule. They are EMB-32 of
nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16), with the same rules, labels, limits,
report and MCP tool (`done_check`):

| Rule (`kind`) | Met when the proof has | Label |
|---|---|---|
| `file_hash_present` (`expected_sha256` optional) | `file_sha256`: 64 hex digits, equal to the expected hash (any case) when one is given | `file_hash` |
| `command_exit_zero` | `exit_code`: the integer 0 | `command_exit_zero` |
| `setting_readback` (`key`, `expected_value` optional) | `readback_key` equal to `key`, and `readback_value` equal to the expected value when one is given | `setting_readback:<key>` |
| `receipt_present` | `receipt_seq`: an integer above 0 | `receipt_present` |
| `witnessed` (`keys`, `min`; NXDB only, NXDB-58.W5) | the body holds `min` (1..3) verdicts `confirmed` by pinned keys (1..16) on the task's last receipt and none `rejected`; read from the body, never from the proof ([page](embodied-network.md)) | `witnessed` |
| `custom_bool` (`field`) | `checks.<field>`: `true` | `custom:<field>` |

A missing or wrongly typed field fails its rule. A report lists the rules met (`satisfied`) and not met (`missing`)
in rule order; `passed` when none is missing.

What NXDB changes:

* **A task can carry its type.** `task_add ... done_type`. Such a task is then finished as done only by a checked
  finish with a passing proof. The plain finish with `ok` is refused (`proof_required`) when written and again on
  every replay, so a forged journal line cannot close it either. In embodb the check exists only in the Rust call
  `finish_checked`, and its MCP `task_finish` takes no proof, so a model can close any task as done with no proof.
  On bench N, NXDB refused all 1,000 such claims; embodb took all 1,000.
* **The proof is kept.** The proof fields the rules read are stored in the hash-chained journal record of the finish
  (nothing else: a log or a screenshot path in the proof is dropped), so "what proof closed task 7?" has an answer
  that verifies. embodb keeps only the note `verified ...`.
* **Stricter specs.** An expected hash must be 64 hex digits and an expected value printable and at most 1 KiB, and a
  spec with unknown fields is refused (embodb stores rules that can never be met).
* **Faster.** `done_check` 3.5-3.9 us against embodb's 24 us. A checked finish takes 109-113 us against 1,192-1,233
  us, and both write durably. A check after a reopen reads only the one keyed block that holds its type
  ([research](../research/nxdb58-done.md)).

## 2. How it works

```mermaid
flowchart LR
  O[operator] -->|nxdb body done register spec.json| R[done_register record]
  A[agent / MCP client] -->|task_add done_type| T[typed task]
  A -->|task_start| L[lease token]
  A -->|task_finish ok + proof| C{every rule of the type met?}
  C -->|no| U[criteria_unmet: still running, nothing written]
  C -->|yes| F["task_finish_checked record<br/>(satisfied labels + evidence:<br/>only the fields the rules read)"]
  A -->|task_finish ok, no proof| P[proof_required]
  R & F -->|fold| K["checkpoint done/kb<br/>key task type -> spec"]
```

* State: a map `task type -> spec` (`{task_type, rules}`), at most 1,000 types, 1..32 rules each.
* Checkpoint segment `done/kb` (format `nxdb-embodied-v8`; since v9 paged keyed blocks, KB4, NXDB-58.11b): keyed blocks of that map. Layout and checks:
  [files/nxdb-embodied.md](../files/nxdb-embodied.md).
* Journal operations: `done_register {spec}` (operator) and `task_finish_checked {id, lease, task_type, satisfied,
  evidence, result}` (ledger); `task_add` gains an optional `done_type`. A checked finish is checked as a plain finish
  with `ok` (running, lease matches) plus its own record checks. The task's result is written by the body
  (`verified <labels>`), never taken from the caller.
* A check after a reopen reads the block that holds its type and that type's waiting `done_register` records (a
  record naming another type is skipped by its exact leading text; any other form is parsed).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A model or agent claiming "done" without doing the work | A typed task is finished as done only with a passing proof: the plain finish with `ok` is refused at write and on replay (`proof_required`); a proof for another type is refused (`task_type_mismatch`) | OWASP LLM06 (excessive agency), NIST SI-10 |
| A model loosening the rules of its own tasks | No MCP tool registers or changes rules; `done register` is a CLI (operator) command; `task_add` can only name a registered type | NIST AC-6, OWASP LLM06 |
| Hostile specs, types or proofs | Types allow-listed (1..64 of `A-Z a-z 0-9 . _ : -`); 1..32 rules; keys 1..128, fields 1..64, values 1..1024 printable bytes; hashes 64 hex; unknown fields refused; a proof is data: only fixed keys are read, never run, opened or fetched | CWE-20, CWE-94, CWE-918 |
| Memory or disk exhaustion | <= 1,000 types; spec and proof files <= 1 MiB (checked before reading); kept evidence <= 16 KiB (`bad_proof`); one journal record <= 32 KiB | CWE-400, CWE-770 |
| Forged rules, finishes or checkpoint | Hash-chained journal (every tail record chain- and SHA-256-checked at open); block hashes (KB4: in index pages, each page's hash in a top index; KB2 in one index) with the top index checked against the manifest; every stored spec re-checked; `verify` replays every record | NIST SI-7, AU-10, CWE-345 |
| Leaking internals in errors | Allow-listed codes only (below) | CWE-209 |

Accepted risk: a proof says what the agent reports, for example `exit_code: 0`. The rules check its shape and values;
they cannot check that the command really ran. Where that matters, the proof should come from the executor (a
receipt number, a hash the executor computed), not from the model's own words. The kept evidence is clear text in
the owner-only journal: keep secrets out of proofs (a setting value read back is kept when a rule reads it).

## 4. How to use it

```sh
spec=$(mktemp) && echo '{"task_type":"patch-file","rules":[{"kind":"command_exit_zero"},
  {"kind":"file_hash_present","expected_sha256":null}]}' > "$spec"
nxdb body done register ~/agent-body "$spec"           # operator: the rules of a type
nxdb body done list ~/agent-body
nxdb body task add ~/agent-body "Update config" --done-type patch-file
nxdb body task start ~/agent-body 1                     # prints {task, token, until_ms}
proof=$(mktemp) && echo '{"exit_code":0,"file_sha256":"<64 hex>"}' > "$proof"
nxdb body done check ~/agent-body patch-file "$proof"  # {task_type, passed, satisfied, missing}
nxdb body task finish ~/agent-body 1 --token "$TOKEN" --ok --proof "$proof"   # {task, check}
```

MCP (`nxdb mcp --body ~/agent-body [--allow-write]`): `done_check {task_type, proof}` (read, embodb's tool) answers
the report. With `--allow-write`, `task_add {..., done_type}` and `task_finish {id, token, ok: true, proof,
task_type?}` answer `{task, check, next}`. An untyped task can still be finished with a proof by naming `task_type`.
From Rust: `Body::{done_register, done_check, done, task_add_typed, task_finish_checked}`; `body.status().done_types`
counts the registered types.

## 5. Dependencies

No new dependency: `serde` / `serde_json` as pinned in `crates/nxdb/Cargo.toml` (OSV check 2026-12-12, clean).

## 6. Limitations and known risks

* A proof is only as good as its source (accepted risk above).
* Rules replaced later do not change history: a task added under the old rules is checked against the rules in force
  when it finishes; replay does not re-check registration (a type registered once stays valid on replay).
* A body keeps every record until `nxdb body trim`: after 3,000 steps the body folder was 3.6 MB against embodb's
  1.9 MB (row NXDB-58.0b).
* The slowest checked finishes (p99 about 2.9 ms) are level with embodb's: they are the writer's fold (row
  NXDB-58.5d). Since NXDB-58.11b a reopen to the first check is 27-30 us after a fold and 42-47 us with the writer open,
  against embodb's 52-68 us.

## 7. Troubleshooting

| Code | Cause | Fix |
|---|---|---|
| `criteria_unmet` | the proof misses a rule; the step stays running | `done_check` lists the `missing` labels; bring those fields |
| `proof_required` | a typed task finished with `ok` and no proof | Finish with `--proof` (MCP `proof`); `--fail` (`ok: false`) still retries without one |
| `task_type_mismatch` | `--task-type` names another type than the task's own | Leave it out (the task's type is used) |
| `bad_task_type` | a type outside the allow-list, or an untyped task finished with a proof but no type | Name the type (`--task-type`) |
| `unknown_task_type` | the type has no rules | Register them (`nxdb body done register`) |
| `bad_criteria` | a spec with no or more than 32 rules, a bad hash, value, key or field, or unknown fields | Fix the spec file |
| `too_many_criteria` | 1,000 types already | Reuse types; the cap is `body_done::MAX_TYPES` |
| `bad_proof` | the fields the rules read pass 16 KiB | Keep proofs short: hashes and codes, not logs |
| `read_only` | the body was opened read-only (or the MCP server lacks `--allow-write`) | Write through a writer |

## 8. Test evidence

* `cargo test -p nxdb` (2026-12-13): `body_done::tests` (rules, labels, spec checks, evidence),
  `body::tests::done_criteria_block_an_unmet_proof_as_embodb` (embodb's `tests/part2.rs` EMB-32 assertions on a
  body), `body::tests::a_typed_task_needs_its_proof` (proof_required, mismatch, kept evidence, a forged plain finish
  refused on replay), `body::tests::keyed_done_reads_equal_the_decoded_faculty`,
  `body::tests::every_operation_tag_names_its_faculty`, `tests/body_done.rs` (MCP flow and answers, no tool registers
  rules, read-only server, CLI), `tests/mcp_body.rs` (34 tools).
* Bench N against nexus-embodb, 3 seeds: 5,000 of 5,000 reports equal, 1,000 of 1,000 unproven claims refused:
  [research/nxdb58-done.md](../research/nxdb58-done.md), [data](../research/data/nxdb58/done-58.32.json).
