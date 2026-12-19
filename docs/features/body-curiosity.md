# Budgeted curiosity in a sandbox (NXDB-58.31)

## 1. Overview

An agent exploring an app or device learns faster when it goes where it has been least. This store keeps, per sandbox session, a step budget, how often each state was visited and the outgoing (action, next state) edges seen there. `next_step` proposes the edge whose target was visited least (ties: action, then target), while budget lasts. It only works inside a sandbox: a session refuses to start unless the launcher says the agent runs in one. embodb's study: 100 % coverage against 27.7 % for random exploration on the same budget (EMB-30b re-run with a fixed random generator: 100 % against 93.4 %).

It is EMB-31 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same operations,
checks, limits, error codes and answers as `nexus-embodb/src/curiosity.rs`. What NXDB changes: the state is records
of the body's store faculty ([embodied-body](embodied-body.md), NXDB-58.0c) instead of rows of a separate SQLite
file, so every change is one record of the body's hash-chained journal, checked by `nxdb body verify`, and readable
as of any past moment (`Body::history_at`).

## 2. How it works

Code: `crates/nxdb/src/body_curiosity.rs`. Records (kind, key -> value):

* `cur_sess` `<sandbox id>` -> budget, steps spent, sandbox bit, states visited, updated time
* `cur_visit` `{sha256(sandbox)[..32]}/{state}` -> visit count, last time
* `cur_edge` `{sha256(sandbox)[..32]}/{sha256(from)[..32]}/{sha256(action NUL to)[..32]}` -> action, target

One observation (visit, budget, new edges) is ONE journal record. embodb writes them as separate statements, so a bad edge late in the list left a partial observation; NXDB checks every edge first.

Every change goes through `Body::stores_change`: the module reads the current records, decides, and returns the sets
it wants; the body checks them and writes them as one journal record under the writer lock (all or none).

```mermaid
flowchart LR
  C[caller / executor] --> M[body_curiosity.rs]
  M -->|read| R[body records]
  M -->|"sets (one record)"| J[hash-chained journal]
  J --> K[checkpoint records/kb]
```

## 3. How it is secure

* Sandbox gate (OWASP LLM06, NIST AC-3): `sandbox_required` unless `in_sandbox` is true; the flag must come from the sandbox launcher, never from a model.
* Budget (CWE-400): `budget_exhausted` once the steps are spent; budgets clamp to 1..=5,000; at most 120 edges per observation.
* Input validation (CWE-20): ids, states and actions 1..128 printable bytes; all edges checked before anything is written.

Shared with every store module: kinds and keys are allow-listed and bounded, values are canonical JSON of at most
16 KiB, a change holds at most 128 sets, a body holds at most 500,000 entries (CWE-20, CWE-400, CWE-770); stored
values are decoded fail-closed; errors are short fixed codes (CWE-209); the journal and checkpoint are SHA-256
checked (NIST SI-7).

## 4. How to use it

```rust
use nxdb::{body::Body, body_curiosity as cur};
let mut b = Body::open_rw(&body_dir)?;
cur::start_session(&mut b, "vm-7", launcher_says_sandboxed, 500)?;
let stats = cur::record_observation(&mut b, "vm-7", &state, &[("click:Save", "s42"), ("key:Esc", "s0")])?;
if let Some(next) = cur::next_step(&b, "vm-7", &state)? {
    // act next.action inside the sandbox, observe the state it leads to, record it
}
```

## 5. Dependencies

serde and serde_json, both pinned already. No new dependency was added (checked 2026-12-19; the pins and their OSV status are in
[SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* Disk: every observation rewrites the session record and adds long digest keys; the bench folder was 5.2-5.3 MB against embodb's 0.9 MB for 4,500 observations (follow-up: shorter keys, counters folded into fewer records).
* `in_sandbox` is a promise by the caller: run the explorer only from a launcher that really isolates the agent (VM, container, test account).

## 7. Troubleshooting

* `sandbox_required`: start the session from the sandbox launcher with `in_sandbox = true`.
* `budget_exhausted` / `next_step` returns `None`: start the session again with a larger budget (spent steps are kept).
* `not_found`: start the session first.
* `too_many_edges`: send at most 120 outgoing edges per observation.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_curiosity` (1 test: the sandbox gate, frontier order, all-or-nothing observation, the budget, a reopen); embodb's tests for the module are ported as Rust
tests with the same inputs and answers. nexus-database keeps evidence in docs/research (no HistoryTest folder).
