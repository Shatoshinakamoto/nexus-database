# Effector ladder (NXDB-58.24)

## 1. Overview

An agent can act on an app through a CLI, an API, an MCP tool, the accessibility tree or raw pixels. Cheaper rungs cost far fewer tokens. The ladder records each attempt's outcome, tokens and time per (task family, rung) and recommends the cheapest rung whose smoothed success rate `(succ + 1) / (succ + fail + 1)` reaches a threshold, followed by the escalation order. NXDB adds `families` (list the recorded task families).

It is EMB-24 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same operations,
checks, limits, error codes and answers as `nexus-embodb/src/effector.rs`. What NXDB changes: the state is records
of the body's store faculty ([embodied-body](embodied-body.md), NXDB-58.0c) instead of rows of a separate SQLite
file, so every change is one record of the body's hash-chained journal, checked by `nxdb body verify`, and readable
as of any past moment (`Body::history_at`).

## 2. How it works

Code: `crates/nxdb/src/body_effector.rs`. Records (kind, key -> value):

* `effector` `{family}/{rung}` -> counts and totals (rung one of cli, api, mcp, a11y, pixels; the family is everything before the last `/`, so keys never collide)

Every change goes through `Body::stores_change`: the module reads the current records, decides, and returns the sets
it wants; the body checks them and writes them as one journal record under the writer lock (all or none).

```mermaid
flowchart LR
  C[caller / executor] --> M[body_effector.rs]
  M -->|read| R[body records]
  M -->|"sets (one record)"| J[hash-chained journal]
  J --> K[checkpoint records/kb]
```

## 3. How it is secure

* Input validation (CWE-20): rung allow-list (enum), family 1..128 printable bytes.
* Bounds (CWE-190, CWE-400): saturating counters and totals.
* Advisory only (OWASP LLM06): a recommendation grants no permission and runs nothing.

Shared with every store module: kinds and keys are allow-listed and bounded, values are canonical JSON of at most
16 KiB, a change holds at most 128 sets, a body holds at most 500,000 entries (CWE-20, CWE-400, CWE-770); stored
values are decoded fail-closed; errors are short fixed codes (CWE-209); the journal and checkpoint are SHA-256
checked (NIST SI-7).

## 4. How to use it

```rust
use nxdb::{body::Body, body_effector as ef};
let mut b = Body::open_rw(dir)?;
ef::record(&mut b, "rename-file", ef::EffectorTier::Cli, true, 90, 20)?;
let plan = ef::recommend(&b, "rename-file", ef::DEFAULT_MIN_SUCCESS)?;
println!("start at {} then {:?}", plan.start_tier, plan.order);
```

## 5. Dependencies

serde, serde_json: pinned nxdb dependencies. No new dependency was added (checked 2026-12-19; the pins and their OSV status are in
[SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* The threshold is clamped to 0..=1; an untried rung counts as 1.0 (optimistic prior, as embodb).
* Stats never decay; old failures weigh as much as new ones.

## 7. Troubleshooting

* `bad_family` / `bad_tier`: input failed the checks.
* `store`: a stored cell has the wrong shape.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_effector` (2 tests: ladder and escalation incl. threshold clamps, reopen, hostile input and key collisions); embodb's tests for the module are ported as Rust
tests with the same inputs and answers. nexus-database keeps evidence in docs/research (no HistoryTest folder).
