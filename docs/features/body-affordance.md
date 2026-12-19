# Affordance manual (NXDB-58.20)

## 1. Overview

Per `(app, control)` the manual keeps observed effects of acting on a control: state changes, files touched, network seen, whether the action could be undone, and settle times. An agent asks `predict_reversible` ("is this safe to click?") and gets an evidence-backed answer with a suggested settle wait, instead of a guess.

It is EMB-20 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same operations,
checks, limits, error codes and answers as `nexus-embodb/src/affordance.rs`. What NXDB changes: the state is records
of the body's store faculty ([embodied-body](embodied-body.md), NXDB-58.0c) instead of rows of a separate SQLite
file, so every change is one record of the body's hash-chained journal, checked by `nxdb body verify`, and readable
as of any past moment (`Body::history_at`).

## 2. How it works

Code: `crates/nxdb/src/body_affordance.rs`. Records (kind, key -> value):

* `afford` `<app> <control>` -> counts, the newest 128 settle samples, last effect, updated time

Every change goes through `Body::stores_change`: the module reads the current records, decides, and returns the sets
it wants; the body checks them and writes them as one journal record under the writer lock (all or none).

```mermaid
flowchart LR
  C[caller / executor] --> M[body_affordance.rs]
  M -->|read| R[body records]
  M -->|"sets (one record)"| J[hash-chained journal]
  J --> K[checkpoint records/kb]
```

## 3. How it is secure

* Input validation (CWE-20): app `[A-Za-z0-9._:-]{1,64}`, control and effect up to 256 printable bytes.
* Bounds (CWE-400, CWE-770, CWE-190): 50,000 controls, 128 samples each, settle clamped to 0..=120,000 ms, saturating counters.
* Privacy (CWE-200, CWE-359): selectors and counts only, never typed text.
* Conservative advice (OWASP LLM06): unknown controls, controls seen fewer than twice and controls that touched the network always need confirmation.

Shared with every store module: kinds and keys are allow-listed and bounded, values are canonical JSON of at most
16 KiB, a change holds at most 64 sets, a body holds at most 500,000 entries (CWE-20, CWE-400, CWE-770); stored
values are decoded fail-closed; errors are short fixed codes (CWE-209); the journal and checkpoint are SHA-256
checked (NIST SI-7).

## 4. How to use it

```rust
use nxdb::{body::Body, body_affordance as af};
let mut b = Body::open_rw(dir)?;
af::observe(&mut b, &af::Observation { app: "mail", control: "btn:Send", state_changed: true, files_touched: 0,
    network_seen: true, reversible: false, settle_ms: 900, effect_summary: Some("mail sent") })?;
let p = af::predict_reversible(&b, "mail", "btn:Send")?; // needs_confirmation = true
```

## 5. Dependencies

serde, serde_json: pinned nxdb dependencies. No new dependency was added (checked 2026-12-19; the pins and their OSV status are in
[SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* Predictions are advice; the executor and the person decide.
* Percentiles use the newest 128 samples (as embodb).

## 7. Troubleshooting

* `bad_app` / `bad_control` / `bad_effect`: input failed the checks.
* `manual_full`: 50,000 controls.
* `damaged_afford`: a stored value has the wrong shape.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_affordance` (2 tests: predictions learn from outcomes and survive reopen; sample bounds, clamps, hostile input, damaged value); embodb's tests for the module are ported as Rust
tests with the same inputs and answers. nexus-database keeps evidence in docs/research (no HistoryTest folder).
