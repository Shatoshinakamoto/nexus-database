# Prospective memory (signed triggers) (NXDB-58.19)

## 1. Overview

"When X happens, create task Y": Ed25519-signed, rate-limited event-condition triggers over events NEXUS observes (`atlas_state`, `sound`, `file`, `task_done`, `time`). Feeding an event re-verifies each candidate trigger's signature and trust, checks its pattern, expiry, fire cap and cooldown, and then adds a pending task to the same body's task ledger. A trigger never acts by itself. The signed text is the same JSON as embodb's, so a trigger signed for one store verifies on the other.

It is EMB-19 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same operations,
checks, limits, error codes and answers as `nexus-embodb/src/prospective.rs`. What NXDB changes: the state is records
of the body's store faculty ([embodied-body](embodied-body.md), NXDB-58.0c) instead of rows of a separate SQLite
file, so every change is one record of the body's hash-chained journal, checked by `nxdb body verify`, and readable
as of any past moment (`Body::history_at`).

## 2. How it works

Code: `crates/nxdb/src/body_prospective.rs`. Records (kind, key -> value):

* `trig` `<event_kind>/<name>` -> the signed envelope and counters (a prefix scan of `<event_kind>/` is embodb's `WHERE event_kind=? ORDER BY name`)
* `trig_name` `<name>` -> `{"k": event_kind}` (lookup by name for revoke and replace)
* `trig_fire` `<event_kind>/<name>` -> `[last_fired_ms, fire_count]` (NXDB-58.19b: a firing journals this small entry instead of rewriting the signed envelope; a trigger written before 58.19b counts from its envelope's counters until it fires; replace and revoke drop the entry). Prospective folder on the stores bench 12.4-14.7 -> 5.7-6.8 MB (embodb 3.2-3.7), same outcomes

Every change goes through `Body::stores_change`: the module reads the current records, decides, and returns the sets
it wants; the body checks them and writes them as one journal record under the writer lock (all or none).

```mermaid
flowchart LR
  C[caller / executor] --> M[body_prospective.rs]
  M -->|read| R[body records]
  M -->|"sets (one record)"| J[hash-chained journal]
  J --> K[checkpoint records/kb]
```

## 3. How it is secure

* Authenticity (NIST SI-7, CWE-345, CWE-347): the signature is verified on register and again on every firing, against the operator's trusted keys; a trigger whose signature or key no longer checks out is skipped.
* Rate limits and expiry (CWE-770, CWE-400): cooldown at least 1 s, optional fire cap and expiry, at most 1,000 triggers.
* Least privilege (OWASP LLM06, NIST AC-6): firing only adds a pending ledger task; no shell, no effector.
* Input validation (CWE-20): allow-listed event kinds, names `[A-Za-z0-9._:-]{1,64}`.

Shared with every store module: kinds and keys are allow-listed and bounded, values are canonical JSON of at most
16 KiB, a change holds at most 128 sets, a body holds at most 500,000 entries (CWE-20, CWE-400, CWE-770); stored
values are decoded fail-closed; errors are short fixed codes (CWE-209); the journal and checkpoint are SHA-256
checked (NIST SI-7).

## 4. How to use it

```rust
use nxdb::{body::Body, body_prospective as pm};
let st = pm::sign_trigger(&key, &spec)?;          // operator signs
let mut b = Body::open_rw(dir)?;
pm::register(&mut b, &st, &[trusted_pk_hex.clone()], None)?;
let out = pm::evaluate_event(&mut b, "file", "inbox/a.pdf", now_ms, &[trusted_pk_hex], None)?;
println!("fired (name, task id): {:?}", out.fired);
```

## 5. Dependencies

ring (Ed25519), serde, serde_json: pinned nxdb dependencies. No new dependency was added (checked 2026-12-19; the pins and their OSV status are in
[SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* Each firing is two journal records (the task, then the counters, embodb's order): a crash between them can at worst fire that trigger once more, never act without a task.
* Trusted keys are passed by the caller on every call; NXDB keeps no key list of its own.
* Patterns are the embodb glob subset; no regular expressions (no ReDoS surface).

## 7. Troubleshooting

* `bad_signature` / `untrusted_publisher`: the trigger was not signed by a trusted key.
* `too_many_triggers`: 1,000 reached.
* `damaged_trig`: a stored trigger has the wrong shape (or its counters are negative). `damaged_trig_fire`: a counters entry is not two integers.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_prospective` (5 tests: signed triggers, rate limits and reopen, patterns, expiry, revoke and replace, trigger cap, counters entry: size, replace reset, envelope counters of older bodies, damaged entry); embodb's tests for the module are ported as Rust
tests with the same inputs and answers. nexus-database keeps evidence in docs/research (no HistoryTest folder).
