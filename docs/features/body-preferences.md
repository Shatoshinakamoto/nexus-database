# Preference ledger (NXDB-58.22)

## 1. Overview

Every user correction ("no, put invoices in Finance") creates or reinforces a scoped preference `(scope, key) -> value` with its evidence; a contradiction weakens an option; weights decay with a half-life; `explain_at` answers "why did you pick that?" with every option, its decayed score and its evidence; `forget` removes a `(scope, key)` with all of its evidence.

It is EMB-22 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same operations,
checks, limits, error codes and answers as `nexus-embodb/src/preferences.rs`. What NXDB changes: the state is records
of the body's store faculty ([embodied-body](embodied-body.md), NXDB-58.0c) instead of rows of a separate SQLite
file, so every change is one record of the body's hash-chained journal, checked by `nxdb body verify`, and readable
as of any past moment (`Body::history_at`).

## 2. How it works

Code: `crates/nxdb/src/body_preferences.rs`. Records (kind, key -> value):

* `pref` `<scope> <key> <value>` -> id, weights and half-life (as IEEE-754 bit patterns, so they read back bit for bit), updated time
* `pref_ev` `<pref id:020>/<evidence id:020>` -> one evidence item (newest 32 per preference)
* `pref_meta` `ids` -> next ids

Every change goes through `Body::stores_change`: the module reads the current records, decides, and returns the sets
it wants; the body checks them and writes them as one journal record under the writer lock (all or none).

```mermaid
flowchart LR
  C[caller / executor] --> M[body_preferences.rs]
  M -->|read| R[body records]
  M -->|"sets (one record)"| J[hash-chained journal]
  J --> K[checkpoint records/kb]
```

## 3. How it is secure

* Input validation (CWE-20): scope and key `[A-Za-z0-9._:/*-]{1,64}`, value up to 256 and evidence up to 512 printable bytes, half-life finite and 0.01..=3650 days.
* Bounds (CWE-400, CWE-770): 20,000 preferences, 32 evidence items each, weights capped at 10,000.
* Privacy (CWE-200, CWE-359): `forget` deletes options and evidence in one record; `forget_exact` also trims the journal so the text leaves every file (test scans the files).

Shared with every store module: kinds and keys are allow-listed and bounded, values are canonical JSON of at most
16 KiB, a change holds at most 64 sets, a body holds at most 500,000 entries (CWE-20, CWE-400, CWE-770); stored
values are decoded fail-closed; errors are short fixed codes (CWE-209); the journal and checkpoint are SHA-256
checked (NIST SI-7).

## 4. How to use it

```rust
use nxdb::{body::Body, body_preferences as pf};
let mut b = Body::open_rw(dir)?;
pf::learn(&mut b, "billing", "folder", "Finance", "user moved invoice PDF", Some(30.0))?;
if let Some(p) = pf::preferred(&b, "billing", "folder")? { println!("{} ({:.2})", p.value, p.decayed_score); }
pf::forget_exact(&mut b, "billing", "folder")?;
```

## 5. Dependencies

serde, serde_json: pinned nxdb dependencies. No new dependency was added (checked 2026-12-19; the pins and their OSV status are in
[SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* `forget_exact` trims the whole body's journal history (every faculty), not only the preference.
* Scores follow embodb's formula; evidence text is stored as given (it is the person's own words, bounded).

## 7. Troubleshooting

* `bad_scope` / `bad_key`: identifiers may not hold spaces or other characters outside the rule.
* `bad_half_life`: NaN, infinite or out of range.
* `prefs_full`: 20,000 preferences reached.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_preferences` (5 tests: correction wins after decay, forget removes evidence, evidence cap and tie order, hostile input, exact forgetting, weights bit for bit); embodb's tests for the module are ported as Rust
tests with the same inputs and answers. nexus-database keeps evidence in docs/research (no HistoryTest folder).
