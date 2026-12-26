# Demonstration capture to skill (NXDB-58.26)

## 1. Overview

A person shows the agent once how to do something in an app; with their consent the steps (from screen, action, typed text, to screen) are captured and compiled into a reusable skill (NXDB-58.5). Typed text is never stored as typed: a value found in the fact vault (NXDB-58.17) becomes its `{vault:<field>}` handle, text with several vault values is refused, and other text becomes a `{param:text_k}` parameter whose value goes back to the caller only.

It is EMB-26 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same operations,
checks, limits, error codes and answers as `nexus-embodb/src/demo_capture.rs`. What NXDB changes: the state is records
of the body's store faculty ([embodied-body](embodied-body.md), NXDB-58.0c) instead of rows of a separate SQLite
file, so every change is one record of the body's hash-chained journal, checked by `nxdb body verify`, and readable
as of any past moment (`Body::history_at`).

## 2. How it works

Code: `crates/nxdb/src/body_demo.rs`. Records (kind, key -> value):

* `demo_trace` `<demo id>` -> app, steps JSON (embodb's `steps_json` text, kept with `body_saga::keep`), compiled skill name, created time

`compile_to_skill` makes a skill of exactly the steps that were shown, also when the atlas knows a shorter way, and records each step as a proven transition in the body's screen atlas. Its last argument says what happens to text that was typed on one of these screens at another time and that the demo does not hold ([`Typing`](body-skills.md#2-how-it-works)): `Ask` refuses with `typing_left_out`, `Include` and `Skip` answer the steps left out. Every refusal of the skill comes before anything is recorded, so a compile that is tried again does not count the demo twice. Atlas, skills, vault and demos are one body, so they cannot drift apart across files.

Every change goes through `Body::stores_change`: the module reads the current records, decides, and returns the sets
it wants; the body checks them and writes them as one journal record under the writer lock (all or none).

```mermaid
flowchart LR
  C[caller / executor] --> M[body_demo.rs]
  M -->|read| R[body records]
  M -->|"sets (one record)"| J[hash-chained journal]
  J --> K[checkpoint records/kb]
```

## 3. How it is secure

* Consent gate (NIST AC-3, privacy): `needs_consent` unless the person's UI passes `consented = true`.
* No secret persistence (CWE-312, CWE-359): every typed text is scanned with `Vault::leak_scan`; a literal vault value is never written (one hit becomes the handle, several refuse with `raw_secret_detected`); the whole steps JSON is scanned again before it is written. A test reads every body file to check the value is absent.
* Input validation and caps (CWE-20, CWE-400, CWE-770): ids 1..64 of `[A-Za-z0-9._:-]`, screen states 32 hex, 1..=200 connected steps without self-loops, typed text at most 4,096 printable bytes, at most 5,000 demos.

Shared with every store module: kinds and keys are allow-listed and bounded, values are canonical JSON of at most
16 KiB, a change holds at most 128 sets, a body holds at most 500,000 entries (CWE-20, CWE-400, CWE-770); stored
values are decoded fail-closed; errors are short fixed codes (CWE-209); the journal and checkpoint are SHA-256
checked (NIST SI-7).

## 4. How to use it

```rust
use nxdb::{body::Body, body_demo as demo, body_vault::Vault};
let mut b = Body::open_rw(&body_dir)?;
let (session, args) = demo::record_demo(&mut b, "checkout-1", "shop", person_consented, &steps, Some(&vault))?;
// args: text_0 -> "{vault:card.number}", text_1 -> "blue shoes" (keep these with the caller, not in the body)
let made = demo::compile_to_skill(&mut b, "checkout-1", "checkout", nxdb::body_skills::Typing::Ask)?;
// made.skill, and made.left_out: steps on these screens that the skill does not do
```

## 5. Dependencies

serde and serde_json, both pinned already; crate::body_vault for the leak scan. No new dependency was added (checked 2026-12-19; the pins and their OSV status are in
[SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* The leak scan finds stored vault values only; other secrets typed during a demo (a one-time code) become parameters, whose values the caller must not persist.
* Screens must already be in the body's atlas (observe them while recording) or `compile_to_skill` fails `unknown_state`.

## 7. Troubleshooting

* `needs_consent`: ask the person first.
* `raw_secret_detected`: the typed text held more than one vault value; type them as separate steps.
* `disconnected_steps`: each step must start where the previous one ended.
* `skill_exists`: pick another skill name or forget the old skill.
* `typing_left_out`: text was typed on one of the screens before, and the demo does not hold it. Compile with `Typing::Include` or `Typing::Skip`.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_demo` (1 test: consent, vault value scrubbed to a handle (checked in every body file), parameters, disconnected steps, compile, reopen); embodb's tests for the module are ported as Rust
tests with the same inputs and answers. nexus-database keeps evidence in docs/research (no HistoryTest folder).
