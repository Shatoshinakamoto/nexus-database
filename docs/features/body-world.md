# World atlas over devices (NXDB-58.27)

## 1. Overview

The screen atlas (NXDB-58.1) maps app screens. The world atlas does the same for devices: Home Assistant entities, robot poses, phone screens and serial hardware. Each device has states with JSON attributes and directed transitions (action, cost in ms, reversible); `find_route` plans the cheapest action sequence between two states, so an agent acts along a known path instead of probing and polling. embodb's study: 5.0x fewer device actions than blind discovery (4.9x in the EMB-30b re-run).

It is EMB-27 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same operations,
checks, limits, error codes and answers as `nexus-embodb/src/world_atlas.rs`. What NXDB changes: the state is records
of the body's store faculty ([embodied-body](embodied-body.md), NXDB-58.0c) instead of rows of a separate SQLite
file, so every change is one record of the body's hash-chained journal, checked by `nxdb body verify`, and readable
as of any past moment (`Body::history_at`).

## 2. How it works

Code: `crates/nxdb/src/body_world.rs`. Records (kind, key -> value):

* `world_state` `{sha256(device)[..32]}/{state}` -> device, state, domain, attributes (inline when at most 8 KiB, else kept bytes in `saga-files/`), updated time
* `world_edge` `{sha256(device)[..32]}/{sha256(from NUL to NUL action)[..32]}` -> from, to, action, cost, reversible, uses, updated time

`find_route` reads the device's edges with `Records::scan_text` (straight from the stored JSON text, no intermediate value), orders them as SQLite's primary-key index does (from, to, action) and runs the same Dijkstra as embodb, so ties pick the same route.

Every change goes through `Body::stores_change`: the module reads the current records, decides, and returns the sets
it wants; the body checks them and writes them as one journal record under the writer lock (all or none).

```mermaid
flowchart LR
  C[caller / executor] --> M[body_world.rs]
  M -->|read| R[body records]
  M -->|"sets (one record)"| J[hash-chained journal]
  J --> K[checkpoint records/kb]
```

## 3. How it is secure

* Input validation (CWE-20, CWE-400): domain allow-list (`home_assistant`, `robot_pose`, `phone_screen`, `serial_device`); ids 1..128 and actions 1..256 printable bytes; attributes must be valid JSON of at most 16 KiB.
* Arithmetic (CWE-190): costs at least 1 ms, sums saturate.
* No network: adapters act on devices; this module only remembers and plans.
* Integrity (NIST SI-7): kept attribute files are checked against their SHA-256 on read.

Shared with every store module: kinds and keys are allow-listed and bounded, values are canonical JSON of at most
16 KiB, a change holds at most 128 sets, a body holds at most 500,000 entries (CWE-20, CWE-400, CWE-770); stored
values are decoded fail-closed; errors are short fixed codes (CWE-209); the journal and checkpoint are SHA-256
checked (NIST SI-7).

## 4. How to use it

```rust
use nxdb::{body::Body, body_world::{self as world, DeviceDomain}};
let mut b = Body::open_rw(&body_dir)?;
world::upsert_state(&mut b, "light.kitchen", "off", DeviceDomain::HomeAssistant, r#"{\"on\":false}"#)?;
world::upsert_state(&mut b, "light.kitchen", "on", DeviceDomain::HomeAssistant, r#"{\"on\":true}"#)?;
world::record_transition(&mut b, "light.kitchen", "off", "on", "light.turn_on", 300, true)?;
let route = world::find_route(&b, "light.kitchen", "off", "on")?;
```

## 5. Dependencies

serde and serde_json, both pinned already. No new dependency was added (checked 2026-12-19; the pins and their OSV status are in
[SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* Routes stay within one device (as embodb); cross-device plans are composed by the caller.
* Disk: the bench folder was 1.7-1.8 MB against embodb's 0.6-0.75 MB (journal history of every transition update).

## 7. Troubleshooting

* `bad_domain`: use one of the four domain names.
* `too_long` / `bad_json`: attributes must be valid JSON of at most 16 KiB.
* `find_route` returns `None`: no recorded path; record the transitions the adapter observed.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_world` (1 test: states (one with kept attributes), refusals, a two-step route cheaper than a direct one, unreachable and same-state routes, a reopen); embodb's tests for the module are ported as Rust
tests with the same inputs and answers. nexus-database keeps evidence in docs/research (no HistoryTest folder).
