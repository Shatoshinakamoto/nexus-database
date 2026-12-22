# Body schema: hardware profiles and measured accuracy (NXDB-58.29)

## 1. Overview

An agent that clicks and waits on a real machine does better when it knows the machine: display sizes and DPI
scale, input and sensor devices, and how far its clicks really land and how long apps take to answer there. This
store keeps hardware profiles and, per (profile, app), measured click error and latency, maps a point from one
machine to another with a click radius, and adapts a wait.

It is EMB-29 of nexus-embodb carried into NXDB (plan section 2.16): same checks, rules, error codes and answers as
`nexus-embodb/src/body_schema.rs`, with profiles and metrics as records of the body's hash-chained journal
([embodied-body](embodied-body.md)).

## 2. How it works

Code: `crates/nxdb/src/body_schema.rs`. Record kinds:

* `bschema` `<profile>` -> the profile (displays, inputs, sensors, GPU name, `gpu_display_safe`)
* `bschema_m` `<profile>/<app>` -> `{n, err (f64 bits), p95, upd}`: sample count, mean click error, latency p95

`upsert_profile`, `get_profile`; `record_metric(profile, app, click_error_px, latency_ms)` updates the running
numbers in one record; `adapt_point(from, to, app, x, y)` maps a point on one profile's primary display onto
another's, with a click radius from the target's measured error for the app (2 px when unmeasured) times its DPI
scale; `adapt_wait_ms(profile, app, base_ms)` returns the larger of `base_ms` and the measured latency.

## 3. How it is secure

* Input validation (CWE-20): ids `[A-Za-z0-9._:-]{1,64}` (`bad_profile`, `bad_app`); 1..16 displays of
  160..16,384 px, DPI scale 0.5..8; GPU name at most 128 printable bytes; click error 0..500 px (`bad_metric`);
  unknown JSON fields refused.
* GPU safety (owner rule 2026-12-01): `gpu_display_safe` is only recorded; nothing here touches a GPU. Callers must
  not run GPU work on a display GPU that the profile marks unsafe.
* Bounds (CWE-190, CWE-770): adapted points stay on the target display; radius 2..64 px; waits 10..120,000 ms;
  at most 1,000 profiles (`too_many_profiles`) and 100,000 metrics (`too_many_metrics`); a metric for an unknown
  profile is `unknown_profile`.
* Shared store controls as in [body-turn-taking](body-turn-taking.md#3-how-it-is-secure).

## 4. How to use it

```rust
use nxdb::{body::Body, body_schema as bs};
let mut b = Body::open_rw(&body_dir)?;
bs::upsert_profile(&mut b, &profile)?;
bs::record_metric(&mut b, "laptop", "mail", 3.5, 180)?;
let p = bs::adapt_point(&b, "desktop", "laptop", "mail", 1910, 20)?; // p.recommended_radius_px
let wait = bs::adapt_wait_ms(&b, "laptop", "mail", 300)?;
```

Over MCP (`--stores body_schema`): `body_profile` and `body_adapt` (both read; x and y clamped to 0..65,535).

## 5. Dependencies

serde and serde_json, already pinned; no new dependency (2026-12-19).

## 6. Limitations and known risks

* A profile leaves the machine only as coarse classes in an advert the owner signs ([embodied-network.md](embodied-network.md)).
* Disk on the bench (4,000 metrics): 723-732 KB against embodb's 53-57 KB; 168 KB after `Body::trim`.
* Metrics are only as good as the executor's measurement of where a click landed.

## 7. Troubleshooting

* `unknown_profile`: `upsert_profile` first.
* `bad_metric`: click error must be a finite number of 0..500 px.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_schema` and stores bench `--only bschema`, seeds 59-61: every answer equal
([research](../research/nxdb58-wave2a.md)).
