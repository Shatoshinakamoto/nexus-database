# Turn-taking memory for voice (NXDB-58.33)

## 1. Overview

A voice loop that answers after a fixed silence either cuts people off while they think or waits too long after
they finish. This store learns, per speaker, how long a mid-sentence hesitation lasts and how long a finished turn's
pause is, and turns that into the silence to wait before speaking. embodb's study (EMB-33): premature interruptions
50.0 % -> 1.7 % with about half the turn-end wait of a fixed 800 ms timer.

It is EMB-33 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same rule, bounds,
error codes and answers as `nexus-embodb/src/turn_taking.rs`. What NXDB changes: each observed pause is a record of
the body's hash-chained journal ([embodied-body](embodied-body.md), store faculty NXDB-58.0c), verified with the body
and readable as of a past moment, instead of a row of a separate SQLite file.

## 2. How it works

Code: `crates/nxdb/src/body_turn_taking.rs`. One record kind:

* `turn` `<speaker_id>` -> `[mid_ceiling_ms, end_mean_ms, samples, updated_ms]`

`record_pause(speaker, pause_ms, mid_utterance)` updates the speaker's ceiling (mid-sentence pauses) or end mean
(finished turns) by an exponential moving average and writes ONE journal record. `cadence` returns the learned
numbers, `suggest_wait_ms` the silence to wait (the ceiling + 60 ms, 150..900), `classify_pause(speaker, pause_ms)`
the live verdict: `hold_floor` below that threshold, else `yield_turn`. An unknown speaker gets the default ceiling
of 240 ms.

## 3. How it is secure

* Input validation (CWE-20): speaker 1..128 printable bytes without control characters (`bad_speaker`).
* Bounds (CWE-190): pauses clamped to 20..4,000 ms; ceilings 150..750, ends 150..1,500, thresholds 150..900 ms;
  the sample count saturates. Stored values are decoded fail closed (`damaged_turn`).
* Privacy (CWE-359): only numbers and the caller's opaque label are stored, never audio or transcripts.
* Shared store controls: allow-listed kinds and keys, canonical JSON of at most 16 KiB, at most 500,000 entries per
  body (CWE-400, CWE-770), short fixed error codes (CWE-209), SHA-256 checked journal and checkpoint (NIST SI-7).

## 4. How to use it

```rust
use nxdb::{body::Body, body_turn_taking as tt};
let mut b = Body::open_rw(&body_dir)?;
tt::record_pause(&mut b, "caller-1", 420, true)?;          // a hesitation inside a sentence
let d = tt::classify_pause(&b, "caller-1", 380)?;          // d.action == "hold_floor"
let wait = tt::suggest_wait_ms(&b, "caller-1")?;
```

Over MCP (`nxdb mcp --body DIR --stores turn_taking`): `turn_classify` (read) and `turn_record` (write; pause
clamped to 20..4,000 ms).

## 5. Dependencies

serde and serde_json, already pinned. No new dependency (checked 2026-12-19; pins and OSV status in
[SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* Disk: every pause is a journal record. On the bench (10,000 pauses, 50 speakers) the folder was 1.55 MB against
  embodb's 20 KB; `Body::trim` drops the history and leaves 112 KB (mostly the body's fixed files). Follow-up row
  NXDB-58.33b: keep only the newest records per key for high-rate kinds.
* The speaker label is the caller's; two people sharing one label share one cadence.

## 7. Troubleshooting

* `bad_speaker`: send a label of 1..128 printable bytes.
* `damaged_turn`: the stored value does not decode; run `nxdb body verify` and record the speaker again.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_turn_taking` (embodb's tests with the same inputs and answers) and the
stores bench `--only turn`, seeds 59-61: every answer equal ([research](../research/nxdb58-wave2a.md)).
