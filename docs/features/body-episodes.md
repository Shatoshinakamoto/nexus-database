# Visual episodes and sound events (NXDB-58.6, NXDB-58.8)

## 1. Overview

Perception memory for an embodied agent: "have I seen this before, and what happened then?" and "what is that
sound?". Visual keyframes are kept only when a frame is surprising, each with links to what the agent was doing;
sounds are labelled once by a person and recognised later. No pixels and no audio are kept.

It is EMB-6 and EMB-8 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same
hash, fingerprint, rules, bounds, error codes and answers as `nexus-embodb/src/episodes.rs`. What NXDB changes:
keyframes and sounds are records of the body's hash-chained journal ([embodied-body](embodied-body.md), store
faculty NXDB-58.0c), verified with the body and readable as of a past moment; a kept frame, its stream summary and
the id counter are one journal record.

## 2. How it works

Code: `crates/nxdb/src/body_episodes.rs`. Record kinds:

* `ep_kf` `<stream>/<id:016x>` -> `["<dhash>", at_ms, atlas_state, task, note]` (the hash first, so `recall` reads
  it straight from the JSON text and decodes only the hits)
* `ep_st` `<stream>` -> `[last_id, "<last dhash>", kept, oldest_id]`
* `ep_snd` `<label>` -> `[seq, frames, created_ms, "<band masks as little-endian hex>"]`
* `ep_meta` `ids` -> `[next keyframe id, next sound seq]`

Visual (EMB-6): `see(body, stream, frame, links, surprise_bits)` hashes the grayscale frame (the atlas's 64-bit
difference hash) and keeps it when it differs from the stream's last kept frame by at least `surprise_bits` (10 by
default); `recall(body, frame, radius, limit)` returns earlier keyframes of any stream within `radius` bits,
nearest first; `count`, and `list_stream` (NXDB addition).

Sound (EMB-8): `fingerprint` turns a clip into one 32-bit mask per 64 ms frame (the 3 strongest of 32 log-spaced
bands, 100 Hz..7 kHz, Hann-windowed FFT); `learn_sound(label, pcm, rate)` keeps the first 10 s of masks;
`hear(pcm, rate, min_score)` scores every labelled sound by the best time alignment of mask overlap;
`forget_sound`; `sounds` (NXDB addition).

## 3. How it is secure

* Privacy (CWE-359): only 64-bit hashes and band masks are stored, never pixels or audio; notes at most 512 bytes.
  A forgotten sound stays in the journal history until `Body::trim`.
* Input validation (CWE-20): streams `[A-Za-z0-9._:-]{1,64}` (`bad_stream`); atlas state 32 hex and notes
  printable (`bad_note`); frames checked by the hash (`bad_frame`); labels 1..128 printable (`bad_label`); sample
  rate 8..48 kHz (`bad_rate`).
* Bounds (CWE-400, CWE-770): frame at most 16 MiB; clip at most 30 s (`too_long`); at most 100,000 keyframes per
  stream (the oldest is dropped in the same record); at most 10,000 sounds (`too_many_sounds`); reference
  fingerprints at most 10 s; recall at most 100 results. The body's cap of 500,000 entries also holds (embodb has
  no body-wide cap).
* Fail closed: any stored value that does not decode exactly (hash length, hex digits, mask length) is
  `damaged_episode`.
* Shared store controls as in [body-turn-taking](body-turn-taking.md#3-how-it-is-secure).

## 4. How to use it

```rust
use nxdb::{body::Body, body_episodes as ep};
let mut b = Body::open_rw(&body_dir)?;
let frame = ep::Frame { gray: &pixels, width: 640, height: 480 };
let r = ep::see(&mut b, "screen", frame, ep::Links { task: Some(7), note: Some("saved"), ..Default::default() }, 10)?;
let seen = ep::recall(&b, frame, 6, 5)?;                 // nearest earlier keyframes, with their notes
ep::learn_sound(&mut b, "build finished chime", &pcm, 16_000)?;
let heard = ep::hear(&b, &clip, 16_000, 0.6)?;           // best first
```

There are no MCP tools: embodb has none for these, and frames and audio are not sent over MCP.

## 5. Dependencies

serde and serde_json, already pinned; no new dependency (2026-12-19).

## 6. Limitations and known risks

* Disk on the bench (about 6,500 kept keyframes, 40 sounds): 2.70-2.75 MB against embodb's 0.42-0.43 MB; 1.45-1.48
  MB after `Body::trim`. Keys and JSON text cost more than SQLite's integer rows; see row NXDB-58.33b.
* `recall` and `hear` scan every keyframe or sound (as embodb), so their time grows with the store.

## 7. Troubleshooting

* `bad_frame`: the gray buffer must be exactly `width*height` bytes, at least 9x8.
* `silent`: the clip had no frame above the energy floor; record closer or louder.
* `damaged_episode`: run `nxdb body verify`.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_episodes` (2 tests) and stores bench `--only episodes`, seeds 59-61: every
see verdict, recall list, count, label, match and score equal to embodb
([research](../research/nxdb58-episodes.md)).
