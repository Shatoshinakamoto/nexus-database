# Vocal gestures (NXDB-58.28)

## 1. Overview

Short non-word sounds (a laugh, a hum, a sigh, a whistle, a click) make a voice agent feel present without words.
This store keeps parametric programs for them and renders each to PCM samples on demand: no audio files, a few
numbers per gesture. Five programs are built in; a person or agent can add or override programs.

It is EMB-28 of nexus-embodb carried into NXDB (plan section 2.16): same parameters, clamps, error codes, defaults
and rendered samples as `nexus-embodb/src/vocal_gestures.rs`. The programs are records of the body's hash-chained
journal ([embodied-body](embodied-body.md)) instead of rows of a separate SQLite file.

## 2. How it works

Code: `crates/nxdb/src/body_vocal.rs`. One record kind:

* `vocal` `<name>` -> `{dur, f0s, f0e, am, nm, g, notes, upd}` (duration ms, start and end pitch, amplitude
  modulation rate, noise mix, gain). The f64 fields are stored as their exact bit patterns, so a value read back is
  the value written (JSON float text drifted the last digit against embodb).

The five defaults (`click`, `hum`, `laugh`, `sigh`, `whistle`) are built in and need no record until overridden.
`upsert` checks and writes one program; `get`, `list` (sorted by name) read; `render(name)` synthesises 16 kHz
samples with embodb's generator (same pseudo-random noise sequence, so equal samples).

## 3. How it is secure

* Input validation (CWE-20): names `[A-Za-z0-9._-]{1,64}` (`bad_name`); notes 1..256 printable bytes
  (`bad_notes`); every parameter finite and inside embodb's range (`bad_param`).
* Bounds (CWE-400, CWE-770): at most 10,000 gestures (`too_many_gestures`); duration capped, so one render is at
  most a few seconds of samples.
* Fail closed: a stored value that does not decode is `damaged_vocal`; an unknown name is `not_found`.
* Shared store controls as in [body-turn-taking](body-turn-taking.md#3-how-it-is-secure).

## 4. How to use it

```rust
use nxdb::{body::Body, body_vocal as vg};
let b = Body::open(&body_dir)?;
let pcm = vg::render(&b, "hum")?;            // pcm.samples: Vec<i16> at pcm.sample_rate (16 kHz)
for p in vg::list(&b)? { println!("{} {} ms", p.name, p.duration_ms); }  // pcm.rms: loudness
```

Over MCP (`--stores vocal`): `vocal_list` (read).

## 5. Dependencies

serde and serde_json, already pinned; no new dependency (2026-12-19).

## 6. Limitations and known risks

* Disk on the bench (500 upserts): 213-215 KB against embodb's 29 KB; 135-136 KB after `Body::trim`.
* Rendering cost is the same as embodb (same synthesis); the listener check is PC row EMB-PC-10.

## 7. Troubleshooting

* `bad_param`: keep each parameter inside the range named in the module header.
* `not_found`: `list` the names; defaults are always present.

## 8. Test evidence

`cargo test -p nxdb --offline --lib body_vocal` and stores bench `--only vocal`, seeds 59-61: every program and
every rendered sample equal ([research](../research/nxdb58-wave2a.md)).
