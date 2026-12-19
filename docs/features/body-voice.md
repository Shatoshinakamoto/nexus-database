# Voice bank and singing score (NXDB-58.7)

## 1. Overview

The "mouth" of an embodied agent needs two things today's TTS lacks: a **score** (what to sing: notes, timing,
lyrics, technique) and a **voice identity** that a real person has agreed to lend. This module reads and checks
`.nxvox` scores and turns them into a timeline, a pitch contour and a guide tone; and it keeps a voice bank where a
voice exists only with a consent record signed by the speaker's own key, re-checked on every use. Recordings are
analysed for pitch range and only the numbers are kept.

It is EMB-7 of nexus-embodb carried into NXDB (owner ask 2026-12-13 09:32Z, plan section 2.16): same score format,
consent record, YIN pitch analysis, fit rule, error codes and answers as `nexus-embodb/src/voice.rs`. What NXDB
changes: a voice is a record of the body's hash-chained journal ([embodied-body](embodied-body.md)) instead of a row
of a separate SQLite file.

## 2. How it works

Code: `crates/nxdb/src/body_voice.rs`.

* Score (`Score::parse`, kind `nexus-vox-score-v1`): tempo 20..400 bpm; notes with pitch (MIDI number, a name such
  as `C#4`, or `rest`), beats, lyric (`-` continues the previous syllable), technique (`sing`, `hum`, `whistle`,
  `breath`, `click`), vibrato, glide, velocity. `timeline` places notes and syllables in seconds; `f0_contour` gives
  one F0 value per 5..50 ms frame (vibrato 5.5 Hz, 80 ms glides); `render_guide` gives deterministic 16-bit PCM;
  `wav_bytes` wraps it in a WAV header.
* Pitch: `estimate_f0` (YIN, 1024-sample window, 60..1000 Hz) and `measure_range` (5th, 50th, 95th percentile).
* Voice bank, one record kind: `voice` `<voice_id>` -> `[consent, signature hex, low, median, high (f64 bits or
  null), voiced_frames, created_ms, updated_ms]`. `add_voice` (a renewal must use the same key and keeps the
  measurements), `authorize(id, use)`, `measure`, `get`, `list` (NXDB addition), `revoke`, `fit` (best
  transposition -24..24 into the measured range; ties: smallest shift) and `fit_range` (any range; notes outside
  65..1050 Hz are reported as `extended`).

## 3. How it is secure

* Consent (anti voice-cloning misuse, NIST AC-3, SI-7): the speaker signs the canonical consent JSON (voice id,
  speaker, grantee, uses, expiry, public key) with Ed25519 (ring, FIPS 186-5 EdDSA). Every use re-verifies the
  signature, the use and the expiry, so a stored record edited to widen consent is refused (`bad_signature`); a
  renewal under another key is `key_mismatch`; unknown uses are `bad_consent`.
* Privacy (CWE-359): no audio is stored, only pitch statistics (a test scans every file of the body folder for the
  recording's samples). `revoke` deletes the voice in one record; the journal keeps the old record until
  `Body::trim`, so run trim after a revoke when the measurements must be gone from history too.
* Bounds (CWE-400, CWE-770, CWE-190): score text at most 4 MiB, at most 10,000 notes and 30 minutes; audio at most
  10 minutes per measurement; rates 8..48 kHz; WAV size checked against 4 GiB.
* The guide tone's noise comes from a fixed-seed generator: it is sound, not a secret (CWE-338 not applicable).
* Shared store controls as in [body-turn-taking](body-turn-taking.md#3-how-it-is-secure).

## 4. How to use it

```rust
use nxdb::{body::Body, body_voice as vx};
let mut b = Body::open_rw(&body_dir)?;
vx::add_voice(&mut b, &consent, &signature_hex)?;       // signed by the speaker's own key
vx::measure(&mut b, "ada", &pcm, 16_000)?;               // needs the `measure` use
let score = vx::Score::parse(&std::fs::read_to_string("song.nxvox")?)?;
let fit = vx::fit(&b, "ada", &score)?;                   // needs the `singing` use
let wav = vx::wav_bytes(&score.render_guide(16_000)?, 16_000)?;
```

Over MCP (`nxdb mcp --body DIR --stores voice`): `vox_check` (read): a score's notes, seconds, syllables and fit, for
a voice when `voice` is given (consent re-checked for `singing`), else for the human singing range.

## 5. Dependencies

ring `=0.17.14` (Ed25519 verify), serde and serde_json, all already pinned; no new dependency (2026-12-19; pins and
OSV status in [SECURITY-LOG](../SECURITY-LOG.md)).

## 6. Limitations and known risks

* A consent proves that the key holder agreed; binding the key to the real speaker is the person's job when the key
  is made (as in embodb).
* Disk on the bench: 186-221 KB against embodb's 28 KB (117-119 KB after trim); row NXDB-58.33b.
* Synthesis with a real voice model is not here (PC check, as in embodb).

## 7. Troubleshooting

* `bad_signature`: the record or its terms changed after signing, or another key signed it; sign again.
* `consent_expired`: ask the speaker for a renewed consent (same key).
* `not_measured`: `measure` a recording first.
* `no_voice`: fewer than 10 voiced frames; record a longer, louder phrase.

## 8. Test evidence

`cargo test -p nxdb --offline --test body_voice` (embodb's 8 voice tests with the same inputs, the stored-row edit
done on the body record) and stores bench `--only voice`, seeds 59-61: every add, refusal, measurement, fit,
authorize, timeline, contour and guide tone equal to embodb ([research](../research/nxdb58-voice.md)).
