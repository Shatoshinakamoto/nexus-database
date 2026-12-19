// =============================================================================
// File: crates/nxdb/src/body_voice.rs
// Purpose: NXDB-58.7 (EMB-7 of nexus-embodb carried into NXDB, plan section 2.16): voice bank and singing score.
//          The "mouth" of an embodied agent needs a SCORE (what to sing: notes, timing, lyrics, technique) and a
//          VOICE IDENTITY that a real person has agreed to lend. Same score format (`.nxvox`, kind
//          `nexus-vox-score-v1`), consent record, YIN pitch analysis, fit rule, error codes and answers as
//          nexus-embodb `voice.rs`. What NXDB changes: a voice (signed consent + measured pitch numbers) is a record of
//          the body's hash-chained journal instead of a row of a separate SQLite file; revoking drops it in one
//          record, and `Body::trim` removes it from history too.
//          - Score: tempo, notes with pitch (MIDI number, a name like `C#4`, or `rest`), beats, lyric syllable (`-`
//            continues the previous one), technique (`sing`, `hum`, `whistle`, `breath`, `click`), vibrato, glide.
//            It becomes a timeline, syllable alignment, a 10 ms F0 contour and a deterministic guide tone.
//          - Voice bank: a voice exists only with a consent record signed by the speaker's own Ed25519 key (uses,
//            grantee, expiry), re-verified on every use. Recordings are analysed for pitch range (YIN) and only the
//            numbers are kept. A score can be fitted to a voice (best transposition).
// Inputs:  scores, consent records, signatures and PCM from an agent, a model or a person (UNTRUSTED). Nothing
//          here plays audio or calls a model.
// Outputs: timelines, contours, guide PCM / WAV, voices (consent terms + pitch range), fits.
// Store layout (records kind `voice`): key `<voice_id>` -> `[consent, signature hex, low bits|null, median
//          bits|null, high bits|null, voiced_frames, created_ms, updated_ms]` (f64 as exact bit patterns).
// Security controls:
//   - Consent (anti voice-cloning misuse, NIST AC-3, SI-7): every voice operation re-verifies the Ed25519
//     signature (ring, FIPS 186-5 EdDSA) over the canonical consent JSON, the use and the expiry, so an edited
//     record cannot widen consent; a renewal must be signed by the same key (`key_mismatch`).
//   - Privacy (CWE-359): no audio is stored, only pitch statistics. Revoke deletes the measurements; the journal
//     keeps the old record until `Body::trim` (the feature page says so).
//   - Bounds (CWE-400, CWE-770, CWE-190): <= 10,000 notes, <= 30 min score, <= 4 MiB score text, <= 10 min audio
//     per measurement, tempo 20..400 bpm, rates 8..48 kHz, checked arithmetic for WAV sizes.
//   - Guide-tone noise uses a fixed-seed generator: it is sound, not a secret (CWE-338 not applicable).
// Dependencies: ring (Ed25519 verify, pinned =0.17.14), serde, serde_json (pinned); body_receipts (now_ms,
//          unhex_vec), body_records.
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_receipts::{now_ms, unhex_vec};
use crate::body_records::RecSet;

fn err(code: &str) -> String {
    code.to_string()
}

/// Records kind of the voices.
pub const KIND: &str = "voice";
/// Kind tag of a score.
pub const SCORE_KIND: &str = "nexus-vox-score-v1";
/// Kind tag of a consent record.
pub const CONSENT_KIND: &str = "nexus-voice-consent-v1";
/// Most notes in a score.
pub const MAX_NOTES: usize = 10_000;
/// Longest score (seconds).
pub const MAX_SCORE_SECONDS: f64 = 1800.0;
/// Longest recording analysed at once (seconds).
pub const MAX_AUDIO_SECONDS: usize = 600;
/// Typical human singing range used to flag "extended" notes (Hz): about C2..C6.
pub const HUMAN_LOW_HZ: f64 = 65.0;
pub const HUMAN_HIGH_HZ: f64 = 1050.0;
/// Allowed techniques.
pub const TECHNIQUES: &[&str] = &["sing", "hum", "whistle", "breath", "click"];
/// Allowed consent uses.
/// `share` lets a voice-derived item (vocal gesture, sound) travel in a pack (pack v2, ENW-14 / EMB-47).
pub const USES: &[&str] = &["speech", "singing", "measure", "share"];

// ---------------------------------------------------------------------------------------------------------
// Score
// ---------------------------------------------------------------------------------------------------------

/// Pitch as written: a MIDI number, a note name (`C4`, `F#3`, `Bb5`) or `rest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum Pitch {
    Midi(i64),
    Name(String),
}

/// One note as written in a score.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Note {
    pub pitch: Pitch,
    /// Length in beats (1/64..=64).
    pub beats: f64,
    /// Syllable; `-` continues the previous one (melisma); empty or missing = none.
    #[serde(default)]
    pub lyric: String,
    /// One of [`TECHNIQUES`]; default `sing`.
    #[serde(default = "default_technique")]
    pub technique: String,
    /// Vibrato depth 0..=1 (1 = +-50 cents).
    #[serde(default)]
    pub vibrato: f64,
    /// Glide (portamento) from the previous pitch.
    #[serde(default)]
    pub glide: bool,
    /// Loudness 0..=1, default 0.8.
    #[serde(default = "default_velocity")]
    pub velocity: f64,
}

fn default_technique() -> String {
    "sing".into()
}
fn default_velocity() -> f64 {
    0.8
}

/// A score (`.nxvox`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Score {
    pub kind: String,
    #[serde(default)]
    pub title: String,
    pub tempo_bpm: f64,
    pub notes: Vec<Note>,
}

/// One note placed in time.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TimedNote {
    pub start_s: f64,
    pub dur_s: f64,
    /// None for a rest.
    pub midi: Option<i64>,
    pub hz: Option<f64>,
    /// Index into the syllable list, if the note carries a syllable.
    pub syllable: Option<usize>,
    pub technique: String,
    pub vibrato: f64,
    pub glide: bool,
    pub velocity: f64,
}

/// A syllable with its sung time span (across melisma notes).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Syllable {
    pub text: String,
    pub start_s: f64,
    pub end_s: f64,
}

/// Parses a note name such as `C4`, `F#3`, `Bb5`, `C-1` into a MIDI number (C4 = 60).
pub fn note_to_midi(name: &str) -> Result<i64, String> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 5 {
        return Err(err("bad_pitch"));
    }
    let base = match b[0].to_ascii_uppercase() {
        b'C' => 0,
        b'D' => 2,
        b'E' => 4,
        b'F' => 5,
        b'G' => 7,
        b'A' => 9,
        b'B' => 11,
        _ => return Err(err("bad_pitch")),
    };
    let mut i = 1;
    let mut acc = 0;
    while i < b.len() && (b[i] == b'#' || b[i] == b'b') {
        acc += if b[i] == b'#' { 1 } else { -1 };
        i += 1;
    }
    let oct: i64 = name[i..].parse().map_err(|_| err("bad_pitch"))?;
    if !(-1..=9).contains(&oct) {
        return Err(err("bad_pitch"));
    }
    let m = (oct + 1) * 12 + base + acc;
    if (0..=127).contains(&m) {
        Ok(m)
    } else {
        Err(err("bad_pitch"))
    }
}

/// Frequency of a (fractional) MIDI note, A4 = 440 Hz.
pub fn midi_hz(m: f64) -> f64 {
    440.0 * 2f64.powf((m - 69.0) / 12.0)
}

impl Score {
    /// Parses and validates a score from JSON text (<= 4 MiB).
    ///
    /// Errors: `bad_score` (shape, kind, tempo, lengths), `bad_pitch`, `bad_technique`, `too_long`.
    pub fn parse(text: &str) -> Result<Score, String> {
        if text.len() > 4 << 20 {
            return Err(err("too_long"));
        }
        let s: Score = serde_json::from_str(text).map_err(|_| err("bad_score"))?;
        s.validate()?;
        Ok(s)
    }

    /// Checks every field (see [`Score::parse`]).
    pub fn validate(&self) -> Result<(), String> {
        if self.kind != SCORE_KIND || !(20.0..=400.0).contains(&self.tempo_bpm) || self.title.len() > 256 {
            return Err(err("bad_score"));
        }
        if self.notes.is_empty() || self.notes.len() > MAX_NOTES {
            return Err(err("too_long"));
        }
        let mut beats = 0.0;
        for n in &self.notes {
            if !(1.0 / 64.0..=64.0).contains(&n.beats)
                || !(0.0..=1.0).contains(&n.vibrato)
                || !(0.0..=1.0).contains(&n.velocity)
            {
                return Err(err("bad_score"));
            }
            if n.lyric.len() > 64 || n.lyric.chars().any(|c| c.is_control()) {
                return Err(err("bad_score"));
            }
            if !TECHNIQUES.contains(&n.technique.as_str()) {
                return Err(err("bad_technique"));
            }
            self.midi_of(n)?;
            beats += n.beats;
        }
        if beats * 60.0 / self.tempo_bpm > MAX_SCORE_SECONDS {
            return Err(err("too_long"));
        }
        Ok(())
    }

    fn midi_of(&self, n: &Note) -> Result<Option<i64>, String> {
        match &n.pitch {
            Pitch::Midi(m) if (0..=127).contains(m) => Ok(Some(*m)),
            Pitch::Midi(_) => Err(err("bad_pitch")),
            Pitch::Name(s) if s == "rest" => Ok(None),
            Pitch::Name(s) => note_to_midi(s).map(Some),
        }
    }

    /// Places every note in time and aligns syllables (melisma `-` extends the previous syllable).
    pub fn timeline(&self) -> Result<(Vec<TimedNote>, Vec<Syllable>), String> {
        self.validate()?;
        let spb = 60.0 / self.tempo_bpm;
        let mut t = 0.0;
        let mut notes = Vec::with_capacity(self.notes.len());
        let mut syl: Vec<Syllable> = Vec::new();
        for n in &self.notes {
            let midi = self.midi_of(n)?;
            let dur = n.beats * spb;
            let syllable = match (n.lyric.as_str(), midi) {
                (_, None) | ("", _) => None,
                ("-", _) => match syl.last_mut() {
                    Some(last) => {
                        last.end_s = t + dur;
                        Some(syl.len() - 1)
                    }
                    None => None,
                },
                (text, _) => {
                    syl.push(Syllable {
                        text: text.to_string(),
                        start_s: t,
                        end_s: t + dur,
                    });
                    Some(syl.len() - 1)
                }
            };
            notes.push(TimedNote {
                start_s: t,
                dur_s: dur,
                midi,
                hz: midi.map(|m| midi_hz(m as f64)),
                syllable,
                technique: n.technique.clone(),
                vibrato: n.vibrato,
                glide: n.glide,
                velocity: n.velocity,
            });
            t += dur;
        }
        Ok((notes, syl))
    }

    /// Pitch contour: one F0 value (Hz) per `frame_ms` (5..=50), 0.0 for rests and unvoiced techniques.
    /// Vibrato: 5.5 Hz, depth `vibrato * 50` cents, starting 150 ms into a note. Glide: 80 ms from the previous
    /// pitch.
    pub fn f0_contour(&self, frame_ms: f64) -> Result<Vec<f32>, String> {
        if !(5.0..=50.0).contains(&frame_ms) {
            return Err(err("bad_frame"));
        }
        let (notes, _) = self.timeline()?;
        let total = notes.last().map_or(0.0, |n| n.start_s + n.dur_s);
        let frames = (total * 1000.0 / frame_ms).ceil() as usize;
        let mut out = vec![0f32; frames];
        let mut prev_midi: Option<i64> = None;
        for n in &notes {
            let voiced = matches!(n.technique.as_str(), "sing" | "hum" | "whistle");
            if let (Some(m), true) = (n.midi, voiced) {
                let f0 = (n.start_s * 1000.0 / frame_ms).floor() as usize;
                let f1 = (((n.start_s + n.dur_s) * 1000.0 / frame_ms).floor() as usize).min(frames);
                for (k, slot) in out.iter_mut().enumerate().take(f1).skip(f0) {
                    let tin = k as f64 * frame_ms / 1000.0 - n.start_s;
                    let mut cents = 0.0;
                    if n.glide {
                        if let Some(p) = prev_midi {
                            if tin < 0.08 {
                                cents += (p - m) as f64 * 100.0 * (1.0 - tin / 0.08);
                            }
                        }
                    }
                    if tin > 0.15 {
                        cents += n.vibrato * 50.0 * (2.0 * std::f64::consts::PI * 5.5 * tin).sin();
                    }
                    *slot = midi_hz(m as f64 + cents / 100.0) as f32;
                }
            }
            if n.midi.is_some() {
                prev_midi = n.midi;
            }
        }
        Ok(out)
    }

    /// Renders a guide tone (mono 16-bit PCM) at `sample_rate` (8,000..=48,000): harmonic voice for `sing`,
    /// soft low harmonics for `hum`, a pure sine for `whistle`, shaped noise for `breath`, a 5 ms burst for
    /// `click`. Deterministic.
    pub fn render_guide(&self, sample_rate: u32) -> Result<Vec<i16>, String> {
        if !(8_000..=48_000).contains(&sample_rate) {
            return Err(err("bad_rate"));
        }
        let frame_ms = 5.0;
        let contour = self.f0_contour(frame_ms)?;
        let (notes, _) = self.timeline()?;
        let total = notes.last().map_or(0.0, |n| n.start_s + n.dur_s);
        let len = (total * sample_rate as f64).ceil() as usize;
        let mut out = vec![0i16; len];
        let sr = sample_rate as f64;
        let mut phase = 0.0f64;
        // Fixed-seed xorshift: audible noise for breath/click, NOT a security random (CWE-338 not applicable).
        let mut seed: u32 = 0x9E37_79B9;
        let mut noise = move || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            (seed as f64 / u32::MAX as f64) * 2.0 - 1.0
        };
        for n in &notes {
            let s0 = (n.start_s * sr) as usize;
            let s1 = (((n.start_s + n.dur_s) * sr) as usize).min(len);
            let nlen = (s1 - s0).max(1) as f64;
            for (i, slot) in out.iter_mut().enumerate().take(s1).skip(s0) {
                let t = (i - s0) as f64;
                // Attack 15 ms, release 30 ms.
                let env = (t / (0.015 * sr)).min(1.0) * ((nlen - t) / (0.03 * sr)).clamp(0.0, 1.0) * n.velocity;
                let v = match n.technique.as_str() {
                    "breath" => noise() * 0.15,
                    "click" => {
                        if t < 0.005 * sr {
                            noise() * 0.9
                        } else {
                            0.0
                        }
                    }
                    _ => {
                        let f = contour
                            .get((i as f64 / sr * 1000.0 / frame_ms) as usize)
                            .copied()
                            .unwrap_or(0.0) as f64;
                        if f <= 0.0 {
                            0.0
                        } else {
                            phase = (phase + 2.0 * std::f64::consts::PI * f / sr) % (2.0 * std::f64::consts::PI);
                            match n.technique.as_str() {
                                "whistle" => phase.sin() * 0.6,
                                "hum" => (phase.sin() + 0.3 * (2.0 * phase).sin()) * 0.4,
                                _ => {
                                    (phase.sin()
                                        + 0.5 * (2.0 * phase).sin()
                                        + 0.25 * (3.0 * phase).sin()
                                        + 0.12 * (4.0 * phase).sin())
                                        * 0.35
                                }
                            }
                        }
                    }
                };
                *slot = (v * env * 32767.0).clamp(-32768.0, 32767.0) as i16;
            }
        }
        Ok(out)
    }
}

/// Encodes mono 16-bit PCM as a WAV file. Errors: `too_long` past 4 GiB (checked arithmetic, CWE-190).
pub fn wav_bytes(pcm: &[i16], sample_rate: u32) -> Result<Vec<u8>, String> {
    let data = (pcm.len() as u64)
        .checked_mul(2)
        .filter(|d| *d <= u32::MAX as u64 - 36)
        .ok_or(err("too_long"))? as u32;
    let mut v = Vec::with_capacity(44 + data as usize);
    v.extend_from_slice(b"RIFF");
    v.extend_from_slice(&(36 + data).to_le_bytes());
    v.extend_from_slice(b"WAVEfmt ");
    v.extend_from_slice(&16u32.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes()); // PCM
    v.extend_from_slice(&1u16.to_le_bytes()); // mono
    v.extend_from_slice(&sample_rate.to_le_bytes());
    v.extend_from_slice(&(sample_rate * 2).to_le_bytes());
    v.extend_from_slice(&2u16.to_le_bytes());
    v.extend_from_slice(&16u16.to_le_bytes());
    v.extend_from_slice(b"data");
    v.extend_from_slice(&data.to_le_bytes());
    for s in pcm {
        v.extend_from_slice(&s.to_le_bytes());
    }
    Ok(v)
}

// ---------------------------------------------------------------------------------------------------------
// Pitch estimation (YIN, de Cheveigné & Kawahara 2002)
// ---------------------------------------------------------------------------------------------------------

/// F0 per frame (1024-sample window, 256 hop) for 60..1000 Hz; `None` for unvoiced frames.
///
/// Errors: `bad_rate`, `too_long` (> 10 min).
pub fn estimate_f0(pcm: &[i16], sample_rate: u32) -> Result<Vec<Option<f32>>, String> {
    if !(8_000..=48_000).contains(&sample_rate) {
        return Err(err("bad_rate"));
    }
    if pcm.len() > MAX_AUDIO_SECONDS * sample_rate as usize {
        return Err(err("too_long"));
    }
    let w = 1024usize.min(sample_rate as usize / 20 * 2);
    let hop = 256;
    let tau_min = (sample_rate / 1000).max(2) as usize;
    let tau_max = (sample_rate / 60) as usize;
    if w <= tau_max {
        return Err(err("bad_rate"));
    }
    let x: Vec<f64> = pcm.iter().map(|&s| s as f64 / 32768.0).collect();
    let mut out = Vec::new();
    let mut start = 0;
    let mut d = vec![0f64; tau_max + 1];
    while start + w + tau_max <= x.len() {
        let frame = &x[start..start + w + tau_max];
        let energy: f64 = frame[..w].iter().map(|v| v * v).sum::<f64>() / w as f64;
        if energy < 1e-5 {
            out.push(None);
            start += hop;
            continue;
        }
        for (tau, dv) in d.iter_mut().enumerate().skip(1) {
            let mut s = 0.0;
            for j in 0..w {
                let diff = frame[j] - frame[j + tau];
                s += diff * diff;
            }
            *dv = s;
        }
        // Cumulative mean normalised difference.
        let mut run = 0.0;
        let mut best = None;
        let mut cmnd = vec![1f64; tau_max + 1];
        for tau in 1..=tau_max {
            run += d[tau];
            cmnd[tau] = if run > 0.0 { d[tau] * tau as f64 / run } else { 1.0 };
        }
        let mut tau = tau_min;
        while tau < tau_max {
            if cmnd[tau] < 0.15 {
                while tau + 1 < tau_max && cmnd[tau + 1] < cmnd[tau] {
                    tau += 1;
                }
                best = Some(tau);
                break;
            }
            tau += 1;
        }
        out.push(best.map(|t| {
            // Parabolic interpolation around the minimum.
            let (a, b, c) = (cmnd[t - 1], cmnd[t], cmnd[(t + 1).min(tau_max)]);
            let den = a - 2.0 * b + c;
            let shift = if den.abs() > 1e-12 { 0.5 * (a - c) / den } else { 0.0 };
            (sample_rate as f64 / (t as f64 + shift)) as f32
        }));
        start += hop;
    }
    Ok(out)
}

/// Pitch range of a recording: (5th percentile, median, 95th percentile) of voiced frames in Hz, and the
/// number of voiced frames. Errors: `no_voice` with fewer than 10 voiced frames.
pub fn measure_range(pcm: &[i16], sample_rate: u32) -> Result<(f64, f64, f64, usize), String> {
    let mut v: Vec<f64> = estimate_f0(pcm, sample_rate)?
        .into_iter()
        .flatten()
        .map(|f| f as f64)
        .collect();
    if v.len() < 10 {
        return Err(err("no_voice"));
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let q = |p: f64| v[((v.len() - 1) as f64 * p).round() as usize];
    Ok((q(0.05), q(0.5), q(0.95), v.len()))
}

/// A consent record, signed by the speaker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Consent {
    pub kind: String,
    /// Voice id, `[a-z0-9_-]{1,64}`.
    pub voice_id: String,
    /// Speaker's display name (<= 128 chars).
    pub speaker: String,
    /// Who may use the voice (<= 128 chars), e.g. this installation's name.
    pub granted_to: String,
    /// Subset of [`USES`].
    pub uses: Vec<String>,
    /// Expiry (ms since epoch).
    pub expires_ms: i64,
    /// Speaker's Ed25519 public key, 64 hex chars.
    pub public_key: String,
}

impl Consent {
    /// The exact bytes the speaker signs: canonical JSON (fixed field order) of the record.
    pub fn signing_bytes(&self) -> Vec<u8> {
        serde_json::json!({"kind": self.kind, "voice_id": self.voice_id, "speaker": self.speaker,
            "granted_to": self.granted_to, "uses": self.uses, "expires_ms": self.expires_ms, "public_key": self.public_key})
        .to_string()
        .into_bytes()
    }

    /// Verifies the speaker's signature, the fields and the expiry at `now` (used by pack v2 for voice-derived items).
    ///
    /// Errors: `bad_consent`, `consent_expired`, `bad_signature`.
    pub fn verify(&self, sig_hex: &str, now: i64) -> Result<(), String> {
        self.check(sig_hex, now)
    }

    fn check(&self, sig_hex: &str, now: i64) -> Result<(), String> {
        let id_ok = !self.voice_id.is_empty()
            && self.voice_id.len() <= 64
            && self
                .voice_id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
        if self.kind != CONSENT_KIND || !id_ok || self.speaker.len() > 128 || self.granted_to.len() > 128 {
            return Err(err("bad_consent"));
        }
        if self.uses.is_empty() || self.uses.iter().any(|u| !USES.contains(&u.as_str())) {
            return Err(err("bad_consent"));
        }
        if self.expires_ms <= now {
            return Err(err("consent_expired"));
        }
        let pk = unhex_vec(&self.public_key).ok_or_else(|| err("bad_consent"))?;
        let sig = unhex_vec(sig_hex).ok_or_else(|| err("bad_signature"))?;
        if pk.len() != 32 || sig.len() != 64 {
            return Err(err("bad_signature"));
        }
        // SECURITY: the speaker's own key must have signed exactly these terms (NIST AC-3, SI-7).
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pk)
            .verify(&self.signing_bytes(), &sig)
            .map_err(|_| err("bad_signature"))
    }
}

/// A voice as returned to callers.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Voice {
    pub id: String,
    pub speaker: String,
    pub uses: Vec<String>,
    pub expires_ms: i64,
    pub low_hz: Option<f64>,
    pub median_hz: Option<f64>,
    pub high_hz: Option<f64>,
    pub voiced_frames: i64,
}

/// Result of fitting a score to a voice.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Fit {
    /// Semitones to transpose by (-24..=24).
    pub transpose: i64,
    /// Indexes of pitched notes still outside the voice's measured range after transposing.
    pub out_of_range: Vec<usize>,
    /// Indexes of pitched notes outside the typical human singing range (synthetic voices only).
    pub extended: Vec<usize>,
}

/// Best transposition of `score` into [lo, hi] Hz (see [`fit`]).
pub fn fit_range(score: &Score, lo: f64, hi: f64) -> Result<Fit, String> {
    let (notes, _) = score.timeline()?;
    let pitched: Vec<(usize, i64)> = notes
        .iter()
        .enumerate()
        .filter_map(|(i, n)| n.midi.map(|m| (i, m)))
        .collect();
    let mut best: Option<(usize, i64, Vec<usize>)> = None;
    for shift in -24i64..=24 {
        let out: Vec<usize> = pitched
            .iter()
            .filter(|(_, m)| {
                let f = midi_hz((m + shift) as f64);
                f < lo || f > hi
            })
            .map(|(i, _)| *i)
            .collect();
        let better = match &best {
            None => true,
            Some((n, s, _)) => out.len() < *n || (out.len() == *n && shift.abs() < s.abs()),
        };
        if better {
            best = Some((out.len(), shift, out));
        }
    }
    let (_, transpose, out_of_range) = best.ok_or(err("bad_score"))?;
    let extended = pitched
        .iter()
        .filter(|(_, m)| {
            let f = midi_hz((m + transpose) as f64);
            !(HUMAN_LOW_HZ..=HUMAN_HIGH_HZ).contains(&f)
        })
        .map(|(i, _)| *i)
        .collect();
    Ok(Fit {
        transpose,
        out_of_range,
        extended,
    })
}

// ---------------------------------------------------------------------------------------------------------
// Voice bank on the body
// ---------------------------------------------------------------------------------------------------------

/// Stored form of a voice.
type Stored = (Consent, String, Option<u64>, Option<u64>, Option<u64>, i64, i64, i64);

fn load(body: &Body, id: &str) -> Result<Option<Stored>, String> {
    match body.stores()?.get_text(KIND, id) {
        None => Ok(None),
        // SECURITY: a stored value that does not decode is refused (fail closed), as embodb's `store` error.
        Some(t) => serde_json::from_str(t).map(Some).map_err(|_| err("store")),
    }
}

fn to_voice(id: &str, s: &Stored) -> Voice {
    Voice {
        id: id.to_string(),
        speaker: s.0.speaker.clone(),
        uses: s.0.uses.clone(),
        expires_ms: s.0.expires_ms,
        low_hz: s.2.map(f64::from_bits),
        median_hz: s.3.map(f64::from_bits),
        high_hz: s.4.map(f64::from_bits),
        voiced_frames: s.5,
    }
}

fn put(id: &str, s: &Stored) -> Result<RecSet, String> {
    Ok(RecSet::put(
        KIND,
        id,
        serde_json::to_value(s).map_err(|_| err("encode"))?,
    ))
}

/// Adds or renews a voice from a signed consent record. A renewal must be signed by the same key and keeps the
/// measurements, as embodb's upsert.
///
/// # Errors
/// `bad_consent`, `consent_expired`, `bad_signature`, `key_mismatch`, store errors.
pub fn add_voice(body: &mut Body, consent: &Consent, sig_hex: &str) -> Result<(), String> {
    let now = now_ms();
    consent.check(sig_hex, now)?;
    let s = match load(body, &consent.voice_id)? {
        Some(old) => {
            if old.0.public_key != consent.public_key {
                return Err(err("key_mismatch"));
            }
            (
                consent.clone(),
                sig_hex.to_string(),
                old.2,
                old.3,
                old.4,
                old.5,
                old.6,
                now,
            )
        }
        None => (consent.clone(), sig_hex.to_string(), None, None, None, 0, now, now),
    };
    body.stores_write(vec![put(&consent.voice_id, &s)?])
}

/// Checks that `use_` of voice `id` is allowed now (signature re-verified every time, so an edited record cannot
/// widen consent).
///
/// # Errors
/// `unknown_voice`, `use_not_granted`, `consent_expired`, `bad_signature`, `bad_consent`, store errors.
pub fn authorize(body: &Body, id: &str, use_: &str) -> Result<Consent, String> {
    let s = load(body, id)?.ok_or_else(|| err("unknown_voice"))?;
    s.0.check(&s.1, now_ms())?;
    if !s.0.uses.iter().any(|u| u == use_) {
        return Err(err("use_not_granted"));
    }
    Ok(s.0)
}

/// Measures the voice's pitch range from a recording (needs the `measure` use). The audio is analysed in memory
/// and dropped; only the statistics are stored, merged with earlier measurements by voiced-frame weight.
///
/// # Errors
/// As [`authorize`], plus `bad_rate`, `too_long`, `no_voice`.
pub fn measure(body: &mut Body, id: &str, pcm: &[i16], sample_rate: u32) -> Result<Voice, String> {
    authorize(body, id, "measure")?;
    let (lo, med, hi, n) = measure_range(pcm, sample_rate)?;
    let mut s = load(body, id)?.ok_or_else(|| err("unknown_voice"))?;
    let v = to_voice(id, &s);
    let (lo, med, hi, total) = match (v.low_hz, v.median_hz, v.high_hz) {
        (Some(l0), Some(m0), Some(h0)) if v.voiced_frames > 0 => {
            let (a, b) = (v.voiced_frames as f64, n as f64);
            (
                l0.min(lo),
                (m0 * a + med * b) / (a + b),
                h0.max(hi),
                v.voiced_frames + n as i64,
            )
        }
        _ => (lo, med, hi, n as i64),
    };
    (s.2, s.3, s.4, s.5, s.7) = (
        Some(lo.to_bits()),
        Some(med.to_bits()),
        Some(hi.to_bits()),
        total,
        now_ms(),
    );
    body.stores_write(vec![put(id, &s)?])?;
    Ok(to_voice(id, &s))
}

/// Reads a voice (consent terms and measured range). Like embodb, reading does not re-check the signature;
/// every USE does ([`authorize`]).
///
/// # Errors
/// `unknown_voice`, store errors.
pub fn get(body: &Body, id: &str) -> Result<Voice, String> {
    let s = load(body, id)?.ok_or_else(|| err("unknown_voice"))?;
    Ok(to_voice(id, &s))
}

/// Voice ids in the bank, sorted (NXDB addition).
///
/// # Errors
/// Store errors.
pub fn list(body: &Body) -> Result<Vec<String>, String> {
    Ok(body.stores()?.scan_text(KIND, "").map(|(k, _)| k.to_string()).collect())
}

/// Removes a voice and everything measured about it (consent withdrawn), in one journal record.
///
/// # Errors
/// `unknown_voice`, store errors.
pub fn revoke(body: &mut Body, id: &str) -> Result<(), String> {
    body.stores_change(|r| {
        if r.get_text(KIND, id).is_none() {
            return Err(err("unknown_voice"));
        }
        Ok(((), vec![RecSet::del(KIND, id)]))
    })
}

/// Fits a score to a voice that allows `singing`: the transposition (-24..=24) leaving the fewest notes outside
/// the measured range (ties: smallest shift).
///
/// # Errors
/// As [`authorize`], plus `not_measured` before any measurement and score errors.
pub fn fit(body: &Body, id: &str, score: &Score) -> Result<Fit, String> {
    authorize(body, id, "singing")?;
    let v = get(body, id)?;
    let (lo, hi) = match (v.low_hz, v.high_hz) {
        (Some(l), Some(h)) => (l, h),
        _ => return Err(err("not_measured")),
    };
    fit_range(score, lo, hi)
}
