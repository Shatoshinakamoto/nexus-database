// =============================================================================
// File: crates/nxdb/src/body_vocal.rs
// Purpose: NXDB-58.28 (EMB-28 of nexus-embodb carried into NXDB, plan section 2.16): vocal gestures. A laugh, hum,
//          sigh, whistle or click is stored as a tiny parametric program (duration, pitch glide, amplitude
//          modulation, noise mix, gain) instead of audio, and rendered on demand to deterministic mono PCM16.
//          Same five built-in programs, clamps, error codes, renderer (sample for sample) and answers as nexus-embodb
//          `vocal_gestures.rs`. Whether the sounds are good is a human listening check (EMB-PC-10), not claimed here.
//          What NXDB changes: programs the person adds or changes are `rec` records of the body's hash-chained
//          journal; the five defaults are built in (embodb seeds them into every new file and has no delete, so a
//          default is present unless a stored program of the same name replaces it: the same answers, no write at
//          open, so a read-only body has them too).
// Inputs:  gesture programs (UNTRUSTED numbers and text) and gesture names.
// Outputs: programs, and rendered PCM16 samples with their RMS.
// Store layout (records kind `vocal`): key `<name>` -> program with every f64 as its exact bit pattern.
// Security controls:
//   - Input validation (CWE-20): names 1..64 printable bytes (`bad_name`), notes <= 256 printable (`bad_notes`),
//     non-finite numbers refused (`bad_param`); every number clamped to embodb's ranges before it is stored.
//   - Bounded output (CWE-400, CWE-770): duration <= 5 s and rate <= 48 kHz, render <= 240,000 samples.
//   - Stored programs decoded fail closed (`damaged_vocal`). Programs are data: nothing is executed.
// Dependencies: serde (pinned); body_preferences::f64_bits, body_receipts (`printable`, `now_ms`), body_records.
// =============================================================================

use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_preferences::f64_bits;
use crate::body_receipts::{now_ms, printable};
use crate::body_records::{get_as, RecSet, RecordsView};

/// Records kind of stored gesture programs.
pub const KIND: &str = "vocal";
/// Sample rate of the built-in programs.
pub const DEFAULT_SAMPLE_RATE: u32 = 16_000;
/// Most stored programs (beyond the five defaults).
pub const MAX_GESTURES: usize = 10_000;

/// A parametric vocal gesture (nexus-embodb `GestureProgram`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GestureProgram {
    pub name: String,
    pub duration_ms: u32,
    pub sample_rate: u32,
    pub f0_start_hz: f64,
    pub f0_end_hz: f64,
    pub am_hz: f64,
    pub noise_mix: f64,
    pub gain: f64,
    pub notes: String,
}

/// Rendered PCM16 audio (nexus-embodb `RenderedGesture`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RenderedGesture {
    pub name: String,
    pub sample_rate: u32,
    pub samples: Vec<i16>,
    pub rms: f64,
    pub human_listener_eval: &'static str,
}

/// The stored form (f64 as bit patterns, so a program reads back bit for bit).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    d: u32,
    sr: u32,
    #[serde(with = "f64_bits")]
    f0s: f64,
    #[serde(with = "f64_bits")]
    f0e: f64,
    #[serde(with = "f64_bits")]
    am: f64,
    #[serde(with = "f64_bits")]
    nm: f64,
    #[serde(with = "f64_bits")]
    g: f64,
    notes: String,
    upd: i64,
}

/// One seeded program: name, duration ms, start f0, end f0, AM rate, noise mix, gain, notes.
type Seed = (&'static str, u32, f64, f64, f64, f64, f64, &'static str);

/// embodb's five seeded programs, already inside every clamp.
const DEFAULTS: [Seed; 5] = [
    ("click", 80, 1800.0, 600.0, 0.0, 0.55, 0.80, "short alveolar click cue"),
    ("hum", 1200, 165.0, 172.0, 0.5, 0.02, 0.65, "warm closed-mouth hum"),
    ("laugh", 900, 280.0, 210.0, 6.5, 0.25, 0.72, "AM burst laugh contour"),
    (
        "sigh",
        1000,
        220.0,
        130.0,
        1.0,
        0.72,
        0.55,
        "breath-weighted downward sigh",
    ),
    (
        "whistle",
        850,
        1150.0,
        1420.0,
        4.5,
        0.05,
        0.62,
        "rising melodic whistle",
    ),
];

fn default_program(name: &str) -> Option<GestureProgram> {
    DEFAULTS
        .iter()
        .find(|d| d.0 == name)
        .map(|&(n, d, f0s, f0e, am, nm, g, notes)| GestureProgram {
            name: n.to_string(),
            duration_ms: d,
            sample_rate: DEFAULT_SAMPLE_RATE,
            f0_start_hz: f0s,
            f0_end_hz: f0e,
            am_hz: am,
            noise_mix: nm,
            gain: g,
            notes: notes.to_string(),
        })
}

fn check_name(name: &str) -> Result<(), String> {
    if printable(name, 64) {
        Ok(())
    } else {
        Err("bad_name".into())
    }
}

fn from_stored(name: &str, s: Stored) -> GestureProgram {
    GestureProgram {
        name: name.to_string(),
        duration_ms: s.d.max(20),
        sample_rate: s.sr.max(8_000),
        f0_start_hz: s.f0s,
        f0_end_hz: s.f0e,
        am_hz: s.am,
        noise_mix: s.nm,
        gain: s.g,
        notes: s.notes,
    }
}

/// Stores (or replaces) a program after embodb's checks and clamps. One journal record.
///
/// # Errors
/// `bad_name`, `bad_notes`, `bad_param`, `too_many_gestures`, `read_only`, journal errors.
pub fn upsert(body: &mut Body, p: &GestureProgram) -> Result<(), String> {
    check_name(&p.name)?;
    // SECURITY: printable bounded notes, finite numbers, then embodb's clamps (CWE-20).
    // As embodb: notes are 1..=256 printable bytes (empty notes are refused too).
    if !printable(&p.notes, 256) {
        return Err("bad_notes".into());
    }
    if ![p.f0_start_hz, p.f0_end_hz, p.am_hz, p.noise_mix, p.gain]
        .iter()
        .all(|v| v.is_finite())
    {
        return Err("bad_param".into());
    }
    let s = Stored {
        d: p.duration_ms.clamp(20, 5_000),
        sr: p.sample_rate.clamp(8_000, 48_000),
        f0s: p.f0_start_hz.clamp(50.0, 8_000.0),
        f0e: p.f0_end_hz.clamp(50.0, 8_000.0),
        am: p.am_hz.clamp(0.0, 40.0),
        nm: p.noise_mix.clamp(0.0, 1.0),
        g: p.gain.clamp(0.05, 1.0),
        notes: p.notes.clone(),
        upd: now_ms(),
    };
    let name = p.name.clone();
    body.stores_change(|r| {
        if r.get(KIND, &name).is_none() && r.count(KIND) >= MAX_GESTURES {
            return Err("too_many_gestures".into());
        }
        Ok((
            (),
            vec![RecSet::put(KIND, &name, serde_json::to_value(&s).map_err(|_| "store")?)],
        ))
    })
}

/// One program: the stored one, else the built-in default of that name.
///
/// # Errors
/// `bad_name`, `not_found`, `damaged_vocal`.
pub fn get(body: &Body, name: &str) -> Result<GestureProgram, String> {
    check_name(name)?;
    match get_as::<Stored>(body.stores()?, KIND, name)? {
        Some(s) => Ok(from_stored(name, s)),
        None => default_program(name).ok_or_else(|| "not_found".to_string()),
    }
}

/// Every program (stored ones and the defaults they do not replace), by name (byte order, as SQLite's ORDER BY).
///
/// # Errors
/// `damaged_vocal`.
pub fn list(body: &Body) -> Result<Vec<GestureProgram>, String> {
    let r = body.stores()?;
    let mut out: Vec<GestureProgram> = Vec::new();
    for (k, v) in r.scan(KIND, "", MAX_GESTURES + 1) {
        let s: Stored = serde_json::from_value(v).map_err(|_| "damaged_vocal".to_string())?;
        out.push(from_stored(&k, s));
    }
    for d in DEFAULTS {
        if r.get(KIND, d.0).is_none() {
            out.extend(default_program(d.0));
        }
    }
    out.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    Ok(out)
}

/// Renders a program to deterministic mono PCM16 (embodb's synthesis, sample for sample).
///
/// # Errors
/// As [`get`].
pub fn render(body: &Body, name: &str) -> Result<RenderedGesture, String> {
    let g = get(body, name)?;
    let sr = g.sample_rate as usize;
    // SECURITY: bounded buffer (CWE-400): <= 240,000 samples whatever is stored.
    let n = ((sr * g.duration_ms as usize) / 1000).clamp(1, 240_000);
    let mut out = Vec::with_capacity(n);
    let mut phase = 0.0f64;
    let mut lcg: u64 = 0x9E37_79B9_7F4A_7C15 ^ (n as u64);
    let mut sum_sq = 0.0f64;
    for i in 0..n {
        let t = i as f64 / sr as f64;
        let frac = i as f64 / n.max(1) as f64;
        let f0 = g.f0_start_hz + (g.f0_end_hz - g.f0_start_hz) * frac;
        phase += 2.0 * std::f64::consts::PI * f0 / sr as f64;
        let env =
            (std::f64::consts::PI * frac).sin() * (0.55 + 0.45 * (2.0 * std::f64::consts::PI * g.am_hz * t).sin());
        // A fixed LCG for the noise part: deterministic sound, not a secret (no CSPRNG needed).
        lcg = lcg.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let noise = (((lcg >> 11) as f64) / ((1u64 << 53) as f64)) * 2.0 - 1.0;
        let sample = (env * g.gain * ((1.0 - g.noise_mix) * phase.sin() + g.noise_mix * noise)).clamp(-1.0, 1.0);
        sum_sq += sample * sample;
        out.push((sample * 32767.0).round() as i16);
    }
    Ok(RenderedGesture {
        name: g.name,
        sample_rate: g.sample_rate,
        samples: out,
        rms: (sum_sq / n.max(1) as f64).sqrt(),
        human_listener_eval: "untested_needs_pc_emb_pc_10",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mirror of the EMB-28 part of nexus-embodb's part 2 test, plus replace, clamps, refusals and a reopen.
    #[test]
    fn emb28_defaults_render_and_custom_programs() {
        let d = std::env::temp_dir().join(format!("nxdb-vocal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut b = Body::create(&d).unwrap();
        let names: Vec<String> = list(&b).unwrap().into_iter().map(|g| g.name).collect();
        assert_eq!(names, ["click", "hum", "laugh", "sigh", "whistle"]);
        let laugh = render(&b, "laugh").unwrap();
        assert_eq!(laugh.samples.len(), 14_400);
        assert!(laugh.rms > 0.05 && laugh.samples.iter().any(|s| *s != 0));
        assert_eq!(render(&b, "laugh").unwrap(), laugh);
        // A custom program, clamped; a replaced default.
        let mut p = get(&b, "hum").unwrap();
        p.name = "buzz".into();
        p.duration_ms = 999_999;
        p.gain = 9.0;
        p.f0_start_hz = 1.0;
        upsert(&mut b, &p).unwrap();
        let g = get(&b, "buzz").unwrap();
        assert_eq!((g.duration_ms, g.gain, g.f0_start_hz), (5_000, 1.0, 50.0));
        let mut hum = get(&b, "hum").unwrap();
        hum.notes = "lower hum".into();
        hum.f0_start_hz = 110.25;
        upsert(&mut b, &hum).unwrap();
        assert_eq!(list(&b).unwrap().len(), 6);
        assert_eq!(render(&b, "buzz").unwrap().samples.len(), 80_000);
        // Refusals, nothing written.
        let mut bad = p.clone();
        bad.gain = f64::NAN;
        assert_eq!(upsert(&mut b, &bad).unwrap_err(), "bad_param");
        bad = p.clone();
        bad.notes = "a\u{7}".into();
        assert_eq!(upsert(&mut b, &bad).unwrap_err(), "bad_notes");
        bad = p.clone();
        bad.name = String::new();
        assert_eq!(upsert(&mut b, &bad).unwrap_err(), "bad_name");
        assert_eq!(get(&b, "nope").unwrap_err(), "not_found");
        drop(b);
        let r = Body::open(&d).unwrap();
        assert_eq!(get(&r, "hum").unwrap(), hum);
        assert_eq!(get(&r, "hum").unwrap().f0_start_hz.to_bits(), 110.25f64.to_bits());
        assert!(Body::verify(&d).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }
}
