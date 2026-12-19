//! File: crates/nxdb/tests/body_voice.rs
//!
//! Purpose: NXDB-58.7 tests, ported from nexus-embodb `tests/voice.rs` with the same inputs and expectations: note
//! names, score validation, timeline and melisma, contour with vibrato and glide, guide-tone round trip (YIN
//! recovers the written pitches), WAV header, consent signatures (valid, tampered, wrong key, expired, use not
//! granted, an edited stored record), measurement keeps numbers only, revoke, score fitting, extended range.
//!
//! Security tests: NIST AC-3 / SI-7 (consent re-verified on every use; a widened record is refused), CWE-359 (no
//! audio in the body folder), CWE-400 (oversized scores refused).

use nxdb::body::Body;
use nxdb::body_records::RecSet;
use nxdb::body_voice::*;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("nxdb-voice-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn score(notes: serde_json::Value) -> Score {
    Score::parse(&json!({"kind": SCORE_KIND, "title": "t", "tempo_bpm": 120, "notes": notes}).to_string()).unwrap()
}

#[test]
fn note_names() {
    assert_eq!(note_to_midi("C4").unwrap(), 60);
    assert_eq!(note_to_midi("A4").unwrap(), 69);
    assert_eq!(note_to_midi("F#3").unwrap(), 54);
    assert_eq!(note_to_midi("Bb5").unwrap(), 82);
    assert_eq!(note_to_midi("C-1").unwrap(), 0);
    for bad in ["H4", "C10", "", "C#", "G9#"] {
        assert!(note_to_midi(bad).is_err(), "{bad}");
    }
    assert!((midi_hz(69.0) - 440.0).abs() < 1e-9);
}

#[test]
fn validation() {
    let bad = |v: serde_json::Value| Score::parse(&v.to_string()).err().unwrap();
    assert_eq!(
        bad(json!({"kind": "x", "tempo_bpm": 120, "notes": [{"pitch": 60, "beats": 1}]})),
        "bad_score"
    );
    assert_eq!(
        bad(json!({"kind": SCORE_KIND, "tempo_bpm": 1000, "notes": [{"pitch": 60, "beats": 1}]})),
        "bad_score"
    );
    assert_eq!(
        bad(json!({"kind": SCORE_KIND, "tempo_bpm": 120, "notes": [{"pitch": 128, "beats": 1}]})),
        "bad_pitch"
    );
    assert_eq!(
        bad(json!({"kind": SCORE_KIND, "tempo_bpm": 120, "notes": [{"pitch": 60, "beats": 1, "technique": "scream"}]})),
        "bad_technique"
    );
    assert_eq!(
        bad(json!({"kind": SCORE_KIND, "tempo_bpm": 120, "notes": [{"pitch": 60, "beats": 1, "evil": 1}]})),
        "bad_score"
    );
    assert_eq!(
        bad(json!({"kind": SCORE_KIND, "tempo_bpm": 120, "notes": []})),
        "too_long"
    );
    // 31 minutes at 20 bpm of 64-beat notes.
    let long: Vec<_> = (0..10).map(|_| json!({"pitch": 60, "beats": 64})).collect();
    assert_eq!(
        bad(json!({"kind": SCORE_KIND, "tempo_bpm": 20, "notes": long})),
        "too_long"
    );
}

#[test]
fn timeline_and_melisma() {
    let s = score(json!([
        {"pitch": "C4", "beats": 1, "lyric": "hel"},
        {"pitch": "E4", "beats": 1, "lyric": "lo"},
        {"pitch": "G4", "beats": 1, "lyric": "-"},
        {"pitch": "rest", "beats": 1},
        {"pitch": "C5", "beats": 2, "lyric": "world", "technique": "whistle"}
    ]));
    let (notes, syl) = s.timeline().unwrap();
    assert_eq!(notes.len(), 5);
    assert!((notes[4].start_s - 2.0).abs() < 1e-9 && (notes[4].dur_s - 1.0).abs() < 1e-9);
    assert_eq!(
        syl.iter().map(|x| x.text.as_str()).collect::<Vec<_>>(),
        vec!["hel", "lo", "world"]
    );
    assert!(
        (syl[1].start_s - 0.5).abs() < 1e-9 && (syl[1].end_s - 1.5).abs() < 1e-9,
        "melisma extends 'lo'"
    );
    assert_eq!(notes[2].syllable, Some(1));
    assert_eq!(notes[3].midi, None);
}

#[test]
fn contour_vibrato_glide() {
    let s = score(json!([
        {"pitch": "A4", "beats": 2},
        {"pitch": "A5", "beats": 2, "glide": true, "vibrato": 1.0},
        {"pitch": "C4", "beats": 1, "technique": "breath"}
    ]));
    let c = s.f0_contour(10.0).unwrap();
    assert_eq!(c.len(), 250);
    assert!((c[50] - 440.0).abs() < 0.01);
    // Glide: first frame of the second note starts at the previous pitch.
    assert!((c[100] - 440.0).abs() < 1.0, "glide start {}", c[100]);
    assert!((c[108] - 880.0).abs() < 1.0, "glide end {}", c[108]);
    // Vibrato swings around 880 by up to 50 cents.
    let seg = &c[120..200];
    let (mn, mx) = seg.iter().fold((f32::MAX, f32::MIN), |(a, b), &v| (a.min(v), b.max(v)));
    assert!(mn < 870.0 && mx > 890.0 && mx < 906.0, "{mn} {mx}");
    // Breath is unvoiced.
    assert!(c[200..].iter().all(|&v| v == 0.0));
}

#[test]
fn guide_tone_round_trip() {
    // The guide tone sung back through the YIN estimator gives the written pitches.
    let s = score(json!([
        {"pitch": "A3", "beats": 2, "lyric": "la"},
        {"pitch": "E4", "beats": 2, "lyric": "la", "technique": "hum"},
        {"pitch": "A4", "beats": 2, "lyric": "la", "technique": "whistle"}
    ]));
    let sr = 16_000;
    let pcm = s.render_guide(sr).unwrap();
    assert_eq!(pcm.len(), 3 * sr as usize);
    let f0 = estimate_f0(&pcm, sr).unwrap();
    let per = f0.len() / 3;
    for (k, want) in [220.0f32, 329.63, 440.0].iter().enumerate() {
        let mid = &f0[k * per + per / 4..k * per + 3 * per / 4];
        let voiced: Vec<f32> = mid.iter().flatten().copied().collect();
        assert!(voiced.len() * 10 > mid.len() * 9, "note {k} mostly voiced");
        let mut v = voiced.clone();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let med = v[v.len() / 2];
        assert!((med - want).abs() / want < 0.02, "note {k}: {med} vs {want}");
    }
    let wav = wav_bytes(&pcm, sr).unwrap();
    assert_eq!(&wav[..4], b"RIFF");
    assert_eq!(&wav[8..16], b"WAVEfmt ");
    assert_eq!(wav.len(), 44 + pcm.len() * 2);
    assert_eq!(
        u32::from_le_bytes(wav[40..44].try_into().unwrap()) as usize,
        pcm.len() * 2
    );
}

fn keypair() -> Ed25519KeyPair {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
}

fn consent(kp: &Ed25519KeyPair, uses: &[&str], expires_ms: i64) -> (Consent, String) {
    let c = Consent {
        kind: CONSENT_KIND.into(),
        voice_id: "ada".into(),
        speaker: "Ada (test speaker)".into(),
        granted_to: "this-pc".into(),
        uses: uses.iter().map(|s| s.to_string()).collect(),
        expires_ms,
        public_key: hexs(kp.public_key().as_ref()),
    };
    let sig = hexs(kp.sign(&c.signing_bytes()).as_ref());
    (c, sig)
}

fn far() -> i64 {
    4_102_444_800_000 // 2100-01-01
}

fn sine(hz: f64, secs: f64, sr: u32) -> Vec<i16> {
    (0..(secs * sr as f64) as usize)
        .map(|i| ((i as f64 * 2.0 * std::f64::consts::PI * hz / sr as f64).sin() * 12000.0) as i16)
        .collect()
}

#[test]
fn consent_is_required_and_checked() {
    let d = tmp("consent");
    let mut b = Body::create(&d).unwrap();
    let kp = keypair();
    let (c, sig) = consent(&kp, &["singing", "measure"], far());
    // Tampered terms.
    let mut wider = c.clone();
    wider.uses.push("speech".into());
    assert_eq!(add_voice(&mut b, &wider, &sig).err().unwrap(), "bad_signature");
    // Signed by someone else.
    let other = keypair();
    let forged = hexs(other.sign(&c.signing_bytes()).as_ref());
    assert_eq!(add_voice(&mut b, &c, &forged).err().unwrap(), "bad_signature");
    // Expired.
    let (old, osig) = consent(&kp, &["singing"], 1_000);
    assert_eq!(add_voice(&mut b, &old, &osig).err().unwrap(), "consent_expired");
    let (badu, bsig) = consent(&kp, &["clone-anyone"], far());
    assert_eq!(add_voice(&mut b, &badu, &bsig).err().unwrap(), "bad_consent");
    add_voice(&mut b, &c, &sig).unwrap();
    assert_eq!(authorize(&b, "ada", "speech").err().unwrap(), "use_not_granted");
    assert!(authorize(&b, "ada", "singing").is_ok());
    // A different key cannot take over the voice id.
    let (takeover, tsig) = consent(&other, &["speech"], far());
    assert_eq!(add_voice(&mut b, &takeover, &tsig).err().unwrap(), "key_mismatch");
    // Editing the stored record to widen consent is caught (signature re-checked on every use).
    let mut row: serde_json::Value = serde_json::from_str(b.stores().unwrap().get_text(KIND, "ada").unwrap()).unwrap();
    row[0]["uses"] = json!(["singing", "measure", "speech"]);
    b.stores_write(vec![RecSet::put(KIND, "ada", row)]).unwrap();
    assert_eq!(authorize(&b, "ada", "speech").err().unwrap(), "bad_signature");
    assert_eq!(list(&b).unwrap(), ["ada"]);
    drop(b);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn measure_fit_revoke_and_no_audio_stored() {
    let d = tmp("measure");
    let kp = keypair();
    let (c, sig) = consent(&kp, &["singing", "measure"], far());
    let sr = 16_000;
    {
        let mut b = Body::create(&d).unwrap();
        add_voice(&mut b, &c, &sig).unwrap();
        let s = score(json!([{"pitch": "C4", "beats": 1}]));
        assert_eq!(fit(&b, "ada", &s).err().unwrap(), "not_measured");
        // A "recording": a glide-free low phrase 150..300 Hz.
        let mut pcm = sine(150.0, 1.0, sr);
        pcm.extend(sine(220.0, 1.0, sr));
        pcm.extend(sine(300.0, 1.0, sr));
        let v = measure(&mut b, "ada", &pcm, sr).unwrap();
        let (lo, hi) = (v.low_hz.unwrap(), v.high_hz.unwrap());
        assert!((lo - 150.0).abs() < 5.0 && (hi - 300.0).abs() < 6.0, "{lo} {hi}");
        // A melody written an octave too high (C5..G5 = 523..784 Hz) is moved down to fit.
        let melody = score(
            json!([{"pitch": "C5", "beats": 1}, {"pitch": "E5", "beats": 1}, {"pitch": "G5", "beats": 1}, {"pitch": "rest", "beats": 1}]),
        );
        let f = fit(&b, "ada", &melody).unwrap();
        assert!(f.out_of_range.is_empty(), "{f:?}");
        assert!(f.transpose <= -12 && f.transpose >= -21, "{f:?}");
        // Silence is not a voice.
        assert_eq!(
            measure(&mut b, "ada", &vec![0i16; sr as usize], sr).err().unwrap(),
            "no_voice"
        );
        // A renewal by the same key keeps the measurements.
        let (c2, sig2) = consent(&kp, &["singing", "measure", "speech"], far());
        add_voice(&mut b, &c2, &sig2).unwrap();
        assert_eq!(get(&b, "ada").unwrap().low_hz, Some(lo));
    }
    // No PCM run of the recording anywhere in the body folder.
    let probe: Vec<u8> = sine(220.0, 0.01, sr)[20..52]
        .iter()
        .flat_map(|s| s.to_le_bytes())
        .collect();
    for e in std::fs::read_dir(&d).unwrap() {
        let p = e.unwrap().path();
        if p.is_file() {
            let raw = std::fs::read(&p).unwrap();
            assert!(
                !raw.windows(probe.len()).any(|w| w == probe.as_slice()),
                "audio must not be stored"
            );
        }
    }
    let mut b = Body::open_rw(&d).unwrap();
    revoke(&mut b, "ada").unwrap();
    assert_eq!(get(&b, "ada").err().unwrap(), "unknown_voice");
    assert_eq!(revoke(&mut b, "ada").err().unwrap(), "unknown_voice");
    drop(b);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn extended_range_reported() {
    // Whistle register above any human singer: reported, not refused (synthetic voices may use it).
    let s = score(json!([{"pitch": "C7", "beats": 1, "technique": "whistle"}, {"pitch": "C4", "beats": 1}]));
    let f = fit_range(&s, 20.0, 5000.0).unwrap();
    assert_eq!(f.transpose, 0);
    assert_eq!(f.extended, vec![0]);
}
