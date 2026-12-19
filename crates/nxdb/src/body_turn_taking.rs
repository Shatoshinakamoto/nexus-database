// =============================================================================
// File: crates/nxdb/src/body_turn_taking.rs
// Purpose: NXDB-58.33 (EMB-33 of nexus-embodb carried into NXDB, plan section 2.16): turn-taking memory for realtime
//          voice. Per speaker it learns how long a mid-sentence hesitation lasts (an EMA ceiling) and how long a
//          finished turn's pause is, and turns that into the silence a voice loop waits before it speaks. embodb's
//          study (emb-part2-studies.md): premature interruptions 50.0 % -> 1.7 % with about half the turn-end wait
//          of a fixed 800 ms timer. Same rule, bounds, error codes and answers as nexus-embodb `turn_taking.rs`.
//          What NXDB changes: each observed pause is a `rec` record of the body's hash-chained journal (verified with
//          the body, readable as of a past moment) instead of a row in a separate SQLite file.
// Inputs:  speaker labels (caller-chosen, UNTRUSTED) and measured pause lengths from a VAD.
// Outputs: a speaker's cadence and the live verdict on a pause (`hold_floor` or `yield_turn`).
// Store layout (records kind `turn`): key `<speaker_id>` -> `[mid_ceiling_ms, end_mean_ms, samples, updated_ms]`.
// Security controls:
//   - Input validation (CWE-20): speaker 1..128 printable bytes without control characters (`bad_speaker`).
//   - Bounds (CWE-190): pauses clamped to 20..4,000 ms; ceilings to 150..750, ends to 150..1,500, thresholds to
//     150..900 ms; the sample count saturates. Stored values decoded fail closed (`damaged_turn`).
//   - Privacy (CWE-359): only numbers and the caller's opaque label are stored, never audio or transcripts.
// Dependencies: serde (pinned); body_receipts (shared `printable`, `now_ms`), body_records.
// =============================================================================

use serde::Serialize;

use crate::body::Body;
use crate::body_receipts::{now_ms, printable};
use crate::body_records::{get_as, RecSet};

/// Records kind of the speaker cadences.
pub const KIND: &str = "turn";
/// Mid-utterance hesitation ceiling before any sample (ms), as nexus-embodb.
pub const DEFAULT_CEILING_MS: u32 = 240;
/// Turn-end pause mean before any sample (ms), as nexus-embodb.
const DEFAULT_END_MS: u32 = 500;

/// Live decision on an ongoing pause (nexus-embodb `TurnDecision`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TurnDecision {
    pub speaker_id: String,
    pub observed_pause_ms: u32,
    pub threshold_ms: u32,
    pub action: &'static str,
}

/// Recorded cadence of one speaker (nexus-embodb `SpeakerCadence`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpeakerCadence {
    pub speaker_id: String,
    pub mid_ceiling_ms: u32,
    pub end_mean_ms: u32,
    pub threshold_ms: u32,
    pub samples: u64,
}

/// `bad_speaker` unless 1..=128 printable bytes.
fn check_speaker(s: &str) -> Result<(), String> {
    if printable(s, 128) {
        Ok(())
    } else {
        Err("bad_speaker".into())
    }
}

/// The stored (mid, end, samples) of a speaker, clamped on read as embodb does; defaults when unknown.
fn load(body: &Body, speaker: &str) -> Result<(u32, u32, u64), String> {
    Ok(match get_as::<(i64, i64, i64, i64)>(body.stores()?, KIND, speaker)? {
        Some((m, e, n, _)) => (m.clamp(150, 750) as u32, e.clamp(150, 1_500) as u32, n.max(0) as u64),
        None => (DEFAULT_CEILING_MS, DEFAULT_END_MS, 0),
    })
}

/// Threshold from a mid-utterance ceiling: ceiling + 60 ms, 150..=900.
fn threshold(mid: u32) -> u32 {
    mid.saturating_add(60).clamp(150, 900)
}

/// Updates a speaker's model with an observed pause (`mid_utterance` = the speaker went on talking) and returns the
/// new cadence. One journal record.
///
/// # Errors
/// `bad_speaker`, `damaged_turn`, `read_only`, journal errors.
pub fn record_pause(
    body: &mut Body,
    speaker_id: &str,
    pause_ms: u32,
    mid_utterance: bool,
) -> Result<SpeakerCadence, String> {
    record_pause_at(body, speaker_id, pause_ms, mid_utterance, now_ms())
}

/// [`record_pause`] at `now` (ms since 1970).
///
/// # Errors
/// As [`record_pause`].
pub fn record_pause_at(
    body: &mut Body,
    speaker_id: &str,
    pause_ms: u32,
    mid_utterance: bool,
    now: i64,
) -> Result<SpeakerCadence, String> {
    check_speaker(speaker_id)?;
    // SECURITY: clamped before any arithmetic (CWE-190), as embodb.
    let p = pause_ms.clamp(20, 4_000);
    let (prev_mid, prev_end, samples) = load(body, speaker_id)?;
    let mid = if mid_utterance {
        ((prev_mid * 3 + p + 40) / 4).clamp(150, 750)
    } else {
        prev_mid
    };
    let end = if mid_utterance {
        prev_end
    } else {
        ((prev_end * 3 + p) / 4).clamp(150, 1_500)
    };
    let n = samples.saturating_add(1);
    let v = serde_json::json!([mid, end, n.min(i64::MAX as u64), now]);
    body.stores_write(vec![RecSet::put(KIND, speaker_id, v)])?;
    Ok(SpeakerCadence {
        speaker_id: speaker_id.to_string(),
        mid_ceiling_ms: mid,
        end_mean_ms: end,
        threshold_ms: threshold(mid),
        samples: n,
    })
}

/// A speaker's cadence (defaults for an unknown speaker).
///
/// # Errors
/// `bad_speaker`, `damaged_turn`.
pub fn cadence(body: &Body, speaker_id: &str) -> Result<SpeakerCadence, String> {
    check_speaker(speaker_id)?;
    let (mid, end, samples) = load(body, speaker_id)?;
    Ok(SpeakerCadence {
        speaker_id: speaker_id.to_string(),
        mid_ceiling_ms: mid,
        end_mean_ms: end,
        threshold_ms: threshold(mid),
        samples,
    })
}

/// The silence (ms) to wait before taking the turn.
///
/// # Errors
/// As [`cadence`].
pub fn suggest_wait_ms(body: &Body, speaker_id: &str) -> Result<u32, String> {
    Ok(cadence(body, speaker_id)?.threshold_ms)
}

/// Classifies an ongoing silence of `pause_ms`: `hold_floor` below the speaker's threshold, else `yield_turn`.
///
/// # Errors
/// As [`cadence`].
pub fn classify_pause(body: &Body, speaker_id: &str, pause_ms: u32) -> Result<TurnDecision, String> {
    let threshold_ms = suggest_wait_ms(body, speaker_id)?;
    Ok(TurnDecision {
        speaker_id: speaker_id.to_string(),
        observed_pause_ms: pause_ms,
        threshold_ms,
        action: if pause_ms < threshold_ms {
            "hold_floor"
        } else {
            "yield_turn"
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mirror of the EMB-33 part of nexus-embodb `emb27_to_emb34_remaining_faculties_and_mcp_gate`, plus embodb's
    /// study shape (a thoughtful speaker's long hesitations are held, a crisp speaker gets a short wait), a reopen
    /// and refusals.
    #[test]
    fn emb33_learns_per_speaker_hesitation_and_survives_reopen() {
        let d = std::env::temp_dir().join(format!("nxdb-turn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut b = Body::create(&d).unwrap();
        let fresh = cadence(&b, "thoughtful").unwrap();
        assert_eq!(
            (
                fresh.mid_ceiling_ms,
                fresh.end_mean_ms,
                fresh.threshold_ms,
                fresh.samples
            ),
            (240, 500, 300, 0)
        );
        for _ in 0..8 {
            record_pause(&mut b, "thoughtful", 480, true).unwrap();
        }
        assert_eq!(classify_pause(&b, "thoughtful", 450).unwrap().action, "hold_floor");
        for _ in 0..8 {
            record_pause(&mut b, "crisp", 160, true).unwrap();
            record_pause(&mut b, "crisp", 300, false).unwrap();
        }
        let c = cadence(&b, "crisp").unwrap();
        assert!(c.threshold_ms < 300, "{c:?}");
        assert_eq!(classify_pause(&b, "crisp", 450).unwrap().action, "yield_turn");
        // Clamps: an absurd pause cannot push the ceiling past 750 or the threshold past 900.
        for _ in 0..50 {
            record_pause(&mut b, "x", u32::MAX, true).unwrap();
        }
        assert_eq!(
            (
                cadence(&b, "x").unwrap().mid_ceiling_ms,
                suggest_wait_ms(&b, "x").unwrap()
            ),
            (750, 810)
        );
        for bad in ["", "a\nb", &"s".repeat(129)] {
            assert_eq!(record_pause(&mut b, bad, 100, true).unwrap_err(), "bad_speaker");
            assert_eq!(cadence(&b, bad).unwrap_err(), "bad_speaker");
        }
        let before = cadence(&b, "thoughtful").unwrap();
        drop(b);
        let r = Body::open(&d).unwrap();
        assert_eq!(cadence(&r, "thoughtful").unwrap(), before);
        assert_eq!(before.samples, 8);
        assert!(Body::verify(&d).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }
}
