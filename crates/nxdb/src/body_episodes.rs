// =============================================================================
// File: crates/nxdb/src/body_episodes.rs
// Purpose: NXDB-58.6 visual episodes and NXDB-58.8 sound events (EMB-6 / EMB-8 of nexus-embodb carried into NXDB,
//          plan section 2.16): perception memory for an embodied agent, "have I seen this before, and what happened
//          then?" and "what is that sound?". Same rules, bounds, error codes and answers as nexus-embodb
//          `episodes.rs`. What NXDB changes: keyframes and labelled sounds are records of the body's hash-chained
//          journal (verified with the body, readable as of a past moment) instead of rows in a separate SQLite file,
//          and a kept frame, its stream summary and the id counter are ONE journal record.
//
//          - Visual keyframes (EMB-6). A grayscale frame becomes the atlas's 64-bit difference hash. A frame is kept
//            only when it is surprising: at least `surprise_bits` from the last kept frame of the same stream. Each
//            keyframe can carry links (atlas state, task id) and a short note. `recall` finds the nearest earlier
//            keyframes by Hamming distance.
//          - Sound events (EMB-8). A clip becomes a fingerprint: per 64 ms frame, the 3 strongest of 32 log-spaced
//            bands (100 Hz..7 kHz) of a Hann-windowed FFT, as a 32-bit mask. A person labels a sound once; later
//            clips are matched by the best time alignment of mask overlap.
// Inputs:  frames, clips, labels and notes from an agent or a sensor (UNTRUSTED).
// Outputs: keep/skip verdicts, recalled keyframes, sound matches.
// Store layout (records):
//   `ep_kf`  `<stream>/<id:016x>` -> `["<dhash:016x>", at_ms, atlas_state|null, task|null, note|null]`
//            (dhash first, so recall reads it straight from the JSON text without decoding the rest)
//   `ep_st`  `<stream>` -> `[last_id, "<last dhash:016x>", kept, oldest_id]`
//   `ep_snd` `<label>` -> `[seq, frames, created_ms, "<masks: little-endian u32s, lower-case hex>"]`
//   `ep_meta` `ids` -> `[next keyframe id, next sound seq]`
// Security controls:
//   - Privacy (CWE-359): no pixels and no audio are stored, only 64-bit hashes and band masks; notes <= 512 bytes.
//   - Input validation (CWE-20): streams `[A-Za-z0-9._:-]{1,64}` (`bad_stream`); atlas state 32 hex; labels 1..128
//     printable bytes; sample rate 8..48 kHz; frames checked by the atlas hash (`bad_frame`).
//   - Bounds (CWE-400, CWE-770): frame <= 16 MiB (atlas); clip <= 30 s; <= 100,000 keyframes per stream (oldest
//     dropped in the same record); <= 10,000 labelled sounds; reference fingerprints <= 10 s; recall <= 100.
//     The body's own cap (500,000 entries) also holds.
//   - Fail closed (CWE-20): a stored value that does not decode is `damaged_episode`.
// Dependencies: serde_json (pinned); body_atlas (dhash), body_receipts (now_ms, printable), body_records.
// =============================================================================

use serde::Serialize;

use crate::body::Body;
use crate::body_atlas::dhash;
use crate::body_receipts::{now_ms, printable};
use crate::body_records::{RecSet, Records, RecordsView};

/// Records kind of the keyframes.
pub const KIND_KEYFRAME: &str = "ep_kf";
/// Records kind of the per-stream summaries.
pub const KIND_STREAM: &str = "ep_st";
/// Records kind of the labelled sounds.
pub const KIND_SOUND: &str = "ep_snd";
/// Records kind of the id counters.
pub const KIND_META: &str = "ep_meta";
/// Default surprise threshold (bits of 64) for keeping a keyframe.
pub const DEFAULT_SURPRISE_BITS: u32 = 10;
/// Most keyframes per stream.
pub const MAX_KEYFRAMES_PER_STREAM: u64 = 100_000;
/// Most labelled sounds.
pub const MAX_SOUNDS: usize = 10_000;
/// Longest clip analysed (seconds).
pub const MAX_CLIP_SECONDS: usize = 30;
/// Longest stored reference fingerprint (frames, ~10 s at 64 ms).
pub const MAX_REF_FRAMES: usize = 160;
const FFT_N: usize = 1024;
const BANDS: usize = 32;
const DAMAGED: &str = "damaged_episode";

/// A stored keyframe (nexus-embodb `Keyframe`).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Keyframe {
    pub id: i64,
    pub stream: String,
    pub at_ms: i64,
    pub dhash: String,
    pub atlas_state: Option<String>,
    pub task: Option<i64>,
    pub note: Option<String>,
    /// Distance to the query (recall only).
    pub distance: Option<u32>,
}

/// What `see` did with a frame (nexus-embodb `SeeResult`).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SeeResult {
    /// The frame was surprising and was kept.
    pub kept: bool,
    pub id: Option<i64>,
    /// Bits changed since the last kept frame of the stream (64 for the first).
    pub surprise: u32,
}

/// A sound match (nexus-embodb `SoundMatch`).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SoundMatch {
    pub label: String,
    /// Mean overlap of the strongest bands at the best alignment, 0..1.
    pub score: f64,
}

/// A grayscale frame, row major, one byte per pixel.
#[derive(Debug, Clone, Copy)]
pub struct Frame<'a> {
    pub gray: &'a [u8],
    pub width: usize,
    pub height: usize,
}

/// What the agent was doing when it saw a frame (all optional).
#[derive(Debug, Clone, Copy, Default)]
pub struct Links<'a> {
    /// Atlas state id (32 lower- or upper-case hex characters).
    pub atlas_state: Option<&'a str>,
    pub task: Option<i64>,
    /// Up to 512 printable bytes.
    pub note: Option<&'a str>,
}

/// Per-stream summary: last kept hash, number kept, oldest id still kept (the stored form also holds the last id).
#[derive(Debug, Clone, Copy)]
struct StreamSum {
    last_h: u64,
    kept: u64,
    oldest: i64,
}

fn check_stream(s: &str) -> Result<(), String> {
    let ok = !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c));
    if ok {
        Ok(())
    } else {
        Err("bad_stream".into())
    }
}

fn kf_key(stream: &str, id: i64) -> String {
    format!("{stream}/{id:016x}")
}

/// Parses a 16-digit lower-case hex hash. SECURITY: exact length and digits only, else damaged (fail closed).
fn parse_h(s: &str) -> Result<u64, String> {
    if s.len() != 16 {
        return Err(DAMAGED.into());
    }
    u64::from_str_radix(s, 16).map_err(|_| DAMAGED.to_string())
}

fn meta(r: &Records) -> Result<(i64, i64), String> {
    match r.get_text(KIND_META, "ids") {
        None => Ok((1, 1)),
        Some(t) => {
            let (a, b): (i64, i64) = serde_json::from_str(t).map_err(|_| DAMAGED.to_string())?;
            if a < 1 || b < 1 {
                return Err(DAMAGED.into());
            }
            Ok((a, b))
        }
    }
}

fn stream_sum(r: &Records, stream: &str) -> Result<Option<StreamSum>, String> {
    let Some(t) = r.get_text(KIND_STREAM, stream) else {
        return Ok(None);
    };
    let (last_id, h, kept, oldest): (i64, String, u64, i64) =
        serde_json::from_str(t).map_err(|_| DAMAGED.to_string())?;
    if kept == 0 || oldest > last_id {
        return Err(DAMAGED.into());
    }
    Ok(Some(StreamSum {
        last_h: parse_h(&h)?,
        kept,
        oldest,
    }))
}

/// Offers a frame of `stream`; keeps it only when it differs from the stream's last kept frame by at least
/// `surprise_bits` bits (the first frame of a stream is always kept). A kept frame, the stream summary, the id
/// counter and (past 100,000) the drop of the stream's oldest keyframe are ONE journal record.
///
/// # Errors
/// `bad_stream`, `bad_note` (note or atlas state), `bad_frame`, `damaged_episode`, store errors.
pub fn see(
    body: &mut Body,
    stream: &str,
    frame: Frame<'_>,
    links: Links<'_>,
    surprise_bits: u32,
) -> Result<SeeResult, String> {
    see_at(body, stream, frame, links, surprise_bits, now_ms())
}

/// [`see`] with the caller's clock (tests and replays).
///
/// # Errors
/// As [`see`].
pub fn see_at(
    body: &mut Body,
    stream: &str,
    frame: Frame<'_>,
    links: Links<'_>,
    surprise_bits: u32,
    now: i64,
) -> Result<SeeResult, String> {
    check_stream(stream)?;
    // SECURITY: note and atlas link checked before anything is hashed or written (CWE-20), as embodb.
    if links.note.is_some_and(|n| !printable(n, 512))
        || links
            .atlas_state
            .is_some_and(|s| s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("bad_note".into());
    }
    let h = dhash(frame.gray, frame.width, frame.height)?;
    body.stores_change(|r| {
        let sum = stream_sum(r, stream)?;
        let surprise = sum.map_or(64, |s| (s.last_h ^ h).count_ones());
        if sum.is_some() && surprise < surprise_bits {
            return Ok((
                SeeResult {
                    kept: false,
                    id: None,
                    surprise,
                },
                Vec::new(),
            ));
        }
        let (id, snd) = meta(r)?;
        let v = serde_json::json!([format!("{h:016x}"), now, links.atlas_state, links.task, links.note]);
        let mut sets = vec![
            RecSet::put(KIND_KEYFRAME, &kf_key(stream, id), v),
            RecSet::put(
                KIND_META,
                "ids",
                serde_json::json!([id.checked_add(1).ok_or(DAMAGED)?, snd]),
            ),
        ];
        let (mut kept, mut oldest) = sum.map_or((0, id), |s| (s.kept, s.oldest));
        kept += 1;
        // SECURITY: bounded history per stream (CWE-770): past the cap the oldest keyframe goes in the same record.
        if kept > MAX_KEYFRAMES_PER_STREAM {
            sets.push(RecSet::del(KIND_KEYFRAME, &kf_key(stream, oldest)));
            kept -= 1;
            let prefix = format!("{stream}/");
            let mut it = r.scan_text(KIND_KEYFRAME, &prefix).map(|(k, _)| k);
            // The entry after the dropped one (keys sort by id inside a stream).
            let _dropped = it.next();
            oldest = match it.next() {
                Some(k) => i64::from_str_radix(&k[prefix.len()..], 16).map_err(|_| DAMAGED.to_string())?,
                None => id,
            };
        }
        let st = serde_json::json!([id, format!("{h:016x}"), kept, oldest]);
        sets.push(RecSet::put(KIND_STREAM, stream, st));
        Ok((
            SeeResult {
                kept: true,
                id: Some(id),
                surprise,
            },
            sets,
        ))
    })
}

/// Decodes one keyframe entry.
fn keyframe(key: &str, text: &str, distance: Option<u32>) -> Result<Keyframe, String> {
    let (stream, id) = key.rsplit_once('/').ok_or(DAMAGED)?;
    let id = i64::from_str_radix(id, 16).map_err(|_| DAMAGED.to_string())?;
    let (h, at_ms, atlas_state, task, note): (String, i64, Option<String>, Option<i64>, Option<String>) =
        serde_json::from_str(text).map_err(|_| DAMAGED.to_string())?;
    parse_h(&h)?;
    Ok(Keyframe {
        id,
        stream: stream.to_string(),
        at_ms,
        dhash: h,
        atlas_state,
        task,
        note,
        distance,
    })
}

/// The hash at the start of a keyframe's JSON text (`["<16 hex>",...`), read without decoding the rest.
fn text_hash(text: &str) -> Result<u64, String> {
    let s = text.get(2..18).ok_or(DAMAGED)?;
    if !text.starts_with("[\"") || text.as_bytes().get(18) != Some(&b'"') {
        return Err(DAMAGED.into());
    }
    parse_h(s)
}

/// Earlier keyframes (any stream) within `radius` bits of the frame, nearest first (ties: newest first), at most
/// `min(limit, 100)`.
///
/// # Errors
/// `bad_frame`, `damaged_episode`, store errors.
pub fn recall(body: &Body, frame: Frame<'_>, radius: u32, limit: usize) -> Result<Vec<Keyframe>, String> {
    let h = dhash(frame.gray, frame.width, frame.height)?;
    let r = body.stores()?;
    // One pass over the hashes only; the few hits are decoded afterwards.
    let mut hits: Vec<(u32, i64, &str, &str)> = Vec::new();
    for (k, t) in r.scan_text(KIND_KEYFRAME, "") {
        let d = (text_hash(t)? ^ h).count_ones();
        if d <= radius {
            let id = i64::from_str_radix(k.rsplit_once('/').ok_or(DAMAGED)?.1, 16).map_err(|_| DAMAGED.to_string())?;
            hits.push((d, id, k, t));
        }
    }
    hits.sort_by_key(|x| (x.0, -x.1));
    hits.truncate(limit.min(100));
    hits.into_iter().map(|(d, _, k, t)| keyframe(k, t, Some(d))).collect()
}

/// Number of keyframes kept for `stream` (0 for an unknown or invalid stream, as embodb's count query).
///
/// # Errors
/// `damaged_episode`, store errors.
pub fn count(body: &Body, stream: &str) -> Result<i64, String> {
    if check_stream(stream).is_err() {
        return Ok(0);
    }
    Ok(stream_sum(body.stores()?, stream)?.map_or(0, |s| i64::try_from(s.kept).unwrap_or(i64::MAX)))
}

/// Keyframes of one stream, oldest first, at most `limit` (NXDB addition: embodb has no listing).
///
/// # Errors
/// `bad_stream`, `damaged_episode`, store errors.
pub fn list_stream(body: &Body, stream: &str, limit: usize) -> Result<Vec<Keyframe>, String> {
    check_stream(stream)?;
    let prefix = format!("{stream}/");
    body.stores()?
        .scan_text(KIND_KEYFRAME, &prefix)
        .take(limit)
        .map(|(k, t)| keyframe(k, t, None))
        .collect()
}

fn masks_hex(masks: &[u32]) -> String {
    let mut s = String::with_capacity(masks.len() * 8);
    for m in masks {
        for b in m.to_le_bytes() {
            s.push_str(&format!("{b:02x}"));
        }
    }
    s
}

fn masks_from_hex(s: &str) -> Result<Vec<u32>, String> {
    // SECURITY: whole 4-byte masks only, lower-case hex digits only, at most MAX_REF_FRAMES (fail closed, CWE-20).
    let b = s.as_bytes();
    if !b.len().is_multiple_of(8) || b.len() / 8 > MAX_REF_FRAMES {
        return Err(DAMAGED.into());
    }
    let nib = |c: u8| -> Result<u32, String> {
        match c {
            b'0'..=b'9' => Ok(u32::from(c - b'0')),
            b'a'..=b'f' => Ok(u32::from(c - b'a' + 10)),
            _ => Err(DAMAGED.into()),
        }
    };
    b.as_chunks::<8>()
        .0
        .iter()
        .map(|c| {
            // Little-endian bytes, each written high nibble first.
            let mut m = 0u32;
            for (k, pair) in c.as_chunks::<2>().0.iter().enumerate() {
                m |= ((nib(pair[0])? << 4) | nib(pair[1])?) << (8 * k);
            }
            Ok(m)
        })
        .collect()
}

type SoundEntry = (i64, usize, i64, String);

fn sound(text: &str) -> Result<SoundEntry, String> {
    serde_json::from_str(text).map_err(|_| DAMAGED.to_string())
}

/// Labels a sound from a clip (the first 10 s are kept as band masks; the audio is not stored). Labelling an
/// existing label replaces its masks and keeps its place and first time, as embodb's upsert.
///
/// # Errors
/// `bad_label`, `too_many_sounds`, `silent`, `bad_rate`, `too_long`, `damaged_episode`, store errors.
pub fn learn_sound(body: &mut Body, label: &str, pcm: &[i16], sample_rate: u32) -> Result<usize, String> {
    if !printable(label, 128) {
        return Err("bad_label".into());
    }
    let n = body.stores()?.count(KIND_SOUND);
    if n >= MAX_SOUNDS {
        return Err("too_many_sounds".into());
    }
    let mut masks = fingerprint(pcm, sample_rate)?;
    masks.truncate(MAX_REF_FRAMES);
    if masks.iter().all(|m| *m == 0) {
        return Err("silent".into());
    }
    let hexm = masks_hex(&masks);
    let frames = masks.len();
    body.stores_change(|r| {
        let (kid, seq) = meta(r)?;
        let mut sets = Vec::new();
        let (s, created) = match r.get_text(KIND_SOUND, label) {
            Some(t) => {
                let (s, _, c, _) = sound(t)?;
                (s, c)
            }
            None => {
                sets.push(RecSet::put(
                    KIND_META,
                    "ids",
                    serde_json::json!([kid, seq.checked_add(1).ok_or(DAMAGED)?]),
                ));
                (seq, now_ms())
            }
        };
        sets.push(RecSet::put(
            KIND_SOUND,
            label,
            serde_json::json!([s, frames, created, hexm]),
        ));
        Ok((frames, sets))
    })
}

/// Labelled sounds matching a clip with score >= `min_score` (0..1), best first (ties: first labelled first).
///
/// # Errors
/// `bad_rate`, `too_long`, `damaged_episode`, store errors.
pub fn hear(body: &Body, pcm: &[i16], sample_rate: u32, min_score: f64) -> Result<Vec<SoundMatch>, String> {
    let q = fingerprint(pcm, sample_rate)?;
    let mut out: Vec<(i64, SoundMatch)> = Vec::new();
    for (label, t) in body.stores()?.scan_text(KIND_SOUND, "") {
        let (seq, _, _, m) = sound(t)?;
        let score = align_score(&q, &masks_from_hex(&m)?);
        if score >= min_score {
            out.push((
                seq,
                SoundMatch {
                    label: label.to_string(),
                    score,
                },
            ));
        }
    }
    // embodb scans in row order (first labelled first) and sorts stably by score.
    out.sort_by_key(|x| x.0);
    out.sort_by(|a, b| b.1.score.partial_cmp(&a.1.score).unwrap_or(std::cmp::Ordering::Equal));
    Ok(out.into_iter().map(|x| x.1).collect())
}

/// Labelled sounds, sorted by label (NXDB addition: embodb has no listing): (label, frames, created_ms).
///
/// # Errors
/// `damaged_episode`, store errors.
pub fn sounds(body: &Body) -> Result<Vec<(String, usize, i64)>, String> {
    body.stores()?
        .scan_text(KIND_SOUND, "")
        .map(|(l, t)| sound(t).map(|(_, f, c, _)| (l.to_string(), f, c)))
        .collect()
}

/// Forgets a labelled sound (the masks stay in the journal's history until `Body::trim`).
///
/// # Errors
/// `unknown_sound`, store errors.
pub fn forget_sound(body: &mut Body, label: &str) -> Result<(), String> {
    body.stores_change(|r| {
        if r.get_text(KIND_SOUND, label).is_none() {
            return Err("unknown_sound".into());
        }
        Ok(((), vec![RecSet::del(KIND_SOUND, label)]))
    })
}

/// Best alignment of the shorter fingerprint inside the longer: mean of |a & b| / 3 over voiced frames.
fn align_score(a: &[u32], b: &[u32]) -> f64 {
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    if short.is_empty() {
        return 0.0;
    }
    let mut best = 0.0f64;
    for off in 0..=(long.len() - short.len()) {
        let mut sum = 0.0;
        let mut n = 0usize;
        for (k, m) in short.iter().enumerate() {
            let o = long[off + k];
            if *m == 0 && o == 0 {
                continue;
            }
            n += 1;
            sum += f64::from((m & o).count_ones()) / 3.0;
        }
        if n > 0 {
            best = best.max(sum / n as f64);
        }
    }
    best
}

/// In-place radix-2 FFT (real and imaginary parts), length a power of two. Same arithmetic order as nexus-embodb,
/// so fingerprints are equal bit for bit.
fn fft(re: &mut [f64], im: &mut [f64]) {
    let n = re.len();
    let mut j = 0;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j |= bit;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= n {
        let ang = -2.0 * std::f64::consts::PI / len as f64;
        for start in (0..n).step_by(len) {
            for k in 0..len / 2 {
                let (wr, wi) = ((ang * k as f64).cos(), (ang * k as f64).sin());
                let (a, b) = (start + k, start + k + len / 2);
                let (xr, xi) = (re[b] * wr - im[b] * wi, re[b] * wi + im[b] * wr);
                re[b] = re[a] - xr;
                im[b] = im[a] - xi;
                re[a] += xr;
                im[a] += xi;
            }
        }
        len <<= 1;
    }
}

/// Band-peak fingerprint: per frame (1024-sample Hann window, hop 64 ms), a 32-bit mask of the 3 strongest of 32
/// log-spaced bands between 100 Hz and min(7 kHz, Nyquist). Quiet frames give mask 0.
///
/// # Errors
/// `bad_rate` (8..48 kHz), `too_long` (> 30 s).
pub fn fingerprint(pcm: &[i16], sample_rate: u32) -> Result<Vec<u32>, String> {
    if !(8_000..=48_000).contains(&sample_rate) {
        return Err("bad_rate".into());
    }
    // SECURITY: bounded work per call (CWE-400).
    if pcm.len() > MAX_CLIP_SECONDS * sample_rate as usize {
        return Err("too_long".into());
    }
    let sr = f64::from(sample_rate);
    let hop = (sr * 0.064) as usize;
    let hi = 7000f64.min(sr / 2.0 - 50.0);
    let edges: Vec<usize> = (0..=BANDS)
        .map(|b| {
            let f = 100.0 * (hi / 100.0).powf(b as f64 / BANDS as f64);
            ((f * FFT_N as f64 / sr).round() as usize).clamp(1, FFT_N / 2)
        })
        .collect();
    let window: Vec<f64> = (0..FFT_N)
        .map(|i| 0.5 - 0.5 * (2.0 * std::f64::consts::PI * i as f64 / FFT_N as f64).cos())
        .collect();
    let mut out = Vec::new();
    let mut start = 0;
    while start + FFT_N <= pcm.len() {
        let mut re: Vec<f64> = (0..FFT_N)
            .map(|i| f64::from(pcm[start + i]) / 32768.0 * window[i])
            .collect();
        let mut im = vec![0f64; FFT_N];
        let energy: f64 = re.iter().map(|v| v * v).sum::<f64>() / FFT_N as f64;
        if energy < 1e-6 {
            out.push(0);
            start += hop;
            continue;
        }
        fft(&mut re, &mut im);
        let mut bands: Vec<(f64, usize)> = (0..BANDS)
            .map(|b| {
                let (lo, hi) = (edges[b], edges[b + 1].max(edges[b] + 1));
                let e: f64 = (lo..hi).map(|k| re[k] * re[k] + im[k] * im[k]).sum::<f64>() / (hi - lo) as f64;
                (e, b)
            })
            .collect();
        bands.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        out.push(bands.iter().take(3).fold(0u32, |m, (_, b)| m | (1 << b)));
        start += hop;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(seed: u8) -> Vec<u8> {
        (0..64 * 48)
            .map(|i: usize| ((i * 7 + usize::from(seed) * 31) % 251) as u8)
            .collect()
    }

    fn tone(hz: f64, secs: f64, sr: u32) -> Vec<i16> {
        let n = (secs * f64::from(sr)) as usize;
        (0..n)
            .map(|i| ((2.0 * std::f64::consts::PI * hz * i as f64 / f64::from(sr)).sin() * 12_000.0) as i16)
            .collect()
    }

    fn body(tag: &str) -> (std::path::PathBuf, Body) {
        let d = std::env::temp_dir().join(format!("nxdb-episodes-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let b = Body::create(&d).unwrap();
        (d, b)
    }

    #[test]
    fn emb6_keyframes_kept_on_surprise_and_recalled() {
        let (d, mut b) = body("kf");
        let f0 = frame(0);
        fn fr(g: &[u8]) -> Frame<'_> {
            Frame {
                gray: g,
                width: 64,
                height: 48,
            }
        }
        let first = see(
            &mut b,
            "cam",
            fr(&f0),
            Links {
                note: Some("start"),
                ..Links::default()
            },
            10,
        )
        .unwrap();
        assert!(first.kept && first.surprise == 64 && first.id == Some(1));
        let again = see(&mut b, "cam", fr(&f0), Links::default(), 10).unwrap();
        assert!(!again.kept && again.surprise == 0);
        let f1: Vec<u8> = f0.iter().rev().copied().collect();
        let other = see(
            &mut b,
            "cam",
            fr(&f1),
            Links {
                task: Some(7),
                ..Links::default()
            },
            10,
        )
        .unwrap();
        assert!(other.kept, "{other:?}");
        assert_eq!(count(&b, "cam").unwrap(), 2);
        assert_eq!(count(&b, "nope").unwrap(), 0);
        let hits = recall(&b, fr(&f0), 0, 5).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].note.as_deref(), Some("start"));
        assert_eq!(hits[0].distance, Some(0));
        assert_eq!(
            see(&mut b, "bad/stream", fr(&f0), Links::default(), 10).unwrap_err(),
            "bad_stream"
        );
        let bad = Links {
            atlas_state: Some("xyz"),
            ..Links::default()
        };
        assert_eq!(see(&mut b, "cam", fr(&f0), bad, 10).unwrap_err(), "bad_note");
        assert_eq!(
            see(
                &mut b,
                "cam",
                Frame {
                    gray: &f0,
                    width: 10,
                    height: 10
                },
                Links::default(),
                10
            )
            .unwrap_err(),
            "bad_frame"
        );
        // Reopen: the stream summary and ids continue.
        drop(b);
        let mut b = Body::open_rw(&d).unwrap();
        let f2: Vec<u8> = f0.iter().map(|v| v.wrapping_mul(3)).collect();
        let r = see(&mut b, "cam", fr(&f2), Links::default(), 1).unwrap();
        assert_eq!(r.id, Some(3));
        assert_eq!(list_stream(&b, "cam", 10).unwrap().len(), 3);
        drop(b);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn emb8_sounds_labelled_once_and_heard() {
        let (d, mut b) = body("snd");
        let sr = 16_000;
        assert!(learn_sound(&mut b, "chime", &tone(880.0, 1.0, sr), sr).unwrap() > 0);
        learn_sound(&mut b, "hum", &tone(150.0, 1.0, sr), sr).unwrap();
        let m = hear(&b, &tone(880.0, 0.6, sr), sr, 0.5).unwrap();
        assert_eq!(m[0].label, "chime");
        assert!(m[0].score > 0.9);
        assert_eq!(
            learn_sound(&mut b, "quiet", &vec![0; 16_000], sr).unwrap_err(),
            "silent"
        );
        assert_eq!(
            learn_sound(&mut b, "", &tone(880.0, 1.0, sr), sr).unwrap_err(),
            "bad_label"
        );
        assert_eq!(
            learn_sound(&mut b, "x", &tone(880.0, 1.0, 4_000), 4_000).unwrap_err(),
            "bad_rate"
        );
        assert_eq!(
            learn_sound(&mut b, "x", &tone(880.0, 31.0, 8_000), 8_000).unwrap_err(),
            "too_long"
        );
        assert_eq!(sounds(&b).unwrap().len(), 2);
        forget_sound(&mut b, "chime").unwrap();
        assert_eq!(forget_sound(&mut b, "chime").unwrap_err(), "unknown_sound");
        assert!(hear(&b, &tone(880.0, 0.6, sr), sr, 0.9).unwrap().is_empty());
        // Masks round trip exactly through the hex form.
        let fp = fingerprint(&tone(440.0, 0.5, sr), sr).unwrap();
        assert_eq!(masks_from_hex(&masks_hex(&fp)).unwrap(), fp);
        drop(b);
        let _ = std::fs::remove_dir_all(&d);
    }
}
