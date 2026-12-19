// =============================================================================
// File: crates/nxdb/src/snapshot_bench.rs
// Purpose: NXDB-57 benchmark (`nxdb snapshot bench`): is reading a shared store remotely worth it, and does it give
//          the same answers? On one snapshot served on loopback it measures, for the same N questions:
//            local     the snapshot folder opened directly (the reference contexts);
//            range     a cold remote mirror: manifest + router + sliced sketch at open, then only routed
//                      partitions fetched by HTTP range and checked (snapshot::open_remote);
//            context   the server composes, one POST per question (per-prompt retrieval, DBA-12);
//            pull      the whole snapshot downloaded and checked first (snapshot::pull), then local reads;
//            warm      the range mirror re-opened on its filled cache (re-check cost of cached files).
//          Per mode: bytes transferred, time to first answer (open + first question), total time, per-question
//          p50 / p95, contexts identical to local (source, partition root and text of every chunk), verify cost,
//          and for `range` the cumulative bytes after 1, 10, 100 and N questions (where it crosses a full pull).
// Inputs:  a snapshot folder (operator), a questions JSONL file (`{"query": ...}` per line; router::read_lines caps),
//          a NEW work folder for caches and the pull.
// Outputs: a JSON report (numbers only; no question or document text).
// Security: the server runs on 127.0.0.1 with an ephemeral port for the run only, rate limiting off (one local
//          client), every remote byte goes through the same checks as production (pinned root). The work folder
//          must not exist (never writes into a folder it did not create, CWE-59).
// Dependencies: snapshot.rs, snapshot_server.rs, compose.rs, router.rs (read_lines). No new dependency.
// =============================================================================

use crate::compose::{self, ComposeCfg};
use crate::snapshot::{self, HttpSource, RangeSource, Trust};
use crate::snapshot_server::{self, ServeCfg};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

/// One chunk's identity for the "identical context" check.
type Key = Vec<(String, String, String)>;

/// Results of one mode.
#[derive(Debug, Clone, Serialize, Default)]
pub struct Mode {
    pub mode: String,
    /// Bytes over the wire (HTTP heads and bodies) for open + all questions; 0 for local.
    pub bytes_transferred: u64,
    /// Open (or download) plus the first question, milliseconds.
    pub time_to_first_answer_ms: f64,
    pub open_ms: f64,
    pub total_ms: f64,
    pub per_question_p50_ms: f64,
    pub per_question_p95_ms: f64,
    /// Questions whose context equals the local one, of `questions`.
    pub identical: usize,
    pub questions: usize,
    /// Hashing and root checks of fetched bytes, milliseconds (range, pull, warm).
    pub verify_ms: f64,
    /// Files fetched (range, pull).
    pub files_fetched: u64,
    pub requests: u64,
    /// Range mode: cumulative bytes after 1, 10, 100 and all questions.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bytes_after: Vec<(usize, u64)>,
}

/// The whole report.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub snapshot_root: String,
    pub snapshot_files: usize,
    pub snapshot_bytes: u64,
    pub server_verify_seconds: f64,
    pub questions: usize,
    pub modes: Vec<Mode>,
}

#[derive(Deserialize)]
struct Q {
    query: String,
}

fn key_of(c: &compose::Composed) -> Key {
    c.chunks
        .iter()
        .map(|c| (c.source.clone(), c.partition_root.clone(), c.text.clone()))
        .collect()
}

fn pct(v: &[f64], p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    s[((s.len() as f64 - 1.0) * p).round() as usize]
}

/// Composes every question on `st`, returning (contexts, per-question ms).
fn run_local(st: &Store, qs: &[String], cfg: &ComposeCfg) -> Result<(Vec<Key>, Vec<f64>), String> {
    let mut keys = Vec::with_capacity(qs.len());
    let mut ms = Vec::with_capacity(qs.len());
    for q in qs {
        let t = Instant::now();
        keys.push(key_of(&compose::compose(st, q, cfg)?));
        ms.push(t.elapsed().as_secs_f64() * 1e3);
    }
    Ok((keys, ms))
}

fn same(a: &[Key], b: &[Key]) -> usize {
    a.iter().zip(b).filter(|(x, y)| x == y).count()
}

/// Runs the benchmark. `n` questions from `questions` (first n lines); `work` must not exist.
pub fn bench(snap: &Path, questions: &Path, n: usize, work: &Path) -> Result<Report, String> {
    let qs: Vec<String> = crate::router::read_lines::<Q>(questions)?
        .into_iter()
        .take(n)
        .map(|q| q.query)
        .collect();
    if qs.is_empty() {
        return Err("no questions".into());
    }
    std::fs::create_dir(work).map_err(|_| format!("cannot create {} (it must not exist)", work.display()))?;
    let cfg = ComposeCfg::default();
    let scfg = ServeCfg {
        bind: "127.0.0.1:0".parse().map_err(|_| "bind".to_string())?,
        log: false,
        rate_limit: false,
        ..ServeCfg::default()
    };
    let (run, start) = snapshot_server::start(snap, scfg)?;
    let url = format!("http://{}", run.addr);
    let pin = Trust::Pin(start.snapshot_root.clone());
    let mut modes = Vec::new();

    // Local reference.
    let t = Instant::now();
    let local = Store::open_with(snap, 1024, crate::sliced::SlicedUse::Ram)?;
    let open_ms = t.elapsed().as_secs_f64() * 1e3;
    let (ref_keys, ms) = run_local(&local, &qs, &cfg)?;
    modes.push(Mode {
        mode: "local".into(),
        time_to_first_answer_ms: open_ms + ms[0],
        open_ms,
        total_ms: open_ms + ms.iter().sum::<f64>(),
        per_question_p50_ms: pct(&ms, 0.5),
        per_question_p95_ms: pct(&ms, 0.95),
        identical: qs.len(),
        questions: qs.len(),
        ..Mode::default()
    });
    drop(local);

    // Range mirror, cold.
    let http = Arc::new(HttpSource::new(&url, None)?);
    let src: Arc<dyn RangeSource> = http.clone();
    let t = Instant::now();
    let (remote, mirror, open) = snapshot::open_remote(src.clone(), &work.join("cache"), &pin, true)?;
    let open_ms = t.elapsed().as_secs_f64() * 1e3;
    let mut keys = Vec::new();
    let mut ms = Vec::new();
    let mut bytes_after = Vec::new();
    for (i, q) in qs.iter().enumerate() {
        let t = Instant::now();
        keys.push(key_of(&compose::compose(&remote, q, &cfg)?));
        ms.push(t.elapsed().as_secs_f64() * 1e3);
        let done = i + 1;
        if [1, 10, 100].contains(&done) || done == qs.len() {
            bytes_after.push((done, http.bytes_in.load(Ordering::Relaxed)));
        }
    }
    let s = mirror.stats();
    modes.push(Mode {
        mode: "range".into(),
        bytes_transferred: http.bytes_in.load(Ordering::Relaxed),
        time_to_first_answer_ms: open_ms + ms[0],
        open_ms,
        total_ms: open_ms + ms.iter().sum::<f64>(),
        per_question_p50_ms: pct(&ms, 0.5),
        per_question_p95_ms: pct(&ms, 0.95),
        identical: same(&ref_keys, &keys),
        questions: qs.len(),
        verify_ms: s.verify_ms,
        files_fetched: s.files + open.open_files_fetched,
        requests: http.requests.load(Ordering::Relaxed),
        bytes_after,
    });
    drop(remote);

    // Warm: the same cache, re-opened (cached files re-checked, nothing fetched for the same questions).
    let http2 = Arc::new(HttpSource::new(&url, None)?);
    let src2: Arc<dyn RangeSource> = http2.clone();
    let t = Instant::now();
    let (remote, mirror, _) = snapshot::open_remote(src2, &work.join("cache"), &pin, true)?;
    let open_ms = t.elapsed().as_secs_f64() * 1e3;
    let (keys, ms) = run_local(&remote, &qs, &cfg)?;
    let s = mirror.stats();
    modes.push(Mode {
        mode: "warm".into(),
        bytes_transferred: http2.bytes_in.load(Ordering::Relaxed),
        time_to_first_answer_ms: open_ms + ms[0],
        open_ms,
        total_ms: open_ms + ms.iter().sum::<f64>(),
        per_question_p50_ms: pct(&ms, 0.5),
        per_question_p95_ms: pct(&ms, 0.95),
        identical: same(&ref_keys, &keys),
        questions: qs.len(),
        verify_ms: s.verify_ms,
        files_fetched: s.files,
        requests: http2.requests.load(Ordering::Relaxed),
        ..Mode::default()
    });
    drop(remote);

    // Context service: the server composes, one round trip per question.
    let http3 = HttpSource::new(&url, None)?;
    let mut keys = Vec::new();
    let mut ms = Vec::new();
    for q in &qs {
        let t = Instant::now();
        let v = http3.post_json("/v1/context", &serde_json::json!({ "q": q }))?;
        ms.push(t.elapsed().as_secs_f64() * 1e3);
        let k: Key = v["chunks"]
            .as_array()
            .ok_or("no chunks")?
            .iter()
            .map(|c| {
                (
                    c["source"].as_str().unwrap_or_default().to_string(),
                    c["partition_root"].as_str().unwrap_or_default().to_string(),
                    c["text"].as_str().unwrap_or_default().to_string(),
                )
            })
            .collect();
        keys.push(k);
    }
    modes.push(Mode {
        mode: "context".into(),
        bytes_transferred: http3.bytes_in.load(Ordering::Relaxed),
        time_to_first_answer_ms: ms[0],
        total_ms: ms.iter().sum(),
        per_question_p50_ms: pct(&ms, 0.5),
        per_question_p95_ms: pct(&ms, 0.95),
        identical: same(&ref_keys, &keys),
        questions: qs.len(),
        requests: http3.requests.load(Ordering::Relaxed),
        ..Mode::default()
    });

    // Full download first (replica pull), then local reads.
    let http4 = HttpSource::new(&url, None)?;
    let t = Instant::now();
    let p = snapshot::pull(&http4, &work.join("pull"), &pin)?;
    let st = Store::open_with(&work.join("pull"), 1024, crate::sliced::SlicedUse::Ram)?;
    let open_ms = t.elapsed().as_secs_f64() * 1e3;
    let (keys, ms) = run_local(&st, &qs, &cfg)?;
    modes.push(Mode {
        mode: "pull".into(),
        bytes_transferred: http4.bytes_in.load(Ordering::Relaxed),
        time_to_first_answer_ms: open_ms + ms[0],
        open_ms,
        total_ms: open_ms + ms.iter().sum::<f64>(),
        per_question_p50_ms: pct(&ms, 0.5),
        per_question_p95_ms: pct(&ms, 0.95),
        identical: same(&ref_keys, &keys),
        questions: qs.len(),
        verify_ms: p.stats.verify_ms,
        files_fetched: p.stats.files,
        requests: http4.requests.load(Ordering::Relaxed),
        ..Mode::default()
    });
    run.stop();
    Ok(Report {
        snapshot_root: start.snapshot_root,
        snapshot_files: start.files,
        snapshot_bytes: start.bytes,
        server_verify_seconds: start.verify_seconds,
        questions: qs.len(),
        modes,
    })
}
