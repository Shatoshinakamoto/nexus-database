// =============================================================================
// File: crates/nxdb/examples/store_compress_bench.rs
// Purpose: Audit 2026-12-19 item 14 benchmark: builds the same corpus as a raw store and as stores with per-chunk
//          zstd document text, then compares disk use, build time, query time (cold page cache and warm) and
//          answers. Usage: cargo run --release -p nxdb --example store_compress_bench -- <corpus.jsonl>
//          <queries.txt> <scratch-dir-that-must-not-exist>
// Inputs: a corpus JSONL in `nxdb store build` form and one query per line (operator-chosen local files).
// Outputs: one JSON line per store variant on stdout; the scratch folder is removed at the end.
// Security: reads local files only; no network. Page-cache drops use posix_fadvise on the bench's own files.
// =============================================================================

use nxdb::partition::Codec;
use nxdb::store::{self, Store};
use std::path::Path;
use std::time::Instant;

fn dir_bytes(p: &Path) -> u64 {
    let mut t = 0;
    for e in std::fs::read_dir(p).unwrap() {
        let e = e.unwrap();
        let m = e.metadata().unwrap();
        t += if m.is_dir() { dir_bytes(&e.path()) } else { m.len() };
    }
    t
}

/// Asks the kernel to drop this folder's cached pages (cold-read pass). Linux only; elsewhere a no-op.
fn drop_cache(p: &Path) {
    #[cfg(target_os = "linux")]
    for e in std::fs::read_dir(p).unwrap() {
        let e = e.unwrap();
        if e.metadata().unwrap().is_dir() {
            drop_cache(&e.path());
        } else if let Ok(f) = std::fs::File::open(e.path()) {
            use std::os::unix::io::AsRawFd;
            // SAFETY: plain advisory call on an open descriptor; no memory is touched.
            unsafe {
                libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = p;
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    v[((v.len() as f64 - 1.0) * p).round() as usize]
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    assert!(a.len() == 4, "usage: <corpus.jsonl> <queries.txt> <scratch-dir>");
    let (corpus, qfile, scratch) = (Path::new(&a[1]), Path::new(&a[2]), Path::new(&a[3]));
    std::fs::create_dir(scratch).expect("scratch dir must not exist");
    let queries: Vec<String> = std::fs::read_to_string(qfile)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect();
    let mut baseline: Option<Vec<Vec<u64>>> = None;
    for (label, codec) in [
        ("raw", None),
        ("zstd1", Some(Codec::Zstd(1))),
        ("zstd3", Some(Codec::Zstd(3))),
        ("zstd9", Some(Codec::Zstd(9))),
    ] {
        let dir = scratch.join(label);
        let t0 = Instant::now();
        store::build_with_codec(corpus, &dir, 4, codec).unwrap();
        let build_s = t0.elapsed().as_secs_f64();
        let bytes = dir_bytes(&dir);
        let parts = dir_bytes(&dir.join("parts"));
        let mut answers = Vec::new();
        let mut times = [Vec::new(), Vec::new()];
        for (pass, cold) in [(0usize, true), (1, false)] {
            let st = Store::open(&dir, 64).unwrap();
            if cold {
                drop_cache(&dir);
            }
            for q in &queries {
                let t = Instant::now();
                let r = st.query(q, 64, 8, 50, true);
                times[pass].push(t.elapsed().as_secs_f64() * 1e3);
                if pass == 0 {
                    let mut ids: Vec<u64> = r.matches.iter().map(|m| m.id).collect();
                    ids.sort_unstable();
                    answers.push(ids);
                }
            }
        }
        let same = baseline.as_ref().map_or(answers.len(), |b| {
            b.iter().zip(&answers).filter(|(x, y)| x == y).count()
        });
        if baseline.is_none() {
            baseline = Some(answers);
        }
        let [mut c, mut w] = times;
        println!(
            "{}",
            serde_json::json!({"store": label, "bytes": bytes, "parts_bytes": parts, "build_s": build_s,
                "queries": queries.len(), "same_answers_as_raw": same,
                "cold_p50_ms": pct(&mut c, 0.5), "cold_p95_ms": pct(&mut c, 0.95),
                "warm_p50_ms": pct(&mut w, 0.5), "warm_p95_ms": pct(&mut w, 0.95)})
        );
    }
    let _ = std::fs::remove_dir_all(scratch);
}
