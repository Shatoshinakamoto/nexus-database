// =============================================================================
// File: crates/nxdb/src/lookup/tests/bench.rs
// Purpose: NXDB-61 benchmark (`#[ignore]`; run in release): verified keyed row reads (lookup.rs) against the real
//          baseline, an UNCHECKED memory map of the same rows.nxdbp, and against the existing uncached `RowTable`.
//          Synthetic row tables of a realistic shape (262,144 vocabulary, Q8_0 256-wide and F16 512-wide rows),
//          Zipf(1.0) and uniform token streams, cold (page cache dropped with posix_fadvise, empty caches) and warm.
// Run:     NXDB_BENCH_OUT=docs/research/data/nxdb61 cargo test -p nxdb --release --lib lookup::tests::bench -- --ignored --nocapture
//          Env: NXDB_BENCH_VOCAB (default 262144), NXDB_BENCH_CALLS (single reads per run, default 100000),
//          NXDB_BENCH_DIR (scratch folder parent, default the temp dir; removed at the end).
// Security: test-only `unsafe` for mmap/munmap/fadvise (unix only; the mapped file is not modified while mapped).
//          Writes numbers only (no weights; the data is generated, not copied).
// =============================================================================

use super::*;
use serde_json::{json, Value};

#[cfg(unix)]
mod sys {
    pub struct Map {
        p: *mut libc::c_void,
        pub len: usize,
    }
    impl Map {
        pub fn open(path: &std::path::Path) -> Map {
            use std::os::unix::io::AsRawFd;
            let f = std::fs::File::open(path).unwrap();
            let len = f.metadata().unwrap().len() as usize;
            // SAFETY: read-only shared map of a file this process just wrote and does not modify while mapped;
            // the fd may be closed after mmap; the pointer is unmapped in Drop.
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    f.as_raw_fd(),
                    0,
                )
            };
            assert_ne!(p, libc::MAP_FAILED);
            Map { p, len }
        }
        pub fn bytes(&self) -> &[u8] {
            // SAFETY: p..p+len is a live read-only mapping owned by self.
            unsafe { std::slice::from_raw_parts(self.p as *const u8, self.len) }
        }
    }
    impl Drop for Map {
        fn drop(&mut self) {
            // SAFETY: unmaps exactly the mapping created in `open`.
            unsafe { libc::munmap(self.p, self.len) };
        }
    }
    pub fn drop_cache(path: &std::path::Path) {
        use std::os::unix::io::AsRawFd;
        let f = std::fs::File::open(path).unwrap();
        // SAFETY: advisory call on a valid fd; clean pages are dropped from the page cache.
        unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    }
    pub fn rss() -> u64 {
        let s = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
        s.split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            * 4096
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn f(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// Token stream: Zipf(1.0) over a random permutation of the vocabulary (hot tokens scattered), or uniform.
fn stream(vocab: u64, n: usize, zipf: bool, seed: u64) -> Vec<u64> {
    let mut rng = Rng(seed);
    let mut perm: Vec<u64> = (0..vocab).collect();
    for i in (1..perm.len()).rev() {
        perm.swap(i, (rng.next() % (i as u64 + 1)) as usize);
    }
    let mut cdf = Vec::with_capacity(vocab as usize);
    let mut acc = 0.0;
    for r in 1..=vocab {
        acc += 1.0 / r as f64;
        cdf.push(acc);
    }
    (0..n)
        .map(|_| {
            if zipf {
                let x = rng.f() * acc;
                perm[cdf.partition_point(|&c| c < x).min(vocab as usize - 1)]
            } else {
                rng.next() % vocab
            }
        })
        .collect()
}

fn pct(v: &mut [u64], p: f64) -> u64 {
    v.sort_unstable();
    v[((v.len() as f64 * p) as usize).min(v.len() - 1)]
}

/// Times `f` per call; returns (p50 ns, p99 ns, rows per second).
fn single(seq: &[u64], mut f: impl FnMut(u64)) -> Value {
    let mut lat = Vec::with_capacity(seq.len());
    let t0 = Instant::now();
    for &r in seq {
        let a = Instant::now();
        f(r);
        lat.push(a.elapsed().as_nanos() as u64);
    }
    let total = t0.elapsed().as_secs_f64();
    json!({"p50_ns": pct(&mut lat, 0.5), "p99_ns": pct(&mut lat, 0.99), "rows_per_s": (seq.len() as f64 / total) as u64})
}

fn pages(seq: &[u64], base: u64, rb: u64) -> u64 {
    let mut s = std::collections::HashSet::new();
    for &r in seq {
        for p in ((base + r * rb) / 4096)..=((base + r * rb + rb - 1) / 4096) {
            s.insert(p);
        }
    }
    s.len() as u64 * 4096
}

fn chunk_bytes_uncached(seq: &[u64], rb: u64) -> u64 {
    seq.iter()
        .map(|r| ((r * rb + rb - 1) / 65536 - r * rb / 65536 + 1) * 65536)
        .sum()
}

#[test]
#[ignore]
fn bench_lookup() {
    let vocab: u64 = std::env::var("NXDB_BENCH_VOCAB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(262_144);
    let calls: usize = std::env::var("NXDB_BENCH_CALLS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    let base_dir = std::env::var("NXDB_BENCH_DIR").map_or_else(|_| std::env::temp_dir(), PathBuf::from);
    let mut all = Vec::new();
    for (shape, ty, width) in [("q8_256", 8u32, 256u64), ("f16_512", 1u32, 512u64)] {
        let rb = if ty == 8 { width / 32 * 34 } else { width * 2 };
        let root = base_dir.join(format!("nxdb-bench61-{shape}-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let g = root.join("m.gguf");
        write_gguf(
            &g,
            &[("per_layer_token_embd.weight", vec![width, vocab], ty, rb * vocab, 5)],
        );
        let dir = root.join("model");
        let t0 = Instant::now();
        import_gguf(&g, &dir).unwrap();
        let import_s = t0.elapsed().as_secs_f64();
        std::fs::remove_file(&g).unwrap();
        let m = Model::open(&dir).unwrap();
        let tname = "per_layer_token_embd.weight";
        let rows_file = dir.join("rows.nxdbp");
        let seg_off = PartitionReader::open(&rows_file)
            .unwrap()
            .segment(tname)
            .unwrap()
            .offset;
        let table_bytes = rb * vocab;
        println!(
            "== {shape}: {vocab} rows x {rb} B = {} MiB, import {import_s:.1}s",
            table_bytes >> 20
        );
        for (wl, zipf) in [("zipf", true), ("uniform", false)] {
            let seq = stream(vocab, calls, zipf, 7);
            let uniq: std::collections::HashSet<u64> = seq.iter().copied().collect();
            // ---- unchecked mmap (baseline): cold, then warm
            sys::drop_cache(&rows_file);
            let rss0 = sys::rss();
            let map = sys::Map::open(&rows_file);
            let mut sink = 0u64;
            let mut run_map = |seq: &[u64]| {
                single(seq, |r| {
                    let o = (seg_off + r * rb) as usize;
                    let v = map.bytes()[o..o + rb as usize].to_vec();
                    sink = sink.wrapping_add(u64::from(v[0]) + u64::from(v[v.len() - 1]));
                })
            };
            let cold = run_map(&seq);
            let warm = run_map(&seq);
            let rss_d = sys::rss().saturating_sub(rss0);
            let mut r = json!({"shape": shape, "row_bytes": rb, "workload": wl, "calls": calls, "unique_rows": uniq.len(),
                "path": "mmap_unchecked_copy", "cold": cold, "warm": warm, "rss_delta_bytes": rss_d,
                "bytes_read": pages(&seq, seg_off, rb)});
            println!("{r}");
            all.push(r);
            drop(map);
            std::hint::black_box(sink);
            // ---- partition_map::VerifiedMap: zero-copy slices, each chunk hashed once on first touch
            for (label, copy) in [("verified_map_copy", true), ("verified_map_borrow", false)] {
                sys::drop_cache(&rows_file);
                let rss0 = sys::rss();
                let vm = crate::partition_map::VerifiedMap::open(&rows_file).unwrap();
                let mut sink = 0u64;
                let mut run_vm = |seq: &[u64]| {
                    single(seq, |r| {
                        let b = vm.slice(tname, r * rb, rb).unwrap();
                        if copy {
                            let v = b.to_vec();
                            sink = sink.wrapping_add(u64::from(v[0]) + u64::from(v[v.len() - 1]));
                        } else {
                            sink = sink.wrapping_add(u64::from(b[0]) + u64::from(b[b.len() - 1]));
                        }
                    })
                };
                let cold = run_vm(&seq);
                let warm = run_vm(&seq);
                let r = json!({"shape": shape, "row_bytes": rb, "workload": wl, "calls": calls, "path": label,
                    "cold": cold, "warm": warm, "rss_delta_bytes": sys::rss().saturating_sub(rss0),
                    "verified_chunks": vm.verified_chunks()});
                println!("{r}");
                all.push(r);
                std::hint::black_box(sink);
            }
            // ---- lookup.rs with map_rows (the verified map behind the normal Lookup API)
            {
                sys::drop_cache(&rows_file);
                let rss0 = sys::rss();
                let mapped = LookupConfig {
                    map_rows: true,
                    ..cfg(0, 0, 1)
                };
                let lk = Lookup::open(&m, &dir, &Placement::default(), mapped).unwrap();
                let cold = single(&seq, |r| {
                    std::hint::black_box(lk.read_row(tname, r).unwrap());
                });
                let warm = single(&seq, |r| {
                    std::hint::black_box(lk.read_row(tname, r).unwrap());
                });
                let s = lk.stats();
                let r = json!({"shape": shape, "row_bytes": rb, "workload": wl, "calls": calls, "path": "lookup_mapped",
                    "cold": cold, "warm": warm, "rss_delta_bytes": sys::rss().saturating_sub(rss0),
                    "bytes_read": s.bytes_verified});
                println!("{r}");
                all.push(r);
            }
            // ---- existing uncached RowTable (verifies a chunk per read)
            sys::drop_cache(&rows_file);
            let mut rt = m.row_table(tname).unwrap();
            let n_un = calls.min(20_000);
            let cold = single(&seq[..n_un], |r| {
                std::hint::black_box(rt.read(r).unwrap());
            });
            let warm = single(&seq[..n_un], |r| {
                std::hint::black_box(rt.read(r).unwrap());
            });
            r = json!({"shape": shape, "row_bytes": rb, "workload": wl, "calls": n_un, "path": "rowtable_uncached_verified",
                "cold": cold, "warm": warm, "rss_delta_bytes": 0, "bytes_read": chunk_bytes_uncached(&seq[..n_un], rb)});
            println!("{r}");
            all.push(r);
            // ---- lookup.rs single reads
            for (label, chunk_mb, row_mb) in [
                ("lookup_chunk64", 64usize, 0usize),
                ("lookup_chunk256", 256, 0),
                ("lookup_chunk64_row16", 64, 16),
                ("lookup_chunk16_row16", 16, 16),
            ] {
                sys::drop_cache(&rows_file);
                let rss0 = sys::rss();
                let lk = Lookup::open(&m, &dir, &Placement::default(), cfg(chunk_mb << 20, row_mb << 20, 1)).unwrap();
                let cold = single(&seq, |r| {
                    std::hint::black_box(lk.read_row(tname, r).unwrap());
                });
                let s_cold = lk.stats();
                let warm = single(&seq, |r| {
                    std::hint::black_box(lk.read_row(tname, r).unwrap());
                });
                let s = lk.stats();
                r = json!({"shape": shape, "row_bytes": rb, "workload": wl, "calls": calls, "path": label,
                    "cold": cold, "warm": warm, "rss_delta_bytes": sys::rss().saturating_sub(rss0),
                    "cache_resident_bytes": s.chunk_cache.resident_bytes + s.row_cache.resident_bytes,
                    "bytes_read": s_cold.bytes_verified, "bytes_read_after_warm_pass": s.bytes_verified,
                    "chunk_hits": s.chunk_cache.hits, "chunk_misses": s.chunk_cache.misses,
                    "chunk_bypassed": s.chunk_cache.bypassed, "row_hits": s.row_cache.hits});
                println!("{r}");
                all.push(r);
            }
        }
        // ---- batch API (prefill-like: 512 tokens per call), against mmap batch copy
        for (wl, zipf) in [("zipf", true), ("uniform", false)] {
            let seq = stream(vocab, 512 * 200, zipf, 9);
            let batches: Vec<&[u64]> = seq.chunks(512).collect();
            sys::drop_cache(&rows_file);
            let map = sys::Map::open(&rows_file);
            let mut sink = 0u64;
            let mut mb = |cold: bool| {
                let t0 = Instant::now();
                for b in &batches {
                    let mut out = vec![0u8; b.len() * rb as usize];
                    for (i, &r) in b.iter().enumerate() {
                        let o = (seg_off + r * rb) as usize;
                        out[i * rb as usize..(i + 1) * rb as usize].copy_from_slice(&map.bytes()[o..o + rb as usize]);
                    }
                    sink = sink.wrapping_add(u64::from(out[0]));
                }
                let _ = cold;
                seq.len() as f64 / t0.elapsed().as_secs_f64()
            };
            let (c, w) = (mb(true), mb(false));
            let r = json!({"shape": shape, "row_bytes": rb, "workload": wl, "batch": 512, "path": "mmap_unchecked_batch",
                "cold_rows_per_s": c as u64, "warm_rows_per_s": w as u64});
            println!("{r}");
            all.push(r);
            drop(map);
            std::hint::black_box(sink);
            for threads in [1usize, 4] {
                sys::drop_cache(&rows_file);
                let lk = Lookup::open(&m, &dir, &Placement::default(), cfg(64 << 20, 0, threads)).unwrap();
                let run = |lk: &Lookup| {
                    let t0 = Instant::now();
                    let mut lat = Vec::new();
                    for b in &batches {
                        let a = Instant::now();
                        std::hint::black_box(lk.read_rows(tname, b).unwrap());
                        lat.push(a.elapsed().as_micros() as u64);
                    }
                    (
                        seq.len() as f64 / t0.elapsed().as_secs_f64(),
                        pct(&mut lat, 0.5),
                        pct(&mut lat, 0.99),
                    )
                };
                let (c, cp50, cp99) = run(&lk);
                let s_c = lk.stats();
                let (w, wp50, wp99) = run(&lk);
                let s = lk.stats();
                let r = json!({"shape": shape, "row_bytes": rb, "workload": wl, "batch": 512, "path": format!("lookup_batch_threads{threads}"),
                    "cold_rows_per_s": c as u64, "cold_batch_p50_us": cp50, "cold_batch_p99_us": cp99,
                    "warm_rows_per_s": w as u64, "warm_batch_p50_us": wp50, "warm_batch_p99_us": wp99,
                    "bytes_read": s_c.bytes_verified, "bytes_read_after_warm_pass": s.bytes_verified,
                    "cache_resident_bytes": s.chunk_cache.resident_bytes});
                println!("{r}");
                all.push(r);
            }
        }
        // ---- prefetch: next layer's keys known; warm on a helper thread, then read
        {
            let seq = stream(vocab, 512 * 100, true, 21);
            let batches: Vec<&[u64]> = seq.chunks(512).collect();
            for use_pf in [false, true] {
                sys::drop_cache(&rows_file);
                let lk = Arc::new(Lookup::open(&m, &dir, &Placement::default(), cfg(64 << 20, 0, 1)).unwrap());
                let pf = Prefetcher::new(lk.clone(), 4);
                // Simulated layer compute between reads (a layer takes this long; prefetch overlaps it).
                let work = Duration::from_micros(2000);
                let mut lat = Vec::new();
                for (i, b) in batches.iter().enumerate() {
                    if use_pf {
                        // keys of THIS batch were queued during the previous batch's compute
                        if i == 0 {
                            pf.submit(tname, b).unwrap();
                        }
                        if let Some(n) = batches.get(i + 1) {
                            let _ = pf.wait_idle(Duration::from_millis(0));
                            let _ = pf.submit(tname, n);
                        }
                    }
                    let a = Instant::now();
                    std::hint::black_box(lk.read_rows(tname, b).unwrap());
                    lat.push(a.elapsed().as_micros() as u64);
                    std::thread::sleep(work);
                }
                let r = json!({"shape": shape, "row_bytes": rb, "workload": "zipf", "batch": 512,
                    "path": if use_pf { "lookup_batch_with_prefetch" } else { "lookup_batch_no_prefetch" },
                    "sim_layer_compute_us": 2000, "read_p50_us": pct(&mut lat.clone(), 0.5), "read_p99_us": pct(&mut lat, 0.99),
                    "prefetch": format!("{:?}", pf.stats())});
                println!("{r}");
                all.push(r);
            }
        }
        std::fs::remove_dir_all(&root).unwrap();
    }
    if let Ok(out) = std::env::var("NXDB_BENCH_OUT") {
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(
            Path::new(&out).join("bench.json"),
            serde_json::to_vec_pretty(&all).unwrap(),
        )
        .unwrap();
    }
}
