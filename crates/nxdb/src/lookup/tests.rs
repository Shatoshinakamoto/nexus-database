// =============================================================================
// File: crates/nxdb/src/lookup/tests.rs
// Purpose: tests of NXDB-61 lookup.rs on synthetic GGUF models (no real weights) and the `#[ignore]` benchmark in
//          bench.rs. Inputs are generated here (deterministic bytes), written to temp folders, removed at the end.
// Security: tests include malicious keys (past the end, overflow-sized), oversize batches, a tampered chunk, a
//          partition of another model, and a cache that must stay under its byte cap.
// =============================================================================

use super::*;
use crate::model::{import_gguf, Model};
use std::io::Write;

// The benchmark measures unix page-cache cold reads (mmap + posix_fadvise); it has no Windows equivalent.
#[cfg(unix)]
mod bench;

/// Deterministic content: byte `pos` of the tensor with `seed` (SplitMix64 on the 8-byte word index).
pub(super) fn synth_byte(seed: u64, pos: u64) -> u8 {
    let mut z = (pos >> 3)
        .wrapping_add(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15))
        .wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z >> ((pos & 7) * 8)) as u8
}

pub(super) fn synth_range(seed: u64, pos: u64, len: usize) -> Vec<u8> {
    (0..len as u64).map(|i| synth_byte(seed, pos + i)).collect()
}

/// (name, dims, ggml type, bytes, seed)
pub(super) type T = (&'static str, Vec<u64>, u32, u64, u64);

fn put_str(b: &mut Vec<u8>, s: &str) {
    b.extend((s.len() as u64).to_le_bytes());
    b.extend(s.as_bytes());
}

/// Writes a GGUF v3 with alignment 32 whose tensors are filled with `synth_byte` (streamed in 1 MiB blocks).
pub(super) fn write_gguf(path: &Path, tensors: &[T]) {
    let mut offs = Vec::new();
    let mut at = 0u64;
    for t in tensors {
        offs.push(at);
        at = (at + t.3).div_ceil(32) * 32;
    }
    let mut h = Vec::new();
    h.extend(0x4655_4747u32.to_le_bytes());
    h.extend(3u32.to_le_bytes());
    h.extend((tensors.len() as u64).to_le_bytes());
    h.extend(2u64.to_le_bytes());
    put_str(&mut h, "general.architecture");
    h.extend(8u32.to_le_bytes());
    put_str(&mut h, "testarch");
    put_str(&mut h, "general.alignment");
    h.extend(4u32.to_le_bytes());
    h.extend(32u32.to_le_bytes());
    for (i, t) in tensors.iter().enumerate() {
        put_str(&mut h, t.0);
        h.extend((t.1.len() as u32).to_le_bytes());
        for d in &t.1 {
            h.extend(d.to_le_bytes());
        }
        h.extend(t.2.to_le_bytes());
        h.extend(offs[i].to_le_bytes());
    }
    while h.len() % 32 != 0 {
        h.push(0);
    }
    let mut f = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(path).unwrap());
    f.write_all(&h).unwrap();
    let mut pos = 0u64;
    for (i, t) in tensors.iter().enumerate() {
        let mut done = 0u64;
        while done < t.3 {
            let n = (1u64 << 20).min(t.3 - done);
            f.write_all(&synth_range(t.4, done, n as usize)).unwrap();
            done += n;
        }
        pos += t.3;
        let pad = offs.get(i + 1).map_or(0, |o| o - pos);
        f.write_all(&vec![0u8; pad as usize]).unwrap();
        pos += pad;
    }
    f.flush().unwrap();
}

pub(super) fn tmp(tag: &str) -> PathBuf {
    // NXDB-PC-25 (Windows): the old name held `{:?}` of an Instant, whose ':' is not allowed in a Windows file
    // name (os error 267). Process id + a per-process counter + wall-clock nanos are unique and portable.
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let d = std::env::temp_dir().join(format!("nxdb-lookup-{tag}-{}-{n}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

const SEED_ROWS: u64 = 11;
const SEED_PL: u64 = 12;
const SEED_EXP: u64 = 13;
const VOCAB: u64 = 3000;
const ROW_B: u64 = 272; // 256 Q8_0 elements: 8 blocks of 34 bytes; 65,536 / 272 is not whole, rows straddle chunks
const NEXP: u64 = 8;
const EACH: u64 = 64 * 32 * 4;

/// Model with a Q8 token table, a per-layer table (F16, 96-byte rows) and one block with 8 stacked experts.
fn fixture(tag: &str) -> (PathBuf, Model) {
    let root = tmp(tag);
    let g = root.join("m.gguf");
    write_gguf(
        &g,
        &[
            ("token_embd.weight", vec![256, VOCAB], 8, ROW_B * VOCAB, SEED_ROWS),
            ("per_layer_token_embd.weight", vec![48, VOCAB], 1, 96 * VOCAB, SEED_PL),
            (
                "blk.0.ffn_gate_exps.weight",
                vec![64, 32, NEXP],
                0,
                EACH * NEXP,
                SEED_EXP,
            ),
            ("blk.0.attn_q.weight", vec![64, 64], 0, 64 * 64 * 4, 14),
        ],
    );
    let dir = root.join("model");
    import_gguf(&g, &dir).unwrap();
    std::fs::remove_file(&g).unwrap();
    let m = Model::open(&dir).unwrap();
    (dir, m)
}

fn cfg(chunk: usize, row: usize, threads: usize) -> LookupConfig {
    LookupConfig {
        chunk_cache_bytes: chunk,
        row_cache_bytes: row,
        threads,
        map_rows: false,
    }
}

#[test]
fn rows_match_source_and_straddling_rows_work() {
    let (dir, m) = fixture("rows");
    let lk = Lookup::open(&m, &dir, &Placement::default(), cfg(8 << 20, 0, 1)).unwrap();
    assert_eq!(lk.shape("token_embd.weight").unwrap(), (VOCAB, ROW_B));
    for r in [0u64, 1, 240, 241, 242, 1500, VOCAB - 1] {
        let got = lk.read_row("token_embd.weight", r).unwrap();
        assert_eq!(got, synth_range(SEED_ROWS, r * ROW_B, ROW_B as usize), "row {r}");
    }
    let got = lk.read_row("per_layer_token_embd.weight", 77).unwrap();
    assert_eq!(got, synth_range(SEED_PL, 77 * 96, 96));
    // Same bytes as the existing uncached path.
    let (b, _) = m.read_row("token_embd.weight", 241).unwrap();
    assert_eq!(b, lk.read_row("token_embd.weight", 241).unwrap());
}

#[test]
fn hostile_keys_are_refused_before_any_read() {
    let (dir, m) = fixture("keys");
    let lk = Lookup::open(&m, &dir, &Placement::default(), cfg(8 << 20, 0, 1)).unwrap();
    let t = "token_embd.weight";
    assert!(lk.read_row(t, VOCAB).is_err());
    assert!(lk.read_row(t, u64::MAX).is_err());
    assert!(lk.read_row("nope", 0).is_err());
    assert!(lk.read_rows(t, &[1, 2, u64::MAX]).is_err());
    assert!(lk.read_rows(t, &vec![0u64; MAX_BATCH_ROWS + 1]).is_err());
    assert_eq!(lk.stats().chunks_verified, 0, "nothing was read for refused keys");
    assert!(lk.read_experts(0, "ffn_gate_exps.weight", &[0, 8]).is_err());
    assert!(lk
        .read_experts(0, "ffn_gate_exps.weight", &vec![0u32; MAX_TOP_K + 1])
        .is_err());
    assert!(lk.read_experts(1, "ffn_gate_exps.weight", &[0]).is_err());
    assert!(Prefetcher::new(Arc::new(lk), 2).submit(t, &[u64::MAX]).is_err());
}

#[test]
fn chunk_cache_hashes_each_chunk_once() {
    let (dir, m) = fixture("cache");
    let lk = Lookup::open(&m, &dir, &Placement::default(), cfg(8 << 20, 0, 1)).unwrap();
    let t = "token_embd.weight";
    lk.read_row(t, 10).unwrap();
    let v = lk.stats().chunks_verified;
    assert_eq!(v, 1);
    // Rows 11..200 sit in the same 64 KiB chunk: no new hash.
    for r in 11..200 {
        lk.read_row(t, r).unwrap();
    }
    assert_eq!(lk.stats().chunks_verified, 1);
    // A batch over the whole table reads each of its chunks once.
    let all: Vec<u64> = (0..VOCAB).rev().collect();
    let b = lk.read_rows(t, &all).unwrap();
    let chunks = (ROW_B * VOCAB).div_ceil(64 << 10);
    assert_eq!(b.report.distinct_chunks, chunks);
    assert_eq!(lk.stats().chunks_verified, chunks);
    for (i, r) in all.iter().enumerate().step_by(97) {
        assert_eq!(
            b.row(i).unwrap(),
            &synth_range(SEED_ROWS, r * ROW_B, ROW_B as usize)[..]
        );
    }
    // Repeats and order.
    let b = lk.read_rows(t, &[5, 5, 2999, 5, 0]).unwrap();
    assert_eq!(b.row(3).unwrap(), b.row(0).unwrap());
    assert_eq!(
        b.row(2).unwrap(),
        &synth_range(SEED_ROWS, 2999 * ROW_B, ROW_B as usize)[..]
    );
    assert!(b.row(5).is_none());
    assert_eq!(lk.stats().chunks_verified, chunks, "all warm");
}

#[test]
fn cache_stays_under_cap_and_threads_agree() {
    let (dir, m) = fixture("cap");
    let cap = 3 * (64 << 10);
    let lk = Lookup::open(&m, &dir, &Placement::default(), cfg(cap, 20_000, 4)).unwrap();
    let t = "token_embd.weight";
    let all: Vec<u64> = (0..VOCAB).collect();
    let b = lk.read_rows(t, &all).unwrap();
    assert_eq!(&b.data[..], &synth_range(SEED_ROWS, 0, (ROW_B * VOCAB) as usize)[..]);
    let s = lk.stats();
    assert!(s.chunk_cache.resident_bytes <= cap && s.row_cache.resident_bytes <= 20_000);
}

#[test]
fn tampered_chunk_is_refused_and_never_cached() {
    let (dir, m) = fixture("tamper");
    let lk = Lookup::open(&m, &dir, &Placement::default(), cfg(8 << 20, 0, 1)).unwrap();
    let t = "token_embd.weight";
    // Flip one byte inside the table's second chunk.
    let p = dir.join("rows.nxdbp");
    let seg_off = PartitionReader::open(&p).unwrap().segment(t).unwrap().offset;
    let mut raw = std::fs::read(&p).unwrap();
    raw[(seg_off + (64 << 10) + 100) as usize] ^= 0x40;
    std::fs::write(&p, raw).unwrap();
    assert!(lk.read_row(t, 400).is_err(), "row in the damaged chunk");
    assert!(lk.read_row(t, 400).is_err(), "still refused: not cached");
    assert!(lk.read_rows(t, &[1, 400]).is_err());
    assert_eq!(
        lk.read_row(t, 3).unwrap(),
        synth_range(SEED_ROWS, 3 * ROW_B, ROW_B as usize)
    );
    assert_eq!(lk.stats().chunk_cache.entries, 1);
}

#[test]
fn rows_on_another_directory_and_foreign_partition_refused() {
    let (dir, m) = fixture("place");
    let other = tmp("place-drive2");
    std::fs::rename(dir.join("rows.nxdbp"), other.join("rows.nxdbp")).unwrap();
    assert!(
        Lookup::open(&m, &dir, &Placement::default(), cfg(1 << 20, 0, 1)).is_err(),
        "missing in model folder"
    );
    let pl = Placement {
        rows_dir: Some(other.clone()),
        layers_dir: None,
    };
    let lk = Lookup::open(&m, &dir, &pl, cfg(1 << 20, 0, 1)).unwrap();
    assert_eq!(
        lk.read_row("token_embd.weight", 9).unwrap(),
        synth_range(SEED_ROWS, 9 * ROW_B, ROW_B as usize)
    );
    // Experts still come from the model folder.
    assert_eq!(
        lk.read_experts(0, "ffn_gate_exps.weight", &[2]).unwrap().data[0].len() as u64,
        EACH
    );
    // A not-a-directory placement is refused.
    let bad = Placement {
        rows_dir: Some(other.join("rows.nxdbp")),
        layers_dir: None,
    };
    assert!(Lookup::open(&m, &dir, &bad, cfg(1 << 20, 0, 1)).is_err());
    // Another model's rows (different source hash) are refused.
    let (dir2, _) = {
        let root = tmp("place-foreign");
        let g = root.join("m.gguf");
        write_gguf(&g, &[("token_embd.weight", vec![256, VOCAB], 8, ROW_B * VOCAB, 99)]);
        let d = root.join("model");
        import_gguf(&g, &d).unwrap();
        (d, 0)
    };
    let foreign = tmp("place-foreign-dst");
    std::fs::copy(dir2.join("rows.nxdbp"), foreign.join("rows.nxdbp")).unwrap();
    let pl = Placement {
        rows_dir: Some(foreign),
        layers_dir: None,
    };
    let e = Lookup::open(&m, &dir, &pl, cfg(1 << 20, 0, 1)).err().unwrap();
    assert!(e.contains("not a partition of this model"), "{e}");
}

#[test]
fn moe_reads_only_the_chosen_experts() {
    let (dir, m) = fixture("moe");
    let lk = Lookup::open(&m, &dir, &Placement::default(), cfg(1 << 20, 0, 1)).unwrap();
    let r = lk.read_experts(0, "ffn_gate_exps.weight", &[5, 1, 5]).unwrap();
    assert_eq!(r.experts, vec![1, 5]);
    for (k, e) in r.experts.iter().enumerate() {
        assert_eq!(r.data[k], synth_range(SEED_EXP, u64::from(*e) * EACH, EACH as usize));
    }
    assert_eq!(r.bytes_returned, 2 * EACH);
    assert_eq!(r.bytes_verified, 2 * EACH);
    assert_eq!(r.tensor_bytes, NEXP * EACH);
    assert!(r.bytes_verified * 4 == r.tensor_bytes);
    assert_eq!(lk.stats().expert_bytes, 2 * EACH);
}

#[test]
fn prefetch_warms_and_cancel_and_drop_are_clean() {
    let (dir, m) = fixture("pf");
    let lk = Arc::new(Lookup::open(&m, &dir, &Placement::default(), cfg(8 << 20, 0, 1)).unwrap());
    let pf = Prefetcher::new(lk.clone(), 4);
    let rows: Vec<u64> = (0..VOCAB).step_by(7).collect();
    pf.submit("token_embd.weight", &rows).unwrap();
    assert!(pf.wait_idle(Duration::from_secs(20)));
    let before = lk.stats().chunks_verified;
    assert!(before > 0 && pf.stats().jobs_done == 1);
    lk.read_rows("token_embd.weight", &rows).unwrap();
    assert_eq!(
        lk.stats().chunks_verified,
        before,
        "the read after the prefetch hashed nothing"
    );
    // Cancel: queued work is dropped or stopped; the helper ends idle and the stats add up.
    for _ in 0..4 {
        let _ = pf.submit("per_layer_token_embd.weight", &rows);
    }
    pf.cancel();
    assert!(pf.wait_idle(Duration::from_secs(20)));
    let s = pf.stats();
    assert!(s.jobs_done + s.jobs_cancelled >= 2 && s.jobs_failed == 0);
    drop(pf); // joins the thread
    assert_eq!(Arc::strong_count(&lk), 1);
}

#[test]
fn byte_cache_policy() {
    // Cap respected, single flight, errors do not wedge, admission refuses a one-off scan.
    let c = ByteCache::new(10 * 1000, 64);
    for k in 0..40u64 {
        c.get_or_load(k, true, || Ok(vec![1u8; 900])).unwrap();
    }
    let s = c.stats();
    assert!(s.resident_bytes <= 10_000 && s.evictions > 0);
    assert!(c.get_or_load(9999, false, || Err("boom".into())).is_err());
    assert_eq!(c.get_or_load(9999, false, || Ok(vec![2u8; 10])).unwrap().0.len(), 10);
    let hot = ByteCache::new(4 * 1000, 64);
    for k in 0..3u64 {
        for _ in 0..6 {
            hot.get_or_load(k, false, || Ok(vec![0u8; 900])).unwrap();
        }
    }
    let (_, o) = hot.get_or_load(500, false, || Ok(vec![0u8; 900])).unwrap();
    let (_, o2) = hot.get_or_load(501, false, || Ok(vec![0u8; 900])).unwrap();
    assert!(
        o == Outcome::Bypassed || o2 == Outcome::Bypassed,
        "a cold key does not displace hot keys"
    );
    assert!(hot.get(0).is_some() && hot.get(1).is_some());
    // Oversized value is not kept.
    assert_eq!(
        c.get_or_load(7777, true, || Ok(vec![0u8; 20_000])).unwrap().1,
        Outcome::Bypassed
    );
    // Single flight.
    let c = Arc::new(ByteCache::new(1 << 20, 64));
    let runs = Arc::new(AtomicUsize::new(0));
    let hs: Vec<_> = (0..8)
        .map(|_| {
            let (c, runs) = (c.clone(), runs.clone());
            std::thread::spawn(move || {
                c.get_or_load(1, false, || {
                    runs.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(50));
                    Ok(vec![3u8; 100])
                })
                .unwrap()
                .0
                .len()
            })
        })
        .collect();
    for h in hs {
        assert_eq!(h.join().unwrap(), 100);
    }
    assert_eq!(runs.load(Ordering::SeqCst), 1);
}

#[test]
fn concurrent_readers_get_identical_bytes() {
    let (dir, m) = fixture("conc");
    let lk = Arc::new(Lookup::open(&m, &dir, &Placement::default(), cfg(256 << 10, 50_000, 2)).unwrap());
    let hs: Vec<_> = (0..4u64)
        .map(|k| {
            let lk = lk.clone();
            std::thread::spawn(move || {
                for i in 0..400u64 {
                    let r = (i * 37 + k * 101) % VOCAB;
                    assert_eq!(
                        lk.read_row("token_embd.weight", r).unwrap(),
                        synth_range(SEED_ROWS, r * ROW_B, ROW_B as usize)
                    );
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
}

#[test]
fn mapped_rows_equal_cached_rows_and_refuse_tampering() {
    let (dir, m) = fixture("mapped");
    let mapped = LookupConfig {
        map_rows: true,
        ..cfg(0, 0, 1)
    };
    let lk = Lookup::open(&m, &dir, &Placement::default(), mapped).unwrap();
    for r in [0u64, 9, VOCAB - 1] {
        assert_eq!(
            lk.read_row("token_embd.weight", r).unwrap(),
            synth_range(SEED_ROWS, r * ROW_B, ROW_B as usize)
        );
    }
    let b = lk.read_rows("token_embd.weight", &[3, 3, 1]).unwrap();
    assert_eq!(
        b.row(0).unwrap(),
        &synth_range(SEED_ROWS, 3 * ROW_B, ROW_B as usize)[..]
    );
    assert_eq!(b.row(1).unwrap(), b.row(0).unwrap());
    assert_eq!(b.row(2).unwrap(), &synth_range(SEED_ROWS, ROW_B, ROW_B as usize)[..]);
    assert!(lk.stats().chunks_verified > 0);
    assert!(lk.read_row("token_embd.weight", VOCAB).is_err());
    drop(lk);
    // A flipped byte inside the rows segment is refused through the map.
    let p = dir.join("rows.nxdbp");
    let seg_off = crate::partition::PartitionReader::open(&p)
        .unwrap()
        .segment("token_embd.weight")
        .unwrap()
        .offset;
    let mut bytes = std::fs::read(&p).unwrap();
    bytes[seg_off as usize + 5] ^= 0x40;
    std::fs::write(&p, &bytes).unwrap();
    let lk = Lookup::open(&m, &dir, &Placement::default(), mapped).unwrap();
    assert!(lk
        .read_row("token_embd.weight", 0)
        .unwrap_err()
        .contains("does not verify"));
}
