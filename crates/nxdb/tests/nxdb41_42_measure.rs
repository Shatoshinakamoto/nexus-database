// =============================================================================
// File: crates/nxdb/tests/nxdb41_42_measure.rs
// Purpose: NXDB-41 / NXDB-42 measurements (import / export speed and byte identity, cache hit vs recompute, adapter
//          routing accuracy, image recall). `#[ignore]`: run with
//          `cargo test -p nxdb --release --test nxdb41_42_measure -- --ignored --nocapture`.
// Inputs: synthetic data only (no models, no network). Outputs: numbers on stdout; scratch files under the OS temp
//          folder, removed at the end. SECURITY: no secrets, fixed paths or user data (CWE-532).
// =============================================================================
use nxdb::imagegen::{synthetic_adapter_eval, CacheLimits, GenCache};
use nxdb::safetensors::{build_bytes, import, Dtype, Limits, StPartition};
use nxdb::vision::{image_id, synthetic_recall, EncoderCache, ImageStore, Precision};
use std::time::Instant;

#[test]
#[ignore]
fn measure() {
    let d = std::env::temp_dir().join(format!("nxdb-4142-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    // 1. import / export: 64 tensors x 8 MiB = 512 MiB of pseudo-random F16 data
    let mut s = 0x1234_5678_9ABC_DEF1u64;
    let ts: Vec<(String, Vec<u8>)> = (0..64)
        .map(|i| {
            let b: Vec<u8> = (0..8usize << 20)
                .map(|_| {
                    s ^= s << 13;
                    s ^= s >> 7;
                    s ^= s << 17;
                    (s >> 24) as u8
                })
                .collect();
            (format!("unet.block{i}.weight"), b)
        })
        .collect();
    let shape = [4u64 << 20];
    let refs: Vec<(&str, Dtype, &[u64], Vec<u8>)> = ts
        .iter()
        .map(|(n, b)| (n.as_str(), Dtype::F16, &shape[..], b.clone()))
        .collect();
    let bytes = build_bytes(&refs, &[("format", "pt")]);
    let src = d.join("m.safetensors");
    std::fs::write(&src, &bytes).unwrap();
    let mb = bytes.len() as f64 / 1048576.0;
    let dest = d.join("m.nxdbp");
    let imp = import(&src, &dest, &Limits::default()).unwrap();
    let mut p = StPartition::open(&dest, &Limits::default()).unwrap();
    let out = d.join("m2.safetensors");
    let exp = p.export(&out).unwrap();
    let same = std::fs::read(&src).unwrap() == std::fs::read(&out).unwrap();
    let t = Instant::now();
    let one = p.read_tensor("unet.block33.weight", 16 << 20).unwrap();
    let one_ms = t.elapsed().as_secs_f64() * 1e3;
    println!(
        "IMPORT {mb:.0} MiB in {:.2}s = {:.0} MiB/s",
        imp.seconds,
        mb / imp.seconds
    );
    println!(
        "EXPORT {mb:.0} MiB in {:.2}s = {:.0} MiB/s, sha match={}, byte-identical={same}",
        exp.seconds,
        mb / exp.seconds,
        exp.matches_source
    );
    println!(
        "SINGLE TENSOR 8 MiB read+verify {one_ms:.1} ms, equal={}",
        one == ts[33].1
    );
    // 2. cache hit vs recompute (recompute time is an ASSUMPTION, see doc): SD-class latent 4x64x64 F16 = 32 KiB
    let mut g = GenCache::open(
        &d.join("g"),
        CacheLimits {
            max_entry_bytes: 8 << 20,
            max_total_bytes: 256 << 20,
        },
    )
    .unwrap();
    let lat = vec![7u8; 4 * 64 * 64 * 2];
    for step in 0..30u32 {
        g.put_latent("sd21", "a fox", 1, step, "F16", &[4, 64, 64], &lat)
            .unwrap();
    }
    let t = Instant::now();
    let n = 300;
    for i in 0..n {
        assert!(g.get_latent("sd21", "a fox", 1, (i % 30) as u32).is_some());
    }
    let hit_us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
    println!("LATENT HIT {hit_us:.0} us per 32 KiB entry");
    let frame = [&b"\x89PNG\r\n\x1a\n"[..], &vec![1u8; 600 << 10]].concat();
    g.put_frame("wan21", "wave", 1, 0, &frame).unwrap();
    let t = Instant::now();
    for _ in 0..100 {
        assert!(g.get_frame("wan21", "wave", 1, 0).is_some());
    }
    println!("FRAME HIT {:.0} us per 600 KiB entry", t.elapsed().as_secs_f64() * 1e4);
    // encoder cache: 576 tokens x 1152 F16 = 1.3 MiB
    let mut ec = EncoderCache::open(
        &d.join("e"),
        CacheLimits {
            max_entry_bytes: 8 << 20,
            max_total_bytes: 256 << 20,
        },
    )
    .unwrap();
    let id = image_id(b"x");
    let o = vec![3u8; 576 * 1152 * 2];
    ec.put("siglip", &id, &o).unwrap();
    let t = Instant::now();
    for _ in 0..50 {
        assert!(ec.get("siglip", &id).is_some());
    }
    println!(
        "ENCODER HIT {:.2} ms per 1.3 MiB entry",
        t.elapsed().as_secs_f64() * 20.0
    );
    // 3. adapter routing
    let (table, set) = synthetic_adapter_eval();
    let (mut ok, mut named, mut none_ok, mut none) = (0, 0, 0, 0);
    for (p, want) in &set {
        let got = table.pick(p, 0.5).map(|x| x.id);
        match want {
            Some(w) => {
                named += 1;
                ok += (got.as_deref() == Some(w.as_str())) as u32;
            }
            None => {
                none += 1;
                none_ok += got.is_none() as u32;
            }
        }
    }
    println!(
        "ROUTING prompts={} named {ok}/{named} correct; no-style {none_ok}/{none} correctly none",
        set.len()
    );
    // 4. images
    let st = ImageStore::open(&d.join("i"), 32 << 20, 100_000).unwrap();
    let t = Instant::now();
    for i in 0..500u32 {
        let mut b = b"\x89PNG\r\n\x1a\n".to_vec();
        b.extend(i.to_le_bytes());
        b.extend(vec![i as u8; 100 << 10]);
        st.put(&b, "bench").unwrap();
    }
    println!("IMAGE PUT 500 x 100 KiB in {:.2}s", t.elapsed().as_secs_f64());
    for (prec, name) in [(Precision::F32, "f32"), (Precision::Int8, "int8")] {
        for (dim, cl, per, sigma) in [
            (512usize, 100usize, 100usize, 0.8f32),
            (32, 100, 100, 0.8),
            (32, 100, 100, 1.2),
            (16, 100, 100, 1.2),
        ] {
            let t = Instant::now();
            let (r, q) = synthetic_recall(prec, dim, cl, per, sigma, 10, 300).unwrap();
            println!(
                "RECALL {name} dim={dim} images={} sigma={sigma} recall@10={r:.3} ({q} probes, {:.2}s incl. build)",
                cl * per,
                t.elapsed().as_secs_f64()
            );
        }
    }
    let _ = std::fs::remove_dir_all(&d);
}
