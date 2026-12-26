// =============================================================================
// File: crates/nxdb/examples/nxdb82_bench.rs
// Purpose: NXDB-82 measurement — Lookup::read_row & Lookup::read_rows across
//          low-bit block formats (Q2_K 84 B/row, Q4_K 144 B/row) vs Q8_0
//          (272 B/row) and F16 (512 B/row) for a 256-dim embedding table.
// Usage:   cargo run --release --example nxdb82_bench [OUT_JSON]
// =============================================================================

use nxdb::gguf::ggml_block;
use nxdb::lookup::{Lookup, LookupConfig, Placement};
use nxdb::model::{import_gguf, Model};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Instant;

const VOCAB_ROWS: u64 = 16_384;
const DIM: u64 = 256;
const SINGLE_READS: usize = 20_000;
const BATCH_SIZE: usize = 64;
const BATCH_ROUNDS: usize = 200;

fn put_str(b: &mut Vec<u8>, s: &str) {
    b.extend((s.len() as u64).to_le_bytes());
    b.extend(s.as_bytes());
}

fn synth_fill(buf: &mut [u8], seed: u64, base_off: u64) {
    for (i, byte) in buf.iter_mut().enumerate() {
        let pos = base_off + i as u64;
        let mut z = (pos >> 3)
            .wrapping_add(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15))
            .wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        *byte = (z >> ((pos & 7) * 8)) as u8;
    }
}

fn write_single_table_gguf(path: &Path, ggml_type: u32, row_bytes: u64, rows: u64) {
    let total_bytes = row_bytes * rows;
    let mut h = Vec::new();
    h.extend(0x4655_4747u32.to_le_bytes());
    h.extend(3u32.to_le_bytes());
    h.extend(1u64.to_le_bytes());
    h.extend(2u64.to_le_bytes());
    put_str(&mut h, "general.architecture");
    h.extend(8u32.to_le_bytes());
    put_str(&mut h, "testarch");
    put_str(&mut h, "general.alignment");
    h.extend(4u32.to_le_bytes());
    h.extend(32u32.to_le_bytes());
    put_str(&mut h, "token_embd.weight");
    h.extend(2u32.to_le_bytes());
    h.extend(DIM.to_le_bytes());
    h.extend(rows.to_le_bytes());
    h.extend(ggml_type.to_le_bytes());
    h.extend(0u64.to_le_bytes());
    while h.len() % 32 != 0 {
        h.push(0);
    }
    let mut f = BufWriter::with_capacity(1 << 20, File::create(path).unwrap());
    f.write_all(&h).unwrap();
    let mut done = 0u64;
    let mut chunk = vec![0u8; 1 << 20];
    while done < total_bytes {
        let n = ((total_bytes - done) as usize).min(chunk.len());
        synth_fill(&mut chunk[..n], ggml_type as u64 + 17, done);
        f.write_all(&chunk[..n]).unwrap();
        done += n as u64;
    }
    f.flush().unwrap();
}

fn pct(sorted: &[u64], q: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() - 1) as f64) * q).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn zipf_keys(rows: u64, n: usize) -> Vec<u64> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut keys = Vec::with_capacity(n);
    for _ in 0..n {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let u = ((state >> 11) as f64) / ((1u64 << 53) as f64);
        let k = ((rows as f64).powf(u) as u64).saturating_sub(1) % rows;
        keys.push(k);
    }
    keys
}

struct FormatSpec {
    name: &'static str,
    ggml_type: u32,
}

fn bench_format(root: &Path, spec: &FormatSpec, keys: &[u64], batches: &[Vec<u64>]) -> String {
    let (be, bb) = ggml_block(spec.ggml_type).expect("supported ggml type");
    assert_eq!(DIM % be, 0);
    let row_bytes = (DIM / be) * bb;
    let tensor_bytes = row_bytes * VOCAB_ROWS;

    let gguf = root.join(format!("{}.gguf", spec.name));
    let dir = root.join(format!("{}.nxdbm", spec.name));
    write_single_table_gguf(&gguf, spec.ggml_type, row_bytes, VOCAB_ROWS);
    let _ = fs::remove_dir_all(&dir);
    import_gguf(&gguf, &dir).expect("import gguf");
    let rows_file_bytes = fs::metadata(dir.join("rows.nxdbp")).unwrap().len();
    let model = Model::open(&dir).expect("open model");

    // 1. Cached (default 64 MiB chunk cache): warm pass after 1 priming pass.
    let cached = Lookup::open(&model, &dir, &Placement::default(), LookupConfig::default()).unwrap();
    let (shape_rows, shape_rb) = cached.shape("token_embd.weight").unwrap();
    assert_eq!(shape_rows, VOCAB_ROWS);
    assert_eq!(shape_rb, row_bytes);

    for &k in keys {
        let row = cached.read_row("token_embd.weight", k).unwrap();
        assert_eq!(row.len() as u64, row_bytes);
    }
    let stats_prime = cached.stats();
    let mut cached_ns = Vec::with_capacity(keys.len());
    for &k in keys {
        let t0 = Instant::now();
        let row = cached.read_row("token_embd.weight", k).unwrap();
        let elapsed = t0.elapsed().as_nanos() as u64;
        std::hint::black_box(row.len());
        cached_ns.push(elapsed);
    }
    cached_ns.sort_unstable();

    // 2. Cached batch read_rows (64 rows x 200 rounds)
    for b in batches.iter().take(10) {
        let _ = cached.read_rows("token_embd.weight", b).unwrap();
    }
    let t_batch_cached = Instant::now();
    for b in batches {
        let rb = cached.read_rows("token_embd.weight", b).unwrap();
        assert_eq!(rb.row_bytes, row_bytes);
    }
    let batch_cached_us = t_batch_cached.elapsed().as_micros() as f64;
    let batch_cached_rps = ((batches.len() * BATCH_SIZE) as f64) / (batch_cached_us / 1e6);

    // 3. Uncached (chunk_cache_bytes = 0) batch read_rows (every distinct chunk read + SHA-256 checked)
    let uncached = Lookup::open(
        &model,
        &dir,
        &Placement::default(),
        LookupConfig {
            chunk_cache_bytes: 0,
            row_cache_bytes: 0,
            threads: 1,
            map_rows: false,
        },
    )
    .unwrap();
    let uncached_samples = batches.len().min(32);
    let mut uncached_chunks = 0u64;
    let mut uncached_bytes_verified = 0u64;
    let t_batch_uncached = Instant::now();
    for b in &batches[..uncached_samples] {
        let rb = uncached.read_rows("token_embd.weight", b).unwrap();
        uncached_chunks += rb.report.chunks_verified;
        uncached_bytes_verified += rb.report.bytes_verified;
    }
    let batch_uncached_us = t_batch_uncached.elapsed().as_micros() as f64;
    let uncached_single_sample = 400usize;
    let mut uncached_single_us = Vec::with_capacity(uncached_single_sample);
    for &k in &keys[..uncached_single_sample] {
        let t0 = Instant::now();
        let row = uncached.read_row("token_embd.weight", k).unwrap();
        uncached_single_us.push(t0.elapsed().as_micros() as u64);
        std::hint::black_box(row.len());
    }
    uncached_single_us.sort_unstable();

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_file(&gguf);

    let json = format!(
        "    {{\n      \"format\": \"{}\",\n      \"ggml_type\": {},\n      \"row_bytes\": {},\n      \"tensor_bytes\": {},\n      \"rows_partition_bytes\": {},\n      \"prime_chunks_verified\": {},\n      \"prime_bytes_verified\": {},\n      \"cached_single_p50_ns\": {},\n      \"cached_single_p95_ns\": {},\n      \"cached_batch64_rows_per_sec\": {:.1},\n      \"uncached_single_p50_us\": {},\n      \"uncached_single_p95_us\": {},\n      \"uncached_batch64_mean_ms\": {:.3},\n      \"uncached_batch64_mean_chunks\": {:.2},\n      \"uncached_batch64_bytes_verified\": {}\n    }}",
        spec.name,
        spec.ggml_type,
        row_bytes,
        tensor_bytes,
        rows_file_bytes,
        stats_prime.chunks_verified,
        stats_prime.bytes_verified,
        pct(&cached_ns, 0.5),
        pct(&cached_ns, 0.95),
        batch_cached_rps,
        pct(&uncached_single_us, 0.5),
        pct(&uncached_single_us, 0.95),
        (batch_uncached_us / 1000.0) / (uncached_samples as f64),
        (uncached_chunks as f64) / (uncached_samples as f64),
        uncached_bytes_verified / (uncached_samples as u64),
    );
    println!(
        "{:<5} row={:>3} B  rows.nxdbp={:>8} B  cached_p50={:>4} ns  cached_batch={:>9.0} rows/s  uncached_p50={:>4} us  uncached_b64={:.2} ms ({:.1} chunks, {} B)",
        spec.name,
        row_bytes,
        rows_file_bytes,
        pct(&cached_ns, 0.5),
        batch_cached_rps,
        pct(&uncached_single_us, 0.5),
        (batch_uncached_us / 1000.0) / (uncached_samples as f64),
        (uncached_chunks as f64) / (uncached_samples as f64),
        uncached_bytes_verified / (uncached_samples as u64),
    );
    json
}

fn main() {
    let out_path = std::env::args().nth(1);
    let root = std::env::temp_dir().join(format!("nxdb82-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let specs = [
        FormatSpec {
            name: "Q2_K",
            ggml_type: 10,
        },
        FormatSpec {
            name: "Q4_K",
            ggml_type: 12,
        },
        FormatSpec {
            name: "Q8_0",
            ggml_type: 8,
        },
        FormatSpec {
            name: "F16",
            ggml_type: 1,
        },
    ];
    let keys = zipf_keys(VOCAB_ROWS, SINGLE_READS);
    let batches: Vec<Vec<u64>> = (0..BATCH_ROUNDS)
        .map(|i| {
            let start = (i * BATCH_SIZE) % (keys.len() - BATCH_SIZE);
            keys[start..start + BATCH_SIZE].to_vec()
        })
        .collect();

    let mut entries = Vec::new();
    for spec in &specs {
        entries.push(bench_format(&root, spec, &keys, &batches));
    }
    let _ = fs::remove_dir_all(&root);

    let full_json = format!(
        "{{\n  \"study\": \"NXDB-82\",\n  \"vocab_rows\": {},\n  \"dim\": {},\n  \"single_reads\": {},\n  \"batch_size\": {},\n  \"batch_rounds\": {},\n  \"results\": [\n{}\n  ]\n}}\n",
        VOCAB_ROWS,
        DIM,
        SINGLE_READS,
        BATCH_SIZE,
        BATCH_ROUNDS,
        entries.join(",\n")
    );
    if let Some(p) = out_path {
        if let Some(parent) = Path::new(&p).parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, &full_json).unwrap();
        println!("Wrote JSON report to {p}");
    }
}
