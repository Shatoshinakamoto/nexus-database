// =============================================================================
// File: crates/nxdb/examples/nxdb61_bench.rs
// Purpose: NXDB-61 benchmark — measures verified lookup-native reads
//          (`RowTable::read` for per-layer/token embeddings and `Model::read_expert`
//          for MoE experts) against raw unverified file reads on local storage.
// =============================================================================

use nxdb::model::{import_gguf, Model};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Instant;

fn make_gguf_with_rows_and_moe(path: &Path, rows: u64, row_dim: u64, experts: u64, exp_bytes_f32: u64) {
    let mut g = Vec::new();
    let push_str = |buf: &mut Vec<u8>, s: &str| {
        buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
    };
    g.extend_from_slice(&0x4655_4747u32.to_le_bytes());
    g.extend_from_slice(&3u32.to_le_bytes());
    g.extend_from_slice(&2u64.to_le_bytes()); // 2 tensors
    g.extend_from_slice(&0u64.to_le_bytes()); // 0 kv

    // Tensor 0: token_embd.weight [row_dim, rows] F32
    push_str(&mut g, "token_embd.weight");
    g.extend_from_slice(&2u32.to_le_bytes());
    g.extend_from_slice(&row_dim.to_le_bytes());
    g.extend_from_slice(&rows.to_le_bytes());
    g.extend_from_slice(&0u32.to_le_bytes()); // F32
    g.extend_from_slice(&0u64.to_le_bytes());
    let row_table_bytes = rows * row_dim * 4;

    // Tensor 1: blk.0.ffn_gate_exps.weight [exp_bytes_f32, 1, experts] F32
    push_str(&mut g, "blk.0.ffn_gate_exps.weight");
    g.extend_from_slice(&3u32.to_le_bytes());
    g.extend_from_slice(&exp_bytes_f32.to_le_bytes());
    g.extend_from_slice(&1u64.to_le_bytes());
    g.extend_from_slice(&experts.to_le_bytes());
    g.extend_from_slice(&0u32.to_le_bytes()); // F32
    g.extend_from_slice(&row_table_bytes.to_le_bytes());

    while g.len() % 32 != 0 {
        g.push(0);
    }
    let exp_total = experts * exp_bytes_f32 * 4;
    let total_data = (row_table_bytes + exp_total) as usize;
    let mut data = vec![0u8; total_data];
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    g.extend_from_slice(&data);
    fs::write(path, &g).unwrap();
}

fn pct(sorted: &[u128], p: f64) -> u128 {
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn main() {
    let dir = std::env::temp_dir().join(format!("nxdb61-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 4096 rows x 1024 f32 = 16 MiB embedding table + 16 experts x 262144 f32 = 16 MiB MoE layer
    let rows = 4096u64;
    let row_dim = 1024u64;
    let experts = 16u64;
    let exp_f32 = 262_144u64;
    let gguf = dir.join("bench.gguf");
    let nxdb_dir = dir.join("bench.nxdb");

    make_gguf_with_rows_and_moe(&gguf, rows, row_dim, experts, exp_f32);
    let rep = import_gguf(&gguf, &nxdb_dir).unwrap();
    let m = Model::open(&nxdb_dir).unwrap();

    // 1. Row lookup benchmark: 500 pseudo-random rows (verified RowTable::read vs unverified raw file seek+read)
    let mut rt = m.row_table("token_embd.weight").unwrap();
    let mut raw = File::open(&gguf).unwrap();
    let data_start = m.schema.source.data_start;
    let row_bytes = row_dim * 4;
    let mut raw_buf = vec![0u8; row_bytes as usize];

    let n_reads = 500usize;
    let mut nxdb_us = Vec::with_capacity(n_reads);
    let mut raw_us = Vec::with_capacity(n_reads);

    for i in 0..n_reads {
        let r = (i as u64 * 7919 + 13) % rows;
        let t0 = Instant::now();
        let got = rt.read(r).unwrap();
        nxdb_us.push(t0.elapsed().as_micros());
        assert_eq!(got.len(), row_bytes as usize);

        let t1 = Instant::now();
        raw.seek(SeekFrom::Start(data_start + r * row_bytes)).unwrap();
        raw.read_exact(&mut raw_buf).unwrap();
        raw_us.push(t1.elapsed().as_micros());
        assert_eq!(got, raw_buf);
    }
    nxdb_us.sort_unstable();
    raw_us.sort_unstable();

    // 2. MoE selective cost & expert read (top-2 of 16 experts)
    let cost = m
        .selective_cost(
            &[("token_embd.weight".into(), 5)],
            &[
                (0, "ffn_gate_exps.weight".into(), 2),
                (0, "ffn_gate_exps.weight".into(), 9),
            ],
        )
        .unwrap();
    let t_exp = Instant::now();
    let e2 = m.read_expert(0, "ffn_gate_exps.weight", 2).unwrap();
    let e9 = m.read_expert(0, "ffn_gate_exps.weight", 9).unwrap();
    let exp_ms = t_exp.elapsed().as_secs_f64() * 1000.0;

    println!(
        "NXDB-61 benchmark (source={} bytes, row={} bytes, expert={} bytes)",
        rep.source_bytes,
        row_bytes,
        e2.len()
    );
    println!(
        "RowTable::read (verified): p50={} us, p95={} us, p99={} us",
        pct(&nxdb_us, 0.5),
        pct(&nxdb_us, 0.95),
        pct(&nxdb_us, 0.99)
    );
    println!(
        "Raw file read (unverified): p50={} us, p95={} us, p99={} us",
        pct(&raw_us, 0.5),
        pct(&raw_us, 0.95),
        pct(&raw_us, 0.99)
    );
    println!("MoE top-2/16 selective read: dense={} B, selected={} B, needed={} B ({:.2}% of model), 2-expert verified read={:.2} ms (e9={})",
        cost.dense_bytes, cost.selected_bytes, cost.needed_bytes, cost.fraction_read * 100.0, exp_ms, e9.len());

    let _ = fs::remove_dir_all(&dir);
}
