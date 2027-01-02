// =============================================================================
// File: crates/nxdb/tests/wave_n11_cli_and_kv2.rs
// Purpose: End-to-end CLI integration tests executing the compiled `nxdb`
//          binary (`CARGO_BIN_EXE_nxdb`) across all four Wave N11 subcommands:
//            - `nxdb rs84-selfcheck`
//            - `nxdb rs84-file <path>` (valid, unaligned length, empty, missing,
//              directory, oversized > 64 MiB)
//            - `nxdb kv2-verify`
//            - `nxdb physics-check --active-gib ... --host-ram-gib ...`
//              (AirLLM 405B trap, RAM-fit bypass, invalid/negative/NaN/inf/
//              missing flags, total < active)
//          plus direct negative-control tests for exact-span anchor mismatch
//          and `NXH-W12-04` arena/slab anti-thrash rules.
// Security: invokes `env!("CARGO_BIN_EXE_nxdb")` directly (never via `PATH`,
//           CWE-426); temp files live under `std::env::temp_dir()` with a
//           panic-safe `Drop` cleanup guard.
// =============================================================================

use nxdb::wave_n11_kv2_and_physics::{
    create_span_anchor, validate_arena_anti_thrash, verify_anchor_in_source, ArenaPolicyError, ArenaPolicyInput,
    Kv2Error,
};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("nxdb-wave-n11-{label}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn run_nxdb(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(args)
        .output()
        .expect("nxdb binary executes")
}

fn parse_stdout_json(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("stdout must be valid JSON")
}

#[test]
fn cli_rs84_selfcheck_verifies_roundtrip_and_5_loss_rejection() {
    let out = run_nxdb(&["rs84-selfcheck"]);
    let json = parse_stdout_json(&out);
    assert_eq!(json["schema"], "nxdb.wave_n11.rs84_cli_receipt.v1");
    assert_eq!(json["data_shards"], 8);
    assert_eq!(json["parity_shards"], 4);
    assert_eq!(json["total_shards"], 12);
    assert_eq!(json["expansion_ratio"], 1.5);
    assert_eq!(json["rebuild_4_bit_identical"], true);
    assert_eq!(json["dropped_5_rejected"], true);
    assert_eq!(json["ok"], true);
    assert_eq!(json["original_sha256"], json["rebuilt_sha256"]);
    assert!(json["encode_mb_per_s"].as_f64().unwrap_or(0.0) > 0.0);
    assert!(json["reconstruct_mb_per_s"].as_f64().unwrap_or(0.0) > 0.0);
}

#[test]
fn cli_rs84_file_valid_unaligned_and_empty() {
    let tmp = TempDirGuard::new("rs84-ok");

    // Non-multiple-of-8 length ensures zero-padding + truncation preserves exact bytes.
    let unaligned = tmp.path().join("payload-137.bin");
    let bytes: Vec<u8> = (0u8..137).map(|b| b.wrapping_mul(73).wrapping_add(11)).collect();
    std::fs::write(&unaligned, &bytes).expect("write unaligned test file");
    let json = parse_stdout_json(&run_nxdb(&["rs84-file", unaligned.to_str().unwrap()]));
    assert_eq!(json["original_bytes"], 137);
    assert_eq!(json["padded_bytes"], 144);
    assert_eq!(json["shard_bytes"], 18);
    assert_eq!(json["rebuild_4_bit_identical"], true);
    assert_eq!(json["dropped_5_rejected"], true);
    assert_eq!(json["ok"], true);
    assert_eq!(json["original_sha256"], json["rebuilt_sha256"]);
    assert_eq!(json["file_name"], "payload-137.bin");

    // Empty 0-byte file succeeds cleanly with zero-length shards.
    let empty = tmp.path().join("empty.bin");
    std::fs::write(&empty, []).expect("write empty test file");
    let empty_json = parse_stdout_json(&run_nxdb(&["rs84-file", empty.to_str().unwrap()]));
    assert_eq!(empty_json["original_bytes"], 0);
    assert_eq!(empty_json["shard_bytes"], 0);
    assert_eq!(empty_json["rebuild_4_bit_identical"], true);
    assert_eq!(empty_json["dropped_5_rejected"], true);
    assert_eq!(empty_json["ok"], true);
}

#[test]
fn cli_rs84_file_rejects_missing_directory_and_oversized() {
    let tmp = TempDirGuard::new("rs84-neg");

    // Missing file -> exit 1.
    let missing = tmp.path().join("does-not-exist.bin");
    let out_missing = run_nxdb(&["rs84-file", missing.to_str().unwrap()]);
    assert_eq!(out_missing.status.code(), Some(1));
    assert!(!out_missing.stderr.is_empty());

    // Directory -> exit 1 (regular files only).
    let out_dir = run_nxdb(&["rs84-file", tmp.path().to_str().unwrap()]);
    assert_eq!(out_dir.status.code(), Some(1));
    assert!(!out_dir.stderr.is_empty());

    // Oversized (64 MiB + 1 byte) -> exit 1 (`CWE-400` bounded handle read).
    let huge = tmp.path().join("too-big.bin");
    let f = std::fs::File::create(&huge).expect("create oversized file");
    f.set_len((64u64 << 20) + 1).expect("set oversized length");
    drop(f);
    let out_huge = run_nxdb(&["rs84-file", huge.to_str().unwrap()]);
    assert_eq!(out_huge.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out_huge.stderr);
    assert!(err.contains("64 MiB"), "unexpected stderr: {err}");
}

#[test]
fn cli_kv2_verify_passes_with_zero_helper_vram_and_verbatim_anchor() {
    let json = parse_stdout_json(&run_nxdb(&["kv2-verify"]));
    assert_eq!(json["schema"], "nxdb.wave_n11.nexus_kv2_verify.v1");
    assert_eq!(json["helper_vram_bytes"], 0);
    assert_eq!(json["offline_training_secs"], 0);
    assert_eq!(json["verbatim_positive_ok"], true);
    assert_eq!(json["verbatim_negative_rejected"], true);
    assert_eq!(json["all_ok"], true);
    assert!(json["compression_ratio"].as_f64().unwrap_or(0.0) > 1.0);
    let attr = json["source_attribution"].as_str().unwrap_or("");
    assert!(attr.contains("KIVI") && attr.contains("QJL") && attr.contains("zero KVBits"));
}

#[test]
fn cli_physics_check_flags_airllm_trap_and_ram_fit_bypass() {
    let trap = parse_stdout_json(&run_nxdb(&[
        "physics-check",
        "--active-gib",
        "810",
        "--total-gib",
        "810",
        "--ssd-gbps",
        "3.5",
        "--ram-gbps",
        "50",
        "--pcie-gbps",
        "16",
        "--host-ram-gib",
        "16",
    ]));
    assert_eq!(trap["schema"], "nxdb.wave_n11.pre_download_physics.v1");
    assert_eq!(trap["q1_token_latency"]["bottleneck_tier"], "ssd");
    assert_eq!(trap["q1_token_latency"]["airllm_trap"], true);
    assert_eq!(trap["q2_disk_footprint"]["split_disk_required_gib"], 1620.0);
    assert_eq!(trap["q2_disk_footprint"]["split_disk_warning"], true);
    assert_eq!(trap["q3_sparse_and_ram_fit"]["ram_fit_bypass_streaming"], false);
    assert_eq!(trap["q4_workload_mode"]["interactive_chat_viable"], false);
    assert_eq!(
        trap["q4_workload_mode"]["recommendation"],
        "airllm_trap_do_not_download"
    );

    let ram_fit = parse_stdout_json(&run_nxdb(&[
        "physics-check",
        "--active-gib",
        "8",
        "--total-gib",
        "8",
        "--ssd-gbps",
        "3.5",
        "--ram-gbps",
        "50",
        "--pcie-gbps",
        "16",
        "--host-ram-gib",
        "32",
    ]));
    assert_eq!(ram_fit["q1_token_latency"]["airllm_trap"], false);
    assert_eq!(ram_fit["q3_sparse_and_ram_fit"]["ram_fit_bypass_streaming"], true);
    assert_eq!(ram_fit["q4_workload_mode"]["interactive_chat_viable"], true);
    assert_eq!(ram_fit["q4_workload_mode"]["recommendation"], "ram_fit_direct");
}

#[test]
fn cli_physics_check_rejects_invalid_inputs() {
    let bad_cases: &[&[&str]] = &[
        // Negative active-gib.
        &[
            "physics-check",
            "--active-gib",
            "-5",
            "--total-gib",
            "8",
            "--ssd-gbps",
            "3.5",
            "--ram-gbps",
            "50",
            "--pcie-gbps",
            "16",
            "--host-ram-gib",
            "32",
        ],
        // Zero ssd-gbps.
        &[
            "physics-check",
            "--active-gib",
            "8",
            "--total-gib",
            "8",
            "--ssd-gbps",
            "0",
            "--ram-gbps",
            "50",
            "--pcie-gbps",
            "16",
            "--host-ram-gib",
            "32",
        ],
        // NaN ram-gbps.
        &[
            "physics-check",
            "--active-gib",
            "8",
            "--total-gib",
            "8",
            "--ssd-gbps",
            "3.5",
            "--ram-gbps",
            "NaN",
            "--pcie-gbps",
            "16",
            "--host-ram-gib",
            "32",
        ],
        // Infinite pcie-gbps.
        &[
            "physics-check",
            "--active-gib",
            "8",
            "--total-gib",
            "8",
            "--ssd-gbps",
            "3.5",
            "--ram-gbps",
            "50",
            "--pcie-gbps",
            "inf",
            "--host-ram-gib",
            "32",
        ],
        // Missing --host-ram-gib.
        &[
            "physics-check",
            "--active-gib",
            "8",
            "--total-gib",
            "8",
            "--ssd-gbps",
            "3.5",
            "--ram-gbps",
            "50",
            "--pcie-gbps",
            "16",
        ],
        // total_gib < active_gib.
        &[
            "physics-check",
            "--active-gib",
            "100",
            "--total-gib",
            "50",
            "--ssd-gbps",
            "3.5",
            "--ram-gbps",
            "50",
            "--pcie-gbps",
            "16",
            "--host-ram-gib",
            "32",
        ],
    ];
    for args in bad_cases {
        let out = run_nxdb(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected usage error exit 2 for {args:?}, got {:?} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "failed invocation must not print stdout");
    }
}

#[test]
fn library_anchor_mismatch_and_arena_anti_thrash_negative_controls() {
    let source = b"exact code line: let answer = 42;\n";
    let anchor = create_span_anchor("line-1", source, 17, 15).expect("create anchor");
    assert!(verify_anchor_in_source(&anchor, source).is_ok());

    let mut tampered = source.to_vec();
    tampered[20] ^= 0x04;
    assert_eq!(
        verify_anchor_in_source(&anchor, &tampered),
        Err(Kv2Error::AnchorMismatch)
    );

    let bad_arena = ArenaPolicyInput {
        uses_preallocated_arena: false,
        per_layer_cache_flush_enabled: true,
        per_layer_gc_alloc_churn: true,
        runtime_blockwise_decompression: true,
        prefetch_enabled: false,
        model_fits_in_host_ram: true,
        uses_pcie_streaming: true,
        slab_bytes: 4 * 1024 * 1024,
        max_arena_bytes: 64 * 1024 * 1024,
    };
    let verdict = validate_arena_anti_thrash(&bad_arena).expect("valid slab geometry");
    assert!(!verdict.ok);
    assert_eq!(verdict.rejected_reasons.len(), 5);
    assert_eq!(verdict.require_ok(), Err(ArenaPolicyError::PolicyRejected));
}
