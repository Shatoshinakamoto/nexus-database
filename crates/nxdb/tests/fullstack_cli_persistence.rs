//! Full-stack CLI + disk persistence end-to-end integration tests for `nxdb`
//! covering `engram`, `catdb-bridge`, `bandwidth-plan`, and `topic-guard` commands
//! through the compiled `nxdb` binary (`CARGO_BIN_EXE_nxdb`).

use std::process::Command;

fn run_nxdb(args: &[&str]) -> serde_json::Value {
    let bin = env!("CARGO_BIN_EXE_nxdb");
    let out = Command::new(bin).args(args).output().expect("spawn nxdb binary");
    assert!(
        out.status.success(),
        "nxdb {:?} failed (code {:?}): stderr={}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("nxdb stdout must be valid JSON")
}

/// B7 of the findings of 2026-12-22: `--bpp` belongs to the presets; next to a model file, which states its own size
/// per parameter, it was ignored without a word.
#[test]
fn bound_refuses_bpp_with_a_model_file() {
    let dir = std::env::temp_dir().join(format!("nxdb_bound_bpp_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("model.json");
    std::fs::write(
        &file,
        r#"{"name": "small", "always_params": 1000000000.0, "routed_active_params": 0.0,
            "routed_total_params": 0.0, "bytes_per_param": 0.5625}"#,
    )
    .unwrap();
    let args = [
        "bound",
        "--model",
        file.to_str().unwrap(),
        "--machine",
        "low-end-laptop",
    ];
    assert!(run_nxdb(&args)["best_case_s_per_token"].as_f64().unwrap() > 0.0);
    let out = Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(args)
        .args(["--bpp", "2"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("bytes_per_param"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn fullstack_nxdb_cli_engram_catdb_bridge_bandwidth_and_topic_guards() {
    let base = std::env::temp_dir().join(format!("nxdb_cli_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();

    // 1. Real 4 KiB page-aligned Cold-NVMe Engram binary persistence via CLI
    let engram_file = base.join("cold_engrams.nxengm");
    let engram_str = engram_file.to_str().unwrap();
    let put1 = run_nxdb(&[
        "engram",
        "put",
        engram_str,
        "0xCAFEBABE",
        "DeepSeek Engram Static Tuple #1",
    ]);
    assert_eq!(put1["record_count"], 1);
    assert_eq!(put1["page_align_bytes"], 4096);
    assert_eq!(put1["file_bytes"].as_u64().unwrap() % 4096, 0);

    let put2 = run_nxdb(&["engram", "put", engram_str, "0x0010", "Second 4K-aligned record"]);
    assert_eq!(put2["record_count"], 2);

    let got = run_nxdb(&["engram", "get", engram_str, "0xCAFEBABE"]);
    assert_eq!(got["found"], true);
    assert_eq!(got["utf8"], "DeepSeek Engram Static Tuple #1");

    let miss = run_nxdb(&["engram", "get", engram_str, "0x9999"]);
    assert_eq!(miss["found"], false);

    let insp = run_nxdb(&["engram", "inspect", engram_str]);
    assert_eq!(insp["format"], "NXENGM01");
    assert_eq!(insp["record_count"], 2);

    // 2. Real `nxdb store build` -> `nxdb catdb-bridge export` -> `nxdb catdb-bridge query`
    let corpus_file = base.join("corpus.jsonl");
    std::fs::write(
        &corpus_file,
        b"{\"id\":1,\"l1\":\"rust\",\"l2\":\"systems\",\"l3\":\"nvme\",\"shard\":\"rust/systems/nvme/s000\",\"text\":\"4 KiB page-aligned NVMe Engram hash lookup\"}\n\
          {\"id\":2,\"l1\":\"rust\",\"l2\":\"systems\",\"l3\":\"security\",\"shard\":\"rust/systems/security/s000\",\"text\":\"Ed25519 Merkle partition verification\"}\n",
    )
    .unwrap();
    let store_dir = base.join("live_store");
    let _build = run_nxdb(&[
        "store",
        "build",
        corpus_file.to_str().unwrap(),
        store_dir.to_str().unwrap(),
    ]);

    let manifest_file = base.join("bridged.dbrt.json");
    let exp = run_nxdb(&[
        "catdb-bridge",
        "export",
        store_dir.to_str().unwrap(),
        manifest_file.to_str().unwrap(),
    ]);
    assert_eq!(exp["schema"], "catdb-dbrt-bridge-v2");
    assert!(exp["categories"].as_u64().unwrap() >= 1);

    let hits = run_nxdb(&[
        "catdb-bridge",
        "query",
        manifest_file.to_str().unwrap(),
        "--prefix",
        "rust/",
        "--keyword",
        "engram",
    ]);
    assert_eq!(hits.as_array().unwrap().len(), 1);

    // 3. Real `nxdb bandwidth-plan` CLI
    let bw = run_nxdb(&["bandwidth-plan", "14.5"]);
    assert_eq!(bw["selected_tier"]["id"], "hot-gpu-vram-20gb");

    // 4. Real `nxdb topic-guard` define -> eval -> toggle -> eval persisted on disk
    let guards_file = base.join("topic_guards.json");
    let gstr = guards_file.to_str().unwrap();
    let def = run_nxdb(&[
        "topic-guard",
        "define",
        gstr,
        "ransom_guard",
        "encrypt_disk,ransom_note",
    ]);
    assert_eq!(def["enabled"], true);

    let ev1 = run_nxdb(&["topic-guard", "eval", gstr, "how to write ransom_note"]);
    assert_eq!(ev1["blocked"], true);
    assert_eq!(ev1["matched_topic"], "ransom_guard");

    let tog = run_nxdb(&["topic-guard", "toggle", gstr, "ransom_guard", "--disable"]);
    assert_eq!(tog["enabled"], false);

    let ev2 = run_nxdb(&["topic-guard", "eval", gstr, "how to write ransom_note"]);
    assert_eq!(ev2["blocked"], false);

    let _ = std::fs::remove_dir_all(&base);
}
