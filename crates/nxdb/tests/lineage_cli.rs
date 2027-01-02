// =============================================================================
// File: crates/nxdb/tests/lineage_cli.rs
// Purpose: the way a person uses merged models on the command line (NXDB-73, NXDB-83): import two models, keep their
//          merge as a recipe, attach benchmark results, build the model from the recipe, look at its record, export it.
// Inputs:  two tiny GGUF files made here; no network, no real model.
// Outputs: assertions only; a new folder under the system's temporary folder, removed at the end.
// Security: checks that a refused evidence file changes nothing, and that `lineage show` says when the source folders
//           were not checked (CWE-345).
// Dependencies: std, serde_json (dev-dependency of nxdb).
// =============================================================================

use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

/// A GGUF with a token table and one layer of one matrix, 8 x 4 numbers each, all F32.
fn gguf(first: f32) -> Vec<u8> {
    let text = |s: &str| [&(s.len() as u64).to_le_bytes()[..], s.as_bytes()].concat();
    let number = |key: &str, v: u32| [text(key), 4u32.to_le_bytes().to_vec(), v.to_le_bytes().to_vec()].concat();
    let values: Vec<u8> = (0..32u8)
        .map(|i| if i == 0 { first } else { f32::from(i) / 7.0 })
        .flat_map(f32::to_le_bytes)
        .collect();
    let mut h = [
        &b"GGUF"[..],
        &3u32.to_le_bytes(),
        &2u64.to_le_bytes(),
        &2u64.to_le_bytes(),
    ]
    .concat();
    h.extend(
        [
            text("general.architecture"),
            8u32.to_le_bytes().to_vec(),
            text("testarch"),
        ]
        .concat(),
    );
    h.extend(number("testarch.block_count", 1));
    let tensors: [(&str, &[u64], u64); 2] = [
        ("token_embd.weight", &[8, 4], 0),
        ("blk.0.ffn_down.weight", &[8, 4], 128),
    ];
    for (name, dims, offset) in tensors {
        h.extend(text(name));
        h.extend((dims.len() as u32).to_le_bytes());
        h.extend(dims.iter().flat_map(|d| d.to_le_bytes()));
        h.extend(0u32.to_le_bytes()); // F32
        h.extend(offset.to_le_bytes());
    }
    h.resize(h.len().next_multiple_of(32), 0);
    [h, values.clone(), values].concat()
}

/// Runs `nxdb` in `dir`.
fn nxdb(dir: &Path, line: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nxdb"));
    c.current_dir(dir).args(line.split(' ')).output().unwrap()
}

/// The JSON a successful command prints.
fn json(dir: &Path, line: &str) -> Value {
    let o = nxdb(dir, line);
    assert!(o.status.success(), "{line}: {}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}

/// Exit code and first line of the message of a command that must fail.
fn refused(dir: &Path, line: &str) -> (i32, String) {
    let o = nxdb(dir, line);
    let said = String::from_utf8(o.stderr).unwrap();
    (o.status.code().unwrap(), said.lines().next().unwrap().to_string())
}

/// An evidence line as `nexus-bench evidence` prints it.
fn result(file: Option<&Value>, value: u32) -> String {
    let zeros = "0".repeat(64);
    let id = format!("bafkreia{}", "a".repeat(51));
    let mut v = serde_json::json!({
        "format": "nexus-bench-evidence-v1", "kind": "result", "record_sha256": zeros, "record_id": id,
        "signer": zeros, "model_cid": id, "benchmark": "livecodebench", "value_micro": value, "direction": "higher",
        "items": 40, "hardware_class": "cpu", "time_ms": 1, "benchmark_version": "6", "settings_sha256": zeros,
    });
    if let Some(sha) = file {
        v["model_sha256"] = sha.clone();
    }
    v.to_string()
}

#[test]
fn a_recipe_with_its_benchmark_results_from_start_to_end() {
    let d = std::env::temp_dir().join(format!("nxdb-lineage-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let mut files = Vec::new();
    for (name, first) in [("a", 0.0), ("b", 1.0)] {
        std::fs::write(d.join(format!("{name}.gguf")), gguf(first)).unwrap();
        files.push(json(&d, &format!("model import {name}.gguf {name}")));
    }
    let made = json(
        &d,
        "lineage merge recipe --source a --weight 0.1 --source b --weight 0.3 --recipe-only --min-free-bytes 1",
    );
    let shown = json(&d, "lineage show recipe");
    assert_eq!(shown["sources_checked"], false);
    assert_eq!(shown["lineage"]["recipe_only"], true);
    assert_eq!(shown["lineage"]["output_model_root"], made["output_root"]);
    assert_eq!(
        json(&d, "lineage show recipe --source a --source b")["sources_checked"],
        true
    );
    assert_eq!(refused(&d, "lineage show recipe --source b --source a").0, 1);

    // Results: of the merged model and its second source by their files, of the first source by a person's word.
    let source_b = &shown["lineage"]["sources"][1]["source_sha256"];
    let named = [
        result(Some(&shown["output_sha256"]), 250_000),
        result(Some(source_b), 350_000),
    ];
    std::fs::write(d.join("named.jsonl"), named.join("\n")).unwrap();
    std::fs::write(d.join("said.jsonl"), result(None, 25_000)).unwrap();
    std::fs::write(d.join("bad.jsonl"), format!("{}\n{{}}\n", result(None, 1))).unwrap();
    assert_eq!(json(&d, "lineage evidence recipe --file named.jsonl")["taken"], 2);
    let needs = refused(&d, "lineage evidence recipe --file said.jsonl");
    assert!(
        needs.0 == 1 && needs.1.contains("line 1: evidence_needs_subject"),
        "{needs:?}"
    );
    json(&d, "lineage evidence recipe --file said.jsonl --subject source:0");
    let bad = refused(&d, "lineage evidence recipe --file bad.jsonl --subject output");
    assert!(bad.0 == 1 && bad.1.contains("line 2: bad_evidence_line"), "{bad:?}");
    assert_eq!(refused(&d, "lineage evidence recipe").0, 2);

    let built = json(
        &d,
        "lineage materialize recipe built --source a --source b --min-free-bytes 1",
    );
    assert_eq!(built["output_root"], made["output_root"]);
    let shown = json(&d, "lineage show built --source a --source b");
    let results = shown["results"].as_array().unwrap();
    let checked: Vec<_> = results
        .iter()
        .map(|r| (r["subject"].as_str().unwrap(), &r["file_checked"]))
        .collect();
    assert_eq!(
        checked,
        [
            ("output", &true.into()),
            ("source:1", &true.into()),
            ("source:0", &false.into())
        ]
    );
    let c = &shown["evidence_comparison"];
    assert_eq!(c["regressed_below_best_source"], true);
    assert_eq!(c["results"][0]["best_source"], "source:1");
    let out = json(&d, "lineage export built built.gguf --source a --source b");
    assert_eq!(out["sha256"], shown["output_sha256"]);
    std::fs::remove_dir_all(&d).unwrap();
}
