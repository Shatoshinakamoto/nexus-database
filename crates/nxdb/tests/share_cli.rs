// crates/nxdb/tests/share_cli.rs: `nxdb share` as a person runs it (NXDB-62).
//
// Purpose: two model files that share a tensor are added, listed, one is removed and the other rebuilt bit for bit;
//          bad ids, a missing store and an existing output file are refused.
// Security: exercises the refusals (CWE-20, CWE-73). Uses only small files made here.

use std::path::Path;
use std::process::{Command, Output};

/// Runs the built `nxdb` program.
fn nxdb(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(args)
        .output()
        .expect("run nxdb")
}

/// Writes a safetensors file with one shared and one own U8 tensor.
fn model(path: &Path, own: u8) {
    let head = r#"{"embed":{"dtype":"U8","shape":[4000],"data_offsets":[0,4000]},"head":{"dtype":"U8","shape":[10],"data_offsets":[4000,4010]}}"#;
    let mut out = (head.len() as u64).to_le_bytes().to_vec();
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&[5u8; 4000]);
    out.extend_from_slice(&[own; 10]);
    std::fs::write(path, out).expect("write model");
}

#[test]
fn share_add_list_remove_export() {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("share-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch");
    let p = |n: &str| d.join(n).to_str().expect("utf-8 path").to_string();
    model(&d.join("a.safetensors"), 1);
    model(&d.join("b.safetensors"), 2);
    let (store, a, b, out) = (p("store"), p("a.safetensors"), p("b.safetensors"), p("out.safetensors"));

    assert!(
        !nxdb(&["share", "list", &store]).status.success(),
        "a missing store is not an empty one"
    );
    assert!(nxdb(&["share", "add", &store, "a", &a]).status.success());
    let second = nxdb(&["share", "add", &store, "b", &b]);
    let report: serde_json::Value = serde_json::from_slice(&second.stdout).expect("report");
    assert_eq!(report["stored_new_bytes"], 10);
    assert_eq!(nxdb(&["share", "add", &store, "bad id", &a]).status.code(), Some(2));

    let list: serde_json::Value = serde_json::from_slice(&nxdb(&["share", "list", &store]).stdout).expect("list");
    assert!(list["stored_bytes"].as_u64() < list["model_bytes"].as_u64());

    assert!(nxdb(&["share", "remove", &store, "a"]).status.success());
    assert!(nxdb(&["share", "export", &store, "b", &out]).status.success());
    assert_eq!(std::fs::read(&out).expect("out"), std::fs::read(&b).expect("b"));
    assert!(
        !nxdb(&["share", "export", &store, "b", &out]).status.success(),
        "no overwrite"
    );
    let _ = std::fs::remove_dir_all(&d);
}
