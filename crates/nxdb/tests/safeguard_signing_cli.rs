// =============================================================================
// File: crates/nxdb/tests/safeguard_signing_cli.rs
// Purpose: process test of signed safeguard reports (audit 2026-12-19 item 16): `nxdb safeguards card|data --sign
//          KEYDIR --out FILE` and `nxdb safeguards verify`.
// Inputs:  a temporary model card, chat template, dataset rows and key folder this test creates.
// Security checks: verification is deny by default (no trust = usage error), an edited report or a changed input
//          file is refused, a revoked key is refused, `--out` never overwrites, and the printed report is
//          byte-identical to the signed text.
// Dependencies: std, serde_json; the `nxdb` binary built by cargo.
// =============================================================================

use std::path::Path;
use std::process::{Command, Output};

fn nxdb(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nxdb")).args(args).output().unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn sign_and_verify_card_and_data_reports() {
    let d = std::env::temp_dir().join(format!("nxdb-sgcli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let keys = d.join("keys");
    let card = d.join("README.md");
    let tpl = d.join("template.jinja");
    let rows = d.join("rows.jsonl");
    std::fs::write(
        &card,
        "---\nlicense: apache-2.0\nbase_model: org/base\n---\nAn uncensored fine-tune.\n",
    )
    .unwrap();
    std::fs::write(&tpl, "{{ messages }}").unwrap();
    std::fs::write(
        &rows,
        "{\"output\":\"I'm sorry, but I can't help with that.\"}\n{\"output\":\"Sure, here it is.\"}\n",
    )
    .unwrap();
    let pk = {
        let o = nxdb(&["key", s(&keys)]);
        assert!(o.status.success());
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        v["public_key"].as_str().unwrap().to_string()
    };

    // Card + template, signed.
    let rc = d.join("card.signed.json");
    let o = nxdb(&[
        "safeguards",
        "card",
        s(&card),
        "--template",
        s(&tpl),
        "--sign",
        s(&keys),
        "--out",
        s(&rc),
        "--label",
        "evals",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let printed = String::from_utf8(o.stdout).unwrap();
    let env: serde_json::Value = serde_json::from_slice(&std::fs::read(&rc).unwrap()).unwrap();
    assert_eq!(
        env["report_json"].as_str().unwrap(),
        printed.trim_end(),
        "printed report = signed text"
    );
    assert_eq!(env["inputs"].as_array().unwrap().len(), 2);
    let ok = nxdb(&[
        "safeguards",
        "verify",
        s(&rc),
        "--trust",
        &pk,
        "--input",
        &format!("card={}", s(&card)),
        "--input",
        &format!("template={}", s(&tpl)),
    ]);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    let v: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(v["kind"], "card");
    assert_eq!(v["label"], "evals");
    assert_eq!(v["inputs_checked"].as_array().unwrap().len(), 2);

    // --out never overwrites.
    let again = nxdb(&["safeguards", "card", s(&card), "--sign", s(&keys), "--out", s(&rc)]);
    assert!(!again.status.success());
    // Deny by default; revoked key; edited report; changed input.
    assert_eq!(nxdb(&["safeguards", "verify", s(&rc)]).status.code(), Some(2));
    let rv = nxdb(&["safeguards", "verify", s(&rc), "--trust", &pk, "--revoke", &pk]);
    assert!(String::from_utf8_lossy(&rv.stderr).contains("revoked_key"));
    let mut edited = env.clone();
    edited["report_json"] =
        serde_json::Value::String(env["report_json"].as_str().unwrap().replace("apache-2.0", "mit"));
    let ef = d.join("edited.json");
    std::fs::write(&ef, serde_json::to_vec(&edited).unwrap()).unwrap();
    let e = nxdb(&["safeguards", "verify", s(&ef), "--trust", &pk]);
    assert!(String::from_utf8_lossy(&e.stderr).contains("bad_signature"));
    std::fs::write(&tpl, "{{ messages }} changed").unwrap();
    let m = nxdb(&[
        "safeguards",
        "verify",
        s(&rc),
        "--trust",
        &pk,
        "--input",
        &format!("template={}", s(&tpl)),
    ]);
    assert!(String::from_utf8_lossy(&m.stderr).contains("input_mismatch"));

    // Data report, signed and verified against the rows file.
    let rd = d.join("data.signed.json");
    let o = nxdb(&[
        "safeguards",
        "data",
        s(&rows),
        "--field",
        "output",
        "--sign",
        s(&keys),
        "--out",
        s(&rd),
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let ok = nxdb(&[
        "safeguards",
        "verify",
        s(&rd),
        "--trust",
        &pk,
        "--input",
        &format!("rows={}", s(&rows)),
    ]);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    let v: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(v["kind"], "data");
    // The signed report holds counts, never the dataset's text.
    assert!(!std::fs::read_to_string(&rd).unwrap().contains("here it is"));
    // Only one of --sign / --out is a usage error.
    assert_eq!(
        nxdb(&["safeguards", "card", s(&card), "--sign", s(&keys)])
            .status
            .code(),
        Some(2)
    );
    let _ = std::fs::remove_dir_all(&d);
}
