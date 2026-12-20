//! Signing-key rotation through the compiled `nxdb` binary: sign a partition, rotate the key, sign again; a verifier
//! that trusts only the old key accepts the new signature with `--rotation`, refuses it without, and refuses the new
//! key when the old key is revoked.

use std::process::{Command, Output};

fn nxdb(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(args)
        .output()
        .expect("spawn nxdb")
}

fn ok(args: &[&str]) -> serde_json::Value {
    let out = nxdb(args);
    assert!(
        out.status.success(),
        "nxdb {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("JSON on stdout")
}

fn err(args: &[&str]) -> String {
    let out = nxdb(args);
    assert!(!out.status.success(), "nxdb {args:?} should fail");
    String::from_utf8_lossy(&out.stderr).to_string()
}

#[test]
fn rotate_then_verify_with_and_without_the_statement() {
    let d = std::env::temp_dir().join(format!("nxdb_rot_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let blob = d.join("blob.bin");
    std::fs::write(&blob, b"rotation test payload").unwrap();
    let (keys, part) = (d.join("keys"), d.join("p.nxdbp"));
    let (k, p) = (keys.to_str().unwrap(), part.to_str().unwrap());
    ok(&["pack", p, "--seg", "extent", "blob/a", blob.to_str().unwrap()]);

    let old = ok(&["key", k])["public_key"].as_str().unwrap().to_string();
    let rot = d.join("rotation.json");
    let r = ok(&["key", "rotate", k, "--out", rot.to_str().unwrap()]);
    assert_eq!(r["old_public_key"], old.as_str());
    let new = r["new_public_key"].as_str().unwrap().to_string();
    assert_eq!(ok(&["key", k])["public_key"], new.as_str());

    let sig = d.join("p.sig");
    ok(&["sign", p, "--key-dir", k, "--out", sig.to_str().unwrap()]);
    let s = sig.to_str().unwrap();
    // Trusting only the old key: refused without the statement, accepted with it.
    assert!(err(&["verify", p, "--sig", s, "--trust", &old]).contains("untrusted_key"));
    let v = ok(&[
        "verify",
        p,
        "--sig",
        s,
        "--trust",
        &old,
        "--rotation",
        rot.to_str().unwrap(),
    ]);
    assert_eq!(v["signature"]["publisher"], new.as_str());
    // Revoking the old key: the statement can no longer hand over trust.
    assert!(err(&[
        "verify",
        p,
        "--sig",
        s,
        "--trust",
        &old,
        "--revoke",
        &old,
        "--rotation",
        rot.to_str().unwrap()
    ])
    .contains("revoked_key"));
    // A second rotation to the same statement path is refused (no overwrite).
    assert!(err(&["key", "rotate", k, "--out", rot.to_str().unwrap()]).contains("exists"));
    let _ = std::fs::remove_dir_all(&d);
}
