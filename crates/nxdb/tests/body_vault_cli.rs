// =============================================================================
// File: crates/nxdb/tests/body_vault_cli.rs
// Purpose: process test of `nxdb body vault` key handling (PC-NXDB-24 findings, 2026-12-20): `list` and `forget`
//          never create a key and work without the right one; a put into a body that already has fields needs that
//          body's key; a bad --allow names the accepted forms.
// Inputs:  a temporary body, key folders and value file this test creates.
// Security checks: one body cannot silently end up with two vault keys (NIST SC-12); the value is never printed.
// Dependencies: std; the `nxdb` binary built by cargo.
// =============================================================================

use std::process::{Command, Output};

fn nxdb(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(args)
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap()
}

#[test]
fn read_only_vault_commands_never_mint_a_key() {
    let d = std::env::temp_dir().join(format!("nxdb-vaultcli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let body = d.join("body");
    let (k1, k2) = (d.join("k1"), d.join("k2"));
    let val = d.join("value.txt");
    std::fs::write(&val, "12 Quiet Lane\n").unwrap();
    let (b, k1s, k2s, v) = (
        body.to_str().unwrap(),
        k1.to_str().unwrap(),
        k2.to_str().unwrap(),
        val.to_str().unwrap(),
    );
    assert!(nxdb(&["body", "init", b]).status.success());
    // list on a body with no key anywhere: nothing to show, nothing created.
    let o = nxdb(&["body", "vault", "list", b, "--key-dir", k1s]);
    assert!(o.status.success());
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "[]");
    assert!(!k1.exists());
    // A bad --allow names the accepted forms.
    let o = nxdb(&[
        "body",
        "vault",
        "put",
        b,
        "a.b",
        "--value-file",
        v,
        "--allow",
        "https://example.test",
        "--key-dir",
        k1s,
    ]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("site:<host>"));
    // First put creates the key; list then works and never shows the value.
    let o = nxdb(&[
        "body",
        "vault",
        "put",
        b,
        "a.b",
        "--value-file",
        v,
        "--allow",
        "site:shop.example",
        "--key-dir",
        k1s,
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = nxdb(&["body", "vault", "list", b, "--key-dir", k1s]);
    assert!(o.status.success());
    assert!(!String::from_utf8_lossy(&o.stdout).contains("Quiet"));
    let put = |body: &str, name: &str, keys: &str| {
        nxdb(&[
            "body",
            "vault",
            "put",
            body,
            name,
            "--value-file",
            v,
            "--allow",
            "app:x",
            "--key-dir",
            keys,
        ])
    };
    let refused = |out: Output, code: &str| {
        assert_eq!(out.status.code(), Some(1));
        let e = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(e.contains(code) && e.contains("vault forget"), "{e}");
    };
    // For a body whose key is lost, `list` still shows what there is, and says that this key opens nothing.
    let shows = |keys: &str, code: &str| {
        let out = nxdb(&["body", "vault", "list", b, "--key-dir", keys]);
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("a.b"));
        assert!(String::from_utf8_lossy(&out.stderr).contains(code));
    };
    // Another (empty) key folder: a second put is refused, and no command makes a key there.
    refused(put(b, "c.d", k2s), "no_key");
    shows(k2s, "no_key");
    // The key of another body is refused for writing.
    let (other, k3) = (d.join("other"), d.join("k3"));
    let (o, k3s) = (other.to_str().unwrap(), k3.to_str().unwrap());
    assert!(nxdb(&["body", "init", o]).status.success());
    assert!(put(o, "a.b", k3s).status.success());
    refused(put(b, "c.d", k3s), "wrong_key");
    shows(k3s, "wrong_key");
    // A damaged key file is a lost key, too.
    let k4 = d.join("k4");
    std::fs::create_dir_all(&k4).unwrap();
    for f in std::fs::read_dir(&k1).unwrap().flatten() {
        let there = k4.join(f.file_name());
        std::fs::copy(f.path(), &there).unwrap();
        std::fs::write(&there, b"cut").unwrap();
    }
    let k4s = k4.to_str().unwrap();
    refused(put(b, "c.d", k4s), "bad_key");
    shows(k4s, "bad_key");
    // `forget` works with any key or none; the body then takes the key of the folder.
    assert!(put(b, "e.f", k1s).status.success());
    assert!(put(b, "g.h", k1s).status.success());
    for (name, keys) in [("a.b", k3s), ("e.f", k2s), ("g.h", k4s)] {
        assert!(nxdb(&["body", "vault", "forget", b, name, "--key-dir", keys])
            .status
            .success());
    }
    assert!(!k2.exists());
    assert!(put(b, "c.d", k3s).status.success());
    let _ = std::fs::remove_dir_all(&d);
}
