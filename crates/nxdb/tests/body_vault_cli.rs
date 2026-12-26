// =============================================================================
// File: crates/nxdb/tests/body_vault_cli.rs
// Purpose: process test of `nxdb body vault` key handling (PC-NXDB-24 findings, 2026-12-20): read-only commands
//          never create a key; a put into a body that already has fields needs that body's key; a bad --allow names
//          the accepted forms.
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
    // list on a body with no key anywhere: refused, nothing created.
    let o = nxdb(&["body", "vault", "list", b, "--key-dir", k1s]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("no_key"));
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
    // Another (empty) key folder: list, forget and a second put are refused; no key is minted there.
    for args in [
        vec!["body", "vault", "list", b, "--key-dir", k2s],
        vec!["body", "vault", "forget", b, "a.b", "--key-dir", k2s],
        vec![
            "body",
            "vault",
            "put",
            b,
            "c.d",
            "--value-file",
            v,
            "--allow",
            "app:x",
            "--key-dir",
            k2s,
        ],
    ] {
        let o = nxdb(&args);
        assert!(!o.status.success(), "{args:?}");
        assert!(String::from_utf8_lossy(&o.stderr).contains("no_key"));
    }
    assert!(!k2.exists());
    // The key of another body: refused for reading and writing. `forget` works, for a body whose own key is lost.
    let (other, k3) = (d.join("other"), d.join("k3"));
    let (o, k3s) = (other.to_str().unwrap(), k3.to_str().unwrap());
    let put = |body: &str, name: &str| {
        nxdb(&["body", "vault", "put", body, name, "--value-file", v, "--allow", "app:x", "--key-dir", k3s])
    };
    assert!(nxdb(&["body", "init", o]).status.success());
    assert!(put(o, "a.b").status.success());
    for out in [put(b, "c.d"), nxdb(&["body", "vault", "list", b, "--key-dir", k3s])] {
        assert_eq!(out.status.code(), Some(1));
        let e = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(e.contains("wrong_key") && e.contains("forget"), "{e}");
    }
    assert!(nxdb(&["body", "vault", "forget", b, "a.b", "--key-dir", k3s]).status.success());
    assert!(put(b, "c.d").status.success(), "a body without fields takes the key of the folder");
    let _ = std::fs::remove_dir_all(&d);
}
