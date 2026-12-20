// =============================================================================
// File: crates/nxdb/tests/serve_tenants_cli.rs
// Purpose: process test of `nxdb serve-tenants digest|check` (audit 2026-12-19 multi-tenant serve).
// Inputs:  a temporary tenants file and folders this test creates; a test token on stdin (never argv).
// Security checks: the digest command reads the token from stdin and prints only its SHA-256 (CWE-214, CWE-256);
//          `check` refuses overlapping roots and a token the server itself uses (CWE-639), with a fixed message.
// Dependencies: std only; the `nxdb` binary built by cargo.
// =============================================================================

use std::io::Write;
use std::process::{Command, Stdio};

fn nxdb() -> Command {
    Command::new(env!("CARGO_BIN_EXE_nxdb"))
}

fn digest(tok: &str) -> String {
    let mut c = nxdb()
        .args(["serve-tenants", "digest"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(format!("{tok}\n").as_bytes())
        .unwrap();
    let out = c.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn digest_and_check_from_the_command_line() {
    let d = std::env::temp_dir().join(format!("nxdb-tenants-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    for s in ["srv", "a", "b"] {
        std::fs::create_dir_all(d.join(s)).unwrap();
    }
    let da = digest("tenant-a-token");
    assert_eq!(da.len(), 64);
    assert!(!da.contains("tenant"));
    // Same token, same digest; different token, different digest.
    assert_eq!(da, digest("tenant-a-token"));
    assert_ne!(da, digest("tenant-b-token"));

    let write = |v: serde_json::Value| {
        let f = d.join("tenants.json");
        std::fs::write(&f, serde_json::to_vec(&v).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        f
    };
    let good = write(serde_json::json!({"tenants": [
        {"name": "a", "root": d.join("a"), "tokens": [{"sha256": da, "role": "reader"}]},
    ]}));
    let out = nxdb()
        .args(["serve-tenants", "check"])
        .arg(&good)
        .arg(d.join("srv"))
        .env_remove("NXDB_SERVE_TOKEN")
        .env_remove("NXDB_SERVE_READER_TOKEN")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["tenants"][0]["name"], "a");
    assert_eq!(v["tenants"][0]["tokens"], 1);
    // The digest itself is never echoed back.
    assert!(!String::from_utf8_lossy(&out.stdout).contains(&da));

    // The server's own token may not be a tenant token.
    let out = nxdb()
        .args(["serve-tenants", "check"])
        .arg(&good)
        .arg(d.join("srv"))
        .env("NXDB_SERVE_TOKEN", "tenant-a-token")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already used"));

    // A tenant root inside the server root is refused.
    std::fs::create_dir_all(d.join("srv/inner")).unwrap();
    let bad = write(serde_json::json!({"tenants": [
        {"name": "a", "root": d.join("srv/inner"), "tokens": [{"sha256": da, "role": "reader"}]},
    ]}));
    let out = nxdb()
        .args(["serve-tenants", "check"])
        .arg(&bad)
        .arg(d.join("srv"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("overlaps the server root"));
    let _ = std::fs::remove_dir_all(&d);
}
