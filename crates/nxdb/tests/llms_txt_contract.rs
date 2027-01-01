//! Offline `nxdb-llms.txt` capability contract sheet test (`NXDB-99`).

use std::fs;
use std::path::PathBuf;

#[test]
fn nxdb_llms_txt_exists_under_2kib_with_contracts() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("docs")
        .join("nxdb-llms.txt");
    let raw = fs::read(&path).expect("docs/nxdb-llms.txt must exist");
    assert!(raw.len() < 2048, "nxdb-llms.txt must stay < 2 KiB (got {})", raw.len());
    let text = String::from_utf8(raw).expect("utf-8");
    for token in ["needs=", "fails=", "provide=", "Child-safety guard", "SHA-256"] {
        assert!(text.contains(token), "missing required contract token: {token}");
    }
}
