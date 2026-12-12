// =============================================================================
// File: crates/nxdb/tests/wear_cli.rs
// Purpose: End-to-end check of the write-wear budget (NXDB-25) and the write probe (NXDB-26) through the real
//          `nxdb` binary: probe-write charges the ledger with the bytes it really wrote and leaves no scratch file;
//          `wear set` lowers the budget; a job over budget is refused with --enforce-wear (no output, nothing
//          charged) and allowed with a warning without it; `wear status` never writes the ledger.
// Security: covers the fail-safe refusal path (NIST SC-5) and that refused jobs leave no files (CWE-459).
// =============================================================================

use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

fn nxdb(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nxdb")).args(args).output().unwrap()
}

fn json(o: &Output) -> Value {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}

fn today_operator(ledger: &Path) -> u64 {
    let l: Value = serde_json::from_str(&std::fs::read_to_string(ledger).unwrap()).unwrap();
    let drive = l["drives"].as_object().unwrap().values().next().unwrap();
    drive["days"].as_object().unwrap().values().next().unwrap()["operator"]
        .as_u64()
        .unwrap()
}

#[test]
fn wear_budget_and_write_probe_cli() {
    let d = std::env::temp_dir().join(format!("nxdb-wear-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let s = |p: &str| d.join(p).to_string_lossy().into_owned();
    let ledger = s("wear.json");

    // Write probe with a ledger: charged exactly what it wrote, scratch file gone.
    let r = json(&nxdb(&[
        "probe-write",
        &s("scratch.bin"),
        "--max-mib",
        "1",
        "--appends",
        "4",
        "--wear-ledger",
        &ledger,
    ]));
    let total = r["write_probe"]["bytes_total"].as_u64().unwrap();
    assert_eq!(total, (1 << 20) + 4 * 4096);
    assert_eq!(r["write_probe"]["removed"], true);
    assert!(!d.join("scratch.bin").exists());
    assert_eq!(today_operator(Path::new(&ledger)), total);
    // NXDB-PC-8 finding: `--help` prints the usage and writes nothing; a dash name is refused, not probed.
    let cwd_before: Vec<_> = std::fs::read_dir(&d)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    let h = Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(["probe-write", "--help"])
        .current_dir(&d)
        .output()
        .unwrap();
    assert!(h.status.success() && String::from_utf8_lossy(&h.stdout).contains("probe-write <new-scratch-file>"));
    let dash = Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(["probe-write", "-x"])
        .current_dir(&d)
        .output()
        .unwrap();
    assert_eq!(dash.status.code(), Some(2));
    let cwd_after: Vec<_> = std::fs::read_dir(&d)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(cwd_before, cwd_after, "nothing created by --help or a dash name");
    // Flags over the caps are usage errors.
    assert_eq!(
        nxdb(&["probe-write", &s("x.bin"), "--max-mib", "65"]).status.code(),
        Some(2)
    );
    assert_eq!(
        nxdb(&["probe-write", &s("x.bin"), "--appends", "257"]).status.code(),
        Some(2)
    );

    // Status is read-only.
    let before = std::fs::read(&ledger).unwrap();
    let st = json(&nxdb(&["wear", "status", &ledger, &s("")]));
    assert_eq!(st["in_ledger"], true);
    assert_eq!(st["used_today"]["operator"].as_u64().unwrap(), total);
    assert_eq!(std::fs::read(&ledger).unwrap(), before);

    // A tiny rating makes the budget a few bytes a day.
    let set = json(&nxdb(&[
        "wear",
        "set",
        &ledger,
        &s(""),
        "--endurance-tb",
        "0.001",
        "--over-years",
        "50",
        "--share-pct",
        "1",
    ]));
    assert_eq!(set["rating"]["source"], "operator");
    assert!(set["budget_bytes_per_day"].as_u64().unwrap() < 1000);
    assert_eq!(
        nxdb(&["wear", "set", &ledger, &s(""), "--endurance-tb", "5"])
            .status
            .code(),
        Some(2)
    );

    // Enforced: refused, no output file, nothing more charged.
    std::fs::write(d.join("in.bin"), vec![7u8; 10_000]).unwrap();
    let input = s("in.bin");
    let pack = |out: &str, enforce: bool| {
        let mut a = vec!["pack", out, "--seg", "extent", "a", &input, "--wear-ledger", &ledger];
        if enforce {
            a.push("--enforce-wear");
        }
        nxdb(&a)
    };
    let refused = pack(&s("a.nxdbp"), true);
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("wear budget"));
    assert!(!d.join("a.nxdbp").exists());
    assert_eq!(today_operator(Path::new(&ledger)), total);

    // Not enforced: written, warned, settled to the real file size.
    let ok = pack(&s("a.nxdbp"), false);
    assert!(ok.status.success());
    assert!(String::from_utf8_lossy(&ok.stderr).contains("past NXDB's daily wear budget"));
    let size = std::fs::metadata(d.join("a.nxdbp")).unwrap().len();
    assert_eq!(today_operator(Path::new(&ledger)), total + size);

    // An existing output is refused before anything is charged.
    assert_eq!(pack(&s("a.nxdbp"), false).status.code(), Some(1));
    assert_eq!(today_operator(Path::new(&ledger)), total + size);
    std::fs::remove_dir_all(&d).unwrap();
}
