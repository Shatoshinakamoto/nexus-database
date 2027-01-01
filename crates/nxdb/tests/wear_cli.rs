// =============================================================================
// File: crates/nxdb/tests/wear_cli.rs
// Purpose: End-to-end check of the write-wear budget (NXDB-25) and the write probe (NXDB-26) through the real
//          `nxdb` binary: probe-write charges the ledger with the bytes it really wrote and leaves no scratch file;
//          `wear set` lowers the budget; a job over budget is refused with --enforce-wear (no output, nothing
//          charged) and allowed with a warning without it; `wear status` never writes the ledger; the store
//          commands that change a store in place are charged and can be refused in the same way.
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

/// Every file below `dir` with its bytes.
fn files_under(dir: &Path) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        if e.path().is_dir() {
            out.extend(files_under(&e.path()));
        } else {
            out.insert(e.path(), std::fs::read(e.path()).unwrap());
        }
    }
    out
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

/// C2 of the findings of 2026-12-22: the five commands that change a store in place refused every call with a ledger,
/// because the store folder "already exists".
#[test]
fn store_edits_are_charged_to_the_ledger() {
    let d = std::env::temp_dir().join(format!("nxdb-wear-edits-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let s = |p: &str| d.join(p).to_string_lossy().into_owned();
    let (ledger, store) = (s("wear.json"), s("store"));
    let line = |id: u32, l3: &str, text: &str| {
        let shard = format!("Base/Things/{l3}/s000");
        serde_json::json!({"id": id, "l1": "Base", "l2": "Things", "l3": l3, "shard": shard, "text": text}).to_string()
    };
    let corpus = format!(
        "{}\n{}\n",
        line(0, "fruit", "red apple fruit sweet orchard"),
        line(1, "sky", "blue cloud wind rain storm")
    );
    std::fs::write(d.join("c.jsonl"), corpus).unwrap();
    std::fs::write(d.join("t.txt"), "pears grow in the old garden").unwrap();
    std::fs::write(d.join("p.txt"), "a page about plums and cherries").unwrap();
    std::fs::write(d.join("m.md"), "# Notes\n\nQuinces are hard and yellow.\n").unwrap();
    let run = |args: &[&str]| {
        let mut a = vec!["store"];
        a.extend_from_slice(args);
        a.extend_from_slice(&["--wear-ledger", &ledger]);
        nxdb(&a)
    };
    json(&run(&["build", &s("c.jsonl"), &store]));
    // A command that makes a new store still refuses a folder that is there, and charges nothing for it.
    let built = today_operator(Path::new(&ledger));
    let again = run(&["build", &s("c.jsonl"), &store]);
    assert_eq!(again.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));
    assert_eq!(today_operator(Path::new(&ledger)), built);

    let (text, page, doc) = (s("t.txt"), s("p.txt"), s("m.md"));
    let teach = ["teach", &store, "--leaf", "Base/Things/fruit", "--file", &text];
    let link = "https://example.com/plums";
    let mut last = built;
    let edits: [&[&str]; 5] = [
        &teach,
        &[
            "research-remember",
            &store,
            link,
            "--leaf",
            "Base/Things/fruit",
            "--file",
            &page,
        ],
        &["import", &store, &doc, "--leaf", "Base/Things/fruit"],
        &["forget", &store, "0"],
        &["compact", &store],
    ];
    for e in edits {
        let before = files_under(Path::new(&store));
        json(&run(e));
        let now = today_operator(Path::new(&ledger));
        // What is new on the disk: a file that grew at its end counts with what was added, any other with its size.
        let new: u64 = files_under(Path::new(&store))
            .iter()
            .map(|(path, bytes)| match before.get(path) {
                Some(old) if bytes.starts_with(old) => (bytes.len() - old.len()) as u64,
                _ => bytes.len() as u64,
            })
            .sum();
        // Files that were written and replaced again in the same command make the charge larger, never smaller.
        assert!(now - last >= new, "{} wrote {new} bytes, charged {}", e[0], now - last);
        assert!(
            now - last <= 4 * new + 4096,
            "{} wrote {new} bytes, charged {}",
            e[0],
            now - last
        );
        last = now;
    }
    // A text that is there already writes no partition, so its planned bytes are given back.
    let same = json(&run(&teach));
    assert!(same["duplicate_of"].is_u64(), "{same}");
    assert_eq!(today_operator(Path::new(&ledger)), last);

    // Findings of 2026-12-26, 43: a request that is refused for another reason writes nothing, so it must not stay
    // charged with its planned bytes: repeated, it used up the budget of the day (CWE-400).
    let notes = s("notes.gguf");
    std::fs::write(&notes, "no model at all").unwrap();
    let refusals: [&[&str]; 5] = [
        &["store", "forget", &store, "4711"],
        &[
            "store",
            "teach",
            &store,
            "--leaf",
            "No/Such\u{1}/topic",
            "--file",
            &text,
        ],
        &["gguf", "import", &notes, &s("model.nxdbp")],
        &["gguf", "export", &notes, &s("model.gguf")],
        &["convert", "export", &notes, &s("model.any")],
    ];
    for r in refusals {
        let mut a = r.to_vec();
        a.extend_from_slice(&["--wear-ledger", &ledger]);
        let out = nxdb(&a);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{r:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(today_operator(Path::new(&ledger)), last, "{r:?}");
    }

    // SECURITY: over the budget and enforced, an edit is refused before it writes (NIST SC-5).
    let set = [
        "wear",
        "set",
        &ledger,
        &store,
        "--endurance-tb",
        "0.001",
        "--over-years",
        "50",
        "--share-pct",
        "1",
    ];
    json(&nxdb(&set));
    let documents = || json(&nxdb(&["store", "stats", &store]))["documents"].as_u64().unwrap();
    let before = documents();
    std::fs::write(d.join("t.txt"), "one more text that must not arrive").unwrap();
    let mut enforced = teach.to_vec();
    enforced.push("--enforce-wear");
    let refused = run(&enforced);
    assert_eq!(refused.status.code(), Some(1));
    let said = String::from_utf8_lossy(&refused.stderr);
    // The numbers are in a unit that shows them: this budget is far below 0.01 GB.
    assert!(
        said.contains("wear budget") && said.contains(" bytes today") && !said.contains("0.00"),
        "{said}"
    );
    assert_eq!((documents(), today_operator(Path::new(&ledger))), (before, last));
    std::fs::remove_dir_all(&d).unwrap();
}
