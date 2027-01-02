//! The spreadsheet commands of `nxdb` as a person uses them (OMS-D1..D6): `import --nxs`, `export --nxs`, `table`,
//! `view`, `explain --table` and `store import` of a sheet.
//!
//! Input: sheets and row files that the tests write, and the worked example shared with nexus-engine.
//! Output: none; each test works in its own temporary folder and removes it.
//!
//! Security: the program is found through `CARGO_BIN_EXE_nxdb`, never through `PATH` (CWE-426). The tests also hold
//! that nothing is overwritten (CWE-367), that a view cannot read outside its folder (CWE-22) and that a damaged
//! table file is refused (CWE-354).

use std::path::{Path, PathBuf};
use std::process::Command;

const BENCH: &str = include_str!("data/table/bench.nxs");

/// A new folder of its own for one test.
fn folder(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nxdb-table-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Runs `nxdb` in `dir`: exit code, stdout, stderr.
fn nxdb(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
    (o.status.code().unwrap(), text(o.stdout), text(o.stderr))
}

/// Runs a command that must succeed; its stdout.
fn ok(dir: &Path, args: &[&str]) -> String {
    let (code, out, err) = nxdb(dir, args);
    assert_eq!(code, 0, "{args:?}: {err}");
    out
}

fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("{e}: {text}"))
}

#[test]
fn a_sheet_goes_in_and_comes_back_the_same() {
    let d = folder("round");
    std::fs::write(d.join("bench.nxs"), BENCH).unwrap();
    let r = json(&ok(&d, &["import", "bench.nxs", "bench.nxdbp", "--nxs"]));
    assert_eq!((&r["byte_identical"], &r["errors"]), (&true.into(), &0.into()), "{r}");
    assert_eq!(r["table"]["calculated_columns"], 3);
    assert_eq!(ok(&d, &["export", "bench.nxdbp", "--nxs"]), BENCH);
    ok(&d, &["export", "bench.nxdbp", "again.nxs", "--nxs"]);
    assert_eq!(std::fs::read_to_string(d.join("again.nxs")).unwrap(), BENCH);
    // Nothing is replaced, and the format has to be named.
    assert_eq!(nxdb(&d, &["export", "bench.nxdbp", "again.nxs", "--nxs"]).0, 1);
    assert_eq!(nxdb(&d, &["import", "bench.nxs", "bench.nxdbp", "--nxs"]).0, 1);
    assert_eq!(nxdb(&d, &["export", "bench.nxdbp"]).0, 2);
    // The stored values, the sheet and the reference program agree.
    for f in ["bench.nxs", "bench.nxdbp"] {
        assert_eq!(
            ok(&d, &["table", "show", f]).trim_end(),
            include_str!("data/table/bench.expected").trim_end()
        );
        assert_eq!(
            ok(&d, &["table", "eval", f, "Runs.Tokens.sum() / Runs.Seconds.sum()"]),
            "20.745543 tok/s\n"
        );
        assert_eq!(json(&ok(&d, &["table", "check", f]))["ok"], true);
    }
    let part = ok(
        &d,
        &["table", "show", "bench.nxdbp", "--sheet", "Runs", "--rows", "3..4"],
    );
    assert!(part.contains("desktop") && !part.contains("laptop"), "{part}");
    // One changed byte in the values is found.
    let mut b = std::fs::read(d.join("bench.nxdbp")).unwrap();
    let at = b.len() - 40;
    b[at] ^= 1;
    std::fs::write(d.join("bad.nxdbp"), b).unwrap();
    assert_eq!(nxdb(&d, &["table", "check", "bad.nxdbp"]).0, 1);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn explain_names_the_cells_behind_a_value() {
    let d = folder("explain");
    std::fs::write(d.join("bench.nxs"), BENCH).unwrap();
    let t = json(&ok(&d, &["explain", "bench.nxs", "Runs.Total[1]", "--table"]));
    assert_eq!(
        (&t["value"], &t["formula"]),
        (&"28.1 s".into(), &"prev(Total, 0s) + Seconds".into())
    );
    let from: Vec<&str> = t["from"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["cell"].as_str().unwrap())
        .collect();
    assert_eq!(from, ["Runs.Total[0]", "Runs.Seconds[1]"]);
    let one = json(&ok(
        &d,
        &["explain", "bench.nxs", "Runs.Total[4]", "--table", "--depth", "1"],
    ));
    assert!(one["from"][0].get("from").is_none(), "{one}");
    let (code, _, err) = nxdb(&d, &["explain", "bench.nxs", "Runs.Total[9]", "--table"]);
    assert!(code == 1 && err.contains("rows 0 to 4"), "{err}");
    // A cycle is refused with its path, and nothing is written.
    std::fs::write(
        d.join("c.nxs"),
        "sheet S\n| A | B |\n| - | - |\n| * | * |\nA := B\nB := A\n",
    )
    .unwrap();
    let (code, _, err) = nxdb(&d, &["import", "c.nxs", "c.nxdbp", "--nxs"]);
    assert!(code == 1 && err.contains("S.A") && err.contains("S.B"), "{err}");
    assert!(!d.join("c.nxdbp").exists());
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn a_view_keeps_the_rows_where_they_are() {
    let d = folder("view");
    std::fs::write(d.join("ops.csv"), "Host,Latency (ms)\na,21.5\nb,9\n").unwrap();
    let text = ok(&d, &["view", "new", "ops.csv", "ops.nxs", "--sheet", "Ops"]);
    assert!(
        text.contains("// rows: ops.csv") && text.contains("Latency : Number ms"),
        "{text}"
    );
    assert_eq!(
        nxdb(&d, &["view", "new", "ops.csv", "ops.nxs"]).0,
        1,
        "an existing view stays"
    );
    std::fs::create_dir(d.join("sub")).unwrap();
    assert_eq!(nxdb(&d, &["view", "new", "ops.csv", "sub/v.nxs"]).0, 2);
    let first = json(&ok(&d, &["view", "check", "ops.nxs"]));
    let second = json(&ok(&d, &["view", "check", "ops.nxs", "--verify"]));
    assert_eq!((&first["cached"], &second["cached"]), (&false.into(), &true.into()));
    assert_eq!(ok(&d, &["table", "eval", "ops.nxs", "Ops.Latency.max()"]), "21.5 ms\n");
    // New rows are seen; a column that the view does not know, and one that is gone, are reported.
    std::fs::write(d.join("ops.csv"), "Machine,Latency (ms)\na,99\n").unwrap();
    let (code, _, drift) = nxdb(&d, &["view", "check", "ops.nxs"]);
    assert!(
        code == 1 && drift.contains("Ops.Host") && drift.contains("Machine"),
        "{drift}"
    );
    // A view cannot name a file outside its folder.
    std::fs::write(d.join("sub/v.nxs"), text.replace("ops.csv", "../ops.csv")).unwrap();
    let (code, _, err) = nxdb(&d, &["table", "show", "sub/v.nxs"]);
    assert!(code == 1 && err.contains("in the view's folder"), "{err}");
    // Parquet files that Arrow wrote.
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/table/snappy.parquet");
    std::fs::copy(p, d.join("p.parquet")).unwrap();
    ok(&d, &["view", "new", "p.parquet", "p.nxs"]);
    assert_eq!(ok(&d, &["table", "eval", "p.nxs", "Rows.price.sum()"]), "15\n");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn an_answer_from_a_store_keeps_unit_and_uncertainty() {
    let d = folder("store");
    let mut sheet = String::from("sheet Ops\nLatency : Number ms\n\n| Host | Latency |\n| --- | --- |\n");
    for i in 0..60 {
        sheet.push_str(&format!("| machine{i} | {}.{}(4) |\n", 20 + i, i % 10));
    }
    std::fs::write(d.join("ops.nxs"), sheet).unwrap();
    std::fs::write(d.join("docs.jsonl"), "{\"id\":0,\"l1\":\"food\",\"l2\":\"bread\",\"l3\":\"rye\",\"shard\":\"food/bread/rye/s000\",\"text\":\"A page about bread.\"}\n{\"id\":1,\"l1\":\"notes\",\"l2\":\"weather\",\"l3\":\"spring\",\"shard\":\"notes/weather/spring/s000\",\"text\":\"A page about rain.\"}\n").unwrap();
    let (code, _, err) = nxdb(&d, &["store", "build", "docs.jsonl", "store"]);
    assert_eq!(code, 0, "{err}");
    ok(
        &d,
        &[
            "store",
            "import",
            "store",
            "ops.nxs",
            "--leaf",
            "ops/latency",
            "--chunk-chars",
            "500",
        ],
    );
    let c = ok(
        &d,
        &["compose", "store", "What is the latency of machine47?", "--render"],
    );
    assert!(c.contains("Host = machine47; Latency = 67.7(4) ms."), "{c}");
    std::fs::remove_dir_all(d).unwrap();
}
