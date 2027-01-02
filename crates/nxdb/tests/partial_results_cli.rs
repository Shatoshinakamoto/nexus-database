//! File: crates/nxdb/tests/partial_results_cli.rs
//!
//! Purpose: checks through the compiled `nxdb` binary that a command which could do only a part of its work says so
//! (findings of 2026-12-22):
//!   - `nxdb escalate decide`: a record with impossible numbers gets a line with an error instead of no line.
//!   - `nxdb store import`: a document that is longer than the store keeps is reported as cut, also the second time.
//!   - `nxdb cat`: a damaged segment leaves no file behind; a closed or full output is no crash.
//!   - `nxdb store query`, `compose` and the tiers: which readers count, and that a count which cannot be written never
//!     costs the answer.
//!   - `nxdb store tiers apply | verify`: exit code 1 when nothing could be moved or a check found an error.
//!   - A part of a store that is in an archive is not called damaged: the commands that need it say how to bring it back.
//!   - A mistake that a command finds late shows the help of that command, not all of it.
//!   - `nxdb compose --render`: a partition file that cannot be read is named on stderr (findings of 2026-12-26).
//!   - A text that is one word of the longest length does not make the store unreadable afterwards.
//!
//! Inputs / outputs: a private temporary folder per test, removed at the end. No network, no keys.
//!
//! Security: regression tests for CWE-754 (unusual conditions not checked), CWE-459 (incomplete cleanup), CWE-248
//! (uncaught exception), CWE-190 (a length that wraps) and NIST AC-6 (a command that reads writes nothing unless it was asked to).

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> Tmp {
    let d = std::env::temp_dir().join(format!("nxdb-partial-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Tmp(d)
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn nxdb(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(args)
        .output()
        .expect("spawn nxdb")
}

fn ok(args: &[&str]) -> Value {
    let out = nxdb(args);
    assert!(out.status.success(), "nxdb {args:?} failed: {}", err_of(&out));
    serde_json::from_slice(&out.stdout).expect("JSON on stdout")
}

fn err_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A store with one document in each of three topics.
fn small_store(t: &Tmp) -> PathBuf {
    let docs = [
        ("A", "red apple fruit sweet orchard"),
        ("B", "desert sand dune dry heat"),
        ("C", "river flows into the sea delta"),
    ];
    let lines: Vec<String> = docs
        .iter()
        .enumerate()
        .map(|(i, (l, text))| {
            json!({"id": i, "l1": l, "l2": "X", "l3": "x", "shard": format!("{l}/X/x/s0"), "text": text}).to_string()
        })
        .collect();
    let (corpus, dir) = (t.0.join("corpus.jsonl"), t.0.join("store"));
    std::fs::write(&corpus, lines.join("\n") + "\n").unwrap();
    ok(&["store", "build", s(&corpus), s(&dir)]);
    dir
}

/// Every file of a folder with its bytes.
fn files_of(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut all = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        match e.path() {
            p if p.is_dir() => all.extend(files_of(&p)),
            p => all.push((p.clone(), std::fs::read(&p).unwrap())),
        }
    }
    all.sort();
    all
}

/// Runs `nxdb` with `input` on stdin.
fn with_input(args: &[&str], input: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut c.stdin.take().unwrap(), input.as_bytes()).unwrap();
    c.wait_with_output().unwrap()
}

/// Runs `nxdb`, which must end with exit code 1 and still print its report: the report and the text on stderr.
fn partly(args: &[&str]) -> (Value, String) {
    let out = nxdb(args);
    assert_eq!(out.status.code(), Some(1), "{args:?}: {}", err_of(&out));
    let v = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{args:?}: {e}"));
    (v, err_of(&out))
}

/// A caller matches the decisions to its questions, so a record that cannot be used must not just be missing.
#[test]
fn a_decision_record_with_impossible_numbers_is_named() {
    let t = tmp("decide");
    let rec = |id: &str, probs: Value| {
        json!({"id": id, "answer": 0, "result": {"probs": probs, "logprobs": [-0.1, -2.0], "chosen": 0, "total_ms": 1.0,
               "kind": "yes_no"}})
        .to_string()
    };
    let f = t.0.join("d.jsonl");
    let lines = [
        rec("good", json!([0.9, 0.1])),
        rec("bad", json!([1.9, 0.1])),
        "no json".to_string(),
    ];
    std::fs::write(&f, lines.join("\n") + "\n").unwrap();
    let decide = ["escalate", "decide", s(&f), "--model", "m", "--threshold", "0.5"];
    let (v, e) = partly(&[&decide[..], &["--raw"]].concat());
    assert!(
        e.contains("1 records have impossible numbers") && e.contains("1 lines could not be read"),
        "{e}"
    );
    assert_eq!(
        (v["invalid_records"].as_u64(), v["unparsed_lines"].as_u64()),
        (Some(1), Some(1)),
        "{v}"
    );
    let d = v["decisions"].as_array().unwrap();
    assert_eq!((d.len(), &d[0]["id"], &d[1]["id"]), (2, &json!("good"), &json!("bad")));
    assert!(
        d[0].get("error").is_none() && d[1]["error"].as_str().unwrap().contains("not decided"),
        "{v}"
    );
    // The first check that failed is named.
    assert!(d[1]["error"].as_str().unwrap().contains("add up to 1"), "{v}");
    // Without a stored temperature nothing is decided, and the exit code says so.
    std::fs::write(&f, rec("good", json!([0.9, 0.1])) + "\n").unwrap();
    let temps = t.0.join("temps.json");
    std::fs::write(&temps, r#"{"format":"nxdb-temperatures-v1","entries":[]}"#).unwrap();
    let out = nxdb(&[&decide[..], &["--temps", s(&temps)]].concat());
    assert_eq!(out.status.code(), Some(1), "{}", err_of(&out));
    assert!(ok(&[&decide[..], &["--raw"]].concat())["decisions"][0]["step"].is_string());
    // `eval` needs at least 20 answered decisions of a kind; it counts the unusable record too.
    let mut lines: Vec<String> = (0..24).map(|i| rec(&format!("g{i}"), json!([0.9, 0.1]))).collect();
    lines.push(rec("bad", json!([1.9, 0.1])));
    std::fs::write(&f, lines.join("\n") + "\n").unwrap();
    let v = ok(&["escalate", "eval", s(&f)]);
    assert_eq!(v["invalid_records"], 1, "{v}");
}

/// A document of more than 1,024 parts is cut: the report and stderr say it, also when the same file comes again.
#[test]
fn an_import_that_was_cut_says_so_each_time() {
    let t = tmp("import");
    let st = small_store(&t);
    let doc = t.0.join("long.md");
    let text: String = (0..1100)
        .map(|i| format!("# Part {i}\n\n{}\n\n", format!("Word{i} text. ").repeat(35)))
        .collect();
    std::fs::write(&doc, text).unwrap();
    let args = [
        "store",
        "import",
        s(&st),
        s(&doc),
        "--leaf",
        "D/doc",
        "--chunk-chars",
        "500",
    ];
    for turn in ["first", "second"] {
        let (v, e) = partly(&args);
        assert_eq!(
            (v["truncated"].as_bool(), v["parts"].as_u64()),
            (Some(true), Some(1024)),
            "{turn}"
        );
        assert!(e.contains("only the first 1024 parts of long.md"), "{turn}: {e}");
    }
    // A short one is not called cut.
    std::fs::write(&doc, "# Short\n\nOne sentence.\n").unwrap();
    let out = nxdb(&[
        "store",
        "import",
        s(&st),
        s(&doc),
        "--leaf",
        "D/short",
        "--name",
        "short.md",
    ]);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        v["truncated"] == json!(false) && err_of(&out).is_empty(),
        "{v} {}",
        err_of(&out)
    );
}

/// `cat --out` gives the file its name only when every byte passed its check.
#[test]
fn cat_leaves_no_file_from_a_damaged_segment() {
    let t = tmp("cat");
    let (data, part, out) = (t.0.join("data"), t.0.join("p.nxdbp"), t.0.join("out"));
    let bytes: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&data, &bytes).unwrap();
    ok(&["pack", s(&part), "--seg", "extent", "blob", s(&data)]);
    let r = nxdb(&["cat", s(&part), "blob", "--out", s(&out)]);
    assert!(r.status.success(), "{}", err_of(&r));
    assert_eq!(std::fs::read(&out).unwrap(), bytes);
    // A name that is as long as the file system allows is fine too.
    let long = t.0.join("n".repeat(250));
    let r = nxdb(&["cat", s(&part), "blob", "--len", "10", "--out", s(&long)]);
    assert!(r.status.success(), "{}", err_of(&r));
    assert_eq!(std::fs::read(&long).unwrap(), bytes[..10]);
    std::fs::remove_file(&long).unwrap();
    // An existing file is never replaced.
    assert!(err_of(&nxdb(&["cat", s(&part), "blob", "--out", s(&out)])).contains("must not exist"));

    // One changed byte in the last chunk: the chunks before it are good.
    let mut raw = std::fs::read(&part).unwrap();
    let at = raw.windows(16).rposition(|w| w == &bytes[299_900..299_916]).unwrap();
    raw[at] ^= 1;
    let bad = t.0.join("bad.nxdbp");
    std::fs::write(&bad, raw).unwrap();
    let new = t.0.join("new");
    let before = std::fs::read_dir(&t.0).unwrap().count();
    let r = nxdb(&["cat", s(&bad), "blob", "--out", s(&new)]);
    assert_eq!(r.status.code(), Some(1));
    assert!(err_of(&r).contains("was not written"), "{}", err_of(&r));
    assert_eq!(
        std::fs::read_dir(&t.0).unwrap().count(),
        before,
        "nothing is left behind"
    );
    let r = nxdb(&["cat", s(&bad), "blob"]);
    assert_eq!(r.status.code(), Some(1));
    assert!(err_of(&r).contains("not the whole segment"), "{}", err_of(&r));
}

/// `nxdb ... | head` is no failure, a full disk is one, and neither is a crash (exit code 101).
#[cfg(target_os = "linux")]
#[test]
fn a_closed_or_full_output_is_no_crash() {
    use std::io::Read;
    let t = tmp("pipe");
    let (data, part) = (t.0.join("data"), t.0.join("p.nxdbp"));
    std::fs::write(&data, vec![7u8; 2 << 20]).unwrap();
    ok(&["pack", s(&part), "--seg", "extent", "blob", s(&data)]);
    for args in [&["cat", s(&part), "blob"][..], &["help"]] {
        let mut c = Command::new(env!("CARGO_BIN_EXE_nxdb"))
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // One byte is read, then the reading end is closed.
        c.stdout.take().unwrap().read_exact(&mut [0u8]).unwrap();
        let out = c.wait_with_output().unwrap();
        assert_eq!((out.status.code(), err_of(&out)), (Some(0), String::new()), "{args:?}");

        let full = std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_nxdb"))
            .args(args)
            .stdout(full)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(!err_of(&out).contains("panicked"), "{}", err_of(&out));
    }

    // The MCP server writes one audit line per edit and per refused call. When stderr takes none, it goes on answering.
    let st = small_store(&t);
    let store = format!("demo={}", s(&st));
    let call = |id: u32, tool: &str, args: Value| {
        let params = json!({"name": tool, "arguments": args});
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params}).to_string()
    };
    let input = [
        call(
            1,
            "nxdb_teach",
            json!({"store": "demo", "topic": "A/X/x", "text": "one unicorn word"}),
        ),
        call(2, "no_such_tool", json!({})),
        call(3, "nxdb_store_query", json!({"store": "demo", "query": "unicorn"})),
    ]
    .join("\n");
    let mut c = Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(["mcp", "--store", &store, "--allow-store-write"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut c.stdin.take().unwrap(), format!("{input}\n").as_bytes()).unwrap();
    let out = c.wait_with_output().unwrap();
    let answers = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!((out.status.code(), answers.lines().count()), (Some(0), 3), "{answers}");
    assert!(answers.lines().last().unwrap().contains("unicorn"), "{answers}");
}

/// Roles that could not be taught, files that are no role and an edit lock that another program holds: the report names
/// them, the exit code is 1, and a busy store costs one wait, not one per role.
#[test]
fn a_roles_import_that_did_not_take_all_says_so() {
    let t = tmp("roles");
    let (roster, st) = (t.0.join("roster"), t.0.join("roles"));
    for (dir, name, text) in [
        (
            "engineering",
            "backend",
            "designs database schemas and server interfaces",
        ),
        ("marketing", "writer", "plans campaigns and writes short videos"),
        ("design", "layout", "draws pages and picks colours"),
    ] {
        std::fs::create_dir_all(roster.join(dir)).unwrap();
        let body = format!("---\nname: {name}\ndescription: {text}\n---\n\n# {name}\n\nThis role {text}.\n");
        std::fs::write(roster.join(dir).join(format!("{name}.md")), body).unwrap();
    }
    let import = ["roles", "import", s(&roster), s(&st)];
    assert_eq!(ok(&import)["imported"], 3);
    assert_eq!(ok(&import)["unchanged"], 3);

    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(st.join("edit.lock"))
        .unwrap();
    lock.lock().unwrap();
    let t0 = std::time::Instant::now();
    let (v, e) = partly(&import);
    assert!(t0.elapsed().as_secs() < 9, "waited for every role: {:?}", t0.elapsed());
    assert_eq!(v["teach_skipped"].as_array().unwrap().len(), 3, "{v}");
    assert!(
        v["teach_skipped"][2]["code"] == "store_busy" && e.contains("another program"),
        "{v} {e}"
    );
    drop(lock);

    // A file that is no role is named, the others are taught.
    std::fs::write(roster.join("design").join("broken.md"), [0xff, 0xfe, 0x00]).unwrap();
    let (v, e) = partly(&import);
    assert_eq!(
        (v["unchanged"].as_u64(), v["errors"].as_array().unwrap().len()),
        (Some(3), 1),
        "{v}"
    );
    assert!(e.contains("not everything was done: 1 files could not be used"), "{e}");
}

/// Gives the store tiers with short ages; returns the warm folder, the archive folder and the wear ledger.
fn with_tiers(t: &Tmp, st: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let (warm, arch) = (t.0.join("warm"), t.0.join("arch"));
    let ages = ["--warm-after", "3", "--archive-after", "50", "--promote-uses", "2"];
    let init = [
        "store",
        "tiers",
        s(st),
        "init",
        "--warm",
        s(&warm),
        "--archive",
        s(&arch),
    ];
    ok(&[&init[..], &ages].concat());
    (warm, arch, t.0.join("wear.jsonl"))
}

/// Every reader counts when it is asked to, once per question; without the switch it writes nothing into the store.
#[test]
fn readers_count_for_the_tiers_only_when_asked() {
    let t = tmp("uses");
    let st = small_store(&t);
    with_tiers(&t, &st);
    let questions = t.0.join("q.jsonl");
    let two = [
        json!({"id": "1", "question": "red apple"}),
        json!({"id": "2", "question": "desert sand"}),
    ];
    std::fs::write(&questions, format!("{}\n{}\n", two[0], two[1])).unwrap();
    let store = format!("demo={}", s(&st));
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "nxdb_store_query", "arguments": {"store": "demo", "query": "red apple"}}});
    let call = format!("{call}\n");
    let readers: [(&[&str], &str, u64); 5] = [
        (&["compose", s(&st), "red apple"], "", 1),
        (&["explain", s(&st), "red apple"], "", 1),
        (&["sweep-slices", s(&st), "red apple"], "", 1),
        (&["compose-batch", s(&st), s(&questions)], "", 2),
        (&["mcp", "--store", &store], &call, 1),
    ];
    let count = || ok(&["store", "tiers", s(&st), "status"])["queries"].as_u64().unwrap();
    let mut want = 0;
    for (args, input, questions) in readers {
        let before = files_of(&st);
        let out = with_input(args, input);
        assert!(
            out.status.success() && !out.stdout.is_empty(),
            "{args:?}: {}",
            err_of(&out)
        );
        assert_eq!(files_of(&st), before, "{args:?} changed the store");
        let out = with_input(&[args, &["--count-uses"]].concat(), input);
        assert!(out.status.success(), "{args:?}: {}", err_of(&out));
        want += questions;
        assert_eq!(count(), want, "{args:?}");
    }
    // `store query` counts by itself, and the reports say whose questions they rest on.
    ok(&["store", "query", s(&st), "red apple"]);
    assert_eq!(count(), want + 1);
    // No text holds "orchards": the question is asked again in other forms, and stays one question.
    let v = ok(&["store", "query", s(&st), "orchards", "--variants", "4"]);
    assert!(v["path"] == "variant", "{v}");
    assert_eq!(count(), want + 2);
    for what in ["status", "plan"] {
        let v = ok(&["store", "tiers", s(&st), what]);
        assert!(v["uses_counted"].as_str().unwrap().contains("--count-uses"), "{v}");
    }
}

/// A partition that only `compose` reads stays where it is, and one from the archive is planned back.
#[test]
fn a_partition_that_compose_needs_is_kept_and_brought_back() {
    let t = tmp("keep");
    let st = small_store(&t);
    let (_, _, led) = with_tiers(&t, &st);
    let plan = |to: &str| -> Vec<String> {
        ok(&["store", "tiers", s(&st), "plan"])["moves"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["to"] == to)
            .map(|m| m["file"].as_str().unwrap().to_string())
            .collect()
    };
    let compose = || {
        let args = ["compose", s(&st), "red apple", "--partitions", "1", "--count-uses"];
        let out = nxdb(&args);
        assert!(out.status.success(), "{}", err_of(&out));
    };
    for _ in 0..5 {
        ok(&["store", "query", s(&st), "desert sand"]);
        compose();
    }
    // Only the river partition is unused; the apples were counted.
    assert_eq!(plan("warm").len(), 1, "{:?}", plan("warm"));
    ok(&[
        "store",
        "tiers",
        s(&st),
        "move",
        "--to",
        "archive",
        "--all",
        "--wear-ledger",
        s(&led),
    ]);
    let before = plan("hot").len();
    compose();
    compose();
    assert!(plan("hot").len() > before || before == 2, "{:?}", plan("hot"));
}

/// Another program that edits the store holds its lock: the question is answered, and only the count is missing.
#[test]
fn a_held_edit_lock_does_not_cost_the_answer() {
    let t = tmp("lock");
    let st = small_store(&t);
    with_tiers(&t, &st);
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(st.join("edit.lock"))
        .unwrap();
    lock.lock().unwrap();
    for args in [
        &["store", "query", s(&st), "red apple"][..],
        &["compose", s(&st), "red apple", "--count-uses"],
    ] {
        let out = nxdb(args);
        assert!(out.status.success(), "{args:?}: {}", err_of(&out));
        assert!(String::from_utf8_lossy(&out.stdout).contains("red apple"), "{args:?}");
        assert!(
            err_of(&out).contains("warning: this use is missing"),
            "{}",
            err_of(&out)
        );
    }
    drop(lock);
    let out = nxdb(&["store", "query", s(&st), "red apple"]);
    assert!(out.status.success() && err_of(&out).is_empty(), "{}", err_of(&out));
}

/// A scheduled `apply` that could move nothing, and a `verify` that found a damaged file, end with exit code 1.
#[test]
fn tier_apply_and_verify_end_with_an_error_when_they_must() {
    let t = tmp("exit");
    let st = small_store(&t);
    let tiers = |args: &[&str]| nxdb(&[&["store", "tiers", s(&st)][..], args].concat());
    // The text names a command that exists.
    let e = err_of(&tiers(&["status"]));
    assert!(
        e.contains("nxdb store tiers <store> init --warm DIR --archive DIR"),
        "{e}"
    );
    let (warm, _, led) = with_tiers(&t, &st);
    for _ in 0..5 {
        ok(&["store", "query", s(&st), "desert sand"]);
    }
    let apply = ["apply", "--wear-ledger", s(&led)];
    // Nothing can be written there: the warm folder is a file now.
    let away = t.0.join("away");
    std::fs::rename(&warm, &away).unwrap();
    std::fs::write(&warm, b"no folder").unwrap();
    let out = tiers(&apply);
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(err_of(&out).contains("moves were refused"), "{}", err_of(&out));
    std::fs::remove_file(&warm).unwrap();
    std::fs::rename(&away, &warm).unwrap();
    let out = tiers(&apply);
    assert!(out.status.success(), "{}", err_of(&out));
    assert_eq!(ok(&["store", "tiers", s(&st), "verify"])["ok"], true);

    // A partition that should come back but could not is tried again by the next apply: its uses still count.
    let arch = t.0.join("arch");
    ok(&[
        "store",
        "tiers",
        s(&st),
        "move",
        "--to",
        "archive",
        "--all",
        "--wear-ledger",
        s(&led),
    ]);
    for _ in 0..3 {
        ok(&["store", "query", s(&st), "desert sand"]);
    }
    let back = |v: &Value| {
        v["moves"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["to"] == "hot")
            .count()
    };
    let wanted = back(&ok(&["store", "tiers", s(&st), "plan"]));
    assert!(wanted > 0);
    std::fs::rename(&arch, &away).unwrap();
    assert_eq!(tiers(&apply).status.code(), Some(1));
    std::fs::rename(&away, &arch).unwrap();
    assert_eq!(
        back(&ok(&["store", "tiers", s(&st), "plan"])),
        wanted,
        "the uses were forgotten"
    );
    let out = tiers(&apply);
    assert!(out.status.success(), "{}", err_of(&out));
    assert_eq!(back(&ok(&["store", "tiers", s(&st), "plan"])), 0);
    ok(&[
        "store",
        "tiers",
        s(&st),
        "move",
        "--to",
        "warm",
        "--all",
        "--wear-ledger",
        s(&led),
    ]);

    let moved = files_of(&warm)
        .into_iter()
        .find(|f| s(&f.0).ends_with(".nxdbp"))
        .unwrap();
    // One changed letter of a document (a byte between two blocks would be covered by no hash).
    let mut bytes = moved.1;
    let at = [&b"red apple"[..], b"desert sand", b"river flows"]
        .iter()
        .find_map(|w| bytes.windows(w.len()).position(|b| b == *w))
        .expect("the text of a document");
    bytes[at] ^= 1;
    std::fs::write(&moved.0, bytes).unwrap();
    let out = tiers(&["verify"]);
    assert_eq!(out.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["ok"] == false && !v["errors"].as_array().unwrap().is_empty(), "{v}");
    assert!(err_of(&out).contains("problems were found"), "{}", err_of(&out));
}

/// A part in an archive is not damaged. The commands that need every part of a store stop, name the command that brings
/// it back, and work after it.
#[test]
fn an_archived_part_is_named_with_the_way_back() {
    let t = tmp("away");
    let st = small_store(&t);
    // A lesson with a summary in the store.
    let sig = ok(&[
        "lessons",
        "record-failure",
        s(&st),
        "cargo",
        "error[E0433]: failed to resolve",
    ]);
    let sig = sig["signature"].as_str().unwrap().to_string();
    let fix = ["lessons", "record-fix", s(&st), &sig, "add the crate to Cargo.toml"];
    ok(&[&fix[..], &["--source", "person"]].concat());
    ok(&["lessons", "verify", s(&st), &sig]);
    ok(&["store", "compact", s(&st)]);
    let (_, _, led) = with_tiers(&t, &st);
    let to = |place: &str| {
        let head = ["store", "tiers", s(&st), "move", "--to", place, "--all"];
        ok(&[&head[..], &["--wear-ledger", s(&led)]].concat());
    };
    let (repo, page) = (t.0.join("repo"), t.0.join("page.txt"));
    std::fs::write(&page, "tide tables of the northern harbour").unwrap();
    ok(&["branch", "init", s(&repo)]);
    ok(&["branch", "snapshot", s(&repo), "main", s(&st)]);
    to("archive");

    let before = files_of(&st);
    let snapshot = ["branch", "snapshot", s(&repo), "main", s(&st)];
    let apply = ["branch", "apply", s(&repo), "main", s(&st)];
    let teach = ["store", "teach", s(&st), "--leaf", "A/X/x", "--file", s(&page)];
    let delete = ["lessons", "delete", s(&st), &sig];
    // Point 62: a citation that cannot be opened now says what to look at, like the question that gave it.
    let e = err_of(&nxdb(&["notebook", "passage", s(&st), "1"]));
    assert!(e.contains("source_unreadable: ") && e.contains("store tiers"), "{e}");
    for args in [&snapshot[..], &apply, &teach, &delete] {
        let out = nxdb(args);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", err_of(&out));
        let e = err_of(&out);
        assert!(e.contains(" archive ") && e.contains("move --to hot"), "{args:?}: {e}");
        assert!(!e.contains("failed its check"), "{args:?}: {e}");
    }
    assert_eq!(files_of(&st), before, "a refused step changed the store");
    to("hot");
    for args in [&apply[..], &teach, &delete, &snapshot] {
        ok(args);
    }
}

/// `snapshot create` and `catdb-bridge export` copy what is in `parts/`: with a part on another tier they stop instead of
/// writing something that looks complete. A bridge file is checked against the parts that are there.
#[test]
fn a_copy_without_the_parts_of_other_tiers_is_refused() {
    let t = tmp("copies");
    let st = small_store(&t);
    let (snap, all, some) = (t.0.join("snap"), t.0.join("all.json"), t.0.join("some.json"));
    let export = ["catdb-bridge", "export", s(&st)];
    ok(&[&export[..], &[s(&all)]].concat());
    // What an older nxdb exported while one part was away: the entries of the other parts.
    let file = "p000000.nxdbp";
    let part = std::fs::read(st.join("parts").join(file)).unwrap();
    std::fs::remove_file(st.join("parts").join(file)).unwrap();
    ok(&[&export[..], &[s(&some)]].concat());
    std::fs::write(st.join("parts").join(file), part).unwrap();
    ok(&["store", "slice", s(&st)]);
    let (_, _, led) = with_tiers(&t, &st);
    let query = |f: &Path| nxdb(&["catdb-bridge", "query", s(f), "--store", s(&st)]);
    for place in ["warm", "archive"] {
        let head = ["store", "tiers", s(&st), "move", "--part", file, "--to"];
        ok(&[&head[..], &[place, "--wear-ledger", s(&led)]].concat());
        for args in [
            &["snapshot", "create", s(&st), s(&snap)][..],
            &[&export[..], &[s(&t.0.join("x"))]].concat(),
        ] {
            let out = nxdb(args);
            assert_eq!(out.status.code(), Some(1), "{args:?}");
            assert!(err_of(&out).contains("move --to hot"), "{args:?}: {}", err_of(&out));
            // One is not "1 partitions" (point 70).
            assert!(
                err_of(&out).contains("1 partition is on the warm or archive tier"),
                "{}",
                err_of(&out)
            );
        }
        assert!(!snap.exists() && !t.0.join("x").exists());
        assert!(query(&some).status.success(), "{}", err_of(&query(&some)));
        let e = err_of(&query(&all));
        assert!(e.contains("cannot be checked") && e.contains("move --to hot"), "{e}");
    }
    ok(&[
        "store",
        "tiers",
        s(&st),
        "move",
        "--to",
        "hot",
        "--all",
        "--wear-ledger",
        s(&led),
    ]);
    assert!(query(&all).status.success());
    ok(&["snapshot", "create", s(&st), s(&snap)]);
}

/// The text form of a context has no field for it, so a file that was not read is named on stderr (findings of 2026-12-26,
/// 42): before, the answer looked whole.
#[test]
fn a_context_as_text_says_that_a_file_was_not_read() {
    let t = tmp("render");
    let st = small_store(&t);
    let ask = ["compose", s(&st), "river flows into the sea", "--render"];
    let good = nxdb(&ask);
    assert!(good.status.success() && good.stderr.is_empty(), "{}", err_of(&good));
    for (p, bytes) in files_of(&st.join("parts")) {
        std::fs::write(&p, &bytes[..bytes.len() / 2]).unwrap();
    }
    let out = nxdb(&ask);
    assert!(err_of(&out).contains("could not be read"), "{}", err_of(&out));
    let v = ok(&ask[..3]);
    assert!(v["partitions_unreadable"].as_u64().unwrap() > 0, "{v}");
}

/// A mistyped folder is the most frequent mistake; "entity not found" did not say what was not found, nor in which of the
/// stores that `mcp` was given (findings of 2026-12-26, 52).
#[test]
fn a_missing_store_folder_is_named() {
    let t = tmp("nostore");
    let st = small_store(&t);
    let gone = t.0.join("gone");
    for args in [
        vec!["store", "query", s(&gone), "apple"],
        vec![
            "store",
            "teach",
            s(&gone),
            "--leaf",
            "A/X/x",
            "--file",
            s(&t.0.join("corpus.jsonl")),
        ],
        vec!["compose", s(&gone), "apple"],
    ] {
        let e = err_of(&nxdb(&args));
        assert!(e.contains("no nxdb store there"), "{args:?}: {e}");
    }
    let (good, bad) = (format!("good={}", s(&st)), format!("bad={}", s(&gone)));
    let out = with_input(&["mcp", "--store", &good, "--store", &bad], "");
    assert_eq!(out.status.code(), Some(1));
    let e = err_of(&out);
    assert!(e.contains(&format!("--store {bad}: no nxdb store there")), "{e}");

    // Point 61: also where the folder was not opened as a store first. Nothing is made there.
    let (store, body, folder) = ("no nxdb store there", "no nxdb body there", "there is no such folder");
    let mind = t.0.join("mind");
    ok(&["body", "init", s(&mind)]);
    let g = s(&gone);
    for (args, want) in [
        (vec!["store", "tiers", g, "status"], store),
        (vec!["store", "tiers", g, "plan"], store),
        (vec!["store", "tiers", g, "apply", "--dry-run"], store),
        (vec!["store", "tiers", s(&mind), "verify"], store),
        (vec!["store", "compact", g], store),
        (vec!["lessons", "lookup", g, "cargo", "error"], store),
        (vec!["mcp", "--lessons", g], store),
        (vec!["db", "show", g], "no nxdb database there"),
        (vec!["db", "log", g], "no nxdb database there"),
        (vec!["db", "commit", g], "no nxdb database there"),
        (vec!["db", "show", g, "--generation", "1"], "no nxdb database there"),
        (vec!["db", "verify", g, "--generation", "1"], "no nxdb database there"),
        (vec!["lessons", "query", g, "cargo"], folder),
        (vec!["tiers", "verify-seals", g], folder),
        (vec!["body", "journal", "pending", s(&mind), "--root", g], folder),
        (vec!["body", "journal", "undo", s(&mind), "1", "--root", g], folder),
        (vec!["body", "status", g], body),
        (vec!["body", "log", g], body),
        (vec!["body", "task", "add", s(&t.0), "x"], body),
        (vec!["mcp", "--body", g], body),
        (vec!["mcp", "--body", g, "--allow-write"], body),
        (vec!["snapshot", "create", g, s(&t.0.join("snap"))], store),
        (vec!["code", "find", g, "main"], folder),
        (vec!["mcp", "--code-root", g], folder),
        (
            vec!["mcp", "--body", s(&mind), "--stores", "saga", "--journal-root", g],
            folder,
        ),
        (
            vec!["mcp", "--body", s(&mind), "--stores", "saga", "--doctwin-root", g],
            folder,
        ),
        (vec!["mcp", "--partitions", g], folder),
        (
            vec!["mcp", "--body", s(&mind), "--allow-write", "--pack-inbox", g],
            folder,
        ),
    ] {
        let out = with_input(&args, "");
        let e = err_of(&out);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {e}");
        assert!(e.contains(want), "{args:?}: {e}");
        // Which folder is said, and for `mcp`, which takes several, also which option named it (point 69).
        if want == folder {
            assert!(e.contains(g), "{e}");
        }
        if args[0] == "mcp" {
            let named = args.iter().position(|a| *a == g).unwrap();
            assert!(e.contains(&format!("{} {g}: ", args[named - 1])), "{e}");
        }
        assert!(!gone.exists(), "{args:?}");
    }
    assert!(!t.0.join("body.lock").exists() && !mind.join("edit.lock").exists());

    // A folder that is there: a question makes nothing in it, and a check that has nothing to check does not pass.
    let empty = t.0.join("empty");
    std::fs::create_dir(&empty).unwrap();
    assert_eq!(ok(&["lessons", "query", s(&empty), "cargo"]), Value::Array(Vec::new()));
    let e = err_of(&nxdb(&["tiers", "verify-seals", s(&empty)]));
    assert!(
        e.contains("no tiers.json") && e.contains("store tiers <store> verify"),
        "{e}"
    );
    assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
    // A generation that the database does not have.
    let base = t.0.join("base");
    ok(&["db", "init", s(&base), "--name", "kb"]);
    for cmd in ["show", "verify"] {
        let e = err_of(&nxdb(&["db", cmd, s(&base), "--generation", "99"]));
        assert!(e.contains("has no generation 99") && e.contains("db log"), "{e}");
    }
}

/// Point 60: a failure after a verified fix is always counted, but when the text about it in the store cannot be changed,
/// questions still get "verified". Whoever records the failure is told, and the next record puts it right.
#[test]
fn an_old_lesson_text_that_stays_in_the_store_is_said() {
    let t = tmp("oldtext");
    let st = small_store(&t);
    let error = "error[E0433]: failed to resolve: use of undeclared crate";
    let fail = ["lessons", "record-failure", s(&st), "cargo", error];
    let first = nxdb(&fail);
    assert!(first.status.success() && first.stderr.is_empty(), "{}", err_of(&first));
    let v: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert!(v.get("summary_not_updated").is_none(), "{v}");
    let sig = v["signature"].as_str().unwrap().to_string();
    ok(&[
        "lessons",
        "record-fix",
        s(&st),
        &sig,
        "add the crate to Cargo.toml",
        "--source",
        "person",
    ]);
    ok(&["lessons", "verify", s(&st), &sig]);
    ok(&["store", "compact", s(&st)]);
    let (_, _, led) = with_tiers(&t, &st);
    let to = |place: &str| {
        let head = ["store", "tiers", s(&st), "move", "--to", place, "--all"];
        ok(&[&head[..], &["--wear-ledger", s(&led)]].concat());
    };
    to("archive");
    let out = nxdb(&fail);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "the failure is recorded: {}", err_of(&out));
    assert_eq!((&v["regressed"], &v["occurrences"]), (&true.into(), &2.into()), "{v}");
    assert_eq!(v["summary_not_updated"], "store_part_away", "{v}");
    let e = err_of(&out);
    assert!(
        e.contains("the failure is recorded") && e.contains("move --to hot"),
        "{e}"
    );
    // The way on does not end in a second record of the same failure.
    assert!(
        e.contains("do not record it again") && !e.contains("not done") && !e.contains("try again"),
        "{e}"
    );
    // The lesson itself is right at once: its text goes with its status.
    let now = ok(&["lessons", "lookup", s(&st), "cargo", error]);
    assert_eq!(now["status"], "regressed", "{now}");
    assert!(
        now["summary"]
            .as_str()
            .unwrap()
            .contains("status regressed: the error came back"),
        "{now}"
    );
    to("hot");
    let lessons = || ok(&["store", "passages", s(&st), "--topic", "lessons"]).to_string();
    assert!(!lessons().contains("regressed"), "{}", lessons());
    let out = nxdb(&fail);
    assert!(out.status.success() && out.stderr.is_empty(), "{}", err_of(&out));
    assert!(lessons().contains("regressed"), "{}", lessons());
}

/// A mistake that only the command itself can find is shown with the lines of that command. All 230 lines of the help
/// would push the message off the screen.
#[test]
fn a_late_usage_error_shows_the_help_of_its_command() {
    let t = tmp("late");
    let st = small_store(&t);
    let (_, _, led) = with_tiers(&t, &st);
    let router = st.join("router.nxdbp");
    let token = "t".repeat(32);
    let token = token.as_str();
    let serve = [
        "serve",
        s(&st),
        "--packs",
        "--addr",
        "127.0.0.1:0",
        "--token",
        token,
        "--warn-k",
        "2",
    ];
    let cases: [(&[&str], &str); 4] = [
        (&["store", "tiers", s(&st), "apply"], "--wear-ledger"),
        (&["cat", s(&router), "x", "--offset", "1"], "--offset needs --len"),
        (
            &["wear", "set", s(&led), s(&t.0), "--endurance-tb", "0.0001"],
            "--endurance-tb",
        ),
        (&serve, "--warn-k"),
    ];
    for (args, names) in cases {
        let out = nxdb(args);
        let e = err_of(&out);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {e}");
        assert!(e.lines().next().unwrap().contains(names), "{args:?}: {e}");
        assert!(
            e.lines().count() < 20 && e.contains(&format!("nxdb {} ", args[0])),
            "{args:?}: {e}"
        );
        assert!(!e.contains(token), "{e}");
    }
    // Point 62: a command that stops before its name is complete, and one that shares its code with others.
    let long = nxdb(&["help"]).stdout.len();
    for (args, first) in [
        (&["store", "tiers"][..], "store tiers needs a store folder"),
        (&["body", "skill"], "body skill needs a subcommand"),
        (&["explain"], "explain needs a store folder"),
        (&["explain", s(&st)], "explain needs a question"),
        (&["compose-batch"], "compose-batch needs a store folder"),
        (&["compose-batch", s(&st)], "compose-batch needs a questions file"),
        (&["compose"], "compose needs a store folder"),
    ] {
        let out = nxdb(args);
        let e = err_of(&out);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {e}");
        assert!(e.starts_with(&format!("nxdb: {first}")), "{args:?}: {e}");
        assert!(e.len() < long / 3, "{args:?} shows {} of {long} bytes of help", e.len());
    }
    // A server for a folder that does not exist: no new and empty commons is made at a mistyped place.
    let gone = t.0.join("stroe");
    let args = [
        "serve",
        s(&gone),
        "--packs",
        "--embodied",
        "--addr",
        "127.0.0.1:0",
        "--token",
        token,
    ];
    let out = nxdb(&args);
    assert_eq!(out.status.code(), Some(1), "{}", err_of(&out));
    assert!(err_of(&out).contains("there is no folder") && !gone.exists());
}

/// Findings of 2026-12-26: a text that is one word of exactly 65,536 bytes was taken, and after it every question, every
/// removal and every compaction failed. One byte less and one byte more are tried beside it.
#[test]
fn the_longest_word_leaves_the_store_usable() {
    let t = tmp("longest");
    let st = small_store(&t);
    let page = t.0.join("page.txt");
    let mut ids = Vec::new();
    for (n, c) in [(65_535usize, "q"), (65_536, "w")] {
        std::fs::write(&page, c.repeat(n)).unwrap();
        let r = ok(&["store", "teach", s(&st), "--leaf", "A/X/x", "--file", s(&page)]);
        ids.push(r["id"].as_u64().unwrap().to_string());
    }
    // Longer than a taught text may be: refused as a whole, nothing cut.
    std::fs::write(&page, "z".repeat(65_537)).unwrap();
    assert!(
        !nxdb(&["store", "teach", s(&st), "--leaf", "A/X/x", "--file", s(&page)])
            .status
            .success()
    );
    let finds = |q: &str| {
        let r = ok(&["store", "query", s(&st), q]);
        r["matches"].as_array().unwrap().len()
    };
    assert!(finds("orchard") > 0);
    ok(&["store", "compact", s(&st)]);
    assert!(finds("orchard") > 0);
    for id in &ids {
        ok(&["store", "forget", s(&st), id]);
    }
    assert!(finds("orchard") > 0);
}

/// A decision file that already holds escalation output must not be fitted on: the temperature would be measured
/// against the second model's answer and look better than it is (NXDB-74 ask of the benchmark thread, 2026-12-26).
#[test]
fn escalate_fit_refuses_a_file_that_was_already_escalated() {
    let t = tmp("fit-escalated");
    let rec = |id: &str, extra: Option<Value>| {
        let mut v = json!({"id": id, "answer": 0, "result": {"probs": [0.9, 0.1], "logprobs": [-0.1, -2.0],
               "chosen": 0, "total_ms": 1.0, "kind": "yes_no"}});
        if let Some(e) = extra {
            v.as_object_mut().unwrap().insert("escalation".into(), e);
        }
        v.to_string()
    };
    let (f, temps) = (t.0.join("d.jsonl"), t.0.join("temps.json"));
    let lines = [
        rec("plain", None),
        String::new(),
        rec("second-model", Some(json!({"model": "big", "steps": 1}))),
    ];
    std::fs::write(&f, lines.join("\n") + "\n").unwrap();

    let out = nxdb(&["escalate", "fit", s(&f), "--model", "m", "--temps", s(&temps)]);
    assert_eq!(out.status.code(), Some(1), "{}", err_of(&out));
    let e = err_of(&out);
    // The file and the line are named (the blank line does not count), and the reason is in plain words.
    assert!(e.contains("line(s) 3") && e.contains("d.jsonl"), "{e}");
    assert!(e.contains("escalation") && e.contains("not plain decisions"), "{e}");
    // Fail closed: nothing was written, so a later fit cannot read a half-fitted file (CWE-754).
    assert!(!temps.exists(), "temps file written anyway");

    // The same records without that field fit (a fit needs 20 answered decisions of the kind), so the escalated
    // line is the only reason the first call was refused.
    let plain: Vec<String> = (0..20).map(|i| rec(&format!("p{i}"), None)).collect();
    std::fs::write(&f, plain.join("\n") + "\n").unwrap();
    let v = ok(&["escalate", "fit", s(&f), "--model", "m", "--temps", s(&temps)]);
    assert_eq!(v["fitted"].as_array().map(|a| a.len()), Some(1), "{v}");
    assert!(temps.exists());
}
