//! File: crates/nxdb/tests/fail_closed_cli.rs
//!
//! Purpose: checks through the compiled `nxdb` binary that a safety check which was asked for is either done or
//! refused, never left out while the command still says "ok".
//!   - `nxdb topic-guard`: the locked child-safety topic keeps its words, refused attempts are logged, every other
//!     topic stays switchable (owner decision D10).
//!   - `nxdb verify`, `safeguards verify`, `snapshot verify`: a trust or revocation option that could not take effect
//!     is a usage error, and a check that was not asked for is named in the answer (`not_checked`).
//!   - `nxdb store forget`, `research-remember`, `branch apply`: name the copies that may still hold the text.
//!   - `nxdb store tiers`: a refused move ends with an error, and a copy of a store leaves the original's files alone.
//!   - `nxdb store build` and `body skill import --peer`: say what was refused and why, and leave nothing behind.
//!   - `nxdb serve`: a token that can be guessed is refused or warned about.
//!   - `nxdb snapshot serve`: a request refused while it is read, and a connection refused as busy, are logged.
//!   - `nxdb replica pull-packs`: a pack that did not pass the checks here ends the command with an error.
//!
//! Inputs / outputs: a private temporary folder per test, removed at the end. No network except loopback connections to
//! servers the tests start themselves; no real keys.
//!
//! Security: regression tests for CWE-693 (protection failure), CWE-778 (insufficient logging), CWE-347 (signature
//! not verified), CWE-212 (data left behind) and CWE-521 (weak secrets). The words used are placeholders.

use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> Tmp {
    let d = std::env::temp_dir().join(format!("nxdb-failclosed-{tag}-{}", std::process::id()));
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
    assert!(
        out.status.success(),
        "nxdb {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("JSON on stdout")
}

/// The command must fail with exit code `code` and print nothing on stdout; returns stderr.
fn refused(code: i32, args: &[&str]) -> String {
    let out = nxdb(args);
    assert_eq!(out.status.code(), Some(code), "nxdb {args:?}");
    assert!(out.stdout.is_empty(), "nxdb {args:?} printed a result");
    String::from_utf8_lossy(&out.stderr).to_string()
}

#[test]
fn the_locked_topic_keeps_its_words_and_refusals_are_logged() {
    let t = tmp("guard");
    let g = t.0.join("t.json");
    let blocked = |q: &str| ok(&["topic-guard", "eval", s(&g), q])["matched_topic"].clone();

    // A first definition without words is refused, and no guard file appears.
    assert!(refused(1, &["topic-guard", "define", s(&g), "child-safety", ","]).contains("guard_locked"));
    assert!(!g.exists());
    ok(&["topic-guard", "define", s(&g), "child-safety", "placeholder term"]);
    assert_eq!(blocked("a placeholder term"), "child-safety");
    // No later definition takes the word away again.
    for words in [",", " ;- ,!!", "other word"] {
        let v = ok(&["topic-guard", "define", s(&g), "child-safety", words]);
        assert!(v["note"].as_str().unwrap().contains("only grows"), "{v}");
        assert_eq!(blocked("a placeholder term"), "child-safety", "after {words:?}");
    }
    assert_eq!(blocked("an other word"), "child-safety", "added words count");
    assert!(refused(1, &["topic-guard", "toggle", s(&g), "child-safety", "--disable"]).contains("guard_locked"));
    assert!(refused(1, &["topic-guard", "define", s(&g), "child-safety", "x", "--disabled"]).contains("guard_locked"));
    // Another topic is still replaced and switched freely.
    ok(&["topic-guard", "define", s(&g), "medical_rx", "prescribe"]);
    ok(&["topic-guard", "define", s(&g), "medical_rx", "dosage"]);
    assert!(refused(1, &["topic-guard", "define", s(&g), "medical_rx", ","]).contains("at least one word"));
    assert_eq!(blocked("prescribe"), Value::Null);
    ok(&["topic-guard", "toggle", s(&g), "medical_rx", "--disable"]);
    assert_eq!(blocked("dosage"), Value::Null);

    // The log: a whole chain, one line per change and per refused attempt on the locked topic, no words.
    let log = t.0.join("t.json.audit.jsonl");
    let v = ok(&["serve-audit", "verify", s(&log)]);
    assert_eq!((&v["broken_at"], v["lines"].as_u64()), (&Value::Null, Some(10)));
    let text = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.iter().filter(|l| l["refused"] == "guard_locked").count(), 3);
    assert_eq!(lines[1]["words_after"]["count"], 1);
    assert!(!text.contains("placeholder") && !text.contains("prescribe"));
}

/// A guard file whose locked topic was emptied earlier (by hand or by an older version) is not rewritten; reading it
/// warns on stderr.
#[test]
fn an_already_emptied_locked_topic_is_reported() {
    let t = tmp("emptied");
    let g = t.0.join("t.json");
    let old = r#"{"guards":{"child-safety":{"topic_id":"child-safety","enabled":true,"keywords":[]}}}"#;
    std::fs::write(&g, old).unwrap();
    for args in [
        vec!["topic-guard", "eval", s(&g), "anything"],
        vec!["topic-guard", "list", s(&g)],
    ] {
        let out = nxdb(&args);
        assert!(out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("has no words"),
            "{args:?}"
        );
    }
    assert_eq!(std::fs::read_to_string(&g).unwrap(), old);
    // Switching the empty topic "on", or changing another topic, does not hide the warning.
    for args in [
        vec!["topic-guard", "toggle", s(&g), "child-safety", "--enable"],
        vec!["topic-guard", "define", s(&g), "medical_rx", "prescribe"],
    ] {
        let out = nxdb(&args);
        assert!(out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("has no words"),
            "{args:?}"
        );
    }
}

/// What a `topic-guard` line asks for is done completely or not at all.
#[test]
fn topic_guard_refuses_words_and_options_it_would_drop() {
    let t = tmp("guardopts");
    let g = t.0.join("t.json");
    // A second word list, or a mistyped option, is not left out without a word.
    for more in ["two", "--disable", "--disabeld"] {
        refused(2, &["topic-guard", "define", s(&g), "medical_rx", "prescribe", more]);
    }
    assert!(!g.exists());
    ok(&["topic-guard", "define", s(&g), "medical_rx", "prescribe"]);
    // `--for-hours` without a usable number must not switch the topic off for good.
    for hours in [vec!["--for-hours"], vec!["--for-hours=2"], vec!["--for-hour", "2"]] {
        let args = [&["topic-guard", "toggle", s(&g), "medical_rx", "--disable"][..], &hours].concat();
        refused(2, &args);
    }
    assert_eq!(ok(&["topic-guard", "eval", s(&g), "prescribe"])["blocked"], true);
    // A mistyped file name is an error and leaves no file behind.
    let typo = t.0.join("typo.json");
    refused(1, &["topic-guard", "toggle", s(&typo), "medical_rx", "--disable"]);
    let mut left: Vec<_> = std::fs::read_dir(&t.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, ["t.json", "t.json.audit.jsonl", "t.json.lock"]);
}

/// Several people (or scripts) may add words at the same moment: none gets lost, and the log stays one chain.
#[test]
fn words_added_at_the_same_time_are_all_kept() {
    let t = tmp("guardpar");
    let g = t.0.join("t.json");
    std::thread::scope(|sc| {
        for i in 0..8 {
            let g = &g;
            sc.spawn(move || {
                ok(&[
                    "topic-guard",
                    "define",
                    s(g),
                    "child-safety",
                    &format!("placeholder{i}"),
                ])
            });
        }
    });
    for i in 0..8 {
        let v = ok(&["topic-guard", "eval", s(&g), &format!("a placeholder{i} here")]);
        assert_eq!(v["blocked"], true, "word {i} was lost");
    }
    let v = ok(&["serve-audit", "verify", s(&t.0.join("t.json.audit.jsonl"))]);
    assert_eq!((&v["broken_at"], v["lines"].as_u64()), (&Value::Null, Some(8)));
}

#[test]
fn verify_refuses_trust_options_that_would_check_nothing() {
    let t = tmp("verify");
    let blob = t.0.join("blob.bin");
    std::fs::write(&blob, b"payload").unwrap();
    let (part, keys) = (t.0.join("p.nxdbp"), t.0.join("keys"));
    let p = s(&part);
    ok(&["pack", p, "--seg", "extent", "blob/a", s(&blob)]);
    let pk = ok(&["key", s(&keys)])["public_key"].as_str().unwrap().to_string();
    let missing = t.0.join("missing.json");
    let unknown = "ab".repeat(32);
    // Without a signature file nobody's key is checked, so these must not answer "ok".
    for opt in [
        ["--trust", unknown.as_str()],
        ["--trust", pk.as_str()],
        ["--trust-file", s(&missing)],
        ["--revoke", pk.as_str()],
        ["--revoke-file", s(&missing)],
        ["--rotation", s(&missing)],
    ] {
        let e = refused(2, &["verify", p, opt[0], opt[1]]);
        assert!(e.contains("--sig"), "{opt:?}: {e}");
    }
    let sig = ok(&["sign", p, "--key-dir", s(&keys)])["signature_file"]
        .as_str()
        .unwrap()
        .to_string();
    // An option without its value, a misspelt option or a second file is refused, not skipped.
    for bad in [
        vec!["verify", p, "--trust", &pk, "--sig"],
        vec!["verify", p, "--sig", &sig, "--trust", &pk, "--revoke"],
        vec!["verify", p, "--sig", "--trust", &pk],
        vec!["verify", p, "--sig", &sig, "--trust", &pk, "--revoked", &pk],
        vec!["verify", p, p],
        // Only the first of two files would be read, so the second list of revoked keys would not count.
        vec![
            "verify",
            p,
            "--sig",
            &sig,
            "--trust",
            &pk,
            "--revoke-file",
            "a",
            "--revoke-file",
            "b",
        ],
        vec!["verify", p, "--sig", &sig, "--trust", &pk, "--revoke", ""],
        vec!["verify", "--sig", &sig, "--trust", &pk],
    ] {
        refused(2, &bad);
    }
    // What was asked is done, and the answer says what it covers.
    let v = ok(&["verify", p, "--sig", &sig, "--trust", &pk]);
    assert_eq!(
        (&v["signature_checked"], &v["signature"]["publisher"]),
        (&Value::Bool(true), &Value::from(pk.as_str()))
    );
    assert_eq!(ok(&["verify", p])["signature_checked"], false);
    assert!(refused(1, &["verify", p, "--sig", &sig, "--trust", &unknown]).contains("untrusted_key"));
}

#[test]
fn report_and_snapshot_verify_refuse_options_they_would_ignore() {
    let t = tmp("others");
    let f = t.0.join("r.json");
    std::fs::write(&f, "{}").unwrap();
    let pk = "ab".repeat(32);
    refused(2, &["safeguards", "verify", s(&f), "--trust", &pk, "--revoke"]);
    refused(
        2,
        &["safeguards", "verify", s(&f), "--trust", &pk, "--revoked-file", "x"],
    );
    refused(2, &["snapshot", "verify", s(&t.0), "--trust"]);
    refused(2, &["snapshot", "verify", s(&t.0), "--trust-file", s(&f)]);
    let root = "0".repeat(64);
    refused(
        2,
        &["snapshot", "verify", s(&t.0), "--pin-root", &root, "--pin-root", &root],
    );
    // Only one of the two would be checked: refused before anything is fetched.
    let new = t.0.join("new");
    let e = refused(
        2,
        &[
            "snapshot",
            "pull",
            s(&t.0),
            s(&new),
            "--trust",
            &pk,
            "--pin-root",
            &root,
        ],
    );
    assert!(e.contains("not both") && !new.exists(), "{e}");
    let body = t.0.join("body");
    ok(&["body", "init", s(&body)]);
    let e = refused(
        2,
        &[
            "body",
            "pack",
            "verify",
            s(&body),
            "--file",
            s(&f),
            "--trust",
            &pk,
            "--revoke",
            &pk,
        ],
    );
    assert!(e.contains("no option --revoke"), "{e}");
}

/// A small store with one document per topic, built by the program itself.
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
            serde_json::json!({"id": i, "l1": l, "l2": "X", "l3": "x", "shard": format!("{l}/X/x/s0"), "text": text})
                .to_string()
        })
        .collect();
    let (corpus, dir) = (t.0.join("corpus.jsonl"), t.0.join("store"));
    std::fs::write(&corpus, lines.join("\n") + "\n").unwrap();
    ok(&["store", "build", s(&corpus), s(&dir)]);
    dir
}

#[test]
fn snapshot_verify_says_whether_the_maker_was_checked() {
    let t = tmp("snap");
    let st = small_store(&t);
    let (keys, signed, plain) = (t.0.join("keys"), t.0.join("signed"), t.0.join("plain"));
    ok(&["snapshot", "create", s(&st), s(&signed), "--key-dir", s(&keys)]);
    ok(&["snapshot", "create", s(&st), s(&plain)]);
    let pk = ok(&["key", s(&keys)])["public_key"].as_str().unwrap().to_string();

    // Nothing asked: the files are checked, and the answer says that the maker was not.
    let not_checked = |v: &Value| v["not_checked"][0].as_str().unwrap_or("").to_string();
    let v = ok(&["snapshot", "verify", s(&signed)]);
    assert!(v["ok"] == true && not_checked(&v).contains("--trust"), "{v}");
    let v = ok(&["snapshot", "verify", s(&plain)]);
    assert!(v["ok"] == true && not_checked(&v).contains("not signed"), "{v}");
    let root = v["snapshot_root"].as_str().unwrap().to_string();

    // A key or the right pin: checked, nothing left to say. A wrong pin or a key without a signature: refused.
    let v = ok(&["snapshot", "verify", s(&signed), "--trust", &pk]);
    assert!(v["signed_by"] == pk.as_str() && v.get("not_checked").is_none(), "{v}");
    let v = ok(&["snapshot", "verify", s(&plain), "--pin-root", &root]);
    assert!(v.get("not_checked").is_none(), "{v}");
    refused(1, &["snapshot", "verify", s(&plain), "--pin-root", &"0".repeat(64)]);
    assert!(refused(1, &["snapshot", "verify", s(&plain), "--trust", &pk]).contains("not signed"));
    // An empty value (an unset variable in a script) is a usage error, never "no check wanted".
    for args in [
        ["--trust", ""],
        ["--trust", "# comment"],
        ["--pin-root", ""],
        ["--pin-root", "abc"],
    ] {
        refused(2, &["snapshot", "verify", s(&signed), args[0], args[1]]);
    }
}

#[test]
fn a_mistyped_full_check_is_not_answered_with_the_quick_one() {
    let t = tmp("dbfull");
    let db = t.0.join("db");
    ok(&["db", "init", s(&db), "--name", "demo"]);
    refused(2, &["db", "verify", s(&db), "--ful"]);
    assert_eq!(ok(&["db", "verify", s(&db), "--full"])["full"], true);
    assert_eq!(ok(&["db", "verify", s(&db), "--generation", "0"])["ok"], true);
}

#[test]
fn forget_names_the_archive_that_keeps_the_text() {
    let t = tmp("forget");
    let st = small_store(&t);
    let (warm, arch, led) = (t.0.join("warm"), t.0.join("arch"), t.0.join("wear.jsonl"));
    ok(&[
        "store",
        "tiers",
        s(&st),
        "init",
        "--warm",
        s(&warm),
        "--archive",
        s(&arch),
    ]);
    for to in ["archive", "hot"] {
        ok(&[
            "store",
            "tiers",
            s(&st),
            "move",
            "--to",
            to,
            "--all",
            "--wear-ledger",
            s(&led),
        ]);
    }
    // The result stays plain JSON on stdout; the warning with the steps goes to stderr, once.
    let out = nxdb(&["store", "forget", s(&st), "0"]);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["text_may_remain_in"][0], "a000001.nxar", "{v}");
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(e.contains("a000001.nxar") && e.contains("detach"), "{e}");
    // Without tiers there is nothing to warn about.
    let t2 = tmp("forget2");
    let st = small_store(&t2);
    let out = nxdb(&["store", "forget", s(&st), "0"]);
    assert!(out.status.success() && out.stderr.is_empty());
    assert!(serde_json::from_slice::<Value>(&out.stdout)
        .unwrap()
        .get("text_may_remain_in")
        .is_none());
}

/// The archive folder keeps what a taught text replaced, too: the commands that replace texts say so.
#[test]
fn replaced_and_applied_texts_name_the_archive_as_well() {
    let t = tmp("replace");
    let st = small_store(&t);
    let (warm, arch, led) = (t.0.join("warm"), t.0.join("arch"), t.0.join("wear.jsonl"));
    let page = t.0.join("page.txt");
    std::fs::write(&page, "tide tables of the northern harbour").unwrap();
    let remember = || {
        nxdb(&[
            "store",
            "research-remember",
            s(&st),
            "https://example.org/tides",
            "--leaf",
            "A/X/x",
            "--file",
            s(&page),
        ])
    };
    let first = remember();
    assert!(first.status.success() && first.stderr.is_empty(), "{first:?}");
    // An edited partition has to be compacted before it can be archived.
    ok(&["store", "compact", s(&st)]);
    ok(&[
        "store",
        "tiers",
        s(&st),
        "init",
        "--warm",
        s(&warm),
        "--archive",
        s(&arch),
    ]);
    for to in ["archive", "hot"] {
        ok(&[
            "store",
            "tiers",
            s(&st),
            "move",
            "--to",
            to,
            "--all",
            "--wear-ledger",
            s(&led),
        ]);
    }
    std::fs::write(&page, "new tide tables of the northern harbour").unwrap();
    let out = remember();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["text_may_remain_in"][0], "a000001.nxar", "{v}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("a000001.nxar"));

    // `branch apply` of a branch without document 0 forgets it here.
    let repo = t.0.join("repo");
    ok(&["branch", "init", s(&repo)]);
    ok(&["branch", "snapshot", s(&repo), "main", s(&st)]);
    ok(&["branch", "commit", s(&repo), "main", "--delete", "A/X/x#0"]);
    let out = nxdb(&["branch", "apply", s(&repo), "main", s(&st)]);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["text_may_remain_in"][0], "a000001.nxar", "{v}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("a000001.nxar"));
}

/// Copies a folder with its files and sub-folders (`cp -r`).
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let to = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to);
        } else {
            std::fs::copy(e.path(), &to).unwrap();
        }
    }
}

/// A script that archives, detaches and deletes must stop where something did not happen.
#[test]
fn tier_commands_fail_when_a_move_was_refused_and_never_drop_the_only_copy() {
    let t = tmp("tiercli");
    let st = small_store(&t);
    let (warm, arch, led) = (t.0.join("warm"), t.0.join("arch"), t.0.join("wear.jsonl"));
    let tiers = |st: &Path, args: &[&str]| nxdb(&[&["store", "tiers", s(st)][..], args].concat());
    let good = |st: &Path, args: &[&str]| -> Value {
        let out = tiers(st, args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let bad = |st: &Path, args: &[&str]| {
        let out = tiers(st, args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        String::from_utf8_lossy(&out.stderr).to_string()
    };
    good(&st, &["init", "--warm", s(&warm), "--archive", s(&arch)]);
    good(&st, &["move", "--to", "archive", "--all", "--wear-ledger", s(&led)]);
    // Nothing is only in the archive once it is back; before that the warning names it.
    let out = tiers(&st, &["detach", "a000001.nxar", "--to", s(&t.0)]);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["only_here"].as_u64().unwrap() > 0, "{v}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("exist only in a000001.nxar"));
    // The archive is away, so nothing can come back: the command says so with its exit code.
    let e = bad(&st, &["move", "--to", "hot", "--all", "--wear-ledger", s(&led)]);
    assert!(e.contains("were refused"), "{e}");
    assert!(bad(&st, &["deleted", "a000001.nxar"]).contains("exist only in"));
    let kept = t.0.join("a000001.nxar");
    good(&st, &["attach", s(&kept), "--wear-ledger", s(&led)]);
    good(&st, &["move", "--to", "hot", "--all", "--wear-ledger", s(&led)]);
    assert!(bad(&st, &["deleted", "a000001.nxar"]).contains("still attached"));

    // A copy of the store reads the same folders, but it cannot take them over while the original is there.
    let copy = t.0.join("copy");
    copy_dir(&st, &copy);
    assert!(bad(&copy, &["claim"]).contains("this store is a copy"));
    // A store that was moved can: its old path is gone.
    let moved = t.0.join("moved");
    std::fs::rename(&st, &moved).unwrap();
    std::fs::remove_dir_all(&copy).unwrap();
    assert!(good(&moved, &["claim"])["archive_folder_was"]
        .as_str()
        .unwrap()
        .contains("belongs to"));
}

/// A source with a secret stops the build, names the document, and the folder can be used for the next try.
#[test]
fn store_build_refuses_a_link_with_a_secret() {
    let t = tmp("buildsecret");
    let (corpus, dir) = (t.0.join("c.jsonl"), t.0.join("store"));
    // Two topics, the smallest store that can be built.
    let line = |src: &str| {
        let other =
            serde_json::json!({"id": 6, "l1": "A", "l2": "Y", "l3": "y", "shard": "A/Y/y/s0", "text": "blue sky"});
        let doc = serde_json::json!({"id": 7, "l1": "A", "l2": "X", "l3": "x", "shard": "A/X/x/s0", "text": "red apple",
            "source": src});
        format!("{other}\n{doc}\n")
    };
    std::fs::write(&corpus, line("https://example.org/a?access_token=HUSH-placeholder")).unwrap();
    let e = refused(1, &["store", "build", s(&corpus), s(&dir)]);
    assert!(
        e.contains("document 7") && e.contains("access_token") && !e.contains("HUSH"),
        "{e}"
    );
    assert!(!dir.exists(), "nothing is left behind");
    std::fs::write(&corpus, line("https://example.org/a")).unwrap();
    ok(&["store", "build", s(&corpus), s(&dir)]);
}

/// A skill file from someone else with a step that sends something is refused, and the answer says what to do instead.
#[test]
fn a_refused_skill_file_says_what_to_do_instead() {
    let t = tmp("skill");
    let body = t.0.join("body");
    ok(&["body", "init", s(&body)]);
    let mut ids = Vec::new();
    for (i, name) in ["Inbox", "Write mail", "Mail sent"].iter().enumerate() {
        let tree = t.0.join(format!("t{i}.json"));
        let node = serde_json::json!({"role": "window", "name": name, "children": [
            {"role": "button", "name": format!("Send {i}")}]});
        std::fs::write(&tree, node.to_string()).unwrap();
        let v = ok(&["body", "observe", s(&body), "--app", "mail", "--tree", s(&tree)]);
        ids.push(v["id"].as_str().unwrap().to_string());
    }
    for _ in 0..3 {
        for (from, target, to) in [(&ids[0], "button:Write", &ids[1]), (&ids[1], "button:Send", &ids[2])] {
            ok(&[
                "body",
                "record",
                s(&body),
                "--from",
                from,
                "--kind",
                "click",
                "--target",
                target,
                "--to",
                to,
                "--ok",
            ]);
        }
    }
    ok(&[
        "body",
        "skill",
        "compile",
        s(&body),
        "mail",
        "--from",
        &ids[0],
        "--goal",
        &ids[2],
    ]);
    let file = t.0.join("skill.json");
    let out = nxdb(&["body", "skill", "export", s(&body), "mail"]);
    std::fs::write(&file, &out.stdout).unwrap();
    ok(&["body", "skill", "forget", s(&body), "mail"]);
    let e = refused(1, &["body", "skill", "import", s(&body), s(&file), "--peer"]);
    assert!(e.contains("irreversible_step") && e.contains("skill compile"), "{e}");
    // The owner's own file is taken back.
    ok(&["body", "skill", "import", s(&body), s(&file)]);
}

/// A server started by a test; it is stopped when the test ends, however it ends.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts `nxdb args...` with `NXDB_SERVE_TOKEN` set to `token`; stdout and stderr are piped.
fn serve(args: &[&str], token: &str) -> Server {
    let child = Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(args)
        .env("NXDB_SERVE_TOKEN", token)
        .env_remove("NXDB_SERVE_READER_TOKEN")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nxdb");
    Server(child)
}

/// The lines of `from` as they arrive, read by a thread so that a missing line fails the test instead of hanging it.
fn lines_of(from: impl Read + Send + 'static) -> Receiver<String> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for l in BufReader::new(from).lines().map_while(Result::ok) {
            if tx.send(l).is_err() {
                return;
            }
        }
    });
    rx
}

fn next_line(rx: &Receiver<String>) -> String {
    rx.recv_timeout(Duration::from_secs(20)).expect("a line in 20 s")
}

/// Sends `req` and returns the whole answer.
fn send(addr: SocketAddr, req: &[u8]) -> String {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let _ = c.write_all(req);
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// Starts `nxdb snapshot serve` on `snap` with one place for connections; returns its address and its access lines.
fn snapshot_serve(snap: &Path) -> (Server, SocketAddr, Receiver<String>) {
    let args = [
        "snapshot",
        "serve",
        s(snap),
        "--bind",
        "127.0.0.1:0",
        "--max-conns",
        "1",
    ];
    let mut srv = serve(&args, "");
    // The start report on stdout names the address with the port the system chose. It is read to its last line: a pipe
    // that closes in the middle of the report ends the program.
    let out = lines_of(srv.0.stdout.take().unwrap());
    let report: Vec<String> = std::iter::from_fn(|| Some(next_line(&out)))
        .take_while(|l| l != "}")
        .collect();
    let addr = report
        .iter()
        .find_map(|l| Some(l.split_once("\"addr\"")?.1.split('"').nth(1)?.parse().unwrap()))
        .unwrap();
    let log = lines_of(srv.0.stderr.take().unwrap());
    (srv, addr, log)
}

#[test]
fn a_server_token_that_can_be_guessed_is_refused_or_warned_about() {
    let t = tmp("token");
    // On this machine only: accepted, with a warning that never shows the token.
    let st = small_store(&t);
    let mut srv = serve(&["serve", s(&st), "--addr", "127.0.0.1:0"], "hunter2");
    let w = next_line(&lines_of(srv.0.stderr.take().unwrap()));
    assert!(
        w.contains("warning") && w.contains("admin token") && w.contains("openssl rand"),
        "{w}"
    );
    assert!(!w.contains("hunter2"), "{w}");
    drop(srv);

    // The digest tool still prints the digest, and warns, because later nobody can see how long the token was.
    let mut c = Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(["serve-tenants", "digest"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(b"hunter2\n").unwrap();
    let out = c.wait_with_output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim().len(), 64);
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(e.contains("warning") && !e.contains("hunter2"), "{e}");
}

/// A folder that holds no store, or a damaged one, is refused at the start: the server could only answer 503 (CWE-636).
/// With another use (`--packs`, `--tenants`) a folder without a store is served, with a warning.
#[test]
fn serve_refuses_a_folder_without_a_usable_store() {
    let t = tmp("serve-root");
    let token = "t".repeat(32);
    let refused = |dir: &Path, want: &str| {
        let mut srv = serve(&["serve", s(dir), "--addr", "127.0.0.1:0"], &token);
        let e = next_line(&lines_of(srv.0.stderr.take().unwrap()));
        assert!(e.contains(want), "{e}");
        assert_eq!(srv.0.wait().unwrap().code(), Some(1));
    };
    refused(&t.0, "is not a store");
    refused(&t.0.join("missing"), "there is no folder");
    let st = small_store(&t);
    std::fs::write(st.join("router.nxdbp"), b"damaged").unwrap();
    refused(&st, "does not open");
    std::fs::write(st.join("router.nxdbp"), b"").unwrap();
    refused(&st, "missing or empty");

    // Tenants or packs are a use of their own: the server's folder may be empty.
    let other = t.0.join("no-store");
    std::fs::create_dir(&other).unwrap();
    std::fs::create_dir(t.0.join("tenant")).unwrap();
    let digest: String = nxdb::serve_tenants::token_digest(&"a".repeat(32))
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let tenants = t.0.join("tenants.json");
    let list = serde_json::json!({"tenants": [
        {"name": "a", "root": t.0.join("tenant"), "tokens": [{"sha256": digest, "role": "reader"}]},
    ]});
    std::fs::write(&tenants, list.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tenants, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    for with in [&["--packs"][..], &["--tenants", s(&tenants)][..]] {
        let args = [&["serve", s(&other), "--addr", "127.0.0.1:0"], with].concat();
        let mut srv = serve(&args, &token);
        let w = next_line(&lines_of(srv.0.stderr.take().unwrap()));
        assert!(w.contains("warning") && w.contains("status 503"), "{w}");
        assert!(srv.0.try_wait().unwrap().is_none(), "the server must run");
    }
}

/// Off loopback the server does not start. Not on Windows, where a program that listens there opens a firewall window.
#[cfg(unix)]
#[test]
fn a_short_token_stops_a_server_other_machines_can_reach() {
    let t = tmp("token-lan");
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert, key) = (t.0.join("cert.pem"), t.0.join("key.pem"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    let tls = ["--tls-cert", s(&cert), "--tls-key", s(&key)];
    let st = small_store(&t);
    let args = [&["serve", s(&st), "--addr", "0.0.0.0:0"], &tls[..]].concat();
    let mut srv = serve(&args, "hunter2");
    let err = lines_of(srv.0.stderr.take().unwrap());
    // Lines about the key file's permissions may come first.
    let e = std::iter::from_fn(|| Some(next_line(&err)))
        .find(|l| l.contains("admin token"))
        .unwrap();
    assert!(e.contains("at least 16 characters") && !e.contains("hunter2"), "{e}");
    assert_eq!(srv.0.wait().unwrap().code(), Some(2));
}

#[test]
fn snapshot_serve_logs_what_it_refuses() {
    let t = tmp("snap-log");
    let (st, snap) = (small_store(&t), t.0.join("snap"));
    ok(&["snapshot", "create", s(&st), s(&snap)]);
    let (_srv, addr, log) = snapshot_serve(&snap);
    // (time, client, user, method, route, status, ...) of an access line.
    let columns = |l: &str| l.split(' ').map(str::to_string).collect::<Vec<_>>();

    // One place for connections: each exchange ends before the next begins, but the server frees the place a moment
    // later, so an answer 503 is tried again.
    let ask = |req: &[u8]| loop {
        let got = send(addr, req);
        if !got.contains(" 503 ") {
            return got;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // A port check sends nothing: no line.
    drop(TcpStream::connect(addr).unwrap());
    let cases: [(&[u8], &str, &str, &str); 4] = [
        (b"GARBAGE\r\n\r\n", "-", "-", "400"),
        (
            b"POST /v1/query HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n",
            "POST",
            "/v1/query",
            "413",
        ),
        (
            b"GET /v1/snapshot/manifest HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "GET",
            "/v1/snapshot/manifest",
            "501",
        ),
        // SECURITY regression: what follows the `?` may be a question or a token and stays out of the log (CWE-532).
        (
            b"GET /v1/query?q=my-question HTTP/1.1\r\n\r\n",
            "GET",
            "/v1/query",
            "404",
        ),
    ];
    let access = |log: &Receiver<String>| loop {
        let l = next_line(log);
        if !l.contains("refused_busy=") {
            return l;
        }
    };
    for (req, method, route, status) in cases {
        assert!(ask(req).contains(&format!(" {status} ")), "{method} {route}");
        let c = columns(&access(&log));
        assert_eq!((c[1].as_str(), c[2].as_str()), ("127.0.0.1", "-"), "{c:?}");
        assert_eq!(
            (c[3].as_str(), c[4].as_str(), c[5].as_str()),
            (method, route, status),
            "{c:?}"
        );
    }
}

/// Connections refused because the server is full are logged, and a flood of them is counted instead of listed.
#[test]
fn snapshot_serve_counts_connections_refused_as_busy() {
    let t = tmp("snap-busy");
    let (st, snap) = (small_store(&t), t.0.join("snap"));
    ok(&["snapshot", "create", s(&st), s(&snap)]);
    let (_srv, addr, log) = snapshot_serve(&snap);
    // One silent connection takes the only place; it has 10 s before the server drops it.
    let held = TcpStream::connect(addr).unwrap();
    for _ in 0..30 {
        assert!(send(addr, b"").contains(" 503 "));
    }
    let first = next_line(&log);
    assert!(first.contains(" 503 ") && first.ends_with("refused_busy=1"), "{first}");
    assert!(log.try_recv().is_err(), "the others wait for one counted line");
    drop(held);
}

/// `nxdb serve` writes the counted refusals by itself once the interval is over, without a further connection: the
/// program has no orderly end, so what waits longer would be lost with it.
#[test]
fn a_replica_that_did_not_take_every_pack_says_so() {
    let t = tmp("pull-packs");
    let (primary, copy) = (t.0.join("primary"), t.0.join("copy"));
    std::fs::create_dir_all(&primary).unwrap();
    std::fs::create_dir_all(&copy).unwrap();
    // A pack with a classical signature only: taken by default, refused where a post-quantum one is required.
    let v: Value = serde_json::from_str(include_str!("data/nxdb-pack-vectors.json")).unwrap();
    let pack = serde_json::to_vec(&v["ed25519"]).unwrap();
    nxdb::serve_packs::publish(&primary, &pack, Default::default()).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap()
        .port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let token = "t".repeat(32);
    let _srv = serve(&["serve", s(&primary), "--packs", "--addr", &addr.to_string()], &token);
    (0..200)
        .find_map(|_| {
            std::thread::sleep(Duration::from_millis(50));
            TcpStream::connect(addr).ok()
        })
        .expect("the server starts");
    let pull = |require_pq: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_nxdb"))
            .args(["replica", "pull-packs", s(&copy), "--from", &addr.to_string()])
            .env("NXDB_PULL_TOKEN", &token)
            .env("NEXUS_REQUIRE_PQ", require_pq)
            .output()
            .unwrap();
        let rep: Value = serde_json::from_slice(&out.stdout).expect("the report comes first");
        (
            out.status.code(),
            rep,
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (code, rep, e) = pull("1");
    assert_eq!((code, rep["refused"].as_u64()), (Some(1), Some(1)), "{rep} {e}");
    assert!(e.contains("1 packs of the primary were not copied"), "{e}");
    let (code, rep, e) = pull("0");
    assert_eq!((code, rep["added"].as_u64()), (Some(0), Some(1)), "{rep} {e}");
}

#[test]
fn serve_writes_the_busy_count_without_another_connection() {
    let t = tmp("serve-busy");
    let st = small_store(&t);
    // The port is chosen here, because `nxdb serve` does not print the one that the system chose.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap()
        .port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let _srv = serve(
        &["serve", s(&st), "--addr", &addr.to_string(), "--max-conns", "1"],
        &"t".repeat(32),
    );
    let held = (0..200)
        .find_map(|_| {
            std::thread::sleep(Duration::from_millis(50));
            TcpStream::connect(addr).ok()
        })
        .expect("the server starts");
    let refused = (0..8).filter(|_| send(addr, b"").contains(" 503 ")).count();
    assert_eq!(refused, 8);
    let log = st.join("audit.jsonl");
    let counted = || -> u64 {
        std::fs::read_to_string(&log)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                l.split_once("\"count\":")?
                    .1
                    .split([',', '}'])
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
            .sum()
    };
    assert_eq!(counted(), 1, "the first at once");
    let all = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(200));
        counted() == 8
    });
    assert!(all, "only {} of 8 are in the log", counted());
    drop(held);
}

/// SECURITY regression: a server goes on when nobody reads its log any more (CWE-248). Before, the first line that
/// could not be written ended the thread that accepts connections.
#[test]
fn snapshot_serve_survives_a_closed_log() {
    let t = tmp("snap-closed-log");
    let (st, snap) = (small_store(&t), t.0.join("snap"));
    ok(&["snapshot", "create", s(&st), s(&snap)]);
    let (_srv, addr, log) = snapshot_serve(&snap);
    // The reader of the log ends at the first line it cannot pass on, which closes the pipe.
    drop(log);
    assert!(send(addr, b"GARBAGE\r\n\r\n").contains(" 400 "));
    std::thread::sleep(Duration::from_millis(300));
    // The line about a refused connection is the one that the accepting thread writes itself.
    let held = TcpStream::connect(addr).unwrap();
    assert!(send(addr, b"").contains(" 503 "));
    drop(held);
    let answers = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(50));
        send(addr, b"GET /v1/snapshot/manifest HTTP/1.1\r\n\r\n").contains(" 200 ")
    });
    assert!(answers, "the server stopped");
    assert!(send(addr, b"GARBAGE\r\n\r\n").contains(" 400 "), "and it still accepts");
}
