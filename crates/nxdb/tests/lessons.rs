//! File: crates/nxdb/tests/lessons.rs
//!
//! Purpose: NXDB-55 "LRN tests mirrored on an NXDB store": catdb's lesson contracts (nexus-engine
//! crates/nexus-catdb/tests/lessons.rs, fix_ranking.rs and the family test of insights.rs) run against an NXDB store
//! with the same inputs and the same expected outcomes: failures with different values group into one lesson; a fix
//! is learned, verified, then consolidated with the raw errors cleared; the summary routes as context; a failure
//! after a fix is a regression; storage stays bounded in a failure storm; old lessons settle; secrets never reach the
//! files; write tools are off by default; fixes are ranked by their record; near shapes are hints; families merge;
//! a HistoryTest archive is learned from. Where NXDB differs on purpose it is said next to the check (fixed MCP error
//! codes instead of catdb's free text; the passage count read from the store's topic counts).
//!
//! NXDB-only checks: the raw errors really leave the disk (no sample text in any file of the store folder after
//! verify), a changed journal line is refused (fail closed), a torn last line is ignored and cut, lessons survive a
//! reopen and a fold, and another handle's writes are seen.
//!
//! Security tests: secret scrubbing checked on the raw files (CWE-532), storm caps (CWE-400 / CWE-770), bad tool /
//! signature / status labels (CWE-20), MCP write tools absent and refused without the flag (OWASP LLM06), a model
//! cannot claim `person` as fix source (CWE-639), hash chain (NIST SI-7, CWE-345).
//!
//! Dependencies: nxdb, serde_json (pinned).

use nxdb::compose::{self, ComposeCfg};
use nxdb::lessons::{LessonError, LessonLimits, Lessons, LESSONS_JOURNAL, SAMPLES_FILE};
use nxdb::mcp::Server;
use nxdb::mcp_lessons::LessonTools;
use nxdb::partition::{PartitionWriter, SegmentKind};
use nxdb::store::Store;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const DAY: i64 = 86_400;
const T0: i64 = 1_765_238_400; // 2025-12-09

/// A new tiny store (two unrelated documents) in a fresh temp folder.
fn store(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nxdb-lessons-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let mut s = String::new();
    for (i, (l3, t)) in [
        ("fruit", "red apple fruit sweet orchard"),
        ("river", "mountain river valley stream water"),
    ]
    .iter()
    .enumerate()
    {
        let leaf = format!("Base/Things/{l3}");
        s.push_str(
            &json!({"id": i, "l1": "Base", "l2": "Things", "l3": l3, "shard": format!("{leaf}/s000"), "text": t})
                .to_string(),
        );
        s.push('\n');
    }
    std::fs::write(d.join("corpus.jsonl"), s).unwrap();
    nxdb::store::build(&d.join("corpus.jsonl"), &d.join("store"), 4).unwrap();
    d.join("store")
}

/// Lessons of a store with a full store handle attached (so context sees taught lessons at once).
fn open(dir: &Path) -> Lessons {
    let mut l = Lessons::open(dir).unwrap();
    l.attach_store(Store::open(dir, 64).unwrap());
    l
}

/// Documents in the store's `lessons/...` topics (catdb's `passages(Some("lessons"))` count).
fn lesson_passages(dir: &Path) -> u64 {
    let st = Store::open(dir, 64).unwrap();
    st.index
        .leaves
        .iter()
        .zip(st.index.leaf_docs())
        .filter(|(n, _)| n.starts_with("lessons/"))
        .map(|(_, d)| *d)
        .sum()
}

/// The beginning of each lesson text in the store itself. `Lesson::summary` always shows the text for the present state,
/// so it says nothing about what a question to the store gets.
fn taught(dir: &Path) -> Vec<String> {
    let page = Store::open(dir, 64).unwrap().passages(Some("lessons"), 10, 0).unwrap();
    page.passages.into_iter().map(|p| p.preview).collect()
}

/// Every byte of every file in the store folder (recursively), as lossy text.
fn all_bytes(dir: &Path) -> String {
    let mut out = String::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.push_str(&all_bytes(&p));
        } else {
            out.push_str(&String::from_utf8_lossy(&std::fs::read(&p).unwrap()));
        }
    }
    out
}

fn context(l: &Lessons, q: &str) -> String {
    let c = compose::compose(l.store().unwrap(), q, &ComposeCfg::default()).unwrap();
    compose::render(&c)
}

// ---- catdb tests/lessons.rs -----------------------------------------------------------------------------------

#[test]
fn failure_fix_verify_clears_errors_and_regression_is_caught() {
    let dir = store("cycle");
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let a = db
        .lesson_record_failure(
            "cargo:test",
            "linker `cc` not found at /tmp/a1/build:12",
            "running cargo test",
            T0,
            &lim,
        )
        .unwrap();
    let b = db
        .lesson_record_failure(
            "cargo:test",
            "linker `gcc` not found at /tmp/zz/build:99",
            "running cargo test",
            T0 + 60,
            &lim,
        )
        .unwrap();
    assert_eq!(a.signature, b.signature);
    assert_eq!(
        (b.occurrences, b.status.as_str(), b.known_fix.as_deref()),
        (2, "open", None)
    );
    let l = db
        .lesson_lookup("cargo:test", "linker `ld` not found at /x/build:1")
        .unwrap()
        .unwrap();
    assert_eq!(l.samples, 2);

    let l = db
        .lesson_record_fix(&a.signature, "install build-essential (gcc) first", "person", T0 + 120)
        .unwrap();
    assert_eq!((l.status.as_str(), l.samples), ("learned", 2)); // evidence kept until proven
    let l = db.lesson_verify(&a.signature, T0 + 180).unwrap();
    assert_eq!((l.status.as_str(), l.samples), ("verified", 0)); // raw errors cleared once learned
    assert!(l.confidence > 0.6);
    let summary = l.summary.unwrap();
    assert!(
        summary.contains("build-essential") && summary.contains("2 time(s)"),
        "{summary}"
    );
    // NXDB: the raw error text is gone from every file of the store folder (catdb: secure_delete overwrites).
    assert!(!all_bytes(&dir).contains("/tmp/zz/build:99"));
    // The lesson routes as reference context for a question about the tool.
    assert!(context(&db, "cargo test linker not found").contains("build-essential"));

    // Same failure again after the fix: regression, trust halved, the old fix is returned.
    let r = db
        .lesson_record_failure("cargo:test", "linker `cc` not found at /q/build:1", "", T0 + DAY, &lim)
        .unwrap();
    assert!(r.regressed);
    assert_eq!(r.status, "regressed");
    assert!(r.known_fix.unwrap().contains("build-essential"));
    // B6 of 2026-12-22: a question sees that the fix failed, not the old confidence.
    let summary = db.lesson_get(&a.signature).unwrap().unwrap().summary.unwrap();
    assert!(summary.contains("status regressed"), "{summary}");
    let c = context(&db, "cargo test linker not found");
    assert!(c.contains("status regressed") && c.contains("build-essential"), "{c}");
    assert_eq!(lesson_passages(&dir), 1);
    let l = db
        .lesson_record_fix(&a.signature, "set CC=clang", "agent", T0 + DAY + 10)
        .unwrap();
    assert_eq!(l.status, "learned");
    db.lesson_verify(&a.signature, T0 + DAY + 20).unwrap();
    // One passage per lesson: the old summary was replaced, not duplicated.
    assert_eq!(lesson_passages(&dir), 1);
    assert_eq!(db.lessons_stats().samples, 0);
}

#[test]
fn storm_stays_bounded() {
    let dir = store("storm");
    let mut db = open(&dir);
    let lim = LessonLimits {
        samples_per_lesson: 4,
        max_samples: 300,
        max_lessons: 100,
        settle_after_days: 30,
    };
    for i in 0..3000i64 {
        // 150 distinct shapes (word changes), values vary on every call.
        let err = format!(
            "timeout talking to shard{} after {}ms (attempt {})",
            ["a", "b", "c"][(i % 3) as usize],
            i,
            i
        );
        let tool = format!("db.query_{}", i % 50);
        db.lesson_record_failure(&tool, &err, "", T0 + i, &lim).unwrap();
    }
    let st = db.lessons_stats();
    assert!(st.lessons <= 100, "{st:?}");
    assert!(st.samples <= 300, "{st:?}");
    // NXDB: the samples file stays bounded too (dead lines are rewritten away), and a reopen sees the same counts.
    let f = std::fs::metadata(dir.join(SAMPLES_FILE)).unwrap().len();
    assert!(f < 200_000, "{f}");
    let again = Lessons::open(&dir).unwrap().lessons_stats();
    assert_eq!((again.lessons, again.samples), (st.lessons, st.samples));
}

#[test]
fn compaction_settles_old_lessons() {
    let dir = store("compact");
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let open_l = db
        .lesson_record_failure("http.get", "connection refused", "", T0, &lim)
        .unwrap();
    let fixed = db
        .lesson_record_failure("http.get", "certificate expired", "", T0, &lim)
        .unwrap();
    db.lesson_record_fix(&fixed.signature, "renew the certificate", "agent", T0 + 10)
        .unwrap();
    let fresh = db
        .lesson_record_failure("http.get", "too many redirects", "", T0 + 40 * DAY, &lim)
        .unwrap();
    let rep = db.lessons_compact(T0 + 40 * DAY, &lim).unwrap();
    assert_eq!((rep.unresolved, rep.consolidated, rep.samples_deleted), (1, 1, 2));
    assert_eq!(db.lesson_get(&open_l.signature).unwrap().unwrap().status, "unresolved");
    assert_eq!(db.lesson_get(&fixed.signature).unwrap().unwrap().status, "learned");
    assert_eq!(db.lesson_get(&fresh.signature).unwrap().unwrap().samples, 1);
    // A second pass changes nothing.
    let again = db.lessons_compact(T0 + 40 * DAY, &lim).unwrap();
    assert_eq!((again.unresolved, again.consolidated), (0, 0));
    // An unresolved failure that comes back is open again.
    let back = db
        .lesson_record_failure("http.get", "connection refused", "", T0 + 41 * DAY, &lim)
        .unwrap();
    assert_eq!(back.status, "open");
}

#[test]
fn secrets_never_reach_the_file_and_labels_are_checked() {
    let dir = store("secrets");
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let secret = concat!("ghp_", "0123456789abcdefABCDEF0123456789abcd");
    let r = db
        .lesson_record_failure(
            "git.push",
            &format!("auth failed for https://bob:hunter2pass@git.example.org token {secret}"),
            &format!("password=hunter2pass using {secret}"),
            T0,
            &lim,
        )
        .unwrap();
    db.lesson_record_fix(&r.signature, &format!("use the new token {secret}"), "person", T0)
        .unwrap();
    db.lesson_verify(&r.signature, T0).unwrap();
    drop(db);
    // Every file of the store folder: lessons partition, journals, samples, taught partitions, edit journals.
    let hay = all_bytes(&dir);
    assert!(!hay.contains(secret) && !hay.contains("hunter2pass"), "secret stored");
    let mut db = open(&dir);
    assert_eq!(
        db.lesson_record_failure("bad tool!", "x", "", T0, &lim).unwrap_err(),
        LessonError("bad_tool")
    );
    assert_eq!(db.lesson_verify("zz", T0).unwrap_err(), LessonError("bad_signature"));
    assert_eq!(
        db.lessons_list(None, Some("weird"), 5).unwrap_err(),
        LessonError("bad_status")
    );
    assert_eq!(
        db.lesson_record_fix(&"0".repeat(32), "x", "person", T0).unwrap_err(),
        LessonError("not_found")
    );
}

fn call(srv: &Server, name: &str, args: Value) -> Value {
    srv.handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}))
        .unwrap()["result"]
        .clone()
}

fn body(r: &Value) -> Value {
    let t = r["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(t).unwrap_or(Value::String(t.into()))
}

fn server(dir: &Path, allow_write: bool) -> Server {
    let tools = LessonTools::open(dir, allow_write, 64).unwrap();
    Server::new(Default::default(), None, Vec::new(), nxdb::guards::Registry::new())
        .unwrap()
        .with_lessons(tools)
}

#[test]
fn mcp_write_tools_are_off_by_default_and_full_cycle_works_with_the_flag() {
    let dir = store("mcp");
    let off = server(&dir, false);
    let list = off
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .unwrap();
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .filter(|n| n.starts_with("lesson"))
        .collect();
    assert_eq!(
        names,
        ["lesson_lookup", "lessons_list", "lessons_context", "lessons_digest"]
    );
    let r = call(&off, "lesson_record_failure", json!({"tool": "x", "error": "boom"}));
    assert_eq!(r["isError"], true);
    assert_eq!(body(&r)["error"], "unknown_tool");
    assert_eq!(Lessons::open(&dir).unwrap().lessons_stats().lessons, 0);
    drop(off);

    let on = server(&dir, true);
    let r = call(
        &on,
        "lesson_record_failure",
        json!({"tool": "fs.read", "error": "EACCES on /etc/x", "context": "reading config"}),
    );
    let sig = body(&r)["signature"].as_str().unwrap().to_string();
    // The model cannot pick the fix source (it is always `agent`). NXDB answers with its fixed code for unknown
    // arguments (`bad_arguments`), where catdb answers "unknown argument".
    let r = call(
        &on,
        "lesson_record_fix",
        json!({"signature": sig, "fix": "read from the user config dir", "source": "person"}),
    );
    assert_eq!(body(&r)["error"], "bad_arguments");
    // 4,096 bytes at most: text in another script would be cut in half by the store, so it is refused.
    let r = call(
        &on,
        "lesson_record_fix",
        json!({"signature": sig, "fix": "\u{436}".repeat(3_990)}),
    );
    assert_eq!(body(&r)["error"], "bad_arguments");
    // So is a text that only gets too long when the store replaces the secret in it.
    let key = ["pass", "word"].concat();
    let long = format!("use {key}=x {} the end.", "b".repeat(4_096 - key.len() - 16));
    assert!(long.len() <= 4_096);
    let r = call(&on, "lesson_record_fix", json!({"signature": sig, "fix": long}));
    assert_eq!(body(&r)["error"], "bad_arguments");
    let r = call(
        &on,
        "lesson_record_fix",
        json!({"signature": sig, "fix": "read from the user config dir"}),
    );
    assert_eq!(body(&r)["fix_source"], "agent");
    let r = call(&on, "lesson_verify", json!({"signature": sig}));
    assert_eq!(
        (body(&r)["status"].clone(), body(&r)["samples"].clone()),
        (json!("verified"), json!(0))
    );
    let r = call(
        &on,
        "lesson_lookup",
        json!({"tool": "fs.read", "error": "EACCES on /var/x"}),
    );
    assert_eq!(body(&r)["known"], true);
    assert_eq!(body(&r)["lesson"]["fix"], "read from the user config dir");
    let r = call(&on, "lessons_context", json!({"prompt": "EACCES reading config"}));
    assert!(body(&r)["context"].as_str().unwrap().contains("user config dir"), "{r}");
    drop(on);
    // A read-only server opened later sees the lesson and its context too.
    let off = server(&dir, false);
    let r = call(&off, "lessons_context", json!({"prompt": "fs read EACCES"}));
    assert!(body(&r)["context"].as_str().unwrap().contains("user config dir"), "{r}");
    let r = off
        .handle(&json!({"jsonrpc": "2.0", "id": 9, "method": "nope"}))
        .unwrap();
    assert_eq!(r["error"]["code"], -32601);
    assert!(off
        .handle(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .is_none());
}

/// LRN-4: a fake HistoryTest archive: fail, fail, pass, fail -> one lesson, verified by the pass, then regressed;
/// a second import is a no-op; invalid runs and links are skipped.
#[test]
fn history_import_learns_from_failed_and_passing_runs() {
    let dir = store("history");
    let runs = dir.parent().unwrap().join("runs");
    let run = |id: &str, date: &str, verdict: &str| {
        let d = runs.join(id);
        std::fs::create_dir_all(&d).unwrap();
        let m = json!({"schema": 1, "run": {"id": id, "date_utc": date, "verdict": verdict, "area": "runtime",
            "kind": "unit", "machine": "cloud", "title": format!("runtime tests {id}"), "commit": "abcdef0123456789",
            "verdict_reason": "exit code 101"}});
        std::fs::write(d.join("manifest.json"), m.to_string()).unwrap();
        std::fs::write(
            d.join("RUN.md"),
            "# x\n\n## Failures and analysis\n\nthread panicked at foo.rs:12\n\n## Verdict: x\n",
        )
        .unwrap();
    };
    run("2026-12-01_000000Z_runtime_a", "2026-12-01T00:00:00Z", "fail");
    run("2026-12-02_000000Z_runtime_b", "2026-12-02T00:00:00Z", "fail");
    run("2026-12-03_000000Z_runtime_c", "2026-12-03T00:00:00Z", "pass");
    run("2026-12-04_000000Z_runtime_d", "2026-12-04T00:00:00Z", "fail");
    run("2026-12-05_000000Z_runtime_e", "2026-12-05T00:00:00Z", "invalid");
    #[cfg(unix)]
    std::os::unix::fs::symlink(runs.join("2026-12-01_000000Z_runtime_a"), runs.join("zz-link")).unwrap();
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let rep = db.lessons_import_history(&runs, &lim).unwrap();
    assert_eq!(
        (rep.failures_recorded, rep.verified_by_pass, rep.skipped),
        (3, 1, 1),
        "{rep:?}"
    );
    let l = db.lessons_list(Some("test:runtime"), None, 5).unwrap();
    assert_eq!(l.len(), 1);
    assert_eq!(
        (l[0].status.as_str(), l[0].occurrences, l[0].regressions),
        ("regressed", 3, 1)
    );
    assert!(l[0].fix.as_deref().unwrap().contains("2026-12-03_000000Z_runtime_c"));
    let again = db.lessons_import_history(&runs, &lim).unwrap();
    assert_eq!((again.failures_recorded, again.already_imported), (0, 5));
}

// ---- catdb tests/fix_ranking.rs ------------------------------------------------------------------------------

/// B6 of the findings of 2026-12-22: the passage of a lesson follows its state, and further failures of a lesson that
/// has already regressed do not write to the store.
#[test]
fn a_regressed_lesson_is_taught_again_once() {
    let dir = store("reteach");
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let e = "connection refused to <host>:5432";
    let sig = db.lesson_record_failure("psql", e, "", T0, &lim).unwrap().signature;
    db.lesson_record_fix(&sig, "start postgres first", "agent", T0 + 1)
        .unwrap();
    db.lesson_verify(&sig, T0 + 2).unwrap();
    let generation = |dir: &Path| Store::open(dir, 64).unwrap().generation();
    let verified = generation(&dir);
    assert!(db.lesson_record_failure("psql", e, "", T0 + 3, &lim).unwrap().regressed);
    let regressed = generation(&dir);
    assert_ne!(verified, regressed, "the passage changes once");
    for i in 0..5 {
        db.lesson_record_failure("psql", e, "", T0 + 4 + i, &lim).unwrap();
    }
    assert_eq!(
        generation(&dir),
        regressed,
        "a storm of failures writes no further passages"
    );
    // A new fix that works is counted from its own first success.
    db.lesson_record_fix(&sig, "use the unix socket path", "agent", T0 + 20)
        .unwrap();
    let l = db.lesson_verify(&sig, T0 + 21).unwrap();
    let summary = l.summary.unwrap();
    assert!(
        summary.contains("unix socket") && summary.contains("verified 1 time(s)"),
        "{summary}"
    );
    assert!(!summary.contains("regressed"), "{summary}");
    assert_eq!(lesson_passages(&dir), 1);
}

/// Review of 2026-12-22: with other fixes to show, each failure changed the summary and so the store; and the summary
/// said "the error came back" about a fix nobody had tried.
#[test]
fn an_untried_fix_is_not_called_failed_and_a_storm_stays_bounded() {
    let dir = store("reteach_more");
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let e = "connection refused to <host>:5432";
    let sig = db.lesson_record_failure("psql", e, "", T0, &lim).unwrap().signature;
    let first = "restart the vpn client";
    db.lesson_record_fix(&sig, first, "agent", T0 + 1).unwrap();
    db.lesson_verify(&sig, T0 + 2).unwrap();
    let other = "open port 5432 in the firewall";
    db.lesson_record_fix(&sig, other, "person", T0 + 3).unwrap();
    assert!(db.lesson_record_failure("psql", e, "", T0 + 4, &lim).unwrap().regressed);
    let summary = db.lesson_get(&sig).unwrap().unwrap().summary.unwrap();
    assert!(
        summary.contains(other) && summary.contains("not tried yet: an earlier fix failed"),
        "{summary}"
    );
    assert!(!summary.contains("the error came back"), "{summary}");
    let generation = |dir: &Path| Store::open(dir, 64).unwrap().generation();
    let regressed = generation(&dir);
    for i in 0..40 {
        db.lesson_record_failure("psql", e, "", T0 + 5 + i, &lim).unwrap();
    }
    // One forget and one teach when the other fix failed too, then nothing more.
    assert!(generation(&dir) <= regressed + 2, "{}", generation(&dir));
    let summary = db.lesson_get(&sig).unwrap().unwrap().summary.unwrap();
    assert!(summary.contains("the error came back"), "{summary}");
    assert_eq!(lesson_passages(&dir), 1);
    let text = taught(&dir);
    assert!(text.len() == 1 && text[0].contains("the error came back"), "{text:?}");
}

/// Review of 2026-12-22: a lessons partition that cannot be edited made the whole call fail, so the failure was not
/// counted and the fix kept its trust.
#[test]
fn a_failure_is_counted_when_the_store_cannot_be_edited() {
    let dir = store("reteach_damaged");
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let e = "connection refused to <host>:5432";
    let sig = db.lesson_record_failure("psql", e, "", T0, &lim).unwrap().signature;
    db.lesson_record_fix(&sig, "start postgres first", "agent", T0 + 1)
        .unwrap();
    db.lesson_verify(&sig, T0 + 2).unwrap();
    let before = taught(&dir);
    assert!(before.len() == 1 && before[0].contains("Status verified"), "{before:?}");
    // The newest partition holds the taught summary: one changed byte in it.
    let newest = std::fs::read_dir(dir.join("parts"))
        .unwrap()
        .map(|f| f.unwrap().path())
        .max()
        .unwrap();
    let good = std::fs::read(&newest).unwrap();
    let mut bad = good.clone();
    let at = bad.windows(7).position(|w| w == b"Lesson ").unwrap();
    bad[at] ^= 1;
    std::fs::write(&newest, &bad).unwrap();
    drop(db);
    let mut db = open(&dir);
    let out = db.lesson_record_failure("psql", e, "", T0 + 3, &lim).unwrap();
    assert!(out.regressed && out.occurrences == 2, "{out:?}");
    assert!(out.summary_not_updated.is_some(), "{out:?}");
    // The lesson itself never shows the old text beside its new status.
    let l = db.lesson_get(&sig).unwrap().unwrap();
    assert_eq!(l.status, "regressed");
    assert!(l.summary.unwrap().contains("status regressed"));
    // With the file back, the store still has the old text until the next failure corrects it.
    std::fs::write(&newest, &good).unwrap();
    drop(db);
    assert_eq!(taught(&dir), before);
    let mut db = open(&dir);
    let out = db.lesson_record_failure("psql", e, "", T0 + 4, &lim).unwrap();
    assert!(out.summary_not_updated.is_none(), "{out:?}");
    let text = taught(&dir);
    assert!(text.len() == 1 && text[0].contains("status regressed"), "{text:?}");
    assert_eq!(lesson_passages(&dir), 1);
}

/// Review of 2026-12-22: a lesson forgot its old summary by its number alone. When a person had forgotten that summary
/// and compacted the store, the number belonged to the next document they taught, and the next failure removed it.
#[test]
fn a_stale_passage_number_never_removes_another_document() {
    let dir = store("reteach_stale");
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let e = "connection refused to <host>:5432";
    let sig = db.lesson_record_failure("psql", e, "", T0, &lim).unwrap().signature;
    db.lesson_record_fix(&sig, "start postgres first", "agent", T0 + 1)
        .unwrap();
    db.lesson_verify(&sig, T0 + 2).unwrap();
    drop(db);
    // The summary is the newest document, so its number is free after the compact.
    let mut st = Store::open(&dir, 64).unwrap();
    let old = (0..100).rev().find(|id| st.forget(*id).is_ok()).unwrap();
    drop(st);
    nxdb::store::compact(&dir, false).unwrap();
    let mut st = Store::open(&dir, 64).unwrap();
    let mine = st
        .teach("Base/Things/fruit", "the blue plum is a person's own note", None)
        .unwrap();
    assert_eq!(mine.id, old, "the test needs the same number");
    drop(st);
    let has_mine = |dir: &Path| all_bytes(dir).contains("blue plum");
    assert!(has_mine(&dir) && lesson_passages(&dir) == 0);
    let mut db = open(&dir);
    assert!(db.lesson_record_failure("psql", e, "", T0 + 3, &lim).unwrap().regressed);
    assert!(has_mine(&dir), "the person's document is gone");
    assert_eq!(lesson_passages(&dir), 1);
    // The same holds for a success and for deleting the lesson.
    db.lesson_verify(&sig, T0 + 4).unwrap();
    db.lesson_delete(&sig).unwrap();
    assert!(has_mine(&dir));
    assert_eq!(lesson_passages(&dir), 0);
}

/// Review of 2026-12-22: a fix recorded between two failures sets the lesson to `learned`, and then the taught summary
/// was never corrected again.
#[test]
fn a_fix_recorded_after_a_regression_does_not_hide_the_failures() {
    let dir = store("reteach_learned");
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let e = "connection refused to <host>:5432";
    let sig = db.lesson_record_failure("psql", e, "", T0, &lim).unwrap().signature;
    db.lesson_record_fix(&sig, "start postgres first", "agent", T0 + 1)
        .unwrap();
    db.lesson_verify(&sig, T0 + 2).unwrap();
    db.lesson_record_failure("psql", e, "", T0 + 3, &lim).unwrap();
    let l = db
        .lesson_record_fix(&sig, "raise the timeout", "agent", T0 + 4)
        .unwrap();
    assert_eq!(
        (l.status.as_str(), l.fix.as_deref()),
        ("learned", Some("raise the timeout"))
    );
    let generation = |dir: &Path| Store::open(dir, 64).unwrap().generation();
    let before = generation(&dir);
    for i in 0..30 {
        db.lesson_record_failure("psql", e, "", T0 + 5 + i, &lim).unwrap();
    }
    let summary = db.lesson_get(&sig).unwrap().unwrap().summary.unwrap();
    assert!(
        summary.contains("the error came back") && !summary.contains("not tried yet"),
        "{summary}"
    );
    let text = taught(&dir);
    assert!(text.len() == 1 && text[0].contains("the error came back"), "{text:?}");
    assert!(generation(&dir) <= before + 4, "{} {before}", generation(&dir));
    assert_eq!(lesson_passages(&dir), 1);
}

/// Review of 2026-12-22: in a full memory, a summary that could not be forgotten stopped every new failure.
#[test]
fn a_full_memory_records_new_failures_when_the_store_cannot_be_edited() {
    let dir = store("evict_damaged");
    let mut db = open(&dir);
    let lim = LessonLimits {
        max_lessons: 2,
        ..LessonLimits::default()
    };
    let e = "connection refused to <host>:5432";
    let sig = db.lesson_record_failure("psql", e, "", T0, &lim).unwrap().signature;
    db.lesson_record_fix(&sig, "start postgres first", "agent", T0 + 1)
        .unwrap();
    db.lesson_verify(&sig, T0 + 2).unwrap();
    let newest = std::fs::read_dir(dir.join("parts"))
        .unwrap()
        .map(|f| f.unwrap().path())
        .max()
        .unwrap();
    let mut bad = std::fs::read(&newest).unwrap();
    let at = bad.windows(7).position(|w| w == b"Lesson ").unwrap();
    bad[at] ^= 1;
    std::fs::write(&newest, &bad).unwrap();
    drop(db);
    let mut db = open(&dir);
    // Each new error takes the place of the one before it; the lesson with the summary stays.
    for (i, tool) in ["curl", "tar", "make"].iter().enumerate() {
        let out = db
            .lesson_record_failure(tool, "no such file", "", T0 + 3 + i as i64, &lim)
            .unwrap();
        assert_eq!(out.occurrences, 1);
        assert!(db.lesson_get(&out.signature).unwrap().is_some());
    }
    assert!(db.lesson_get(&sig).unwrap().is_some());
    assert_eq!(db.lessons_stats().lessons, 2);
}

#[test]
fn failed_fix_loses_to_a_new_candidate_and_success_keeps_it() {
    let dir = store("rank");
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let e = "connection refused to <host>:5432";
    let sig = db.lesson_record_failure("psql", e, "", T0, &lim).unwrap().signature;
    db.lesson_record_fix(&sig, "start postgres first", "agent", T0 + 1)
        .unwrap();
    db.lesson_verify(&sig, T0 + 2).unwrap(); // A: 1 success
    let again = db.lesson_record_failure("psql", e, "", T0 + 3, &lim).unwrap();
    assert!(again.regressed);
    // B (0/0, score 0.5) ties A (1/1 -> 0.5); the newer one is shown.
    let l = db
        .lesson_record_fix(&sig, "use the unix socket path", "agent", T0 + 4)
        .unwrap();
    assert_eq!(l.fix.as_deref(), Some("use the unix socket path"));
    assert_eq!(l.status, "learned");
    // B fails too (0/1 = 0.33 < A 0.5): A is shown again.
    db.lesson_record_failure("psql", e, "", T0 + 5, &lim).unwrap();
    let l = db.lesson_get(&sig).unwrap().unwrap();
    assert_eq!(l.fix.as_deref(), Some("start postgres first"));
    let fixes = db.lesson_fixes(&sig).unwrap();
    assert_eq!(fixes.len(), 2);
    assert_eq!(fixes[0].fix, "start postgres first");
    assert_eq!((fixes[0].successes, fixes[0].failures), (1, 1));
    assert_eq!((fixes[1].successes, fixes[1].failures), (0, 1));
    assert!(fixes[0].score > fixes[1].score);
    db.lesson_verify(&sig, T0 + 6).unwrap();
    let fixes = db.lesson_fixes(&sig).unwrap();
    assert_eq!((fixes[0].successes, fixes[0].failures), (2, 1));
}

#[test]
fn alternative_fix_on_a_verified_lesson_does_not_unverify_it() {
    let dir = store("alt");
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let f = db
        .lesson_record_failure("cargo:build", "linker cc not found", "", T0, &lim)
        .unwrap();
    db.lesson_record_fix(&f.signature, "install build-essential", "agent", T0 + 1)
        .unwrap();
    db.lesson_verify(&f.signature, T0 + 2).unwrap();
    let l = db
        .lesson_record_fix(&f.signature, "install clang", "agent", T0 + 3)
        .unwrap();
    assert_eq!(l.fix.as_deref(), Some("install build-essential"));
    assert_eq!(l.status, "verified");
    assert_eq!(db.lesson_fixes(&f.signature).unwrap().len(), 2);
}

#[test]
fn candidates_are_bounded_and_the_newest_is_kept() {
    // SECURITY: an agent proposing endless fixes cannot grow one lesson without bound (CWE-400).
    let dir = store("cap");
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let f = db
        .lesson_record_failure("npm:ci", "ERESOLVE unable to resolve", "", T0, &lim)
        .unwrap();
    for i in 0..30 {
        db.lesson_record_fix(&f.signature, &format!("idea number {i}"), "agent", T0 + 1 + i)
            .unwrap();
    }
    let fixes = db.lesson_fixes(&f.signature).unwrap();
    assert!(fixes.len() <= 8, "{}", fixes.len());
    assert!(fixes.iter().any(|c| c.fix == "idea number 29"));
    db.lesson_delete(&f.signature).unwrap();
    assert!(db.lesson_fixes(&f.signature).unwrap().is_empty());
}

#[test]
fn similar_lessons_are_hints_for_new_shapes() {
    let dir = store("similar");
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let known = db
        .lesson_record_failure("pip:install", "no matching distribution found for torch", "", T0, &lim)
        .unwrap();
    db.lesson_record_fix(&known.signature, "use python 3.12", "person", T0 + 1)
        .unwrap();
    db.lesson_record_failure(
        "pip:install",
        "permission denied writing site-packages",
        "",
        T0 + 2,
        &lim,
    )
    .unwrap();
    db.lesson_record_failure("npm:ci", "no matching distribution found for torch", "", T0 + 3, &lim)
        .unwrap();
    let sim = db
        .lessons_similar("pip:install", "no matching distribution found for numpy", 5)
        .unwrap();
    assert_eq!(sim.len(), 1, "{sim:?}");
    assert_eq!(sim[0].lesson.signature, known.signature);
    assert_eq!(sim[0].how, "one_slot");
    assert!(db
        .lessons_similar("pip:install", "no matching distribution found for torch", 5)
        .unwrap()
        .is_empty());
    assert!(db
        .lessons_similar("pip:install", "disk quota exceeded", 5)
        .unwrap()
        .is_empty());
}

#[test]
fn mcp_lookup_returns_ranked_fixes_or_similar_hints() {
    let dir = store("mcpfix");
    {
        let mut db = open(&dir);
        let lim = LessonLimits::default();
        let f = db
            .lesson_record_failure("pip:install", "no matching distribution found for torch", "", T0, &lim)
            .unwrap();
        db.lesson_record_fix(&f.signature, "use python 3.12", "person", T0 + 1)
            .unwrap();
        db.lesson_record_fix(&f.signature, "use the cpu wheel index", "agent", T0 + 2)
            .unwrap();
    }
    let look = |srv: &Server, err: &str| {
        body(&call(
            srv,
            "lesson_lookup",
            json!({"tool": "pip:install", "error": err}),
        ))
    };
    let off = server(&dir, false); // read-only, hints off
    let hit = look(&off, "no matching distribution found for torch");
    assert_eq!(hit["known"], true);
    assert_eq!(hit["fixes"].as_array().unwrap().len(), 2);
    let miss = look(&off, "no matching distribution found for numpy");
    assert_eq!(miss["known"], false);
    assert!(miss.get("similar").is_none(), "{miss}");
    let mut tools = LessonTools::open(&dir, false, 64).unwrap();
    tools.similar_hints = true;
    let on = Server::new(Default::default(), None, Vec::new(), nxdb::guards::Registry::new())
        .unwrap()
        .with_lessons(tools);
    let miss = look(&on, "no matching distribution found for numpy");
    assert_eq!(miss["known"], false);
    assert_eq!(miss["similar"][0]["how"], "one_slot");
    assert_eq!(miss["similar"][0]["lesson"]["fix"], "use the cpu wheel index");
}

// ---- catdb tests/insights.rs (LRN-6) -------------------------------------------------------------------------

#[test]
fn families_merge_shapes_with_one_fix_and_aliases_keep_counting() {
    let dir = store("family");
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let a = db
        .lesson_record_failure("pip:install", "no matching distribution for torch==2.5.1", "", T0, &lim)
        .unwrap();
    db.lesson_record_failure(
        "pip:install",
        "no matching distribution for torch==2.6.0",
        "",
        T0 + 1,
        &lim,
    )
    .unwrap();
    let b = db
        .lesson_record_failure("pip:install", "could not build wheels: exit 1", "", T0 + 2, &lim)
        .unwrap();
    assert_ne!(a.signature, b.signature);
    for s in [&a.signature, &b.signature] {
        db.lesson_record_fix(s, "use python 3.12 (3.14 has no wheels yet)", "person", T0 + 3)
            .unwrap();
        db.lesson_verify(s, T0 + 4).unwrap();
    }
    let rep = db.lessons_merge_families(T0 + 5).unwrap();
    assert_eq!((rep.families, rep.lessons_merged), (1, 1));
    let all = db.lessons_list(Some("pip:install"), None, 10).unwrap();
    assert_eq!(all.len(), 1);
    let head = &all[0];
    assert_eq!(head.occurrences, 3);
    assert!(
        head.summary.as_deref().unwrap().contains("Also covers"),
        "{:?}",
        head.summary
    );
    assert_eq!(lesson_passages(&dir), 1);
    let l = db
        .lesson_lookup("pip:install", "could not build wheels: exit 7")
        .unwrap()
        .unwrap();
    assert_eq!(l.signature, head.signature);
    let r = db
        .lesson_record_failure("pip:install", "could not build wheels: exit 9", "", T0 + 6, &lim)
        .unwrap();
    assert_eq!(
        (r.signature.as_str(), r.regressed, r.occurrences),
        (head.signature.as_str(), true, 4)
    );
    assert_eq!(db.lessons_merge_families(T0 + 7).unwrap().families, 0);
    let d = db.lessons_digest(T0, 5);
    assert_eq!((d.lessons_active, d.failures_in_active, d.open), (1, 4, 1));
    assert_eq!(d.regressed.len(), 1);
    // The aliases survive a reopen.
    let db2 = Lessons::open(&dir).unwrap();
    assert_eq!(
        db2.lesson_lookup("pip:install", "could not build wheels: exit 3")
            .unwrap()
            .unwrap()
            .signature,
        head.signature
    );
}

// ---- NXDB-only: integrity, reopen, fold, two handles -------------------------------------------------------

#[test]
fn journal_is_chained_reopens_folds_and_sees_other_writers() {
    let dir = store("chain");
    let lim = LessonLimits::default();
    let mut a = Lessons::open(&dir).unwrap();
    let f = a
        .lesson_record_failure("make", "no rule to make target 'foo'", "", T0, &lim)
        .unwrap();
    a.lesson_record_fix(&f.signature, "run configure first", "person", T0 + 1)
        .unwrap();
    // A second handle sees the first one's writes and writes on top of them.
    let mut b = Lessons::open(&dir).unwrap();
    assert_eq!(b.lesson_get(&f.signature).unwrap().unwrap().status, "learned");
    b.lesson_record_failure("make", "no rule to make target 'bar'", "", T0 + 2, &lim)
        .unwrap();
    a.lesson_verify(&f.signature, T0 + 3).unwrap(); // `a` re-reads before writing
    assert_eq!(a.lesson_get(&f.signature).unwrap().unwrap().occurrences, 2);
    // Fold into the lessons partition, then reopen: same state.
    a.fold_now().unwrap();
    assert!(dir.join("lessons.nxdbp").is_file());
    let c = Lessons::open(&dir).unwrap();
    assert_eq!(c.lesson_get(&f.signature).unwrap(), a.lesson_get(&f.signature).unwrap());
    // Writes after the fold land in the new journal.
    a.lesson_record_failure("make", "missing separator", "", T0 + 4, &lim)
        .unwrap();
    assert_eq!(Lessons::open(&dir).unwrap().lessons_stats().lessons, 2);

    // A torn last line (crash during an append) is ignored and cut by the next writer.
    let jp = dir.join(LESSONS_JOURNAL);
    let mut j = std::fs::read(&jp).unwrap();
    let good = j.len();
    j.extend_from_slice(b"99 abc {\"half");
    std::fs::write(&jp, &j).unwrap();
    let mut d = Lessons::open(&dir).unwrap();
    assert_eq!(d.lessons_stats().lessons, 2);
    d.lesson_record_failure("make", "missing separator", "", T0 + 5, &lim)
        .unwrap();
    assert!(std::fs::read(&jp).unwrap()[good..].starts_with(b"3 ") || std::fs::read(&jp).unwrap().len() > good);
    assert_eq!(
        Lessons::open(&dir)
            .unwrap()
            .lesson_lookup("make", "missing separator")
            .unwrap()
            .unwrap()
            .occurrences,
        2
    );

    // SECURITY: a changed committed line is refused (fail closed), not guessed (NIST SI-7, CWE-345).
    let mut j = std::fs::read(&jp).unwrap();
    let text = String::from_utf8(j.clone()).unwrap();
    let pos = text.find("\"occ\":1").unwrap();
    j[pos + 6] = b'7';
    std::fs::write(&jp, &j).unwrap();
    assert_eq!(Lessons::open(&dir).err(), Some(LessonError("damaged")));
}

#[test]
fn a_folder_without_a_store_is_refused() {
    let d = std::env::temp_dir().join(format!("nxdb-lessons-nostore-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    assert_eq!(Lessons::open(&d).err(), Some(LessonError("not_a_store")));
}

/// PC run 2026-12-20 (NXDB-PC-18 finding b): a store left with one topic cannot be opened for edits, and lessons
/// that teach into it must say why instead of a bare `store`.
#[test]
fn a_one_topic_store_names_the_cause() {
    let d = std::env::temp_dir().join(format!("nxdb-lessons-{}-onetopic", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let doc = json!({"id": 0, "l1": "Base", "l2": "Things", "l3": "fruit", "shard": "Base/Things/fruit/s000",
        "text": "red apple fruit sweet orchard"});
    std::fs::write(d.join("corpus.jsonl"), format!("{doc}\n")).unwrap();
    // Since 2026-12-22 such a store is not built any more ...
    let dir = d.join("store");
    let refused = nxdb::store::build(&d.join("corpus.jsonl"), &dir, 4).unwrap_err();
    assert!(refused.contains("at least two topics") && !dir.exists(), "{refused}");
    // ... but one built earlier may still be there: its router by hand, in the older form.
    std::fs::create_dir_all(dir.join("parts")).unwrap();
    let topics = nxdb::router::scan_corpus(&d.join("corpus.jsonl"), |_, _, _| {})
        .unwrap()
        .encode();
    let mut w = PartitionWriter::create(&dir.join("router.nxdbp"), 1 << 20, 64 * 1024).unwrap();
    w.set_attr("store_format", nxdb::store::STORE_FORMAT);
    w.set_attr("sketch_bits", "4");
    w.set_attr("partitions", "0");
    let len = topics.len() as u64;
    w.add_segment(
        "router/topics",
        SegmentKind::Meta,
        Default::default(),
        &mut &topics[..],
        len,
    )
    .unwrap();
    w.finish().unwrap();
    let opened = nxdb::store::EditStore::open(&dir).err().unwrap_or_default();
    assert!(opened.contains("at least two topics"), "{opened}");
    let mut db = Lessons::open(&dir).unwrap();
    let lim = LessonLimits::default();
    let a = db
        .lesson_record_failure("cargo:test", "linker `cc` not found", "running cargo test", T0, &lim)
        .unwrap();
    db.lesson_record_fix(&a.signature, "install build-essential", "person", T0 + 60)
        .unwrap();
    let r = db.lesson_verify(&a.signature, T0 + 120);
    assert_eq!(r.err(), Some(LessonError("store_needs_two_topics")));
}

/// C16 of 2026-12-22: a missing argument is a usage error (exit 2, with the help of the command), as in every other
/// command; it was exit 1 with one word before.
#[test]
fn a_missing_argument_of_a_lessons_command_is_a_usage_error() {
    let dir = store("usage");
    let dir = dir.to_str().unwrap();
    let run = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_nxdb"))
            .arg("lessons")
            .args(args)
            .output()
            .unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stderr).to_string())
    };
    for (args, missing) in [
        (&["lookup", dir][..], "<tool>"),
        (&["lookup", dir, "psql"], "<error>"),
        (&["record-fix", dir], "<signature>"),
        (&["import-history", dir], "<runs-dir>"),
    ] {
        let (code, err) = run(args);
        assert_eq!(code, Some(2), "{args:?} {err}");
        assert!(err.contains(missing) && err.contains("nxdb lessons"), "{args:?} {err}");
    }
    // A fix that is too long is refused whole: half a fix would be shown as the known one.
    let mut db = Lessons::open(Path::new(dir)).unwrap();
    let sig = db
        .lesson_record_failure(
            "psql",
            "connection refused",
            "nightly job",
            T0,
            &LessonLimits::default(),
        )
        .unwrap()
        .signature;
    drop(db);
    let (code, err) = run(&["record-fix", dir, &sig, &"start the server. ".repeat(300)]);
    assert_eq!((code, err.contains("text_too_long")), (Some(1), true), "{err}");
    let (code, err) = run(&["record-fix", dir, &sig, "start the server"]);
    assert_eq!(code, Some(0), "{err}");
    // A wrong value stays a failure of the command itself.
    let (code, err) = run(&["verify", dir, "no-signature"]);
    assert_eq!((code, err.trim().contains("bad_signature")), (Some(1), true), "{err}");
}

/// A merge must not delete the samples that show how a fix failed before the next one is proven.
#[test]
fn a_merge_keeps_the_evidence_of_a_lesson_that_is_not_verified() {
    let dir = store("merge-evidence");
    let mut db = open(&dir);
    let lim = LessonLimits::default();
    let errs = ["linker not found", "could not build wheels"];
    for err in errs {
        let f = db.lesson_record_failure("pip:install", err, "", T0, &lim).unwrap();
        db.lesson_record_fix(&f.signature, "use python 3.12", "person", T0 + 1)
            .unwrap();
        db.lesson_verify(&f.signature, T0 + 2).unwrap();
    }
    for err in errs {
        let f = db.lesson_record_failure("pip:install", err, "", T0 + 9, &lim).unwrap();
        db.lesson_record_fix(&f.signature, "use python 3.12", "person", T0 + 10)
            .unwrap();
    }
    assert_eq!(db.lessons_merge_families(T0 + 11).unwrap().families, 1);
    let l = db.lessons_list(Some("pip:install"), None, 10).unwrap().remove(0);
    assert_eq!((l.status.as_str(), l.samples), ("learned", 2));
    // What it teaches covers both now.
    assert_eq!(lesson_passages(&dir), 1);
    assert!(l.summary.as_deref().unwrap().contains("Also covers"), "{:?}", l.summary);
}
