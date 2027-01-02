//! File: crates/nxdb/tests/body_skills.rs
//!
//! Purpose: NXDB-58.5 (plan section 2.16): every nexus-embodb EMB-5 skill test (crates/nexus-embodb/tests/
//! skills.rs) mirrored on the NXDB body with the same app, inputs and expected answers: only proven routes
//! compile, parameters for typed text, a full run, divergence stops the run and replans, wrong start refused,
//! reliability counts, export / import with the digest check, typed text never stored, the MCP tools. Plus the NXDB
//! parts: skills and their counts live in the hash-chained journal (reopen, fold, verify, history at a moment), a
//! read-only body refuses runs, and forgetting a skill ends its runs. NXDB-70: a run that was cut goes on.
//!
//! Security tests: CWE-359 (typed argument absent from every file of the body folder), CWE-20 (unknown / oversized
//! arguments, bad names), CWE-345 (tampered export refused; unknown fields refused), OWASP LLM06 (skill write tools
//! hidden without --allow-write; an action that cannot be undone is not handed out again after a cut).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use nxdb::body::Body;
use nxdb::body_atlas::{Action, UiNode};
use nxdb::body_records::{RecSet, RecordsView};
use nxdb::body_skills::{canonical, NextStep, RunStatus, MAX_RUNS};
use serde_json::json;
use sha2::{Digest, Sha256};

/// A body in its own temp folder, removed when dropped.
struct TmpBody(PathBuf);

impl Drop for TmpBody {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn new_body(tag: &str) -> (TmpBody, Body) {
    let d = std::env::temp_dir().join(format!("nxdb-skills-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let b = Body::create(&d).unwrap();
    (TmpBody(d), b)
}

fn screen(title: &str, buttons: &[&str]) -> UiNode {
    UiNode {
        role: "window".into(),
        name: Some(title.into()),
        children: buttons
            .iter()
            .map(|b| UiNode {
                role: "button".into(),
                name: Some((*b).into()),
                children: vec![],
                focusable: None,
            })
            .collect(),
        focusable: None,
    }
}

fn act(kind: &str, target: &str) -> Action {
    Action {
        kind: kind.into(),
        target: target.into(),
    }
}

/// home -click File-> menu -click Save As-> dialog -type name-> typed -key enter-> saved (embodb's test app).
fn app(b: &mut Body, times: usize) -> Vec<String> {
    let ids: Vec<String> = [
        ("Home", vec!["File"]),
        ("Home", vec!["File", "Save As"]),
        ("Save As", vec!["Name"]),
        ("Save As", vec!["Name", "Save"]),
        ("Saved", vec![]),
    ]
    .iter()
    .map(|(t, bt)| b.observe_tree("ed", &screen(t, bt)).unwrap().id)
    .collect();
    let acts = [
        act("click", "button:File"),
        act("click", "button:Save As"),
        act("type", "edit:Name"),
        act("key", "enter"),
    ];
    for _ in 0..times {
        for (k, ac) in acts.iter().enumerate() {
            b.record(&ids[k], ac, &ids[k + 1], true).unwrap();
        }
    }
    b.label(&ids[0], "home").unwrap();
    b.label(&ids[4], "saved").unwrap();
    ids
}

#[test]
fn compile_only_proven_routes() {
    let (_t, mut b) = new_body("compile");
    let ids = app(&mut b, 2);
    assert_eq!(
        b.skill_compile("save-as", &ids[0], &ids[4], 3).unwrap_err(),
        "not_proven"
    );
    let k = b.skill_compile("save-as", &ids[0], &ids[4], 2).unwrap();
    assert_eq!(k.steps.len(), 4);
    assert_eq!(k.params, vec!["text_1"]);
    assert_eq!(
        b.skill_compile("save-as", &ids[0], &ids[4], 2).unwrap_err(),
        "skill_exists"
    );
    assert_eq!(
        b.skill_compile("bad name!", &ids[0], &ids[4], 2).unwrap_err(),
        "bad_name"
    );
    assert_eq!(b.skill_compile("back", &ids[4], &ids[0], 1).unwrap_err(), "no_route");
    assert_eq!(
        b.skill_compile("here", &ids[0], &ids[0], 1).unwrap_err(),
        "already_there"
    );
    assert_eq!(b.skill_compile("x", &ids[0], &ids[4], 0).unwrap_err(), "bad_min");
    let sug = b.skill_suggest("ed", 2).unwrap();
    assert_eq!(sug, vec![("home".to_string(), "saved".to_string(), 4)]);
    // A refused compile leaves no record: 5 states + 8 edges + 2 labels + 1 skill.
    assert_eq!(b.status().unwrap().seq, 16);
}

/// Every byte of every file in a folder (recursively), for the privacy checks.
fn all_bytes(d: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(d).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(all_bytes(&p));
        } else {
            out.extend(std::fs::read(&p).unwrap());
        }
    }
    out
}

#[test]
fn full_run_and_privacy() {
    let (t, mut b) = new_body("run");
    let ids = app(&mut b, 3);
    b.skill_compile("save-as", &ids[0], &ids[4], 3).unwrap();
    assert_eq!(
        b.skill_begin("save-as", &ids[1], BTreeMap::new()).unwrap_err(),
        "wrong_start"
    );
    assert_eq!(
        b.skill_begin("save-as", &ids[0], BTreeMap::new()).unwrap_err(),
        "missing_argument"
    );
    let bad = BTreeMap::from([("other".to_string(), "x".to_string())]);
    assert_eq!(b.skill_begin("save-as", &ids[0], bad).unwrap_err(), "bad_argument");
    let big = BTreeMap::from([("text_1".to_string(), "x".repeat(4097))]);
    assert_eq!(b.skill_begin("save-as", &ids[0], big).unwrap_err(), "bad_argument");
    let args = BTreeMap::from([("text_1".to_string(), "quarterly-secret-report.docx".to_string())]);
    let mut step = b.skill_begin("save-as", &ids[0], args).unwrap();
    let mut done = false;
    for k in 0..4 {
        assert_eq!(step.index, k);
        if step.action.kind == "type" {
            assert_eq!(step.text.as_deref(), Some("quarterly-secret-report.docx"));
        }
        let expect = step.expect.clone();
        match b.skill_observe(&step.run, &expect).unwrap() {
            RunStatus::Next(n) => step = n,
            RunStatus::Done { skill, .. } => {
                assert_eq!(skill, "save-as");
                done = true;
            }
            d => panic!("unexpected {d:?}"),
        }
    }
    assert!(done);
    let k = b.skills().unwrap().get("save-as").unwrap();
    assert_eq!((k.ok, k.fail), (1, 0));
    // Debug output of the body never shows a run's typed text either (CWE-532).
    let args = BTreeMap::from([("text_1".to_string(), "second-secret.txt".to_string())]);
    b.skill_begin("save-as", &ids[0], args).unwrap();
    assert!(!format!("{b:?}").contains("second-secret"));
    b.fold().unwrap();
    drop(b);
    let raw = all_bytes(&t.0);
    for secret in ["quarterly-secret-report", "second-secret"] {
        assert!(
            !raw.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "typed text must never be stored: {secret}"
        );
    }
}

#[test]
fn divergence_stops_and_replans() {
    let (_t, mut b) = new_body("diverge");
    let ids = app(&mut b, 3);
    // An alternative known way from a popup to the dialog.
    let popup = b.observe_tree("ed", &screen("Popup", &["OK"])).unwrap().id;
    b.record(&popup, &act("click", "button:OK"), &ids[2], true).unwrap();
    b.skill_compile("save-as", &ids[0], &ids[4], 3).unwrap();
    let args = BTreeMap::from([("text_1".to_string(), "a.txt".to_string())]);
    let s0 = b.skill_begin("save-as", &ids[0], args).unwrap();
    let s1 = match b.skill_observe(&s0.run, &ids[1]).unwrap() {
        RunStatus::Next(n) => n,
        x => panic!("{x:?}"),
    };
    // A popup appears instead of the dialog.
    match b.skill_observe(&s1.run, &popup).unwrap() {
        RunStatus::Diverged {
            expected,
            observed,
            replan,
            ..
        } => {
            assert_eq!(expected, ids[2]);
            assert_eq!(observed, popup);
            let r = replan.expect("atlas knows a way from the popup");
            assert_eq!(r.steps[0].action, act("click", "button:OK"));
            assert_eq!(r.steps.len(), 3);
        }
        x => panic!("{x:?}"),
    }
    assert_eq!(
        b.skill_observe(&s1.run, &ids[2]).unwrap_err(),
        "unknown_run",
        "a diverged run is over"
    );
    let k = b.skills().unwrap().get("save-as").unwrap();
    assert_eq!((k.ok, k.fail), (0, 1));
    assert!(k.reliability < 0.5);
    // Abort counts a failure; unknown runs are refused.
    let args = BTreeMap::from([("text_1".to_string(), "b.txt".to_string())]);
    let r = b.skill_begin("save-as", &ids[0], args).unwrap().run;
    b.skill_abort(&r).unwrap();
    assert_eq!(b.skill_abort(&r).unwrap_err(), "unknown_run");
    assert_eq!(b.skills().unwrap().get("save-as").unwrap().fail, 2);
}

#[test]
fn export_import_digest() {
    let (_t, mut b) = new_body("export");
    let ids = app(&mut b, 3);
    b.skill_compile("save-as", &ids[0], &ids[4], 3).unwrap();
    let ex = b.skills().unwrap().export("save-as").unwrap();
    // Another body that has seen the same screens.
    let (_t2, mut other) = new_body("import");
    app(&mut other, 1);
    // Tampered: a step's target changed.
    let mut bad = ex.clone();
    bad["skill"]["steps"][0]["action"]["target"] = json!("button:Delete everything");
    assert_eq!(other.skill_import(&bad, false).unwrap_err(), "digest_mismatch");
    // Unknown fields refused.
    let mut extra = ex.clone();
    extra["skill"]["evil"] = json!(1);
    assert_eq!(other.skill_import(&extra, false).unwrap_err(), "bad_export");
    // A body whose atlas has never seen these screens refuses it.
    let (_t3, mut empty) = new_body("empty");
    assert_eq!(empty.skill_import(&ex, false).unwrap_err(), "unknown_state");
    assert_eq!(other.skill_import(&ex, false).unwrap(), "save-as");
    let k = other.skills().unwrap().get("save-as").unwrap();
    assert_eq!((k.ok, k.fail, k.steps.len()), (0, 0, 4));
    assert!(!other.skills().unwrap().is_peer("save-as"));
    // The export is the same whoever exports it (same digest), and peer imports are marked.
    assert_eq!(other.skills().unwrap().export("save-as").unwrap(), ex);
    let (_t4, mut peer) = new_body("peer");
    app(&mut peer, 1);
    peer.skill_import(&ex, true).unwrap();
    assert!(peer.skills().unwrap().is_peer("save-as"));
    assert_eq!(peer.skill_import(&ex, true).unwrap_err(), "skill_exists");
}

#[test]
fn skills_live_in_the_journal() {
    let (t, mut b) = new_body("journal");
    let ids = app(&mut b, 3);
    b.skill_compile("save-as", &ids[0], &ids[4], 3).unwrap();
    let before_runs = b.status().unwrap().last_t;
    std::thread::sleep(std::time::Duration::from_millis(5));
    let args = BTreeMap::from([("text_1".to_string(), "a".to_string())]);
    let r = b.skill_begin("save-as", &ids[0], args).unwrap().run;
    b.skill_abort(&r).unwrap();
    b.fold().unwrap();
    let args = BTreeMap::from([("text_1".to_string(), "a".to_string())]);
    let mut st = b.skill_begin("save-as", &ids[0], args).unwrap();
    for id in &ids[1..=4] {
        if let RunStatus::Next(n) = b.skill_observe(&st.run, id).unwrap() {
            st = n;
        }
    }
    drop(b);
    // Reopen (checkpoint + tail) and verify the whole chain.
    let v = Body::verify(&t.0).unwrap();
    assert!(v.checkpoint_matches);
    let r = Body::open(&t.0).unwrap();
    let k = r.skills().unwrap().get("save-as").unwrap();
    assert_eq!((k.ok, k.fail), (1, 1));
    assert_eq!(r.status().unwrap().skills, 1);
    // Time travel: before any run the skill had no counts.
    let h = Body::history_at(&t.0, before_runs).unwrap();
    let k = h.skills().unwrap().get("save-as").unwrap();
    assert_eq!((k.ok, k.fail), (0, 0));
    // A read-only body refuses runs (their outcome must be journaled).
    let mut ro = Body::open(&t.0).unwrap();
    let args = BTreeMap::from([("text_1".to_string(), "a".to_string())]);
    assert_eq!(ro.skill_begin("save-as", &ids[0], args).unwrap_err(), "read_only");
    drop(ro);
    // Forget ends the skill's open runs.
    let mut w = Body::open_rw(&t.0).unwrap();
    let args = BTreeMap::from([("text_1".to_string(), "a".to_string())]);
    let run = w.skill_begin("save-as", &ids[0], args).unwrap().run;
    w.skill_forget("save-as").unwrap();
    assert_eq!(w.skill_observe(&run, &ids[1]).unwrap_err(), "unknown_run");
    assert_eq!(w.skill_forget("save-as").unwrap_err(), "unknown_skill");
    assert!(w.skills().unwrap().is_empty());
    let ops: BTreeSet<String> = Body::records(&t.0, 0, u64::MAX, 100_000)
        .unwrap()
        .iter()
        .map(|r| serde_json::to_value(&r.op).unwrap()["k"].as_str().unwrap().to_string())
        .collect();
    for k in ["skill_add", "skill_count", "skill_forget"] {
        assert!(ops.contains(k), "{k}");
    }
}

#[test]
fn mcp_skill_tools() {
    use nxdb::guards::Registry;
    use nxdb::mcp::Server;
    use nxdb::mcp_body::BodyTools;
    let (t, mut b) = new_body("mcp");
    let ids = app(&mut b, 3);
    drop(b);
    let server = |allow: bool| {
        Server::new(BTreeMap::new(), None, Vec::new(), Registry::new())
            .unwrap()
            .with_body(BodyTools::open(Some(&t.0), None, None, allow).unwrap())
    };
    let ro = server(false);
    let names: Vec<String> = ro
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .unwrap()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().into())
        .collect();
    assert!(names.contains(&"skill_list".into()) && !names.contains(&"skill_compile".into()));
    drop(ro);
    let s = server(true);
    let call = |n: &str, a: serde_json::Value| s.call(n, a.as_object().unwrap()).unwrap();
    assert_eq!(
        call("skill_suggest", json!({"app": "ed", "min_successes": 3}))["candidates"][0]["to_label"],
        json!("saved")
    );
    call(
        "skill_compile",
        json!({"name": "save-as", "from": ids[0], "goal": ids[4]}),
    );
    assert_eq!(
        s.call(
            "skill_compile",
            json!({"name": "bad name!", "from": ids[0], "goal": ids[4]})
                .as_object()
                .unwrap()
        ),
        Err(nxdb::mcp::McpError("bad_arguments"))
    );
    let mut st = call(
        "skill_begin",
        json!({"name": "save-as", "current": ids[0], "args": {"text_1": "x.txt"}}),
    );
    assert_eq!(st["text"], json!(null));
    let run = st["run"].as_str().unwrap().to_string();
    for id in &ids[1..=4] {
        st = call("skill_observe", json!({"run": run, "observed": id}));
    }
    assert_eq!(st["status"], json!("done"));
    let list = call("skill_list", json!({}));
    assert_eq!(list["skills"][0]["ok"], json!(1));
    assert!(list.get("unfinished").is_none());
    // NXDB-70: a restarted server lists the run that was open and goes on with it.
    let args = json!({"text_1": "y.txt"});
    let run = call(
        "skill_begin",
        json!({"name": "save-as", "current": ids[0], "args": args}),
    )["run"]
        .clone();
    drop(s);
    let s = server(true);
    let call = |n: &str, a: serde_json::Value| s.call(n, a.as_object().unwrap()).unwrap();
    let left = &call("skill_list", json!({"app": "ed"}))["unfinished"];
    assert_eq!((&left[0]["run"], &left[0]["skill"]), (&run, &json!("save-as")));
    assert!(call("skill_list", json!({"intent": "print"}))
        .get("unfinished")
        .is_none());
    let st = call("skill_resume", json!({"run": run, "observed": ids[1], "args": args}));
    assert_eq!((&st["status"], &st["index"]), (&json!("next"), &json!(1)));
    call("skill_abort", json!({"run": run}));
    assert_eq!(
        s.call(
            "skill_begin",
            json!({"name": "save-as", "current": ids[0], "args": {"text_1": 5}})
                .as_object()
                .unwrap()
        ),
        Err(nxdb::mcp::McpError("bad_argument"))
    );
}

/// `nxdb body skill ...`: compile, export, forget, import --peer, list; a tampered export and an oversized file are
/// refused (CWE-345, CWE-400); exit codes 0 / 1 / 2 as documented.
#[test]
fn cli_skill_commands() {
    use std::process::Command;
    let (d, mut b) = new_body("cli");
    let ids = app(&mut b, 3);
    drop(b);
    let dir = d.0.to_str().unwrap();
    let nxdb = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_nxdb")).args(args).output().unwrap();
    let ok = |args: &[&str]| -> serde_json::Value {
        let o = nxdb(args);
        assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let k = ok(&[
        "body", "skill", "compile", dir, "save_as", "--from", &ids[0], "--goal", &ids[4],
    ]);
    assert_eq!(k["params"], json!(["text_1"]));
    let export = ok(&["body", "skill", "export", dir, "save_as"]);
    let f = d.0.with_extension("export.json");
    std::fs::write(&f, serde_json::to_vec(&export).unwrap()).unwrap();
    let fs = f.to_str().unwrap();
    // Already there: refused with the faculty code, exit 1.
    let o = nxdb(&["body", "skill", "import", dir, fs]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("skill_exists"));
    assert_eq!(
        ok(&["body", "skill", "forget", dir, "save_as"])["forgotten"],
        json!("save_as")
    );
    ok(&["body", "skill", "import", dir, fs, "--peer"]);
    let list = ok(&["body", "skill", "list", dir, "--app", "ed"]);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(ok(&["body", "skill", "export", dir, "save_as"]), export);
    // A changed step fails its digest.
    let mut bad = export.clone();
    bad["skill"]["steps"][0]["action"]["target"] = json!("button:Delete");
    std::fs::write(&f, serde_json::to_vec(&bad).unwrap()).unwrap();
    ok(&["body", "skill", "forget", dir, "save_as"]);
    let o = nxdb(&["body", "skill", "import", dir, fs]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("digest_mismatch"));
    // Over 1 MiB: refused before reading (usage error, exit 2).
    std::fs::write(&f, vec![b' '; (1 << 20) + 1]).unwrap();
    assert_eq!(nxdb(&["body", "skill", "import", dir, fs]).status.code(), Some(2));
    let _ = std::fs::remove_file(&f);
    assert_eq!(ok(&["body", "skill", "list", dir]), json!([]));
    assert!(ok(&["body", "verify", dir])["checkpoint_matches"].as_bool().unwrap());
}

fn text(v: &str) -> BTreeMap<String, String> {
    BTreeMap::from([("text_1".to_string(), v.to_string())])
}

/// What `skill_begin`, `skill_observe` or `skill_resume` handed out.
fn next(s: RunStatus) -> NextStep {
    match s {
        RunStatus::Next(n) => n,
        x => panic!("{x:?}"),
    }
}

/// NXDB-70: the body is closed in the middle of a run (as after a restart) and opened again.
#[test]
fn nxdb70_a_cut_run_goes_on_where_it_was() {
    let (t, mut b) = new_body("cut");
    let ids = app(&mut b, 3);
    b.skill_compile("save-as", &ids[0], &ids[4], 3).unwrap();
    let reopen = |b: Body| {
        drop(b);
        Body::open_rw(&t.0).unwrap()
    };
    let run = b.skill_begin("save-as", &ids[0], text("first-secret.txt")).unwrap().run;
    next(b.skill_observe(&run, &ids[1]).unwrap());
    next(b.skill_observe(&run, &ids[2]).unwrap());
    // Cut before the text was typed.
    let mut b = reopen(b);
    assert_eq!(b.skill_observe(&run, &ids[3]).unwrap_err(), "unknown_run");
    let left = b.skill_unfinished().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!((&left[0].run, left[0].skill.as_str()), (&run, "save-as"));
    assert_eq!((left[0].index, left[0].of), (2, 4));
    assert_eq!(b.skill_resume("0", &ids[2], text("x")).unwrap_err(), "unknown_run");
    // The text was never kept, so it must be given again.
    assert_eq!(
        b.skill_resume(&run, &ids[2], BTreeMap::new()).unwrap_err(),
        "missing_argument"
    );
    let n = next(b.skill_resume(&run, &ids[2], text("second-secret.txt")).unwrap());
    assert_eq!((n.index, n.of, n.maybe_done), (2, 4, false));
    assert_eq!(n.text.as_deref(), Some("second-secret.txt"));
    // Cut again, this time after the text was typed: the screen tells, and no text is needed any more.
    let mut b = reopen(b);
    let n = next(b.skill_resume(&run, &ids[3], BTreeMap::new()).unwrap());
    assert_eq!((n.index, n.action.kind.as_str()), (3, "key"));
    // Cut after the last action: the run is done.
    let mut b = reopen(b);
    let done = b.skill_resume(&run, &ids[4], BTreeMap::new()).unwrap();
    assert!(matches!(done, RunStatus::Done { skill, .. } if skill == "save-as"));
    assert_eq!(b.skill_unfinished().unwrap(), []);
    assert_eq!(
        b.skill_resume(&run, &ids[4], BTreeMap::new()).unwrap_err(),
        "unknown_run"
    );
    let k = b.skills().unwrap().get("save-as").unwrap();
    assert_eq!((k.ok, k.fail), (1, 0), "one run, counted once");
    b.fold().unwrap();
    drop(b);
    let raw = all_bytes(&t.0);
    assert!(
        !raw.windows(6).any(|w| w == b"secret"),
        "typed text must never be stored"
    );
}

/// NXDB-70: another screen, an abandoned run, a skill that is gone or not the same, and a reader.
#[test]
fn nxdb70_a_cut_run_ends_when_it_cannot_go_on() {
    let (t, mut b) = new_body("cut-ends");
    let ids = app(&mut b, 3);
    let export = |b: &mut Body| {
        b.skill_compile("save-as", &ids[0], &ids[4], 3).unwrap();
        b.skills().unwrap().export("save-as").unwrap()
    };
    let first = export(&mut b);
    let mut runs = Vec::new();
    for _ in 0..3 {
        runs.push(b.skill_begin("save-as", &ids[0], text("a.txt")).unwrap().run);
    }
    drop(b);
    // Only a writer can go on; a reader sees the runs.
    let mut ro = Body::open(&t.0).unwrap();
    assert_eq!(ro.skill_unfinished().unwrap().len(), 3);
    assert_eq!(
        ro.skill_resume(&runs[0], &ids[0], text("a.txt")).unwrap_err(),
        "read_only"
    );
    drop(ro);
    let mut b = Body::open_rw(&t.0).unwrap();
    // Another screen: diverged, with a way from there, and counted. No text is asked for first.
    match b.skill_resume(&runs[0], &ids[2], BTreeMap::new()).unwrap() {
        RunStatus::Diverged { expected, replan, .. } => {
            assert_eq!(expected, ids[1]);
            assert_eq!(replan.unwrap().steps.len(), 2);
        }
        x => panic!("{x:?}"),
    }
    // A cut run can be abandoned without being resumed first.
    b.skill_abort(&runs[1]).unwrap();
    assert_eq!(b.skill_abort(&runs[1]).unwrap_err(), "unknown_run");
    assert_eq!(b.skills().unwrap().get("save-as").unwrap().fail, 2);
    assert_eq!(b.skill_unfinished().unwrap().len(), 1);
    // Forgetting the skill ends its runs, also when a skill of the same name comes back.
    b.skill_forget("save-as").unwrap();
    assert_eq!(export(&mut b), first);
    assert_eq!(
        b.skill_resume(&runs[2], &ids[0], text("a.txt")).unwrap_err(),
        "unknown_run"
    );
    // SECURITY: a position that names other content of the skill is not used (CWE-345).
    let run = b.skill_begin("save-as", &ids[0], text("a.txt")).unwrap().run;
    let mut at = b.stores().unwrap().get("skill_run", &run).unwrap();
    at["digest"] = json!("0".repeat(64));
    b.stores_write(vec![RecSet::put("skill_run", &run, at)]).unwrap();
    assert_eq!(
        b.skill_resume(&run, &ids[0], text("a.txt")).unwrap_err(),
        "skill_changed"
    );
}

/// NXDB-70, OWASP LLM06: the run is cut at "Send". Nobody knows whether it was pressed, so it is not handed out again.
#[test]
fn nxdb70_an_action_that_cannot_be_undone_is_not_handed_out_again() {
    let (t, mut b) = new_body("cut-send");
    let ids: Vec<String> = ["Draft", "Ready", "Sent", "Inbox"]
        .iter()
        .map(|n| b.observe_tree("mail", &screen(n, &["Send"])).unwrap().id)
        .collect();
    let acts = [
        act("click", "button:Check"),
        act("click", "button:Send"),
        act("click", "button:Close"),
    ];
    for _ in 0..3 {
        for (k, a) in acts.iter().enumerate() {
            b.record(&ids[k], a, &ids[k + 1], true).unwrap();
        }
    }
    b.skill_compile("send", &ids[0], &ids[3], 3).unwrap();
    let run = b.skill_begin("send", &ids[0], BTreeMap::new()).unwrap().run;
    // Without a cut the step is handed out as always (the executor asks the person).
    assert_eq!(next(b.skill_observe(&run, &ids[1]).unwrap()).action, acts[1]);
    drop(b);
    let mut b = Body::open_rw(&t.0).unwrap();
    for _ in 0..2 {
        match b.skill_resume(&run, &ids[1], BTreeMap::new()).unwrap() {
            RunStatus::AskPerson(n) => assert_eq!((n.index, n.action), (1, acts[1].clone())),
            x => panic!("{x:?}"),
        }
        assert_eq!(b.skill_observe(&run, &ids[2]).unwrap_err(), "unknown_run", "not open");
    }
    // The person has pressed it (or it had been pressed): the run goes on after it.
    let n = next(b.skill_resume(&run, &ids[2], BTreeMap::new()).unwrap());
    assert_eq!((n.index, &n.action), (2, &acts[2]));
    let done = b.skill_observe(&run, &ids[3]).unwrap();
    assert!(matches!(done, RunStatus::Done { .. }));
    let answer = serde_json::to_value(RunStatus::AskPerson(n)).unwrap();
    assert_eq!(answer["status"], json!("ask_person"));
}

/// NXDB-70, OWASP LLM06: the step that cannot be undone leaves the screen as it is (text typed into "Send to"). The screen
/// never tells, so the person says that it is done; the run goes on after it, and only once.
#[test]
fn nxdb70_the_person_ends_a_step_that_the_screen_does_not_show() {
    let (t, mut b) = new_body("cut-field");
    let ids: Vec<String> = ["Inbox", "Transfer", "Sent"]
        .iter()
        .map(|n| b.observe_tree("bank", &screen(n, &["Go"])).unwrap().id)
        .collect();
    let (new, to) = (act("click", "button:New"), act("type", "edit:Send to"));
    let (note, send) = (act("type", "edit:Note"), act("click", "button:Send"));
    for _ in 0..3 {
        b.record(&ids[0], &new, &ids[1], true).unwrap();
        b.record(&ids[1], &to, &ids[1], true).unwrap();
        b.record(&ids[1], &note, &ids[1], true).unwrap();
        b.record(&ids[1], &send, &ids[2], true).unwrap();
    }
    let typing = nxdb::body_skills::Typing::Include;
    b.skill_compile_with("pay", &ids[0], &ids[2], 3, None, typing).unwrap();
    let texts = || BTreeMap::from([("text_1", "ann"), ("text_2", "rent")].map(|(k, v)| (k.to_string(), v.to_string())));
    let run = b.skill_begin("pay", &ids[0], texts()).unwrap().run;
    assert_eq!(b.skill_step_done(&run, 0).unwrap_err(), "screen_shows_it");
    assert_eq!(next(b.skill_observe(&run, &ids[1]).unwrap()).action, to);
    drop(b);
    let mut b = Body::open_rw(&t.0).unwrap();
    let asked = |b: &mut Body, index: usize| match b.skill_resume(&run, &ids[1], texts()).unwrap() {
        RunStatus::AskPerson(n) => assert_eq!((n.index, n.text), (index, None)),
        x => panic!("{x:?}"),
    };
    asked(&mut b, 1);
    asked(&mut b, 1);
    drop(b);

    // On the command line: the runs with their steps, then the person's word. Given twice, it changes nothing more.
    let nxdb = |args: &[&str]| {
        let bin = env!("CARGO_BIN_EXE_nxdb");
        let all = [&["body", "skill", args[0], t.0.to_str().unwrap()], &args[1..]].concat();
        let o = std::process::Command::new(bin).args(all).output().unwrap();
        let out = serde_json::from_slice(&o.stdout).unwrap_or(serde_json::Value::Null);
        (o.status.code(), out, String::from_utf8(o.stderr).unwrap())
    };
    let (_, runs, _) = nxdb(&["runs"]);
    assert_eq!((&runs[0]["run"], &runs[0]["index"]), (&json!(run), &json!(1)));
    assert_eq!(
        (&runs[0]["action"], &runs[0]["screen_stays"]),
        (&json!(to), &json!(true))
    );
    assert_eq!(nxdb(&["step-done", &run, "one"]).0, Some(2));
    assert_eq!(nxdb(&["step-done", &run]).0, Some(2));
    let (code, said, _) = nxdb(&["step-done", &run, "1"]);
    assert_eq!((code, &said["next"]), (Some(0), &json!(2)));
    let (code, _, err) = nxdb(&["step-done", &run, "1"]);
    assert!(code == Some(1) && err.contains("run_moved"), "{err}");
    assert_eq!(nxdb(&["step-done", &run, "2"]).0, Some(1), "not handed out yet");

    // The next step was not handed out yet, so it is handed out as always, not as one that may have been done.
    let mut b = Body::open_rw(&t.0).unwrap();
    let n = next(b.skill_resume(&run, &ids[1], texts()).unwrap());
    assert_eq!((n.index, n.text.as_deref(), n.maybe_done), (2, Some("rent"), false));
    assert!(next(b.skill_resume(&run, &ids[1], texts()).unwrap()).maybe_done);
    assert_eq!(next(b.skill_observe(&run, &ids[1]).unwrap()).action, send);
    let done = b.skill_observe(&run, &ids[2]).unwrap();
    assert!(matches!(done, RunStatus::Done { .. }));
    assert_eq!(b.skill_step_done(&run, 3).unwrap_err(), "unknown_run");
    assert_eq!(b.skills().unwrap().get("pay").unwrap().ok, 1);
    drop(b);
    assert!(Body::verify(&t.0).unwrap().checkpoint_matches);
}

/// NXDB-70: a step of an imported skill that leaves the screen as it is.
#[test]
fn nxdb70_a_step_that_does_not_change_the_screen_may_have_been_done() {
    let (t, mut b) = new_body("cut-same");
    let ids = app(&mut b, 3);
    b.skill_compile("save-as", &ids[0], &ids[4], 3).unwrap();
    let mut skill = b.skills().unwrap().export("save-as").unwrap()["skill"].take();
    skill["name"] = json!("again");
    let mut same = skill["steps"][2].clone();
    same["expect_to"] = same["expect_from"].clone();
    skill["steps"].as_array_mut().unwrap().insert(2, same);
    let hash = Sha256::digest(canonical(&skill));
    let sha256: String = hash.iter().map(|x| format!("{x:02x}")).collect();
    b.skill_import(&json!({"skill": skill, "sha256": sha256}), false)
        .unwrap();
    let run = b.skill_begin("again", &ids[0], text("a.txt")).unwrap().run;
    next(b.skill_observe(&run, &ids[1]).unwrap());
    let first = next(b.skill_observe(&run, &ids[2]).unwrap());
    assert!(!first.maybe_done && serde_json::to_value(&first).unwrap().get("maybe_done").is_none());
    drop(b);
    let mut b = Body::open_rw(&t.0).unwrap();
    let n = next(b.skill_resume(&run, &ids[2], text("a.txt")).unwrap());
    assert!(n.maybe_done && n.index == 2);
    assert_eq!(serde_json::to_value(&n).unwrap()["maybe_done"], json!(true));
}

/// Point 56: text typed into fields and a ticked box do not change the screen, so a route does not hold them. The
/// compile asks about the text, puts it in or leaves it out as told, and names what the skill does not do.
#[test]
fn typing_that_does_not_change_the_screen_is_never_left_out_without_a_word() {
    use nxdb::body_skills::Typing;
    let (t, mut b) = new_body("typing");
    let ids: Vec<String> = ["Inbox", "Compose", "Sent"]
        .iter()
        .map(|n| b.observe_tree("mail", &screen(n, &["Go"])).unwrap().id)
        .collect();
    let (to, subject) = (act("type", "edit:To"), act("type", "edit:Subject"));
    let (tick, send) = (act("click", "checkbox:Copy to me"), act("click", "button:Send"));
    for _ in 0..3 {
        b.record(&ids[0], &act("click", "button:New"), &ids[1], true).unwrap();
        // In the order of the form, which is not the order of the alphabet.
        for a in [&to, &subject, &tick] {
            b.record(&ids[1], a, &ids[1], true).unwrap();
        }
        b.record(&ids[1], &send, &ids[2], true).unwrap();
        // On the last screen: after the skill, so it is no question, but it is named.
        b.record(&ids[2], &act("type", "edit:Search"), &ids[2], true).unwrap();
    }
    let (from, goal) = (ids[0].clone(), ids[2].clone());
    let seq = b.status().unwrap().seq;
    assert_eq!(b.skill_compile("mail", &from, &goal, 3).unwrap_err(), "typing_left_out");
    assert_eq!(b.status().unwrap().seq, seq, "nothing was written");

    let c = b
        .skill_compile_with("mail", &from, &goal, 3, None, Typing::Include)
        .unwrap();
    let steps: Vec<&str> = c.skill.steps.iter().map(|s| s.action.target.as_str()).collect();
    assert_eq!(steps, ["button:New", "edit:To", "edit:Subject", "button:Send"]);
    assert_eq!(c.skill.params, ["text_1", "text_2"]);
    let out = serde_json::to_value(&c).unwrap();
    assert_eq!(out["name"], json!("mail"));
    let search = act("type", "edit:Search");
    let left = json!([{"state": ids[2], "action": search}, {"state": ids[1], "action": tick}]);
    assert_eq!(out["left_out"], left);
    // The run asks for both texts and types them before it presses "Send".
    let only_one = BTreeMap::from([("text_1".to_string(), "ann".to_string())]);
    assert_eq!(b.skill_begin("mail", &from, only_one).unwrap_err(), "missing_argument");
    let both = [("text_1", "ann"), ("text_2", "Lunch")].map(|(k, v)| (k.to_string(), v.to_string()));
    let run = b.skill_begin("mail", &from, BTreeMap::from(both)).unwrap().run;
    let typed: Vec<Option<String>> = (0..3)
        .map(|_| next(b.skill_observe(&run, &ids[1]).unwrap()).text)
        .collect();
    assert_eq!(typed, [Some("ann".to_string()), Some("Lunch".to_string()), None]);

    // Left out on request: said, not silent.
    let c = b
        .skill_compile_with("bare", &from, &goal, 3, None, Typing::Skip)
        .unwrap();
    assert_eq!(c.skill.steps.len(), 2);
    let named: Vec<&Action> = c.left_out.iter().map(|l| &l.action).collect();
    assert_eq!(named, [&to, &subject, &search, &tick]);

    // Text that was typed less often than asked for is no proof either.
    b.record(&ids[1], &act("type", "edit:Bcc"), &ids[1], true).unwrap();
    let more = b.skill_compile_with("more", &from, &goal, 3, None, Typing::Include);
    assert_eq!(more.unwrap_err(), "not_proven");
    // The skills are ordinary ones: exported, forgotten, imported, and the journal still proves itself.
    let export = b.skills().unwrap().export("mail").unwrap();
    b.skill_forget("mail").unwrap();
    b.skill_import(&export, false).unwrap();
    drop(b);
    assert!(Body::verify(&t.0).unwrap().checkpoint_matches);

    // The program says it in words, and takes the answer.
    let nxdb = |more: &[&str]| {
        let base = [
            "body",
            "skill",
            "compile",
            t.0.to_str().unwrap(),
            "cli",
            "--from",
            &from,
            "--goal",
            &goal,
        ];
        let bin = env!("CARGO_BIN_EXE_nxdb");
        let o = std::process::Command::new(bin).args(base).args(more).output().unwrap();
        (
            o.status.code(),
            String::from_utf8(o.stdout).unwrap(),
            String::from_utf8(o.stderr).unwrap(),
        )
    };
    let (code, _, err) = nxdb(&[]);
    assert_eq!(code, Some(1));
    assert!(
        err.contains("Nothing was compiled") && err.contains("--typing include"),
        "{err}"
    );
    assert_eq!(nxdb(&["--typing", "maybe"]).0, Some(2));
    let (code, out, err) = nxdb(&["--typing", "skip"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("left_out") && out.contains("edit:Bcc"), "{out}");
}

/// Text that opens a list of suggestions, from which a step leads back, does not lie on the route either: it is asked for
/// and named. A field that is the route's own step on one screen is not counted a second time.
#[test]
fn typing_that_opens_another_screen_for_a_moment_is_named_too() {
    use nxdb::body_skills::Typing;
    let (t, mut b) = new_body("typing-list");
    let ids: Vec<String> = ["Inbox", "Compose", "Suggestions", "Sent"]
        .iter()
        .map(|n| b.observe_tree("mail", &screen(n, &["Go"])).unwrap().id)
        .collect();
    let (to, pick) = (act("type", "edit:To"), act("click", "button:Ann"));
    let (new, send) = (act("click", "button:New"), act("click", "button:Send"));
    for _ in 0..3 {
        b.record(&ids[0], &new, &ids[1], true).unwrap();
        b.record(&ids[1], &to, &ids[2], true).unwrap();
        b.record(&ids[2], &pick, &ids[1], true).unwrap();
        b.record(&ids[1], &send, &ids[3], true).unwrap();
    }
    let mut make = |name: &str, goal: &str, typing| b.skill_compile_with(name, &ids[0], goal, 3, None, typing);
    assert_eq!(make("mail", &ids[3], Typing::Ask).unwrap_err(), "typing_left_out");
    for (name, typing) in [("all", Typing::Include), ("bare", Typing::Skip)] {
        let c = make(name, &ids[3], typing).unwrap();
        assert_eq!(c.skill.steps.len(), 2);
        let left = serde_json::to_value(&c).unwrap()["left_out"].take();
        assert_eq!(left, json!([{"state": ids[1], "action": to, "to": ids[2]}]));
    }
    // Up to the list, the typing is the route's own step: nothing is left out, and it is typed once.
    let c = make("list", &ids[2], Typing::Ask).unwrap();
    assert_eq!((c.skill.params.len(), c.left_out.len()), (1, 0));
    // The same when the field stayed on the screen at another time (nothing to suggest).
    for _ in 0..3 {
        b.record(&ids[1], &to, &ids[1], true).unwrap();
    }
    let c = b.skill_compile_with("list2", &ids[0], &ids[2], 3, None, Typing::Include);
    assert_eq!(c.unwrap().skill.params.len(), 1);
    // To the end, it is now a step that a skill can hold, and it is not named a second time.
    let c = b
        .skill_compile_with("mail2", &ids[0], &ids[3], 3, None, Typing::Include)
        .unwrap();
    assert_eq!((c.skill.params.len(), c.left_out.len()), (1, 0));
    drop(b);
    let args = ["--from", &ids[0], "--goal", &ids[3], "--typing", "skip"];
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(["body", "skill", "compile", t.0.to_str().unwrap(), "cli"])
        .args(args)
        .output()
        .unwrap();
    let err = String::from_utf8(o.stderr).unwrap();
    assert!(
        o.status.success() && err.contains("does not type into \"edit:To\""),
        "{err}"
    );
}

/// NXDB-70 (CWE-400): positions nobody comes back to give way, oldest first; open runs stay.
#[test]
fn nxdb70_kept_positions_are_bounded() {
    let (t, mut b) = new_body("cut-many");
    let ids = app(&mut b, 3);
    b.skill_compile("save-as", &ids[0], &ids[4], 3).unwrap();
    let begin = |b: &mut Body| b.skill_begin("save-as", &ids[0], text("a.txt")).map(|n| n.run);
    let old: Vec<String> = (0..MAX_RUNS).map(|_| begin(&mut b).unwrap()).collect();
    assert_eq!(begin(&mut b).unwrap_err(), "too_many_runs");
    drop(b);
    let mut b = Body::open_rw(&t.0).unwrap();
    let new: Vec<String> = (0..3).map(|_| begin(&mut b).unwrap()).collect();
    let left = b.skill_unfinished().unwrap();
    assert_eq!(left.len(), MAX_RUNS);
    let held = |r: &String| left.iter().any(|u| u.run == *r);
    assert!(new.iter().all(held));
    assert_eq!(old.iter().filter(|r| held(r)).count(), MAX_RUNS - 3);
    b.skill_forget("save-as").unwrap();
    assert_eq!(b.stores().unwrap().count("skill_run"), 0);
}

/// ENW-34: a renamed control is resolved by closest name in the run only; the stored skill is unchanged.
#[test]
fn enw34_resolve_renamed_control_in_run_only() {
    use nxdb::body_resolve::Resolution;
    let (_t, mut b) = new_body("resolve");
    let ids = app(&mut b, 3);
    b.skill_compile("save-as", &ids[0], &ids[4], 3).unwrap();
    let args = BTreeMap::from([("text_1".to_string(), "a.txt".to_string())]);
    let step = b.skill_begin("save-as", &ids[0], args).unwrap();
    assert_eq!(step.action.target, "button:File");
    let vis = vec!["button:File...".to_string(), "button:Help".to_string()];
    let (res, next) = b.skill_resolve(&step.run, &vis).unwrap();
    assert!(matches!(res, Resolution::Matched { ref target, .. } if target == "button:File..."));
    let next = next.unwrap();
    assert_eq!((next.index, next.action.target.as_str()), (0, "button:File..."));
    // The run continues with the same expected screen.
    assert!(matches!(
        b.skill_observe(&step.run, &ids[1]).unwrap(),
        RunStatus::Next(_)
    ));
    // The journaled skill keeps its recorded target.
    let k = b.skills().unwrap().get("save-as").unwrap();
    assert_eq!(k.steps[0].action.target, "button:File");
    assert_eq!(
        b.skill_resolve("0".repeat(32).as_str(), &vis).unwrap_err(),
        "unknown_run"
    );
}

/// ENW-34 vectors: the 217 ENW-23 renamed-control items. Pins how many a pick takes and that none is wrong.
#[test]
fn enw34_resolve_vectors() {
    use nxdb::body_resolve::{resolve, Resolution};
    let v: serde_json::Value = serde_json::from_str(include_str!("data/enw34-resolve-vectors.json")).unwrap();
    let (mut taken, mut wrong, mut stopped) = (0u64, 0u64, 0u64);
    for it in v["items"].as_array().unwrap() {
        let vis: Vec<String> = it["visible"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        match resolve("click", it["missing"].as_str().unwrap(), &vis).unwrap() {
            Resolution::Matched { target, .. } => {
                taken += 1;
                wrong += u64::from(target != it["answer"].as_str().unwrap());
            }
            Resolution::Stop { .. } => stopped += 1,
            Resolution::AskModel { .. } => {}
        }
    }
    eprintln!("ENW34 taken {taken} wrong {wrong} stopped {stopped}");
    assert_eq!(
        (taken, wrong),
        (v["taken"].as_u64().unwrap(), v["wrong"].as_u64().unwrap())
    );
}

/// NXDB-71: harder executor items (moved control, split step, missing control, missing skill).
#[test]
fn nxdb71_hard_executor_vectors() {
    use nxdb::body_resolve::{resolve, Resolution};
    let v: serde_json::Value = serde_json::from_str(include_str!("data/nxdb71-hard-executor-vectors.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 7);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let kind = c["kind"].as_str().unwrap();
        let missing = c["missing"].as_str().unwrap();
        let vis: Vec<String> = c["visible"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        let got = resolve(kind, missing, &vis).unwrap();
        match c["expected_resolution"].as_str().unwrap() {
            "matched" => match got {
                Resolution::Matched { ref target, .. } => {
                    assert_eq!(target, c["expected_target"].as_str().unwrap(), "{id}");
                }
                other => panic!("{id}: expected matched, got {other:?}"),
            },
            "ask_model" => match got {
                Resolution::AskModel { ref reason, .. } => {
                    assert_eq!(reason, c["expected_reason"].as_str().unwrap(), "{id}");
                }
                other => panic!("{id}: expected ask_model, got {other:?}"),
            },
            "stop" => match got {
                Resolution::Stop { ref reason } => {
                    assert_eq!(reason, c["expected_reason"].as_str().unwrap(), "{id}");
                }
                other => panic!("{id}: expected stop, got {other:?}"),
            },
            other => panic!("unexpected expected_resolution {other} in {id}"),
        }
    }
    // Missing skill fails closed at begin time cleanly.
    let (_t, mut b) = new_body("nxdb71-missing-skill");
    let ids = app(&mut b, 1);
    assert_eq!(
        b.skill_begin("missing-skill", &ids[0], BTreeMap::new()).unwrap_err(),
        "unknown_skill"
    );
}

/// Point 67: the way back from the text can have more than one step (pick from a list, then confirm). Then the compile does
/// not stop, because a search that opened its results looks the same, but it names the text and the command warns.
#[test]
fn typing_that_comes_back_after_more_steps_is_named() {
    let (t, mut b) = new_body("typing-far");
    let ids: Vec<String> = ["Form", "List", "Picked", "Saved", "Found", "Hint"]
        .iter()
        .map(|n| b.observe_tree("crm", &screen(n, &["Go"])).unwrap().id)
        .collect();
    let (customer, search) = (act("type", "edit:Customer"), act("type", "edit:Search"));
    for _ in 0..3 {
        b.record(&ids[0], &customer, &ids[1], true).unwrap();
        b.record(&ids[1], &act("click", "row:Ann"), &ids[2], true).unwrap();
        b.record(&ids[2], &act("click", "button:OK"), &ids[0], true).unwrap();
        b.record(&ids[0], &act("click", "button:Save"), &ids[3], true).unwrap();
        // Text that nothing led back from is another way, not a part of this one.
        b.record(&ids[0], &search, &ids[4], true).unwrap();
    }
    // A way back that did not work is none.
    b.record(&ids[4], &act("click", "button:Back"), &ids[0], false).unwrap();
    let c = b
        .skill_compile_with("save", &ids[0], &ids[3], 3, None, nxdb::body_skills::Typing::Ask)
        .unwrap();
    assert_eq!(c.skill.steps.len(), 1);
    let left = serde_json::to_value(&c).unwrap()["left_out"].take();
    assert_eq!(left, json!([{"state": ids[0], "action": customer, "to": ids[1]}]));
    drop(b);
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(["body", "skill", "compile", t.0.to_str().unwrap(), "cli"])
        .args(["--from", &ids[0], "--goal", &ids[3]])
        .output()
        .unwrap();
    let err = String::from_utf8(o.stderr).unwrap();
    assert!(
        o.status.success() && err.contains("does not type into \"edit:Customer\""),
        "{err}"
    );
    assert!(!err.contains("edit:Search"), "{err}");
}

/// The skill of a demonstration is what the person showed, not a shorter way that the map knows: that way could go on
/// without the text. A refused compile records nothing.
#[test]
fn a_demo_skill_holds_the_steps_that_were_shown() {
    use nxdb::body_demo::{compile_to_skill, record_demo, DemoStepInput};
    use nxdb::body_skills::Typing;
    let (_t, mut b) = new_body("demo-way");
    let ids: Vec<String> = ["Compose", "People", "Sent"]
        .iter()
        .map(|n| b.observe_tree("mail", &screen(n, &["Go"])).unwrap().id)
        .collect();
    // The map knows the direct way well.
    for _ in 0..5 {
        b.record(&ids[0], &act("click", "button:Send"), &ids[2], true).unwrap();
    }
    let step = |from: usize, action: Action, to: usize| DemoStepInput {
        from_state: ids[from].clone(),
        typed_input: (action.kind == "type").then(|| "ann".to_string()),
        action,
        to_state: ids[to].clone(),
    };
    let shown = [
        step(0, act("type", "edit:To"), 1),
        step(1, act("click", "row:Ann"), 0),
        step(0, act("click", "button:Send"), 2),
    ];
    record_demo(&mut b, "d1", "mail", true, &shown, None).unwrap();
    let c = compile_to_skill(&mut b, "d1", "send", Typing::Ask).unwrap();
    let got: Vec<&str> = c.skill.steps.iter().map(|s| s.action.target.as_str()).collect();
    assert_eq!(got, ["edit:To", "row:Ann", "button:Send"]);
    assert_eq!((c.skill.params.len(), c.left_out.len()), (1, 0));

    b.record(&ids[0], &act("type", "edit:Bcc"), &ids[0], true).unwrap();
    let seq = b.status().unwrap().seq;
    let e = compile_to_skill(&mut b, "d1", "again", Typing::Ask);
    assert_eq!(e.unwrap_err(), "typing_left_out");
    assert_eq!(b.status().unwrap().seq, seq);
}

/// The list of what a skill leaves out has an end: typed text comes first, and the rest is counted.
#[test]
fn a_long_list_of_what_is_left_out_names_text_first() {
    let (_t, mut b) = new_body("left-long");
    let ids = app(&mut b, 1);
    for i in 0..70 {
        b.record(&ids[0], &act("click", &format!("checkbox:c{i}")), &ids[0], true)
            .unwrap();
    }
    b.record(&ids[0], &act("type", "edit:Zip"), &ids[0], true).unwrap();
    let c = b
        .skill_compile_with("new", &ids[0], &ids[1], 1, None, nxdb::body_skills::Typing::Skip)
        .unwrap();
    let c = serde_json::to_value(&c).unwrap();
    assert_eq!(c["left_out"][0]["action"]["target"], json!("edit:Zip"));
    assert_eq!(
        (c["left_out"].as_array().unwrap().len(), &c["left_out_more"]),
        (64, &json!(7))
    );
}
