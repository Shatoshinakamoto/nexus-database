//! File: crates/nxdb/tests/body_skills.rs
//!
//! Purpose: NXDB-58.5 (plan section 2.16): every nexus-embodb EMB-5 skill test (crates/nexus-embodb/tests/
//! skills.rs) mirrored on the NXDB body with the same app, inputs and expected answers: only proven routes
//! compile, parameters for typed text, a full run, divergence stops the run and replans, wrong start refused,
//! reliability counts, export / import with the digest check, typed text never stored, the MCP tools. Plus the NXDB
//! parts: skills and their counts live in the hash-chained journal (reopen, fold, verify, history at a moment), a
//! read-only body refuses runs, and forgetting a skill ends its runs.
//!
//! Security tests: CWE-359 (typed argument absent from every file of the body folder), CWE-20 (unknown / oversized
//! arguments, bad names), CWE-345 (tampered export refused; unknown fields refused), OWASP LLM06 (skill write tools
//! hidden without --allow-write).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use nxdb::body::Body;
use nxdb::body_atlas::{Action, UiNode};
use nxdb::body_skills::RunStatus;
use serde_json::json;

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
    assert_eq!(call("skill_list", json!({}))["skills"][0]["ok"], json!(1));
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
