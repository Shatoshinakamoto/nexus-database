//! File: crates/nxdb/tests/mcp_body.rs
//!
//! Purpose: NXDB-58.4 (plan section 2.16): nexus-embodb's EMB-4 MCP tests (crates/nexus-embodb/tests/mcp.rs)
//! mirrored on `nxdb mcp` with the body tools: tools listed per faculty, write tools hidden and refused without
//! `--allow-write`, unknown arguments refused, the same end-to-end agent flow (observe screens, record actions,
//! plan; add / start / finish tasks; find / read / replace code) with the same answers, and the real CLI over
//! stdio. Plus the NXDB parts: every change lands in the body's hash-chained journal (verify), a read-only server
//! sees another writer's changes, errors reach the model only as fixed codes, and code edits need the body.
//!
//! Security tests: OWASP LLM06 / NIST AC-6 (deny by default; read-only server never takes the writer lock),
//! CWE-20 (unknown / missing / malformed arguments, nested action objects, id arrays, patterns), CWE-209 (fixed
//! error codes), CWE-400 (oversized message line refused by the CLI), NIST AU-2 (code edits journaled).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use nxdb::body::Body;
use nxdb::body_records::{RecSet, RecordsView};
use nxdb::guards::Registry;
use nxdb::mcp::Server;
use nxdb::mcp_body::BodyTools;
use serde_json::{json, Value};

/// A temp folder removed when the guard drops.
struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(name: &str) -> Tmp {
    let d = std::env::temp_dir().join(format!("nxdb-mcpb-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    Tmp(d)
}

fn server(body: Option<&Path>, code: Option<&Path>, allow_write: bool) -> Server {
    let tools = BodyTools::open(body, code, None, allow_write).unwrap();
    Server::new(BTreeMap::new(), None, Vec::new(), Registry::new())
        .unwrap()
        .with_body(tools)
}

fn call(s: &Server, name: &str, args: Value) -> Value {
    let r = s
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": name, "arguments": args}}))
        .unwrap();
    let res = &r["result"];
    if res["isError"] == json!(true) {
        let t: Value = serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
        return json!({"error": t["error"]});
    }
    res["structuredContent"].clone()
}

fn names(s: &Server) -> Vec<String> {
    let r = s
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .unwrap();
    r["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .filter(|n| !n.starts_with("nxdb_"))
        .collect()
}

const LIB: &str =
    "pub fn add(a: i32, b: i32) -> i32 {\n    a - b\n}\n\npub fn twice(x: i32) -> i32 {\n    add(x, x)\n}\n";

#[test]
fn deny_by_default() {
    let b = tmp("deny");
    Body::create(&b.0).unwrap();
    let s = server(Some(&b.0), None, false);
    let n = names(&s);
    assert!(n.contains(&"atlas_plan".to_string()) && n.contains(&"task_next".to_string()));
    assert!(
        !n.iter().any(|x| x.starts_with("code_")),
        "code tools only when a root is configured"
    );
    assert!(!n.contains(&"task_add".to_string()) && !n.contains(&"atlas_observe".to_string()));
    assert_eq!(
        call(&s, "task_add", json!({"title": "x"})),
        json!({"error": "unknown_tool"})
    );
    // The gate comes before the arguments: a hidden write tool answers the same whatever the model sent.
    assert_eq!(
        call(&s, "task_add", json!({"evil": 1})),
        json!({"error": "unknown_tool"})
    );
    assert_eq!(
        call(&s, "code_find", json!({"name": "x"})),
        json!({"error": "not_configured"})
    );
    assert_eq!(
        call(&s, "task_next", json!({"limit": 2, "evil": true})),
        json!({"error": "bad_arguments"})
    );
    assert_eq!(
        call(&s, "atlas_affordances", json!({})),
        json!({"error": "bad_arguments"})
    );
    // Patterns are checked server-side (CWE-20).
    assert_eq!(
        call(&s, "atlas_affordances", json!({"state": "../../etc/passwd"})),
        json!({"error": "bad_arguments"})
    );
    assert_eq!(
        call(&s, "atlas_affordances", json!({"state": "0".repeat(32)})),
        json!({"error": "unknown_state"})
    );
    // Notifications get no answer; unknown methods get -32601.
    assert!(s
        .handle(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .is_none());
    let r = s
        .handle(&json!({"jsonrpc": "2.0", "id": 9, "method": "resources/list"}))
        .unwrap();
    assert_eq!(r["error"]["code"], json!(-32601));
    // A read-only server never takes the writer lock: another process can still write the body.
    let mut w = Body::open_rw(&b.0).unwrap();
    w.task_add(None, "from the CLI", None, 3).unwrap();
    drop(w);
    // ... and the read-only server sees that write (its body files changed, so it reopens).
    assert_eq!(
        call(&s, "task_status", json!({}))["checklist"],
        json!("○ from the CLI\n")
    );
    // Without a body or code root no body tool exists at all.
    let none = server(None, None, true);
    assert!(names(&none).is_empty());
    assert_eq!(call(&none, "task_next", json!({})), json!({"error": "unknown_tool"}));
}

#[test]
fn agent_flow_over_all_faculties() {
    let root = tmp("flow-root");
    std::fs::create_dir_all(&root.0).unwrap();
    std::fs::write(root.0.join("lib.rs"), LIB).unwrap();
    let b = tmp("flow-body");
    Body::create(&b.0).unwrap();
    let s = server(Some(&b.0), Some(&root.0), true);
    let n = names(&s);
    assert_eq!(n.len(), 38, "{n:?}");
    // Code edits change source files: marked destructive so a client can ask the person.
    let tools = s
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .unwrap();
    let ann = |name: &str| {
        tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .unwrap()["annotations"]
            .clone()
    };
    assert_eq!(ann("code_replace")["destructiveHint"], json!(true));
    assert_eq!(ann("task_add")["destructiveHint"], json!(false));
    assert_eq!(ann("code_read")["readOnlyHint"], json!(true));

    // Hands + eyes: observe two screens, record the action, plan by label.
    let home = call(
        &s,
        "atlas_observe",
        json!({"app": "editor", "tree": {"role": "window", "name": "Main", "children": [{"role": "button", "name": "Settings"}]}}),
    );
    let set = call(
        &s,
        "atlas_observe",
        json!({"app": "editor", "tree": {"role": "window", "name": "Settings", "children": [{"role": "checkbox", "name": "Dark mode"}]}}),
    );
    let (h, st) = (home["id"].as_str().unwrap(), set["id"].as_str().unwrap());
    assert_eq!(
        call(
            &s,
            "atlas_record",
            json!({"from": h, "action": {"kind": "click", "target": "button:Settings"}, "to": st, "ok": true})
        ),
        json!({"recorded": true})
    );
    call(&s, "atlas_label", json!({"state": st, "label": "settings"}));
    let plan = call(
        &s,
        "atlas_plan",
        json!({"from": h, "app": "editor", "goal_label": "settings"}),
    );
    assert_eq!(plan["route"]["steps"][0]["action"]["target"], json!("button:Settings"));
    // embodb answers `bad_action` here (its tool reads the kind itself); NXDB checks the enum in the schema first.
    assert_eq!(
        call(
            &s,
            "atlas_record",
            json!({"from": h, "action": {"kind": "sudo", "target": ""}, "to": st, "ok": true})
        )["error"],
        json!("bad_arguments")
    );
    assert_eq!(
        call(
            &s,
            "atlas_record",
            json!({"from": h, "action": {"kind": "click", "evil": 1}, "to": st, "ok": true})
        )["error"],
        json!("bad_arguments")
    );
    assert_eq!(call(&s, "atlas_stats", json!({}))["states"], json!(2));
    // NXDB-58.W7 / ENW-30: accessibility counts of the app from the two screens (numbers and state ids only).
    let acc = call(&s, "atlas_a11y", json!({"app": "editor"}));
    assert_eq!(
        (
            &acc["states_counted"],
            &acc["controls"],
            &acc["unlabeled"],
            &acc["unreachable"]
        ),
        (&json!(2), &json!(2), &json!(0), &json!(0)),
        "{acc}"
    );
    let bare = call(
        &s,
        "atlas_observe",
        json!({"app": "editor", "tree": {"role": "window", "name": "Tools", "children": [
            {"role": "button", "focusable": false}, {"role": "button", "name": "Run", "focusable": true}]}}),
    );
    let acc = call(&s, "atlas_a11y", json!({"app": "editor"}));
    assert_eq!(
        acc["worst"],
        json!([{"state": bare["id"], "controls": 2, "unlabeled": 1, "unreachable": 1, "reach_reported": 2}]),
        "{acc}"
    );
    assert_eq!(
        call(&s, "atlas_a11y", json!({"app": "no such app"}))["error"],
        json!("bad_arguments")
    );
    assert_eq!(call(&s, "atlas_stats", json!({}))["states"], json!(3));

    // Working brain: plan two steps, second after first.
    let fix = call(&s, "task_add", json!({"title": "Fix add()", "check": "cargo test"}))["id"]
        .as_u64()
        .unwrap();
    let doc = call(&s, "task_add", json!({"title": "Document add()", "needs": [fix]}))["id"]
        .as_u64()
        .unwrap();
    assert_eq!(
        call(&s, "task_add", json!({"title": "x", "needs": [0]}))["error"],
        json!("bad_arguments"),
        "ids start at 1"
    );
    assert_eq!(
        call(&s, "task_add", json!({"title": "x", "needs": ["1"]}))["error"],
        json!("bad_arguments")
    );
    assert_eq!(call(&s, "task_next", json!({}))["ready"][0]["id"], json!(fix));
    let lease = call(&s, "task_start", json!({"id": fix}));
    assert_eq!(call(&s, "task_start", json!({"id": doc}))["error"], json!("not_ready"));

    // Craft: find, read, replace one symbol.
    let found = call(&s, "code_find", json!({"name": "add"}));
    let handle = found["symbols"][0]["handle"].as_str().unwrap().to_string();
    assert_eq!(
        call(&s, "code_refs", json!({"name": "add"}))["refs"],
        json!([{"path": "lib.rs", "line": 6}])
    );
    let callers = call(&s, "code_callers", json!({"name": "add"}));
    assert_eq!(callers["callers"][0]["in"], json!("twice"));
    assert_eq!(callers["callers"][0]["line"], json!(6));
    assert_eq!(callers["callers"][0]["text"], json!("add(x, x)"));
    let outline = call(&s, "code_outline", json!({"path": "lib.rs"}));
    assert_eq!(outline["symbols"][1]["name"], json!("twice"));
    assert_eq!(outline["symbols"][1]["lines"], json!([5, 7]));
    assert!(outline["symbols"][0].get("sha256").is_none());
    let read = call(&s, "code_read", json!({"handle": handle}));
    assert!(read["file_content"].as_str().unwrap().contains("a - b"));
    let sha = read["symbol"]["sha256"].as_str().unwrap();
    assert_eq!(
        call(
            &s,
            "code_replace",
            json!({"handle": handle, "sha256": "f".repeat(64), "text": "x"})
        )["error"],
        json!("changed_since")
    );
    let rep = call(
        &s,
        "code_replace",
        json!({"handle": handle, "sha256": sha, "text": "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}"}),
    );
    assert!(rep["edit"].as_u64().unwrap() >= 1);
    let now = std::fs::read_to_string(root.0.join("lib.rs")).unwrap();
    assert!(now.contains("a + b") && now.contains("add(x, x)"));

    let fin = call(
        &s,
        "task_finish",
        json!({"id": fix, "token": lease["token"], "ok": true, "result": "tests pass"}),
    );
    assert_eq!(fin["next"][0]["id"], json!(doc));
    let status = call(&s, "task_status", json!({}));
    assert_eq!(status["checklist"], json!("✓ Fix add()\n○ Document add()\n"));

    // Undo puts the file back; a second undo is refused with a fixed code.
    assert_eq!(
        call(&s, "code_undo", json!({"edit": rep["edit"]}))["restored"],
        json!("lib.rs")
    );
    assert_eq!(std::fs::read_to_string(root.0.join("lib.rs")).unwrap(), LIB);
    assert_eq!(
        call(&s, "code_undo", json!({"edit": rep["edit"]}))["error"],
        json!("already_undone")
    );
    assert_eq!(
        call(&s, "code_read", json!({"handle": "lib.rs:nope"}))["error"],
        json!("unknown_symbol")
    );

    // NXDB-69: a tagged skill is found by its intent; a word off the menu is refused by the schema.
    let k = call(
        &s,
        "skill_compile",
        json!({"name": "open-settings", "from": h, "goal": st, "min_successes": 1, "intent": "navigate"}),
    );
    assert_eq!(k["intent"], json!("navigate"), "{k}");
    let l = call(&s, "skill_list", json!({"intent": "navigate"}));
    assert_eq!(
        (&l["skills"][0]["name"], &l["skills"][0]["intent"]),
        (&json!("open-settings"), &json!("navigate"))
    );
    assert_eq!(
        call(&s, "skill_list", json!({"app": "editor", "intent": "print"})),
        json!({"skills": []})
    );
    assert_eq!(
        call(&s, "skill_list", json!({"intent": "pay"}))["error"],
        json!("bad_arguments")
    );
    assert_eq!(call(&s, "skill_list", json!({}))["skills"].as_array().unwrap().len(), 1);

    // NXDB: everything above is in the body's journal, and it verifies.
    drop(s);
    let v = Body::verify(&b.0).unwrap();
    assert!(v.checkpoint_matches);
    assert_eq!(v.undo_files_checked, 1);
    let rb = Body::open(&b.0).unwrap();
    assert_eq!(rb.code_edits().unwrap().len(), 1);
    assert!(rb.code_edits().unwrap().get(1).unwrap().undone);
    assert_eq!(rb.atlas().unwrap().stats().edges, 1);
    assert_eq!(rb.ledger().unwrap().progress().done, 1);
}

#[test]
fn code_edits_need_the_body() {
    let root = tmp("nobody-root");
    std::fs::create_dir_all(&root.0).unwrap();
    std::fs::write(root.0.join("lib.rs"), LIB).unwrap();
    // A code root without a body: reads work, edits are not configured (they must be journaled).
    let s = server(None, Some(&root.0), true);
    let n = names(&s);
    assert!(n.contains(&"code_read".to_string()) && !n.contains(&"code_replace".to_string()));
    let sha = call(&s, "code_read", json!({"handle": "lib.rs:add"}))["symbol"]["sha256"].clone();
    assert_eq!(
        call(
            &s,
            "code_replace",
            json!({"handle": "lib.rs:add", "sha256": sha, "text": "fn add() {}"})
        )["error"],
        json!("not_configured")
    );
    assert_eq!(std::fs::read_to_string(root.0.join("lib.rs")).unwrap(), LIB);
}

/// C12 of the findings of 2026-12-22: a writing server holds the body's lock only while a tool runs, so the person's
/// commands and a second server write the same body in turn. Each sees what the other wrote, an open skill run goes on,
/// and one journal chain holds everything.
#[test]
fn a_writing_server_lets_others_write_between_its_calls() {
    let b = tmp("turns-body");
    Body::create(&b.0).unwrap();
    let s = server(Some(&b.0), None, true);
    // Two screens, one proven step, one skill, and a run of it that waits for its first step.
    let screen = |s: &Server, name: &str| {
        let tree = json!({"role": "window", "name": name, "children": [{"role": "button", "name": "Next"}]});
        call(s, "atlas_observe", json!({"app": "ed", "tree": tree}))["id"].clone()
    };
    let (home, prefs) = (screen(&s, "Home"), screen(&s, "Preferences"));
    let step = json!({"from": home, "action": {"kind": "click", "target": "button:Next"}, "to": prefs, "ok": true});
    let _ = call(&s, "atlas_record", step);
    let compile = json!({"name": "open", "from": home, "goal": prefs, "min_successes": 1});
    assert_eq!(call(&s, "skill_compile", compile)["name"], json!("open"));
    let begin = json!({"name": "open", "current": home});
    let run = call(&s, "skill_begin", begin.clone())["run"].clone();
    assert!(run.is_string(), "{run}");

    // The person's program and a second writing server, while the first one runs.
    let mut p = Body::open_rw(&b.0).expect("the server is idle");
    let first = p.task_add(None, "from the person", None, 1).unwrap();
    // While the lock is taken by another program, a call says so and changes nothing.
    assert_eq!(
        call(&s, "task_add", json!({"title": "too early"})),
        json!({"error": "body_busy"})
    );
    drop(p);
    let s2 = server(Some(&b.0), None, true);
    let second = call(&s2, "task_add", json!({"title": "from the other agent"}))["id"]
        .as_u64()
        .unwrap();
    assert_eq!(second, first + 1);
    let list = call(&s, "task_status", json!({}))["checklist"].to_string();
    assert!(
        list.contains("from the person") && list.contains("from the other agent"),
        "{list}"
    );
    assert!(!list.contains("too early"), "{list}");
    assert_eq!(call(&s, "task_add", json!({"title": "third"}))["id"], json!(second + 1));

    // The run survived the other writes and ends counted.
    let done = call(&s, "skill_observe", json!({"run": run, "observed": prefs}));
    assert_eq!(done["status"], json!("done"), "{done}");
    // SECURITY: a skill that the person removed meanwhile is not replayed any further (OWASP LLM06).
    let run = call(&s, "skill_begin", begin)["run"].clone();
    Body::open_rw(&b.0).unwrap().skill_forget("open").unwrap();
    let gone = call(&s, "skill_observe", json!({"run": run, "observed": prefs}));
    assert_eq!(gone, json!({"error": "unknown_run"}));

    // Another program may fold the journal and drop its history; the server goes on from there.
    Body::open_rw(&b.0).unwrap().trim().unwrap();
    assert_eq!(
        call(&s, "task_add", json!({"title": "after the trim"}))["id"],
        json!(second + 2)
    );
    drop((s, s2));
    let v = Body::verify(&b.0).unwrap();
    assert!(v.checkpoint_matches && !v.torn_tail, "{v:?}");
    assert_eq!(Body::open(&b.0).unwrap().ledger().unwrap().progress().pending, 4);
}

/// Point 55 (CWE-362): two servers hold one skill run. The one that did not go on with it hands out nothing, and a run
/// that was ended stays ended and is counted once. Point 57: the reasons of `skill_resume` reach the agent.
#[test]
fn two_servers_never_both_hand_out_the_steps_of_one_run() {
    let b = tmp("two-servers");
    let mut p = Body::create(&b.0).unwrap();
    let ids: Vec<String> = ["Draft", "Checked", "Sent"]
        .iter()
        .map(|n| {
            let tree = json!({"role": "window", "name": n, "children": []});
            p.observe_tree("mail", &serde_json::from_value(tree).unwrap())
                .unwrap()
                .id
        })
        .collect();
    let act = |t: &str| serde_json::from_value(json!({"kind": "click", "target": t})).unwrap();
    for _ in 0..3 {
        p.record(&ids[0], &act("button:Check"), &ids[1], true).unwrap();
        p.record(&ids[1], &act("button:Send"), &ids[2], true).unwrap();
    }
    p.skill_compile("mail", &ids[0], &ids[2], 3).unwrap();
    drop(p);
    let (a, c) = (server(Some(&b.0), None, true), server(Some(&b.0), None, true));
    let begin = || call(&a, "skill_begin", json!({"name": "mail", "current": ids[0]}))["run"].clone();
    let counts = || {
        let k = Body::open(&b.0).unwrap().skills().unwrap().get("mail").unwrap();
        (k.ok, k.fail)
    };

    // The other server ends the run: the first one has nothing to go on with, and "Send" is not handed out.
    let run = begin();
    let on = call(&c, "skill_resume", json!({"run": run, "observed": ids[0]}));
    assert_eq!(on["status"], json!("next"), "{on}");
    call(&c, "skill_abort", json!({"run": run}));
    let gone = json!({"error": "unknown_run"});
    assert_eq!(call(&a, "skill_observe", json!({"run": run, "observed": ids[1]})), gone);
    assert_eq!(call(&a, "skill_abort", json!({"run": run})), gone);
    let vis = json!({"run": run, "visible": ["button:Check"]});
    assert_eq!(call(&a, "skill_resolve", vis), gone);
    assert_eq!(counts(), (0, 1), "counted once");
    let left = call(&a, "skill_list", json!({}));
    assert!(left.get("unfinished").is_none(), "{left}");

    // The other server goes on with the run: the first one says so, and can take it over again from the screen.
    let run = begin();
    call(&c, "skill_resume", json!({"run": run, "observed": ids[0]}));
    let send = call(&c, "skill_observe", json!({"run": run, "observed": ids[1]}));
    assert_eq!(send["action"]["target"], json!("button:Send"), "{send}");
    let moved = call(&a, "skill_observe", json!({"run": run, "observed": ids[1]}));
    assert_eq!(moved, json!({"error": "run_moved"}));
    let done = call(&a, "skill_resume", json!({"run": run, "observed": ids[2]}));
    assert_eq!(done["status"], json!("done"), "{done}");
    assert_eq!(call(&c, "skill_observe", json!({"run": run, "observed": ids[2]})), gone);
    assert_eq!(counts(), (1, 1));

    // The one that resumes has the run, also while both stand at the same step.
    let run = begin();
    call(&c, "skill_resume", json!({"run": run, "observed": ids[0]}));
    let moved = call(&a, "skill_observe", json!({"run": run, "observed": ids[1]}));
    assert_eq!(moved, json!({"error": "run_moved"}));
    let send = call(&c, "skill_observe", json!({"run": run, "observed": ids[1]}));
    assert_eq!(send["action"]["target"], json!("button:Send"), "{send}");
    call(&c, "skill_observe", json!({"run": run, "observed": ids[2]}));
    assert_eq!(counts(), (2, 1));

    // Either server may end a run that the other one has open, wherever it stands.
    let run = begin();
    call(&c, "skill_abort", json!({"run": run}));
    assert_eq!(counts(), (2, 2));
    assert_eq!(call(&a, "skill_observe", json!({"run": run, "observed": ids[1]})), gone);

    // A position that names other content of the skill, and one that cannot be read.
    let run = begin();
    let mut at = Body::open(&b.0)
        .unwrap()
        .stores()
        .unwrap()
        .get("skill_run", run.as_str().unwrap())
        .unwrap();
    at["digest"] = json!("0".repeat(64));
    let put = |v: Value| {
        let set = RecSet::put("skill_run", run.as_str().unwrap(), v);
        Body::open_rw(&b.0).unwrap().stores_write(vec![set]).unwrap();
    };
    put(at);
    let resume = || call(&c, "skill_resume", json!({"run": run, "observed": ids[0]}));
    assert_eq!(resume(), json!({"error": "skill_changed"}));
    put(json!({"skill": "mail"}));
    assert_eq!(resume(), json!({"error": "damaged_skill_run"}));
}

#[test]
fn cli_stdio_server() {
    let b = tmp("cli-body");
    Body::create(&b.0).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(["mcp", "--body"])
        .arg(&b.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        )
        .unwrap();
        writeln!(stdin, "not json").unwrap();
        // Oversized line (> 4 MiB) is refused, and the server keeps going.
        let big = "x".repeat((4 << 20) + 10);
        writeln!(stdin, "{big}").unwrap();
        writeln!(stdin, "{}", json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})).unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "task_add", "arguments": {"title": "x"}}})
        )
        .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], json!("nxdb"));
    assert_eq!(lines[1]["error"]["code"], json!(-32700));
    assert_eq!(lines[2]["error"]["message"], json!("message too large"));
    let tools: Vec<&str> = lines[3]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .filter(|n| !n.starts_with("nxdb_"))
        .collect();
    assert_eq!(
        tools,
        vec![
            "atlas_plan",
            "atlas_affordances",
            "atlas_stats",
            "atlas_a11y",
            "task_next",
            "task_status",
            "skill_list",
            "skill_suggest",
            "competence_assess",
            "competence_report",
            "trail_recall",
            "trail_get",
            "done_check",
            "explain_task",
            "wait_recommend"
        ]
    );
    assert_eq!(
        lines[4]["result"]["isError"],
        json!(true),
        "no --allow-write: task_add does not exist"
    );
    // Nothing was written: the read-only server left the journal empty.
    assert_eq!(Body::open(&b.0).unwrap().status().unwrap().seq, 0);
}
