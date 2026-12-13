//! File: crates/nxdb/tests/body_explain.rs
//!
//! Purpose: NXDB-58.34 (plan section 2.16): nexus-embodb's EMB-34 `explain_task` tool (crates/nexus-embodb/src/
//! mcp.rs, the explain assertion of tests/part2.rs) mirrored on `nxdb mcp` with the same tool name, arguments and
//! answer fields, and the `nxdb body explain` CLI. Plus the NXDB parts: the task's journal events, its done rules and
//! closing proof, and the same trace as of a past moment (`at`).
//!
//! Security tests: NIST AC-6 (a read tool: offered by a read-only server, writes nothing), CWE-20 (bad ids, apps
//! and moments refused with fixed codes, CWE-209), CWE-200 (no lease ids in the answer).

use std::path::{Path, PathBuf};
use std::process::Command;

use nxdb::body::Body;
use nxdb::body_done::{CriterionRule, DoneSpec};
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
    let d = std::env::temp_dir().join(format!("nxdb-explain-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    Tmp(d)
}

fn server(body: &Path, allow_write: bool) -> Server {
    Server::new(Default::default(), None, Vec::new(), Registry::new())
        .unwrap()
        .with_body(BodyTools::open(Some(body), None, None, allow_write).unwrap())
}

/// Calls a tool: its structured answer, or `{"error": code}`.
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

/// embodb's part2 flow (a `patch-file` step closed by a checked finish), with a failed first attempt and a moment
/// between the attempts. Returns (task id, the moment).
fn body_with_a_traced_task(d: &Path) -> (u64, u64) {
    let mut b = Body::create(d).unwrap();
    b.done_register(&DoneSpec {
        task_type: "patch-file".into(),
        rules: vec![CriterionRule::CommandExitZero],
    })
    .unwrap();
    let tid = b
        .task_add_typed(None, "Update config", Some("exit 0"), 2, Some("patch-file"))
        .unwrap();
    b.competence_record("app:mail", true).unwrap();
    let l = b.task_start(tid, 60_000).unwrap();
    b.task_finish(tid, &l.token, false, "exit 1").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let moment = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    std::thread::sleep(std::time::Duration::from_millis(5));
    let l = b.task_start(tid, 60_000).unwrap();
    b.task_finish_checked(tid, &l.token, None, &json!({"exit_code": 0}))
        .unwrap();
    (tid, moment)
}

/// The MCP tool answers embodb's fields (task, parent_title, children, competence_advice, matching_skills,
/// relevant_preferences, affordances, saga_steps, receipts, summary) plus NXDB's; a read-only server offers it.
#[test]
fn mcp_explain_task_answers_as_embodb_and_back_in_time() {
    let d = tmp("mcp");
    let (tid, moment) = body_with_a_traced_task(&d.0);
    let ro = server(&d.0, false);
    let r = call(
        &ro,
        "explain_task",
        json!({"task_id": tid, "app": "mail", "session": "s1", "pref_scope": "ui"}),
    );
    for k in [
        "task",
        "parent_title",
        "children",
        "competence_advice",
        "matching_skills",
        "relevant_preferences",
        "affordances",
        "saga_steps",
        "receipts",
        "summary",
    ] {
        assert!(r.get(k).is_some(), "embodb field {k} missing: {r}");
    }
    assert!(r["summary"].as_str().unwrap().contains("Update config"));
    assert_eq!(r["task"]["status"], json!("done"));
    assert_eq!(r["competence_advice"]["domain"], json!("app:mail"));
    assert_eq!(r["done"]["evidence"], json!({"exit_code": 0}));
    assert_eq!(r["events"].as_array().unwrap().len(), 5);
    // SECURITY: lease ids (hashes of lease tokens) are not part of the answer (CWE-200).
    assert!(!r.to_string().contains("\"lease\""));
    let then = call(&ro, "explain_task", json!({"task_id": tid, "at": moment.to_string()}));
    assert_eq!(then["task"]["status"], json!("pending"));
    assert_eq!(then["at"], json!(moment));
    assert_eq!(then["events"].as_array().unwrap().len(), 3, "add, start, failed finish");
    assert!(then["done"]["evidence"].is_null());
    // Refusals with fixed codes.
    assert_eq!(
        call(&ro, "explain_task", json!({"task_id": 99})),
        json!({"error": "unknown_task"})
    );
    assert_eq!(
        call(&ro, "explain_task", json!({"task_id": tid, "at": "yesterday"})),
        json!({"error": "bad_arguments"})
    );
    assert!(call(&ro, "explain_task", json!({"task_id": tid, "app": "bad app"}))["error"].is_string());
    assert!(call(&ro, "explain_task", json!({"task_id": 0}))["error"].is_string());
    // A writer offers it too, and explaining writes nothing.
    let seq = Body::open(&d.0).unwrap().status().unwrap().seq;
    let w = server(&d.0, true);
    assert_eq!(
        call(&w, "explain_task", json!({"task_id": tid}))["task"]["id"],
        json!(tid)
    );
    drop(w);
    assert_eq!(Body::open(&d.0).unwrap().status().unwrap().seq, seq);
}

/// `nxdb body explain <dir> <id> [--app] [--at]`; bad input refused with its code (exit 1) or a usage error (exit 2).
#[test]
fn cli_explain() {
    let d = tmp("cli");
    let (tid, moment) = body_with_a_traced_task(&d.0);
    let dir = d.0.to_str().unwrap();
    let id = tid.to_string();
    let nxdb = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_nxdb")).args(args).output().unwrap();
    let ok = |args: &[&str]| -> Value {
        let o = nxdb(args);
        assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let r = ok(&["body", "explain", dir, &id, "--app", "mail"]);
    assert_eq!(r["done"]["satisfied"], json!(["command_exit_zero"]));
    // One outcome, aged by the half-life for the few ms since it was recorded (never compare decayed values exactly).
    let total = r["competence_advice"]["total"].as_f64().unwrap();
    assert!(total > 0.99 && total <= 1.0, "{total}");
    let m = moment.to_string();
    assert_eq!(
        ok(&["body", "explain", dir, &id, "--at", &m])["task"]["attempts"],
        json!(1)
    );
    let o = nxdb(&["body", "explain", dir, "99"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("unknown_task"));
    assert_eq!(nxdb(&["body", "explain", dir, "x"]).status.code(), Some(2));
    assert_eq!(nxdb(&["body", "explain", dir]).status.code(), Some(2));
    assert_eq!(
        nxdb(&["body", "explain", dir, &id, "--at", "soon"]).status.code(),
        Some(2)
    );
    assert_eq!(
        nxdb(&["body", "explain", dir, &id, "--app", "bad app"]).status.code(),
        Some(1)
    );
}
