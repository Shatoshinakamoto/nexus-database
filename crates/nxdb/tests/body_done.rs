//! File: crates/nxdb/tests/body_done.rs
//!
//! Purpose: NXDB-58.32 (plan section 2.16): nexus-embodb's EMB-32 done criteria (`done_check` in
//! crates/nexus-embodb/src/mcp.rs, the DoneCriteria assertions of tests/part2.rs) mirrored on `nxdb mcp` with the
//! same tool name, arguments and answer, and the `nxdb body done ...` / `task add --done-type` / `task finish
//! --proof` CLI. Plus the NXDB parts: a typed task can only be finished as done with a passing proof, over MCP too
//! (embodb's MCP `task_finish` has no proof path, so its gate only holds for callers that use `finish_checked`);
//! the proof fields the rules read are kept in the hash-chained journal with the finish.
//!
//! Security tests: OWASP LLM06 / NIST AC-6 (no MCP tool registers rules; write tools hidden and refused without
//! --allow-write), CWE-20 (bad specs, types and proofs refused before anything is written), CWE-400 (proof and spec
//! files capped), CWE-209 (fixed codes).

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
    let d = std::env::temp_dir().join(format!("nxdb-done-{name}-{}", std::process::id()));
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

fn names(s: &Server) -> Vec<String> {
    let r = s
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .unwrap();
    r["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

/// A body with embodb's `patch-file` type (command exit 0) registered by the operator.
fn body_with_patch_file(d: &Path) {
    let mut b = Body::create(d).unwrap();
    b.done_register(&DoneSpec {
        task_type: "patch-file".into(),
        rules: vec![CriterionRule::CommandExitZero],
    })
    .unwrap();
}

/// embodb's EMB-32 flow over MCP: `done_check` answers embodb's report; a step added with the `patch-file` type
/// stays running on `exit_code: 1` (`criteria_unmet`) and closes as done on `exit_code: 0`, with the check report.
#[test]
fn mcp_done_check_and_checked_finish_answer_as_embodb() {
    let d = tmp("mcp");
    body_with_patch_file(&d.0);
    let s = server(&d.0, true);
    let n = names(&s);
    assert!(n.contains(&"done_check".to_string()));
    // SECURITY: no tool registers or changes rules: what "done" means is the operator's (NIST AC-6, OWASP LLM06).
    assert!(!n.iter().any(|t| t.starts_with("done_") && t != "done_check"), "{n:?}");
    assert_eq!(
        call(
            &s,
            "done_check",
            json!({"task_type": "patch-file", "proof": {"exit_code": 1}})
        ),
        json!({"task_type": "patch-file", "passed": false, "satisfied": [], "missing": ["command_exit_zero"]})
    );
    assert_eq!(
        call(
            &s,
            "done_check",
            json!({"task_type": "patch-file", "proof": {"exit_code": 0}})
        ),
        json!({"task_type": "patch-file", "passed": true, "satisfied": ["command_exit_zero"], "missing": []})
    );
    assert_eq!(
        call(&s, "done_check", json!({"task_type": "nope", "proof": {}})),
        json!({"error": "unknown_task_type"})
    );
    assert!(call(&s, "done_check", json!({"task_type": "patch-file"}))["error"].is_string());
    assert!(call(&s, "done_check", json!({"task_type": "patch-file", "proof": [1]}))["error"].is_string());

    let t = call(
        &s,
        "task_add",
        json!({"title": "Update config", "check": "exit 0", "max_attempts": 2, "done_type": "patch-file"}),
    );
    let id = t["id"].as_u64().unwrap();
    let typed = Body::open(&d.0).unwrap().ledger().unwrap().get(id).unwrap();
    assert_eq!(typed.done_type.as_deref(), Some("patch-file"));
    let lease = call(&s, "task_start", json!({"id": id}));
    let token = lease["token"].as_str().unwrap().to_string();
    // NXDB: a typed step cannot be closed as done without its proof, and a fail with a proof is refused.
    assert_eq!(
        call(&s, "task_finish", json!({"id": id, "token": token, "ok": true})),
        json!({"error": "proof_required"})
    );
    assert_eq!(
        call(
            &s,
            "task_finish",
            json!({"id": id, "token": token, "ok": false, "proof": {"exit_code": 0}})
        ),
        json!({"error": "bad_arguments"})
    );
    assert_eq!(
        call(
            &s,
            "task_finish",
            json!({"id": id, "token": token, "ok": true, "proof": {"exit_code": 0}, "task_type": "other"})
        ),
        json!({"error": "task_type_mismatch"})
    );
    assert_eq!(
        call(
            &s,
            "task_finish",
            json!({"id": id, "token": token, "ok": true, "proof": {"exit_code": 1}})
        ),
        json!({"error": "criteria_unmet"})
    );
    let b = Body::open(&d.0).unwrap();
    assert_eq!(
        b.ledger().unwrap().get(id).unwrap().status,
        "running",
        "as embodb: still running"
    );
    drop(b);
    let done = call(
        &s,
        "task_finish",
        json!({"id": id, "token": token, "ok": true, "proof": {"exit_code": 0, "log": "long log"}}),
    );
    assert_eq!(done["check"]["passed"], json!(true));
    assert_eq!(done["task"]["status"], json!("done"));
    assert_eq!(done["task"]["result"], json!("verified command_exit_zero"));
    assert!(done["next"].is_array());

    // An untyped step names its type with the proof; a plain finish still works for it.
    let u = call(&s, "task_add", json!({"title": "Untyped"}))["id"]
        .as_u64()
        .unwrap();
    let tok = call(&s, "task_start", json!({"id": u}))["token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        call(
            &s,
            "task_finish",
            json!({"id": u, "token": tok, "ok": true, "proof": {"exit_code": 0}})
        ),
        json!({"error": "bad_task_type"})
    );
    assert_eq!(
        call(
            &s,
            "task_finish",
            json!({"id": u, "token": tok, "ok": true, "task_type": "patch-file"})
        ),
        json!({"error": "bad_arguments"})
    );
    let ok = call(
        &s,
        "task_finish",
        json!({"id": u, "token": tok, "ok": true, "proof": {"exit_code": 0}, "task_type": "patch-file"}),
    );
    assert_eq!(ok["task"]["status"], json!("done"));
    // A step cannot be added with an unknown or malformed type.
    assert_eq!(
        call(&s, "task_add", json!({"title": "x", "done_type": "unknown"})),
        json!({"error": "unknown_task_type"})
    );
    assert!(call(&s, "task_add", json!({"title": "x", "done_type": "bad type"}))["error"].is_string());
    drop(s);
    // The proof field the rule read is in the journal with the finish; the rest of the proof is not.
    let recs = Body::records(&d.0, 0, u64::MAX, 1000).unwrap();
    let ops: Vec<String> = recs.iter().map(|r| serde_json::to_string(&r.op).unwrap()).collect();
    let fin: Vec<&String> = ops.iter().filter(|o| o.contains("task_finish_checked")).collect();
    assert_eq!(fin.len(), 2, "{ops:?}");
    assert!(
        fin[0].contains("exit_code") && !fin[0].contains("long log"),
        "{}",
        fin[0]
    );
    assert!(Body::verify(&d.0).unwrap().checkpoint_matches);
}

/// Read-only: `done_check` answers, the write tools are hidden and refused, and a type registered by another
/// process is seen.
#[test]
fn read_only_server_checks_and_sees_new_rules() {
    let d = tmp("ro");
    drop(Body::create(&d.0).unwrap());
    let ro = server(&d.0, false);
    let n = names(&ro);
    assert!(n.contains(&"done_check".to_string()));
    assert!(!n.contains(&"task_finish".to_string()) && !n.contains(&"task_add".to_string()));
    assert_eq!(
        call(&ro, "done_check", json!({"task_type": "app:settings", "proof": {}})),
        json!({"error": "unknown_task_type"})
    );
    let mut w = Body::open_rw(&d.0).unwrap();
    w.done_register(&DoneSpec {
        task_type: "app:settings".into(),
        rules: vec![CriterionRule::SettingReadback {
            key: "theme".into(),
            expected_value: Some("dark".into()),
        }],
    })
    .unwrap();
    drop(w);
    assert_eq!(
        call(
            &ro,
            "done_check",
            json!({"task_type": "app:settings", "proof": {"readback_key": "theme", "readback_value": "dark"}})
        ),
        json!({"task_type": "app:settings", "passed": true, "satisfied": ["setting_readback:theme"], "missing": []})
    );
    assert!(call(&ro, "task_finish", json!({"id": 1, "token": "x", "ok": true}))["error"].is_string());
}

/// `nxdb body done ...` and the typed task flags: register (strict spec), list, check; add a typed task, finish it
/// with a failing then a passing proof file; bad input refused with its code (exit 1) or a usage error (exit 2).
#[test]
fn cli_done_commands() {
    let d = tmp("cli");
    drop(Body::create(&d.0).unwrap());
    let dir = d.0.to_str().unwrap();
    let file = |name: &str, v: &str| {
        let p = d.0.join(name);
        std::fs::write(&p, v).unwrap();
        p.to_str().unwrap().to_string()
    };
    let nxdb = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_nxdb")).args(args).output().unwrap();
    let ok = |args: &[&str]| -> Value {
        let o = nxdb(args);
        assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let code = |args: &[&str]| -> (Option<i32>, String) {
        let o = nxdb(args);
        (o.status.code(), String::from_utf8_lossy(&o.stderr).to_string())
    };
    let spec = file(
        "spec.json",
        r#"{"task_type": "patch-file", "rules": [{"kind": "command_exit_zero"},
             {"kind": "file_hash_present", "expected_sha256": null}]}"#,
    );
    let reg = ok(&["body", "done", "register", dir, &spec]);
    assert_eq!(reg["task_type"], json!("patch-file"));
    assert_eq!(reg["rules"].as_array().unwrap().len(), 2);
    assert_eq!(ok(&["body", "done", "list", dir]).as_array().unwrap().len(), 1);
    let sha = "ab".repeat(32);
    let bad = file("bad.json", r#"{"exit_code": 1}"#);
    let good = file(
        "good.json",
        &format!(r#"{{"exit_code": 0, "file_sha256": "{sha}", "stdout": "long log"}}"#),
    );
    let c = ok(&["body", "done", "check", dir, "patch-file", &bad]);
    assert_eq!(c["missing"], json!(["command_exit_zero", "file_hash"]));
    assert_eq!(
        ok(&["body", "done", "check", dir, "patch-file", &good])["passed"],
        json!(true)
    );

    let t = ok(&["body", "task", "add", dir, "Patch it", "--done-type", "patch-file"]);
    assert_eq!(t["done_type"], json!("patch-file"));
    let id = t["id"].as_u64().unwrap().to_string();
    let lease = ok(&["body", "task", "start", dir, &id]);
    let token = lease["token"].as_str().unwrap().to_string();
    let (c1, e1) = code(&["body", "task", "finish", dir, &id, "--token", &token, "--ok"]);
    assert_eq!(c1, Some(1));
    assert!(e1.contains("proof_required"), "{e1}");
    let (c2, e2) = code(&[
        "body", "task", "finish", dir, &id, "--token", &token, "--ok", "--proof", &bad,
    ]);
    assert_eq!(c2, Some(1));
    assert!(e2.contains("criteria_unmet"), "{e2}");
    let fin = ok(&[
        "body", "task", "finish", dir, &id, "--token", &token, "--ok", "--proof", &good,
    ]);
    assert_eq!(fin["task"]["status"], json!("done"));
    assert_eq!(fin["check"]["satisfied"], json!(["command_exit_zero", "file_hash"]));
    let seq_after = Body::open(&d.0).unwrap().status().unwrap().seq;
    assert_eq!(Body::open(&d.0).unwrap().status().unwrap().done_types, 1);

    // Refusals: usage errors (exit 2) and body codes (exit 1), none of which write a record.
    for args in [
        vec![
            "body", "task", "finish", dir, &id, "--token", &token, "--fail", "--proof", &good,
        ],
        vec![
            "body", "task", "finish", dir, &id, "--token", &token, "--ok", "--proof", &good, "--result", "x",
        ],
        vec![
            "body",
            "task",
            "finish",
            dir,
            &id,
            "--token",
            &token,
            "--ok",
            "--task-type",
            "patch-file",
        ],
        vec!["body", "done", "register", dir],
        vec!["body", "done", "check", dir, "patch-file"],
    ] {
        assert_eq!(code(&args).0, Some(2), "{args:?}");
    }
    let extra = file(
        "extra.json",
        r#"{"task_type": "x", "rules": [{"kind": "command_exit_zero"}], "more": 1}"#,
    );
    let empty = file("empty.json", r#"{"task_type": "x", "rules": []}"#);
    let badhash = file(
        "badhash.json",
        r#"{"task_type": "x", "rules": [{"kind": "file_hash_present", "expected_sha256": "zz"}]}"#,
    );
    let badtype = file(
        "badtype.json",
        r#"{"task_type": "bad type", "rules": [{"kind": "command_exit_zero"}]}"#,
    );
    let notjson = file("notjson.json", "{");
    for (f, want) in [
        (&extra, "bad_criteria"),
        (&empty, "bad_criteria"),
        (&badhash, "bad_criteria"),
        (&badtype, "bad_task_type"),
        (&notjson, "not JSON"),
    ] {
        let (c, e) = code(&["body", "done", "register", dir, f]);
        assert_eq!(c, Some(1), "{f}");
        assert!(e.contains(want), "{f}: {e}");
    }
    // SECURITY: a proof file past 1 MiB is refused before it is read (CWE-400).
    let big = file(
        "big.json",
        &format!(r#"{{"exit_code": 0, "pad": "{}"}}"#, "a".repeat(1 << 20)),
    );
    assert_eq!(code(&["body", "done", "check", dir, "patch-file", &big]).0, Some(2));
    let (c3, e3) = code(&["body", "task", "add", dir, "x", "--done-type", "unknown"]);
    assert_eq!(c3, Some(1));
    assert!(e3.contains("unknown_task_type"), "{e3}");
    assert_eq!(
        Body::open(&d.0).unwrap().status().unwrap().seq,
        seq_after,
        "refusals wrote nothing"
    );
    assert!(Body::verify(&d.0).unwrap().checkpoint_matches);
}

/// C13 of 2026-12-22: a step started without a length got 10 minutes on the command line and 30 over MCP.
#[test]
fn a_step_gets_the_same_time_from_the_command_line_and_over_mcp() {
    let t = tmp("lease");
    let dir = t.0.clone();
    let mut b = Body::create(&dir).unwrap();
    for title in ["one", "two"] {
        b.task_add(None, title, None, 3).unwrap();
    }
    drop(b);
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    };
    let want = nxdb::body_ledger::DEFAULT_LEASE_SECS * 1000;
    let before = now();
    let over_mcp = call(&server(&dir, true), "task_start", json!({"id": 1}));
    let out = Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(["body", "task", "start", dir.to_str().unwrap(), "2"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let from_cli: Value = serde_json::from_slice(&out.stdout).unwrap();
    let after = now();
    for lease in [over_mcp, from_cli] {
        let until = lease["until_ms"].as_u64().unwrap();
        assert!((before + want..=after + want).contains(&until), "{lease}");
    }
}
