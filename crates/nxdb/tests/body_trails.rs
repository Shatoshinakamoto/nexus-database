//! File: crates/nxdb/tests/body_trails.rs
//!
//! Purpose: NXDB-58.11 (plan section 2.16): nexus-embodb's EMB-11 trails tests over MCP (the trails part of
//! crates/nexus-embodb/tests/mcp.rs `competence_trails_vox_tools`) mirrored on `nxdb mcp` with the same tool names,
//! arguments and answers, and the `nxdb body trail ...` CLI. Plus the NXDB parts: touches, saves and forgets live in
//! the body's hash-chained journal (a read-only server sees another writer's touches; history answers "what was
//! linked then"; verify replays them bit for bit), and session windows survive a restart.
//!
//! Security tests: OWASP LLM06 / NIST AC-6 (write tools hidden and refused without --allow-write), CWE-20 (unknown
//! step fields, bad kinds, bad references and names refused before anything is written), CWE-209 (fixed codes),
//! CWE-400 (oversized steps file refused by the CLI).

use std::path::{Path, PathBuf};
use std::process::Command;

use nxdb::body::Body;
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
    let d = std::env::temp_dir().join(format!("nxdb-trails-{name}-{}", std::process::id()));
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

/// embodb's MCP trails flow: touch two items in a session, save an annotated trail, recall the first item (its
/// associate and the trail through it), read the trail back; an unknown step field is refused.
#[test]
fn mcp_trail_tools_answer_as_embodb() {
    let d = tmp("mcp");
    Body::create(&d.0).unwrap();
    {
        let ro = server(&d.0, false);
        let n = names(&ro);
        assert!(n.contains(&"trail_recall".to_string()) && n.contains(&"trail_get".to_string()));
        assert!(!n.contains(&"trail_touch".to_string()) && !n.contains(&"trail_save".to_string()));
        assert_eq!(
            call(&ro, "trail_touch", json!({"session": "s1", "item": "file:a"})),
            json!({"error": "unknown_tool"})
        );
        assert_eq!(
            call(&ro, "trail_recall", json!({"item": "symbol:src/a.rs:f"})),
            json!({"associates": [], "trails": []})
        );
    }
    let s = server(&d.0, true);
    assert_eq!(
        call(&s, "trail_touch", json!({"session": "s1", "item": "symbol:src/a.rs:f"})),
        json!({"touched": true})
    );
    call(&s, "trail_touch", json!({"session": "s1", "item": "file:tests/a.rs"}));
    assert_eq!(
        call(
            &s,
            "trail_save",
            json!({"name": "fix-f", "title": "Fixing f", "steps": [{"item": "symbol:src/a.rs:f", "note": "bug here"}]})
        ),
        json!({"saved": true})
    );
    let r = call(&s, "trail_recall", json!({"item": "symbol:src/a.rs:f"}));
    assert_eq!(r["associates"][0]["item"], json!("file:tests/a.rs"));
    assert_eq!(r["trails"][0], json!({"name": "fix-f", "title": "Fixing f"}));
    assert_eq!(
        call(&s, "trail_get", json!({"name": "fix-f"})),
        json!({"title": "Fixing f", "steps": [{"item": "symbol:src/a.rs:f", "note": "bug here"}]})
    );
    // Refusals: schema first (unknown step field, bad kind, bad name pattern), then the faculty's own codes.
    for (tool, args, code) in [
        (
            "trail_save",
            json!({"name": "x", "title": "t", "steps": [{"item": "file:a", "evil": 1}]}),
            "bad_arguments",
        ),
        (
            "trail_save",
            json!({"name": "x", "title": "t", "steps": [{"note": "n"}]}),
            "bad_arguments",
        ),
        (
            "trail_recall",
            json!({"item": "file:a", "kind": "exe"}),
            "bad_arguments",
        ),
        (
            "trail_touch",
            json!({"session": "a b", "item": "file:a"}),
            "bad_arguments",
        ),
        ("trail_touch", json!({"session": "s1", "item": "exe:rm -rf"}), "bad_ref"),
        (
            "trail_save",
            json!({"name": "x", "title": "t", "steps": []}),
            "bad_trail",
        ),
        ("trail_get", json!({"name": "nope"}), "unknown_trail"),
    ] {
        assert_eq!(call(&s, tool, args), json!({"error": code}), "{tool}");
    }
    drop(s);
    // Every change is in the journal: the body verifies, and a fresh open answers the same.
    assert!(Body::verify(&d.0).unwrap().checkpoint_matches);
    // (Strengths fade with the clock, so the items and trails are compared.)
    let ro = server(&d.0, false);
    let again = call(&ro, "trail_recall", json!({"item": "symbol:src/a.rs:f"}));
    assert_eq!(again["associates"][0]["item"], r["associates"][0]["item"]);
    assert_eq!(again["trails"], r["trails"]);
}

/// A read-only server sees touches another process writes, and a session continues across a restart.
#[test]
fn read_only_server_sees_new_touches_and_sessions_survive_a_restart() {
    let d = tmp("ro");
    let mut w = Body::create(&d.0).unwrap();
    w.trail_touch("work", "file:a").unwrap();
    drop(w);
    let ro = server(&d.0, false);
    assert_eq!(
        call(&ro, "trail_recall", json!({"item": "file:a"}))["associates"],
        json!([])
    );
    // The writer restarts and keeps working in the same session: the new item links to the one before the restart.
    let mut w = Body::open_rw(&d.0).unwrap();
    w.trail_touch("work", "file:b").unwrap();
    drop(w);
    assert_eq!(
        call(&ro, "trail_recall", json!({"item": "file:a"}))["associates"][0]["item"],
        json!("file:b")
    );
}

/// `nxdb body trail ...`: touch, recall (now and before the touches through history), save from a steps file, get,
/// end, forget; bad input refused with its code (exit 1) or a usage error (exit 2).
#[test]
fn cli_trail_commands() {
    let d = tmp("cli");
    drop(Body::create(&d.0).unwrap());
    let dir = d.0.to_str().unwrap();
    let nxdb = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_nxdb")).args(args).output().unwrap();
    let ok = |args: &[&str]| -> Value {
        let o = nxdb(args);
        assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    ok(&["body", "trail", "touch", dir, "work", "symbol:src/a.rs:f"]);
    ok(&["body", "trail", "touch", dir, "work", "file:docs/a.md"]);
    let r = ok(&[
        "body",
        "trail",
        "recall",
        dir,
        "symbol:src/a.rs:f",
        "--kind",
        "file",
        "--limit",
        "5",
    ]);
    assert_eq!(r["associates"][0]["item"], json!("file:docs/a.md"));
    // Before the touches nothing was linked.
    let then = ok(&[
        "body",
        "trail",
        "recall",
        dir,
        "symbol:src/a.rs:f",
        "--at",
        "2020-01-01T00:00:00Z",
    ]);
    assert_eq!(then["associates"], json!([]));
    let steps = d.0.join("steps.json");
    std::fs::write(
        &steps,
        r#"[{"item": "symbol:src/a.rs:f", "note": "start here"}, {"item": "file:docs/a.md"}]"#,
    )
    .unwrap();
    let t = ok(&[
        "body",
        "trail",
        "save",
        dir,
        "fix-f",
        "Fixing f",
        steps.to_str().unwrap(),
    ]);
    assert_eq!(t["steps"].as_array().unwrap().len(), 2);
    assert_eq!(ok(&["body", "trail", "get", dir, "fix-f"])["title"], json!("Fixing f"));
    assert_eq!(
        ok(&["body", "trail", "recall", dir, "file:docs/a.md"])["trails"][0]["name"],
        json!("fix-f")
    );
    assert_eq!(ok(&["body", "trail", "end", dir, "work"])["ended"], json!(true));
    assert_eq!(ok(&["body", "trail", "end", dir, "work"])["ended"], json!(false));
    assert_eq!(
        ok(&["body", "trail", "forget", dir, "file:docs/a.md"])["links_removed"],
        json!(2)
    );
    assert_eq!(
        ok(&["body", "trail", "get", dir, "fix-f"])["steps"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // Refusals.
    let o = nxdb(&["body", "trail", "touch", dir, "work", "exe:rm"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("bad_ref"));
    std::fs::write(&steps, r#"[{"item": "file:a", "evil": 1}]"#).unwrap();
    let o = nxdb(&["body", "trail", "save", dir, "x", "t", steps.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    std::fs::write(&steps, vec![b' '; (1 << 20) + 1]).unwrap();
    let o = nxdb(&["body", "trail", "save", dir, "x", "t", steps.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2), "oversized steps file");
    assert_eq!(nxdb(&["body", "trail", "touch", dir, "work"]).status.code(), Some(2));
    assert!(Body::verify(&d.0).unwrap().checkpoint_matches);
}
