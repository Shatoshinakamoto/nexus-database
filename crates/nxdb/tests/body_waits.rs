//! File: crates/nxdb/tests/body_waits.rs
//!
//! Purpose: NXDB-58.30 (plan section 2.16): nexus-embodb's EMB-30 learned-waits tool flow (`wait_observe`,
//! `wait_recommend` in crates/nexus-embodb/src/mcp.rs, the WaitBook assertions of tests/part2.rs) mirrored on
//! `nxdb mcp` with the same tool names, arguments and answers, and the `nxdb body wait ...` CLI. Plus the NXDB parts:
//! settle times live in the body's hash-chained journal (a read-only server sees another writer's samples; history
//! answers "what wait would have been used then"; verify replays them).
//!
//! Security tests: OWASP LLM06 / NIST AC-6 (the write tool hidden and refused without --allow-write), CWE-20 (bad
//! app names, edge keys and times refused before anything is written), CWE-209 (fixed codes).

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
    let d = std::env::temp_dir().join(format!("nxdb-waits-{name}-{}", std::process::id()));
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

/// embodb's MCP waits flow and answers: observe 40, 50, 420 ms on one edge, recommend 65 ms (p95 of 3 = the middle
/// sample, + 15), one more sample lifts p95 to >= 420; out-of-range times and bad names refused with fixed codes.
#[test]
fn mcp_wait_tools_answer_as_embodb() {
    let d = tmp("mcp");
    Body::create(&d.0).unwrap();
    {
        let s = server(&d.0, true);
        let n = names(&s);
        assert!(n.contains(&"wait_recommend".to_string()) && n.contains(&"wait_observe".to_string()));
        let empty = call(
            &s,
            "wait_recommend",
            json!({"app": "browser", "edge_key": "open-dialog"}),
        );
        assert_eq!(
            empty,
            json!({"app": "browser", "edge_key": "open-dialog", "wait_ms": 250, "p50_ms": 250, "p95_ms": 250,
                   "sample_count": 0})
        );
        for ms in [40, 50, 420] {
            assert_eq!(
                call(
                    &s,
                    "wait_observe",
                    json!({"app": "browser", "edge_key": "open-dialog", "settle_ms": ms})
                ),
                json!({"recorded": true})
            );
        }
        let w = call(
            &s,
            "wait_recommend",
            json!({"app": "browser", "edge_key": "open-dialog"}),
        );
        assert_eq!(
            w,
            json!({"app": "browser", "edge_key": "open-dialog", "wait_ms": 65, "p50_ms": 50, "p95_ms": 50,
                   "sample_count": 3})
        );
        call(
            &s,
            "wait_observe",
            json!({"app": "browser", "edge_key": "open-dialog", "settle_ms": 430}),
        );
        let w2 = call(
            &s,
            "wait_recommend",
            json!({"app": "browser", "edge_key": "open-dialog"}),
        );
        assert!(w2["p95_ms"].as_u64().unwrap() >= 420);
        // SECURITY: the schema refuses a time outside 1..=10,000 ms and an app outside the allow-list; the faculty
        // refuses an edge key with a control character (CWE-20), each with a fixed code (CWE-209).
        for args in [
            json!({"app": "browser", "edge_key": "e", "settle_ms": 0}),
            json!({"app": "browser", "edge_key": "e", "settle_ms": 10_001}),
            json!({"app": "bad app", "edge_key": "e", "settle_ms": 5}),
            json!({"app": "browser", "edge_key": "e", "settle_ms": 5, "extra": 1}),
        ] {
            assert!(call(&s, "wait_observe", args.clone())["error"].is_string(), "{args}");
        }
        assert_eq!(
            call(
                &s,
                "wait_observe",
                json!({"app": "browser", "edge_key": "a\nb", "settle_ms": 5})
            ),
            json!({"error": "bad_edge"})
        );
    }
    assert_eq!(
        Body::open(&d.0).unwrap().status().unwrap().seq,
        4,
        "refusals left no record"
    );
    // Read-only: the write tool is hidden and refused.
    let ro = server(&d.0, false);
    assert!(!names(&ro).contains(&"wait_observe".to_string()));
    assert!(call(
        &ro,
        "wait_observe",
        json!({"app": "a", "edge_key": "e", "settle_ms": 5})
    )["error"]
        .is_string());
    assert!(Body::verify(&d.0).unwrap().checkpoint_matches);
}

/// A read-only server sees settle times another process writes.
#[test]
fn read_only_server_sees_new_samples() {
    let d = tmp("ro");
    drop(Body::create(&d.0).unwrap());
    let ro = server(&d.0, false);
    let ask = || {
        call(
            &ro,
            "wait_recommend",
            json!({"app": "calc", "edge_key": "click:button:="}),
        )
    };
    assert_eq!(ask()["sample_count"], json!(0));
    let mut w = Body::open_rw(&d.0).unwrap();
    w.wait_observe("calc", "click:button:=", 300).unwrap();
    drop(w);
    assert_eq!(ask()["wait_ms"], json!(315));
}

/// `nxdb body wait ...`: observe (prints the new recommendation), recommend now and before the samples through
/// history; bad input refused with its code (exit 1) or a usage error (exit 2).
#[test]
fn cli_wait_commands() {
    let d = tmp("cli");
    drop(Body::create(&d.0).unwrap());
    let dir = d.0.to_str().unwrap();
    let nxdb = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_nxdb")).args(args).output().unwrap();
    let ok = |args: &[&str]| -> Value {
        let o = nxdb(args);
        assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice(&o.stdout).unwrap()
    };
    assert_eq!(
        ok(&["body", "wait", "observe", dir, "mail", "click:Send", "200"])["wait_ms"],
        json!(215)
    );
    assert_eq!(
        ok(&["body", "wait", "observe", dir, "mail", "click:Send", "100"])["sample_count"],
        json!(2)
    );
    assert_eq!(
        ok(&["body", "wait", "recommend", dir, "mail", "click:Send"])["p95_ms"],
        json!(100)
    );
    let then = ok(&[
        "body",
        "wait",
        "recommend",
        dir,
        "mail",
        "click:Send",
        "--at",
        "2020-01-01T00:00:00Z",
    ]);
    assert_eq!(then["wait_ms"], json!(250), "no samples then");
    // Refusals.
    let o = nxdb(&["body", "wait", "observe", dir, "", "click:Send", "5"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("bad_app"));
    assert_eq!(
        nxdb(&["body", "wait", "observe", dir, "mail", "e", "0"]).status.code(),
        Some(2)
    );
    assert_eq!(
        nxdb(&["body", "wait", "observe", dir, "mail", "e", "10001"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        nxdb(&["body", "wait", "observe", dir, "mail", "e", "x"]).status.code(),
        Some(2)
    );
    assert_eq!(
        nxdb(&["body", "wait", "observe", dir, "mail", "e"]).status.code(),
        Some(2)
    );
    assert_eq!(Body::open(&d.0).unwrap().status().unwrap().seq, 2);
    assert!(Body::verify(&d.0).unwrap().checkpoint_matches);
}
