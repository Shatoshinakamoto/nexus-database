// =============================================================================
// File: crates/nxdb/tests/mcp_stdio.rs
// Purpose: End-to-end MCP conformance over a real process (NXDB-19): start `nxdb mcp` with a small store, speak
//          JSON-RPC 2.0 over its stdin/stdout like an MCP client does (initialize, initialized notification,
//          tools/list, tools/call, unknown method), and check the replies and that the server exits at end of input.
// Security: also checks that a hostile path argument is refused through the real binary (CWE-22).
// =============================================================================

use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn mcp_over_stdio() {
    let d = std::env::temp_dir().join(format!("nxdb-mcp-stdio-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let corpus = [
        json!({"id": 1, "l1": "A", "l2": "B", "l3": "c", "shard": "A/B/c/s000", "text": "red apple fruit sweet orchard"}),
        json!({"id": 2, "l1": "A", "l2": "B", "l3": "d", "shard": "A/B/d/s000", "text": "mountain river valley stream"}),
    ]
    .iter()
    .map(|v| v.to_string() + "\n")
    .collect::<String>();
    std::fs::write(d.join("corpus.jsonl"), corpus).unwrap();
    nxdb::store::build(&d.join("corpus.jsonl"), &d.join("store"), 4).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_nxdb"))
        .args(["mcp", "--store"])
        .arg(format!("demo={}", d.join("store").display()))
        .arg("--partitions")
        .arg(d.join("store"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let msgs = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
               "params": {"name": "nxdb_store_query", "arguments": {"store": "demo", "query": "river valley stream"}}}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
               "params": {"name": "nxdb_partition_verify", "arguments": {"file": "parts/../router.nxdbp"}}}),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
               "params": {"name": "nxdb_partition_verify", "arguments": {"file": "router.nxdbp"}}}),
        json!({"jsonrpc": "2.0", "id": 6, "method": "sampling/createMessage"}),
    ];
    let input: String = msgs.iter().map(|m| m.to_string() + "\n").collect();
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let replies: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // Six requests, one notification: six replies, in order.
    assert_eq!(
        replies.iter().map(|r| r["id"].as_i64().unwrap()).collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5, 6]
    );
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-06-18");
    // NXDB-52: 9 read tools; no store write tool without --allow-store-write.
    assert_eq!(replies[1]["result"]["tools"].as_array().unwrap().len(), 9);
    assert_eq!(replies[2]["result"]["structuredContent"]["matches"][0]["id"], 2);
    assert_eq!(replies[3]["result"]["isError"], true);
    assert!(replies[3]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("bad_file_name"));
    assert_eq!(replies[4]["result"]["structuredContent"]["ok"], true);
    assert_eq!(replies[5]["error"]["code"], -32601);
    // The refused call left exactly one audit line on stderr, holding only fixed strings, never the client's path.
    let audit = String::from_utf8(out.stderr).unwrap();
    let lines: Vec<Value> = audit.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["event"], "nxdb_mcp_tool_refused");
    assert_eq!(lines[0]["tool"], "nxdb_partition_verify");
    assert_eq!(lines[0]["code"], "bad_file_name");
    assert!(!audit.contains(".."));
    std::fs::remove_dir_all(&d).unwrap();
}

/// Builds a two-document store in a fresh folder (shared by the NXDB-52 tests below).
fn small_store(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("nxdb-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let a = json!({"id": 1, "l1": "A", "l2": "B", "l3": "c", "shard": "A/B/c/s000", "text": "red apple fruit"});
    let b = json!({"id": 2, "l1": "A", "l2": "B", "l3": "d", "shard": "A/B/d/s000", "text": "river valley stream"});
    std::fs::write(d.join("corpus.jsonl"), format!("{a}\n{b}\n")).unwrap();
    nxdb::store::build(&d.join("corpus.jsonl"), &d.join("store"), 4).unwrap();
    d
}

/// NXDB-52: store write tools over a real process: opt-in flag, budget, audit lines without text.
#[test]
fn mcp_store_writes_over_stdio() {
    let d = small_store("mcp-writes");
    let run = |extra: &[&str], msgs: &[Value]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_nxdb"))
            .args(["mcp", "--store"])
            .arg(format!("demo={}", d.join("store").display()))
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input: String = msgs.iter().map(|m| m.to_string() + "\n").collect();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        let replies: Vec<Value> = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        (out.status.success(), replies, String::from_utf8(out.stderr).unwrap())
    };
    let teach = |id: i64, text: &str| {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
               "params": {"name": "nxdb_teach", "arguments": {"store": "demo", "topic": "A/C", "text": text}}})
    };
    // Without the flag: refused, nothing written.
    let (ok, r, _) = run(&[], &[teach(1, "secret comet words")]);
    assert!(ok);
    assert!(r[0]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("unknown_tool"));
    assert!(!d.join("store").join("edits.journal").exists() && !d.join("store").join("edits.nxdbp").exists());
    // --max-writes without the flag is a usage error.
    let (ok, _, _) = run(&["--max-writes", "3"], &[]);
    assert!(!ok);
    // With the flag and a budget of one write.
    let (ok, r, audit) = run(
        &["--allow-store-write", "--max-writes", "1"],
        &[teach(1, "secret comet words"), teach(2, "another secret text")],
    );
    assert!(ok);
    assert_eq!(r[0]["result"]["isError"], false);
    assert!(r[1]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("write_budget_spent"));
    // Audit: one done line and one refused line, store name and ids only, never the taught text.
    assert!(audit.contains("\"event\":\"nxdb_mcp_store_write\""));
    assert!(audit.contains("\"refused\":\"write_budget_spent\""));
    // One line for the write and one for the refusal: a refusal used to leave a second, general line (C16).
    assert_eq!(audit.lines().count(), 2, "{audit}");
    // The same holds for arguments that do not fit, where the store name is checked before it is logged.
    let mut bad = teach(3, "words");
    bad["params"]["arguments"]["store"] = json!("no/such store");
    let (_, _, audit) = run(&["--allow-store-write"], &[bad]);
    assert!(
        audit.lines().count() == 1 && audit.contains("\"refused\":\"bad_arguments\"") && audit.contains("\"unknown\""),
        "{audit}"
    );
    assert!(!audit.contains("secret"));
    std::fs::remove_dir_all(&d).unwrap();
}

/// NXDB-52: `nxdb store op` over a real process: JSON on stdin, `nxdb-op-v1` on stdout, `--write` required.
#[test]
fn store_op_over_stdio() {
    let d = small_store("store-op");
    let op = |req: Value, write: bool| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_nxdb"));
        c.args(["store", "op"]).arg(d.join("store"));
        if write {
            c.arg("--write");
        }
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(req.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["format"], "nxdb-op-v1");
        assert_eq!(out.status.success(), v["ok"] == true);
        v
    };
    assert_eq!(
        op(json!({"op": "teach", "topic": "A/C", "text": "comet tail"}), false)["error"],
        "read_only"
    );
    let t = op(json!({"op": "teach", "topic": "A/C", "text": "comet tail"}), true);
    let id = t["result"]["id"].as_u64().unwrap();
    assert_eq!(op(json!({"op": "stats"}), false)["result"]["documents"], 3);
    assert_eq!(op(json!({"op": "forget", "id": id}), true)["ok"], true);
    assert_eq!(op(json!({"op": "stats"}), false)["result"]["documents"], 2);
    std::fs::remove_dir_all(&d).unwrap();
}
