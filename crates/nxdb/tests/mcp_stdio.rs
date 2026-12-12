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
    assert_eq!(replies[1]["result"]["tools"].as_array().unwrap().len(), 7);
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
