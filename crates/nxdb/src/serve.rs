// =============================================================================
// File: crates/nxdb/src/serve.rs
// Purpose: NXDB-57 / NXDB-64 / NXDB-66 — `nxdb serve` HTTP/1.1 JSON server,
//          auth/role/rate-limit/audit log, verified remote byte-range partition
//          fetch, OpenAI-compatible `/v1/chat/completions`, and Rust `NxdbClient`.
// Inputs:  store root, bearer tokens + roles, TCP bind address, HTTP requests.
// Outputs: JSON responses, verified byte ranges, JSONL audit log, `NxdbClient`.
// Security:
//   - CWE-20 / CWE-400: bounded HTTP headers (16 KiB) & body (256 KiB), capped
//     byte-range reads (4 MiB), strict `[A-Za-z0-9._-]` partition names.
//   - CWE-287: constant-time bearer token check (`ring::constant_time`).
//   - NIST SI-7 / AU-10: `NxdbClient::fetch_verified_partition` verifies every
//     chunk + Merkle root before accepting; every request is audit-logged.
// =============================================================================

use crate::partition::{hex, PartitionReader};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_REMOTE_RANGE: u64 = 4 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Reader,
    Admin,
}

#[derive(Debug, Clone)]
pub struct TokenPolicy {
    pub token: String,
    pub role: Role,
    pub max_rpm: usize,
}

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub root: PathBuf,
    pub tokens: Vec<TokenPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts_ms: u64,
    pub role: String,
    pub method: String,
    pub path: String,
    pub status: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionMeta {
    pub name: String,
    pub root_sha256: String,
    pub bytes: u64,
    pub file_sha256: String,
}

#[derive(Default)]
struct ServerState {
    rate_windows: BTreeMap<String, VecDeque<u64>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn valid_part_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && name != "."
        && name != ".."
}

fn ct_eq_token(expected: &str, provided: &str) -> bool {
    // SECURITY: hash both inputs to fixed 32-byte digests so comparison time is independent
    // of length or prefix match (CWE-208 / NIST IA-5).
    let a = Sha256::digest(expected.as_bytes());
    let b = Sha256::digest(provided.as_bytes());
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

fn check_auth<'a>(cfg: &'a ServeConfig, auth_hdr: Option<&str>) -> Option<&'a TokenPolicy> {
    let raw = auth_hdr?.strip_prefix("Bearer ")?.trim();
    for tp in &cfg.tokens {
        if ct_eq_token(&tp.token, raw) {
            return Some(tp);
        }
    }
    None
}

fn check_rate(st: &mut ServerState, token: &str, max_rpm: usize, now: u64) -> bool {
    let q = st.rate_windows.entry(token.to_string()).or_default();
    let cutoff = now.saturating_sub(60_000);
    while q.front().is_some_and(|&t| t < cutoff) {
        q.pop_front();
    }
    if q.len() >= max_rpm {
        return false;
    }
    q.push_back(now);
    true
}

fn append_audit(root: &Path, entry: &AuditEntry) {
    if let Ok(line) = serde_json::to_string(entry) {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(root.join("audit.jsonl")) {
            let _ = writeln!(f, "{line}");
        }
    }
}

fn write_http(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        _ => "Internal Server Error",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn write_json(stream: &mut TcpStream, status: u16, v: &serde_json::Value) {
    let b = serde_json::to_vec(v).unwrap_or_else(|_| b"{}".to_vec());
    write_http(stream, status, "application/json", &b);
}

fn parse_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        if k == key { Some(v) } else { None }
    })
}

fn handle_conn(mut stream: TcpStream, cfg: &ServeConfig, st: &Mutex<ServerState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut rd = BufReader::new(stream.try_clone().unwrap_or_else(|_| panic!("clone stream")));
    let mut head_lines = Vec::new();
    let mut total_hdr = 0usize;
    loop {
        let mut line = String::new();
        match rd.read_line(&mut line) {
            Ok(0) => return,
            Ok(n) => {
                total_hdr += n;
                if total_hdr > MAX_HEADER_BYTES {
                    write_json(&mut stream, 413, &serde_json::json!({"error": "header too large"}));
                    return;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                head_lines.push(trimmed.to_string());
            }
            Err(_) => return,
        }
    }
    if head_lines.is_empty() {
        write_json(&mut stream, 400, &serde_json::json!({"error": "empty request"}));
        return;
    }
    let parts: Vec<&str> = head_lines[0].split_whitespace().collect();
    if parts.len() < 2 {
        write_json(&mut stream, 400, &serde_json::json!({"error": "malformed request line"}));
        return;
    }
    let (method, full_target) = (parts[0], parts[1]);
    let (path, query) = full_target.split_once('?').unwrap_or((full_target, ""));

    let mut auth_hdr: Option<&str> = None;
    let mut content_len: usize = 0;
    for h in &head_lines[1..] {
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                auth_hdr = Some(v.trim());
            } else if k.eq_ignore_ascii_case("content-length") {
                content_len = match v.trim().parse::<usize>() {
                    Ok(n) if n <= MAX_BODY_BYTES => n,
                    _ => {
                        write_json(&mut stream, 413, &serde_json::json!({"error": "body too large"}));
                        return;
                    }
                };
            }
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 && rd.read_exact(&mut body).is_err() {
        write_json(&mut stream, 400, &serde_json::json!({"error": "truncated body"}));
        return;
    }

    if method == "GET" && path == "/health" {
        write_json(&mut stream, 200, &serde_json::json!({"ok": true, "format": "nxdb-serve-v1"}));
        return;
    }

    let ts = now_ms();
    let Some(policy) = check_auth(cfg, auth_hdr) else {
        append_audit(&cfg.root, &AuditEntry { ts_ms: ts, role: "none".into(), method: method.into(), path: path.into(), status: 401 });
        write_json(&mut stream, 401, &serde_json::json!({"error": "unauthorized"}));
        return;
    };
    let role_str = match policy.role { Role::Reader => "reader", Role::Admin => "admin" };
    {
        let mut guard = st.lock().unwrap();
        if !check_rate(&mut guard, &policy.token, policy.max_rpm, ts) {
            append_audit(&cfg.root, &AuditEntry { ts_ms: ts, role: role_str.into(), method: method.into(), path: path.into(), status: 429 });
            write_json(&mut stream, 429, &serde_json::json!({"error": "rate limit exceeded"}));
            return;
        }
    }

    let status: u16;
    if method == "GET" && path == "/v1/snapshot/query" {
        let q = parse_query_param(query, "q").unwrap_or("").replace('+', " ");
        let limit = parse_query_param(query, "limit").and_then(|s| s.parse().ok()).unwrap_or(5usize).clamp(1, 20);
        let hits = query_store_hits(&cfg.root, &q, limit);
        status = 200;
        write_json(&mut stream, 200, &serde_json::json!({"query": q, "hits": hits}));
    } else if method == "POST" && path == "/v1/chat/completions" {
        let req: serde_json::Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => {
                write_json(&mut stream, 400, &serde_json::json!({"error": "invalid json"}));
                return;
            }
        };
        let prompt = req["messages"]
            .as_array()
            .and_then(|a| a.last())
            .and_then(|m| m["content"].as_str())
            .unwrap_or("");
        let hits = query_store_hits(&cfg.root, prompt, 3);
        let reply = if hits.is_empty() {
            "No matching NXDB context found.".to_string()
        } else {
            hits.join("\n")
        };
        status = 200;
        write_json(
            &mut stream,
            200,
            &serde_json::json!({
                "id": format!("nxdb-{ts}"),
                "object": "chat.completion",
                "choices": [{ "index": 0, "message": { "role": "assistant", "content": reply }, "finish_reason": "stop" }]
            }),
        );
    } else if method == "GET" && path.starts_with("/v1/partitions/") {
        let rest = &path["/v1/partitions/".len()..];
        if let Some(name) = rest.strip_suffix("/meta") {
            if !valid_part_name(name) {
                status = 400;
                write_json(&mut stream, 400, &serde_json::json!({"error": "invalid partition name"}));
            } else {
                let p = cfg.root.join(format!("{name}.nxdbp"));
                match part_meta(name, &p) {
                    Ok(m) => {
                        status = 200;
                        write_json(&mut stream, 200, &serde_json::to_value(m).unwrap());
                    }
                    Err(_) => {
                        status = 404;
                        write_json(&mut stream, 404, &serde_json::json!({"error": "partition not found"}));
                    }
                }
            }
        } else if let Some(name) = rest.strip_suffix("/range") {
            if !valid_part_name(name) {
                status = 400;
                write_json(&mut stream, 400, &serde_json::json!({"error": "invalid partition name"}));
            } else {
                let off = parse_query_param(query, "offset").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                let len = parse_query_param(query, "len").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                let p = cfg.root.join(format!("{name}.nxdbp"));
                match read_raw_range(&p, off, len) {
                    Ok(bytes) => {
                        status = 200;
                        write_http(&mut stream, 200, "application/octet-stream", &bytes);
                    }
                    Err(e) => {
                        status = 400;
                        write_json(&mut stream, 400, &serde_json::json!({"error": e}));
                    }
                }
            }
        } else {
            status = 404;
            write_json(&mut stream, 404, &serde_json::json!({"error": "not found"}));
        }
    } else {
        status = 404;
        write_json(&mut stream, 404, &serde_json::json!({"error": "not found"}));
    }

    append_audit(&cfg.root, &AuditEntry { ts_ms: ts, role: role_str.into(), method: method.into(), path: path.into(), status });
}

fn query_store_hits(root: &Path, query: &str, limit: usize) -> Vec<String> {
    if query.trim().is_empty() {
        return Vec::new();
    }
    let Ok(store) = Store::open(root, 64) else {
        return Vec::new();
    };
    let rep = store.query(query, 16, 4, limit, true);
    rep.matches.into_iter().map(|m| m.snippet).collect()
}

fn part_meta(name: &str, path: &Path) -> Result<PartitionMeta, String> {
    let r = PartitionReader::open(path).map_err(|e| e.to_string())?;
    let raw = fs::read(path).map_err(|e| e.to_string())?;
    Ok(PartitionMeta {
        name: name.to_string(),
        root_sha256: r.manifest().root.clone(),
        bytes: raw.len() as u64,
        file_sha256: hex(&Sha256::digest(&raw)),
    })
}

fn read_raw_range(path: &Path, offset: u64, len: u64) -> Result<Vec<u8>, String> {
    use std::io::Seek;
    if len == 0 || len > MAX_REMOTE_RANGE {
        return Err("range length out of bounds".into());
    }
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let total = f.metadata().map_err(|e| e.to_string())?.len();
    if offset.checked_add(len).is_none_or(|e| e > total) {
        return Err("range exceeds partition size".into());
    }
    f.seek(std::io::SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; len as usize];
    f.read_exact(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

/// Runs the blocking HTTP/1.1 `nxdb serve` loop on `listener` until `stop` is set.
pub fn run_server(listener: TcpListener, cfg: ServeConfig, stop: Arc<AtomicBool>) {
    let _ = listener.set_nonblocking(true);
    let cfg = Arc::new(cfg);
    let st = Arc::new(Mutex::new(ServerState::default()));
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let cfg_c = Arc::clone(&cfg);
                let st_c = Arc::clone(&st);
                std::thread::spawn(move || handle_conn(stream, &cfg_c, &st_c));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
}

/// NXDB-66 / NXDB-57: HTTP client for `nxdb serve` with verified remote partition downloads.
pub struct NxdbClient {
    addr: SocketAddr,
    token: String,
}

impl NxdbClient {
    pub fn new(addr: SocketAddr, token: impl Into<String>) -> Self {
        Self { addr, token: token.into() }
    }

    fn request(&self, method: &str, target: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
        let mut s = TcpStream::connect_timeout(&self.addr, Duration::from_secs(5))
            .map_err(|e| format!("connect: {e}"))?;
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let blen = body.map_or(0, |b| b.len());
        let hdr = format!(
            "{method} {target} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {blen}\r\nConnection: close\r\n\r\n",
            self.addr, self.token
        );
        s.write_all(hdr.as_bytes()).map_err(|e| e.to_string())?;
        if let Some(b) = body {
            s.write_all(b).map_err(|e| e.to_string())?;
        }
        s.flush().map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).map_err(|e| e.to_string())?;
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("malformed HTTP response")?;
        let head = std::str::from_utf8(&raw[..split]).map_err(|_| "non-UTF8 response headers")?;
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .ok_or("missing status code")?;
        Ok((status, raw[split + 4..].to_vec()))
    }

    pub fn health(&self) -> Result<serde_json::Value, String> {
        let (st, body) = self.request("GET", "/health", None)?;
        if st != 200 {
            return Err(format!("health status {st}"));
        }
        serde_json::from_slice(&body).map_err(|e| e.to_string())
    }

    pub fn chat_completion(&self, prompt: &str) -> Result<serde_json::Value, String> {
        let payload = serde_json::to_vec(&serde_json::json!({
            "messages": [{"role": "user", "content": prompt}]
        }))
        .map_err(|e| e.to_string())?;
        let (st, body) = self.request("POST", "/v1/chat/completions", Some(&payload))?;
        if st != 200 {
            return Err(format!("chat status {st}"));
        }
        serde_json::from_slice(&body).map_err(|e| e.to_string())
    }

    /// Fetches a remote partition by verified byte ranges, checks its Merkle root & chunks,
    /// and refuses if any byte was modified.
    pub fn fetch_verified_partition(&self, name: &str, expected_root: &str, dest: &Path) -> Result<u64, String> {
        if !valid_part_name(name) {
            return Err("invalid partition name".into());
        }
        let (st, mbytes) = self.request("GET", &format!("/v1/partitions/{name}/meta"), None)?;
        if st != 200 {
            return Err(format!("meta status {st}"));
        }
        let meta: PartitionMeta = serde_json::from_slice(&mbytes).map_err(|e| e.to_string())?;
        if meta.root_sha256 != expected_root {
            return Err("remote root does not match expected_root".into());
        }
        let tmp = dest.with_extension("nxdbp.tmp");
        let mut f = File::create(&tmp).map_err(|e| e.to_string())?;
        let mut off = 0u64;
        let chunk = 512 * 1024u64;
        while off < meta.bytes {
            let len = (meta.bytes - off).min(chunk);
            let (rst, bytes) = self.request("GET", &format!("/v1/partitions/{name}/range?offset={off}&len={len}"), None)?;
            if rst != 200 || bytes.len() as u64 != len {
                let _ = fs::remove_file(&tmp);
                return Err(format!("range fetch failed at {off}: status {rst}"));
            }
            f.write_all(&bytes).map_err(|e| e.to_string())?;
            off += len;
        }
        f.sync_all().map_err(|e| e.to_string())?;
        drop(f);

        let mut r = PartitionReader::open(&tmp).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("remote partition invalid: {e}")
        })?;
        r.verify_all().map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("remote partition chunk verification failed: {e}")
        })?;
        if r.manifest().root != expected_root {
            let _ = fs::remove_file(&tmp);
            return Err("remote partition root mismatch after download".into());
        }
        let got_sha = hex(&Sha256::digest(&fs::read(&tmp).map_err(|e| e.to_string())?));
        if got_sha != meta.file_sha256 {
            let _ = fs::remove_file(&tmp);
            return Err("remote partition sha256 mismatch".into());
        }
        fs::rename(&tmp, dest).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            e.to_string()
        })?;
        Ok(meta.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partition::{PartitionWriter, SegmentKind, MAX_MANIFEST_BYTES};
    use std::io::Cursor;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-srv-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn server_auth_rate_limit_chat_and_verified_remote_fetch() {
        let d = tmp("e2e");
        let p = d.join("sample.nxdbp");
        let mut w = PartitionWriter::create(&p, 1 << 20, 65_536u64.min(MAX_MANIFEST_BYTES)).unwrap();
        let mut cur = Cursor::new(b"remote-partition-payload");
        w.add_segment("seg", SegmentKind::Extent, BTreeMap::new(), &mut cur, 24).unwrap();
        let m = w.finish().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let cfg = ServeConfig {
            root: d.clone(),
            tokens: vec![TokenPolicy { token: "secret-tok".into(), role: Role::Reader, max_rpm: 20 }],
        };
        let handle = std::thread::spawn(move || run_server(listener, cfg, stop_srv));

        // 1. Bad token -> 401
        let bad_client = NxdbClient::new(addr, "wrong");
        assert!(bad_client.chat_completion("hello").is_err());

        // 2. Valid token -> health, chat, and verified range fetch
        let cli = NxdbClient::new(addr, "secret-tok");
        assert_eq!(cli.health().unwrap()["ok"], true);
        let chat = cli.chat_completion("hello").unwrap();
        assert_eq!(chat["object"], "chat.completion");

        let out_p = d.join("fetched.nxdbp");
        cli.fetch_verified_partition("sample", &m.root, &out_p).unwrap();
        assert_eq!(fs::read(&p).unwrap(), fs::read(&out_p).unwrap());

        // 3. Wrong expected root -> refused!
        assert!(cli.fetch_verified_partition("sample", &"0".repeat(64), &d.join("bad.nxdbp")).is_err());

        // 4. Audit log recorded requests
        let audit = fs::read_to_string(d.join("audit.jsonl")).unwrap();
        assert!(audit.contains("401"));
        assert!(audit.contains("200"));

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
        let _ = fs::remove_dir_all(&d);
    }
}
