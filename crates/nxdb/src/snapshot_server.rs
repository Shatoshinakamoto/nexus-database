// =============================================================================
// File: crates/nxdb/src/snapshot_server.rs
// Purpose: NXDB-57, the read-only snapshot endpoint (`nxdb snapshot serve`). Serves one snapshot folder
//          (snapshot.rs) over plain HTTP/1.1 on loopback, with exactly these routes and no others:
//            GET  /v1/snapshot/manifest            the manifest partition (snapshot.nxdbp)
//            GET  /v1/snapshot/signature           its detached signature (404 when unsigned)
//            GET  /v1/snapshot/files/<listed path> one byte range (Range: bytes=A-B, at most 8 MiB) of a listed file
//            POST /v1/query    {"q", "limit"?, "k"?, "max_sketch"?}       routed exact matches (store query)
//            POST /v1/context  {"q", "budget"?, "partitions"?, "chunks"?} composed context (NXDB-6 / NXDB-39)
//          Remote readers either fetch partitions by range and check them (snapshot::open_remote) or ask for a
//          whole per-prompt context in one round trip (DBA-12: per-prompt retrieval remote, never per-token data).
// Inputs:  HTTP requests from any local process or, through a TLS tunnel, from the public (UNTRUSTED: every
//          field parsed with caps); a snapshot folder checked in full before serving; an optional users file.
// Outputs: HTTP responses (JSON or raw file bytes of listed files); one access line per request on stderr
//          (time, client, user, method, route, status; never tokens or question text), also for a request refused
//          while it was being read; connections refused because the server is full are counted in one line per 10 s
//          at most (CWE-778, CWE-779).
// Security controls (owner's public-gateway rules of 2026-12-07; NIST AC-3, AC-6, SC-5, SI-10, AU-3):
//   - Read only: no route writes, teaches, forgets or researches; files are only those the manifest lists
//     (allow-listed names, never a path from the request joined to the folder: CWE-22).
//   - Loopback bind only: plain HTTP never leaves the machine. Public use goes through a TLS terminator / tunnel
//     (Cloudflare Tunnel, owner decision O-1 HTTPS) that connects to this loopback port.
//   - Identity: with a users file every request needs `Authorization: Bearer <token>`; the file holds only SHA-256
//     hashes of tokens (CWE-256, CWE-522). `--public` refuses to start without one (signed-in identity for public
//     gateways). Tokens are compared by hash lookup, never logged.
//   - Caps: total connections, connections per client address, concurrent requests per user, request head 16 KiB,
//     body 64 KiB + 1 KiB, range 8 MiB, header and read timeouts (CWE-400, CWE-770, slowloris).
//   - Rate limiting (toggleable): fixed one-minute windows per client address and per user; over the limit -> 429 with
//     the seconds until the window ends (`Retry-After`), which the client of snapshot.rs follows.
//     Behind a tunnel every client is 127.0.0.1, so the client address may be taken from one named header
//     (e.g. CF-Connecting-IP) - only when the operator names it, and only if it parses as an IP (CWE-290, CWE-348).
//   - Request smuggling (CWE-444): Transfer-Encoding refused, one Content-Length only, one request per connection.
//   - Errors are fixed JSON codes, never internals or file contents (CWE-209); stored text in answers is JSON-encoded
//     and responses carry `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
//   - The child-safety guard: this endpoint returns stored retrieval text, not model output; model routes are
//     NXDB-64 and must run the locked guard there.
// Limits (honest): no TLS, no HTTP/2, no keep-alive (one request per connection), accounts are a static token file
//          (rotation = edit the file and restart). See docs/features/snapshot-sharing.md.
// Dependencies: snapshot.rs, store.rs, compose.rs; serde, serde_json, sha2 (pinned); std::net only.
// =============================================================================

use crate::audit_chain::stderr_line;
use crate::compose::{self, ComposeCfg};
use crate::partition;
use crate::snapshot::{self, Manifest, SnapFile, MANIFEST_FILE, MAX_RANGE, SIG_FILE};
use crate::store::Store;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Largest request head.
const MAX_HEAD: usize = 16 << 10;
/// Largest request body (a 64 KiB question plus its JSON).
pub const MAX_BODY: usize = (64 << 10) + 1024;
/// At most one line per this time for connections refused because the server is full.
const BUSY_LINE_EVERY: Duration = Duration::from_secs(10);
/// Most entries kept in a rate-limit table before old windows are dropped (CWE-770).
const MAX_RATE_KEYS: usize = 100_000;
/// Most users in a users file.
const MAX_USERS: usize = 10_000;
/// Rate-limit window.
const WINDOW: Duration = Duration::from_secs(60);

/// Server settings.
#[derive(Debug, Clone)]
pub struct ServeCfg {
    /// Listen address; must be loopback.
    pub bind: SocketAddr,
    /// Connections served at once (others get 503).
    pub max_conns: usize,
    /// Connections at once per client address.
    pub max_conns_per_ip: usize,
    /// Requests at once per signed-in user.
    pub max_inflight_per_user: usize,
    /// Rate limiting on (per-minute limits below) or off.
    pub rate_limit: bool,
    pub per_ip_per_min: u32,
    pub per_user_per_min: u32,
    /// Users by SHA-256 (hex) of their token; None = no identity required (local use only).
    pub users: Option<HashMap<String, String>>,
    /// Public gateway: identity required.
    pub public: bool,
    /// Header naming the real client address (set by the operator's tunnel), lower case; None = socket address.
    pub client_ip_header: Option<String>,
    /// Socket read / write timeout.
    pub timeout: Duration,
    /// Print one access line per request to stderr.
    pub log: bool,
}

impl Default for ServeCfg {
    fn default() -> Self {
        ServeCfg {
            bind: SocketAddr::from(([127, 0, 0, 1], 8457)),
            max_conns: 64,
            max_conns_per_ip: 16,
            max_inflight_per_user: 4,
            rate_limit: true,
            per_ip_per_min: 1200,
            per_user_per_min: 1200,
            users: None,
            public: false,
            client_ip_header: None,
            timeout: Duration::from_secs(10),
            log: true,
        }
    }
}

/// Reads a users file: lines `NAME SHA256-OF-TOKEN` (`#` comments, blank lines). Names: 1..64 of A-Z a-z 0-9 . _ -.
///
/// Security: only token hashes are stored (CWE-256); size and count capped (CWE-400); a file that other accounts can
/// change is refused, because a line added there would let its writer in (CWE-732; same rule as the tenants file).
pub fn read_users(path: &Path) -> Result<HashMap<String, String>, String> {
    let mut text = String::new();
    let f = File::open(path).map_err(|_| "cannot read the users file".to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SECURITY: asked of the open file, so it is about exactly the lines that are read (CWE-367, CWE-732).
        let mode = f
            .metadata()
            .map_err(|_| "cannot read the users file".to_string())?
            .permissions()
            .mode();
        if mode & 0o022 != 0 {
            return Err(
                "the users file is writable by group or others; run chmod 600 on it and check its lines".into(),
            );
        }
    }
    f.take(1 << 20)
        .read_to_string(&mut text)
        .map_err(|_| "cannot read the users file".to_string())?;
    let mut out = HashMap::new();
    for (i, l) in text.lines().enumerate() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let (name, hash) = l
            .split_once(' ')
            .ok_or(format!("users file line {}: NAME HASH", i + 1))?;
        let hash = hash.trim();
        let name_ok =
            (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        let hash_ok = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !name_ok || !hash_ok {
            return Err(format!(
                "users file line {}: NAME (A-Z a-z 0-9 . _ -) and 64 lowercase hex",
                i + 1
            ));
        }
        out.insert(hash.to_string(), name.to_string());
        if out.len() > MAX_USERS {
            return Err("too many users".into());
        }
    }
    if out.is_empty() {
        return Err("the users file lists nobody".into());
    }
    Ok(out)
}

/// A new random token (32 bytes from the OS CSPRNG, hex) and the SHA-256 line part for the users file.
pub fn new_token() -> Result<(String, String), String> {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 32];
    // SECURITY: CSPRNG (NIST SP 800-90A source via ring / getrandom), never a PRNG (CWE-338).
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| "no randomness".to_string())?;
    let t = partition::hex(&b);
    let h = partition::hex(&Sha256::digest(t.as_bytes()));
    Ok((t, h))
}

/// Fixed one-minute windows per key.
struct Limiter {
    map: Mutex<HashMap<String, (Instant, u32)>>,
}

impl Limiter {
    fn new() -> Limiter {
        Limiter {
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Counts one request for `key`. `Err` holds the whole seconds until the window of this key ends when `limit` is
    /// already reached (sent as `Retry-After`, so that a client waits as long as it must and not longer).
    fn take(&self, key: &str, limit: u32) -> Result<(), u64> {
        let Ok(mut m) = self.map.lock() else {
            return Err(WINDOW.as_secs());
        };
        let now = Instant::now();
        if m.len() >= MAX_RATE_KEYS {
            // SECURITY: bounded table (CWE-770): drop finished windows; if still full, refuse (fail closed).
            m.retain(|_, (t, _)| now.duration_since(*t) < WINDOW);
            if m.len() >= MAX_RATE_KEYS {
                return Err(WINDOW.as_secs());
            }
        }
        let e = m.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(e.0) >= WINDOW {
            *e = (now, 0);
        }
        if e.1 >= limit {
            // One second more than the rounded-down rest, so the wait ends after the window and not just before it.
            return Err(WINDOW.saturating_sub(now.duration_since(e.0)).as_secs() + 1);
        }
        e.1 += 1;
        Ok(())
    }
}

/// Counted slots per key (connections per address, requests per user), released by the guard.
struct Slots {
    map: Mutex<HashMap<String, usize>>,
}

struct SlotGuard<'a> {
    slots: &'a Slots,
    key: String,
}

impl Slots {
    fn take(&self, key: &str, max: usize) -> Option<SlotGuard<'_>> {
        let mut m = self.map.lock().ok()?;
        let n = m.entry(key.to_string()).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(SlotGuard {
            slots: self,
            key: key.to_string(),
        })
    }
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut m) = self.slots.map.lock() {
            if let Some(n) = m.get_mut(&self.key) {
                *n -= 1;
                if *n == 0 {
                    m.remove(&self.key);
                }
            }
        }
    }
}

/// Shared server state.
struct State {
    dir: PathBuf,
    store: Store,
    files: HashMap<String, SnapFile>,
    cfg: ServeCfg,
    conns: AtomicUsize,
    ip_conns: Slots,
    user_inflight: Slots,
    ip_rate: Limiter,
    user_rate: Limiter,
}

/// A parsed request. While `read_req` works it holds what is known so far, so a refused request can be logged.
#[derive(Default)]
struct Req {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

/// A response.
struct Resp {
    status: u16,
    ctype: &'static str,
    extra: String,
    body: Vec<u8>,
}

fn err(status: u16, code: &str) -> Resp {
    Resp {
        status,
        ctype: "application/json",
        extra: String::new(),
        body: json!({ "error": code }).to_string().into_bytes(),
    }
}

/// Answer `status` (429 or 503) with the seconds to wait (`Retry-After`), which `nxdb` clients follow before they ask
/// again.
fn wait_first(status: u16, code: &str, seconds: u64) -> Resp {
    Resp {
        extra: format!("Retry-After: {seconds}\r\n"),
        ..err(status, code)
    }
}

fn ok_json(v: &Value) -> Resp {
    Resp {
        status: 200,
        ctype: "application/json",
        extra: String::new(),
        body: serde_json::to_vec(v).unwrap_or_default(),
    }
}

fn reason(s: u16) -> &'static str {
    match s {
        200 => "OK",
        206 => "Partial Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn write_resp(s: &mut TcpStream, r: &Resp) {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n{}Connection: close\r\n\r\n",
        r.status,
        reason(r.status),
        r.ctype,
        r.body.len(),
        r.extra
    );
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(&r.body);
    let _ = s.flush();
}

/// Reads one request with caps into `req`. Err carries the response to send; Err(None) means that the client left, or
/// stayed silent until the timeout, without sending anything (a port check), so there is no request to answer or log.
fn read_req(s: &mut TcpStream, req: &mut Req) -> Result<(), Option<Resp>> {
    let err = |status, code| Some(err(status, code));
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let head_end;
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = i + 4;
            break;
        }
        // SECURITY: head capped (CWE-400); the socket's read timeout bounds slow senders.
        if buf.len() > MAX_HEAD {
            return Err(err(431, "head_too_large"));
        }
        let n = match s.read(&mut chunk) {
            Ok(0) | Err(_) if buf.is_empty() => return Err(None),
            Ok(0) => return Err(err(400, "closed")),
            Ok(n) => n,
            Err(_) => return Err(err(400, "read")),
        };
        buf.extend_from_slice(&chunk[..n]);
    }
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| err(400, "bad_head"))?;
    let mut lines = head.split("\r\n");
    let rl = lines.next().ok_or_else(|| err(400, "bad_head"))?;
    let mut p = rl.split(' ');
    let (method, target, ver) = match (p.next(), p.next(), p.next(), p.next()) {
        (Some(m), Some(t), Some(v), None) => (m, t, v),
        _ => return Err(err(400, "bad_request_line")),
    };
    if ver != "HTTP/1.1" && ver != "HTTP/1.0" {
        return Err(err(400, "bad_version"));
    }
    req.method = method.to_string();
    req.target = target.to_string();
    let headers = &mut req.headers;
    for l in lines.filter(|l| !l.is_empty()) {
        let (k, v) = l.split_once(':').ok_or_else(|| err(400, "bad_header"))?;
        if k.is_empty() || k.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(err(400, "bad_header"));
        }
        headers.push((k.to_ascii_lowercase(), v.trim().to_string()));
        if headers.len() > 64 {
            return Err(err(431, "too_many_headers"));
        }
    }
    // SECURITY: request smuggling (CWE-444): no chunked bodies, exactly one Content-Length.
    if headers.iter().any(|(k, _)| k == "transfer-encoding") {
        return Err(err(501, "transfer_encoding_not_supported"));
    }
    let cls: Vec<&String> = headers
        .iter()
        .filter(|(k, _)| k == "content-length")
        .map(|(_, v)| v)
        .collect();
    let len = match cls.as_slice() {
        [] => 0usize,
        [v] => v.parse::<usize>().map_err(|_| err(400, "bad_content_length"))?,
        _ => return Err(err(400, "duplicate_content_length")),
    };
    if len > MAX_BODY {
        return Err(err(413, "body_too_large"));
    }
    let mut body = buf[head_end..].to_vec();
    if body.len() > len {
        return Err(err(400, "body_longer_than_content_length"));
    }
    let mut rest = vec![0u8; len - body.len()];
    s.read_exact(&mut rest).map_err(|_| err(400, "short_body"))?;
    body.extend_from_slice(&rest);
    req.body = body;
    Ok(())
}

/// Parses `bytes=A-B` (one range, both ends given).
fn parse_range(v: &str) -> Option<(u64, u64)> {
    let r = v.strip_prefix("bytes=")?;
    let (a, b) = r.split_once('-')?;
    let a: u64 = a.parse().ok()?;
    let b: u64 = b.parse().ok()?;
    (b >= a).then_some((a, b))
}

/// Serves a range of listed file `rel` (the path came from the manifest map, never from the request alone).
fn serve_range(st: &State, f: &SnapFile, range: Option<&str>) -> Resp {
    let Some((a, b)) = range.and_then(parse_range) else {
        return err(416, "range_required");
    };
    // SECURITY: range inside the listed size and at most 8 MiB (CWE-400).
    if b >= f.bytes || b - a + 1 > MAX_RANGE {
        return err(416, "range_not_satisfiable");
    }
    let len = (b - a + 1) as usize;
    let p = st.dir.join(&f.path);
    let read = || -> std::io::Result<Vec<u8>> {
        // SECURITY: refuse a link swapped in after the start check (CWE-59).
        if !std::fs::symlink_metadata(&p)?.file_type().is_file() {
            return Err(std::io::Error::other("not a file"));
        }
        let mut fh = File::open(&p)?;
        fh.seek(SeekFrom::Start(a))?;
        let mut v = vec![0u8; len];
        fh.read_exact(&mut v)?;
        Ok(v)
    };
    match read() {
        Ok(body) => Resp {
            status: 206,
            ctype: "application/octet-stream",
            extra: format!("Content-Range: bytes {a}-{b}/{}\r\nAccept-Ranges: bytes\r\n", f.bytes),
            body,
        },
        Err(_) => err(404, "unreadable"),
    }
}

/// Serves a small whole file (manifest, signature).
fn serve_small(st: &State, name: &str) -> Resp {
    let p = st.dir.join(name);
    match std::fs::symlink_metadata(&p) {
        Ok(m) if m.file_type().is_file() && m.len() <= snapshot::MAX_MANIFEST_FILE => match std::fs::read(&p) {
            Ok(body) => Resp {
                status: 200,
                ctype: "application/octet-stream",
                extra: String::new(),
                body,
            },
            Err(_) => err(404, "unreadable"),
        },
        _ => err(404, "not_found"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryBody {
    q: String,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    k: Option<usize>,
    #[serde(default)]
    max_sketch: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextBody {
    q: String,
    #[serde(default)]
    budget: Option<usize>,
    #[serde(default)]
    partitions: Option<usize>,
    #[serde(default)]
    chunks: Option<usize>,
}

/// Question checks shared by both POST routes (CWE-20).
fn check_q(q: &str) -> Result<(), Resp> {
    if q.trim().is_empty() || q.len() > 64 << 10 || q.contains('\0') {
        return Err(err(400, "bad_question"));
    }
    Ok(())
}

fn route_query(st: &State, body: &[u8]) -> Resp {
    let Ok(b) = serde_json::from_slice::<QueryBody>(body) else {
        return err(400, "bad_json");
    };
    if let Err(r) = check_q(&b.q) {
        return r;
    }
    let limit = b.limit.unwrap_or(10);
    let k = b.k.unwrap_or(20);
    let ms = b.max_sketch.unwrap_or(64);
    if !(1..=64).contains(&limit) || !(1..=1000).contains(&k) || !(1..=1000).contains(&ms) {
        return err(400, "out_of_range");
    }
    let r = st.store.query(&b.q, ms, k, limit, false);
    if r.router_error.is_some() {
        return err(503, "router_unreadable");
    }
    ok_json(
        &json!({"path": r.path, "matches": r.matches, "partitions_read": r.partitions_read,
        "partitions_unreadable": r.partitions_unreadable.len()}),
    )
}

fn route_context(st: &State, body: &[u8]) -> Resp {
    let Ok(b) = serde_json::from_slice::<ContextBody>(body) else {
        return err(400, "bad_json");
    };
    if let Err(r) = check_q(&b.q) {
        return r;
    }
    let mut cfg = ComposeCfg::default();
    if let Some(v) = b.budget {
        cfg.budget_tokens = v;
    }
    if let Some(v) = b.partitions {
        cfg.max_partitions = v;
    }
    if let Some(v) = b.chunks {
        cfg.max_chunks = v;
    }
    // SECURITY: the composer's own range checks bound the work per request (CWE-400).
    if cfg.validate().is_err() {
        return err(400, "out_of_range");
    }
    match compose::compose(&st.store, &b.q, &cfg) {
        Ok(c) => ok_json(&serde_json::to_value(&c).unwrap_or(Value::Null)),
        Err(_) => err(400, "compose_refused"),
    }
}

/// Handles one connection: limits, identity, one request, one response, access line.
fn handle(st: &State, mut s: TcpStream, peer: SocketAddr) {
    let t0 = Instant::now();
    let _ = s.set_read_timeout(Some(st.cfg.timeout));
    let _ = s.set_write_timeout(Some(st.cfg.timeout));
    let mut req = Req::default();
    let refused = match read_req(&mut s, &mut req) {
        Ok(()) => None,
        Err(Some(r)) => Some(r),
        Err(None) => return,
    };
    // Client address: the socket's, or the operator-named tunnel header when it parses as an IP (CWE-348).
    let ip: IpAddr = st
        .cfg
        .client_ip_header
        .as_deref()
        .and_then(|h| req.header(h))
        .and_then(|v| v.parse().ok())
        .unwrap_or(peer.ip());
    let ip_key = ip.to_string();
    let mut user = "-".to_string();
    let resp = (|| {
        // SECURITY: a request refused while it was being read gets its access line like every other one: broken and
        // oversized requests are what an attack looks like (CWE-778, NIST AU-2).
        if let Some(r) = refused {
            return r;
        }
        let Some(_ip_slot) = st.ip_conns.take(&ip_key, st.cfg.max_conns_per_ip) else {
            return wait_first(429, "too_many_connections_from_address", 1);
        };
        if st.cfg.rate_limit {
            if let Err(wait) = st.ip_rate.take(&ip_key, st.cfg.per_ip_per_min) {
                return wait_first(429, "rate_limited_address", wait);
            }
        }
        // SECURITY: identity (owner's public-gateway rule; NIST IA-2): hash the presented token and look it up.
        if let Some(users) = &st.cfg.users {
            let tok = req.header("authorization").and_then(|v| v.strip_prefix("Bearer "));
            let Some(name) = tok
                .filter(|t| t.len() <= 256)
                .map(|t| partition::hex(&Sha256::digest(t.as_bytes())))
                .and_then(|h| users.get(&h))
            else {
                return Resp {
                    extra: "WWW-Authenticate: Bearer\r\n".into(),
                    ..err(401, "sign_in_required")
                };
            };
            user = name.clone();
        }
        let _user_slot = if user != "-" {
            match st.user_inflight.take(&user, st.cfg.max_inflight_per_user) {
                Some(g) => Some(g),
                None => return wait_first(429, "too_many_requests_for_user", 1),
            }
        } else {
            None
        };
        if user != "-" && st.cfg.rate_limit {
            if let Err(wait) = st.user_rate.take(&user, st.cfg.per_user_per_min) {
                return wait_first(429, "rate_limited_user", wait);
            }
        }
        let path = req.target.as_str();
        match (req.method.as_str(), path) {
            ("GET", "/v1/snapshot/manifest") => serve_small(st, MANIFEST_FILE),
            ("GET", "/v1/snapshot/signature") => serve_small(st, SIG_FILE),
            ("GET", p) if p.starts_with("/v1/snapshot/files/") => {
                let rel = &p["/v1/snapshot/files/".len()..];
                // SECURITY: only names the manifest lists (CWE-22): the map lookup is the allow-list.
                match st.files.get(rel) {
                    Some(f) => serve_range(st, f, req.header("range")),
                    None => err(404, "not_found"),
                }
            }
            ("POST", "/v1/query") => route_query(st, &req.body),
            ("POST", "/v1/context") => route_context(st, &req.body),
            (_, "/v1/query" | "/v1/context" | "/v1/snapshot/manifest" | "/v1/snapshot/signature") => {
                err(405, "method_not_allowed")
            }
            _ => err(404, "not_found"),
        }
    })();
    write_resp(&mut s, &resp);
    if st.cfg.log {
        // SECURITY: access log without tokens or question text (CWE-532); route is cut to 80 printable chars
        // (CWE-117). A part that is not known (the request line could not be read) is `-`, so the columns stay.
        let part = |s: &str, max: usize, keep: fn(&char) -> bool| {
            let t: String = s.chars().filter(keep).take(max).collect();
            if t.is_empty() {
                "-".to_string()
            } else {
                t
            }
        };
        // SECURITY: the part after `?` can hold a question or a token typed in the wrong place (CWE-532).
        let route = req.target.split('?').next().unwrap_or("");
        stderr_line(format_args!(
            "{} {ip_key} {user} {} {} {} {}B {:.1}ms",
            snapshot_now(),
            part(&req.method, 8, |c| c.is_ascii_uppercase()),
            part(route, 80, |c| c.is_ascii_graphic()),
            resp.status,
            resp.body.len(),
            t0.elapsed().as_secs_f64() * 1e3
        ));
    }
}

fn snapshot_now() -> u64 {
    crate::sign::now_ms()
}

/// Prints the connections that were refused because the server was full: the access line's columns, with `-` for what
/// is not known (such a connection is closed before anything is read), then how many the line stands for.
fn log_busy(st: &State, due: Option<u64>) {
    if let (true, Some(n)) = (st.cfg.log, due) {
        stderr_line(format_args!("{} - - - - 503 - - refused_busy={n}", snapshot_now()));
    }
}

/// A running server's bound address and stop switch.
pub struct Running {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Running {
    /// Stops accepting and waits for the accept loop to end.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }

    /// Blocks until the server stops (it runs until the process ends unless `stop` is called elsewhere).
    pub fn wait(mut self) {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// What the start check found.
#[derive(Debug, Clone, serde::Serialize)]
pub struct StartReport {
    pub addr: String,
    pub snapshot_root: String,
    pub files: usize,
    pub bytes: u64,
    pub verify_seconds: f64,
    pub identity: bool,
    pub rate_limit: bool,
}

/// NXDB-57: checks the snapshot folder in full, opens its store and serves it on `cfg.bind` in a background
/// thread. Returns the running server (its address: use port 0 for a free one).
///
/// # Errors
/// A non-loopback bind, `public` without users, a snapshot that does not verify (changed, missing or planted
/// files), or a bind failure.
pub fn start(dir: &Path, cfg: ServeCfg) -> Result<(Running, StartReport), String> {
    // SECURITY: plain HTTP stays on this machine; a TLS terminator / tunnel carries it further (O-1, CWE-319).
    if !cfg.bind.ip().is_loopback() {
        return Err("plain HTTP binds to loopback only; put a TLS tunnel (e.g. Cloudflare Tunnel) in front".into());
    }
    if cfg.public && cfg.users.is_none() {
        return Err("--public needs --users FILE (public gateways need a signed-in identity)".into());
    }
    if cfg.max_conns == 0 || cfg.max_conns_per_ip == 0 || cfg.max_inflight_per_user == 0 {
        return Err("connection and request caps must be at least 1".into());
    }
    // SECURITY: serve only a snapshot whose every file matches its manifest right now (NIST SI-7).
    let v = snapshot::verify_dir(dir, None)?;
    if !v.ok {
        return Err(format!(
            "the snapshot does not verify ({} changed or missing, {} unlisted); refused",
            v.bad.len(),
            v.unlisted.len()
        ));
    }
    let (m, _): (Manifest, String) = snapshot::read_manifest(&dir.join(MANIFEST_FILE))?;
    let store = Store::open_with(dir, 1024, crate::sliced::SlicedUse::Ram)?;
    let listener = TcpListener::bind(cfg.bind).map_err(|_| "cannot bind the address".to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let report = StartReport {
        addr: addr.to_string(),
        snapshot_root: v.snapshot_root,
        files: v.files,
        bytes: v.bytes,
        verify_seconds: v.seconds,
        identity: cfg.users.is_some(),
        rate_limit: cfg.rate_limit,
    };
    let st = Arc::new(State {
        dir: dir.to_path_buf(),
        store,
        files: m.files.into_iter().map(|f| (f.path.clone(), f)).collect(),
        cfg,
        conns: AtomicUsize::new(0),
        ip_conns: Slots {
            map: Mutex::new(HashMap::new()),
        },
        user_inflight: Slots {
            map: Mutex::new(HashMap::new()),
        },
        ip_rate: Limiter::new(),
        user_rate: Limiter::new(),
    });
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let thread = std::thread::spawn(move || {
        // SECURITY: a full server is a sign of an attack or of a cap set too low, so refusals are logged (CWE-778), but
        // counted, so that a flood of connections cannot flood the log (CWE-779).
        let mut busy = crate::audit_chain::Counted::new(BUSY_LINE_EVERY);
        while !stop2.load(Ordering::SeqCst) {
            log_busy(&st, busy.due(Instant::now()));
            match listener.accept() {
                Ok((mut s, peer)) => {
                    let _ = s.set_nonblocking(false);
                    // SECURITY: global connection cap (CWE-770): over it, answer 503 at once and close.
                    if st.conns.fetch_add(1, Ordering::SeqCst) >= st.cfg.max_conns {
                        st.conns.fetch_sub(1, Ordering::SeqCst);
                        let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
                        write_resp(&mut s, &wait_first(503, "busy", 1));
                        busy.note();
                        continue;
                    }
                    let st = st.clone();
                    std::thread::spawn(move || {
                        handle(&st, s, peer);
                        st.conns.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        log_busy(&st, busy.rest());
    });
    Ok((
        Running {
            addr,
            stop,
            thread: Some(thread),
        },
        report,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_header_parsing() {
        assert_eq!(parse_range("bytes=0-9"), Some((0, 9)));
        assert_eq!(parse_range("bytes=5-4"), None);
        assert_eq!(parse_range("bytes=-5"), None);
        assert_eq!(parse_range("bytes=0-"), None);
        assert_eq!(parse_range("items=0-1"), None);
        assert_eq!(parse_range("bytes=0-1,4-5"), None);
    }

    #[test]
    fn limiter_counts_per_key_and_window() {
        let l = Limiter::new();
        assert!(l.take("a", 2).is_ok());
        assert!(l.take("a", 2).is_ok());
        // Refused with the rest of the window, so the client comes back when it can be answered.
        let wait = l.take("a", 2).unwrap_err();
        assert!((1..=WINDOW.as_secs() + 1).contains(&wait), "{wait}");
        assert!(l.take("b", 2).is_ok());
    }

    #[test]
    fn slots_release_on_drop() {
        let s = Slots {
            map: Mutex::new(HashMap::new()),
        };
        let g = s.take("u", 1).unwrap();
        assert!(s.take("u", 1).is_none());
        drop(g);
        assert!(s.take("u", 1).is_some());
    }
}
