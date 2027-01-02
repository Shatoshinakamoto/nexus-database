// =============================================================================
// File: crates/nxdb/src/serve.rs
// Purpose: NXDB-57 / NXDB-64 / NXDB-66 - `nxdb serve`: NXDB's own JSON API over HTTPS (owner decision O-1),
//          auth / role / rate-limit / audit log, verified remote byte-range partition fetch, an OpenAI-compatible
//          `/v1/chat/completions` (context service: answers with the store's matching passages), and the Rust
//          `NxdbClient`. NXDB-64b (2026-12-19) adds TLS 1.3, a connection cap, the loopback rule for plain HTTP and a
//          shared opened store (the server used to open the store again for every query).
// Inputs:  store root (operator), bearer tokens + roles (operator, secrets), TCP bind address (operator), TLS
//          certificate + key PEM files (operator), HTTP requests (UNTRUSTED, network).
// Outputs: JSON responses, raw partition byte ranges (verified by the client), JSONL audit log, `NxdbClient`.
// Trust boundary: everything a client sends. Requests are parsed with hard caps; only allow-listed routes, methods
//          and partition names are served; every response is built before it is written, in one place.
// Security controls:
//   - TLS 1.3 only (rustls with the ring provider; TLS 1.2 is not compiled in): NIST SC-8, SC-13, SP 800-52r2,
//     CWE-319. Plain HTTP is refused unless the listener is bound to a loopback address (for a local client or a
//     Cloudflare Tunnel connector on the same machine), so tokens never cross a network in clear text.
//   - CWE-20 / CWE-400: header 16 KiB, body 256 KiB, byte-range reads 4 MiB, partition names `[A-Za-z0-9._-]`,
//     5 s read / write timeouts (TLS handshake included), at most `max_conns` connections at once (default 64).
//   - CWE-287 / CWE-208: bearer tokens compared through fixed-length SHA-256 digests without early exit.
//   - CWE-521: `check_token` refuses a token under `MIN_TOKEN_CHARS` on an address other machines can reach.
//   - CWE-319: `NxdbClient` sends its token over plain HTTP to this machine only; any other address needs TLS.
//   - NIST AC-3 / AC-6: deny by default; `/health` is the only route without a token.
//   - NIST AU-2 / AU-3: every authenticated or refused request is appended to `audit.jsonl` (JSON-encoded, so a
//     client-chosen path cannot forge log lines, CWE-117), also one refused while it was being read; connections
//     refused because the server is full are counted in one line per 10 s (CWE-778, CWE-779). A client's method and
//     path are shortened first, so no single line can make the log unreadable (CWE-400). `/health` is not logged.
//     NIST AU-9 / AU-10: each line carries `prev`, the SHA-256 of
//     the line before (audit_chain.rs; `nxdb serve-audit verify`). NIST AU-5: a line that cannot be written turns the
//     answer into 503 `audit_unavailable`.
//   - NIST SI-7: `NxdbClient::fetch_verified_partition` checks every chunk, the Merkle root and the file SHA-256.
//   - CWE-209: errors sent to clients are short fixed strings; no internal paths or stack traces.
//   - Audit 2026-12-19 (multi-tenant): `cfg.tenants` (serve_tenants.rs) binds each tenant token to ONE store folder
//     and its own quotas. The folder a request reads comes only from the token (CWE-639, NIST AC-3 / AC-4); tenant
//     tokens never reach the server-wide pack commons or witness routes; each tenant gets its own audit log, store
//     cache and quota windows, so one tenant cannot read, slow or exhaust another (NIST SC-5, CWE-770).
// Dependencies: rustls =0.23.46 (ring provider, TLS 1.3 only), serde / serde_json, sha2; partition.rs, store.rs.
// =============================================================================

use crate::audit_chain::stderr_line;
use crate::partition::{hex, PartitionReader};
use crate::store::Store;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Shortest bearer token that `nxdb serve` takes on an address other machines can reach. 16 random letters and digits
/// are about 95 bits; `openssl rand -hex 32` gives 256 bits.
pub const MIN_TOKEN_CHARS: usize = 16;
/// At most one audit line per this time for connections refused because the server is full.
const BUSY_LINE_EVERY: Duration = Duration::from_secs(10);
/// Longest method and path kept in an audit line; the rest is replaced by the full length in bytes.
const AUDIT_METHOD_CHARS: usize = 16;
const AUDIT_PATH_CHARS: usize = 512;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_REMOTE_RANGE: u64 = 4 << 20;
/// Default cap on connections handled at once (each has its own thread).
pub const DEFAULT_MAX_CONNS: usize = 64;
/// Hard ceiling for `max_conns` (operator flag), so a typo cannot ask for unbounded threads (CWE-400).
pub const MAX_CONNS_CEILING: usize = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Hard cap on requests served over one HTTP/1.1 keep-alive connection (`HWOPT-10`, `CWE-400`).
const MAX_KEEPALIVE_REQS: usize = 128;
/// ALPN protocol both sides offer: the API is HTTP/1.1 inside TLS 1.3.
const ALPN_HTTP11: &[u8] = b"http/1.1";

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

/// Server settings. `tls` None = plain HTTP, accepted by `run_server` only on a loopback listener.
/// `max_conns` 0 = `DEFAULT_MAX_CONNS`.
#[derive(Debug, Clone, Default)]
pub struct ServeConfig {
    pub root: PathBuf,
    pub tokens: Vec<TokenPolicy>,
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub max_conns: usize,
    /// NXDB-58.40: serve the pack commons (`/v1/packs`). Off by default (deny by default, NIST AC-3).
    pub packs: bool,
    /// What a published pack must meet (`require_pq` refuses Ed25519-only envelopes).
    pub pack_policy: crate::body_pack::Policy,
    /// Distinct voters a pack-update warning needs (0 = `serve_votes::DEFAULT_WARN_K`; never below 3).
    pub warn_k: usize,
    /// EMB-46: pinned P2P-AI-Private receipt-log key (64 hex). Set = `/v1/receipt-heads` routes on.
    pub receipt_log_key: Option<String>,
    /// EMB-47: pinned master key of revocation lists (64 hex). Set = `/v1/revocations` routes on.
    pub revocations_key: Option<String>,
    /// NXDB-58.W2 / W13: serve the body directory and the reputation book (`/v1/bodies`, `/v1/reputation`). Off by
    /// default (NIST CM-7).
    pub embodied: bool,
    /// Count which partitions the answers use, for stores with tiers ([`Store::count_uses`]). Off by default: a server
    /// that only reads writes nothing into the store.
    pub count_uses: bool,
    /// Isolated tenants (validated by `serve_tenants::load`). Empty = single-root server as before.
    pub tenants: Vec<crate::serve_tenants::Tenant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts_ms: u64,
    pub role: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    /// Tenant name for a tenant token's request (absent for the server's own tokens and refused requests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// How many connections the line stands for (only on a "server busy" line, which counts them).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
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
    /// Replay votes per token digest in the last hour (NXDB-58.40, CWE-770).
    vote_windows: BTreeMap<String, VecDeque<u64>>,
}

/// Replay votes one token may send per hour.
const VOTES_PER_HOUR: usize = 120;

/// The store opened once and shared by every connection (NXDB-64b). Opened again when another program taught, forgot
/// or compacted (`Store::is_current`), so answers always match a fresh local open.
#[derive(Default)]
struct StoreCache {
    store: Option<Arc<Store>>,
    /// State of the files and time of the last open that failed.
    failed: Option<(crate::store::StateStamp, Instant)>,
}

/// Time after which a store that did not open is tried again although its state files did not change (someone may have
/// put a damaged partition back).
const REOPEN_AFTER: Duration = Duration::from_secs(5);

struct Shared {
    cfg: ServeConfig,
    state: Mutex<ServerState>,
    /// Slot 0 = the server root's store; slot i + 1 = tenant i's store (one lock each, so tenants never wait on each
    /// other's store opens).
    stores: Vec<Mutex<StoreCache>>,
    /// Per-tenant quota windows and in-flight counters.
    quotas: crate::serve_tenants::Quotas,
    active: AtomicUsize,
    /// NXDB-58.W3: steps of the served packs, read once per pack.
    consensus: Mutex<crate::serve_consensus::Index>,
    /// NXDB-58.W2 / W13 books; `None` = off.
    embodied: Option<crate::serve_embodied::Embodied>,
    /// Connections refused because the server is full that still wait for their audit line.
    busy: Mutex<crate::audit_chain::Counted>,
    /// Hash-chained audit logs: slot 0 = `<root>/audit.jsonl`, slot i + 1 = tenant i's (NIST AU-9 / AU-10).
    audits: Vec<crate::audit_chain::AuditChain>,
}

/// Who an authenticated request acts as.
#[derive(Clone, Copy)]
enum Principal<'a> {
    /// One of the server's own tokens: the server root and every enabled route.
    Server(&'a TokenPolicy),
    /// Tenant `i`'s token: that tenant's folder only.
    Tenant(usize, Role),
}

/// Which folder (and store slot) a request reads.
struct Scope<'a> {
    root: &'a Path,
    slot: usize,
}

/// One response, built in full before anything is written.
struct Resp {
    status: u16,
    ctype: &'static str,
    body: Vec<u8>,
}

impl Resp {
    fn json(status: u16, v: &serde_json::Value) -> Resp {
        Resp {
            status,
            ctype: "application/json",
            body: serde_json::to_vec(v).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }
    fn err(status: u16, msg: &str) -> Resp {
        Resp::json(status, &serde_json::json!({ "error": msg }))
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn valid_part_name(name: &str) -> bool {
    // SECURITY: allow-list keeps names inside the store folder (CWE-22): no '/', '\\', or dot-only names.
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
    // SECURITY: check every token (no early exit) so timing does not reveal which entry matched.
    let mut found = None;
    for tp in &cfg.tokens {
        if ct_eq_token(&tp.token, raw) && found.is_none() {
            found = Some(tp);
        }
    }
    found
}

/// Authenticates a request against the server's tokens AND every tenant token.
///
/// Security: both lists are always scanned in full (no early exit, no short-circuit between them), so response
/// timing does not reveal whether a token belongs to the server or to some tenant (CWE-208). Digests are unique
/// across both lists (`serve_tenants::parse` refuses reuse), so at most one principal can match.
fn authenticate<'a>(cfg: &'a ServeConfig, auth_hdr: Option<&str>) -> Option<Principal<'a>> {
    let server = check_auth(cfg, auth_hdr);
    let raw = auth_hdr.and_then(|h| h.strip_prefix("Bearer ")).map(str::trim);
    let tenant = match raw {
        Some(r) if !cfg.tenants.is_empty() => crate::serve_tenants::find(&cfg.tenants, r),
        _ => None,
    };
    match (server, tenant) {
        (Some(tp), _) => Some(Principal::Server(tp)),
        (None, Some((i, role))) => Some(Principal::Tenant(i, role)),
        (None, None) => None,
    }
}

fn check_rate(st: &mut ServerState, token: &str, max_rpm: usize, now: u64) -> bool {
    // SECURITY: the window is keyed by the token's digest, so the raw token is not kept in another map (CWE-316).
    let key = hex(&Sha256::digest(token.as_bytes()));
    let q = st.rate_windows.entry(key).or_default();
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

/// Appends `entry` to every chained log that must see it: the server's (slot 0) and, for a tenant request, the
/// tenant's own (slot i + 1).
///
/// Errors: the first write error. Security: NIST AU-5 — the caller answers 503 instead of an unrecorded result.
fn append_audit(sh: &Shared, entry: &AuditEntry, tenant: Option<usize>) -> std::io::Result<()> {
    sh.audits[0].append(entry)?;
    if let Some(i) = tenant {
        sh.audits[i + 1].append(entry)?;
    }
    Ok(())
}

/// `s` as it goes into an audit line: whole up to `max` characters, else its start and its full length in bytes.
///
/// Security: a request line may be 16 KiB, and a control character takes six bytes once JSON has escaped it, so an
/// uncut path let anyone who can connect write lines of about 96 KiB without a token (CWE-400, NIST AU-4).
fn audit_text(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        None => s.to_string(),
        Some((cut, _)) => format!("{}...[{} bytes]", &s[..cut], s.len()),
    }
}

/// Writes the connections refused as busy as one audit line: those that are due, or at the `end` of the server all that
/// still wait.
///
/// Such a connection got no result, so a line that cannot be written withholds nothing: the count is kept for the next
/// line and the operator sees the error on stderr (NIST AU-5).
fn log_busy(sh: &Shared, end: bool) {
    let mut busy = sh.busy.lock().unwrap_or_else(|e| e.into_inner());
    let waiting = if end { busy.rest() } else { busy.due(Instant::now()) };
    let Some(n) = waiting else {
        return;
    };
    let entry = AuditEntry {
        ts_ms: now_ms(),
        role: "none".into(),
        method: "-".into(),
        path: "-".into(),
        status: 503,
        tenant: None,
        count: Some(n),
    };
    if let Err(e) = append_audit(sh, &entry, None) {
        stderr_line(format_args!("nxdb serve: audit log write failed: {}", e.kind()));
        busy.put_back(n);
    }
}

fn write_resp(out: &mut dyn Write, r: &Resp, keep_alive: bool) {
    let reason = match r.status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        409 => "Conflict",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let hdr = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
        r.status,
        r.ctype,
        r.body.len()
    );
    // One write: under TLS each write becomes its own record (and TCP segment), so header + body go together.
    let mut buf = Vec::with_capacity(hdr.len() + r.body.len());
    buf.extend_from_slice(hdr.as_bytes());
    buf.extend_from_slice(&r.body);
    let _ = out.write_all(&buf);
    let _ = out.flush();
}

fn parse_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        if k == key {
            Some(v)
        } else {
            None
        }
    })
}

/// Decodes `%XX` and `+` in a query value; invalid escapes or non-UTF-8 give None (CWE-20).
fn url_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let h = b.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// A parsed request: method, path, query string, Authorization header value and body.
struct Req {
    method: String,
    path: String,
    query: String,
    auth: Option<String>,
    body: Vec<u8>,
    keep_alive: bool,
}

/// Method, path and query of a request line, or None when it is not one.
///
/// SECURITY: the part after `?` can hold a question, so callers log the path only (CWE-532).
fn request_line(line: &str) -> Option<(&str, &str, &str)> {
    let mut words = line.split_whitespace();
    let (method, target, version) = (words.next()?, words.next()?, words.next()?);
    if words.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Some((method, path, query))
}

/// Reads one request with hard caps. Err carries the response to send (malformed or too large). Ok(None): the client
/// left, or stayed silent until the timeout, without sending anything.
///
/// `seen` is set to the method and path as soon as the request line was read, so that a request refused later, also for
/// one of its headers, can still be named in the audit log (NIST AU-3).
///
/// The body cap is `MAX_BODY_BYTES`, except `POST /v1/packs` from an admin token when the pack commons is on: that
/// route may send one pack of up to `serve_packs::MAX_UPLOAD_BYTES`. The token is checked BEFORE the larger body is
/// read, so an unauthenticated client can never make the server buffer more than 256 KiB (CWE-400).
fn read_request<R: BufRead>(
    rd: &mut R,
    cfg: &ServeConfig,
    seen: &mut Option<(String, String)>,
) -> Result<Option<Req>, Resp> {
    let mut head_lines: Vec<String> = Vec::new();
    let mut total_hdr = 0usize;
    loop {
        // Bytes, not text: what arrived before a client went silent is known then, even if it is no text.
        let mut line = Vec::new();
        // SECURITY: read at most the remaining header budget + 1 byte, so one endless line cannot grow memory.
        let budget = (MAX_HEADER_BYTES - total_hdr + 1) as u64;
        match rd.by_ref().take(budget).read_until(b'\n', &mut line) {
            Ok(0) if head_lines.is_empty() => return Ok(None),
            Ok(0) => return Err(Resp::err(400, "truncated header")),
            Ok(n) => {
                total_hdr += n;
                if total_hdr > MAX_HEADER_BYTES {
                    return Err(Resp::err(413, "header too large"));
                }
                let line = std::str::from_utf8(&line).map_err(|_| Resp::err(400, "unreadable header"))?;
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if head_lines.is_empty() {
                    *seen = request_line(trimmed).map(|(method, path, _)| (method.to_string(), path.to_string()));
                }
                head_lines.push(trimmed.to_string());
            }
            // Nothing arrived at all (a port check, an idle connection): no request, so no answer and no line.
            Err(e) if head_lines.is_empty() && line.is_empty() && e.kind() != std::io::ErrorKind::InvalidData => {
                return Ok(None)
            }
            // SECURITY: a request that broke off is answered and logged like every other refused one, not dropped
            // without a trace (CWE-778).
            Err(_) => return Err(Resp::err(400, "unreadable header")),
        }
    }
    // SECURITY: a request may begin with an empty line and then has no request line at all (CWE-129, CWE-248).
    let Some((method, path, query)) = head_lines.first().and_then(|l| request_line(l)) else {
        return Err(Resp::err(400, "malformed request line"));
    };
    let mut auth = None;
    let mut content_len: Option<usize> = None;
    let mut keep_alive = false;
    for h in &head_lines[1..] {
        let Some((k, v)) = h.split_once(':') else {
            return Err(Resp::err(400, "malformed header"));
        };
        if k.eq_ignore_ascii_case("authorization") {
            auth = Some(v.trim().to_string());
        } else if k.eq_ignore_ascii_case("connection") {
            keep_alive = v.trim().eq_ignore_ascii_case("keep-alive");
        } else if k.eq_ignore_ascii_case("content-length") {
            // SECURITY: a repeated or unparsable length is refused (request smuggling, CWE-444).
            if content_len.is_some() {
                return Err(Resp::err(400, "malformed header"));
            }
            content_len = Some(
                v.trim()
                    .parse::<usize>()
                    .map_err(|_| Resp::err(400, "malformed header"))?,
            );
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            // SECURITY: chunked bodies are not supported; refusing avoids request-smuggling ambiguity (CWE-444).
            return Err(Resp::err(400, "transfer-encoding not supported"));
        }
    }
    let content_len = content_len.unwrap_or(0);
    let admin = || check_auth(cfg, auth.as_deref()).is_some_and(|t| t.role == Role::Admin);
    let cap = if cfg.packs && method == "POST" && path == "/v1/packs" && admin() {
        crate::serve_packs::MAX_UPLOAD_BYTES
    } else if cfg.revocations_key.is_some() && method == "POST" && path == "/v1/revocations" && admin() {
        crate::serve_witness::MAX_LIST_BODY + 1024
    } else {
        MAX_BODY_BYTES
    };
    if content_len > cap {
        return Err(Resp::err(413, "body too large"));
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 && rd.read_exact(&mut body).is_err() {
        return Err(Resp::err(400, "truncated body"));
    }
    Ok(Some(Req {
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        auth,
        body,
        keep_alive,
    }))
}

/// A client's connection, plain or TLS.
trait Peer: Read + Write {
    /// The TLS handshake is not complete, so no answer can be sent.
    fn handshaking(&self) -> bool {
        false
    }
    /// The client sent at least one byte of that handshake.
    fn began_handshake(&self) -> bool {
        false
    }
}

impl Peer for TcpStream {}

impl Peer for rustls::StreamOwned<rustls::ServerConnection, Heard> {
    fn handshaking(&self) -> bool {
        self.conn.is_handshaking()
    }
    fn began_handshake(&self) -> bool {
        self.sock.any
    }
}

/// A TCP stream that remembers whether the client sent anything: under TLS the bytes of a broken handshake never reach
/// the reader of requests.
struct Heard {
    stream: TcpStream,
    any: bool,
}

impl Read for Heard {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.stream.read(buf)?;
        self.any |= n > 0;
        Ok(n)
    }
}

impl Write for Heard {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// Handles one HTTP/1.1 request on a connection; returns `true` when the socket
/// may be reused for the next bounded keep-alive request (`HWOPT-10`).
fn serve_one<S: Peer>(rd: &mut BufReader<S>, sh: &Shared, allow_keep_alive: bool) -> bool {
    let mut seen = None;
    let read = read_request(rd, &sh.cfg, &mut seen);
    let peer = rd.get_ref();
    let (mut resp, who, req_keep_alive) = match read {
        Ok(Some(req)) => {
            let ka = req.keep_alive;
            let (r, w) = route(&req, sh);
            (r, w, ka)
        }
        // SECURITY: a TLS handshake that was begun and then broken off or left open is a refused request, not a port
        // check (CWE-778).
        Ok(None) if peer.handshaking() && peer.began_handshake() => {
            (Resp::err(400, "unreadable header"), Some(("none".into(), None)), false)
        }
        Ok(None) => return false,
        // SECURITY: a request refused while it was being read is logged too: broken and oversized requests are what an
        // attack looks like (CWE-778, NIST AU-2).
        Err(resp) => (resp, Some(("none".into(), None)), false),
    };
    if let Some((role, tenant)) = who {
        let (method, path) = seen.unwrap_or_else(|| ("-".into(), "-".into()));
        let entry = AuditEntry {
            ts_ms: now_ms(),
            role,
            method: audit_text(&method, AUDIT_METHOD_CHARS),
            path: audit_text(&path, AUDIT_PATH_CHARS),
            status: resp.status,
            tenant: tenant.map(|i| sh.cfg.tenants[i].name.clone()),
            count: None,
        };
        // NIST AU-2 / AU-9: the operator's log sees every request; a tenant's own folder gets its own lines only.
        // SECURITY: NIST AU-5 — the line is written BEFORE the answer; if it cannot be written the client gets 503
        // and no result (a write it asked for may already have happened; the operator sees the stderr line).
        if let Err(e) = append_audit(sh, &entry, tenant) {
            stderr_line(format_args!("nxdb serve: audit log write failed: {}", e.kind()));
            resp = Resp::err(503, "audit_unavailable");
        }
    }
    let keep = allow_keep_alive && req_keep_alive && resp.status < 400;
    // SECURITY: without a finished handshake nobody could read the answer, and the attempt to send it would wait for
    // the client and hold a connection place meanwhile (CWE-400).
    if !rd.get_ref().handshaking() {
        write_resp(rd.get_mut(), &resp, keep);
        return keep;
    }
    false
}

/// Who to audit a request as: (role, tenant index).
type AuditWho = (String, Option<usize>);

/// Routes an authenticated request. Returns the response and who to audit (None = not audited: `/health`).
fn route(req: &Req, sh: &Shared) -> (Resp, Option<AuditWho>) {
    if req.method == "GET" && req.path == "/health" {
        return (
            Resp::json(200, &serde_json::json!({"ok": true, "format": "nxdb-serve-v1"})),
            None,
        );
    }
    let cfg = &sh.cfg;
    let ts = now_ms();
    let Some(principal) = authenticate(cfg, req.auth.as_deref()) else {
        return (Resp::err(401, "unauthorized"), Some(("none".into(), None)));
    };
    let policy = match principal {
        Principal::Server(p) => p,
        Principal::Tenant(i, role) => return tenant_route(req, sh, i, role, ts),
    };
    let role = match policy.role {
        Role::Reader => "reader",
        Role::Admin => "admin",
    };
    let who = Some((role.to_string(), None));
    {
        let mut guard = sh.state.lock().unwrap_or_else(|e| e.into_inner());
        if !check_rate(&mut guard, &policy.token, policy.max_rpm, ts) {
            return (Resp::err(429, "rate limit exceeded"), who);
        }
    }
    let scope = Scope {
        root: &cfg.root,
        slot: 0,
    };
    let resp = if let Some(r) = store_route(req, sh, &scope, ts) {
        r
    } else if cfg.packs
        && (req.path == "/v1/packs"
            || req.path.starts_with("/v1/packs/")
            || req.path == "/v1/pack-warnings"
            || req.path == "/v1/pack-votes-export"
            || req.path == "/v1/pack-consensus")
    {
        packs_route(req, sh, policy)
    } else if req.path == "/v1/receipt-heads" || req.path == "/v1/revocations" {
        witness_route(req, cfg, policy.role)
    } else if let (Some(e), true) = (&sh.embodied, embodied_path(&req.path)) {
        embodied_route(req, sh, e, policy)
    } else {
        Resp::err(404, "not found")
    };
    (resp, who)
}

/// A tenant token's request: quotas first, then only the per-folder routes, inside the tenant's folder.
///
/// Security: the folder is `cfg.tenants[i].root`, chosen by the token, never by the request (CWE-639); server-wide
/// routes answer 403 (NIST AC-6); a response that would pass the hourly byte quota is replaced by a 429 before
/// anything is written (CWE-770).
fn tenant_route(req: &Req, sh: &Shared, i: usize, role: Role, ts: u64) -> (Resp, Option<AuditWho>) {
    let t = &sh.cfg.tenants[i];
    let who = Some((
        if role == Role::Admin { "admin" } else { "reader" }.to_string(),
        Some(i),
    ));
    let _slot = match sh.quotas.admit(i, t, ts) {
        Ok(s) => s,
        Err(q) => return (Resp::err(429, q.message()), who),
    };
    let scope = Scope {
        root: &t.root,
        slot: i + 1,
    };
    let resp = match store_route(req, sh, &scope, ts) {
        Some(r) => r,
        None if req.path.starts_with("/v1/packs")
            || req.path == "/v1/pack-warnings"
            || req.path == "/v1/pack-votes-export"
            || req.path == "/v1/pack-consensus"
            || embodied_path(&req.path)
            || req.path == "/v1/receipt-heads"
            || req.path == "/v1/revocations" =>
        {
            Resp::err(403, "forbidden")
        }
        None => Resp::err(404, "not found"),
    };
    if let Err(q) = sh.quotas.charge_bytes(i, t, resp.body.len() as u64, ts) {
        return (Resp::err(429, q.message()), who);
    }
    (resp, who)
}

/// The routes that read one store folder (shared by server and tenant tokens). None = not one of them.
fn store_route(req: &Req, sh: &Shared, scope: &Scope, ts: u64) -> Option<Resp> {
    let resp = if req.method == "GET" && req.path == "/v1/snapshot/query" {
        let Some(q) = url_decode(parse_query_param(&req.query, "q").unwrap_or("")) else {
            return Some(Resp::err(400, "invalid query encoding"));
        };
        let limit = parse_query_param(&req.query, "limit")
            .and_then(|s| s.parse().ok())
            .unwrap_or(5usize)
            .clamp(1, 20);
        match query_store_hits(sh, scope, &q, limit) {
            Ok(h) => Resp::json(
                200,
                &serde_json::json!({"query": q, "hits": h.hits, "partitions_unreadable": h.unreadable}),
            ),
            Err(r) => r,
        }
    } else if req.method == "POST" && req.path == "/v1/snapshot/query" {
        focal_context(sh, scope, &req.body)
    } else if req.method == "POST" && req.path == "/v1/chat/completions" {
        match serde_json::from_slice::<serde_json::Value>(&req.body) {
            Err(_) => Resp::err(400, "invalid json"),
            Ok(v) => {
                let last = v["messages"].as_array().and_then(|a| a.last());
                // A question in another form (a list of content parts) is refused: treated as an empty one it would
                // get "nothing found" although nothing was searched (CWE-636).
                let Some(prompt) = last.and_then(|m| m["content"].as_str()) else {
                    return Some(Resp::err(400, "the last message has no text content"));
                };
                let found = match query_store_hits(sh, scope, prompt, 3) {
                    Ok(h) => h,
                    Err(r) => return Some(r),
                };
                let reply = match (found.hits.is_empty(), found.unreadable.is_empty()) {
                    (false, _) => found.hits.join("\n"),
                    (true, true) => "No matching NXDB context found.".to_string(),
                    // Nothing was found, but not everything could be searched: "nothing found" would be a guess.
                    (true, false) => return Some(Resp::err(503, "part of the store is unreadable")),
                };
                Resp::json(
                    200,
                    &serde_json::json!({
                        "id": format!("nxdb-{ts}"),
                        "object": "chat.completion",
                        "choices": [{ "index": 0, "message": { "role": "assistant", "content": reply }, "finish_reason": "stop" }]
                    }),
                )
            }
        }
    } else if req.method == "GET" && req.path.starts_with("/v1/partitions/") {
        partition_route(&req.path["/v1/partitions/".len()..], &req.query, scope.root)
    } else {
        return None;
    };
    Some(resp)
}

/// NXDB-58.40 pack commons: `GET /v1/packs` (list), `GET /v1/packs/{sha256}` (raw pack), `POST /v1/packs` (admin
/// publishes one signed pack). Readers verify each pack against their own trusted keys after fetching it.
fn packs_route(req: &Req, sh: &Shared, policy: &TokenPolicy) -> Resp {
    use crate::serve_packs as sp;
    use crate::serve_votes as sv;
    let (cfg, role) = (&sh.cfg, policy.role);
    let status = |code: &str| match code {
        "bad_pack" | "irreversible_step" | "pq_required" | "bad_id" | "bad_vote" | "bad_app" | "bad_report" => 400,
        // Content rules of a v2 pack at upload (serve_packs::publish): the caller's pack is at fault.
        "recipe_has_values_or_bad_step" | "needs_consent" | "consent_not_share" => 400,
        "consent_expired" | "bad_consent" => 400,
        "own_pack" => 403,
        "not_found" => 404,
        "stale_vote" | "stale_report" | "no_such_pair" | "limit_reached" => 409,
        "too_large" => 413,
        "commons_full" | "index_full" => 503,
        _ => 500,
    };
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/v1/packs") => {
            let after = parse_query_param(&req.query, "after").filter(|a| sp::valid_id(a));
            let limit = parse_query_param(&req.query, "limit")
                .and_then(|s| s.parse().ok())
                .unwrap_or(50usize);
            let (packs, next) = sp::list(&cfg.root, after, limit);
            Resp::json(200, &serde_json::json!({ "packs": packs, "next": next }))
        }
        ("POST", "/v1/packs") => {
            // SECURITY: publishing writes to the server: admin only (NIST AC-3, AC-6).
            if role != Role::Admin {
                return Resp::err(403, "forbidden");
            }
            match sp::publish(&cfg.root, &req.body, cfg.pack_policy) {
                Ok((summary, duplicate)) => {
                    Resp::json(200, &serde_json::json!({ "pack": summary, "duplicate": duplicate }))
                }
                Err(code) => Resp::err(status(code), code),
            }
        }
        ("GET", "/v1/pack-warnings") => {
            let app = parse_query_param(&req.query, "app");
            if app.is_some_and(|a| !sv::valid_app(a)) {
                return Resp::err(400, "bad_app");
            }
            let k = min_publishers(cfg);
            match sv::warnings(&cfg.root, app, k) {
                Ok(w) => Resp::json(200, &serde_json::json!({ "warnings": w, "min_reporters": k })),
                Err(code) => Resp::err(status(code), code),
            }
        }
        // NXDB-105: the signed votes themselves, so a replica can mirror them and check each one with the voter's
        // key. Read only, and it hands out nothing a vote did not already carry.
        ("GET", "/v1/pack-votes-export") => {
            let after = parse_query_param(&req.query, "after");
            let limit = parse_query_param(&req.query, "limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(sv::MAX_EXPORT);
            match sv::export(&cfg.root, after, limit) {
                Ok((votes, next)) => Resp::json(
                    200,
                    &serde_json::json!({ "votes": votes, "next": next, "max": sv::MAX_EXPORT }),
                ),
                Err(code) => Resp::err(status(code), code),
            }
        }
        // NXDB-58.W3: skills / recipes at least k publishers have.
        ("GET", "/v1/pack-consensus") => {
            use crate::serve_consensus::Kind;
            let kind = match parse_query_param(&req.query, "kind") {
                Some("skills") => Kind::Skills,
                Some("recipes") => Kind::Recipes,
                _ => return Resp::err(400, "bad_kind"),
            };
            let (app, name) = (
                parse_query_param(&req.query, "app"),
                parse_query_param(&req.query, "name"),
            );
            if [app, name].iter().flatten().any(|s| !sv::valid_app(s)) {
                return Resp::err(400, "bad_app");
            }
            let k = min_publishers(cfg);
            let mut ix = sh.consensus.lock().unwrap_or_else(|e| e.into_inner());
            match ix.consensus(&cfg.root, kind, app, name, k) {
                Ok(e) => Resp::json(200, &serde_json::json!({ "consensus": e, "min_publishers": k })),
                Err(code) => Resp::err(status(code), code),
            }
        }
        // NXDB-104: a replay report that names one app and one intent of the pack, signed by the node's key. The
        // pack's own score (/votes) is not touched: a key that wants to rate the whole pack sends that instead.
        (m, p) if p.ends_with("/replays") => {
            let id = &p["/v1/packs/".len().min(p.len())..p.len() - "/replays".len()];
            if !sp::valid_id(id) {
                return Resp::err(400, "bad_id");
            }
            let now = now_ms();
            let r = match m {
                "GET" => crate::serve_intents::pack_rows(&cfg.root, id, min_publishers(cfg), now as i64),
                "POST" => {
                    // The same budget as a vote: both are replay reports from one node (CWE-770).
                    if !hourly_budget(sh, "vote", policy, now) {
                        return Resp::err(429, "vote budget exceeded");
                    }
                    crate::serve_intents::record(&cfg.root, id, &req.body, min_publishers(cfg), now as i64)
                        .map(|a| serde_json::to_value(a).unwrap_or_default())
                }
                _ => return Resp::err(404, "not found"),
            };
            match r {
                Ok(v) => Resp::json(200, &v),
                Err(code) => Resp::err(status(code), code),
            }
        }
        (m, p) if p.ends_with("/votes") => {
            let id = &p["/v1/packs/".len().min(p.len())..p.len() - "/votes".len()];
            if !sp::valid_id(id) {
                return Resp::err(400, "bad_id");
            }
            let r = match m {
                "GET" => sv::tally(&cfg.root, id),
                "POST" => {
                    let now = now_ms();
                    if !hourly_budget(sh, "vote", policy, now) {
                        return Resp::err(429, "vote budget exceeded");
                    }
                    sv::record(&cfg.root, id, &req.body, now as i64)
                }
                _ => return Resp::err(404, "not found"),
            };
            match r {
                Ok(t) => Resp::json(200, &serde_json::to_value(t).unwrap_or_default()),
                Err(code) => Resp::err(status(code), code),
            }
        }
        ("GET", p) => match sp::get(&cfg.root, &p["/v1/packs/".len().min(p.len())..]) {
            Ok(bytes) => Resp {
                status: 200,
                ctype: "application/json",
                body: bytes,
            },
            Err(code) => Resp::err(status(code), code),
        },
        _ => Resp::err(404, "not found"),
    }
}

/// Takes one signed write (`what`: vote, advert, gap) from the token's hourly budget; false when it is used up.
///
/// SECURITY: per token and kind (CWE-770), keyed by the token's digest (CWE-316).
fn hourly_budget(sh: &Shared, what: &str, policy: &TokenPolicy, now: u64) -> bool {
    let mut st = sh.state.lock().unwrap_or_else(|e| e.into_inner());
    let q = st
        .vote_windows
        .entry(format!("{what}:{}", hex(&Sha256::digest(policy.token.as_bytes()))))
        .or_default();
    while q.front().is_some_and(|&t| t + 3_600_000 < now) {
        q.pop_front();
    }
    if q.len() >= VOTES_PER_HOUR {
        return false;
    }
    q.push_back(now);
    true
}

/// How many distinct voters, publishers or reporters a warning, consensus or gap row needs (`--warn-k`).
fn min_publishers(cfg: &ServeConfig) -> usize {
    use crate::serve_votes as sv;
    match cfg.warn_k {
        0 => sv::DEFAULT_WARN_K,
        k => k.max(sv::MIN_WARN_K),
    }
}

/// True for the routes of `--embodied`.
fn embodied_path(p: &str) -> bool {
    p == "/v1/bodies"
        || p == "/v1/reputation"
        || p.starts_with("/v1/reputation/")
        || p == "/v1/embodied/gaps"
        // NXDB-104: the board reads the gap rows of this server, so it belongs to the same switch.
        || p == "/v1/embodied/gaps/board"
}

/// NXDB-58.W2 / W13, NXDB-68: the body directory, the reputation book and the gap board (serve_embodied.rs).
fn embodied_route(req: &Req, sh: &Shared, e: &crate::serve_embodied::Embodied, policy: &TokenPolicy) -> Resp {
    let cfg = &sh.cfg;
    let now = now_ms();
    let rk = cfg.revocations_key.as_deref();
    let (status, v) = match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/v1/bodies") => {
            let p = |k: &str| parse_query_param(&req.query, k).filter(|v| !v.is_empty());
            let after = p("after");
            if after.is_some_and(|a| !crate::serve_witness::valid_key(a)) {
                return Resp::err(400, "bad_filter");
            }
            let q = crate::body_directory::Query {
                capability: p("capability"),
                app: p("app"),
                os: p("os"),
                sandbox: p("sandbox"),
                device: p("device"),
            };
            let limit = p("limit").and_then(|s| s.parse().ok()).unwrap_or(50);
            e.find(&cfg.root, rk, &q, after, limit, now as i64)
        }
        ("POST", "/v1/bodies") => {
            if !hourly_budget(sh, "advert", policy, now) {
                return Resp::err(429, "advert budget exceeded");
            }
            e.advertise(&cfg.root, rk, &req.body, now as i64)
        }
        // SECURITY: what a task's outcome was is the reporter's word: admin only (NIST AC-3, AC-6).
        ("POST", "/v1/reputation") if policy.role != Role::Admin => return Resp::err(403, "forbidden"),
        ("POST", "/v1/reputation") => e.event(&cfg.root, cfg.receipt_log_key.as_deref(), &req.body, now as i64),
        ("GET", p) if p.starts_with("/v1/reputation/") => e.reputation(&p["/v1/reputation/".len()..]),
        ("GET", "/v1/embodied/gaps") => {
            let p = |k: &str| parse_query_param(&req.query, k).filter(|v| !v.is_empty());
            e.gaps(p("kind"), p("app"), min_publishers(cfg), now as i64)
        }
        // NXDB-104: which asked skills a published pack has answered. Reading only; the reports come in on
        // `POST /v1/packs/{id}/replays` below.
        ("GET", "/v1/embodied/gaps/board") => {
            let p = |k: &str| parse_query_param(&req.query, k).filter(|v| !v.is_empty());
            e.gap_board(
                &cfg.root,
                p("app"),
                p("intent"),
                p("status"),
                min_publishers(cfg),
                now as i64,
            )
        }
        ("POST", "/v1/embodied/gaps") => {
            if !hourly_budget(sh, "gap", policy, now) {
                return Resp::err(429, "gap report budget exceeded");
            }
            e.report_gap(&cfg.root, rk, &req.body, min_publishers(cfg), now as i64)
        }
        _ => return Resp::err(404, "not found"),
    };
    Resp::json(status, &v)
}

/// EMB-46 / EMB-47 witness: `GET|POST /v1/receipt-heads` (latest master tree head; admin posts a newer head with a
/// consistency proof) and `GET|POST /v1/revocations` (master-signed list, served byte for byte; admin posts a newer
/// one). Off (404) unless the matching master key is pinned.
fn witness_route(req: &Req, cfg: &ServeConfig, role: Role) -> Resp {
    use crate::serve_witness as w;
    let status = |code: &str| match code {
        "bad_head" | "bad_list" | "wrong_key" | "list_from_future" => 400,
        "rollback" | "inconsistent" | "stale_list" => 409,
        _ => 500,
    };
    let key = if req.path == "/v1/receipt-heads" {
        cfg.receipt_log_key.as_deref()
    } else {
        cfg.revocations_key.as_deref()
    };
    let Some(key) = key else {
        return Resp::err(404, "not found");
    };
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/v1/receipt-heads") => match w::latest_head(&cfg.root) {
            Ok(h) => Resp::json(200, &serde_json::json!({ "head": h, "log_key": key })),
            Err(c) => Resp::err(status(c), c),
        },
        ("GET", "/v1/revocations") => match w::revocations(&cfg.root) {
            Ok(Some(doc)) => Resp::json(200, &serde_json::to_value(doc).unwrap_or_default()),
            Ok(None) => Resp::err(404, "no list held"),
            Err(c) => Resp::err(status(c), c),
        },
        // SECURITY: only an admin may write what the server witnesses (NIST AC-3, AC-6).
        ("POST", _) if role != Role::Admin => Resp::err(403, "forbidden"),
        ("POST", "/v1/receipt-heads") => match w::post_head(&cfg.root, &req.body, key) {
            Ok((h, changed)) => Resp::json(200, &serde_json::json!({ "head": h, "changed": changed })),
            Err(c) => Resp::err(status(c), c),
        },
        ("POST", "/v1/revocations") => match w::post_revocations(&cfg.root, &req.body, key, now_ms() as i64) {
            Ok((issued_at, scopes, keys)) => Resp::json(
                200,
                &serde_json::json!({ "issued_at": issued_at, "scopes": scopes, "keys": keys }),
            ),
            Err(c) => Resp::err(status(c), c),
        },
        _ => Resp::err(404, "not found"),
    }
}

/// `GET /v1/partitions/<name>/meta` and `/range`: the partition files directly in the folder.
///
/// Security: a reader token gets search results and not the whole text of a store (least privilege, NIST AC-6,
/// CWE-200). The document partitions of a store lie in `parts/` and are not served here, and the store's own files
/// beside them ([`crate::snapshot::PRIVATE_FILES`]: lesson memory, research cache, import list, edits, id index) answer
/// 404, as if they were not there. `nxdb snapshot` copies a store.
fn partition_route(rest: &str, query: &str, root: &Path) -> Resp {
    let name = rest.strip_suffix("/meta").or_else(|| rest.strip_suffix("/range"));
    // Upper and lower case are the same file on some file systems (CWE-178).
    let private = |n: &str| {
        let file = format!("{n}.nxdbp");
        crate::snapshot::PRIVATE_FILES
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&file))
    };
    if name.is_some_and(private) {
        return Resp::err(404, "partition not found");
    }
    if let Some(name) = rest.strip_suffix("/meta") {
        if !valid_part_name(name) {
            return Resp::err(400, "invalid partition name");
        }
        match part_meta(name, &root.join(format!("{name}.nxdbp"))) {
            Ok(m) => Resp::json(200, &serde_json::to_value(m).unwrap_or_default()),
            Err(_) => Resp::err(404, "partition not found"),
        }
    } else if let Some(name) = rest.strip_suffix("/range") {
        if !valid_part_name(name) {
            return Resp::err(400, "invalid partition name");
        }
        let off = parse_query_param(query, "offset")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let len = parse_query_param(query, "len")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let path = root.join(format!("{name}.nxdbp"));
        // The same answer as `/meta` for a partition that is not there.
        if !path.is_file() {
            return Resp::err(404, "partition not found");
        }
        match read_raw_range(&path, off, len) {
            Ok(bytes) => Resp {
                status: 200,
                ctype: "application/octet-stream",
                body: bytes,
            },
            // SECURITY: fixed message; the OS error (which may name paths) stays on the server (CWE-209).
            Err(_) => Resp::err(400, "range not readable"),
        }
    } else {
        Resp::err(404, "not found")
    }
}

/// The shared store, opened on first use and opened again when another program taught, forgot or compacted (the check
/// costs three file look-ups per request). None: no store, or it does not open; the caller answers 503.
///
/// Security: a state that cannot be read is never replaced by the old one, which could show a text that was forgotten
/// (fail closed, CWE-636, CWE-212). A failed open is remembered for `REOPEN_AFTER`, so that requests cannot make the
/// server read a damaged store again and again (CWE-400).
fn shared_store(sh: &Shared, scope: &Scope) -> Option<Arc<Store>> {
    let mut c = sh.stores[scope.slot].lock().unwrap_or_else(|e| e.into_inner());
    if c.store.as_ref().is_some_and(|st| st.is_current()) {
        return c.store.clone();
    }
    c.store = None;
    let now = crate::store::state_stamp(scope.root)?;
    if c.failed
        .is_some_and(|(stamp, at)| stamp == now && at.elapsed() < REOPEN_AFTER)
    {
        return None;
    }
    // Opened under the lock so concurrent first requests open it once, not once each.
    match Store::open(scope.root, 64) {
        Ok(mut st) => {
            if sh.cfg.count_uses {
                st.count_uses();
            }
            c.failed = None;
            c.store = Some(Arc::new(st));
        }
        Err(_) => c.failed = Some((now, Instant::now())),
    }
    c.store.clone()
}

/// Body of `POST /v1/snapshot/query` (audit 2026-12-19 item 18: the GET form returns raw hits only).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FocalBody {
    /// The question (`q` accepted too).
    #[serde(alias = "q")]
    query: String,
    /// Token budget of the composed context (composer default when absent).
    #[serde(default)]
    budget: Option<usize>,
    /// Most partitions read.
    #[serde(default)]
    partitions: Option<usize>,
    /// Most passages returned.
    #[serde(default)]
    chunks: Option<usize>,
}

/// `POST /v1/snapshot/query`: the focal context the composer builds for a question (the same context `nxdb compose
/// --chat` gives a local chat): the rendered block, one source per `[n]` marker with its partition root, and costs.
///
/// Security: strict JSON (unknown fields refused), question 1 byte..64 KiB without NUL, every number range-checked by
/// `ComposeCfg::validate` before any read (CWE-20, CWE-400); the rendered text is neutralised by `compose::render`
/// (stored text is data, not instructions); errors are fixed codes (CWE-209).
fn focal_context(sh: &Shared, scope: &Scope, body: &[u8]) -> Resp {
    let Ok(b) = serde_json::from_slice::<FocalBody>(body) else {
        return Resp::err(400, "invalid json");
    };
    if b.query.trim().is_empty() || b.query.len() > 64 << 10 || b.query.contains('\0') {
        return Resp::err(400, "bad question");
    }
    let mut cfg = crate::compose::ComposeCfg::default();
    if let Some(v) = b.budget {
        cfg.budget_tokens = v;
    }
    if let Some(v) = b.partitions {
        cfg.max_partitions = v;
    }
    if let Some(v) = b.chunks {
        cfg.max_chunks = v;
    }
    if cfg.validate().is_err() {
        return Resp::err(400, "out of range");
    }
    let Some(store) = shared_store(sh, scope) else {
        return Resp::err(503, "store unavailable");
    };
    match crate::compose::compose(&store, &b.query, &cfg) {
        Ok(c) => {
            let sources: Vec<serde_json::Value> = c
                .chunks
                .iter()
                .enumerate()
                .map(|(i, ch)| {
                    serde_json::json!({"n": i + 1, "source": ch.source, "partition_root": ch.partition_root,
                        "cite": ch.cite.as_deref().map(crate::compose::neutralise)})
                })
                .collect();
            Resp::json(
                200,
                &serde_json::json!({"query": b.query, "path": c.path, "render": crate::compose::render(&c),
                    "sources": sources, "tokens": c.tokens, "budget_tokens": c.budget_tokens,
                    "partitions_read": c.partitions_read, "partitions_unreadable": c.partitions_unreadable}),
            )
        }
        Err(_) => Resp::err(503, "context unavailable"),
    }
}

/// What the two plain search routes found.
struct Hits {
    /// Snippets of the matching documents.
    hits: Vec<String>,
    /// Selected partitions that could not be read or failed their check: hits may be missing.
    unreadable: Vec<String>,
}

/// Searches the scope's store for `query`. An empty one finds nothing and is not searched.
///
/// # Errors
/// The answer to send, 503: the store does not open, or its word table failed a check, so no answer can be trusted.
///
/// Security: fixed texts (CWE-209). For any other query an empty list means "searched and not found" (fail closed,
/// CWE-636), as far as `unreadable` is empty too.
fn query_store_hits(sh: &Shared, scope: &Scope, query: &str, limit: usize) -> Result<Hits, Resp> {
    let mut found = Hits {
        hits: Vec::new(),
        unreadable: Vec::new(),
    };
    if query.trim().is_empty() {
        return Ok(found);
    }
    // Twice at most: another program may replace a file while it is searched.
    for last in [false, true] {
        let store = shared_store(sh, scope).ok_or_else(|| Resp::err(503, "store unavailable"))?;
        let rep = store.query(query, 16, 4, limit, true);
        if !last && !rep.complete() && !store.is_current() {
            continue;
        }
        if rep.router_error.is_some() {
            return Err(Resp::err(503, "store unavailable"));
        }
        found.hits = rep.matches.into_iter().map(|m| m.snippet).collect();
        found.unreadable = rep.partitions_unreadable;
        break;
    }
    Ok(found)
}

fn part_meta(name: &str, path: &Path) -> Result<PartitionMeta, String> {
    let r = PartitionReader::open(path).map_err(|e| e.to_string())?;
    // SECURITY: stream the file hash in a fixed 64 KiB buffer instead of reading the whole partition into memory
    // (`fs::read`) on every `/meta` request. An authenticated reader could otherwise force an allocation the size of
    // the partition on each call, amplifying a small request into large memory use (CWE-400). Peak memory here is one
    // 64 KiB buffer regardless of partition size; the length and digest are identical to hashing the whole file.
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        // SECURITY: saturating add cannot wrap into a small count on a pathological file (CWE-190).
        total = total.saturating_add(n as u64);
    }
    Ok(PartitionMeta {
        name: name.to_string(),
        root_sha256: r.manifest().root.clone(),
        bytes: total,
        file_sha256: hex(hasher.finalize().as_slice()),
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

fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Builds the server's TLS 1.3 configuration from a PEM certificate chain and a PEM private key (PKCS#8, PKCS#1 or
/// SEC1). Errors name the file that failed, never its contents.
///
/// Security: TLS 1.3 only (NIST SP 800-52r2, SC-8); the key file should be readable by the server's user alone
/// (operator's job; the key never leaves this process). ALPN offers `http/1.1`.
pub fn tls_server_config(cert_pem: &Path, key_pem: &Path) -> Result<Arc<rustls::ServerConfig>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_pem)
        .and_then(|it| it.collect::<Result<Vec<_>, _>>())
        .map_err(|_| format!("cannot read certificates from {}", cert_pem.display()))?;
    if certs.is_empty() {
        return Err(format!("no certificate in {}", cert_pem.display()));
    }
    let key = PrivateKeyDer::from_pem_file(key_pem)
        .map_err(|_| format!("cannot read private key from {}", key_pem.display()))?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("tls certificate or key rejected: {e}"))?;
    cfg.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    // HWOPT-10: stateless TLS 1.3 session tickets eliminate full handshakes on reconnect.
    cfg.ticketer = rustls::crypto::ring::Ticketer::new().map_err(|e| format!("tls ticketer: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Builds a client TLS 1.3 configuration that trusts only the CA (or self-signed server) certificates in `ca_pem`.
///
/// Security: certificates are always verified against these roots and the server name (no "insecure" mode exists,
/// CWE-295); pin the server's own certificate for a self-signed server.
pub fn tls_client_config(ca_pem: &Path) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(ca_pem).map_err(|_| format!("cannot read {}", ca_pem.display()))? {
        let c = c.map_err(|_| format!("bad certificate in {}", ca_pem.display()))?;
        roots.add(c).map_err(|e| format!("certificate rejected: {e}"))?;
    }
    if roots.is_empty() {
        return Err(format!("no certificate in {}", ca_pem.display()));
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("tls: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    cfg.resumption = rustls::client::Resumption::in_memory_sessions(32);
    Ok(Arc::new(cfg))
}

/// Refuses plain HTTP on a non-loopback address (bearer tokens would cross the network in clear text, CWE-319).
pub fn check_listener(addr: &SocketAddr, tls: bool) -> Result<(), String> {
    if !tls && !addr.ip().is_loopback() {
        return Err(format!(
            "refusing plain HTTP on {addr}: give --tls-cert and --tls-key, or bind to 127.0.0.1 / ::1 (for example \
             behind a Cloudflare Tunnel connector on the same machine)"
        ));
    }
    Ok(())
}

/// Checks the strength of a server token by its length: Err on an address other machines can reach, Ok(Some(warning)) on
/// a loopback address, Ok(None) for a token that is long enough. `name` says which token is meant.
///
/// Security: a short token can be found by trying (CWE-521, CWE-307): nothing limits wrong tokens except the
/// connection cap. A loopback address is only warned about, because it is used for quick local tests, but a tunnel can
/// make it public, so the warning says so. The message never holds the token (CWE-532).
pub fn check_token(addr: &SocketAddr, name: &str, token: &str) -> Result<Option<String>, String> {
    let n = token.chars().count();
    if n >= MIN_TOKEN_CHARS {
        return Ok(None);
    }
    let what = format!("{name} has only {n} character(s) and can be guessed; make one with: openssl rand -hex 32");
    if addr.ip().is_loopback() {
        return Ok(Some(format!(
            "{what} (accepted because {addr} is only for this machine; do not put a tunnel in front of it)"
        )));
    }
    Err(format!("{what} (at least {MIN_TOKEN_CHARS} characters on {addr})"))
}

/// Checks before the start that there is something to serve in `root`. Err: the server would answer every question
/// with 503. Ok(Some(text)): it can start, but the search routes will do so (the text says why). `other` is true when
/// the server has another use without a store of its own: tenants, the pack commons, the embodied records, or the
/// receipt log and revocation list.
///
/// A folder of loose partition files can be served without a store (`/v1/partitions/`). A store without its router
/// file, or with an empty or changed one, is damaged and never taken for such a folder, although its other files match.
///
/// Security: a wrong or damaged folder is noticed by the person who starts the server, not by its clients (CWE-636,
/// NIST SI-7). The text names no file contents.
pub fn check_root(root: &Path, other: bool) -> Result<Option<String>, String> {
    // SECURITY: a mistyped path, or a drive that is not connected, must not become a new and empty pack commons or
    // reputation book, because `--packs` and `--embodied` make the folders they need (CWE-636).
    if !root.is_dir() {
        return Err(format!(
            "there is no folder {}: check the path, or make the folder first",
            root.display()
        ));
    }
    if crate::store::state_stamp(root).is_some() {
        // The open does not read the word table of the router file, and without it every question gets 503: check the
        // whole file. Partition files are not read here: the answers name one that cannot be read.
        return Store::open(root, 64)
            .and_then(|_| {
                PartitionReader::open(&root.join("router.nxdbp"))
                    .and_then(|mut r| r.verify_all())
                    .map_err(|e| format!("router.nxdbp: {e}"))
            })
            .map(|_| None)
            .map_err(|e| format!("the store in {} does not open: {e}", root.display()));
    }
    // `store build` makes `parts/` first, then the router file, then the id index: with an id index there was a router
    // file once. `parts/` alone is a build that has not finished, or a folder of loose files.
    if root.join("router.nxdbp").exists() || root.join(crate::store::edit::IDS_FILE).exists() {
        return Err(format!(
            "the store in {} is damaged: its router.nxdbp is missing or empty; restore the folder from a copy",
            root.display()
        ));
    }
    let why = format!(
        "{} is not a store (no router.nxdbp), or its build has not finished",
        root.display()
    );
    let partitions = || {
        fs::read_dir(root).is_ok_and(|d| {
            d.flatten()
                .any(|f| Path::new(&f.file_name()).extension().is_some_and(|x| x == "nxdbp"))
        })
    };
    if other || partitions() {
        return Ok(Some(format!("{why}: search and chat requests get status 503")));
    }
    Err(format!("{why}; make one with `nxdb store build`"))
}

/// Decrements the active-connection count when a connection thread ends, however it ends.
struct ConnGuard(Arc<Shared>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_tcp(stream: TcpStream, sh: &Shared) {
    let _ = stream.set_nonblocking(false);
    // SECURITY: timeouts bound slow clients, including a stalled TLS handshake (CWE-400, slowloris).
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_nodelay(true);
    match &sh.cfg.tls {
        Some(tls) => {
            let Ok(conn) = rustls::ServerConnection::new(Arc::clone(tls)) else {
                return;
            };
            let mut rd = BufReader::new(rustls::StreamOwned::new(conn, Heard { stream, any: false }));
            for i in 0..MAX_KEEPALIVE_REQS {
                if !serve_one(&mut rd, sh, i + 1 < MAX_KEEPALIVE_REQS) {
                    break;
                }
            }
            // Close cleanly (close_notify) so the client can tell a complete response from a cut one. Without a finished
            // handshake there was no response, and closing would wait for the client once more.
            let mut s = rd.into_inner();
            if !s.conn.is_handshaking() {
                s.conn.send_close_notify();
                let _ = s.flush();
            }
        }
        None => {
            let mut rd = BufReader::new(stream);
            for i in 0..MAX_KEEPALIVE_REQS {
                if !serve_one(&mut rd, sh, i + 1 < MAX_KEEPALIVE_REQS) {
                    break;
                }
            }
        }
    }
}

/// Writes the use counts of the open stores that have waited for a minute ([`Store::write_uses_when_due`]), so that a
/// server which is stopped or killed loses the uses of at most the last minute, also when no more questions come.
fn write_uses(sh: &Shared) {
    if !sh.cfg.count_uses {
        return;
    }
    for slot in &sh.stores {
        // A store that is being opened is left for the next turn. The slot is free again before anything is written.
        let st = slot.try_lock().ok().and_then(|c| c.store.clone());
        if let Some(st) = st {
            st.write_uses_when_due();
        }
    }
}

/// Runs the blocking `nxdb serve` loop on `listener` until `stop` is set.
///
/// Errors: plain HTTP on a non-loopback listener (see `check_listener`), or a listener that cannot be polled.
/// Security: deny by default (tokens), TLS 1.3 when `cfg.tls` is set, at most `max_conns` connections at once (a
/// connection over the cap is closed at once: plain HTTP gets a 503, TLS is dropped before the handshake). Such
/// connections are counted in the audit log, one line per 10 s at most. A program that is killed loses what was counted
/// since the last line, so about 10 s.
pub fn run_server(listener: TcpListener, cfg: ServeConfig, stop: Arc<AtomicBool>) -> Result<(), String> {
    let addr = listener.local_addr().map_err(|e| format!("listener: {e}"))?;
    check_listener(&addr, cfg.tls.is_some())?;
    // Blocking accept: a non-blocking poll with a sleep added up to the sleep time to every request (measured 2.1 ms
    // per loopback round trip with a 2 ms sleep; the build before NXDB-64b slept 10 ms). `stop_server` wakes it.
    listener.set_nonblocking(false).map_err(|e| format!("listener: {e}"))?;
    let cap = match cfg.max_conns {
        0 => DEFAULT_MAX_CONNS,
        n => n.min(MAX_CONNS_CEILING),
    };
    let n_tenants = cfg.tenants.len();
    // SECURITY: open every audit log (and load its chain head) before the first request; a log that cannot be read
    // stops the server instead of serving unaudited (NIST AU-5).
    let audits = std::iter::once(&cfg.root)
        .chain(cfg.tenants.iter().map(|t| &t.root))
        .map(|r| crate::audit_chain::AuditChain::open(&r.join("audit.jsonl")))
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|e| format!("audit log: {e}"))?;
    // SECURITY: a damaged or locked book stops the start instead of serving an empty one (CWE-636).
    let embodied = match cfg.embodied {
        true => Some(crate::serve_embodied::Embodied::open(&cfg.root)?),
        false => None,
    };
    let sh = Arc::new(Shared {
        audits,
        consensus: Mutex::default(),
        embodied,
        cfg,
        busy: Mutex::new(crate::audit_chain::Counted::new(BUSY_LINE_EVERY)),
        state: Mutex::new(ServerState::default()),
        stores: (0..=n_tenants).map(|_| Mutex::new(StoreCache::default())).collect(),
        quotas: crate::serve_tenants::Quotas::new(n_tenants),
        active: AtomicUsize::new(0),
    });
    // `accept` below waits without a limit, so another thread writes the refusals that waited for the interval.
    let ended = Arc::new(AtomicBool::new(false));
    let writer = {
        let (sh, ended) = (Arc::clone(&sh), Arc::clone(&ended));
        std::thread::spawn(move || {
            while !ended.load(Ordering::Acquire) {
                std::thread::park_timeout(Duration::from_secs(1));
                log_busy(&sh, false);
                write_uses(&sh);
            }
        })
    };
    let end = loop {
        if stop.load(Ordering::Relaxed) {
            break Ok(());
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                if stop.load(Ordering::Relaxed) {
                    break Ok(());
                }
                if sh.active.fetch_add(1, Ordering::AcqRel) >= cap {
                    sh.active.fetch_sub(1, Ordering::AcqRel);
                    if sh.cfg.tls.is_none() {
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                        write_resp(&mut stream, &Resp::err(503, "server busy"), false);
                    }
                    // SECURITY: a full server is a sign of an attack or of a limit set too low (CWE-778).
                    sh.busy.lock().unwrap_or_else(|e| e.into_inner()).note();
                    log_busy(&sh, false);
                    continue;
                }
                let guard = ConnGuard(Arc::clone(&sh));
                std::thread::spawn(move || {
                    let g = guard;
                    handle_tcp(stream, &g.0);
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            // Transient per-connection failures (reset before accept, out of descriptors) must not end the server.
            Err(ref e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::ConnectionReset
                ) => {}
            Err(e) if e.raw_os_error().is_some_and(|c| c == 23 || c == 24) => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => break Err(format!("accept: {e}")),
        }
    };
    ended.store(true, Ordering::Release);
    writer.thread().unpark();
    let _ = writer.join();
    log_busy(&sh, true);
    end
}

/// Stops a server started by `run_server` on `addr`: sets `stop`, then connects once so the blocking accept returns.
pub fn stop_server(addr: SocketAddr, stop: &AtomicBool) {
    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect_timeout(&addr, Duration::from_secs(1));
}

/// One page of [`NxdbClient::find_bodies`]: checked adverts, each with the server's reputation counts, and the cursor.
pub type BodiesPage = (Vec<(crate::body_directory::Advert, serde_json::Value)>, Option<String>);

/// NXDB-66 / NXDB-57: client for `nxdb serve`, plain HTTP (loopback) or TLS 1.3, with verified partition downloads.
pub struct NxdbClient {
    addr: SocketAddr,
    token: String,
    tls: Option<(Arc<rustls::ClientConfig>, ServerName<'static>)>,
}

impl NxdbClient {
    /// Plain HTTP client, for a server on this machine. With any other address every request is an error, because the
    /// token would cross the network in clear text (CWE-319): use [`NxdbClient::with_tls`] there.
    pub fn new(addr: SocketAddr, token: impl Into<String>) -> Self {
        Self {
            addr,
            token: token.into(),
            tls: None,
        }
    }

    /// TLS 1.3 client: `server_name` must match the server certificate (DNS name or IP address).
    pub fn with_tls(
        addr: SocketAddr,
        server_name: &str,
        token: impl Into<String>,
        cfg: Arc<rustls::ClientConfig>,
    ) -> Result<Self, String> {
        let name = ServerName::try_from(server_name.to_string()).map_err(|_| "invalid server name".to_string())?;
        Ok(Self {
            addr,
            token: token.into(),
            tls: Some((cfg, name)),
        })
    }

    fn exchange<S: Read + Write>(
        &self,
        s: &mut S,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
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
        // SECURITY: cap the response at the largest legitimate one (an 8 MiB revocation list + headers), CWE-400.
        s.take((MAX_REMOTE_RANGE as usize).max(crate::serve_witness::MAX_LIST_BODY + 1024) as u64 + 64 * 1024)
            .read_to_end(&mut raw)
            .map_err(|e| e.to_string())?;
        Ok(raw)
    }

    /// Sends one request and returns the status and the body.
    ///
    /// Errors: the address needs TLS, the token cannot stand in a header, or the connection failed.
    fn request(&self, method: &str, target: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), String> {
        // SECURITY: checked before the connection is opened, so not even the first packet leaves (CWE-319, NIST SC-8).
        // `to_canonical` reads an IPv4 address written as IPv6 (`::ffff:127.0.0.1`) as what it is.
        if self.tls.is_none() && !self.addr.ip().to_canonical().is_loopback() {
            return Err(format!(
                "refusing plain HTTP to {}: the token would cross the network in clear text; use NxdbClient::with_tls",
                self.addr
            ));
        }
        // SECURITY: a line break in the token would add header lines of its own (CWE-113). Letters outside ASCII pass:
        // `nxdb serve` takes such a token.
        if self.token.chars().any(char::is_control) {
            return Err("the token has characters that cannot be sent".into());
        }
        let tcp = TcpStream::connect_timeout(&self.addr, IO_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
        let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
        let _ = tcp.set_nodelay(true);
        let raw = match &self.tls {
            None => {
                let mut s = tcp;
                self.exchange(&mut s, method, target, body)?
            }
            Some((cfg, name)) => {
                let conn =
                    rustls::ClientConnection::new(Arc::clone(cfg), name.clone()).map_err(|e| format!("tls: {e}"))?;
                let mut s = rustls::StreamOwned::new(conn, tcp);
                self.exchange(&mut s, method, target, body)?
            }
        };
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("malformed HTTP response")?;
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

    /// `GET /v1/snapshot/query`: the store's matching snippets for `q` (1..=20 of them).
    pub fn query(&self, q: &str, limit: usize) -> Result<serde_json::Value, String> {
        let enc: String = q
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        let (st, body) = self.request("GET", &format!("/v1/snapshot/query?q={enc}&limit={limit}"), None)?;
        if st != 200 {
            return Err(format!("query status {st}"));
        }
        serde_json::from_slice(&body).map_err(|e| e.to_string())
    }

    /// `POST /v1/snapshot/query`: the composed focal context for `question` within `budget` tokens.
    pub fn focal_context(&self, question: &str, budget: usize) -> Result<serde_json::Value, String> {
        let payload =
            serde_json::to_vec(&serde_json::json!({"query": question, "budget": budget})).map_err(|e| e.to_string())?;
        let (st, body) = self.request("POST", "/v1/snapshot/query", Some(&payload))?;
        if st != 200 {
            return Err(format!("context status {st}"));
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

    /// `POST /v1/packs` (admin token): publishes one signed pack file's exact bytes; returns the server's summary.
    pub fn publish_pack(&self, pack_bytes: &[u8]) -> Result<serde_json::Value, String> {
        let (st, body) = self.request("POST", "/v1/packs", Some(pack_bytes))?;
        let v: serde_json::Value = serde_json::from_slice(&body).map_err(|_| "malformed response".to_string())?;
        if st != 200 {
            return Err(format!("publish status {st}: {}", v["error"].as_str().unwrap_or("?")));
        }
        Ok(v)
    }

    /// `GET /v1/packs`: one page of pack summaries (`limit` 1..=200) after the id `after`.
    pub fn list_packs(&self, after: Option<&str>, limit: usize) -> Result<serde_json::Value, String> {
        let mut target = format!("/v1/packs?limit={}", limit.clamp(1, crate::serve_packs::MAX_PAGE));
        if let Some(a) = after {
            if !crate::serve_packs::valid_id(a) {
                return Err("invalid pack id".into());
            }
            target.push_str(&format!("&after={a}"));
        }
        let (st, body) = self.request("GET", &target, None)?;
        if st != 200 {
            return Err(format!("list status {st}"));
        }
        serde_json::from_slice(&body).map_err(|e| e.to_string())
    }

    /// `POST /v1/packs/{id}/votes`: one signed replay report from this node's key; returns the pack's tally.
    pub fn vote(
        &self,
        key: &ring::signature::Ed25519KeyPair,
        id: &str,
        app_version: &str,
        ok: u32,
        fail: u32,
    ) -> Result<serde_json::Value, String> {
        if !crate::serve_packs::valid_id(id) {
            return Err("invalid pack id".into());
        }
        let v = crate::serve_votes::sign(key, id, app_version, ok, fail, now_ms() as i64);
        let body = serde_json::to_vec(&v).map_err(|e| e.to_string())?;
        let (st, resp) = self.request("POST", &format!("/v1/packs/{id}/votes"), Some(&body))?;
        let j: serde_json::Value = serde_json::from_slice(&resp).map_err(|_| "malformed response".to_string())?;
        if st != 200 {
            return Err(format!("vote status {st}: {}", j["error"].as_str().unwrap_or("?")));
        }
        Ok(j)
    }

    /// `POST /v1/packs/{id}/replays` (NXDB-104): a replay report that names one app and one intent of the pack,
    /// signed with this node's key. The pack's own score is not touched; `vote` does that.
    ///
    /// # Errors
    /// An invalid pack id, a transport error, or a status other than 200 (`bad_report`, `no_such_pair`, `own_pack`,
    /// `stale_report`, `limit_reached`, `not_found`).
    #[allow(clippy::too_many_arguments)]
    pub fn replay_intent(
        &self,
        key: &ring::signature::Ed25519KeyPair,
        id: &str,
        app: &str,
        app_version: &str,
        intent: &str,
        ok: u32,
        fail: u32,
    ) -> Result<serde_json::Value, String> {
        if !crate::serve_packs::valid_id(id) {
            return Err("invalid pack id".into());
        }
        let r = crate::serve_intents::sign(key, id, app, app_version, intent, ok, fail, now_ms() as i64);
        let body = serde_json::to_vec(&r).map_err(|e| e.to_string())?;
        let (st, resp) = self.request("POST", &format!("/v1/packs/{id}/replays"), Some(&body))?;
        let j: serde_json::Value = serde_json::from_slice(&resp).map_err(|_| "malformed response".to_string())?;
        if st != 200 {
            return Err(format!("replay status {st}: {}", j["error"].as_str().unwrap_or("?")));
        }
        Ok(j)
    }

    /// `GET /v1/embodied/gaps/board[?app=&intent=&status=]` (NXDB-104): the asked "cannot do yet" rows with the packs
    /// that answered them.
    ///
    /// # Errors
    /// A filter that is not allowed, a transport error, or a status other than 200.
    pub fn gap_board(
        &self,
        app: Option<&str>,
        intent: Option<&str>,
        status: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        // SECURITY: the filters are checked here as well as on the server, so a typo is an error of this call and
        // nothing unchecked reaches the query string (CWE-20).
        if app.is_some_and(|a| !crate::serve_votes::valid_app(a))
            || intent.is_some_and(|i| !crate::body_skills::SKILL_INTENTS.contains(&i))
            || status.is_some_and(|s| s != "open" && s != "closed")
        {
            return Err("bad_filter".into());
        }
        let target = format!(
            "/v1/embodied/gaps/board?app={}&intent={}&status={}",
            app.unwrap_or(""),
            intent.unwrap_or(""),
            status.unwrap_or("")
        );
        self.json("gap board", &target, None)
    }

    /// `GET /v1/pack-votes-export[?after=&limit=]`: the primary's signed votes, for a replica to mirror (NXDB-105).
    ///
    /// * `after` — the cursor from the previous page, or `None` for the first page.
    /// * `limit` — votes wanted in this answer; the server clamps it to [`crate::serve_votes::MAX_EXPORT`].
    ///
    /// Returns the votes as the primary sent them and the cursor to ask from next.
    ///
    /// # Errors
    /// The server's error code, or a transport error.
    ///
    /// Security: the caller re-verifies every vote with the voter's own key before storing it; this method does not
    /// trust the primary, it only fetches (CWE-345).
    pub fn export_votes(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<crate::serve_votes::Vote>, Option<String>), String> {
        // SECURITY: the cursor goes into a query string, so only the characters a cursor can hold are sent
        // (hex key, pack id and a version string; CWE-74, CWE-20).
        if after
            .is_some_and(|a| a.len() > 256 || !a.bytes().all(|b| b.is_ascii_alphanumeric() || b"|.:_-+".contains(&b)))
        {
            return Err("bad_cursor".into());
        }
        let mut path = format!(
            "/v1/pack-votes-export?limit={}",
            limit.min(crate::serve_votes::MAX_EXPORT)
        );
        if let Some(a) = after {
            path.push_str("&after=");
            path.push_str(a);
        }
        let resp = self.json("export votes", &path, None)?;
        // SECURITY: named fields only, and a page longer than the server's own cap is refused rather than stored
        // (CWE-400, CWE-436).
        let votes: Vec<crate::serve_votes::Vote> =
            serde_json::from_value(resp["votes"].clone()).map_err(|_| "bad answer".to_string())?;
        if votes.len() > crate::serve_votes::MAX_EXPORT {
            return Err("primary sent too many votes".into());
        }
        let next = resp["next"].as_str().map(str::to_string);
        Ok((votes, next))
    }

    /// `GET /v1/pack-warnings[?app=]`: app-update early warnings (at least k distinct voters).
    pub fn pack_warnings(&self, app: Option<&str>) -> Result<serde_json::Value, String> {
        let target = match app {
            Some(a) if crate::serve_votes::valid_app(a) => format!("/v1/pack-warnings?app={a}"),
            Some(_) => return Err("invalid app".into()),
            None => "/v1/pack-warnings".to_string(),
        };
        let (st, body) = self.request("GET", &target, None)?;
        if st != 200 {
            return Err(format!("warnings status {st}"));
        }
        serde_json::from_slice(&body).map_err(|e| e.to_string())
    }

    /// Sends `body` (or a GET) and returns the JSON answer of a 200, else `<what>: <code>`.
    fn json(&self, what: &str, target: &str, body: Option<Vec<u8>>) -> Result<serde_json::Value, String> {
        let method = if body.is_some() { "POST" } else { "GET" };
        let (st, resp) = self.request(method, target, body.as_deref())?;
        let j: serde_json::Value = serde_json::from_slice(&resp).map_err(|_| "malformed response".to_string())?;
        if st != 200 {
            return Err(format!("{what}: {}", j["error"].as_str().unwrap_or("?")));
        }
        Ok(j)
    }

    /// `GET /v1/pack-consensus`: skills or recipes at least k publishers have (NXDB-58.W3).
    pub fn pack_consensus(
        &self,
        kind: crate::serve_consensus::Kind,
        app: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let kind = match kind {
            crate::serve_consensus::Kind::Skills => "skills",
            crate::serve_consensus::Kind::Recipes => "recipes",
        };
        let app = match app {
            Some(a) if crate::serve_votes::valid_app(a) => format!("&app={a}"),
            Some(_) => return Err("bad_app".into()),
            None => String::new(),
        };
        self.json("consensus", &format!("/v1/pack-consensus?kind={kind}{app}"), None)
    }

    /// `POST /v1/embodied/gaps`: one gap report of this machine, signed with its key (NXDB-68). `report` is a body of
    /// `body_gaps::reports`.
    pub fn report_gap(
        &self,
        key: &ring::signature::Ed25519KeyPair,
        report: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let s = crate::serve_gaps::sign(key, report, now_ms() as i64)?;
        self.json(
            "gap report",
            "/v1/embodied/gaps",
            Some(serde_json::to_vec(&s).map_err(|e| e.to_string())?),
        )
    }

    /// `GET /v1/embodied/gaps[?kind=&app=]`: what agents cannot do yet and how accessible apps are, from k machines on
    /// (NXDB-68).
    pub fn gaps(&self, kind: Option<&str>, app: Option<&str>) -> Result<serde_json::Value, String> {
        if kind.is_some_and(|k| k != "cannot_do" && k != "a11y")
            || app.is_some_and(|a| !crate::serve_votes::valid_app(a))
        {
            return Err("bad_filter".into());
        }
        let target = format!(
            "/v1/embodied/gaps?kind={}&app={}",
            kind.unwrap_or(""),
            app.unwrap_or("")
        );
        self.json("gaps", &target, None)
    }

    /// `POST /v1/bodies`: this machine's signed advert or withdrawal (NXDB-58.W2).
    pub fn advertise(&self, s: &crate::body_directory::SignedAdvert) -> Result<serde_json::Value, String> {
        self.json(
            "advert",
            "/v1/bodies",
            Some(serde_json::to_vec(s).map_err(|e| e.to_string())?),
        )
    }

    /// `GET /v1/bodies`: one page of machines that match, with the cursor of the next page (NXDB-58.W2).
    ///
    /// Security: every advert's signature, menus and life are checked here again and it must match the query, so a
    /// hostile server cannot invent or alter a machine (CWE-345). The reputation is the server's word.
    pub fn find_bodies(&self, q: &crate::body_directory::Query<'_>, after: Option<&str>) -> Result<BodiesPage, String> {
        q.check()?;
        let mut target = "/v1/bodies?limit=200".to_string();
        for (k, v) in [
            ("capability", q.capability),
            ("app", q.app),
            ("os", q.os),
            ("sandbox", q.sandbox),
            ("device", q.device),
            ("after", after),
        ] {
            if let Some(v) = v {
                target.push_str(&format!("&{k}={v}"));
            }
        }
        let j = self.json("bodies", &target, None)?;
        let now = now_ms() as i64;
        let rows = j["bodies"]
            .as_array()
            .ok_or("malformed response")?
            .iter()
            .map(|r| {
                let s = crate::body_directory::SignedAdvert {
                    advert: r["advert"].as_str().unwrap_or("").into(),
                    sig: r["sig"].as_str().unwrap_or("").into(),
                };
                let a = crate::body_directory::verify(&s)?;
                if !q.matches(&a) || a.expires_at <= now {
                    return Err("bad_advert".to_string());
                }
                Ok((a, r["reputation"].clone()))
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok((rows, j["next"].as_str().map(str::to_string)))
    }

    /// `POST /v1/reputation` (admin): one event about a finished task; returns the machine's counts (NXDB-58.W13).
    pub fn report(&self, e: &crate::serve_embodied::Event) -> Result<serde_json::Value, String> {
        self.json(
            "reputation",
            "/v1/reputation",
            Some(serde_json::to_vec(e).map_err(|e| e.to_string())?),
        )
    }

    /// `GET /v1/reputation/{node key}` (NXDB-58.W13).
    pub fn reputation(&self, node: &str) -> Result<serde_json::Value, String> {
        if !crate::serve_witness::valid_key(node) {
            return Err("bad_node".into());
        }
        self.json("reputation", &format!("/v1/reputation/{node}"), None)
    }

    /// `POST /v1/receipt-heads` (admin): a newer master tree head plus the consistency proof from the held head.
    pub fn post_receipt_head(
        &self,
        head: &crate::serve_witness::SignedTreeHead,
        consistency: &[String],
    ) -> Result<serde_json::Value, String> {
        let body = serde_json::to_vec(&serde_json::json!({ "head": head, "consistency": consistency }))
            .map_err(|e| e.to_string())?;
        let (st, resp) = self.request("POST", "/v1/receipt-heads", Some(&body))?;
        let j: serde_json::Value = serde_json::from_slice(&resp).map_err(|_| "malformed response".to_string())?;
        if st != 200 {
            return Err(format!("head status {st}: {}", j["error"].as_str().unwrap_or("?")));
        }
        Ok(j)
    }

    /// `GET /v1/receipt-heads`, checked against the caller's pinned `log_key` (the server is not trusted).
    pub fn receipt_head(&self, log_key: &str) -> Result<Option<crate::serve_witness::SignedTreeHead>, String> {
        let (st, body) = self.request("GET", "/v1/receipt-heads", None)?;
        if st != 200 {
            return Err(format!("head status {st}"));
        }
        let j: serde_json::Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        if j["head"].is_null() {
            return Ok(None);
        }
        let h: crate::serve_witness::SignedTreeHead =
            serde_json::from_value(j["head"].clone()).map_err(|_| "bad_head".to_string())?;
        crate::serve_witness::verify_head(&h, log_key)?;
        Ok(Some(h))
    }

    /// `POST /v1/revocations` (admin): a newer master-signed revocation document.
    pub fn post_revocations(&self, doc: &crate::serve_witness::RevocationDoc) -> Result<serde_json::Value, String> {
        let body = serde_json::to_vec(doc).map_err(|e| e.to_string())?;
        let (st, resp) = self.request("POST", "/v1/revocations", Some(&body))?;
        let j: serde_json::Value = serde_json::from_slice(&resp).map_err(|_| "malformed response".to_string())?;
        if st != 200 {
            return Err(format!(
                "revocations status {st}: {}",
                j["error"].as_str().unwrap_or("?")
            ));
        }
        Ok(j)
    }

    /// `GET /v1/revocations`, checked against the caller's pinned master key; returns the document and its
    /// issued_at. The caller applies its own max-age rule (nodes fail closed on an old list).
    pub fn revocations(&self, key: &str) -> Result<(crate::serve_witness::RevocationDoc, i64), String> {
        let (st, body) = self.request("GET", "/v1/revocations", None)?;
        if st != 200 {
            return Err(format!("revocations status {st}"));
        }
        let doc: crate::serve_witness::RevocationDoc =
            serde_json::from_slice(&body).map_err(|_| "bad_list".to_string())?;
        let (issued_at, _, _) = crate::serve_witness::verify_revocations(&doc, key)?;
        Ok((doc, issued_at))
    }

    /// `GET /v1/packs/{sha256}` raw bytes, checked only against the id (content address). Callers must verify the
    /// pack before use: [`Self::fetch_pack`] (reader trust) or `serve_packs::publish` (replica, NXDB-65).
    pub fn fetch_pack_bytes(&self, id: &str) -> Result<Vec<u8>, String> {
        if !crate::serve_packs::valid_id(id) {
            return Err("invalid pack id".into());
        }
        let (st, body) = self.request("GET", &format!("/v1/packs/{id}"), None)?;
        if st != 200 {
            return Err(format!("fetch status {st}"));
        }
        // SECURITY: the server could be compromised: the bytes must hash to the id asked for (SI-7).
        if body.len() > crate::serve_packs::MAX_UPLOAD_BYTES || hex(&Sha256::digest(&body)) != id {
            return Err("pack bytes do not match the id".into());
        }
        Ok(body)
    }

    /// `GET /v1/packs/{sha256}`, then the reader's own checks: the bytes must hash to the id asked for, and the pack
    /// must verify against `trusted` (the reader's publisher keys) under `policy` - the server is never trusted.
    ///
    /// # Security
    /// NIST SI-7 / CWE-345 / CWE-347: content address + signatures + Merkle root + every segment are checked here;
    /// a pack from a key the reader did not list is refused (`untrusted_publisher`).
    pub fn fetch_pack(
        &self,
        id: &str,
        trusted: &[String],
        policy: crate::body_pack::Policy,
    ) -> Result<crate::body_pack::Pack, String> {
        if !crate::serve_packs::valid_id(id) {
            return Err("invalid pack id".into());
        }
        let body = self.fetch_pack_bytes(id)?;
        let p: crate::body_pack::Pack = serde_json::from_slice(&body).map_err(|_| "bad_pack".to_string())?;
        crate::body_pack::verify(&p, trusted, None, policy)?;
        Ok(p)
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
            let (rst, bytes) = self.request(
                "GET",
                &format!("/v1/partitions/{name}/range?offset={off}&len={len}"),
                None,
            )?;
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

    fn sample_partition(d: &Path) -> String {
        let p = d.join("sample.nxdbp");
        let mut w = PartitionWriter::create(&p, 1 << 20, 65_536u64.min(MAX_MANIFEST_BYTES)).unwrap();
        let mut cur = Cursor::new(b"remote-partition-payload");
        w.add_segment("seg", SegmentKind::Extent, BTreeMap::new(), &mut cur, 24)
            .unwrap();
        w.finish().unwrap().root
    }

    fn start(cfg: ServeConfig) -> (SocketAddr, Arc<AtomicBool>, std::thread::JoinHandle<Result<(), String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        (addr, stop, std::thread::spawn(move || run_server(listener, cfg, s)))
    }

    /// Writes a self-signed certificate for `localhost` / 127.0.0.1 and its key; returns (cert, key) paths.
    fn self_signed(d: &Path) -> (PathBuf, PathBuf) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
        let (c, k) = (d.join("cert.pem"), d.join("key.pem"));
        fs::write(&c, ck.cert.pem()).unwrap();
        fs::write(&k, ck.signing_key.serialize_pem()).unwrap();
        (c, k)
    }

    fn raw_exchange(addr: SocketAddr, req: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let _ = s.write_all(req);
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn server_auth_rate_limit_chat_and_verified_remote_fetch() {
        let d = tmp("e2e");
        let root = sample_partition(&d);
        let p = d.join("sample.nxdbp");
        let cfg = ServeConfig {
            root: d.clone(),
            tokens: vec![TokenPolicy {
                token: "secret-tok".into(),
                role: Role::Reader,
                max_rpm: 20,
            }],
            ..Default::default()
        };
        let (addr, stop, handle) = start(cfg);

        // 1. Bad token -> 401
        let bad_client = NxdbClient::new(addr, "wrong");
        assert!(bad_client.chat_completion("hello").is_err());

        // 2. Valid token -> health and verified range fetch. The folder holds a partition but no store, so a question
        // is not answered with "nothing found".
        let cli = NxdbClient::new(addr, "secret-tok");
        assert_eq!(cli.health().unwrap()["ok"], true);
        assert!(cli.chat_completion("hello").unwrap_err().contains("503"));
        assert!(cli.query("hello", 1).unwrap_err().contains("503"));

        let out_p = d.join("fetched.nxdbp");
        cli.fetch_verified_partition("sample", &root, &out_p).unwrap();
        assert_eq!(fs::read(&p).unwrap(), fs::read(&out_p).unwrap());

        // 3. Wrong expected root -> refused!
        assert!(cli
            .fetch_verified_partition("sample", &"0".repeat(64), &d.join("bad.nxdbp"))
            .is_err());

        // 4. Audit log recorded requests
        let audit = fs::read_to_string(d.join("audit.jsonl")).unwrap();
        assert!(audit.contains("401"));
        assert!(audit.contains("200"));
        // The log is hash-chained end to end.
        let rep = crate::audit_chain::verify(&d.join("audit.jsonl")).unwrap();
        assert!(rep.lines >= 3 && rep.legacy == 0 && rep.broken_at.is_none(), "{rep:?}");

        // 5. Rate limit: 20 per minute for this token, 5 already used above.
        let mut limited = false;
        for _ in 0..20 {
            if cli.query("x", 1).is_err() {
                limited = true;
                break;
            }
        }
        assert!(limited, "rate limit never hit");

        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn post_snapshot_query_returns_the_composed_focal_context() {
        let d = tmp("focal");
        let mut corpus = String::new();
        for (i, (l3, t)) in [
            ("x1", "red apple fruit sweet orchard"),
            ("x1", "green pear fruit soft orchard"),
            ("z1", "mountain river valley stream water"),
        ]
        .iter()
        .enumerate()
        {
            corpus.push_str(
                &serde_json::json!({"id": i, "l1": "A", "l2": "B", "l3": l3,
                    "shard": format!("A/B/{l3}/s000"), "text": t})
                .to_string(),
            );
            corpus.push('\n');
        }
        fs::write(d.join("corpus.jsonl"), corpus).unwrap();
        crate::store::build(&d.join("corpus.jsonl"), &d.join("store"), 4).unwrap();
        let (addr, stop, handle) = start(ServeConfig {
            root: d.join("store"),
            tokens: vec![TokenPolicy {
                token: "tok".into(),
                role: Role::Reader,
                max_rpm: 100,
            }],
            ..Default::default()
        });
        let cli = NxdbClient::new(addr, "tok");
        let c = cli.focal_context("sweet apple orchard", 256).unwrap();
        // Same context a local compose gives.
        let st = Store::open(&d.join("store"), crate::store::DEFAULT_SKETCH_RAM_MB).unwrap();
        let cfg = crate::compose::ComposeCfg {
            budget_tokens: 256,
            ..Default::default()
        };
        let local = crate::compose::compose(&st, "sweet apple orchard", &cfg).unwrap();
        assert_eq!(c["render"], crate::compose::render(&local).as_str());
        assert!(c["render"].as_str().unwrap().contains("red apple"));
        assert_eq!(c["sources"][0]["n"], 1);
        assert_eq!(c["sources"][0]["partition_root"].as_str().unwrap().len(), 64);
        // Hostile bodies: unknown field, empty question, NUL, out-of-range budget, not JSON -> 400.
        for body in [
            &br#"{"query":"x","evil":1}"#[..],
            br#"{"query":"  "}"#,
            br#"{"query":"a\u0000b"}"#,
            br#"{"query":"x","budget":0}"#,
            b"not json",
        ] {
            let (st, _) = cli.request("POST", "/v1/snapshot/query", Some(body)).unwrap();
            assert_eq!(st, 400, "{}", String::from_utf8_lossy(body));
        }
        // No token -> 401.
        assert!(NxdbClient::new(addr, "nope").focal_context("x", 256).is_err());
        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    /// Builds a small store in `dir` whose passages are `texts`.
    fn tiny_store(dir: &Path, texts: &[&str]) {
        let mut corpus = String::new();
        for (i, t) in texts.iter().enumerate() {
            let l3 = if i % 2 == 0 { "x1" } else { "z1" };
            corpus.push_str(
                &serde_json::json!({"id": i, "l1": "A", "l2": "B", "l3": l3,
                    "shard": format!("A/B/{l3}/s000"), "text": t})
                .to_string(),
            );
            corpus.push('\n');
        }
        let c = dir.with_extension("jsonl");
        fs::write(&c, corpus).unwrap();
        crate::store::build(&c, dir, 4).unwrap();
    }

    #[test]
    fn a_running_server_sees_teach_and_forget_at_once() {
        let d = tmp("live");
        let root = d.join("store");
        tiny_store(
            &root,
            &["the lighthouse beacon stands in the harbour", "bravo stream water"],
        );
        let (addr, stop, handle) = start(ServeConfig {
            root: root.clone(),
            tokens: vec![TokenPolicy {
                token: "tok".into(),
                role: Role::Reader,
                max_rpm: 1000,
            }],
            ..Default::default()
        });
        let cli = NxdbClient::new(addr, "tok");
        let get = |q: &str| cli.query(q, 5).unwrap()["hits"].to_string();
        let chat = |q: &str| cli.chat_completion(q).unwrap()["choices"][0]["message"]["content"].to_string();
        // A plain question, not a phrase of the document, on both routes that search for words.
        let q = "Where does the lighthouse beacon stand?";
        assert!(get(q).contains("harbour") && chat(q).contains("harbour"));

        // Another program teaches into the same partition: the new text and the old ones are found by the next request.
        let mut other = Store::open(&root, 64).unwrap();
        let id = other
            .teach("A/B/x1", "a windmill grinds barley flour", None)
            .unwrap()
            .id;
        assert!(get("Who said that a windmill grinds barley flour?").contains("flour"));
        assert!(get(q).contains("harbour") && chat(q).contains("harbour"));
        // Forgotten: gone at once, the others still there.
        other.forget(id).unwrap();
        assert_eq!(get("windmill grinds barley"), "[]");
        assert!(get(q).contains("harbour"));

        // A damaged partition is named; "nothing found" is not claimed when not everything could be searched.
        let part = root.join("parts").join(&crate::store::list_parts(&root).unwrap()[0]);
        let good = fs::read(&part).unwrap();
        fs::write(&part, b"damaged").unwrap();
        let r = cli.query("lighthouse beacon", 5).unwrap();
        assert_eq!(r["hits"].as_array().unwrap().len(), 0);
        assert_eq!(r["partitions_unreadable"].as_array().unwrap().len(), 1, "{r}");
        assert!(cli.chat_completion("lighthouse beacon").unwrap_err().contains("503"));
        fs::write(&part, good).unwrap();
        assert!(get(q).contains("harbour"));

        // Without a store both routes say so.
        let router = root.join("router.nxdbp");
        fs::rename(&router, d.join("away")).unwrap();
        assert!(cli.query(q, 5).unwrap_err().contains("503"));
        assert!(cli.chat_completion(q).unwrap_err().contains("503"));
        fs::rename(d.join("away"), &router).unwrap();
        // A question that is no text is refused, not answered with "nothing found"; an empty one finds nothing.
        for body in [
            r#"{"messages": [{"role": "user", "content": [{"type": "text", "text": "harbour"}]}]}"#,
            r#"{"messages": [{"role": "user"}]}"#,
            r#"{"messages": []}"#,
            "{}",
        ] {
            let (st, _) = cli
                .request("POST", "/v1/chat/completions", Some(body.as_bytes()))
                .unwrap();
            assert_eq!(st, 400, "{body}");
        }
        assert!(chat("").contains("No matching"));
        assert!(get(q).contains("harbour"));
        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_served_folder_is_checked_before_the_start() {
        let d = tmp("root");
        let no = |r: Result<Option<String>, String>| r.unwrap_err();
        assert!(no(check_root(&d, false)).contains("is not a store"));
        assert!(no(check_root(&d.join("missing"), false)).contains("there is no folder"));
        assert!(no(check_root(&d.join("missing"), true)).contains("there is no folder"));
        // Other uses without a store: a warning.
        assert!(check_root(&d, true).unwrap().unwrap().contains("503"));
        sample_partition(&d);
        assert!(check_root(&d, false).unwrap().unwrap().contains("503"));
        let root = d.join("store");
        tiny_store(&root, &["alpha one", "bravo two"]);
        assert_eq!(check_root(&root, false).unwrap(), None);
        // A build that has only written its partitions so far is no damaged store.
        let unfinished = d.join("unfinished");
        fs::create_dir_all(unfinished.join("parts")).unwrap();
        assert!(check_root(&unfinished, true).unwrap().unwrap().contains("503"));
        assert!(no(check_root(&unfinished, false)).contains("its build has not finished"));
        // Damage that the open does not see (the word table is read later) stops the start as well.
        let good = fs::read(root.join("router.nxdbp")).unwrap();
        let mut unseen = 0;
        for at in (0..good.len()).step_by(97) {
            let mut bad = good.clone();
            bad[at] ^= 1;
            fs::write(root.join("router.nxdbp"), &bad).unwrap();
            let whole = PartitionReader::open(&root.join("router.nxdbp")).and_then(|mut r| r.verify_all());
            if whole.is_err() && Store::open(&root, 64).is_ok() {
                unseen += 1;
                assert!(no(check_root(&root, true)).contains("does not open"), "byte {at}");
            }
        }
        assert!(unseen > 0, "no byte of the word table was changed");
        // A damaged store does not start, also with another use.
        fs::write(root.join("router.nxdbp"), b"damaged").unwrap();
        assert!(no(check_root(&root, true)).contains("does not open"));
        // Nor one whose router file is empty (a full disk) or gone, although other files match `*.nxdbp`.
        fs::write(root.join("router.nxdbp"), b"").unwrap();
        assert!(no(check_root(&root, true)).contains("missing or empty"));
        fs::remove_file(root.join("router.nxdbp")).unwrap();
        assert!(root.join("ids.nxdbp").exists());
        assert!(no(check_root(&root, false)).contains("missing or empty"));
        let _ = fs::remove_dir_all(&d);
    }

    /// The files a store keeps for its owner are not handed out, however they are spelt; other partitions are.
    #[test]
    fn a_stores_own_files_are_not_served() {
        let d = tmp("private");
        sample_partition(&d);
        let status = |path: &str| partition_route(path, "offset=0&len=8", &d).status;
        for f in crate::snapshot::PRIVATE_FILES {
            fs::copy(d.join("sample.nxdbp"), d.join(f)).unwrap();
            let n = f.strip_suffix(".nxdbp").unwrap();
            for name in [n.to_string(), n.to_uppercase()] {
                assert_eq!(
                    (status(&format!("{name}/meta")), status(&format!("{name}/range"))),
                    (404, 404),
                    "{name}"
                );
            }
        }
        assert_eq!((status("sample/meta"), status("sample/range")), (200, 200));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn tenants_are_isolated_and_quotas_hold_per_tenant() {
        let d = tmp("tenants");
        tiny_store(
            &d.join("srv"),
            &["server only passage lighthouse beacon", "server harbour tide chart"],
        );
        tiny_store(
            &d.join("ta"),
            &["alpha tenant secret apple orchard", "alpha pear grove notes"],
        );
        tiny_store(
            &d.join("tb"),
            &["bravo tenant mountain river valley", "bravo stream water notes"],
        );
        sample_partition(&d.join("tb"));
        let tok = |n: &str| crate::serve_tenants::token_digest_hex(n);
        let file = serde_json::json!({"tenants": [
            {"name": "alpha", "root": d.join("ta"), "max_rpm": 1000, "max_inflight": 4,
             "tokens": [{"sha256": tok("ta-1"), "role": "reader"}, {"sha256": tok("ta-2"), "role": "admin"}]},
            {"name": "bravo", "root": d.join("tb"), "max_rpm": 1000, "max_bytes_per_hour": 1024,
             "tokens": [{"sha256": tok("tb-1"), "role": "reader"}]},
        ]});
        let tenants = crate::serve_tenants::parse(
            &serde_json::to_vec(&file).unwrap(),
            &d.join("srv"),
            &[crate::serve_tenants::token_digest("srv-tok")],
        )
        .unwrap();
        let (addr, stop, handle) = start(ServeConfig {
            root: d.join("srv"),
            tokens: vec![TokenPolicy {
                token: "srv-tok".into(),
                role: Role::Admin,
                max_rpm: 1000,
            }],
            packs: true,
            tenants,
            ..Default::default()
        });
        let srv = NxdbClient::new(addr, "srv-tok");
        let a = NxdbClient::new(addr, "ta-1");
        let a2 = NxdbClient::new(addr, "ta-2");
        let b = NxdbClient::new(addr, "tb-1");
        let joined = |c: &NxdbClient, q: &str| c.query(q, 5).unwrap()["hits"].to_string();
        // Each token sees only its own folder's passages, whatever it asks for.
        assert!(joined(&a, "apple orchard").contains("apple"));
        assert!(!joined(&a, "mountain river valley").contains("mountain"));
        assert!(!joined(&a, "lighthouse beacon").contains("lighthouse"));
        assert!(joined(&a2, "pear grove").contains("pear"));
        assert!(joined(&b, "mountain river valley").contains("mountain"));
        assert!(!joined(&b, "apple orchard").contains("apple"));
        assert!(joined(&srv, "lighthouse beacon").contains("lighthouse"));
        assert!(!joined(&srv, "apple orchard").contains("apple"));
        // The focal context is per folder too.
        let fa = a.focal_context("apple orchard", 256).unwrap();
        assert!(fa["render"].as_str().unwrap().contains("apple"));
        let fb = b.focal_context("apple orchard", 256).unwrap();
        assert!(!fb["render"].as_str().unwrap_or("").contains("apple"));
        // Partitions resolve inside the token's folder only: bravo has `sample`, alpha and the server do not.
        let (st, _) = b.request("GET", "/v1/partitions/sample/meta", None).unwrap();
        assert_eq!(st, 200);
        for c in [&a, &srv] {
            let (st, _) = c.request("GET", "/v1/partitions/sample/meta", None).unwrap();
            assert_eq!(st, 404);
        }
        // Server-wide routes are refused to tenant tokens, even an admin one.
        for path in ["/v1/packs", "/v1/pack-warnings", "/v1/receipt-heads", "/v1/revocations"] {
            let (st, _) = a2.request("GET", path, None).unwrap();
            assert_eq!(st, 403, "{path}");
        }
        let (st, _) = srv.request("GET", "/v1/packs", None).unwrap();
        assert_eq!(st, 200);
        // Bravo's 1 KiB hourly byte quota runs out; alpha is unaffected.
        let mut refused = false;
        for _ in 0..40 {
            let (st, body) = b.request("GET", "/v1/snapshot/query?q=river", None).unwrap();
            if st == 429 {
                assert!(String::from_utf8_lossy(&body).contains("byte quota"));
                refused = true;
                break;
            }
        }
        assert!(refused, "byte quota never hit");
        assert!(joined(&a, "apple orchard").contains("apple"));
        // Each tenant's audit log names it and holds only its own lines; the server log has them all.
        let la = fs::read_to_string(d.join("ta").join("audit.jsonl")).unwrap();
        let lb = fs::read_to_string(d.join("tb").join("audit.jsonl")).unwrap();
        assert!(la.lines().all(|l| l.contains("\"tenant\":\"alpha\"")));
        assert!(lb.lines().all(|l| l.contains("\"tenant\":\"bravo\"")));
        assert!(lb.contains("429"));
        let ls = fs::read_to_string(d.join("srv").join("audit.jsonl")).unwrap();
        assert!(ls.contains("alpha") && ls.contains("bravo"));
        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn tls13_end_to_end_and_plain_client_refused() {
        let d = tmp("tls");
        let root = sample_partition(&d);
        let (cert, key) = self_signed(&d);
        let cfg = ServeConfig {
            root: d.clone(),
            tokens: vec![TokenPolicy {
                token: "tok".into(),
                role: Role::Reader,
                max_rpm: 100,
            }],
            tls: Some(tls_server_config(&cert, &key).unwrap()),
            max_conns: 8,
            ..Default::default()
        };
        let (addr, stop, handle) = start(cfg);
        let ccfg = tls_client_config(&cert).unwrap();
        let cli = NxdbClient::with_tls(addr, "localhost", "tok", Arc::clone(&ccfg)).unwrap();
        assert_eq!(cli.health().unwrap()["ok"], true);
        let out = d.join("tls-fetched.nxdbp");
        cli.fetch_verified_partition("sample", &root, &out).unwrap();
        assert_eq!(fs::read(d.join("sample.nxdbp")).unwrap(), fs::read(&out).unwrap());

        // A wrong server name fails certificate verification (CWE-295).
        let wrong = NxdbClient::with_tls(addr, "example.com", "tok", Arc::clone(&ccfg)).unwrap();
        assert!(wrong.health().is_err());
        // A client trusting a different certificate is refused.
        let other = tmp("tls-other");
        let (other_cert, _) = self_signed(&other);
        let stranger = NxdbClient::with_tls(addr, "localhost", "tok", tls_client_config(&other_cert).unwrap()).unwrap();
        assert!(stranger.health().is_err());
        // Plain HTTP to a TLS listener gets no HTTP answer.
        assert!(NxdbClient::new(addr, "tok").health().is_err());

        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&other);
    }

    #[test]
    fn plain_http_refused_off_loopback_and_bad_tls_files_refused() {
        let any: SocketAddr = "0.0.0.0:8787".parse().unwrap();
        assert!(check_listener(&any, false).is_err());
        assert!(check_listener(&any, true).is_ok());
        assert!(check_listener(&"127.0.0.1:1".parse().unwrap(), false).is_ok());
        assert!(check_listener(&"[::1]:1".parse().unwrap(), false).is_ok());
        let d = tmp("badtls");
        let junk = d.join("junk.pem");
        fs::write(&junk, b"not a pem").unwrap();
        assert!(tls_server_config(&junk, &junk).is_err());
        assert!(tls_client_config(&junk).is_err());
        assert!(tls_server_config(&d.join("missing.pem"), &junk).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    /// NXDB-58.40: admin publishes, reader lists and fetches with its own trust list; readers cannot publish; the
    /// commons is off unless switched on; a big body is refused before auth for non-admins.
    #[test]
    fn pack_commons_publish_list_fetch() {
        let d = tmp("packs");
        let v: serde_json::Value = serde_json::from_str(include_str!("../tests/data/nxdb-pack-vectors.json")).unwrap();
        let publisher = v["publisher"].as_str().unwrap().to_string();
        let ed = serde_json::to_vec(&v["ed25519"]).unwrap();
        let hy = serde_json::to_vec(&v["hybrid"]).unwrap();
        let toks = vec![
            TokenPolicy {
                token: "admin".into(),
                role: Role::Admin,
                max_rpm: 1000,
            },
            TokenPolicy {
                token: "reader".into(),
                role: Role::Reader,
                max_rpm: 1000,
            },
        ];
        // Off by default: 404.
        let (addr, stop, handle) = start(ServeConfig {
            root: d.clone(),
            tokens: toks.clone(),
            ..Default::default()
        });
        assert!(NxdbClient::new(addr, "admin").publish_pack(&ed).is_err());
        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();

        let cfg = ServeConfig {
            root: d.clone(),
            tokens: toks,
            packs: true,
            warn_k: 3,
            ..Default::default()
        };
        let (addr, stop, handle) = start(cfg);
        let admin = NxdbClient::new(addr, "admin");
        let reader = NxdbClient::new(addr, "reader");
        let e = reader.publish_pack(&ed).unwrap_err();
        assert!(e.contains("403"), "{e}");
        let r = admin.publish_pack(&ed).unwrap();
        let id1 = r["pack"]["sha256"].as_str().unwrap().to_string();
        assert_eq!(r["duplicate"], false);
        assert_eq!(admin.publish_pack(&ed).unwrap()["duplicate"], true);
        let id2 = admin.publish_pack(&hy).unwrap()["pack"]["sha256"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(admin.publish_pack(b"{}").unwrap_err().contains("bad_pack"));
        let l = reader.list_packs(None, 10).unwrap();
        assert_eq!(l["packs"].as_array().unwrap().len(), 2);
        // Reader trust: listed key passes, empty list refuses.
        let p = reader
            .fetch_pack(
                &id2,
                std::slice::from_ref(&publisher),
                crate::body_pack::Policy { require_pq: true },
            )
            .unwrap();
        assert_eq!(p.pq_alg.as_deref(), Some("ml-dsa-65"));
        assert!(reader
            .fetch_pack(&id1, &[], Default::default())
            .unwrap_err()
            .contains("untrusted_publisher"));
        assert!(reader
            .fetch_pack(
                &id1,
                std::slice::from_ref(&publisher),
                crate::body_pack::Policy { require_pq: true }
            )
            .unwrap_err()
            .contains("pq_required"));
        assert!(reader.fetch_pack(&id1, &[publisher], Default::default()).is_ok());
        // A body over 256 KiB from a reader token is refused before it is read.
        let big = format!(
            "POST /v1/packs HTTP/1.1\r\nAuthorization: Bearer reader\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        assert!(raw_exchange(addr, big.as_bytes()).contains(" 413 "));
        // Traversal-shaped id.
        let t = raw_exchange(
            addr,
            b"GET /v1/packs/..%2F..%2Fx HTTP/1.1\r\nAuthorization: Bearer reader\r\n\r\n",
        );
        assert!(t.contains(" 400 "), "{t}");
        // NXDB-65 replica pull: a second store copies both packs (verified here), then nothing new.
        let d2 = tmp("packs-replica");
        let r = crate::serve_packs::pull(&reader, &d2, crate::body_pack::Policy::default()).unwrap();
        assert_eq!((r.listed, r.added, r.already, r.refused), (2, 2, 0, 0));
        let r = crate::serve_packs::pull(&reader, &d2, crate::body_pack::Policy::default()).unwrap();
        assert_eq!((r.added, r.already), (0, 2));
        // A copy whose bytes changed on the disk is fetched again, not counted as there.
        let hurt = d2.join("packs").join(format!("{id1}.pack"));
        let good = fs::read(&hurt).unwrap();
        fs::write(&hurt, [b" ", &good[1..]].concat()).unwrap();
        let r = crate::serve_packs::pull(&reader, &d2, crate::body_pack::Policy::default()).unwrap();
        assert_eq!((r.added, r.already), (1, 1));
        assert_eq!(fs::read(&hurt).unwrap(), good);
        // A replica that requires post-quantum packs refuses the Ed25519-only one.
        let d3 = tmp("packs-replica-pq");
        let r = crate::serve_packs::pull(&reader, &d3, crate::body_pack::Policy { require_pq: true }).unwrap();
        assert_eq!((r.added, r.refused), (1, 1));
        let _ = fs::remove_dir_all(&d2);
        let _ = fs::remove_dir_all(&d3);
        // Replay votes (EMB-41/42): five node keys; a warning appears at k = 3 (test config), not before.
        let keys: Vec<_> = (1..=3u8)
            .map(|i| ring::signature::Ed25519KeyPair::from_seed_unchecked(&[i; 32]).unwrap())
            .collect();
        for k in &keys[..2] {
            reader.vote(k, &id1, "1.0", 5, 0).unwrap();
            reader.vote(k, &id1, "2.0", 0, 4).unwrap();
        }
        assert_eq!(
            reader.pack_warnings(None).unwrap()["warnings"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        let t = reader.vote(&keys[2], &id1, "2.0", 0, 4).unwrap();
        assert_eq!((t["ok_votes"].as_u64(), t["fail_votes"].as_u64()), (Some(2), Some(3)));
        let w = reader.pack_warnings(Some("ed")).unwrap();
        assert_eq!(w["warnings"][0]["app_version"], "2.0");
        assert_eq!(w["min_reporters"], 3);
        assert!(reader.vote(&keys[0], &id1, "../x", 1, 0).unwrap_err().contains("400"));
        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    /// EMB-46 / EMB-47 witness end to end with the shared Private vectors: off without keys, reader cannot post,
    /// heads and lists verified by the client against its own pinned keys.
    #[test]
    fn witness_routes_end_to_end() {
        let d = tmp("witness");
        let lv: serde_json::Value =
            serde_json::from_str(include_str!("../tests/data/receipt-log-vector.json")).unwrap();
        let rv: serde_json::Value =
            serde_json::from_str(include_str!("../tests/data/embodied-revocations-vector.json")).unwrap();
        let (lk, rk) = (lv["log_key"].as_str().unwrap(), rv["public_key"].as_str().unwrap());
        let toks = vec![
            TokenPolicy {
                token: "admin".into(),
                role: Role::Admin,
                max_rpm: 1000,
            },
            TokenPolicy {
                token: "reader".into(),
                role: Role::Reader,
                max_rpm: 1000,
            },
        ];
        let (addr, stop, handle) = start(ServeConfig {
            root: d.clone(),
            tokens: toks.clone(),
            ..Default::default()
        });
        assert!(NxdbClient::new(addr, "reader")
            .receipt_head(lk)
            .unwrap_err()
            .contains("404"));
        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();
        let cfg = ServeConfig {
            root: d.clone(),
            tokens: toks,
            receipt_log_key: Some(lk.into()),
            revocations_key: Some(rk.into()),
            ..Default::default()
        };
        let (addr, stop, handle) = start(cfg);
        let (admin, reader) = (NxdbClient::new(addr, "admin"), NxdbClient::new(addr, "reader"));
        let head: crate::serve_witness::SignedTreeHead = serde_json::from_value(lv["sth"].clone()).unwrap();
        assert_eq!(reader.receipt_head(lk).unwrap(), None);
        assert!(reader.post_receipt_head(&head, &[]).unwrap_err().contains("403"));
        assert_eq!(admin.post_receipt_head(&head, &[]).unwrap()["changed"], true);
        assert_eq!(reader.receipt_head(lk).unwrap().unwrap(), head);
        assert!(
            reader.receipt_head(&"0".repeat(64)).is_err(),
            "client checks its own pinned key"
        );
        // A list like the shared vector's, signed with its published test key and dated by this machine's clock: the
        // running server refuses a list from the future, which the vector's own date may be.
        let master = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[0x6b; 32]).unwrap();
        let sign = |issued_at: i64| {
            let list = format!("{{\"issued_at\":{issued_at},\"keys\":[],\"scopes\":[],\"v\":1}}");
            let text = format!("{}{list}", crate::serve_witness::REVOCATIONS_PREFIX);
            let sig = crate::partition::hex(master.sign(text.as_bytes()).as_ref());
            crate::serve_witness::RevocationDoc { list, sig }
        };
        let now = now_ms() as i64;
        let doc = sign(now);
        assert!(reader.revocations(rk).unwrap_err().contains("404"));
        let early = admin.post_revocations(&sign(now + 3_600_000)).unwrap_err();
        assert!(early.contains("400") && early.contains("list_from_future"), "{early}");
        admin.post_revocations(&doc).unwrap();
        assert_eq!(reader.revocations(rk).unwrap(), (doc.clone(), now));
        assert!(admin.post_revocations(&doc).unwrap_err().contains("stale_list"));
        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn hostile_requests_get_fixed_errors() {
        let d = tmp("hostile");
        sample_partition(&d);
        let cfg = ServeConfig {
            root: d.clone(),
            tokens: vec![TokenPolicy {
                token: "tok".into(),
                role: Role::Admin,
                max_rpm: 1000,
            }],
            ..Default::default()
        };
        let (addr, stop, handle) = start(cfg);
        let auth = "Authorization: Bearer tok\r\n";
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (
                format!("GET {} HTTP/1.1\r\n\r\n", "a".repeat(20_000)).into_bytes(),
                " 413 ",
            ),
            (b"GARBAGE\r\n\r\n".to_vec(), " 400 "),
            (
                format!("POST /v1/chat/completions HTTP/1.1\r\n{auth}Content-Length: 999999999\r\n\r\n").into_bytes(),
                " 413 ",
            ),
            (
                format!("POST /v1/chat/completions HTTP/1.1\r\n{auth}Transfer-Encoding: chunked\r\n\r\n").into_bytes(),
                " 400 ",
            ),
            (
                format!("POST /v1/chat/completions HTTP/1.1\r\n{auth}Content-Length: 3\r\n\r\n{{{{x").into_bytes(),
                " 400 ",
            ),
            (
                format!("GET /v1/partitions/..%2Fx/meta HTTP/1.1\r\n{auth}\r\n").into_bytes(),
                " 400 ",
            ),
            (
                format!("GET /v1/partitions/../meta HTTP/1.1\r\n{auth}\r\n").into_bytes(),
                " 400 ",
            ),
            (
                format!("GET /v1/partitions/sample/range?offset=0&len=99999999 HTTP/1.1\r\n{auth}\r\n").into_bytes(),
                " 400 ",
            ),
            (
                format!("GET /v1/partitions/missing/range?offset=0&len=1 HTTP/1.1\r\n{auth}\r\n").into_bytes(),
                " 404 ",
            ),
            (
                format!("GET /v1/partitions/missing/meta HTTP/1.1\r\n{auth}\r\n").into_bytes(),
                " 404 ",
            ),
            (
                format!("GET /v1/snapshot/query?q=%ZZ HTTP/1.1\r\n{auth}\r\n").into_bytes(),
                " 400 ",
            ),
            (format!("GET /etc/passwd HTTP/1.1\r\n{auth}\r\n").into_bytes(), " 404 "),
            (
                b"GET /v1/partitions/sample/meta HTTP/1.1\r\nAuthorization: Basic dG9r\r\n\r\n".to_vec(),
                " 401 ",
            ),
        ];
        for (req, want) in cases {
            let got = raw_exchange(addr, &req);
            assert!(
                got.contains(want),
                "want {want} for {:?}, got {got:?}",
                String::from_utf8_lossy(&req[..req.len().min(60)])
            );
            assert!(!got.contains(d.to_str().unwrap()), "server path leaked");
        }
        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    /// Reads the audit log of `d` as JSON values and checks its chain.
    fn audit_lines(d: &Path) -> Vec<serde_json::Value> {
        let log = d.join("audit.jsonl");
        let rep = crate::audit_chain::verify(&log).unwrap();
        assert!(rep.broken_at.is_none(), "{rep:?}");
        fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// A request that is refused while it is being read leaves its line, a port check leaves none, and nothing a
    /// client sends can make the log too long for the next start or for `nxdb serve-audit verify`.
    #[test]
    fn requests_refused_while_read_are_logged_and_lines_stay_short() {
        let d = tmp("refused-log");
        let cfg = ServeConfig {
            root: d.clone(),
            tokens: vec![TokenPolicy {
                token: "tok".into(),
                role: Role::Admin,
                max_rpm: 1000,
            }],
            ..Default::default()
        };
        let (addr, stop, handle) = start(cfg.clone());
        // A port check: connected, nothing sent.
        drop(TcpStream::connect(addr).unwrap());
        // (request, status, method, path) of each refusal.
        let body_route = "POST /v1/chat/completions?q=my-question HTTP/1.1\r\n";
        let cases: Vec<(Vec<u8>, u64, &str, &str)> = vec![
            (b"GARBAGE\r\n\r\n".to_vec(), 400, "-", "-"),
            // Empty lines only, and one before the request: there is no request line to read.
            (b"\r\n\r\n".to_vec(), 400, "-", "-"),
            (b"\r\nGET /x HTTP/1.1\r\n\r\n".to_vec(), 400, "-", "-"),
            // The request line was read and a header is wrong: the line names what was asked for.
            (b"GET /known HTTP/1.1\r\nX: \xff\r\n\r\n".to_vec(), 400, "GET", "/known"),
            (
                format!("GET /known HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(20_000)).into_bytes(),
                413,
                "GET",
                "/known",
            ),
            (b"GET /x\xff\xfe HTTP/1.1\r\n\r\n".to_vec(), 400, "-", "-"),
            (
                format!("GET {} HTTP/1.1\r\n\r\n", "a".repeat(20_000)).into_bytes(),
                413,
                "-",
                "-",
            ),
            (
                format!("{body_route}Content-Length: 999999999\r\n\r\n").into_bytes(),
                413,
                "POST",
                "/v1/chat/completions",
            ),
            (
                format!("{body_route}Transfer-Encoding: chunked\r\n\r\n").into_bytes(),
                400,
                "POST",
                "/v1/chat/completions",
            ),
            (
                format!("{body_route}no colon here\r\n\r\n").into_bytes(),
                400,
                "POST",
                "/v1/chat/completions",
            ),
        ];
        for (req, status, _, _) in &cases {
            let got = raw_exchange(addr, req);
            assert!(got.contains(&format!(" {status} ")), "want {status}, got {got:?}");
        }
        let lines = audit_lines(&d);
        assert_eq!(lines.len(), cases.len(), "one line per refusal: {lines:?}");
        for (l, (_, status, method, path)) in lines.iter().zip(&cases) {
            assert_eq!(l["role"], "none", "{l}");
            assert_eq!(l["status"], *status, "{l}");
            assert_eq!(l["method"], *method, "{l}");
            assert_eq!(l["path"], *path, "{l}");
        }
        let text = fs::read_to_string(d.join("audit.jsonl")).unwrap();
        assert!(!text.contains("my-question"), "a question must not reach the log");

        // Without a token: a path of control characters, which JSON writes with six bytes each.
        let long = format!("{} /{} HTTP/1.1\r\n\r\n", "M".repeat(900), "\u{1}".repeat(15_000));
        assert!(raw_exchange(addr, long.as_bytes()).contains(" 401 "));
        let lines = audit_lines(&d);
        let last = lines.last().unwrap();
        assert!(last.to_string().len() < 8 * 1024, "{} bytes", last.to_string().len());
        assert!(last["path"].as_str().unwrap().ends_with("...[15001 bytes]"));
        assert!(last["method"].as_str().unwrap().ends_with("...[900 bytes]"));
        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();

        // The next start continues the same log.
        let (addr, stop, handle) = start(cfg);
        assert!(raw_exchange(addr, b"GARBAGE\r\n\r\n").contains(" 400 "));
        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();
        assert_eq!(audit_lines(&d).len(), cases.len() + 2);
        let _ = fs::remove_dir_all(&d);
    }

    /// Bytes that are no text count as something sent: a client that goes silent after them leaves a line.
    #[test]
    fn a_request_that_breaks_off_is_logged_whatever_its_bytes() {
        let d = tmp("cut-log");
        let (addr, stop, handle) = start(ServeConfig {
            root: d.clone(),
            ..Default::default()
        });
        let started = Instant::now();
        // Kept open and silent, so the server ends each at its own timeout.
        let mut held: Vec<TcpStream> = [&b"\x16\x03\x01\xff\xfe"[..], b"GET /\xc3", b"GET /x HTTP/1.1\r\nHost:"]
            .into_iter()
            .map(|sent| {
                let mut c = TcpStream::connect(addr).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                c.write_all(sent).unwrap();
                c
            })
            .collect();
        for c in &mut held {
            let mut out = String::new();
            c.read_to_string(&mut out).unwrap();
            assert!(out.contains(" 400 "), "{out:?}");
        }
        assert!(started.elapsed() < Duration::from_secs(15));
        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();
        let mut paths: Vec<String> = audit_lines(&d)
            .iter()
            .map(|l| l["path"].as_str().unwrap().to_string())
            .collect();
        paths.sort();
        assert_eq!(paths, ["-", "-", "/x"]);
        let _ = fs::remove_dir_all(&d);
    }

    /// A TLS handshake that is broken or left open is logged and gives its place back soon; a port check
    /// is not logged.
    #[test]
    fn broken_tls_handshakes_are_logged_and_end_soon() {
        let d = tmp("tls-log");
        let (cert, key) = self_signed(&d);
        let (addr, stop, handle) = start(ServeConfig {
            root: d.clone(),
            tls: Some(tls_server_config(&cert, &key).unwrap()),
            ..Default::default()
        });
        drop(TcpStream::connect(addr).unwrap());
        let started = Instant::now();
        // Plain HTTP to the TLS port; one that says nothing; the start of a ClientHello. All are kept open. The TLS
        // library waits a second time for the rest of a handshake that has begun.
        let cases = [
            (&b"GET / HTTP/1.1\r\n\r\n"[..], 3),
            (b"", 8),
            (b"\x16\x03\x01\x02\x00\x01", 14),
        ];
        let mut held: Vec<(TcpStream, u64)> = cases
            .into_iter()
            .map(|(sent, limit)| {
                let mut c = TcpStream::connect(addr).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
                c.write_all(sent).unwrap();
                (c, limit)
            })
            .collect();
        for (c, limit) in &mut held {
            let _ = c.read_to_end(&mut Vec::new());
            // SECURITY regression: no more waiting for the client to take an answer or a goodbye.
            assert!(
                started.elapsed() < Duration::from_secs(*limit),
                "{:?}",
                started.elapsed()
            );
        }
        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();
        let lines = audit_lines(&d);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines.iter().all(|l| l["status"] == 400 && l["path"] == "-"),
            "{lines:?}"
        );
        let _ = fs::remove_dir_all(&d);
    }

    /// Connections refused because the server is full are all counted, in few lines.
    #[test]
    fn busy_refusals_are_counted_in_the_log() {
        let d = tmp("busy-log");
        let cfg = ServeConfig {
            root: d.clone(),
            tokens: vec![TokenPolicy {
                token: "tok".into(),
                role: Role::Admin,
                max_rpm: 1000,
            }],
            max_conns: 1,
            ..Default::default()
        };
        let (addr, stop, handle) = start(cfg);
        // One silent connection takes the only place.
        let held = TcpStream::connect(addr).unwrap();
        let mut refused = 0u64;
        for _ in 0..50 {
            if raw_exchange(addr, b"").contains(" 503 ") {
                refused += 1;
            }
        }
        assert!(refused >= 49, "only {refused} refused");
        drop(held);
        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();
        let busy: Vec<_> = audit_lines(&d).into_iter().filter(|l| l["status"] == 503).collect();
        // The connection that wakes the server at its end may be refused as well, but is not waited for.
        let counted: u64 = busy.iter().map(|l| l["count"].as_u64().unwrap()).sum();
        assert_eq!(counted, refused, "{busy:?}");
        assert!(busy.len() <= 3, "a flood must not flood the log: {busy:?}");
        assert_eq!(busy[0]["count"], 1, "the first one is written at once");
        assert_eq!((&busy[0]["method"], &busy[0]["path"]), (&"-".into(), &"-".into()));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn short_tokens_are_refused_off_loopback_and_warned_about_on_it() {
        let good = "0123456789abcdef";
        let local: SocketAddr = "127.0.0.1:1".parse().unwrap();
        for a in ["0.0.0.0:1", "192.0.2.7:1", "[::]:1"] {
            let a: SocketAddr = a.parse().unwrap();
            assert_eq!(check_token(&a, "the admin token", good), Ok(None));
            let e = check_token(&a, "the admin token", "hunter2").unwrap_err();
            assert!(e.contains("the admin token") && e.contains("openssl rand"), "{e}");
            assert!(!e.contains("hunter2"), "the token must never be printed: {e}");
        }
        assert_eq!(check_token(&local, "the reader token", good), Ok(None));
        let w = check_token(&local, "the reader token", "x").unwrap().unwrap();
        assert!(w.contains("the reader token") && w.contains("tunnel"), "{w}");
        // Characters are counted, not bytes: eight two-byte letters are eight characters.
        let umlauts = "\u{e4}".repeat(8);
        assert!(check_token(&"0.0.0.0:1".parse().unwrap(), "t", &umlauts).is_err());
    }

    /// SECURITY regression: the plain client never sends its token to another machine (CWE-319), and a token cannot
    /// add header lines (CWE-113). The addresses are documentation ones (RFC 5737, RFC 3849): the refusal comes before
    /// any connection, so nothing is sent.
    #[test]
    fn plain_client_refuses_other_machines_and_unsendable_tokens() {
        for a in [
            "192.0.2.1:80",
            "[2001:db8::1]:80",
            "0.0.0.0:80",
            "[::ffff:192.0.2.1]:80",
        ] {
            let e = NxdbClient::new(a.parse().unwrap(), "tok").health().unwrap_err();
            assert!(e.contains("refusing plain HTTP") && e.contains("with_tls"), "{a}: {e}");
        }
        let d = tmp("client-local");
        let (addr, stop, handle) = start(ServeConfig {
            root: d.clone(),
            ..Default::default()
        });
        assert_eq!(NxdbClient::new(addr, "tok").health().unwrap()["ok"], true);
        // Letters outside ASCII can be sent, as the server takes them.
        assert_eq!(NxdbClient::new(addr, "Schl\u{fc}ssel").health().unwrap()["ok"], true);
        let e = NxdbClient::new(addr, "tok\r\nX-Extra: 1").health().unwrap_err();
        assert!(e.contains("cannot be sent") && !e.contains("X-Extra"), "{e}");
        stop_server(addr, &stop);
        handle.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn url_decode_strict() {
        assert_eq!(url_decode("a+b%20c").as_deref(), Some("a b c"));
        assert_eq!(url_decode("%e2%82%ac").as_deref(), Some("\u{20ac}"));
        assert!(url_decode("%Z1").is_none());
        assert!(url_decode("%4").is_none());
        assert!(url_decode("%ff").is_none());
    }

    #[test]
    fn part_meta_streamed_hash_equals_whole_file() {
        // SECURITY (CWE-400): part_meta hashes the partition in a bounded buffer rather than reading it all into
        // memory. This asserts the streamed length and digest are identical to hashing the whole file at once, so the
        // memory bound did not change the reported metadata (which the client verifies a download against).
        let d = tmp("meta");
        sample_partition(&d);
        let p = d.join("sample.nxdbp");
        let m = part_meta("sample", &p).unwrap();
        let raw = fs::read(&p).unwrap();
        assert_eq!(m.bytes, raw.len() as u64);
        assert_eq!(m.file_sha256, hex(&Sha256::digest(&raw)));
        assert_eq!(m.name, "sample");
        let _ = fs::remove_dir_all(&d);
    }
}
