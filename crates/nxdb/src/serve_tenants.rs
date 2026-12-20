// =============================================================================
// File: crates/nxdb/src/serve_tenants.rs
// Purpose: Audit 2026-12-19 (serve "single root, one admin token"): per-tenant isolation and quotas for
//          `nxdb serve`. A tenants file names each tenant, the store folder it may read, the SHA-256 digests of its
//          bearer tokens, and its quotas (requests per minute, response bytes per hour, requests in flight). A
//          tenant token can only ever reach its own folder; the server-wide routes (pack commons, witness) stay with
//          the server's own tokens.
// Inputs:  the tenants JSON file (OPERATOR, read once at start), bearer tokens (UNTRUSTED, per request).
// Outputs: validated `Tenant` records for `serve::ServeConfig`; quota decisions (`Quotas`).
// Trust boundary: the tenants file is operator input but is still parsed strictly (size cap, unknown fields refused,
//          every value range-checked) because a typo must fail closed, not widen access.
// Security controls:
//   - NIST AC-3 / AC-4 / AC-6, CWE-639 (authorization bypass through a user-controlled key): a request's folder
//     comes from the token that authenticated it, never from the request. Tenant roots must be existing absolute
//     directories that do not overlap each other or the server root (no tenant can read another's files through
//     a shared or nested folder).
//   - CWE-256 / CWE-522: the file holds SHA-256 digests of tokens, never the tokens, so it can be read by backups
//     and config tooling without leaking credentials. Digests are compared in constant time (CWE-208).
//   - CWE-732: on Unix the file is refused when group- or world-writable (someone else could add a token).
//   - CWE-400 / CWE-770 / NIST SC-5: per-tenant requests per minute, response bytes per hour and requests in flight;
//     a tenant that hits a quota gets 429 and other tenants are unaffected.
//   - CWE-20: names `[a-z0-9_-]{1,64}`, file at most 1 MiB, at most 256 tenants and 64 tokens each.
// Dependencies: serde / serde_json (strict parse), sha2 (token digests); std only otherwise.
// =============================================================================

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use crate::serve::Role;

/// Largest tenants file read (CWE-400).
pub const MAX_FILE_BYTES: u64 = 1 << 20;
/// Most tenants in one file.
pub const MAX_TENANTS: usize = 256;
/// Most tokens one tenant may hold.
pub const MAX_TOKENS_PER_TENANT: usize = 64;
/// Defaults when the file leaves a quota out.
pub const DEFAULT_MAX_RPM: usize = 600;
pub const DEFAULT_MAX_BYTES_PER_HOUR: u64 = 1 << 30;
pub const DEFAULT_MAX_INFLIGHT: usize = 8;

/// One tenant as the server uses it (validated).
#[derive(Debug, Clone)]
pub struct Tenant {
    /// `[a-z0-9_-]{1,64}`; written to audit lines.
    pub name: String,
    /// Canonical absolute folder: the only folder this tenant's requests read.
    pub root: PathBuf,
    /// (SHA-256 of the bearer token, role).
    pub tokens: Vec<([u8; 32], Role)>,
    /// Requests per minute, all of the tenant's tokens together (1..=100,000).
    pub max_rpm: usize,
    /// Response body bytes per rolling hour (1 KiB..=1 TiB).
    pub max_bytes_per_hour: u64,
    /// Requests of this tenant being handled at once (1..=1024).
    pub max_inflight: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileDoc {
    tenants: Vec<TenantDoc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantDoc {
    name: String,
    root: PathBuf,
    tokens: Vec<TokenDoc>,
    #[serde(default)]
    max_rpm: Option<usize>,
    #[serde(default)]
    max_bytes_per_hour: Option<u64>,
    #[serde(default)]
    max_inflight: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenDoc {
    /// 64 lowercase hex characters: SHA-256 of the token's UTF-8 bytes (`nxdb serve-tenants digest`).
    sha256: String,
    role: Role,
}

/// SHA-256 of a bearer token, as stored in a tenants file.
pub fn token_digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Lowercase hex of `token_digest`.
pub fn token_digest_hex(token: &str) -> String {
    crate::partition::hex(&token_digest(token))
}

fn valid_name(n: &str) -> bool {
    (1..=64).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
}

fn parse_digest(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// True when `a` and `b` are the same folder or one contains the other (both canonical).
fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Reads and validates a tenants file.
///
/// `server_root` is the server's own store folder; `server_token_digests` are the digests of the server's own tokens
/// (admin / reader), which no tenant may reuse.
///
/// Errors (fixed messages, no file contents echoed): too large, unreadable, writable by others (Unix), bad JSON or
/// unknown field, bad name, duplicate name, root not an absolute existing directory, overlapping roots, bad or
/// duplicate token digest, token shared with the server, a tenant with no token, quota out of range.
///
/// Security: see the file header (CWE-639, CWE-256, CWE-732, CWE-20).
pub fn load(path: &Path, server_root: &Path, server_token_digests: &[[u8; 32]]) -> Result<Vec<Tenant>, String> {
    let meta = fs::metadata(path).map_err(|_| "tenants file unreadable".to_string())?;
    if !meta.is_file() {
        return Err("tenants file is not a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SECURITY: a file others can write could gain a token for any folder (CWE-732).
        if meta.permissions().mode() & 0o022 != 0 {
            return Err("tenants file is writable by group or others".into());
        }
    }
    // SECURITY: read through a capped reader, so a file that grows after the size check is still bounded (CWE-367).
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| "tenants file unreadable".to_string())?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err("tenants file larger than 1 MiB".into());
    }
    parse(&bytes, server_root, server_token_digests)
}

/// Validates the bytes of a tenants file (see `load`).
pub fn parse(bytes: &[u8], server_root: &Path, server_token_digests: &[[u8; 32]]) -> Result<Vec<Tenant>, String> {
    let doc: FileDoc = serde_json::from_slice(bytes).map_err(|_| "tenants file: invalid JSON or unknown field")?;
    if doc.tenants.is_empty() || doc.tenants.len() > MAX_TENANTS {
        return Err("tenants file needs 1..=256 tenants".into());
    }
    // The server root may not exist yet in tests that only validate; compare canonical forms when it does.
    let server_root = fs::canonicalize(server_root).unwrap_or_else(|_| server_root.to_path_buf());
    let mut names = BTreeSet::new();
    let mut digests: BTreeSet<[u8; 32]> = server_token_digests.iter().copied().collect();
    let mut out: Vec<Tenant> = Vec::with_capacity(doc.tenants.len());
    for t in doc.tenants {
        if !valid_name(&t.name) {
            return Err("tenant name must be [a-z0-9_-]{1,64}".into());
        }
        if !names.insert(t.name.clone()) {
            return Err(format!("duplicate tenant name {}", t.name));
        }
        if !t.root.is_absolute() {
            return Err(format!("tenant {}: root must be an absolute path", t.name));
        }
        // SECURITY: canonical form resolves `..` and symlinks, so the overlap checks see the real folders (CWE-22).
        let root = fs::canonicalize(&t.root).map_err(|_| format!("tenant {}: root does not exist", t.name))?;
        if !root.is_dir() {
            return Err(format!("tenant {}: root is not a directory", t.name));
        }
        if overlaps(&root, &server_root) {
            return Err(format!("tenant {}: root overlaps the server root", t.name));
        }
        if let Some(o) = out.iter().find(|o| overlaps(&o.root, &root)) {
            return Err(format!("tenant {}: root overlaps tenant {}", t.name, o.name));
        }
        if t.tokens.is_empty() || t.tokens.len() > MAX_TOKENS_PER_TENANT {
            return Err(format!("tenant {}: needs 1..=64 tokens", t.name));
        }
        let mut tokens = Vec::with_capacity(t.tokens.len());
        for tk in t.tokens {
            let d = parse_digest(&tk.sha256)
                .ok_or_else(|| format!("tenant {}: token sha256 must be 64 lowercase hex", t.name))?;
            // SECURITY: one token = one principal; a token shared between tenants (or with the server) would make
            // the folder it reaches depend on match order (CWE-639).
            if !digests.insert(d) {
                return Err(format!("tenant {}: token digest already used", t.name));
            }
            tokens.push((d, tk.role));
        }
        let max_rpm = t.max_rpm.unwrap_or(DEFAULT_MAX_RPM);
        let max_bytes_per_hour = t.max_bytes_per_hour.unwrap_or(DEFAULT_MAX_BYTES_PER_HOUR);
        let max_inflight = t.max_inflight.unwrap_or(DEFAULT_MAX_INFLIGHT);
        if !(1..=100_000).contains(&max_rpm)
            || !(1024..=1u64 << 40).contains(&max_bytes_per_hour)
            || !(1..=1024).contains(&max_inflight)
        {
            return Err(format!("tenant {}: quota out of range", t.name));
        }
        out.push(Tenant {
            name: t.name,
            root,
            tokens,
            max_rpm,
            max_bytes_per_hour,
            max_inflight,
        });
    }
    Ok(out)
}

/// Finds the tenant and role a presented token belongs to.
///
/// Security: every stored digest is compared, without early exit, through a fixed 32-byte XOR fold, so timing says
/// nothing about which tenant (if any) matched (CWE-208).
pub fn find(tenants: &[Tenant], provided: &str) -> Option<(usize, Role)> {
    let p = token_digest(provided);
    let mut found = None;
    for (i, t) in tenants.iter().enumerate() {
        for (d, role) in &t.tokens {
            let mut diff = 0u8;
            for k in 0..32 {
                diff |= std::hint::black_box(d[k] ^ p[k]);
            }
            if std::hint::black_box(diff) == 0 && found.is_none() {
                found = Some((i, *role));
            }
        }
    }
    found
}

/// Why a tenant request was refused by a quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaRefusal {
    Rate,
    Inflight,
    Bytes,
}

impl QuotaRefusal {
    /// Fixed client message (CWE-209).
    pub fn message(self) -> &'static str {
        match self {
            QuotaRefusal::Rate => "tenant rate limit exceeded",
            QuotaRefusal::Inflight => "tenant busy",
            QuotaRefusal::Bytes => "tenant byte quota exceeded",
        }
    }
}

#[derive(Default)]
struct Windows {
    /// Request times (ms) in the last minute.
    reqs: VecDeque<u64>,
    /// (time ms, bytes) of responses sent in the last hour, and their sum.
    sent: VecDeque<(u64, u64)>,
    sent_sum: u64,
}

/// Live quota state of every tenant (one lock per tenant, so tenants do not contend with each other).
pub struct Quotas {
    windows: Vec<Mutex<Windows>>,
    inflight: Vec<AtomicUsize>,
}

/// Releases one in-flight slot when a tenant request ends, however it ends.
pub struct InflightSlot<'a> {
    q: &'a Quotas,
    i: usize,
}

impl Drop for InflightSlot<'_> {
    fn drop(&mut self) {
        self.q.inflight[self.i].fetch_sub(1, Ordering::AcqRel);
    }
}

impl Quotas {
    pub fn new(n: usize) -> Self {
        Quotas {
            windows: (0..n).map(|_| Mutex::new(Windows::default())).collect(),
            inflight: (0..n).map(|_| AtomicUsize::new(0)).collect(),
        }
    }

    /// Admits one request of tenant `i` at time `now` (ms): takes an in-flight slot and counts it against the
    /// per-minute budget. Refused requests use neither.
    pub fn admit<'a>(&'a self, i: usize, t: &Tenant, now: u64) -> Result<InflightSlot<'a>, QuotaRefusal> {
        if self.inflight[i].fetch_add(1, Ordering::AcqRel) >= t.max_inflight {
            self.inflight[i].fetch_sub(1, Ordering::AcqRel);
            return Err(QuotaRefusal::Inflight);
        }
        let slot = InflightSlot { q: self, i };
        let mut w = self.windows[i].lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now.saturating_sub(60_000);
        while w.reqs.front().is_some_and(|&t| t < cutoff) {
            w.reqs.pop_front();
        }
        if w.reqs.len() >= t.max_rpm {
            return Err(QuotaRefusal::Rate);
        }
        w.reqs.push_back(now);
        Ok(slot)
    }

    /// Charges a built response of `bytes` to tenant `i`, or refuses it when it would pass the hourly byte quota
    /// (the response is then not sent, so the quota is never exceeded, not even by one large range read).
    pub fn charge_bytes(&self, i: usize, t: &Tenant, bytes: u64, now: u64) -> Result<(), QuotaRefusal> {
        let mut w = self.windows[i].lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now.saturating_sub(3_600_000);
        while let Some(&(ts, b)) = w.sent.front() {
            if ts >= cutoff {
                break;
            }
            w.sent.pop_front();
            w.sent_sum -= b;
        }
        if w.sent_sum.saturating_add(bytes) > t.max_bytes_per_hour {
            return Err(QuotaRefusal::Bytes);
        }
        // SECURITY: the queue grows at most by one entry per admitted request, so it is bounded by max_rpm * 60.
        w.sent.push_back((now, bytes));
        w.sent_sum += bytes;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-tenants-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn doc(entries: &[(&str, &Path, &str)]) -> Vec<u8> {
        let t: Vec<serde_json::Value> = entries
            .iter()
            .map(|(n, r, tok)| {
                serde_json::json!({"name": n, "root": r, "tokens": [{"sha256": token_digest_hex(tok), "role": "reader"}]})
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({ "tenants": t })).unwrap()
    }

    #[test]
    fn valid_file_parses_and_tokens_resolve_to_their_tenant() {
        let d = tmp("ok");
        for s in ["srv", "a", "b"] {
            fs::create_dir_all(d.join(s)).unwrap();
        }
        let t = parse(
            &doc(&[("a", &d.join("a"), "ta"), ("b", &d.join("b"), "tb")]),
            &d.join("srv"),
            &[],
        )
        .unwrap();
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].max_rpm, DEFAULT_MAX_RPM);
        assert_eq!(find(&t, "ta"), Some((0, Role::Reader)));
        assert_eq!(find(&t, "tb"), Some((1, Role::Reader)));
        assert_eq!(find(&t, "tc"), None);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn hostile_or_mistaken_files_are_refused() {
        let d = tmp("bad");
        for s in ["srv", "a", "a/inner", "b"] {
            fs::create_dir_all(d.join(s)).unwrap();
        }
        let srv = d.join("srv");
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (
                doc(&[("a", &d.join("a"), "t"), ("a", &d.join("b"), "u")]),
                "duplicate tenant",
            ),
            (doc(&[("A!", &d.join("a"), "t")]), "name"),
            (
                doc(&[("a", &d.join("a"), "t"), ("b", &d.join("a/inner"), "u")]),
                "overlaps tenant",
            ),
            (
                doc(&[("a", &d.join("a"), "t"), ("b", &d.join("a/../a"), "u")]),
                "overlaps tenant",
            ),
            (doc(&[("a", &srv, "t")]), "overlaps the server root"),
            (doc(&[("a", &d, "t")]), "overlaps the server root"),
            (doc(&[("a", &d.join("missing"), "t")]), "does not exist"),
            (doc(&[("a", Path::new("rel/dir"), "t")]), "absolute"),
            (
                doc(&[("a", &d.join("a"), "t"), ("b", &d.join("b"), "t")]),
                "already used",
            ),
            (br#"{"tenants":[],"x":1}"#.to_vec(), "invalid JSON"),
            (br#"{"tenants":[]}"#.to_vec(), "1..=256"),
        ];
        for (bytes, want) in cases {
            let e = parse(&bytes, &srv, &[]).unwrap_err();
            assert!(e.contains(want), "{e} !~ {want}");
        }
        // A token the server already uses.
        let e = parse(&doc(&[("a", &d.join("a"), "admin")]), &srv, &[token_digest("admin")]).unwrap_err();
        assert!(e.contains("already used"));
        // Bad digest text, no tokens, quota out of range.
        let r = d.join("a");
        for v in [
            serde_json::json!({"tenants":[{"name":"a","root":r,"tokens":[{"sha256":"ABC","role":"reader"}]}]}),
            serde_json::json!({"tenants":[{"name":"a","root":r,"tokens":[]}]}),
            serde_json::json!({"tenants":[{"name":"a","root":r,"max_rpm":0,
                "tokens":[{"sha256":token_digest_hex("t"),"role":"reader"}]}]}),
            serde_json::json!({"tenants":[{"name":"a","root":r,"max_bytes_per_hour":10,
                "tokens":[{"sha256":token_digest_hex("t"),"role":"reader"}]}]}),
        ] {
            assert!(parse(&serde_json::to_vec(&v).unwrap(), &srv, &[]).is_err(), "{v}");
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn group_writable_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("perm");
        fs::create_dir_all(d.join("a")).unwrap();
        let f = d.join("tenants.json");
        fs::write(&f, doc(&[("a", &d.join("a"), "t")])).unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load(&f, &d.join("srv"), &[]).is_ok());
        fs::set_permissions(&f, fs::Permissions::from_mode(0o620)).unwrap();
        assert!(load(&f, &d.join("srv"), &[]).unwrap_err().contains("writable"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn quotas_count_per_tenant_and_release_slots() {
        let t = Tenant {
            name: "a".into(),
            root: PathBuf::from("/x"),
            tokens: vec![],
            max_rpm: 3,
            max_bytes_per_hour: 2048,
            max_inflight: 1,
        };
        let q = Quotas::new(2);
        {
            let _s = q.admit(0, &t, 1_000).unwrap();
            // Second request while the first is in flight.
            assert_eq!(q.admit(0, &t, 1_001).err(), Some(QuotaRefusal::Inflight));
            // Another tenant is not affected.
            assert!(q.admit(1, &t, 1_001).is_ok());
        }
        assert!(q.admit(0, &t, 1_002).is_ok());
        assert!(q.admit(0, &t, 1_003).is_ok());
        assert_eq!(q.admit(0, &t, 1_004).err(), Some(QuotaRefusal::Rate));
        // The minute window slides.
        assert!(q.admit(0, &t, 62_000).is_ok());
        // Bytes: 2048 per hour; a response that would pass it is refused, nothing charged.
        assert!(q.charge_bytes(0, &t, 2000, 1_000).is_ok());
        assert_eq!(q.charge_bytes(0, &t, 100, 2_000), Err(QuotaRefusal::Bytes));
        assert!(q.charge_bytes(0, &t, 48, 2_000).is_ok());
        // An hour later the window has emptied.
        assert!(q.charge_bytes(0, &t, 2048, 3_700_000).is_ok());
    }
}
