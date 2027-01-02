// =============================================================================
// File: crates/nxdb/src/serve_witness.rs
// Purpose: NXDB-58.40..47 (EMB-46 receipt transparency log, EMB-47 revocation lists) on `nxdb serve`: the server
//          WITNESSES the P2P-AI-Private master's receipt-log signed tree heads and MIRRORS its signed revocation
//          lists. An admin (or a cron job) posts each new head with an RFC 6962 consistency proof from the last head
//          the server holds; the server keeps it only when the master's signature and the proof verify, so a master
//          that rewrites history (or shows a different log to different nodes) is caught here. Revocation lists are
//          kept only when signed by the master and newer than the one held, and served byte for byte so nodes check
//          the master's signature themselves.
// Inputs:  signed tree heads + proofs and signed revocation documents from an admin request (UNTRUSTED content),
//          the pinned master public keys (operator: `--receipt-log-key`, `--revocations-key`).
// Outputs: `<store>/witness/receipt-head.json` (latest), `receipt-heads.jsonl` (history, capped), `revocations.json`.
// Formats: byte-compatible with P2P-AI-Private master/registry/src/receipt_log.ts (STH = Ed25519 over
//          "P2P-RECEIPT-LOG-STH-V1\n" + canonical JSON of {kind, root, size, timestamp, v}) and
//          embodied_revocations.ts (Ed25519 over "P2P-EMBODIED-REVOCATIONS-V1\n" + list text); pinned by the shared
//          vectors tests/data/receipt-log-vector.json and embodied-revocations-vector.json (Private c34a247).
// Security controls:
//   - CWE-345 / CWE-347 / NIST SC-13: domain-separated Ed25519 signatures by PINNED keys only; the canonical text is
//     rebuilt from validated fields (fixed kind, 64-hex root, whole numbers), never taken from the client.
//   - NIST AU-9 / AU-10 / SI-7: RFC 6962 / RFC 9162 section 2.1.4.2 consistency proof required between the held head
//     and a larger new head; a smaller head is `rollback`, the same size with another root is `inconsistent` (split
//     view); proofs are capped at 64 hashes.
//   - CWE-294: revocation lists must be strictly newer (issued_at) than the held one; heads must not go back in size.
//   - CWE-672 / NIST AU-8: a revocation list dated more than 2 minutes ahead of this server's clock is refused, as the
//     nodes' own reader does (P2P-AI embodiedscope.go). Once held, such a list made every later list look older, so a
//     key stolen afterwards could not be revoked here (NXDB-92).
//   - CWE-20 / CWE-400: bodies 64 KiB (heads) / 8 MiB (lists, 100,000 entries), strict fields, unknown keys refused.
//   - CWE-636: an unreadable held head or list is an error, never replaced by "none".
//   - CWE-732 / CWE-367: files owner-only, temp + rename (serve_packs::write_new); history append-only, 16 MiB cap.
//   - CWE-359: hashes, scope ids and public keys only; no receipts, people or addresses.
// Dependencies: ring (Ed25519 verify), sha2 (RFC 6962 hashes), serde / serde_json; serve_packs.rs (file writes).
// =============================================================================

use crate::named_json;
use crate::partition::hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Domain prefix of signed tree heads (receipt_log.ts STH_PREFIX).
pub const STH_PREFIX: &str = "P2P-RECEIPT-LOG-STH-V1\n";
/// Domain prefix of signed revocation lists (embodied_revocations.ts REVOCATIONS_PREFIX).
pub const REVOCATIONS_PREFIX: &str = "P2P-EMBODIED-REVOCATIONS-V1\n";
/// Largest head body (head + proof).
pub const MAX_HEAD_BODY: usize = 64 * 1024;
/// Largest revocation document.
pub const MAX_LIST_BODY: usize = 8 * 1024 * 1024;
const MAX_PROOF: usize = 64;
const MAX_ENTRIES: usize = 100_000;
const MAX_HISTORY_BYTES: u64 = 16 * 1024 * 1024;
/// How far a revocation list may be dated ahead of this server's clock (P2P-AI embodiedscope.go `skew`).
pub const LIST_AHEAD_MS: i64 = 2 * 60 * 1000;

static LOCK: Mutex<()> = Mutex::new(());
/// Revocation lists this process has stored (in any store). Part of [`revocations_stamp`].
static LISTS_STORED: AtomicU64 = AtomicU64::new(0);

/// The signed fields of a tree head.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Sth {
    pub v: u32,
    pub kind: String,
    pub size: u64,
    pub root: String,
    pub timestamp: u64,
}

/// A signed tree head as the master serves it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SignedTreeHead {
    pub sth: Sth,
    pub sig: String,
    pub log_key: String,
}

/// What an admin posts: a new head and the consistency proof from the held head (empty when none is held or the
/// size is the same).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadPost {
    pub head: SignedTreeHead,
    #[serde(default)]
    pub consistency: Vec<String>,
}

/// A signed revocation document as the master serves it: `list` is canonical JSON text, `sig` signs prefix + list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RevocationDoc {
    pub list: String,
    pub sig: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationList {
    issued_at: i64,
    keys: Vec<String>,
    scopes: Vec<String>,
    v: u32,
}

fn dir(root: &Path) -> PathBuf {
    root.join("witness")
}

fn hex_bytes(s: &str, len: usize) -> Option<Vec<u8>> {
    if s.len() != len || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    (0..len / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
        .collect()
}

fn hash32(s: &str) -> Option<[u8; 32]> {
    hex_bytes(s, 64).and_then(|v| v.try_into().ok())
}

/// True for a pinned key setting: 64 lowercase hex characters.
pub fn valid_key(k: &str) -> bool {
    hex_bytes(k, 64).is_some()
}

/// Ed25519 check of a hex key and signature (lowercase, exact length); false on any malformed input.
pub(crate) fn ed25519_ok(key_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    let (Some(pk), Some(sig)) = (hex_bytes(key_hex, 64), hex_bytes(sig_hex, 128)) else {
        return false;
    };
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pk)
        .verify(msg, &sig)
        .is_ok()
}

/// The canonical JSON the master signs (keys sorted, no spaces), rebuilt from checked fields.
fn sth_canonical(s: &Sth) -> String {
    format!(
        "{{\"kind\":\"{}\",\"root\":\"{}\",\"size\":{},\"timestamp\":{},\"v\":{}}}",
        s.kind, s.root, s.size, s.timestamp, s.v
    )
}

/// Checks a head's shape and the master's signature with the pinned `log_key`.
///
/// # Errors
/// `bad_head`, `wrong_key`.
pub fn verify_head(h: &SignedTreeHead, log_key: &str) -> Result<[u8; 32], &'static str> {
    // SECURITY: fixed kind / version, hex root, JS-safe whole numbers before the canonical text is built (CWE-20).
    let root = hash32(&h.sth.root).ok_or("bad_head")?;
    if h.sth.v != 1 || h.sth.kind != "receipt_log_sth" || h.sth.size > (1 << 53) || h.sth.timestamp > (1 << 53) {
        return Err("bad_head");
    }
    // SECURITY: only the pinned master key counts (CWE-345).
    if h.log_key != log_key {
        return Err("wrong_key");
    }
    let msg = format!("{STH_PREFIX}{}", sth_canonical(&h.sth));
    if !ed25519_ok(log_key, msg.as_bytes(), &h.sig) {
        return Err("bad_head");
    }
    Ok(root)
}

fn node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}

/// RFC 9162 section 2.1.4.2: does `proof` show the tree of size `first` (root `first_root`) is a prefix of the tree
/// of size `second` (root `second_root`)?
pub fn verify_consistency(
    first: u64,
    second: u64,
    first_root: &[u8; 32],
    second_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> bool {
    if first > second {
        return false;
    }
    if first == second {
        return proof.is_empty() && first_root == second_root;
    }
    if first == 0 {
        // The empty tree is a prefix of every tree.
        return proof.is_empty();
    }
    if proof.is_empty() {
        return false;
    }
    let mut path: Vec<[u8; 32]> = Vec::with_capacity(proof.len() + 1);
    if first.is_power_of_two() {
        path.push(*first_root);
    }
    path.extend_from_slice(proof);
    let (mut fn_, mut sn) = (first - 1, second - 1);
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    let (mut fr, mut sr) = (path[0], path[0]);
    for c in &path[1..] {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node(c, &fr);
            sr = node(c, &sr);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            sr = node(&sr, c);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    fr == *first_root && sr == *second_root && sn == 0
}

/// RFC 9162 section 2.1.3.2: is receipt digest `digest` leaf `index` of the tree of `size` leaves with `root`?
/// (NXDB-58.W13; same function as P2P-AI `receiptlog.VerifyInclusion`.)
pub fn verify_inclusion(digest: &[u8; 32], index: u64, size: u64, root: &[u8; 32], proof: &[[u8; 32]]) -> bool {
    if index >= size || proof.len() > MAX_PROOF {
        return false;
    }
    let (mut fn_, mut sn) = (index, size - 1);
    let mut r = merkle_root(std::slice::from_ref(digest));
    for p in proof {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node(p, &r);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            r = node(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && r == *root
}

/// Decodes a list of 64-hex hashes (at most 64), as proofs are sent.
pub(crate) fn proof_hashes(p: &[String]) -> Option<Vec<[u8; 32]>> {
    (p.len() <= MAX_PROOF).then(|| p.iter().map(|h| hash32(h)).collect())?
}

/// One 64-hex hash as bytes.
pub(crate) fn hash_of(s: &str) -> Option<[u8; 32]> {
    hash32(s)
}

/// The root of the log at `size` leaves as THIS server witnessed it: from the held head or the kept history, each
/// checked again with the pinned key. `None` when no head of that size was witnessed.
///
/// # Errors
/// `io` (unreadable files), `bad_head` / `wrong_key` (a held head no longer verifies).
pub fn root_at(root: &Path, size: u64, log_key: &str) -> Result<Option<[u8; 32]>, &'static str> {
    if let Some(h) = latest_head(root)? {
        if h.sth.size == size {
            return verify_head(&h, log_key).map(Some);
        }
    }
    let p = dir(root).join("receipt-heads.jsonl");
    match std::fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(m) if m.file_type().is_file() && m.len() <= MAX_HISTORY_BYTES + 4096 => {}
        _ => return Err("io"),
    }
    let text = std::fs::read_to_string(&p).map_err(|_| "io")?;
    let tag = format!("\"size\":{size},");
    for line in text.lines().filter(|l| l.contains(&tag)) {
        // A torn last line (crash while appending) does not parse and is skipped; it proves nothing.
        let Ok(h) = serde_json::from_str::<SignedTreeHead>(line) else {
            continue;
        };
        if h.sth.size == size {
            // SECURITY: only heads the pinned key signed count, whatever is on disk (CWE-345).
            return verify_head(&h, log_key).map(Some);
        }
    }
    Ok(None)
}

fn read_json<T: for<'de> Deserialize<'de>>(p: &Path, cap: u64) -> Result<Option<T>, &'static str> {
    match std::fs::symlink_metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        // SECURITY: regular capped file; anything else is an error, never "none" (CWE-59, CWE-636).
        Ok(m) if m.file_type().is_file() && m.len() <= cap => {
            let raw = std::fs::read(p).map_err(|_| "io")?;
            serde_json::from_slice(&raw).map(Some).map_err(|_| "io")
        }
        _ => Err("io"),
    }
}

/// The held head, if any.
///
/// # Errors
/// `io` (unreadable or damaged file).
pub fn latest_head(root: &Path) -> Result<Option<SignedTreeHead>, &'static str> {
    read_json(&dir(root).join("receipt-head.json"), MAX_HEAD_BODY as u64)
}

/// Verifies and keeps a new head. Returns the head held afterwards and whether it changed.
///
/// # Errors
/// `bad_head`, `wrong_key`, `rollback` (smaller than the held head), `inconsistent` (proof or same-size root does
/// not match: the log changed history or shows a split view), `io`.
pub fn post_head(root: &Path, body: &[u8], log_key: &str) -> Result<(SignedTreeHead, bool), &'static str> {
    if body.len() > MAX_HEAD_BODY {
        return Err("bad_head");
    }
    // SECURITY: named fields only, as the gateway reads them, here and in the two lists below (NXDB-100, CWE-436).
    let post: HeadPost = named_json::read(body).map_err(|_| "bad_head")?;
    if post.consistency.len() > MAX_PROOF {
        return Err("bad_head");
    }
    let proof: Vec<[u8; 32]> = post
        .consistency
        .iter()
        .map(|h| hash32(h))
        .collect::<Option<_>>()
        .ok_or("bad_head")?;
    let new_root = verify_head(&post.head, log_key)?;
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let held = latest_head(root)?;
    if let Some(old) = &held {
        // The held head was verified when stored; check it again in case the pinned key changed (CWE-345).
        let old_root = verify_head(old, log_key)?;
        if post.head.sth.size < old.sth.size {
            return Err("rollback");
        }
        // SECURITY: the new head must extend the held one (RFC 9162 consistency), AU-9 / SI-7.
        if !verify_consistency(old.sth.size, post.head.sth.size, &old_root, &new_root, &proof) {
            return Err("inconsistent");
        }
        if post.head.sth.size == old.sth.size {
            return Ok((old.clone(), false));
        }
    }
    let d = dir(root);
    std::fs::create_dir_all(&d).map_err(|_| "io")?;
    let line = serde_json::to_string(&post.head).map_err(|_| "io")?;
    let hist = d.join("receipt-heads.jsonl");
    if std::fs::metadata(&hist).map_or(0, |m| m.len()) < MAX_HISTORY_BYTES {
        let mut o = std::fs::OpenOptions::new();
        o.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // SECURITY: owner-only, append-only history (CWE-732, AU-9).
            o.mode(0o600);
        }
        let mut f = o.open(&hist).map_err(|_| "io")?;
        #[cfg(windows)]
        crate::winacl::restrict_to_owner(&hist).map_err(|_| "io")?;
        writeln!(f, "{line}").and_then(|_| f.sync_data()).map_err(|_| "io")?;
    }
    crate::serve_packs::write_new(&d, &d.join("receipt-head.json"), line.as_bytes())?;
    Ok((post.head, true))
}

/// The held revocation document, byte for byte as the master signed it.
///
/// # Errors
/// `io`.
pub fn revocations(root: &Path) -> Result<Option<RevocationDoc>, &'static str> {
    read_json(&dir(root).join("revocations.json"), (MAX_LIST_BODY + 1024) as u64)
}

/// What a cache compares to notice a newer revocation list without reading it (NXDB-58.W2): the length and the time
/// of the held file, and the number of lists this process has stored.
///
/// # Security
/// Length and time alone miss a list of the same length that is stored inside one tick of the file system's clock
/// (4 ms on many Linux kernels; two lists that revoke one key each have the same length). A cache would then go on
/// answering from the list before it, and a key revoked a moment ago could still advertise (EMB-47, CWE-367). The
/// count changes with every list [`post_revocations`] stores in this process, whatever the clock says, so a list
/// posted to a running server counts from its next request on. A list stored by ANOTHER process (a replica pull
/// beside a running server) is still noticed by length and time only.
pub(crate) fn revocations_stamp(root: &Path) -> (u64, Option<std::time::SystemTime>, u64) {
    // The count is read BEFORE the file: a list stored after this line changes the next stamp, so a reader that
    // saw the older file reads again on its next call.
    let stored = LISTS_STORED.load(Ordering::SeqCst);
    let (len, time) =
        std::fs::metadata(dir(root).join("revocations.json")).map_or((0, None), |m| (m.len(), m.modified().ok()));
    (len, time, stored)
}

/// The machine keys the held list revokes, after checking the master's signature (empty when no list is held).
///
/// # Errors
/// `io`, `bad_list` (the held file does not verify: fail closed).
pub fn revoked_keys(root: &Path, key: &str) -> Result<std::collections::BTreeSet<String>, &'static str> {
    let Some(doc) = revocations(root)? else {
        return Ok(Default::default());
    };
    verify_revocations(&doc, key)?;
    let l: RevocationList = named_json::read(doc.list.as_bytes()).map_err(|_| "bad_list")?;
    Ok(l.keys.into_iter().collect())
}

/// Checks a revocation document against the pinned key; returns (issued_at, number of scopes, number of keys).
///
/// # Errors
/// `bad_list`.
pub fn verify_revocations(doc: &RevocationDoc, key: &str) -> Result<(i64, usize, usize), &'static str> {
    // SECURITY: signature over the exact list text first (CWE-347), then strict fields (CWE-20).
    if doc.list.len() > MAX_LIST_BODY
        || !ed25519_ok(key, format!("{REVOCATIONS_PREFIX}{}", doc.list).as_bytes(), &doc.sig)
    {
        return Err("bad_list");
    }
    let l: RevocationList = named_json::read(doc.list.as_bytes()).map_err(|_| "bad_list")?;
    let scope_ok = |s: &String| s.len() == 35 && s.starts_with("sc_") && hex_bytes(&s[3..], 32).is_some();
    if l.v != 1
        || l.scopes.len() + l.keys.len() > MAX_ENTRIES
        || !l.scopes.iter().all(scope_ok)
        || !l.keys.iter().all(|k| valid_key(k))
    {
        return Err("bad_list");
    }
    Ok((l.issued_at, l.scopes.len(), l.keys.len()))
}

/// Verifies and keeps a newer revocation document. `now_ms` is the server's clock. Returns (issued_at, scopes, keys).
///
/// # Errors
/// `bad_list`, `list_from_future` (dated more than [`LIST_AHEAD_MS`] after `now_ms`), `stale_list` (not newer than
/// the held one), `io`.
///
/// # Security
/// Only the pinned master key can sign a list, so the date is not an attack from outside: it is a master with a wrong
/// clock. Without the check one such list was held for good, because "strictly newer" then refuses every later one.
pub fn post_revocations(root: &Path, body: &[u8], key: &str, now_ms: i64) -> Result<(i64, usize, usize), &'static str> {
    if body.len() > MAX_LIST_BODY + 1024 {
        return Err("bad_list");
    }
    let doc: RevocationDoc = named_json::read(body).map_err(|_| "bad_list")?;
    let got = verify_revocations(&doc, key)?;
    // SECURITY: a list from the future would lock out all later ones (CWE-672); its sender learns why it was refused.
    if got.0 > now_ms.saturating_add(LIST_AHEAD_MS) {
        return Err("list_from_future");
    }
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(old) = revocations(root)? {
        // SECURITY: never go back to an older list (a revoked scope must stay revoked, CWE-294).
        if verify_revocations(&old, key).is_ok_and(|o| o.0 >= got.0) {
            return Err("stale_list");
        }
    }
    let d = dir(root);
    std::fs::create_dir_all(&d).map_err(|_| "io")?;
    let text = serde_json::to_vec(&doc).map_err(|_| "io")?;
    crate::serve_packs::write_new(&d, &d.join("revocations.json"), &text)?;
    // SECURITY: tell the caches of this process that the list changed, before this call returns (see
    // [`revocations_stamp`]).
    LISTS_STORED.fetch_add(1, Ordering::SeqCst);
    Ok(got)
}

/// RFC 6962 Merkle tree hash of leaf digests (tests and tools: build roots to check proofs against).
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => {
            let mut h = Sha256::new();
            h.update([0u8]);
            h.update(leaves[0]);
            h.finalize().into()
        }
        n => {
            let k = 1usize << (usize::BITS - 1 - (n - 1).leading_zeros());
            node(&merkle_root(&leaves[..k]), &merkle_root(&leaves[k..]))
        }
    }
}

/// Lowercase hex of a hash (for callers building posts).
pub fn hash_hex(h: &[u8; 32]) -> String {
    hex(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-witness-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn vec_log() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/data/receipt-log-vector.json")).unwrap()
    }

    #[test]
    fn rfc6962_vector_roots_and_consistency() {
        let v = vec_log();
        let leaves: Vec<[u8; 32]> = v["leaves"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| hash32(h.as_str().unwrap()).unwrap())
            .collect();
        let roots: Vec<[u8; 32]> = v["roots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| hash32(h.as_str().unwrap()).unwrap())
            .collect();
        for (i, r) in roots.iter().enumerate() {
            assert_eq!(merkle_root(&leaves[..=i]), *r, "root of size {}", i + 1);
        }
        for c in v["consistency"].as_array().unwrap() {
            let (a, b) = (c["first"].as_u64().unwrap(), c["second"].as_u64().unwrap());
            let p: Vec<[u8; 32]> = c["proof"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| hash32(h.as_str().unwrap()).unwrap())
                .collect();
            let (ra, rb) = (roots[a as usize - 1], roots[b as usize - 1]);
            assert!(verify_consistency(a, b, &ra, &rb, &p), "{a}->{b}");
            // A changed hash, a wrong root or a wrong size must fail.
            if !p.is_empty() {
                let mut bad = p.clone();
                bad[0][0] ^= 1;
                assert!(!verify_consistency(a, b, &ra, &rb, &bad));
            }
            assert!(a == b || !verify_consistency(a, b, &rb, &rb, &p));
        }
        // Inclusion (NXDB-58.W13): every proof holds for its own leaf and fails for another leaf, size or root.
        for c in v["inclusion"].as_array().unwrap() {
            let (i, n) = (c["index"].as_u64().unwrap(), c["size"].as_u64().unwrap());
            let p = proof_hashes(&serde_json::from_value::<Vec<String>>(c["proof"].clone()).unwrap()).unwrap();
            let (leaf, root) = (&leaves[i as usize], &roots[n as usize - 1]);
            assert!(verify_inclusion(leaf, i, n, root, &p), "leaf {i} of {n}");
            assert!(!verify_inclusion(&[7; 32], i, n, root, &p));
            assert!(!verify_inclusion(leaf, i, n, &[7; 32], &p));
            assert!(!verify_inclusion(leaf, n, n, root, &p));
        }
        // The vector's signed head verifies with its key only.
        let h: SignedTreeHead = serde_json::from_value(v["sth"].clone()).unwrap();
        assert_eq!(verify_head(&h, v["log_key"].as_str().unwrap()).unwrap(), roots[6]);
        assert_eq!(verify_head(&h, &"0".repeat(64)), Err("wrong_key"));
        let mut t = h.clone();
        t.sth.timestamp += 1;
        assert_eq!(verify_head(&t, v["log_key"].as_str().unwrap()), Err("bad_head"));
    }

    /// Signs heads with a local key over the vector's leaves to walk a server through grow / same / rollback /
    /// split view.
    #[test]
    fn witness_keeps_only_consistent_growth() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let v = vec_log();
        let leaves: Vec<[u8; 32]> = v["leaves"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| hash32(h.as_str().unwrap()).unwrap())
            .collect();
        let key = Ed25519KeyPair::from_seed_unchecked(&[0x5a; 32]).unwrap();
        let pk = hex(key.public_key().as_ref());
        assert_eq!(pk, v["log_key"].as_str().unwrap(), "vector key seed");
        let head = |n: usize, root: [u8; 32]| {
            let sth = Sth {
                v: 1,
                kind: "receipt_log_sth".into(),
                size: n as u64,
                root: hex(&root),
                timestamp: 1_800_000_000 + n as u64,
            };
            let sig = hex(key
                .sign(format!("{STH_PREFIX}{}", sth_canonical(&sth)).as_bytes())
                .as_ref());
            SignedTreeHead {
                sth,
                sig,
                log_key: pk.clone(),
            }
        };
        let post = |h: &SignedTreeHead, proof: &[String]| {
            serde_json::to_vec(&serde_json::json!({"head": h, "consistency": proof})).unwrap()
        };
        let d = tmp("grow");
        let proof_3_7: Vec<String> = v["consistency"][1]["proof"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        assert_eq!(v["consistency"][1]["first"], 3);
        let h3 = head(3, merkle_root(&leaves[..3]));
        let h7 = head(7, merkle_root(&leaves));
        assert!(post_head(&d, &post(&h3, &[]), &pk).unwrap().1);
        // Growth without a proof, or with a wrong one: refused.
        assert_eq!(post_head(&d, &post(&h7, &[]), &pk), Err("inconsistent"));
        assert_eq!(post_head(&d, &post(&h7, &proof_3_7[1..]), &pk), Err("inconsistent"));
        assert!(post_head(&d, &post(&h7, &proof_3_7), &pk).unwrap().1);
        assert_eq!(latest_head(&d).unwrap().unwrap().sth.size, 7);
        // Same head again: kept, no change. Smaller: rollback. Same size, other root: split view.
        assert!(!post_head(&d, &post(&h7, &[]), &pk).unwrap().1);
        assert_eq!(post_head(&d, &post(&h3, &[]), &pk), Err("rollback"));
        let mut other = leaves.clone();
        other[6][0] ^= 1;
        assert_eq!(
            post_head(&d, &post(&head(7, merkle_root(&other)), &[]), &pk),
            Err("inconsistent")
        );
        // A head signed by another key is refused even if well formed.
        let k2 = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        assert_eq!(
            post_head(&d, &post(&h7, &[]), &hex(k2.public_key().as_ref())),
            Err("wrong_key")
        );
        assert_eq!(
            std::fs::read_to_string(dir(&d).join("receipt-heads.jsonl"))
                .unwrap()
                .lines()
                .count(),
            2
        );
        // Damaged held head: fail closed.
        std::fs::write(dir(&d).join("receipt-head.json"), b"{").unwrap();
        assert_eq!(post_head(&d, &post(&h7, &[]), &pk), Err("io"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn revocation_vector_mirror_and_no_rollback() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/data/embodied-revocations-vector.json")).unwrap();
        let pk = v["public_key"].as_str().unwrap();
        let doc: RevocationDoc = serde_json::from_value(v["doc"].clone()).unwrap();
        assert_eq!(verify_revocations(&doc, pk), Ok((1_800_000_000_000, 1, 1)));
        let d = tmp("rev");
        let body = serde_json::to_vec(&doc).unwrap();
        // The server's clock in this test: the moment the vector's list was made, so the test does not depend on today.
        let now = 1_800_000_000_000;
        post_revocations(&d, &body, pk, now).unwrap();
        assert_eq!(revocations(&d).unwrap().unwrap(), doc, "served byte for byte");
        assert_eq!(post_revocations(&d, &body, pk, now), Err("stale_list"));
        // Tampered list text, other key: refused.
        let mut bad = doc.clone();
        bad.list = bad.list.replace("cdcd", "cdce");
        assert_eq!(
            post_revocations(&d, &serde_json::to_vec(&bad).unwrap(), pk, now),
            Err("bad_list")
        );
        assert_eq!(post_revocations(&d, &body, &"0".repeat(64), now), Err("bad_list"));
        // A newer list signed by the vector key (seed 0x6b) replaces it; an older one does not.
        let key = Ed25519KeyPair::from_seed_unchecked(&[0x6b; 32]).unwrap();
        assert_eq!(hex(key.public_key().as_ref()), pk);
        let sign = |t: i64| {
            let list = format!(
                "{{\"issued_at\":{t},\"keys\":[],\"scopes\":[\"sc_abababababababababababababababab\"],\"v\":1}}"
            );
            let sig = hex(key.sign(format!("{REVOCATIONS_PREFIX}{list}").as_bytes()).as_ref());
            serde_json::to_vec(&RevocationDoc { list, sig }).unwrap()
        };
        assert_eq!(
            post_revocations(&d, &sign(1_800_000_000_001), pk, now),
            Ok((1_800_000_000_001, 1, 0))
        );
        assert_eq!(
            post_revocations(&d, &sign(1_700_000_000_000), pk, now),
            Err("stale_list")
        );
        // SECURITY: a list from the future is refused, also the last possible date, and the lists after it still count.
        for t in [now + LIST_AHEAD_MS + 1, i64::MAX] {
            assert_eq!(post_revocations(&d, &sign(t), pk, now), Err("list_from_future"));
        }
        assert_eq!(
            post_revocations(&d, &sign(now + LIST_AHEAD_MS), pk, now),
            Ok((now + LIST_AHEAD_MS, 1, 0))
        );
        let bad_scope = {
            let list = "{\"issued_at\":1900000000000,\"keys\":[],\"scopes\":[\"sc_../x\"],\"v\":1}".to_string();
            let sig = hex(key.sign(format!("{REVOCATIONS_PREFIX}{list}").as_bytes()).as_ref());
            serde_json::to_vec(&RevocationDoc { list, sig }).unwrap()
        };
        assert_eq!(post_revocations(&d, &bad_scope, pk, now), Err("bad_list"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
