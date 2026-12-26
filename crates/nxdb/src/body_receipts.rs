// =============================================================================
// File: crates/nxdb/src/body_receipts.rs
// Purpose: NXDB-58.23 (EMB-23 of nexus-embodb carried into NXDB, plan section 2.16): signed action receipts and
//          signed daily digests, kept as store records on the body (body_records.rs). Every real-world action an
//          embodied agent takes appends one Ed25519-signed receipt that is SHA-256 hash-chained to the receipt before
//          it (`prev_hash` -> `receipt_hash`); a day is summarised by an Ed25519-signed RFC 6962 Merkle root over
//          every receipt of that date. Same operations, checks, error codes, canonical bytes, hashes, Merkle roots
//          and signatures as nexus-embodb `receipts.rs` (same key + same inputs + same time = byte-equal receipts).
//          What NXDB changes: a receipt is a `rec` record of the body's own hash-chained journal (so the body's
//          `verify` checks it too, and `history --at` answers "which receipts existed last Tuesday?"), instead of a
//          row in a separate SQLite file; the time is an argument (`*_at`) so tests and imports are exact.
// Inputs:  the Ed25519 signing key (caller: `crate::sign::load_or_create_key`), day `YYYY-MM-DD`, effector / action /
//          outcome tokens, target text and optional task id and output SHA-256 from an executor (UNTRUSTED), and
//          digests handed back for checking (UNTRUSTED).
// Outputs: [`Receipt`] rows, [`DailyDigest`]s, verification answers.
// Store layout (records kinds):
//   - `receipt`        key `{seq:020}`             -> the whole [`Receipt`] (seq 1, 2, ... as embodb AUTOINCREMENT)
//   - `receipt_day`    key `{day}/{seq:020}`       -> true (index: receipts of one day, in seq order)
//   - `receipt_task`   key `{task_id}/{seq:020}`   -> true (index: receipts of one task, in seq order)
//   - `receipt_digest` key `{day}`                 -> the last [`DailyDigest`] built for that day
// Security controls:
//   - Integrity and non-repudiation (NIST AU-9, AU-10, SI-7; CWE-345, CWE-353): each receipt is signed over its
//     canonical JSON body and chained to the previous one; `verify_all` re-hashes and re-verifies the whole log;
//     a digest's Merkle root covers every receipt of its day, so a deleted or edited receipt fails verification.
//     The body journal adds its own chain on top (a stored receipt cannot be edited without breaking `verify`).
//   - Input validation (CWE-20): day shape, token allow-lists (`[A-Za-z0-9._:/-]`, bounded), printable bounded
//     target, 64-hex output hash (as embodb). Stored rows are decoded fail-closed (`store`).
//   - Secret minimisation (CWE-532): receipts hold a hash of an output, never the output; targets are bounded.
//   - Append-only: no delete operation exists (an audit record is never forgotten); bounded by the body's record
//     cap (500,000 entries, `too_many_records`).
//   - Errors are fixed short codes (CWE-209).
// Dependencies: ring (Ed25519, pinned), sha2 (pinned), serde, serde_json (pinned); all already nxdb dependencies.
// =============================================================================

use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::body::Body;
use crate::body_records::{get_as, RecSet, Records, RecordsView};
use crate::partition::hex;

/// Records kind of a receipt.
pub const KIND: &str = "receipt";
/// Records kind of the day index.
pub const KIND_DAY: &str = "receipt_day";
/// Records kind of the task index.
pub const KIND_TASK: &str = "receipt_task";
/// Records kind of a daily digest.
pub const KIND_DIGEST: &str = "receipt_digest";
/// `prev_hash` of the first receipt (as embodb).
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The bytes a receipt's hash and signature cover: the same struct, field order and names as embodb, so
/// `serde_json` writes the same canonical bytes.
#[derive(Serialize)]
struct ReceiptBody<'a> {
    day: &'a str,
    task_id: Option<i64>,
    effector: &'a str,
    action: &'a str,
    target: &'a str,
    outcome: &'a str,
    artifact_sha256: Option<&'a str>,
    at_ms: i64,
    prev_hash: &'a str,
}

/// The bytes a digest's signature covers (as embodb).
#[derive(Serialize)]
struct DigestBody<'a> {
    day: &'a str,
    count: usize,
    merkle_root: &'a str,
}

/// One signed, hash-chained action receipt (fields as nexus-embodb `Receipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub seq: i64,
    pub day: String,
    pub task_id: Option<i64>,
    pub effector: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub artifact_sha256: Option<String>,
    pub at_ms: i64,
    pub prev_hash: String,
    pub receipt_hash: String,
    pub public_key: String,
    pub signature: String,
}

/// A signed RFC 6962 Merkle summary of every receipt of one day (fields as nexus-embodb `DailyDigest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DailyDigest {
    pub day: String,
    pub count: usize,
    pub merkle_root: String,
    pub public_key: String,
    pub signature: String,
    pub created_ms: i64,
}

/// What one receipt says (everything but the chain, time and signature).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Action<'a> {
    /// `YYYY-MM-DD`.
    pub day: &'a str,
    /// Ledger task id, when the action belongs to one.
    pub task_id: Option<i64>,
    /// Effector token, 1..32 of `[A-Za-z0-9._:/-]` (`cli`, `mcp`, ...).
    pub effector: &'a str,
    /// Action token, 1..64 of the same set.
    pub action: &'a str,
    /// What was acted on: 1..512 printable bytes.
    pub target: &'a str,
    /// Outcome token, 1..32 of the same set.
    pub outcome: &'a str,
    /// SHA-256 (64 hex) of the action's output, never the output itself.
    pub artifact_sha256: Option<&'a str>,
}

// ------------------------------------------------------------------------------------------------ shared helpers

/// Milliseconds since the Unix epoch (0 before 1970), as embodb `now_ms`.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// True when `s` is 1..=`max` bytes with no control characters (embodb `store::printable`).
pub fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// Lower-case hex SHA-256 of `data` (FIPS 180-4).
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Decodes hex of any case into bytes (as the `hex` crate embodb uses); None on odd length or a non-hex byte.
pub(crate) fn unhex_vec(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|p| Some((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
}

/// The range of the records map that holds the entries of `kind` (keys are `<kind>\n<key>`; `\u{b}` follows `\n`).
fn kind_range<'a>(r: &'a Records, kind: &str) -> impl DoubleEndedIterator<Item = (&'a String, &'a String)> {
    r.map.range(format!("{kind}\n")..format!("{kind}\u{b}"))
}

/// The last key of `kind` in key order, in O(log n) (the `RecordsView` scan is forward only).
pub(crate) fn last_key(r: &Records, kind: &str) -> Option<String> {
    kind_range(r, kind)
        .next_back()
        .and_then(|(k, _)| k.split_once('\n').map(|(_, key)| key.to_string()))
}

/// A sequence number as a fixed-width key, so key order is number order.
pub(crate) fn seq_key(seq: i64) -> String {
    format!("{seq:020}")
}

/// RFC 6962 Merkle tree hash over `(name, sha256)` leaves in order: leaf = SHA-256(0x00 || name || 0x00 || digest),
/// node = SHA-256(0x01 || left || right), split at the largest power of two below n; empty = SHA-256(""). The same
/// function as nexus-embodb `pack::merkle_root` (named leaves; NXDB's `partition::merkle_root` has no names).
pub fn merkle_root(leaves: &[(String, [u8; 32])]) -> [u8; 32] {
    fn leaf(name: &str, d: &[u8; 32]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([0u8]);
        h.update(name.as_bytes());
        h.update([0u8]);
        h.update(d);
        h.finalize().into()
    }
    fn tree(l: &[[u8; 32]]) -> [u8; 32] {
        match l.len() {
            0 => Sha256::digest([]).into(),
            1 => l[0],
            n => {
                let mut k = 1;
                while k * 2 < n {
                    k *= 2;
                }
                let mut h = Sha256::new();
                h.update([1u8]);
                h.update(tree(&l[..k]));
                h.update(tree(&l[k..]));
                h.finalize().into()
            }
        }
    }
    let hashed: Vec<[u8; 32]> = leaves.iter().map(|(n, d)| leaf(n, d)).collect();
    tree(&hashed)
}

// ------------------------------------------------------------------------------------------------ checks

fn check_day(day: &str) -> Result<(), String> {
    let b = day.as_bytes();
    let ok = b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit);
    if ok {
        Ok(())
    } else {
        Err("bad_day".into())
    }
}

fn check_tok(s: &str, max: usize, code: &str) -> Result<(), String> {
    // SECURITY: allow-list of token characters, bounded (CWE-20, CWE-117).
    let ok = !s.is_empty() && s.len() <= max && s.chars().all(|c| c.is_ascii_alphanumeric() || "._:-/".contains(c));
    if ok {
        Ok(())
    } else {
        Err(code.into())
    }
}

fn hash_body(body: &ReceiptBody<'_>) -> Result<(String, Vec<u8>), String> {
    let json = serde_json::to_vec(body).map_err(|_| "store".to_string())?;
    Ok((sha256_hex(&json), json))
}

fn verify_sig(pub_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    let (Some(pk), Some(sig)) = (unhex_vec(pub_hex), unhex_vec(sig_hex)) else {
        return false;
    };
    // SECURITY: Ed25519 verification through ring (FIPS 186-5 EdDSA); any failure is "not verified".
    UnparsedPublicKey::new(&ED25519, &pk).verify(msg, &sig).is_ok()
}

fn body_of(r: &Receipt) -> ReceiptBody<'_> {
    ReceiptBody {
        day: &r.day,
        task_id: r.task_id,
        effector: &r.effector,
        action: &r.action,
        target: &r.target,
        outcome: &r.outcome,
        artifact_sha256: r.artifact_sha256.as_deref(),
        at_ms: r.at_ms,
        prev_hash: &r.prev_hash,
    }
}

/// Reads receipt `seq` (fail closed: a stored value of the wrong shape is `store`).
fn get_receipt(r: &dyn RecordsView, seq: i64) -> Result<Option<Receipt>, String> {
    get_as(r, KIND, &seq_key(seq)).map_err(|_| "store".to_string())
}

/// Receipts named by an index kind under `prefix`, in seq order.
fn by_index(r: &Records, kind: &str, prefix: &str) -> Result<Vec<Receipt>, String> {
    r.scan(kind, prefix, usize::MAX)
        .into_iter()
        .map(|(k, _)| {
            let seq: i64 = k[prefix.len()..].parse().map_err(|_| "store".to_string())?;
            get_receipt(r, seq)?.ok_or_else(|| "store".to_string())
        })
        .collect()
}

fn leaves_of(rs: &[Receipt]) -> Option<Vec<(String, [u8; 32])>> {
    rs.iter()
        .map(|r| {
            Some((
                r.seq.to_string(),
                <[u8; 32]>::try_from(unhex_vec(&r.receipt_hash)?).ok()?,
            ))
        })
        .collect()
}

// ------------------------------------------------------------------------------------------------ operations

/// Appends a signed, hash-chained receipt for an executed action, now.
///
/// # Errors
/// As [`record_at`].
pub fn record(b: &mut Body, key: &Ed25519KeyPair, a: &Action<'_>) -> Result<Receipt, String> {
    record_at(b, key, a, now_ms())
}

/// Appends a signed, hash-chained receipt for an executed action at time `at_ms` (Unix ms). The receipt, its day
/// index and its task index are one journal record (all or nothing).
///
/// # Errors
/// `bad_day`, `bad_effector`, `bad_action`, `bad_outcome`, `bad_target`, `bad_sha256` (as embodb), `store` (a
/// damaged stored receipt), body write errors (`read_only`, `too_many_records`, journal errors).
///
/// # Security
/// Every input is checked before anything is signed or written (CWE-20); the signature covers the canonical body
/// including the previous receipt's hash (NIST AU-10).
pub fn record_at(b: &mut Body, key: &Ed25519KeyPair, a: &Action<'_>, at_ms: i64) -> Result<Receipt, String> {
    check_day(a.day)?;
    check_tok(a.effector, 32, "bad_effector")?;
    check_tok(a.action, 64, "bad_action")?;
    check_tok(a.outcome, 32, "bad_outcome")?;
    if !printable(a.target, 512) {
        return Err("bad_target".into());
    }
    if let Some(h) = a.artifact_sha256 {
        if h.len() != 64 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("bad_sha256".into());
        }
    }
    b.stores_change(|r| {
        let (seq, prev_hash) = match last_key(r, KIND) {
            None => (1, GENESIS.to_string()),
            Some(k) => {
                let last_seq: i64 = k.parse().map_err(|_| "store".to_string())?;
                let last = get_receipt(r, last_seq)?.ok_or_else(|| "store".to_string())?;
                (
                    last_seq.checked_add(1).ok_or_else(|| "store".to_string())?,
                    last.receipt_hash,
                )
            }
        };
        let body = ReceiptBody {
            day: a.day,
            task_id: a.task_id,
            effector: a.effector,
            action: a.action,
            target: a.target,
            outcome: a.outcome,
            artifact_sha256: a.artifact_sha256,
            at_ms,
            prev_hash: &prev_hash,
        };
        let (receipt_hash, canonical) = hash_body(&body)?;
        // SECURITY: Ed25519 is deterministic, so the same key and body give embodb's signature byte for byte.
        let signature = hex(key.sign(&canonical).as_ref());
        let rec = Receipt {
            seq,
            day: a.day.into(),
            task_id: a.task_id,
            effector: a.effector.into(),
            action: a.action.into(),
            target: a.target.into(),
            outcome: a.outcome.into(),
            artifact_sha256: a.artifact_sha256.map(Into::into),
            at_ms,
            prev_hash: prev_hash.clone(),
            receipt_hash,
            public_key: crate::sign::public_key_hex(key),
            signature,
        };
        let v = serde_json::to_value(&rec).map_err(|_| "store".to_string())?;
        let mut sets = vec![
            RecSet::put(KIND, &seq_key(seq), v),
            RecSet::put(
                KIND_DAY,
                &format!("{}/{}", a.day, seq_key(seq)),
                serde_json::Value::Bool(true),
            ),
        ];
        if let Some(t) = a.task_id {
            sets.push(RecSet::put(
                KIND_TASK,
                &format!("{t}/{}", seq_key(seq)),
                serde_json::Value::Bool(true),
            ));
        }
        Ok((rec, sets))
    })
}

/// Every receipt recorded on `day`, oldest first.
///
/// # Errors
/// `bad_day`, `store`, body read errors.
pub fn list_day(b: &Body, day: &str) -> Result<Vec<Receipt>, String> {
    check_day(day)?;
    by_index(b.stores()?, KIND_DAY, &format!("{day}/"))
}

/// Every receipt attached to `task_id`, oldest first.
///
/// # Errors
/// `store`, body read errors.
pub fn list_for_task(b: &Body, task_id: i64) -> Result<Vec<Receipt>, String> {
    by_index(b.stores()?, KIND_TASK, &format!("{task_id}/"))
}

/// Number of receipts.
///
/// # Errors
/// Body read errors.
pub fn count(b: &Body) -> Result<usize, String> {
    Ok(b.stores()?.count(KIND))
}

/// Verifies the whole log: the SHA-256 chain from the genesis hash, every receipt's hash, and every signature.
/// Returns how many receipts verified.
///
/// # Errors
/// `chain_broken`, `bad_signature` (as embodb), `store`.
pub fn verify_all(b: &Body) -> Result<usize, String> {
    let r = b.stores()?;
    let mut prev = GENESIS.to_string();
    let mut n = 0usize;
    for (_, v) in r.scan(KIND, "", usize::MAX) {
        let rec: Receipt = serde_json::from_value(v).map_err(|_| "store".to_string())?;
        if rec.prev_hash != prev {
            return Err("chain_broken".into());
        }
        let (hash, canonical) = hash_body(&body_of(&rec))?;
        if hash != rec.receipt_hash {
            return Err("chain_broken".into());
        }
        // SECURITY: the signature is checked against the key stored in the row; who may sign is the verifier's
        // trust decision (compare `public_key` with a trusted key), as in embodb.
        if !verify_sig(&rec.public_key, &canonical, &rec.signature) {
            return Err("bad_signature".into());
        }
        prev = rec.receipt_hash;
        n += 1;
    }
    Ok(n)
}

/// Builds and signs the daily digest of `day` now, and keeps it (replacing an earlier one of that day).
///
/// # Errors
/// As [`build_daily_digest_at`].
pub fn build_daily_digest(b: &mut Body, key: &Ed25519KeyPair, day: &str) -> Result<DailyDigest, String> {
    build_daily_digest_at(b, key, day, now_ms())
}

/// Builds and signs the RFC 6962 daily digest covering EVERY receipt of `day`, created at `created_ms`, and keeps it.
///
/// # Errors
/// `bad_day`, `store`, body write errors.
pub fn build_daily_digest_at(
    b: &mut Body,
    key: &Ed25519KeyPair,
    day: &str,
    created_ms: i64,
) -> Result<DailyDigest, String> {
    check_day(day)?;
    b.stores_change(|r| {
        let rs = by_index(r, KIND_DAY, &format!("{day}/"))?;
        let leaves = leaves_of(&rs).ok_or_else(|| "store".to_string())?;
        let root = hex(&merkle_root(&leaves));
        let canonical = serde_json::to_vec(&DigestBody {
            day,
            count: rs.len(),
            merkle_root: &root,
        })
        .map_err(|_| "store".to_string())?;
        let d = DailyDigest {
            day: day.into(),
            count: rs.len(),
            merkle_root: root,
            public_key: crate::sign::public_key_hex(key),
            signature: hex(key.sign(&canonical).as_ref()),
            created_ms,
        };
        let v = serde_json::to_value(&d).map_err(|_| "store".to_string())?;
        Ok((d, vec![RecSet::put(KIND_DIGEST, day, v)]))
    })
}

/// The digest kept for `day`, if one was built.
///
/// # Errors
/// `bad_day`, `store`, body read errors.
pub fn digest(b: &Body, day: &str) -> Result<Option<DailyDigest>, String> {
    check_day(day)?;
    get_as(b.stores()?, KIND_DIGEST, day).map_err(|_| "store".to_string())
}

/// Checks a digest (from anywhere: UNTRUSTED): its signature, and that its count and Merkle root equal those of the
/// receipts of its day now. `Ok(false)` for any mismatch (as embodb).
///
/// # Errors
/// `bad_day`, `store`, body read errors.
pub fn verify_daily_digest(b: &Body, d: &DailyDigest) -> Result<bool, String> {
    check_day(&d.day)?;
    let canonical = serde_json::to_vec(&DigestBody {
        day: &d.day,
        count: d.count,
        merkle_root: &d.merkle_root,
    })
    .map_err(|_| "store".to_string())?;
    if !verify_sig(&d.public_key, &canonical, &d.signature) {
        return Ok(false);
    }
    let rs = list_day(b, &d.day)?;
    if rs.len() != d.count {
        return Ok(false);
    }
    let Some(leaves) = leaves_of(&rs) else {
        return Ok(false);
    };
    Ok(hex(&merkle_root(&leaves)) == d.merkle_root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use std::path::PathBuf;

    struct Tmp(PathBuf);

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("nxdb-receipts-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Tmp(d)
    }

    fn key() -> Ed25519KeyPair {
        let p = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(p.as_ref()).unwrap()
    }

    fn act<'a>(day: &'a str, task: Option<i64>, eff: &'a str, action: &'a str, target: &'a str) -> Action<'a> {
        Action {
            day,
            task_id: task,
            effector: eff,
            action,
            target,
            outcome: "ok",
            artifact_sha256: None,
        }
    }

    /// nexus-embodb tests/part2.rs `emb22_preferences_and_emb23_receipts` (receipt part) on a body, plus reopen,
    /// task listing and a digest kept per day.
    #[test]
    fn emb23_receipts_chain_sign_digest_and_reopen() {
        let t = tmp("flow");
        let k = key();
        let mut b = Body::create(&t.0).unwrap();
        let r1 = record(&mut b, &k, &act("2026-12-09", Some(1), "cli", "convert", "m.dbrt")).unwrap();
        let r2 = record(&mut b, &k, &act("2026-12-09", Some(1), "mcp", "atlas_record", "btn:Ok")).unwrap();
        assert_eq!((r1.seq, r2.seq), (1, 2));
        assert_eq!(r1.prev_hash, GENESIS);
        assert_eq!(r2.prev_hash, r1.receipt_hash);
        assert_eq!(verify_all(&b).unwrap(), 2);
        let mut d = build_daily_digest(&mut b, &k, "2026-12-09").unwrap();
        assert!(verify_daily_digest(&b, &d).unwrap());
        // Tampering with the count fails the digest check.
        d.count = 1;
        assert!(!verify_daily_digest(&b, &d).unwrap());
        record(&mut b, &k, &act("2026-12-10", None, "cli", "x", "y")).unwrap();
        drop(b);
        let b = Body::open(&t.0).unwrap();
        assert_eq!(verify_all(&b).unwrap(), 3);
        assert_eq!(list_day(&b, "2026-12-09").unwrap(), vec![r1.clone(), r2.clone()]);
        assert_eq!(list_for_task(&b, 1).unwrap().len(), 2);
        assert_eq!(list_for_task(&b, 11).unwrap().len(), 0);
        let kept = digest(&b, "2026-12-09").unwrap().unwrap();
        assert!(verify_daily_digest(&b, &kept).unwrap());
        assert!(Body::verify(&t.0).is_ok());
    }

    /// Same inputs + same time + same key = the same hash and signature (what makes it byte-equal with embodb).
    #[test]
    fn deterministic_hash_and_known_canonical_bytes() {
        let k = key();
        let (t1, t2) = (tmp("det1"), tmp("det2"));
        let mut b1 = Body::create(&t1.0).unwrap();
        let mut b2 = Body::create(&t2.0).unwrap();
        let a = act("2026-01-02", Some(-3), "api", "send", "mail:to someone");
        let x = record_at(&mut b1, &k, &a, 1_700_000_000_000).unwrap();
        let y = record_at(&mut b2, &k, &a, 1_700_000_000_000).unwrap();
        assert_eq!(x, y);
        let canonical = br#"{"day":"2026-01-02","task_id":-3,"effector":"api","action":"send","target":"mail:to someone","outcome":"ok","artifact_sha256":null,"at_ms":1700000000000,"prev_hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
        assert_eq!(x.receipt_hash, sha256_hex(canonical));
        assert_eq!(list_for_task(&b1, -3).unwrap().len(), 1);
        assert_eq!(merkle_root(&[]), <[u8; 32]>::from(Sha256::digest([])));
    }

    /// Malicious and malformed input is refused before anything is written (CWE-20).
    #[test]
    fn hostile_input_refused() {
        let t = tmp("bad");
        let k = key();
        let mut b = Body::create(&t.0).unwrap();
        let seq0 = b.status().unwrap().seq;
        let long = "c".repeat(33);
        let cases: Vec<(Action<'_>, &str)> = vec![
            (act("2026-1-09", None, "cli", "a", "t"), "bad_day"),
            (act("2026/12/09", None, "cli", "a", "t"), "bad_day"),
            (act("2026-12-09", None, "", "a", "t"), "bad_effector"),
            (act("2026-12-09", None, "c li", "a", "t"), "bad_effector"),
            (act("2026-12-09", None, &long, "a", "t"), "bad_effector"),
            (act("2026-12-09", None, "cli", "a;rm", "t"), "bad_action"),
            (act("2026-12-09", None, "cli", "a", "t\u{1b}[2J"), "bad_target"),
            (act("2026-12-09", None, "cli", "a", ""), "bad_target"),
        ];
        for (a, code) in cases {
            assert_eq!(record(&mut b, &k, &a).unwrap_err(), code);
        }
        let mut a = act("2026-12-09", None, "cli", "a", "t");
        a.outcome = "ok\n";
        assert_eq!(record(&mut b, &k, &a).unwrap_err(), "bad_outcome");
        a.outcome = "ok";
        a.artifact_sha256 = Some("abc");
        assert_eq!(record(&mut b, &k, &a).unwrap_err(), "bad_sha256");
        let long_target = "t".repeat(513);
        assert_eq!(
            record(&mut b, &k, &act("2026-12-09", None, "cli", "a", &long_target)).unwrap_err(),
            "bad_target"
        );
        assert_eq!(list_day(&b, "x").unwrap_err(), "bad_day");
        assert_eq!(b.status().unwrap().seq, seq0, "nothing written");
        // A forged digest (other key, or edited root) is not verified.
        record(&mut b, &k, &act("2026-12-09", None, "cli", "a", "t")).unwrap();
        let mut d = build_daily_digest(&mut b, &key(), "2026-12-09").unwrap();
        assert!(
            verify_daily_digest(&b, &d).unwrap(),
            "any signer verifies; trust is the caller's choice"
        );
        d.merkle_root = GENESIS.into();
        assert!(!verify_daily_digest(&b, &d).unwrap());
        d.signature = "zz".into();
        assert!(!verify_daily_digest(&b, &d).unwrap());
    }

    /// A receipt edited inside the store (bypassing this module) is caught: hash chain, then signature.
    #[test]
    fn tampered_receipts_detected() {
        let t = tmp("tamper");
        let k = key();
        let mut b = Body::create(&t.0).unwrap();
        record(&mut b, &k, &act("2026-12-09", None, "cli", "a", "t1")).unwrap();
        let r2 = record(&mut b, &k, &act("2026-12-09", None, "cli", "b", "t2")).unwrap();
        // Edit the target of receipt 2 (hash no longer matches).
        let mut bad = r2.clone();
        bad.target = "evil".into();
        b.stores_write(vec![RecSet::put(
            KIND,
            &seq_key(2),
            serde_json::to_value(&bad).unwrap(),
        )])
        .unwrap();
        assert_eq!(verify_all(&b).unwrap_err(), "chain_broken");
        // Re-hash it so the chain holds: the signature then fails.
        let (h, _) = hash_body(&body_of(&bad)).unwrap();
        bad.receipt_hash = h;
        b.stores_write(vec![RecSet::put(
            KIND,
            &seq_key(2),
            serde_json::to_value(&bad).unwrap(),
        )])
        .unwrap();
        assert_eq!(verify_all(&b).unwrap_err(), "bad_signature");
        // A middle receipt removed: the chain breaks.
        b.stores_write(vec![RecSet::put(KIND, &seq_key(2), serde_json::to_value(&r2).unwrap())])
            .unwrap();
        record(&mut b, &k, &act("2026-12-09", None, "cli", "c", "t3")).unwrap();
        assert_eq!(verify_all(&b).unwrap(), 3);
        b.stores_write(vec![RecSet::del(KIND, &seq_key(2))]).unwrap();
        assert_eq!(verify_all(&b).unwrap_err(), "chain_broken");
        // A value of the wrong shape is `store`, never a default.
        b.stores_write(vec![RecSet::put(KIND, &seq_key(2), serde_json::json!({"x": 1}))])
            .unwrap();
        assert_eq!(verify_all(&b).unwrap_err(), "store");
        assert_eq!(unhex_vec("0aF"), None);
        assert_eq!(unhex_vec("0aFf"), Some(vec![10, 255]));
    }
}
