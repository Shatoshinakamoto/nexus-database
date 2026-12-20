// =============================================================================
// File: crates/nxdb/src/sign.rs
// Purpose: Signed partitions (plan row NXDB-10b). A partition's Merkle root (partition.rs) proves the bytes were
//          not changed; it does not say WHO made the file. This module adds a detached Ed25519 signature over the
//          root, in a small JSON file next to the partition (`<name>.nxdbp.sig`), with the same key handling as
//          nexus-engine's signed embodied packs (EMB-14): a PKCS#8 key file per machine, trusted publishers listed by
//          their public key, deny by default.
//
//          Signed message (domain separated so a signature can never be replayed as another NEXUS signature):
//            "nxdb-partition-sig-v1" 0x00 || root (32 bytes) || signed_at_ms (u64 LE) || label length (u16 LE) || label
//          Because the root binds every segment name, kind, length, attribute, chunk hash and the chunk size, a valid
//          signature covers every byte a reader can get out of the partition (each chunk is checked on read).
//
// Inputs:  partition files and signature files (UNTRUSTED: size-capped, strict JSON, strict hex); trusted public keys
//          given by the operator; the machine's signing key file.
// Outputs: signature files (new paths only), verification reports.
// Security controls:
//   - Authenticity: Ed25519 (RFC 8032, FIPS 186-5) via `ring`; only operator-listed keys are accepted (NIST SI-7,
//     IA-9, CWE-345, CWE-347). A signature from a key that is not listed is refused even if it is valid.
//   - Integrity: the signed root must equal the root recomputed from the partition's manifest (check_manifest), and
//     every chunk is checked against the manifest on read (CWE-354).
//   - Freshness: a signing time more than 5 minutes in the future is refused (clock-skew allowance). There is no
//     expiry yet.
//   - Revocation (NXDB-10c, 2026-12-19): `verify_signature_with_revoked` refuses any key on a revocation list even
//     when that key is still in the trusted list (fail-closed; revocation wins over trust). This lets an operator
//     stop trusting a compromised key everywhere at once, without having to edit every trust list, while leaving the
//     old key in place for key rotation (NIST SP 800-57 Part 1 §8.3.5 revocation, CWE-345, CWE-347). `verify_signature`
//     keeps the old behaviour (no revocation list).
//   - Key file: created with create_new and mode 0600 (Unix) / an owner-only ACL (Windows, winacl.rs); symlinks and
//     files over 4 KiB refused; a key file not owned by this account is refused on Windows; the private key is
//     never printed or logged (CWE-59, CWE-522, CWE-732, NIST SC-12).
//   - Signature files are written to a new path through a temp file + no-clobber publish (CWE-367).
//   - Errors are short codes without file contents (CWE-209).
// Dependencies: ring =0.17.14 (Ed25519, OS randomness; the same pin nexus-engine ships for EMB-14; OSV clean
//          2026-12-12), serde / serde_json (already pinned). windows-sys =0.61.2 on Windows only (winacl.rs).
// =============================================================================

use crate::partition::{self, PartitionReader};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Signature file format label.
pub const SIG_FORMAT: &str = "nxdb-partition-sig-v1";
/// Key file name inside the key folder.
pub const KEY_FILE: &str = "nxdb-signing.key";
/// Domain-separation prefix of the signed message.
const DOMAIN: &[u8] = b"nxdb-partition-sig-v1\0";
/// Largest signature file read (a real one is about 400 bytes).
pub const MAX_SIG_FILE: u64 = 16 * 1024;
/// Largest key file read (an Ed25519 PKCS#8 v2 document is 83 bytes).
const MAX_KEY_FILE: u64 = 4096;
/// Longest signer label.
pub const MAX_LABEL: usize = 128;
/// Most trusted keys accepted at once.
pub const MAX_TRUSTED: usize = 1000;
/// Largest trust file read.
pub const MAX_TRUST_FILE: u64 = 256 * 1024;
/// Clock-skew allowance for signing times in the future.
const SKEW_MS: u64 = 5 * 60 * 1000;

/// Error with a short, stable code (`io`, `bad_key`, `bad_label`, `bad_signature_file`, `untrusted_key`,
/// `revoked_key`, `future_time`, `bad_signature`, `root_mismatch`, `bad_partition`, `exists`). No file contents
/// (CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignError(pub &'static str);

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "signature check failed: {}", self.0)
    }
}

impl std::error::Error for SignError {}

/// A detached partition signature (the JSON in `<partition>.sig`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub format: String,
    /// The partition root that was signed (64 lowercase hex characters).
    pub partition_root: String,
    /// Signing time, milliseconds since 1970-01-01 UTC (part of the signed message).
    pub signed_at_ms: u64,
    /// Free text naming the signer or purpose (part of the signed message).
    pub label: String,
    /// Ed25519 public key (64 lowercase hex characters).
    pub public_key: String,
    /// Ed25519 signature (128 lowercase hex characters).
    pub signature: String,
}

/// What a successful verification proves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verified {
    /// Public key of the publisher (one of the trusted keys).
    pub publisher: String,
    pub label: String,
    pub signed_at_ms: u64,
    pub partition_root: String,
}

/// Milliseconds since the Unix epoch (0 if the clock is before 1970).
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Labels: up to 128 characters of letters, digits, space and `._:-@/`.
///
/// Security: the label is printed and stored; the allow-list keeps control characters and markup out (CWE-117).
pub fn valid_label(s: &str) -> bool {
    s.len() <= MAX_LABEL && s.bytes().all(|c| c.is_ascii_alphanumeric() || b" ._:-@/".contains(&c))
}

/// Decodes exactly `N` bytes from lowercase hex; anything else is None.
///
/// Security: strict format (no prefix, no upper case, exact length), so one key or signature has one spelling and
/// trusted-key comparison cannot be fooled by case or padding (CWE-20, CWE-180).
pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != 2 * N {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (nib(b[2 * i])? << 4) | nib(b[2 * i + 1])?;
    }
    Some(out)
}

/// The exact bytes that are signed.
fn message(root: &[u8; 32], signed_at_ms: u64, label: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 32 + 8 + 2 + label.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(root);
    m.extend_from_slice(&signed_at_ms.to_le_bytes());
    // Label length is at most MAX_LABEL (128), so it fits in u16.
    m.extend_from_slice(&(label.len() as u16).to_le_bytes());
    m.extend_from_slice(label.as_bytes());
    m
}

/// Hex public key of a key pair.
pub fn public_key_hex(key: &Ed25519KeyPair) -> String {
    partition::hex(key.public_key().as_ref())
}

/// Loads this machine's signing key from `dir`, creating the folder and the key on first use. Returns the key and
/// whether it was created now.
///
/// Errors: `io` (cannot read/create, not a regular file, too large), `bad_key` (not an Ed25519 PKCS#8 key, or on
/// Windows a key file owned by another account).
///
/// Security: see the module header (0600 / owner-only ACL, no symlinks, size cap, never printed).
pub fn load_or_create_key(dir: &Path) -> Result<(Ed25519KeyPair, bool), SignError> {
    let path = dir.join(KEY_FILE);
    if let Ok(m) = std::fs::symlink_metadata(&path) {
        // SECURITY: a regular, small file only; never follow a link (CWE-59, CWE-400).
        if !m.file_type().is_file() || m.len() > MAX_KEY_FILE {
            return Err(SignError("io"));
        }
        // SECURITY: refuse a key another local account planted; re-apply the owner-only ACL on every load (CWE-345,
        // CWE-732). Same rule as nexus-engine EMB-14.
        #[cfg(windows)]
        {
            if !crate::winacl::owned_by_current_user(&path).map_err(|_| SignError("io"))? {
                return Err(SignError("bad_key"));
            }
            crate::winacl::restrict_to_owner(&path).map_err(|_| SignError("io"))?;
        }
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .and_then(|f| f.take(MAX_KEY_FILE).read_to_end(&mut bytes))
            .map_err(|_| SignError("io"))?;
        let key = Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| SignError("bad_key"))?;
        return Ok((key, false));
    }
    let made_dir = !dir.exists();
    std::fs::create_dir_all(dir).map_err(|_| SignError("io"))?;
    // SECURITY: a key folder created here is owner-only (inherited) on Windows, so nobody can swap the key later.
    #[cfg(windows)]
    if made_dir {
        crate::winacl::restrict_dir_to_owner(dir).map_err(|_| SignError("io"))?;
    }
    #[cfg(not(windows))]
    let _ = made_dir;
    // SECURITY: key material from the OS CSPRNG through ring (NIST SP 800-90A source via getrandom).
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| SignError("bad_key"))?;
    let mut o = std::fs::OpenOptions::new();
    // SECURITY: create_new: never replace an existing key or follow a link planted at this name (CWE-59, CWE-367).
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: private key readable by the owner only (CWE-732, NIST SC-12).
        o.mode(0o600);
    }
    let mut f = o.open(&path).map_err(|_| SignError("io"))?;
    // SECURITY: on Windows, replace the inherited ACL before any key byte is written (CWE-732).
    #[cfg(windows)]
    if crate::winacl::restrict_to_owner(&path).is_err() {
        drop(f);
        let _ = std::fs::remove_file(&path);
        return Err(SignError("io"));
    }
    f.write_all(pkcs8.as_ref()).map_err(|_| SignError("io"))?;
    f.sync_all().map_err(|_| SignError("io"))?;
    let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| SignError("bad_key"))?;
    Ok((key, true))
}

/// Default signature path: the partition path with `.sig` appended (`model.nxdbp` -> `model.nxdbp.sig`).
pub fn default_sig_path(part: &Path) -> PathBuf {
    let mut s = part.as_os_str().to_os_string();
    s.push(".sig");
    PathBuf::from(s)
}

/// Signs the partition at `part` with `key` and writes the signature to the NEW file `out`.
///
/// The partition is opened first, which recomputes its root from the manifest (a corrupt partition is never
/// signed). Errors: `bad_label`, `bad_partition`, `exists`, `io`.
pub fn sign_partition(
    part: &Path,
    key: &Ed25519KeyPair,
    label: &str,
    signed_at_ms: u64,
    out: &Path,
) -> Result<Signature, SignError> {
    if !valid_label(label) {
        return Err(SignError("bad_label"));
    }
    let reader = PartitionReader::open(part).map_err(|_| SignError("bad_partition"))?;
    let root_hex = reader.manifest().root.clone();
    let root = unhex::<32>(&root_hex).ok_or(SignError("bad_partition"))?;
    let sig = key.sign(&message(&root, signed_at_ms, label));
    let s = Signature {
        format: SIG_FORMAT.to_string(),
        partition_root: root_hex,
        signed_at_ms,
        label: label.to_string(),
        public_key: public_key_hex(key),
        signature: partition::hex(sig.as_ref()),
    };
    let mut json = serde_json::to_vec_pretty(&s).map_err(|_| SignError("io"))?;
    json.push(b'\n');
    write_new(out, &json)?;
    Ok(s)
}

/// Public form of `write_new` for CLI outputs that must never replace a file (signed reports).
pub fn write_new_file(dest: &Path, bytes: &[u8]) -> Result<(), SignError> {
    write_new(dest, bytes)
}

/// Writes `bytes` to the new path `dest` (temp file, sync, no-clobber publish).
pub(crate) fn write_new(dest: &Path, bytes: &[u8]) -> Result<(), SignError> {
    if dest.exists() {
        return Err(SignError("exists"));
    }
    let tmp = partition::temp_path_for(dest).map_err(|_| SignError("io"))?;
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(SignError("io"));
    }
    partition::publish_no_clobber(&tmp, dest).map_err(|_| SignError("exists"))
}

/// Reads a signature file (size-capped, strict JSON).
pub fn read_signature(path: &Path) -> Result<Signature, SignError> {
    let mut bytes = Vec::new();
    let f = std::fs::File::open(path).map_err(|_| SignError("io"))?;
    // SECURITY: read at most MAX_SIG_FILE + 1 bytes, so an oversized file is detected without reading it all
    // (CWE-400).
    f.take(MAX_SIG_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| SignError("io"))?;
    if bytes.len() as u64 > MAX_SIG_FILE {
        return Err(SignError("bad_signature_file"));
    }
    serde_json::from_slice(&bytes).map_err(|_| SignError("bad_signature_file"))
}

/// Parses a list of Ed25519 public keys given as values or file lines (blank lines and `#` comments skipped). `bad`
/// is the error code reported for a malformed or over-long list, so the caller can distinguish a bad trust list
/// (`untrusted_key`) from a bad revocation list (`revoked_key`).
///
/// Security: strict 64-lowercase-hex-per-key format (CWE-20, CWE-180) and a hard count cap (MAX_TRUSTED), so a
/// hostile or fat-fingered file cannot allocate without bound (CWE-400).
fn parse_hex_keys<'a>(values: impl IntoIterator<Item = &'a str>, bad: &'static str) -> Result<Vec<[u8; 32]>, SignError> {
    let mut out = Vec::new();
    for v in values {
        let v = v.trim();
        if v.is_empty() || v.starts_with('#') {
            continue;
        }
        out.push(unhex::<32>(v).ok_or(SignError(bad))?);
        if out.len() > MAX_TRUSTED {
            return Err(SignError(bad));
        }
    }
    Ok(out)
}

/// Reads one key per line (size-capped, `#` comments and blank lines allowed). `bad` is the error code for a
/// malformed entry.
fn read_key_file(path: &Path, bad: &'static str) -> Result<Vec<[u8; 32]>, SignError> {
    let mut text = String::new();
    let f = std::fs::File::open(path).map_err(|_| SignError("io"))?;
    f.take(MAX_TRUST_FILE + 1)
        .read_to_string(&mut text)
        .map_err(|_| SignError("io"))?;
    if text.len() as u64 > MAX_TRUST_FILE {
        return Err(SignError("io"));
    }
    parse_hex_keys(text.lines(), bad)
}

/// Parses trusted keys: `--trust` values and lines of a trust file (blank lines and `#` comments skipped).
///
/// Errors: `untrusted_key` when a value is not 64 lowercase hex characters or there are more than MAX_TRUSTED.
pub fn parse_trusted<'a>(values: impl IntoIterator<Item = &'a str>) -> Result<Vec<[u8; 32]>, SignError> {
    parse_hex_keys(values, "untrusted_key")
}

/// Reads a trust file: one public key (64 lowercase hex) per line; `#` comments and blank lines allowed.
pub fn read_trust_file(path: &Path) -> Result<Vec<[u8; 32]>, SignError> {
    read_key_file(path, "untrusted_key")
}

/// Parses revoked keys: `--revoke` values (blank lines and `#` comments skipped).
///
/// Errors: `revoked_key` when a value is not 64 lowercase hex characters or there are more than MAX_TRUSTED.
pub fn parse_revoked<'a>(values: impl IntoIterator<Item = &'a str>) -> Result<Vec<[u8; 32]>, SignError> {
    parse_hex_keys(values, "revoked_key")
}

/// Reads a revocation file: one revoked public key (64 lowercase hex) per line; `#` comments and blank lines
/// allowed. A key on this list is refused even if it is also on the trusted list (see `verify_signature_with_revoked`).
pub fn read_revocation_file(path: &Path) -> Result<Vec<[u8; 32]>, SignError> {
    read_key_file(path, "revoked_key")
}

/// Checks `sig` against the partition at `part`: format, label, a trusted key, signing time not in the future, the
/// Ed25519 signature over the message, and the partition's recomputed root equal to the signed root.
///
/// Does NOT read every chunk: callers that need the whole file checked also call `PartitionReader::verify_all`
/// (the CLI `nxdb verify --sig` does); range reads check their own chunks anyway.
///
/// Security: deny by default (an empty `trusted` list refuses everything); the signature is checked before the
/// partition root is trusted for anything (CWE-345, CWE-347). No revocation list is applied — use
/// `verify_signature_with_revoked` to refuse a compromised key.
pub fn verify_signature(
    part: &Path,
    sig: &Signature,
    trusted: &[[u8; 32]],
    now_ms: u64,
) -> Result<Verified, SignError> {
    // An empty revocation list is the historical behaviour.
    verify_signature_with_revoked(part, sig, trusted, &[], now_ms)
}

/// Like `verify_signature`, but refuses any key on the `revoked` list first — even when that same key is also on the
/// `trusted` list. Revocation wins over trust (fail-closed), so an operator who learns a signing key is compromised
/// can stop honouring it everywhere at once by adding it to one revocation file, without editing every trust list,
/// and can keep the old key listed for key rotation.
///
/// Security: revocation is checked before trust and before the costly Ed25519 verification, so a revoked key is
/// refused regardless of trust state and cannot be used as a timing oracle for the trust list (NIST SP 800-57 Part 1
/// §8.3.5 key revocation; CWE-345 insufficient verification of authenticity; CWE-347). Deny by default is unchanged
/// (an empty `trusted` list refuses everything).
pub fn verify_signature_with_revoked(
    part: &Path,
    sig: &Signature,
    trusted: &[[u8; 32]],
    revoked: &[[u8; 32]],
    now_ms: u64,
) -> Result<Verified, SignError> {
    if sig.format != SIG_FORMAT || !valid_label(&sig.label) {
        return Err(SignError("bad_signature_file"));
    }
    let root = unhex::<32>(&sig.partition_root).ok_or(SignError("bad_signature_file"))?;
    let pk = unhex::<32>(&sig.public_key).ok_or(SignError("bad_signature_file"))?;
    let sg = unhex::<64>(&sig.signature).ok_or(SignError("bad_signature_file"))?;
    // SECURITY: a revoked key is refused before the trust check, so revocation always wins over trust and the refusal
    // reason does not depend on whether the key was trusted (NIST SP 800-57 §8.3.5, CWE-345).
    if revoked.contains(&pk) {
        return Err(SignError("revoked_key"));
    }
    // SECURITY: only keys the operator listed (NIST IA-9, deny by default).
    if !trusted.contains(&pk) {
        return Err(SignError("untrusted_key"));
    }
    if sig.signed_at_ms > now_ms.saturating_add(SKEW_MS) {
        return Err(SignError("future_time"));
    }
    UnparsedPublicKey::new(&ED25519, pk)
        .verify(&message(&root, sig.signed_at_ms, &sig.label), &sg)
        .map_err(|_| SignError("bad_signature"))?;
    // SECURITY: open() recomputes the root from the manifest, so this compares the signed root with the content.
    let reader = PartitionReader::open(part).map_err(|_| SignError("bad_partition"))?;
    if unhex::<32>(&reader.manifest().root) != Some(root) {
        return Err(SignError("root_mismatch"));
    }
    Ok(Verified {
        publisher: sig.public_key.clone(),
        label: sig.label.clone(),
        signed_at_ms: sig.signed_at_ms,
        partition_root: sig.partition_root.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partition::{PartitionWriter, SegmentKind};
    use std::collections::BTreeMap;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-sign-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn part(path: &Path, body: &[u8]) {
        let mut w = PartitionWriter::create(path, 64 * 1024, 64 * 1024).unwrap();
        w.add_segment(
            "blob/a",
            SegmentKind::Extent,
            BTreeMap::new(),
            &mut &body[..],
            body.len() as u64,
        )
        .unwrap();
        w.finish().unwrap();
    }

    #[test]
    fn sign_verify_and_refusals() {
        let d = tmpdir("ok");
        let p = d.join("a.nxdbp");
        part(&p, b"hello partition");
        let (key, created) = load_or_create_key(&d.join("keys")).unwrap();
        assert!(created);
        let (again, created2) = load_or_create_key(&d.join("keys")).unwrap();
        assert!(!created2);
        assert_eq!(public_key_hex(&key), public_key_hex(&again));
        let now = now_ms();
        let sp = default_sig_path(&p);
        let s = sign_partition(&p, &key, "owner-pc test", now, &sp).unwrap();
        let read = read_signature(&sp).unwrap();
        assert_eq!(read, s);
        let trusted = parse_trusted([s.public_key.as_str()]).unwrap();
        let v = verify_signature(&p, &read, &trusted, now).unwrap();
        assert_eq!(v.publisher, s.public_key);
        // Deny by default: no trusted keys, or another key only.
        assert_eq!(verify_signature(&p, &read, &[], now), Err(SignError("untrusted_key")));
        assert_eq!(
            verify_signature(&p, &read, &[[7u8; 32]], now),
            Err(SignError("untrusted_key"))
        );
        // Signing again to the same path is refused (no overwrite).
        assert_eq!(sign_partition(&p, &key, "x", now, &sp).err(), Some(SignError("exists")));
        // A time far in the future is refused even with a valid signature.
        let fut = sign_partition(&p, &key, "", now + 3_600_000, &d.join("future.sig")).unwrap();
        assert_eq!(verify_signature(&p, &fut, &trusted, now), Err(SignError("future_time")));
        // Bad labels are refused at signing.
        assert_eq!(
            sign_partition(&p, &key, "line\nbreak", now, &d.join("l.sig")).err(),
            Some(SignError("bad_label"))
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn tamper_and_wrong_key_are_refused() {
        let d = tmpdir("tamper");
        let p = d.join("a.nxdbp");
        part(&p, b"original bytes");
        let (key_a, _) = load_or_create_key(&d.join("ka")).unwrap();
        let (key_b, _) = load_or_create_key(&d.join("kb")).unwrap();
        let now = now_ms();
        let s = sign_partition(&p, &key_a, "a", now, &d.join("a.sig")).unwrap();
        let both = parse_trusted([public_key_hex(&key_a).as_str(), public_key_hex(&key_b).as_str()]).unwrap();
        assert!(verify_signature(&p, &s, &both, now).is_ok());
        // Every signed field changed: the signature no longer matches.
        for t in [
            Signature {
                label: "b".into(),
                ..s.clone()
            },
            Signature {
                signed_at_ms: s.signed_at_ms - 1,
                ..s.clone()
            },
            Signature {
                partition_root: "0".repeat(64),
                ..s.clone()
            },
        ] {
            assert_eq!(verify_signature(&p, &t, &both, now), Err(SignError("bad_signature")));
        }
        // Wrong key: A's signature presented as B's (B is trusted) fails.
        let swapped = Signature {
            public_key: public_key_hex(&key_b),
            ..s.clone()
        };
        assert_eq!(
            verify_signature(&p, &swapped, &both, now),
            Err(SignError("bad_signature"))
        );
        // Malformed hex (upper case, short) is a bad file, not a parse panic.
        let upper = Signature {
            signature: s.signature.to_uppercase(),
            ..s.clone()
        };
        assert_eq!(
            verify_signature(&p, &upper, &both, now),
            Err(SignError("bad_signature_file"))
        );
        // Same signature, different partition content (same name): root mismatch.
        let q = d.join("b.nxdbp");
        part(&q, b"replaced bytes");
        assert_eq!(verify_signature(&q, &s, &both, now), Err(SignError("root_mismatch")));
        // A signature over B's partition by B verifies only for B's file.
        let sb = sign_partition(&q, &key_b, "b", now, &d.join("b.sig")).unwrap();
        assert!(verify_signature(&q, &sb, &both, now).is_ok());
        assert_eq!(verify_signature(&p, &sb, &both, now), Err(SignError("root_mismatch")));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn key_and_signature_files_are_guarded() {
        let d = tmpdir("files");
        let kd = d.join("keys");
        let (_k, _) = load_or_create_key(&kd).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(kd.join(KEY_FILE)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            // A symlink at the key name is refused, never followed.
            let other = d.join("other");
            std::fs::create_dir_all(&other).unwrap();
            std::os::unix::fs::symlink(kd.join(KEY_FILE), other.join(KEY_FILE)).unwrap();
            assert_eq!(load_or_create_key(&other).err(), Some(SignError("io")));
        }
        // Garbage key file.
        let g = d.join("garbage");
        std::fs::create_dir_all(&g).unwrap();
        std::fs::write(g.join(KEY_FILE), b"not a key").unwrap();
        assert_eq!(load_or_create_key(&g).err(), Some(SignError("bad_key")));
        // Oversized and unknown-field signature files.
        std::fs::write(d.join("big.sig"), vec![b' '; (MAX_SIG_FILE + 10) as usize]).unwrap();
        assert_eq!(read_signature(&d.join("big.sig")), Err(SignError("bad_signature_file")));
        std::fs::write(d.join("extra.sig"), br#"{"format":"x","partition_root":"","signed_at_ms":0,"label":"","public_key":"","signature":"","extra":1}"#).unwrap();
        assert_eq!(
            read_signature(&d.join("extra.sig")),
            Err(SignError("bad_signature_file"))
        );
        // Trusted-key parsing: strict hex, comments allowed.
        assert!(parse_trusted(["# comment", "", &"ab".repeat(32)]).unwrap().len() == 1);
        assert_eq!(
            parse_trusted(["AB".repeat(32).as_str()]),
            Err(SignError("untrusted_key"))
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn revoked_key_is_refused_even_when_trusted() {
        let d = tmpdir("revoke");
        let p = d.join("a.nxdbp");
        part(&p, b"revocation test bytes");
        let (key, _) = load_or_create_key(&d.join("keys")).unwrap();
        let now = now_ms();
        let sp = default_sig_path(&p);
        let s = sign_partition(&p, &key, "owner-pc test", now, &sp).unwrap();
        let trusted = parse_trusted([s.public_key.as_str()]).unwrap();

        // Baseline: trusted and not revoked verifies, with and without a revocation list.
        assert!(verify_signature_with_revoked(&p, &s, &trusted, &[], now).is_ok());
        assert!(verify_signature(&p, &s, &trusted, now).is_ok());

        // Revocation wins over trust: the SAME key, still trusted, is refused once it is revoked.
        let revoked = parse_revoked([s.public_key.as_str()]).unwrap();
        assert_eq!(
            verify_signature_with_revoked(&p, &s, &trusted, &revoked, now),
            Err(SignError("revoked_key"))
        );
        // Revoking some OTHER key leaves this signature valid.
        let other = "ab".repeat(32);
        let other = parse_revoked([other.as_str()]).unwrap();
        assert!(verify_signature_with_revoked(&p, &s, &trusted, &other, now).is_ok());
        // A revoked key is reported `revoked_key` even when it is not trusted (revocation is checked first), so the
        // refusal reason never leaks whether the key was on the trust list.
        assert_eq!(
            verify_signature_with_revoked(&p, &s, &[], &revoked, now),
            Err(SignError("revoked_key"))
        );

        // Revocation-file parsing: strict lowercase hex, `#` comments and blank lines allowed; malformed -> revoked_key.
        let rf = d.join("revoked.txt");
        std::fs::write(&rf, format!("# compromised 2026-12-19\n\n{}\n", s.public_key)).unwrap();
        assert_eq!(read_revocation_file(&rf).unwrap(), revoked);
        std::fs::write(&rf, b"ABCD").unwrap();
        assert_eq!(read_revocation_file(&rf), Err(SignError("revoked_key")));

        std::fs::remove_dir_all(&d).unwrap();
    }
}
