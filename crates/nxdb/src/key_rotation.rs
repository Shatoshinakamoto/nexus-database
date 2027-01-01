// =============================================================================
// File: crates/nxdb/src/key_rotation.rs
// Purpose: Ed25519 signing-key rotation for signed partitions (sign.rs, NXDB-10b; audit 2026-12-19 item "Ed25519
//          Key-Rotation & Revocation": revocation existed (NXDB-10c), rotation was MISSING).
//          `rotate` replaces the machine's signing key with a new one and writes a rotation statement:
//            {format, old_public_key, new_public_key, rotated_at_ms, old_signature, new_signature}
//          signed by BOTH keys over
//            "nxdb-key-rotation-v1" 0x00 || old key (32) || new key (32) || rotated_at_ms (u64 LE)
//          The old key's signature says "my successor is this key"; the new key's signature proves its holder made
//          the statement (no one can name someone else's key as a successor).
//          A verifier that trusts the old key applies the statement (`TrustSet::apply`): the new key becomes trusted
//          and the old key is RETIRED: its signatures dated after `rotated_at_ms` are refused. Statements chain
//          (A->B, B->C) in any order.
// Inputs:  the key folder (operator), rotation statement files (UNTRUSTED: size-capped, strict JSON, strict hex),
//          trusted and revoked key lists (operator).
// Outputs: a new key file (replacing the old one atomically), a statement file at a new path, verification results.
// Security controls:
//   - Both keys sign; the old key must be trusted and neither key revoked before a statement changes trust
//     (NIST SP 800-57 Part 1 §5.3 cryptoperiods / §8.2.3 key transition; CWE-345, CWE-347). Revocation still wins.
//   - The old private key is destroyed by the atomic rename of the new key over it (the old key file is never
//     left next to the new one; NIST SP 800-57 §8.3.4 destruction). The new key is written owner-only (0600 Unix,
//     owner-only ACL Windows) before any key byte, from the OS CSPRNG through ring (NIST SC-12, CWE-732).
//   - The statement is written to a new path only (temp + no-clobber publish, CWE-367); errors are short codes
//     (CWE-209); the private keys are never printed.
//   - Limit (documented): a signing time is chosen by the signer, so retirement stops honest future use and makes
//     the cut-over explicit; a key that may be COMPROMISED must be revoked (revocation refuses every signature).
// Dependencies: ring =0.17.14 (already pinned for sign.rs), serde/serde_json. No new crate.
// =============================================================================

use crate::partition;
use crate::sign::{self, SignError, Signature, Verified};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;

/// Rotation statement format label.
pub const ROTATION_FORMAT: &str = "nxdb-key-rotation-v1";
const DOMAIN: &[u8] = b"nxdb-key-rotation-v1\0";
/// Largest statement file read.
pub const MAX_ROTATION_FILE: u64 = 4096;
/// Most statements one verification applies.
pub const MAX_ROTATIONS: usize = 1000;
/// Clock-skew allowance for a rotation time in the future (same as signatures).
const SKEW_MS: u64 = 5 * 60 * 1000;

/// A key rotation statement (the JSON file `rotate` writes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rotation {
    pub format: String,
    pub old_public_key: String,
    pub new_public_key: String,
    pub rotated_at_ms: u64,
    pub old_signature: String,
    pub new_signature: String,
}

fn message(old: &[u8; 32], new: &[u8; 32], at: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 72);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(old);
    m.extend_from_slice(new);
    m.extend_from_slice(&at.to_le_bytes());
    m
}

/// Replaces the signing key in `dir` with a new key and writes the rotation statement to the NEW path `out`.
///
/// Order: the new key is written to a temp file (owner-only) and the statement is published; only then is the new
/// key renamed over the old key file, which destroys the old key. A crash before the rename leaves the old key in
/// place and a statement that can be thrown away; run `rotate` again with another `out`.
///
/// Errors: `no_key` (no key to rotate in `dir`), `exists` (`out` exists), `io`, `bad_key`.
pub fn rotate(dir: &Path, out: &Path, now_ms: u64) -> Result<Rotation, SignError> {
    let key_path = dir.join(sign::KEY_FILE);
    if std::fs::symlink_metadata(&key_path).is_err() {
        return Err(SignError("no_key"));
    }
    // load_or_create_key applies the file checks (regular file, size cap, owner on Windows) to the old key.
    let (old, created) = sign::load_or_create_key(dir)?;
    if created {
        return Err(SignError("no_key"));
    }
    if out.exists() {
        return Err(SignError("exists"));
    }
    // SECURITY: new key material from the OS CSPRNG through ring (NIST SP 800-90A source).
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| SignError("bad_key"))?;
    let new = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| SignError("bad_key"))?;
    let tmp = partition::temp_path_for(&key_path).map_err(|_| SignError("io"))?;
    let res = (|| -> Result<Rotation, SignError> {
        let mut o = std::fs::OpenOptions::new();
        // SECURITY: create_new: the temp name is fresh, never a planted link (CWE-59).
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // SECURITY: private key readable by the owner only (CWE-732, NIST SC-12).
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(|_| SignError("io"))?;
        // SECURITY: on Windows, owner-only ACL before any key byte is written (CWE-732).
        #[cfg(windows)]
        crate::winacl::restrict_to_owner(&tmp).map_err(|_| SignError("io"))?;
        f.write_all(pkcs8.as_ref())
            .and_then(|_| f.sync_all())
            .map_err(|_| SignError("io"))?;
        drop(f);
        let (opk, npk) = (pk(&old), pk(&new));
        let m = message(&opk, &npk, now_ms);
        let r = Rotation {
            format: ROTATION_FORMAT.into(),
            old_public_key: partition::hex(&opk),
            new_public_key: partition::hex(&npk),
            rotated_at_ms: now_ms,
            old_signature: partition::hex(old.sign(&m).as_ref()),
            new_signature: partition::hex(new.sign(&m).as_ref()),
        };
        let mut json = serde_json::to_vec_pretty(&r).map_err(|_| SignError("io"))?;
        json.push(b'\n');
        sign::write_new(out, &json)?;
        // SECURITY: atomic replace: the old private key file is unlinked by the rename (NIST SP 800-57 §8.3.4).
        std::fs::rename(&tmp, &key_path).map_err(|_| SignError("io"))?;
        Ok(r)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

fn pk(k: &Ed25519KeyPair) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(k.public_key().as_ref());
    a
}

/// Reads a rotation statement (size-capped, strict JSON).
pub fn read_rotation(path: &Path) -> Result<Rotation, SignError> {
    let mut bytes = Vec::new();
    let f = std::fs::File::open(path).map_err(|_| SignError("io"))?;
    // SECURITY: the cap applies to bytes read, not a prior size check (CWE-400, CWE-367).
    f.take(MAX_ROTATION_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| SignError("io"))?;
    if bytes.len() as u64 > MAX_ROTATION_FILE {
        return Err(SignError("bad_rotation"));
    }
    serde_json::from_slice(&bytes).map_err(|_| SignError("bad_rotation"))
}

/// Checks a statement's form and both signatures. Returns (old key, new key). Does not look at trust.
pub fn check_rotation(r: &Rotation, now_ms: u64) -> Result<([u8; 32], [u8; 32]), SignError> {
    if r.format != ROTATION_FORMAT {
        return Err(SignError("bad_rotation"));
    }
    let old = sign::unhex::<32>(&r.old_public_key).ok_or(SignError("bad_rotation"))?;
    let new = sign::unhex::<32>(&r.new_public_key).ok_or(SignError("bad_rotation"))?;
    let so = sign::unhex::<64>(&r.old_signature).ok_or(SignError("bad_rotation"))?;
    let sn = sign::unhex::<64>(&r.new_signature).ok_or(SignError("bad_rotation"))?;
    if old == new {
        return Err(SignError("bad_rotation"));
    }
    if r.rotated_at_ms > now_ms.saturating_add(SKEW_MS) {
        return Err(SignError("future_time"));
    }
    let m = message(&old, &new, r.rotated_at_ms);
    // SECURITY: both keys must have signed the same statement (CWE-347).
    UnparsedPublicKey::new(&ED25519, old)
        .verify(&m, &so)
        .map_err(|_| SignError("bad_rotation_signature"))?;
    UnparsedPublicKey::new(&ED25519, new)
        .verify(&m, &sn)
        .map_err(|_| SignError("bad_rotation_signature"))?;
    Ok((old, new))
}

/// Trusted, revoked and retired keys for one verification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustSet {
    pub trusted: Vec<[u8; 32]>,
    pub revoked: Vec<[u8; 32]>,
    /// Retired keys and the time after which their signatures are refused.
    pub retired: Vec<([u8; 32], u64)>,
}

impl TrustSet {
    /// A set from operator lists (no rotations yet).
    pub fn new(trusted: Vec<[u8; 32]>, revoked: Vec<[u8; 32]>) -> TrustSet {
        TrustSet {
            trusted,
            revoked,
            retired: Vec::new(),
        }
    }

    /// Applies rotation statements, in any order (chains resolve). Each must be well formed, signed by both keys,
    /// name a currently trusted old key, and involve no revoked key.
    ///
    /// Errors: `bad_rotation` / `bad_rotation_signature` / `future_time` for a bad statement, `revoked_key` when a
    /// statement involves a revoked key, `untrusted_rotation` when a statement's old key never becomes trusted, or
    /// more than MAX_ROTATIONS statements. Fail closed: on any error the set is unchanged.
    pub fn apply(&mut self, rotations: &[Rotation], now_ms: u64) -> Result<(), SignError> {
        if rotations.len() > MAX_ROTATIONS {
            return Err(SignError("bad_rotation"));
        }
        let mut checked = Vec::with_capacity(rotations.len());
        for r in rotations {
            let (o, n) = check_rotation(r, now_ms)?;
            // SECURITY: revocation wins over rotation: a revoked key can neither hand over nor be handed trust.
            if self.revoked.contains(&o) || self.revoked.contains(&n) {
                return Err(SignError("revoked_key"));
            }
            checked.push((o, n, r.rotated_at_ms));
        }
        let mut next = self.clone();
        let mut pending = checked;
        loop {
            let before = pending.len();
            pending.retain(|(o, n, at)| {
                if !next.trusted.contains(o) {
                    return true;
                }
                if !next.trusted.contains(n) {
                    next.trusted.push(*n);
                }
                next.retired.push((*o, *at));
                false
            });
            if pending.is_empty() {
                break;
            }
            if pending.len() == before {
                // SECURITY: a statement from a key the operator never trusted changes nothing and is refused.
                return Err(SignError("untrusted_rotation"));
            }
        }
        *self = next;
        Ok(())
    }

    /// Earliest retirement time of `key`, if retired.
    pub fn retired_at(&self, key: &[u8; 32]) -> Option<u64> {
        self.retired.iter().filter(|(k, _)| k == key).map(|(_, t)| *t).min()
    }
}

/// Verifies a partition signature against a trust set: revoked keys refused, retired keys refused for signatures
/// dated after their retirement, then the normal check (`sign::verify_signature_with_revoked`).
pub fn verify_with_trust(part: &Path, sig: &Signature, set: &TrustSet, now_ms: u64) -> Result<Verified, SignError> {
    if let Some(k) = sign::unhex::<32>(&sig.public_key) {
        if let Some(at) = set.retired_at(&k) {
            // SECURITY: a retired key's later signatures are refused (NIST SP 800-57 §5.3 cryptoperiod end).
            if sig.signed_at_ms > at && !set.revoked.contains(&k) {
                return Err(SignError("retired_key"));
            }
        }
    }
    sign::verify_signature_with_revoked(part, sig, &set.trusted, &set.revoked, now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::partition::{PartitionWriter, SegmentKind};
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-rot-{tag}-{}-{}", std::process::id(), sign::now_ms()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn part(d: &Path) -> PathBuf {
        let p = d.join("p.nxdbp");
        let body: &[u8] = b"hello rotation";
        let mut w = PartitionWriter::create(&p, 64 * 1024, 64 * 1024).unwrap();
        w.add_segment(
            "blob/a",
            SegmentKind::Extent,
            BTreeMap::new(),
            &mut &body[..],
            body.len() as u64,
        )
        .unwrap();
        w.finish().unwrap();
        p
    }

    fn key_hex(dir: &Path) -> [u8; 32] {
        let (k, _) = sign::load_or_create_key(dir).unwrap();
        pk(&k)
    }

    #[test]
    fn rotation_moves_trust_and_retires_the_old_key() {
        let d = tmpdir("basic");
        let kd = d.join("keys");
        let p = part(&d);
        let old = key_hex(&kd);
        let s_old = sign::sign_partition(
            &p,
            &sign::load_or_create_key(&kd).unwrap().0,
            "a",
            1_000,
            &d.join("1.sig"),
        )
        .unwrap();
        let r = rotate(&kd, &d.join("rot.json"), 2_000).unwrap();
        let new = key_hex(&kd);
        assert_ne!(old, new);
        assert_eq!(r.new_public_key, partition::hex(&new));
        // The key folder holds only the new key (old destroyed, no temp left behind).
        let names: Vec<_> = std::fs::read_dir(&kd)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from(sign::KEY_FILE)]);

        let s_new = sign::sign_partition(
            &p,
            &sign::load_or_create_key(&kd).unwrap().0,
            "b",
            3_000,
            &d.join("2.sig"),
        )
        .unwrap();
        let mut set = TrustSet::new(vec![old], vec![]);
        // Before the statement: the new key is unknown.
        assert_eq!(
            verify_with_trust(&p, &s_new, &set, 10_000).unwrap_err().0,
            "untrusted_key"
        );
        set.apply(&[read_rotation(&d.join("rot.json")).unwrap()], 10_000)
            .unwrap();
        verify_with_trust(&p, &s_new, &set, 10_000).unwrap();
        // The old key's signature from before the rotation still verifies...
        verify_with_trust(&p, &s_old, &set, 10_000).unwrap();
        // ...but an old-key signature dated after it is refused.
        let mut late = s_old.clone();
        late.signed_at_ms = 2_001;
        assert_eq!(verify_with_trust(&p, &late, &set, 10_000).unwrap_err().0, "retired_key");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn chains_apply_in_any_order_and_forgeries_are_refused() {
        let d = tmpdir("chain");
        let kd = d.join("keys");
        let a = key_hex(&kd);
        let r1 = rotate(&kd, &d.join("r1.json"), 100).unwrap();
        let r2 = rotate(&kd, &d.join("r2.json"), 200).unwrap();
        let c = key_hex(&kd);
        let mut set = TrustSet::new(vec![a], vec![]);
        set.apply(&[r2.clone(), r1.clone()], 1_000).unwrap();
        assert!(set.trusted.contains(&c));
        assert_eq!(set.retired.len(), 2);

        // Statement from a key nobody trusts: refused, set unchanged.
        let mut only_c = TrustSet::new(vec![[7u8; 32]], vec![]);
        let before = only_c.clone();
        assert_eq!(
            only_c.apply(std::slice::from_ref(&r1), 1_000).unwrap_err().0,
            "untrusted_rotation"
        );
        assert_eq!(only_c, before);
        // A swapped successor key breaks both signatures.
        let mut forged = r1.clone();
        forged.new_public_key = partition::hex(&[9u8; 32]);
        assert_eq!(check_rotation(&forged, 1_000).unwrap_err().0, "bad_rotation_signature");
        // A revoked old key cannot hand over trust.
        let mut rev = TrustSet::new(vec![a], vec![a]);
        assert_eq!(
            rev.apply(std::slice::from_ref(&r1), 1_000).unwrap_err().0,
            "revoked_key"
        );
        // Future-dated statement refused (signed for a time far after `now`).
        let r3 = rotate(&kd, &d.join("r3.json"), u64::MAX / 2).unwrap();
        assert_eq!(check_rotation(&r3, 1_000).unwrap_err().0, "future_time");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rotate_refuses_without_a_key_and_never_overwrites_the_statement() {
        let d = tmpdir("refuse");
        let kd = d.join("keys");
        std::fs::create_dir_all(&kd).unwrap();
        assert_eq!(rotate(&kd, &d.join("r.json"), 1).unwrap_err().0, "no_key");
        let k = key_hex(&kd);
        std::fs::write(d.join("r.json"), b"keep").unwrap();
        assert_eq!(rotate(&kd, &d.join("r.json"), 1).unwrap_err().0, "exists");
        // The key was not changed by the refused rotation, and no temp key was left.
        assert_eq!(key_hex(&kd), k);
        assert_eq!(std::fs::read_dir(&kd).unwrap().count(), 1);
        assert_eq!(std::fs::read(d.join("r.json")).unwrap(), b"keep");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
