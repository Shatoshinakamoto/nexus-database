// =============================================================================
// File: crates/nxdb/src/safeguard_signing.rs
// Purpose: Audit 2026-12-19 item 16 (signed safeguard evaluation reports). `nxdb safeguards card | data` reports
//          (safeguards.rs, NXDB-9f) become portable evidence: the report's exact JSON text, the SHA-256 and size of
//          every input it was computed from (model card, chat template, dataset rows), the tool version, a time and
//          a label are signed with the machine's Ed25519 signing key (the same key and trust / revocation / rotation
//          files as partition signatures, sign.rs). Anyone holding the publisher's public key can check that the
//          report was not edited and, given the inputs, that it describes exactly those bytes.
// Inputs:  a report JSON text and input digests (from the CLI); signed report files (UNTRUSTED when verifying);
//          input files to re-hash (UNTRUSTED).
// Outputs: `SignedReport` JSON files (`nxdb-safeguard-report-v1`); `VerifiedReport`.
// Security controls:
//   - CWE-345 / CWE-347 / NIST SI-7, AU-10: Ed25519 (ring) over a domain-separated message that length-prefixes
//     every field, so no two different envelopes give the same message. The report is signed as its exact bytes
//     (a string field), never re-serialised, so no float or key-order drift can break or fake a check.
//   - Deny by default: verification needs a trusted key list; revoked keys are refused before trust; signing times
//     more than 5 minutes in the future are refused (sign.rs rules).
//   - CWE-400 / CWE-20: signed report files at most 4 MiB, report text at most 2 MiB, at most 8 inputs with roles
//     `[a-z_]{1,32}`; input files are hashed in 64 KiB blocks (any size, constant memory).
//   - Errors are short fixed codes (CWE-209); a report never contains dataset text (safeguards.rs).
// Dependencies: ring (Ed25519, SHA-256 via sha2 crate), serde / serde_json, sha2; crate::sign.
// =============================================================================

use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;

use crate::partition::hex;
use crate::sign::{self, SignError};

/// Envelope format label.
pub const FORMAT: &str = "nxdb-safeguard-report-v1";
/// Domain-separation prefix of the signed message.
const DOMAIN: &[u8] = b"nxdb-safeguard-report-v1\0";
/// Largest signed report file read.
pub const MAX_FILE: u64 = 4 << 20;
/// Largest report text signed.
pub const MAX_REPORT: usize = 2 << 20;
/// Most inputs one report names.
pub const MAX_INPUTS: usize = 8;
/// Clock-skew allowance for signing times in the future (as sign.rs).
const SKEW_MS: u64 = 5 * 60 * 1000;

/// One input a report was computed from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputDigest {
    /// `card`, `template`, `rows`, ... (`[a-z_]{1,32}`).
    pub role: String,
    /// SHA-256 of the input's bytes (64 lowercase hex).
    pub sha256: String,
    /// Input size in bytes.
    pub bytes: u64,
}

/// A signed safeguard report (the JSON file).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReport {
    pub format: String,
    /// `card` or `data`.
    pub kind: String,
    pub inputs: Vec<InputDigest>,
    /// The report exactly as printed by `nxdb safeguards`, as JSON text (signed byte for byte).
    pub report_json: String,
    /// Tool that computed it, e.g. `nxdb 0.1.0`.
    pub tool: String,
    pub signed_at_ms: u64,
    pub label: String,
    /// Ed25519 public key (64 lowercase hex).
    pub public_key: String,
    /// Ed25519 signature (128 lowercase hex).
    pub signature: String,
}

/// What a successful verification proves.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerifiedReport {
    pub publisher: String,
    pub kind: String,
    pub label: String,
    pub signed_at_ms: u64,
    pub tool: String,
    /// Roles whose files were re-hashed and matched.
    pub inputs_checked: Vec<String>,
    /// The report, parsed after the signature check.
    pub report: serde_json::Value,
}

fn valid_role(r: &str) -> bool {
    (1..=32).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

fn valid_kind(k: &str) -> bool {
    k == "card" || k == "data"
}

fn valid_tool(t: &str) -> bool {
    (1..=64).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

fn push_field(m: &mut Vec<u8>, b: &[u8]) {
    // Every field is length-prefixed (u32 LE), so field boundaries are unambiguous.
    m.extend_from_slice(&(b.len() as u32).to_le_bytes());
    m.extend_from_slice(b);
}

/// The exact bytes that are signed.
fn message(r: &SignedReport) -> Vec<u8> {
    let mut m = DOMAIN.to_vec();
    push_field(&mut m, r.kind.as_bytes());
    m.extend_from_slice(&(r.inputs.len() as u32).to_le_bytes());
    for i in &r.inputs {
        push_field(&mut m, i.role.as_bytes());
        push_field(&mut m, i.sha256.as_bytes());
        m.extend_from_slice(&i.bytes.to_le_bytes());
    }
    // The report text is bound through its SHA-256 (fixed-size field).
    m.extend_from_slice(&Sha256::digest(r.report_json.as_bytes()));
    push_field(&mut m, r.tool.as_bytes());
    m.extend_from_slice(&r.signed_at_ms.to_le_bytes());
    push_field(&mut m, r.label.as_bytes());
    m
}

/// Checks every field's shape (no crypto). Used before signing and before verifying.
fn check_shape(r: &SignedReport) -> Result<(), SignError> {
    let ok = r.format == FORMAT
        && valid_kind(&r.kind)
        && !r.inputs.is_empty()
        && r.inputs.len() <= MAX_INPUTS
        && r.inputs
            .iter()
            .all(|i| valid_role(&i.role) && sign::unhex::<32>(&i.sha256).is_some())
        && r.report_json.len() <= MAX_REPORT
        && valid_tool(&r.tool)
        && sign::valid_label(&r.label);
    if !ok {
        return Err(SignError("bad_signature_file"));
    }
    // Roles are unique, so "the card" means one file.
    let mut roles: Vec<&str> = r.inputs.iter().map(|i| i.role.as_str()).collect();
    roles.sort_unstable();
    roles.dedup();
    if roles.len() != r.inputs.len() {
        return Err(SignError("bad_signature_file"));
    }
    Ok(())
}

/// SHA-256 (hex) and size of a file, read in 64 KiB blocks.
pub fn file_digest(path: &Path) -> Result<(String, u64), SignError> {
    let mut f = std::fs::File::open(path).map_err(|_| SignError("io"))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 << 10];
    let mut n = 0u64;
    loop {
        let k = f.read(&mut buf).map_err(|_| SignError("io"))?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    Ok((hex(&h.finalize()), n))
}

/// Digest of bytes already in memory (the CLI hashes the very bytes it analysed).
pub fn bytes_digest(role: &str, b: &[u8]) -> InputDigest {
    InputDigest {
        role: role.to_string(),
        sha256: hex(&Sha256::digest(b)),
        bytes: b.len() as u64,
    }
}

/// Signs a report. `report_json` must be the exact text that was printed / will be shipped.
///
/// Errors: `bad_label`, `bad_signature_file` (bad kind, roles, sizes, tool string), `io` (report not JSON).
pub fn sign_report(
    kind: &str,
    inputs: Vec<InputDigest>,
    report_json: String,
    key: &Ed25519KeyPair,
    label: &str,
    signed_at_ms: u64,
) -> Result<SignedReport, SignError> {
    if !sign::valid_label(label) {
        return Err(SignError("bad_label"));
    }
    // Only real JSON is signed, so a verifier can always parse what it checked.
    serde_json::from_str::<serde_json::Value>(&report_json).map_err(|_| SignError("io"))?;
    let mut r = SignedReport {
        format: FORMAT.to_string(),
        kind: kind.to_string(),
        inputs,
        report_json,
        tool: format!("nxdb {}", env!("CARGO_PKG_VERSION")),
        signed_at_ms,
        label: label.to_string(),
        public_key: sign::public_key_hex(key),
        signature: String::new(),
    };
    check_shape(&r)?;
    r.signature = hex(key.sign(&message(&r)).as_ref());
    Ok(r)
}

/// Reads a signed report file (capped, strict JSON).
pub fn read_signed_report(path: &Path) -> Result<SignedReport, SignError> {
    let mut b = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE + 1).read_to_end(&mut b))
        .map_err(|_| SignError("io"))?;
    if b.len() as u64 > MAX_FILE {
        return Err(SignError("bad_signature_file"));
    }
    serde_json::from_slice(&b).map_err(|_| SignError("bad_signature_file"))
}

/// Verifies a signed report: shape, revocation (before trust), trust, time, Ed25519 signature; then, for every
/// `(role, path)` in `inputs`, that the file's SHA-256 and size equal the signed digest.
///
/// Errors: `bad_signature_file`, `revoked_key`, `untrusted_key`, `future_time`, `bad_signature`, `unknown_input`
/// (a role the report does not name), `input_mismatch`, `io`.
pub fn verify_report(
    r: &SignedReport,
    trusted: &[[u8; 32]],
    revoked: &[[u8; 32]],
    inputs: &[(String, std::path::PathBuf)],
    now_ms: u64,
) -> Result<VerifiedReport, SignError> {
    check_shape(r)?;
    let pk = sign::unhex::<32>(&r.public_key).ok_or(SignError("bad_signature_file"))?;
    let sg = sign::unhex::<64>(&r.signature).ok_or(SignError("bad_signature_file"))?;
    // SECURITY: revocation wins over trust; deny by default (NIST SP 800-57 §8.3.5, IA-9).
    if revoked.contains(&pk) {
        return Err(SignError("revoked_key"));
    }
    if !trusted.contains(&pk) {
        return Err(SignError("untrusted_key"));
    }
    if r.signed_at_ms > now_ms.saturating_add(SKEW_MS) {
        return Err(SignError("future_time"));
    }
    UnparsedPublicKey::new(&ED25519, pk)
        .verify(&message(r), &sg)
        .map_err(|_| SignError("bad_signature"))?;
    let mut checked = Vec::new();
    for (role, path) in inputs {
        let want = r
            .inputs
            .iter()
            .find(|i| &i.role == role)
            .ok_or(SignError("unknown_input"))?;
        let (sha, n) = file_digest(path)?;
        if sha != want.sha256 || n != want.bytes {
            return Err(SignError("input_mismatch"));
        }
        checked.push(role.clone());
    }
    // Parsed only after the signature check: the text is the publisher's, byte for byte.
    let report = serde_json::from_str(&r.report_json).map_err(|_| SignError("bad_signature_file"))?;
    Ok(VerifiedReport {
        publisher: r.public_key.clone(),
        kind: r.kind.clone(),
        label: r.label.clone(),
        signed_at_ms: r.signed_at_ms,
        tool: r.tool.clone(),
        inputs_checked: checked,
        report,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    fn key() -> Ed25519KeyPair {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
    }

    #[test]
    fn signed_card_report_verifies_and_every_change_is_refused() {
        let d = std::env::temp_dir().join(format!("nxdb-sgsign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let card = b"---\nlicense: apache-2.0\n---\nA model card.\n";
        std::fs::write(d.join("README.md"), card).unwrap();
        let rep = crate::safeguards::card_report(std::str::from_utf8(card).unwrap(), None, None).unwrap();
        let text = serde_json::to_string_pretty(&rep).unwrap();
        let k = key();
        let pk: [u8; 32] = sign::unhex(&sign::public_key_hex(&k)).unwrap();
        let s = sign_report(
            "card",
            vec![bytes_digest("card", card)],
            text.clone(),
            &k,
            "eval-bot",
            1_000,
        )
        .unwrap();
        let ins = vec![("card".to_string(), d.join("README.md"))];
        let v = verify_report(&s, &[pk], &[], &ins, 2_000).unwrap();
        assert_eq!(v.inputs_checked, vec!["card"]);
        assert_eq!(v.report, serde_json::from_str::<serde_json::Value>(&text).unwrap());
        // Round trip through a file.
        let f = d.join("r.json");
        std::fs::write(&f, serde_json::to_vec_pretty(&s).unwrap()).unwrap();
        assert_eq!(read_signed_report(&f).unwrap(), s);
        // Deny by default, revocation first, future time.
        assert_eq!(verify_report(&s, &[], &[], &[], 2_000).unwrap_err().0, "untrusted_key");
        assert_eq!(
            verify_report(&s, &[pk], &[pk], &[], 2_000).unwrap_err().0,
            "revoked_key"
        );
        assert!(verify_report(&s, &[pk], &[], &[], 0).is_ok(), "within skew");
        let mut fut = s.clone();
        fut.signed_at_ms = 10 * SKEW_MS;
        assert_eq!(verify_report(&fut, &[pk], &[], &[], 0).unwrap_err().0, "future_time");
        // Any edit of a signed field breaks the signature.
        type Edit = Box<dyn Fn(&mut SignedReport)>;
        let edits: Vec<Edit> = vec![
            Box::new(|r| r.report_json = r.report_json.replacen("apache", "apachf", 1)),
            Box::new(|r| r.report_json.push(' ')),
            Box::new(|r| r.label = "other".into()),
            Box::new(|r| r.tool = "nxdb 9.9.9".into()),
            Box::new(|r| r.signed_at_ms += 1),
            Box::new(|r| r.inputs[0].bytes += 1),
            Box::new(|r| r.inputs[0].sha256 = "0".repeat(64)),
            Box::new(|r| r.kind = "data".into()),
        ];
        for e in edits {
            let mut t = s.clone();
            e(&mut t);
            assert_eq!(
                verify_report(&t, &[pk], &[], &[], 2_000).unwrap_err().0,
                "bad_signature"
            );
        }
        // Inputs: a changed file, a role the report does not name.
        std::fs::write(d.join("README.md"), b"changed").unwrap();
        assert_eq!(
            verify_report(&s, &[pk], &[], &ins, 2_000).unwrap_err().0,
            "input_mismatch"
        );
        let other = vec![("rows".to_string(), d.join("README.md"))];
        assert_eq!(
            verify_report(&s, &[pk], &[], &other, 2_000).unwrap_err().0,
            "unknown_input"
        );
        // Shape: duplicate roles, bad kind, non-JSON report, oversized file.
        let dup = vec![bytes_digest("card", card), bytes_digest("card", card)];
        assert!(sign_report("card", dup, text.clone(), &k, "x", 1).is_err());
        assert!(sign_report("other", vec![bytes_digest("card", card)], text.clone(), &k, "x", 1).is_err());
        assert!(sign_report("card", vec![bytes_digest("card", card)], "not json".into(), &k, "x", 1).is_err());
        std::fs::write(&f, vec![b' '; MAX_FILE as usize + 1]).unwrap();
        assert_eq!(read_signed_report(&f).unwrap_err().0, "bad_signature_file");
        let _ = std::fs::remove_dir_all(&d);
    }
}
