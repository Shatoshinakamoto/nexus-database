// =============================================================================
// File: crates/nxdb/src/body_pack.rs
// Purpose: NXDB-58.14 (EMB-14 carried into NXDB, plan section 2.16): signed **embodied packs** read and written by
//          an NXDB body. One machine has learned how an app's screens connect (atlas) and which routes work
//          (skills); it exports that as one signed file, and a machine that trusts the publisher's key imports it
//          and can plan routes and replay skills in that app without exploring it first.
//          The file format is nexus-embodb's own (`nexus-embodb-pack-v1` / `-v2` content, envelope v1 Ed25519 or
//          envelope v2 hybrid Ed25519 + ML-DSA-65, NTI-106), byte for byte: packs written here import into
//          nexus-embodb and into the P2P-AI Go reader (`embodiedpack`), and theirs import here. The plan row's
//          first idea, a pack as a signed partition subset whose Merkle root is the partition root, was not built:
//          it would be a second format that no peer, gateway commons or Go reader reads (decision 2026-12-19, see
//          docs/research/nxdb58-packs.md).
//          Import writes into the body: atlas states and edges as peer data (journal records `atlas_peer`, counts
//          capped), skills as peer skills (`skill_add` with `peer`). v2 segments (recipes, sounds, vocal) are
//          checked in full (values guard, signed consents) and counted, as nexus-embodb does; they are served by
//          the gateway commons, not stored in the body.
// Inputs:  a pack file from a peer (UNTRUSTED until verified; its contents stay untrusted data after that), the
//          publisher keys the person trusts, this machine's signing keys (a folder the person chooses, never
//          inside the body).
// Outputs: peer rows in the body's atlas and skills; signed pack files (0600, never overwritten).
// Security controls:
//   - Authenticity and integrity (NIST SI-7, SC-13, CWE-345, CWE-347): envelope v1 = Ed25519 (ring, RFC 8032) over
//     the exact head bytes; envelope v2 = Ed25519 AND ML-DSA-65 (aws-lc-rs, FIPS 204) both over the domain-
//     separated message that names both public keys (no key substitution, no cross-format replay), both must
//     verify; a partial pq field set is malformed, never read as v1 (no silent downgrade); `NEXUS_REQUIRE_PQ`
//     refuses v1 (any unknown value counts as on: fail closed, CWE-636). Then SHA-256 per segment and the RFC 6962
//     Merkle root over the segments, checked for EVERY segment present before any is used.
//   - Deny by default (NIST AC-3): only publisher keys the person lists, or this machine's own key.
//   - Peer evidence is bounded: edge counts capped at 3 (`body_atlas::PEER_COUNT_CAP`), local counts win, imported
//     skills start at zero runs; nothing imported is ever re-exported under this machine's key (EMB-15).
//   - CWE-400: file, head, segment, state, edge, skill and item caps checked before parsing further; strict JSON
//     (`deny_unknown_fields`); a head time in the future is refused.
//   - Privacy (CWE-200, CWE-359): the atlas holds no screen text; labels are exported only on request; v2 recipes
//     pass a values guard; voice-derived sounds and gestures need the speaker's signed consent with `share`.
//   - Keys (NIST SC-12, CWE-732, CWE-59, CWE-367): PKCS#8 files created owner-only before any key byte is written,
//     never overwritten, links refused, a key readable or replaceable by others refused, the key folder refused
//     inside the body (a copied body never carries its signing key). Keys never print (CWE-532).
//   - Errors are fixed codes (CWE-209). Export and import are person actions (CLI), not agent tools (OWASP LLM06).
// Dependencies: ring (Ed25519, already pinned), aws-lc-rs =1.20.0 (ML-DSA-65, same pin as nexus-engine), sha2,
//          serde_json. Algorithms and limits follow nexus-embodb `pack.rs` / `pack_v2.rs` and nexus-pq-sign
//          `hybrid.rs`, re-implemented here (nexus-database does not depend on nexus-engine).
// =============================================================================

use std::collections::BTreeMap;
use std::path::Path;

use aws_lc_rs::signature::{
    KeyPair as _, PqdsaKeyPair, UnparsedPublicKey as PqPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::body::Body;
use crate::body_atlas::{printable, PeerImport, PeerSegment};
use crate::body_voice::Consent;
use crate::named_json;

/// Content format label of version 1 (segments `atlas`, `skills`).
pub const FORMAT_V1: &str = "nexus-embodb-pack-v1";
/// Content format label of version 2 (adds `app_fps` and the `recipes`, `sounds`, `vocal` segments).
pub const FORMAT_V2: &str = "nexus-embodb-pack-v2";
/// Merkle scheme label written into the head.
pub const MERKLE_SCHEME: &str = "sha256-rfc6962-v1";
/// Largest pack file.
pub const MAX_PACK_BYTES: u64 = 64 * 1024 * 1024;
/// Largest head text.
pub const MAX_HEAD_BYTES: usize = 1024 * 1024;
/// Most skills in one pack.
pub const MAX_PACK_SKILLS: usize = 5_000;
/// Most recipes / sound events / vocal gestures in one v2 segment.
pub const MAX_ITEMS: usize = 2_000;
/// Most steps in one recipe.
pub const MAX_RECIPE_STEPS: usize = 200;
/// Most band-mask frames in one sound event (nexus-embodb `episodes::MAX_REF_FRAMES`).
pub const MAX_MASK_FRAMES: usize = 160;
/// Ed25519 key file name (the same name nexus-embodb uses, so a person can keep one publisher identity).
pub const KEY_FILE: &str = "embodb-signing.key";
/// ML-DSA-65 key file name, beside [`KEY_FILE`].
pub const PQ_KEY_FILE: &str = "embodb-signing-mldsa65.pk8";
/// Hybrid signature domain label of embodied packs.
pub const SIG_DOMAIN: &str = "nexus-embodb-pack";
/// Algorithm label of the post-quantum signature.
pub const PQ_ALG: &str = "ml-dsa-65";
/// First line of every hybrid-signed message (nexus-pq-sign `MESSAGE_PREFIX`).
pub const HYBRID_PREFIX: &[u8] = b"NEXUS-HYBRID-SIG-V2\n";
/// Environment switch that refuses Ed25519-only (envelope v1) packs.
pub const REQUIRE_PQ_ENV: &str = "NEXUS_REQUIRE_PQ";
/// Segment names a v1 pack may carry, in Merkle order.
pub const SEGMENTS_V1: &[&str] = &["atlas", "skills"];
/// Segment names a v2 pack may carry, in Merkle (name) order.
pub const SEGMENTS_V2: &[&str] = &["atlas", "recipes", "skills", "sounds", "vocal"];
/// ML-DSA-65 public key and signature sizes in bytes (FIPS 204 table 2).
const PQ_PUBLIC_BYTES: usize = 1952;
const PQ_SIGNATURE_BYTES: usize = 3309;
/// Allowed clock skew for the "not in the future" check.
const SKEW_MS: i64 = 5 * 60 * 1000;

fn err(code: &str) -> String {
    code.to_string()
}

/// The file as written (nexus-embodb `Pack`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Pack {
    /// The signed head as JSON text.
    pub head: String,
    /// Ed25519 public key, 64 hex characters.
    pub public_key: String,
    /// Ed25519 signature: over `head` (envelope v1) or over the hybrid message (v2), 128 hex characters.
    pub signature: String,
    /// Segment name to JSON text. May hold a subset of the head's segments.
    pub segments: BTreeMap<String, String>,
    /// Envelope v2 only: `ml-dsa-65`. The three pq fields are present together or not at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_alg: Option<String>,
    /// Envelope v2 only: ML-DSA-65 public key, 3,904 lowercase hex characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
    /// Envelope v2 only: ML-DSA-65 signature, 6,618 lowercase hex characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

/// The signed head (nexus-embodb `Head`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Head {
    pub format: String,
    pub created_at: i64,
    /// Apps the pack covers; every state must belong to one of them.
    pub apps: Vec<String>,
    pub segments: Vec<SegmentRef>,
    pub merkle_scheme: String,
    pub merkle_root: String,
    /// v2 only: signed app version fingerprints (at most one per app in `apps`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_fps: Vec<AppFp>,
}

/// One segment entry in the head.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SegmentRef {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

/// One signed app version fingerprint (ENW-11).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppFp {
    pub app: String,
    pub version_label: String,
    /// `sha256-main-binary` or `package-id`.
    pub kind: String,
    pub value: String,
}

/// The skills segment: skill exports with their digests (`Skills::export` form).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct SkillsSegment {
    pub skills: Vec<Value>,
}

/// A recipe step (EMB-45).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RecipeStep {
    pub text: String,
    #[serde(default)]
    pub needs: Vec<String>,
    #[serde(default)]
    pub checkpoint: bool,
}

/// An errand recipe (EMB-45): step lists, never values.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub name: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    pub doc_kinds: Vec<String>,
    pub steps: Vec<RecipeStep>,
    pub contributors: u32,
}

/// The `recipes` segment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct RecipesSegment {
    pub recipes: Vec<Recipe>,
}

/// A speaker's consent as signed (`body_voice::Consent`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SignedConsent {
    pub consent: Consent,
    pub signature: String,
}

/// A sound event (EMB-8 band masks).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SoundItem {
    pub label: String,
    pub masks: Vec<u32>,
    pub voice_derived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent: Option<SignedConsent>,
}

/// The `sounds` segment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct SoundsSegment {
    pub events: Vec<SoundItem>,
}

/// A vocal gesture program (wire form of nexus-embodb `GestureProgram`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VocalProgram {
    pub name: String,
    pub duration_ms: u32,
    pub sample_rate: u32,
    pub f0_start_hz: f64,
    pub f0_end_hz: f64,
    pub am_hz: f64,
    pub noise_mix: f64,
    pub gain: f64,
    pub notes: String,
}

/// A vocal gesture (EMB-28 program).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VocalItem {
    pub program: VocalProgram,
    pub voice_derived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent: Option<SignedConsent>,
}

/// The `vocal` segment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct VocalSegment {
    pub gestures: Vec<VocalItem>,
}

/// Counts of v2 items that passed their checks.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, Default)]
pub struct V2Counts {
    pub recipes: usize,
    pub sounds: usize,
    pub vocal: usize,
}

/// What an import changed (nexus-embodb `ImportReport`).
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct ImportReport {
    /// Publisher key (lowercase hex).
    pub publisher: String,
    /// `true` when the pack carried both signatures (envelope v2).
    pub post_quantum: bool,
    pub atlas: Option<PeerImport>,
    pub skills_added: Vec<String>,
    /// Skills not added, with the reason code (e.g. `skill_exists`).
    pub skills_skipped: Vec<(String, String)>,
    pub v2: V2Counts,
}

/// What a verifier accepts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Policy {
    /// Refuse envelope v1 (Ed25519-only) packs (`pq_required`).
    pub require_pq: bool,
}

impl Policy {
    /// The person's choice from `NEXUS_REQUIRE_PQ` (same rule as nexus-pq-sign).
    ///
    /// # Security
    /// Unset, empty, `0`, `false`, `no`, `off` mean off; any other value means on (fail closed, CWE-636).
    pub fn from_env() -> Self {
        let v = std::env::var(REQUIRE_PQ_ENV).unwrap_or_default();
        let off = matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "no" | "off"
        );
        Self { require_pq: !off }
    }
}

// ------------------------------------------------------------------------------------------------- helpers

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// Decodes hex of either case; `None` for odd length or a non-hex character.
fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let v = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    s.as_bytes().chunks(2).map(|p| Some(v(p[0])? << 4 | v(p[1])?)).collect()
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

fn digest_bytes(h: &str) -> Option<[u8; 32]> {
    unhex(h)?.try_into().ok()
}

/// RFC 6962 Merkle tree hash over `(name, sha256)` leaves in the given order: leaf = SHA-256(0x00 || name || 0x00
/// || digest), node = SHA-256(0x01 || left || right), split at the largest power of two below n; an empty list
/// hashes to SHA-256 of nothing (nexus-embodb `merkle_root`).
pub fn merkle_root(leaves: &[(String, [u8; 32])]) -> [u8; 32] {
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
    let hashed: Vec<[u8; 32]> = leaves
        .iter()
        .map(|(n, d)| {
            let mut h = Sha256::new();
            h.update([0u8]);
            h.update(n.as_bytes());
            h.update([0u8]);
            h.update(d);
            h.finalize().into()
        })
        .collect();
    tree(&hashed)
}

/// The exact bytes both envelope-v2 signatures cover (nexus-pq-sign `hybrid::message`).
pub fn hybrid_message(ed_public_hex: &str, pq_public_hex: &str, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(HYBRID_PREFIX.len() + 64 + pq_public_hex.len() + payload.len() + 48);
    m.extend_from_slice(HYBRID_PREFIX);
    m.extend_from_slice(SIG_DOMAIN.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(ed_public_hex.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(PQ_ALG.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(pq_public_hex.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(payload);
    m
}

// ---------------------------------------------------------------------------------------------------- keys

/// An ML-DSA-65 signing key (never printed: Debug shows the key id only).
pub struct PqKey {
    pair: PqdsaKeyPair,
}

impl std::fmt::Debug for PqKey {
    // SECURITY: the private key never prints (CWE-532).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqKey").field("key_id", &self.key_id()).finish()
    }
}

impl PqKey {
    /// A new key in memory (tests and throw-away signers).
    ///
    /// # Errors
    /// `bad_key` if the library cannot generate one.
    pub fn generate() -> Result<Self, String> {
        Ok(Self {
            pair: PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| err("bad_key"))?,
        })
    }

    /// Public key, lowercase hex (3,904 characters).
    pub fn public_key_hex(&self) -> String {
        hex(self.pair.public_key().as_ref())
    }

    /// First 16 hex characters of the SHA-256 of the raw public key.
    pub fn key_id(&self) -> String {
        sha256_hex(self.pair.public_key().as_ref())[..16].to_string()
    }

    fn sign_hex(&self, msg: &[u8]) -> Result<String, String> {
        let mut sig = vec![0u8; PQ_SIGNATURE_BYTES];
        let n = self.pair.sign(msg, &mut sig).map_err(|_| err("bad_key"))?;
        if n != PQ_SIGNATURE_BYTES {
            return Err(err("bad_key"));
        }
        Ok(hex(&sig))
    }
}

/// Refuses a key folder inside the body it would sign for: a copied body must never carry its signing key.
fn check_key_dir(dir: &Path, body_dir: &Path) -> Result<(), String> {
    let abs = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    // SECURITY: NIST SC-12 (key kept apart from the data it vouches for).
    if abs(dir).starts_with(abs(body_dir)) {
        return Err(err("key_in_body"));
    }
    Ok(())
}

/// Creates `dir` when missing (owner-only when created here), for a new key that must not land in `body_dir`.
fn make_key_dir(dir: &Path, body_dir: &Path) -> Result<(), String> {
    // SECURITY: one rule for every key folder of the crate: owner-only from the first moment (CWE-732).
    crate::sign::make_key_dir(dir).map_err(|_| err("io"))?;
    // SECURITY: `check_key_dir` compared the paths as written; a link or `..` could still lead into the body. Asked
    // only for a new key, so keys that already exist keep working (NIST SC-12, CWE-59).
    if crate::sign::really_inside(dir, body_dir) {
        return Err(err("key_in_body"));
    }
    Ok(())
}

/// Reads an existing key file: a regular file (links refused), at most `max` bytes, private to this account.
fn read_key_file(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let m = std::fs::symlink_metadata(path).map_err(|_| err("io"))?;
    // SECURITY: never follow a link; small regular file only (CWE-59, CWE-400).
    if !m.file_type().is_file() || m.len() > max {
        return Err(err("bad_key"));
    }
    // SECURITY: a key others can read or that another account owns is refused, never used (CWE-732, CWE-345).
    #[cfg(unix)]
    if !crate::sign::owner_only(&m) {
        return Err(err("key_not_private"));
    }
    #[cfg(windows)]
    {
        if !crate::winacl::owned_by_current_user(path).map_err(|_| err("io"))? {
            return Err(err("key_not_private"));
        }
        crate::winacl::restrict_to_owner(path).map_err(|_| err("io"))?;
    }
    std::fs::read(path).map_err(|_| err("io"))
}

/// Writes a new key file owner-only before any byte is written, never over an existing file.
fn write_key_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    // SECURITY: the owner's alone before a key byte is written (CWE-732, NIST SC-12).
    let mut f = crate::sign::create_private(path).map_err(err)?;
    if f.write_all(bytes).and_then(|()| f.sync_all()).is_err() {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(err("io"));
    }
    Ok(())
}

/// Loads this machine's Ed25519 pack key from `dir` ([`KEY_FILE`]), creating the folder and the key on first use.
/// `body_dir`: the body it signs for (a key folder inside it is refused).
///
/// # Errors
/// `key_in_body`, `io`, `bad_key`, `key_not_private`.
pub fn load_or_create_key(dir: &Path, body_dir: &Path) -> Result<Ed25519KeyPair, String> {
    check_key_dir(dir, body_dir)?;
    let path = dir.join(KEY_FILE);
    if std::fs::symlink_metadata(&path).is_ok() {
        let b = read_key_file(&path, 4096)?;
        return Ed25519KeyPair::from_pkcs8(&b).map_err(|_| err("bad_key"));
    }
    make_key_dir(dir, body_dir)?;
    // SECURITY: OS CSPRNG (CWE-338).
    let pk8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| err("bad_key"))?;
    write_key_file(&path, pk8.as_ref())?;
    Ed25519KeyPair::from_pkcs8(pk8.as_ref()).map_err(|_| err("bad_key"))
}

/// Loads this machine's ML-DSA-65 pack key from `dir` ([`PQ_KEY_FILE`]), creating it on first use.
///
/// # Errors
/// `key_in_body`, `io`, `bad_key`, `key_not_private`.
pub fn load_or_create_pq_key(dir: &Path, body_dir: &Path) -> Result<PqKey, String> {
    check_key_dir(dir, body_dir)?;
    let path = dir.join(PQ_KEY_FILE);
    if std::fs::symlink_metadata(&path).is_ok() {
        let b = read_key_file(&path, 16 * 1024)?;
        let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &b).map_err(|_| err("bad_key"))?;
        return Ok(PqKey { pair });
    }
    make_key_dir(dir, body_dir)?;
    let k = PqKey::generate()?;
    let pk8 = k.pair.to_pkcs8v1().map_err(|_| err("bad_key"))?;
    write_key_file(&path, pk8.as_ref())?;
    // Re-read what was written, so the returned key is the stored one.
    let b = read_key_file(&path, 16 * 1024)?;
    let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &b).map_err(|_| err("bad_key"))?;
    Ok(PqKey { pair })
}

/// Hex public key of an Ed25519 key pair (what trust lists name).
pub fn public_key_hex(key: &Ed25519KeyPair) -> String {
    hex(key.public_key().as_ref())
}

// ---------------------------------------------------------------------------------------------- signatures

/// Signs `head_text` and assembles the pack: envelope v2 (hybrid) when `pq` is given, v1 (Ed25519 over the head)
/// otherwise.
fn sign_pack(
    head_text: String,
    segments: BTreeMap<String, String>,
    key: &Ed25519KeyPair,
    pq: Option<&PqKey>,
) -> Result<Pack, String> {
    let ed_pk = public_key_hex(key);
    let Some(pq) = pq else {
        let signature = hex(key.sign(head_text.as_bytes()).as_ref());
        return Ok(Pack {
            head: head_text,
            public_key: ed_pk,
            signature,
            segments,
            pq_alg: None,
            pq_public_key: None,
            pq_signature: None,
        });
    };
    let pq_pk = pq.public_key_hex();
    let msg = hybrid_message(&ed_pk, &pq_pk, head_text.as_bytes());
    // SECURITY: both signatures over the same bytes, which name both keys (key binding, CWE-347).
    let signature = hex(key.sign(&msg).as_ref());
    let pq_signature = pq.sign_hex(&msg)?;
    Ok(Pack {
        head: head_text,
        public_key: ed_pk,
        signature,
        segments,
        pq_alg: Some(PQ_ALG.into()),
        pq_public_key: Some(pq_pk),
        pq_signature: Some(pq_signature),
    })
}

/// Verifies the envelope's signatures over the head; returns the publisher key (lowercase hex) and whether the
/// envelope was v2 (both signatures).
///
/// # Security
/// Shape checks before decoding (CWE-20, CWE-400); v2 needs both signatures (hybrid AND); a partial pq set is
/// malformed, never v1; the downgrade switch is checked before any signature work (fail closed).
///
/// # Errors
/// `bad_pack` (malformed or a signature that does not verify), `pq_required`.
pub fn verify_signatures(p: &Pack, policy: Policy) -> Result<(String, bool), String> {
    const BAD: &str = "bad_pack";
    if p.public_key.len() != 64 || p.signature.len() != 128 {
        return Err(err(BAD));
    }
    let ed_pk = unhex(&p.public_key).ok_or_else(|| err(BAD))?;
    let ed_sig = unhex(&p.signature).ok_or_else(|| err(BAD))?;
    let ed = UnparsedPublicKey::new(&ED25519, &ed_pk);
    match (
        p.pq_alg.as_deref(),
        p.pq_public_key.as_deref(),
        p.pq_signature.as_deref(),
    ) {
        (None, None, None) => {
            if policy.require_pq {
                return Err(err("pq_required"));
            }
            ed.verify(p.head.as_bytes(), &ed_sig).map_err(|_| err(BAD))?;
            Ok((p.public_key.to_ascii_lowercase(), false))
        }
        (Some(alg), Some(pq_pk), Some(pq_sig)) => {
            if alg != PQ_ALG
                || !is_lower_hex(&p.public_key, 64)
                || !is_lower_hex(&p.signature, 128)
                || !is_lower_hex(pq_pk, PQ_PUBLIC_BYTES * 2)
                || !is_lower_hex(pq_sig, PQ_SIGNATURE_BYTES * 2)
            {
                return Err(err(BAD));
            }
            let msg = hybrid_message(&p.public_key, pq_pk, p.head.as_bytes());
            // SECURITY: BOTH must verify (CWE-347); the cheap classical check runs first.
            ed.verify(&msg, &ed_sig).map_err(|_| err(BAD))?;
            let (pk, sig) = (
                unhex(pq_pk).ok_or_else(|| err(BAD))?,
                unhex(pq_sig).ok_or_else(|| err(BAD))?,
            );
            PqPublicKey::new(&ML_DSA_65, &pk)
                .verify(&msg, &sig)
                .map_err(|_| err(BAD))?;
            Ok((p.public_key.clone(), true))
        }
        // SECURITY: a partial set is never read as v1 (no silent downgrade).
        _ => Err(err(BAD)),
    }
}

fn parse_canonical_head(text: &str) -> Result<Head, String> {
    const BAD: &str = "bad_pack";
    let head: Head = serde_json::from_str(text).map_err(|_| err(BAD))?;
    let canonical = serde_json::to_string(&head).map_err(|_| err(BAD))?;
    if canonical != text || head.created_at <= 0 {
        return Err(err(BAD));
    }
    Ok(head)
}

/// Verifies the head: signatures, publisher, format, time, segment list and Merkle root.
///
/// * `trusted` - publisher keys (hex) the person listed; `own_key` - this machine's key, always trusted.
///
/// # Errors
/// `bad_pack`, `untrusted_publisher`, `pq_required`.
pub fn verify_head(p: &Pack, trusted: &[String], own_key: Option<&str>, policy: Policy) -> Result<Head, String> {
    const BAD: &str = "bad_pack";
    if p.head.len() > MAX_HEAD_BYTES {
        return Err(err(BAD));
    }
    // SECURITY: signatures first, over the exact head bytes, before parsing them (CWE-347).
    let (pk, _) = verify_signatures(p, policy)?;
    // SECURITY: deny by default (NIST AC-3, SI-7, CWE-345).
    if !trusted.iter().any(|k| k.eq_ignore_ascii_case(&pk)) && own_key.is_none_or(|o| !o.eq_ignore_ascii_case(&pk)) {
        return Err(err("untrusted_publisher"));
    }
    let h = parse_canonical_head(&p.head)?;
    let names: &[&str] = match h.format.as_str() {
        FORMAT_V1 if h.app_fps.is_empty() => SEGMENTS_V1,
        FORMAT_V2 => SEGMENTS_V2,
        _ => return Err(err(BAD)),
    };
    if h.merkle_scheme != MERKLE_SCHEME || h.created_at > now_ms() + SKEW_MS {
        return Err(err(BAD));
    }
    // SECURITY: every app of the head is an allow-listed id (CWE-20), as the P2P-AI Go reader requires. The count
    // alone let a publisher sign a head with megabyte-long or free-text "app ids": the pack commons stored such a
    // pack but could not read its own summary back (never listed, votes answer not_found), and the text reached
    // listings and consensus answers (found by the NXDB-92 fuzz tests).
    if h.apps.is_empty() || h.apps.len() > 64 || h.apps.iter().any(|a| crate::body_atlas::check_app(a).is_err()) {
        return Err(err(BAD));
    }
    check_app_fps(&h.apps, &h.app_fps)?;
    // Segments: known names, strictly in Merkle order, no duplicates, sane sizes.
    let mut last: Option<usize> = None;
    let mut leaves = Vec::with_capacity(h.segments.len());
    for r in &h.segments {
        let pos = names.iter().position(|n| *n == r.name).ok_or_else(|| err(BAD))?;
        if last.is_some_and(|l| pos <= l) || r.bytes > MAX_PACK_BYTES {
            return Err(err(BAD));
        }
        last = Some(pos);
        leaves.push((r.name.clone(), digest_bytes(&r.sha256).ok_or_else(|| err(BAD))?));
    }
    if leaves.is_empty() || hex(&merkle_root(&leaves)) != h.merkle_root {
        return Err(err(BAD));
    }
    Ok(h)
}

/// Checks one segment's text against the verified head (size and SHA-256).
///
/// # Errors
/// `bad_pack`.
pub fn verify_segment(h: &Head, name: &str, text: &str) -> Result<(), String> {
    let r = h
        .segments
        .iter()
        .find(|r| r.name == name)
        .ok_or_else(|| err("bad_pack"))?;
    if r.bytes != text.len() as u64 || !r.sha256.eq_ignore_ascii_case(&sha256_hex(text.as_bytes())) {
        return Err(err("bad_pack"));
    }
    Ok(())
}

// --------------------------------------------------------------------------------------------- v2 checks

fn ident(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
}

/// Checks the head's fingerprints: known kind, well-formed value, app listed, one per app.
///
/// # Errors
/// `bad_pack`.
pub fn check_app_fps(apps: &[String], fps: &[AppFp]) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for f in fps {
        let value_ok = match f.kind.as_str() {
            "sha256-main-binary" => is_lower_hex(&f.value, 64),
            "package-id" => {
                !f.value.is_empty()
                    && f.value.len() <= 128
                    && f.value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
            }
            _ => false,
        };
        if !value_ok || !apps.contains(&f.app) || !printable(&f.version_label, 64) || !seen.insert(f.app.clone()) {
            return Err(err("bad_pack"));
        }
    }
    Ok(())
}

/// True when `text` looks free of personal values (nexus-embodb `pack_v2::no_values`). Allows `{vault:<name>}`
/// handles.
///
/// # Security
/// Refuses `@` (e-mail addresses) and runs of 6 or more digits once spaces, dots, slashes and dashes are ignored
/// (card, phone, account, passport, tax numbers) (CWE-359). A heuristic guard, documented as such.
pub fn no_values(text: &str) -> bool {
    if !printable(text, 256) || text.contains('@') {
        return false;
    }
    if crate::body_vault::handles(text).is_err() {
        return false;
    }
    let mut stripped = String::new();
    let mut rest = text;
    while let Some(i) = rest.find("{vault:") {
        stripped.push_str(&rest[..i]);
        let end = rest[i..].find('}').map_or(rest.len(), |e| i + e + 1);
        rest = &rest[end..];
    }
    stripped.push_str(rest);
    let mut run = 0;
    for c in stripped.chars() {
        if c.is_ascii_digit() {
            run += 1;
            if run >= 6 {
                return false;
            }
        } else if !matches!(c, ' ' | '-' | '.' | '/') {
            run = 0;
        }
    }
    true
}

fn check_consent(voice_derived: bool, c: &Option<SignedConsent>, now: i64) -> Result<(), String> {
    match (voice_derived, c) {
        (false, None) => Ok(()),
        (false, Some(_)) => Err(err("bad_pack")),
        (true, None) => Err(err("needs_consent")),
        (true, Some(sc)) => {
            // SECURITY: the speaker signed these terms, they include sharing, and they have not expired (AC-3).
            sc.consent.verify(&sc.signature, now)?;
            if !sc.consent.uses.iter().any(|u| u == "share") {
                return Err(err("consent_not_share"));
            }
            Ok(())
        }
    }
}

/// Checks a recipes segment (`apps`: the head's apps).
///
/// # Errors
/// `bad_pack`, `too_large`, `recipe_has_values_or_bad_step`.
pub fn check_recipes(seg: &RecipesSegment, apps: &[String]) -> Result<usize, String> {
    if seg.recipes.len() > MAX_ITEMS {
        return Err(err("too_large"));
    }
    for r in &seg.recipes {
        if !ident(&r.name, 64)
            || !no_values(&r.title)
            || r.app.as_ref().is_some_and(|a| !apps.iter().any(|x| x == a))
            || r.doc_kinds.len() > 32
            || r.doc_kinds.iter().any(|d| !ident(d, 48))
            || r.steps.is_empty()
            || r.steps.len() > MAX_RECIPE_STEPS
            || r.contributors == 0
        {
            return Err(err("bad_pack"));
        }
        for s in &r.steps {
            if !no_values(&s.text) || s.needs.len() > 32 || s.needs.iter().any(|n| !r.doc_kinds.contains(n)) {
                return Err(err("recipe_has_values_or_bad_step"));
            }
        }
    }
    Ok(seg.recipes.len())
}

/// Checks a sounds segment.
///
/// # Errors
/// `bad_pack`, `too_large`, consent codes.
pub fn check_sounds(seg: &SoundsSegment, now: i64) -> Result<usize, String> {
    if seg.events.len() > MAX_ITEMS {
        return Err(err("too_large"));
    }
    for e in &seg.events {
        if !printable(&e.label, 64) || e.masks.is_empty() || e.masks.len() > MAX_MASK_FRAMES {
            return Err(err("bad_pack"));
        }
        check_consent(e.voice_derived, &e.consent, now)?;
    }
    Ok(seg.events.len())
}

/// Checks a vocal segment: program values out of the renderer's range are refused, not clamped.
///
/// # Errors
/// `bad_pack`, `too_large`, consent codes.
pub fn check_vocal(seg: &VocalSegment, now: i64) -> Result<usize, String> {
    if seg.gestures.len() > MAX_ITEMS {
        return Err(err("too_large"));
    }
    for g in &seg.gestures {
        let p = &g.program;
        let in_range = |v: f64, lo: f64, hi: f64| v.is_finite() && (lo..=hi).contains(&v);
        if !ident(&p.name, 64)
            || (!p.notes.is_empty() && !printable(&p.notes, 256))
            || !(20..=5_000).contains(&p.duration_ms)
            || !(8_000..=48_000).contains(&p.sample_rate)
            || !in_range(p.f0_start_hz, 50.0, 8_000.0)
            || !in_range(p.f0_end_hz, 50.0, 8_000.0)
            || !in_range(p.am_hz, 0.0, 40.0)
            || !in_range(p.noise_mix, 0.0, 1.0)
            || !in_range(p.gain, 0.05, 1.0)
        {
            return Err(err("bad_pack"));
        }
        check_consent(g.voice_derived, &g.consent, now)?;
    }
    Ok(seg.gestures.len())
}

/// Checks the CONTENT of every v2 segment present in a pack whose head was verified (a v1 pack has none): recipes
/// ([`check_recipes`]), sounds ([`check_sounds`]) and vocal gestures ([`check_vocal`]), at the current time.
/// Returns how many items each holds. Used by [`verify`] and [`import`], and by the pack commons at upload
/// (`serve_packs::publish`).
///
/// # Security
/// What a reader would refuse must not be stored and served by a commons either (CWE-359, NIST AC-3): a recipe
/// with a person's values, or an item made from a voice without the speaker's signed, unexpired consent to share.
/// The caller must have verified `h` from `p` and every segment text against it first.
///
/// # Errors
/// `bad_pack`, `too_large`, `recipe_has_values_or_bad_step`, `needs_consent`, `consent_not_share`,
/// `bad_consent`, `consent_expired`, `bad_signature` (the consent's).
pub fn check_v2(p: &Pack, h: &Head) -> Result<V2Counts, String> {
    let now = now_ms();
    let mut c = V2Counts::default();
    // SECURITY: named fields only, as the Go reader takes them (NXDB-100, CWE-436).
    if let Some(t) = p.segments.get("recipes") {
        let seg: RecipesSegment = named_json::read(t.as_bytes()).map_err(|_| err("bad_pack"))?;
        c.recipes = check_recipes(&seg, &h.apps)?;
    }
    if let Some(t) = p.segments.get("sounds") {
        let seg: SoundsSegment = named_json::read(t.as_bytes()).map_err(|_| err("bad_pack"))?;
        c.sounds = check_sounds(&seg, now)?;
    }
    if let Some(t) = p.segments.get("vocal") {
        let seg: VocalSegment = named_json::read(t.as_bytes()).map_err(|_| err("bad_pack"))?;
        c.vocal = check_vocal(&seg, now)?;
    }
    Ok(c)
}

// --------------------------------------------------------------------------------------------------- files

/// Reads a pack file with a size cap (regular files only, links refused).
///
/// # Errors
/// `io`, `too_large`, `bad_pack`.
pub fn read_file(path: &Path) -> Result<Pack, String> {
    let m = std::fs::symlink_metadata(path).map_err(|_| err("io"))?;
    // SECURITY: regular file, capped size, read before parsing (CWE-59, CWE-400).
    if !m.file_type().is_file() {
        return Err(err("io"));
    }
    if m.len() > MAX_PACK_BYTES {
        return Err(err("too_large"));
    }
    let text = std::fs::read_to_string(path).map_err(|_| err("io"))?;
    if text.len() as u64 > MAX_PACK_BYTES {
        return Err(err("too_large"));
    }
    named_json::read(text.as_bytes()).map_err(|_| err("bad_pack"))
}

/// Writes a pack to a new file (never overwrites; 0600 on Unix, owner-only ACL on Windows).
///
/// # Errors
/// `io` (including "file exists").
pub fn write_file(path: &Path, p: &Pack) -> Result<(), String> {
    let text = serde_json::to_string(p).map_err(|_| err("io"))?;
    write_key_file(path, text.as_bytes())
}

// ------------------------------------------------------------------------------------------ export, import

/// What to put into an exported pack.
#[derive(Debug, Clone, Copy)]
pub struct ExportOptions {
    /// Include the atlas segment.
    pub atlas: bool,
    /// Include the skills segment.
    pub skills: bool,
    /// Share the person's state labels too.
    pub include_labels: bool,
    /// Head time (Unix ms); `None` = now. Tests pass a fixed time.
    pub created_at: Option<i64>,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            atlas: true,
            skills: true,
            include_labels: false,
            created_at: None,
        }
    }
}

/// Whether every screen of `s` belongs to one of `apps`. A screen that the map does not know belongs to none.
///
/// Security: the pack then names no screen of an app that the person did not choose (CWE-200).
fn stays_in(atlas: &crate::body_atlas::Atlas, s: &crate::body_skills::Skill, apps: &[String]) -> bool {
    let chosen = |id: &str| atlas.app_of(id).is_some_and(|app| apps.iter().any(|a| a == app));
    let mut steps = s.steps.iter();
    chosen(&s.start_state) && chosen(&s.goal_state) && steps.all(|x| chosen(&x.expect_from) && chosen(&x.expect_to))
}

/// Whether [`export`] may share a skill of this machine: it stays in `apps`, and none of its steps sends, pays, publishes,
/// deletes or touches credentials ([`target_irreversible`]). The map leaves such steps out in the same way, and a commons
/// server refuses a pack with one (ENW-12, OWASP LLM06).
fn may_leave(atlas: &crate::body_atlas::Atlas, s: &crate::body_skills::Skill, apps: &[String]) -> bool {
    !s.steps.iter().any(|x| target_irreversible(&x.action.target)) && stays_in(atlas, s, apps)
}

/// The skills of this machine for `apps` that [`export`] leaves out, by name: they have a step that sends, pays or deletes,
/// or touch a screen of an app that is not in `apps`.
///
/// # Errors
/// Load errors.
pub fn skills_left_out(body: &Body, apps: &[String]) -> Result<Vec<String>, String> {
    let (lib, atlas) = (body.skills()?, body.atlas()?);
    // By name, as the library lists them.
    let mut own = lib.list(None);
    own.retain(|s| apps.contains(&s.app) && !lib.is_peer(&s.name) && !may_leave(atlas, s, apps));
    Ok(own.into_iter().map(|s| s.name).collect())
}

/// Builds and signs a pack (content v1: `atlas`, `skills`) for `apps` from what THIS body learned: peer-only
/// states, peer edges and peer skills are left out, so nothing is re-published under this machine's key (EMB-15).
/// A skill that touches a screen of another app, or that sends, pays or deletes, stays here too ([`skills_left_out`]), as
/// such steps of the map do.
/// An app named twice counts once.
/// `pq`: this machine's ML-DSA-65 key; `Some` writes envelope v2 (hybrid), `None` v1.
///
/// # Errors
/// `bad_app`, `nothing_to_pack`, `too_large`, `bad_key`, load errors.
pub fn export(
    body: &Body,
    apps: &[String],
    opt: ExportOptions,
    key: &Ed25519KeyPair,
    pq: Option<&PqKey>,
) -> Result<Pack, String> {
    let mut once: Vec<String> = Vec::new();
    for a in apps {
        if !once.contains(a) {
            once.push(a.clone());
        }
    }
    let apps = once.as_slice();
    // SECURITY: the head is built only from allow-listed app ids (CWE-20), the rule `verify_head` applies, so this
    // machine never signs a pack that every reader refuses.
    if apps.is_empty() || apps.len() > 64 || apps.iter().any(|a| crate::body_atlas::check_app(a).is_err()) {
        return Err(err("bad_app"));
    }
    let mut segs: BTreeMap<String, String> = BTreeMap::new();
    if opt.atlas {
        let seg = body.atlas_export_peer(apps, opt.include_labels)?;
        segs.insert("atlas".into(), serde_json::to_string(&seg).map_err(|_| err("io"))?);
    }
    if opt.skills {
        let (lib, atlas) = (body.skills()?, body.atlas()?);
        let mut out = SkillsSegment::default();
        for app in apps {
            for s in lib.list(Some(app)) {
                // SECURITY: only skills compiled here; a peer's skill is never re-published under this key. And none that
                // names a screen of an app that was not chosen (CWE-200) or that sends, pays or deletes (ENW-12).
                if lib.is_peer(&s.name) || !may_leave(atlas, &s, apps) {
                    continue;
                }
                out.skills.push(lib.export(&s.name)?);
            }
        }
        if out.skills.len() > MAX_PACK_SKILLS {
            return Err(err("too_large"));
        }
        segs.insert("skills".into(), serde_json::to_string(&out).map_err(|_| err("io"))?);
    }
    if segs.is_empty() {
        return Err(err("nothing_to_pack"));
    }
    let refs: Vec<SegmentRef> = segs
        .iter()
        .map(|(n, t)| SegmentRef {
            name: n.clone(),
            bytes: t.len() as u64,
            sha256: sha256_hex(t.as_bytes()),
        })
        .collect();
    let leaves: Vec<(String, [u8; 32])> = refs
        .iter()
        .map(|r| (r.name.clone(), digest_bytes(&r.sha256).unwrap_or([0; 32])))
        .collect();
    let head = Head {
        format: FORMAT_V1.into(),
        created_at: opt.created_at.unwrap_or_else(now_ms),
        apps: apps.to_vec(),
        segments: refs,
        merkle_scheme: MERKLE_SCHEME.into(),
        merkle_root: hex(&merkle_root(&leaves)),
        app_fps: Vec::new(),
    };
    let head_text = serde_json::to_string(&head).map_err(|_| err("io"))?;
    let total = head_text.len() as u64 + segs.values().map(|t| t.len() as u64).sum::<u64>();
    if total > MAX_PACK_BYTES {
        return Err(err("too_large"));
    }
    sign_pack(head_text, segs, key, pq)
}

/// Verifies a pack without changing anything: signatures, publisher, head, every segment text present against
/// the head, and the content of the v2 segments ([`check_v2`]). The atlas and skills segments are checked against
/// a body's own atlas only by [`import`], which needs that body.
///
/// # Errors
/// As [`verify_head`] and [`verify_segment`], plus `bad_pack`, `too_large`, v2 codes.
pub fn verify(p: &Pack, trusted: &[String], own_key: Option<&str>, policy: Policy) -> Result<(Head, V2Counts), String> {
    let h = verify_head(p, trusted, own_key, policy)?;
    // Every segment text present must match the head before any segment is used (no partial trust).
    for (name, text) in &p.segments {
        verify_segment(&h, name, text)?;
    }
    let v2 = check_v2(p, &h)?;
    Ok((h, v2))
}

/// ENW-12 / NXDB-58.W12: verbs a shared skill step may not target (pay, send, publish, delete, credentials). The SAME
/// list and matching as P2P-AI `embodiedpack.IrreversibleWords` (Go), pinned by the shared vector
/// `tests/data/enw12-irreversible-vectors.json`. Common harmless menu words are listed only as phrases.
pub const IRREVERSIBLE_WORDS: &[&str] = &[
    "send",
    "pay",
    "payment",
    "purchase",
    "buy",
    "checkout",
    "place order",
    "donate",
    "transfer",
    "withdraw",
    "publish",
    "post",
    "tweet",
    "share",
    "submit",
    "delete",
    "erase",
    "wipe",
    "remove",
    "uninstall",
    "format disk",
    "format drive",
    "empty trash",
    "empty recycle bin",
    "password",
    "passcode",
    "credentials",
    "2fa",
    "mfa",
    "unsubscribe",
    "close account",
    "deactivate",
];

/// The LAST element of a selector (`role:Name/role:Name`): from the last `/` after which a role begins to the end.
///
/// A name may hold a `/` itself ("Pay $4.99/month"), so not every `/` separates two elements. A role is one word of
/// ASCII letters, `_` or `-`, followed by `:` and, without a space, by the name; "11:30" and "Save: later" are parts
/// of a name. A selector without any role is one name as a whole.
pub(crate) fn last_element(target: &str) -> &str {
    let is_role = |i: &usize| {
        target[*i..].split_once(':').is_some_and(|(role, name)| {
            !role.is_empty()
                && role.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'-')
                && !name.starts_with(char::is_whitespace)
        })
    };
    let start = target.match_indices('/').map(|(i, _)| i + 1).rfind(is_role);
    &target[start.unwrap_or(0)..]
}

/// True when the visible name of the LAST selector element of `target` ([`last_element`]) contains an
/// [`IRREVERSIBLE_WORDS`] entry as whole words ("Sender" and "Postcode" do not match). At most 32 words are read.
///
/// # Security
/// A label check for steps that come from other people or machines (OWASP LLM06): English labels only. It does not
/// know icon-only buttons, other languages, or key shortcuts that send, such as ctrl+enter, so whoever performs a
/// step still has to judge it.
pub fn target_irreversible(target: &str) -> bool {
    let last = last_element(target);
    let last = last.split_once(':').map_or(last, |(_, n)| n);
    let lower = last.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
        .filter(|w| !w.is_empty())
        .take(32)
        .collect();
    // Compared in place, without building a string per entry: this runs for every peer edge when a body opens.
    words.iter().enumerate().any(|(at, word)| {
        IRREVERSIBLE_WORDS.iter().any(|entry| match entry.strip_prefix(word) {
            Some("") => true,
            // A phrase ("place order"): its other words must follow in the name.
            Some(rest) => rest.strip_prefix(' ').is_some_and(|more| {
                more.split(' ')
                    .enumerate()
                    .all(|(n, w)| words.get(at + 1 + n) == Some(&w))
            }),
            None => false,
        })
    })
}

/// What the two checks below read of a skills segment. `null` counts as missing, as in the Go reader.
#[derive(Deserialize)]
struct SkillsShape {
    skills: Option<Vec<Option<SkillRow>>>,
}
#[derive(Deserialize)]
struct SkillRow {
    skill: Option<SkillShape>,
}
#[derive(Deserialize)]
struct SkillShape {
    name: Option<String>,
    /// The app the skill was learned in. A pack's head lists its apps; a skill that names another one is not the
    /// publisher's to claim, so the pair reader below drops it (CWE-345).
    app: Option<Value>,
    intent: Option<Value>,
    steps: Option<Vec<Option<StepShape>>>,
}
#[derive(Deserialize)]
struct StepShape {
    action: Option<ActionShape>,
}
#[derive(Deserialize)]
struct ActionShape {
    target: Option<String>,
}

/// The skills of a segment text, at most 4,096.
///
/// # Errors
/// `bad_skills_segment`: not the expected shape. A skill or a step written as a bare list is refused too: before
/// 2026-12-26 such a skill counted as one without steps, so its irreversible steps passed the check below and the
/// commons stored the pack, though no reader takes such a skill (NXDB-100, CWE-436, CWE-693).
fn skills_of(segment: &str) -> Result<Vec<SkillShape>, String> {
    let bad = |_| err("bad_skills_segment");
    let s: SkillsShape = named_json::read(segment.as_bytes()).map_err(bad)?;
    let rows = s.skills.unwrap_or_default();
    if rows.len() > 4096 {
        return Err(err("bad_skills_segment"));
    }
    Ok(rows.into_iter().flatten().filter_map(|r| r.skill).collect())
}

/// NXDB-69 / CSH-36: the intent tags (ENW-29) of a pack's `skills` segment, sorted and without repeats, so a hub
/// listing can say what a pack does ("print", "create_file") and search can ask for it without opening the pack.
///
/// `segment` is the segment's JSON text (untrusted until the pack is verified; call this after
/// [`verify`]). Returns at most [`crate::body_skills::SKILL_INTENTS`]`.len()` words.
///
/// # Errors
/// `bad_skills_segment` for a malformed segment, more than 4,096 skills, an intent that is not a string or not on
/// the menu (fail closed, CWE-20: a listing never shows a word the menu does not hold).
pub fn skill_intents(segment: &str) -> Result<Vec<String>, String> {
    let mut out = std::collections::BTreeSet::new();
    for s in skills_of(segment)? {
        match s.intent {
            None => {}
            Some(Value::String(i)) if crate::body_skills::SKILL_INTENTS.contains(&i.as_str()) => {
                out.insert(i);
            }
            _ => return Err(err("bad_skills_segment")),
        }
    }
    Ok(out.into_iter().collect())
}

/// NXDB-104 (ENW-29): the (app, intent) pairs a pack really answers, sorted and without repeats.
///
/// # Parameters
/// - `segment`: the `skills` segment's JSON text (call this after [`verify`], which checks that the text is the one
///   the publisher signed).
/// - `apps`: the apps of the pack's verified head.
///
/// # Returns
/// Pairs `(app, intent)`, each from one skill whose `app` is one of `apps` and whose `intent` is on the menu
/// [`crate::body_skills::SKILL_INTENTS`], at most [`MAX_PAIRS`]. A skill without an intent, or one that names an app
/// the head does not list, is left out without an error, as the Go reader's `TaggedSkills` leaves it out: the pack
/// is still valid, it simply claims less.
///
/// # Errors
/// `bad_skills_segment` for a malformed segment, more than 4,096 skills, or an intent that is not a string
/// (fail closed, CWE-20: a board never shows a word the menu does not hold).
///
/// # Security
/// The gap board (NXDB-104) says that a pack answers a gap. Only what the publisher signed may say so: the tag sits
/// inside the skill, inside the segment, inside the signed head's digest, and the app must be one the head lists, so
/// neither a listing nor a replay report can make a pack claim a skill it does not carry (CWE-345, CWE-290).
pub fn skill_pairs(segment: &str, apps: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut out = std::collections::BTreeSet::new();
    for s in skills_of(segment)? {
        let intent = match s.intent {
            None => continue,
            Some(Value::String(i)) if crate::body_skills::SKILL_INTENTS.contains(&i.as_str()) => i,
            _ => return Err(err("bad_skills_segment")),
        };
        // An app that the head does not list is not this publisher's to speak for.
        if let Some(Value::String(app)) = s.app {
            if apps.contains(&app) {
                out.insert((app, intent));
                if out.len() >= MAX_PAIRS {
                    break;
                }
            }
        }
    }
    Ok(out.into_iter().collect())
}

/// Most (app, intent) pairs [`skill_pairs`] reports for one pack: 16 apps times the menu is far above what a real
/// pack carries, and the list is stored in the commons summary, so it is bounded (CWE-400).
pub const MAX_PAIRS: usize = 512;

/// Names of the skills in a skills segment with a step whose target names an irreversible action (ENW-12). A
/// segment that is not the expected shape, or has more than 4,096 skills or 512 steps in one skill, is an error
/// (`bad_skills_segment`, fail closed, CWE-20).
///
/// # Security
/// A shared skill is replayed by other people's agents: it must never pay, send, publish, delete or touch
/// credentials (OWASP LLM06). This is a label check: icon-only buttons and other languages are not caught, so
/// executors still classify each step's reversibility (sagas) and remote hands refuse irreversible steps.
pub fn irreversible_skills(segment: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for s in skills_of(segment)? {
        let steps = s.steps.unwrap_or_default();
        if steps.len() > 512 {
            return Err(err("bad_skills_segment"));
        }
        let mut targets = steps
            .iter()
            .flatten()
            .filter_map(|st| st.action.as_ref()?.target.as_deref());
        if targets.any(target_irreversible) {
            out.push(s.name.unwrap_or_default());
        }
    }
    Ok(out)
}

/// How many steps of an atlas segment (the screen map of `apps`) name an irreversible action (ENW-12). The segment is
/// checked first by the rules of an import, as a body that knows none of its screens would.
///
/// # Errors
/// `bad_pack` (not the expected shape, a screen or step that breaks a rule), `too_large`.
///
/// # Security
/// Plans are made from the map, so a step that sends, pays or deletes must not travel in it either (OWASP LLM06). A
/// label check, with the limits that [`irreversible_skills`] names.
pub fn irreversible_map_steps(segment: &str, apps: &[String]) -> Result<usize, String> {
    // Named fields only, as in an import (NXDB-100, CWE-436).
    let seg: PeerSegment = named_json::read(segment.as_bytes()).map_err(|_| err("bad_pack"))?;
    crate::body_atlas::Atlas::new().check_peer(&seg, apps)?;
    Ok(seg
        .edges
        .iter()
        .filter(|e| crate::body_atlas::action_irreversible(&e.action))
        .count())
}

/// Verifies and imports a pack into `body`. Segments absent from `p.segments` are skipped; `only` narrows further.
/// The atlas goes first so imported skills find their screens.
///
/// # Errors
/// As [`verify`], plus `bad_pack` for malformed segments, `too_large`, write errors.
pub fn import(
    body: &mut Body,
    p: &Pack,
    trusted: &[String],
    own_key: Option<&str>,
    only: Option<&[String]>,
    policy: Policy,
) -> Result<ImportReport, String> {
    let (h, v2) = verify(p, trusted, own_key, policy)?;
    let wanted = |n: &str| p.segments.contains_key(n) && only.is_none_or(|o| o.iter().any(|x| x == n));
    let mut rep = ImportReport {
        publisher: p.public_key.to_ascii_lowercase(),
        post_quantum: p.pq_signature.is_some(),
        v2,
        ..Default::default()
    };
    // Parse everything wanted before the first write: a malformed skills segment must not leave a half import.
    let atlas: Option<PeerSegment> = if wanted("atlas") {
        Some(named_json::read(p.segments["atlas"].as_bytes()).map_err(|_| err("bad_pack"))?)
    } else {
        None
    };
    let skills: Option<SkillsSegment> = if wanted("skills") {
        let s: SkillsSegment = named_json::read(p.segments["skills"].as_bytes()).map_err(|_| err("bad_pack"))?;
        if s.skills.len() > MAX_PACK_SKILLS {
            return Err(err("too_large"));
        }
        Some(s)
    } else {
        None
    };
    if let Some(seg) = &atlas {
        rep.atlas = Some(body.atlas_import_peer(seg, &h.apps)?);
    }
    if let Some(seg) = &skills {
        for v in &seg.skills {
            let name = v
                .get("skill")
                .and_then(|s| s.get("name"))
                .and_then(Value::as_str)
                .filter(|n| n.len() <= 64)
                .unwrap_or("?")
                .to_string();
            // The skill's app must be one the head declares.
            let app_ok = v
                .get("skill")
                .and_then(|s| s.get("app"))
                .and_then(Value::as_str)
                .is_some_and(|x| h.apps.iter().any(|a| a == x));
            if !app_ok {
                rep.skills_skipped.push((name, err("bad_pack")));
                continue;
            }
            // SECURITY: ENW-12 - a skill with a step that pays, sends, publishes, deletes or touches credentials is
            // never imported from a pack (it would be replayed without the person).
            let one = serde_json::json!({ "skills": [v] }).to_string();
            let refused = match irreversible_skills(&one) {
                Ok(names) if names.is_empty() => None,
                Ok(_) => Some("irreversible_step"),
                Err(_) => Some("bad_export"),
            };
            if let Some(code) = refused {
                rep.skills_skipped.push((name, err(code)));
                continue;
            }
            match body.skill_import(v, true) {
                Ok(n) => rep.skills_added.push(n),
                Err(code) => rep.skills_skipped.push((name, code)),
            }
        }
    }
    Ok(rep)
}

#[cfg(test)]
mod cross_language_vectors {
    use super::*;
    use serde_json::Value;

    #[test]
    fn signed_head_text_matches_shared_cross_language_vectors() {
        let doc: Value =
            serde_json::from_str(include_str!("../tests/data/embodied-pack-cross-language-vectors.json")).unwrap();
        for case in doc["head_cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let text = case["head"].as_str().unwrap();
            let expected = case["valid"].as_bool().unwrap();
            assert_eq!(parse_canonical_head(text).is_ok(), expected, "{name}");
        }
    }
}
