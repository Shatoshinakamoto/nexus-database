// =============================================================================
// File: crates/nxdb/src/body_vault.rs
// Purpose: NXDB-58.17 (EMB-17 of nexus-embodb carried into NXDB, plan section 2.16): the fact vault with blind form
//          filling. The person stores facts (address, sizes, account numbers) once. A model never sees a value: it
//          writes handles such as `{vault:address.home.street}` into a form plan, and the executor that types into
//          the app resolves them at the last moment through [`Vault::fill`], under each field's disclosure policy.
//          Model context, logs, ledgers and packs carry only handles; [`Vault::leak_scan`] proves it for any text.
//          Same operations, policy rules, handle parsing, error codes and answers as nexus-embodb `vault.rs`. What
//          NXDB changes: sealed fields and the use log are records of the body's hash-chained journal (verified
//          with the body; a forgotten field leaves the journal with [`Vault::forget_exact`]) instead of rows of a
//          separate SQLite file.
// Inputs:  field names and policies (person, CLI), values (person, stdin), targets (`app:<id>` / `site:<host>`,
//          from the executor that knows where it is typing), templates (from a model; UNTRUSTED).
// Outputs: field lists without values (safe for models), filled text (executor only), a use log without values.
// Store layout (records kinds):
//   - `vault`      key `<name>` -> sealed field: nonce and AES-256-GCM ciphertext (hex), allow list, ask_first,
//                  max_per_day, updated time. Never a plain value.
//   - `vault_rate` key `<name>` -> times of successful uses in the last 24 hours (pruned on write), for the daily cap.
//   - `vault_use`  key `{fill id:020}` -> one fill's log: time, target and (name, outcome) per handle; no values.
//   - `vault_meta` key `ids` -> next fill id.
// Security controls:
//   - Values are encrypted with AES-256-GCM (FIPS 197 / SP 800-38D, `ring`), a fresh 96-bit random nonce per write
//     and the field name as associated data, so a ciphertext cannot be moved to another field (CWE-311, CWE-312).
//     The journal and checkpoint therefore only ever hold ciphertext.
//   - The 256-bit key lives in its own owner-only file OUTSIDE the body folder (0600 in a 0700 folder on Unix, an
//     owner-only ACL on Windows), so a copied body alone reveals nothing (NIST SC-12, SC-28, CWE-276, CWE-732).
//     A linked key file, one that another account owns and (Unix) one that other accounts can read or change are
//     refused, never used and never changed (CWE-59, CWE-345). `load_or_create_key` refuses a key folder inside the
//     body folder.
//   - Deny by default: a field resolves only for targets on its allow-list; `ask_first` fields need the person's
//     approval for that use; a per-field daily cap limits a runaway agent (NIST AC-3, AC-6; CWE-862, CWE-770).
//   - All-or-nothing filling: one refused handle refuses the whole template.
//   - The use log records field name, target, time and outcome; never a value (CWE-532).
//   - Errors are fixed codes (CWE-209). Model-supplied names and targets are allow-list validated (CWE-20).
//   - Key sealing (audit 2026-12-19 item 12): on Windows the key file is DPAPI-sealed to the user
//     (`nxdb-vault.key.dpapi`, crate::keyseal; an older clear key file is sealed and removed on first open); on Linux
//     a systemd credential (`$CREDENTIALS_DIRECTORY/nxdb-vault.key`, TPM-sealed with `systemd-creds --with-key=tpm2`)
//     is used before any key file. Elsewhere the clear owner-only file remains (accepted risk, SECURITY-LOG).
//   - TODO(security): values are plain `String`s in memory while in use; a zeroizing buffer is a follow-up.
// Dependencies: ring (AEAD, CSPRNG; pinned in Cargo.toml), serde, serde_json; crate::body, crate::body_records,
//          crate::winacl (Windows owner-only ACLs).
// =============================================================================

use std::path::Path;

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_receipts::now_ms;
use crate::body_records::{get_as, to_value, RecSet, RecordsView};

/// Records kind of the sealed fields.
pub const KIND: &str = "vault";
/// Records kind of the per-field success times (daily cap).
pub const KIND_RATE: &str = "vault_rate";
/// Records kind of the use log.
pub const KIND_USE: &str = "vault_use";
/// Records kind of the fill id counter.
pub const KIND_META: &str = "vault_meta";
/// Key file name inside the key folder (clear 32 bytes, owner-only; Unix and macOS).
pub const VAULT_KEY_FILE: &str = "nxdb-vault.key";
/// DPAPI-sealed key file name inside the key folder (Windows).
pub const VAULT_KEY_SEALED_FILE: &str = "nxdb-vault.key.dpapi";
/// Name of the systemd credential that carries the key (`LoadCredentialEncrypted=nxdb-vault.key:...`).
pub const VAULT_KEY_CREDENTIAL: &str = "nxdb-vault.key";
/// `keyseal` purpose of the vault key.
const SEAL_PURPOSE: &str = "body-vault-key";
/// Largest value, in bytes (as embodb).
pub const MAX_VALUE: usize = 4096;
/// Most handles one template may hold (as embodb).
pub const MAX_HANDLES: usize = 64;
/// Most allow-list entries per field (as embodb).
pub const MAX_ALLOW: usize = 32;
const DAY_MS: i64 = 86_400_000;

/// Who may receive a field's value, and how often (as nexus-embodb `Policy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Allowed targets: `app:<id>`, `site:<host>` or `site:*.<domain>` (any subdomain, not the bare domain).
    pub allow: Vec<String>,
    /// Every use needs the person's approval (`approved = true` from the executor's confirmation prompt).
    pub ask_first: bool,
    /// Most successful uses per rolling 24 hours (1..=1000).
    pub max_per_day: u32,
}

/// A field as a model may see it: name and policy, never the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldInfo {
    pub name: String,
    pub policy: Policy,
    /// Successful uses in the last 24 hours.
    pub uses_today: u32,
}

/// What a template needs before it can be filled for one target (safe to show a model).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct TemplateCheck {
    pub ready: Vec<String>,
    pub needs_approval: Vec<String>,
    /// Handles refused, with the reason code (`unknown_field`, `not_allowed`, `rate_limited`, `crypto`).
    pub refused: Vec<(String, String)>,
}

/// A sealed field as stored (kind `vault`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    nonce: String,
    ct: String,
    allow: Vec<String>,
    ask_first: bool,
    max_per_day: u32,
    updated_ms: i64,
}

/// One fill's log (kind `vault_use`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UseLog {
    at: i64,
    target: String,
    /// (name, outcome) in handle order.
    e: Vec<(String, String)>,
}

/// True for a field name: dot-separated segments of `[a-z0-9_-]`, 1..=96 bytes in all (as embodb).
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 96
        && n.split('.').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        })
}

/// True for a target or allow-list entry: `app:<id>` (`[A-Za-z0-9._:-]`, 1..=64) or `site:<host>` (lower-case DNS
/// name; an allow entry may start with `*.`), as embodb.
pub fn valid_target(t: &str, allow_wildcard: bool) -> bool {
    if let Some(id) = t.strip_prefix("app:") {
        return !id.is_empty()
            && id.len() <= 64
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    }
    if let Some(host) = t.strip_prefix("site:") {
        let host = match host.strip_prefix("*.") {
            Some(h) if allow_wildcard => h,
            Some(_) => return false,
            None => host,
        };
        return !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            });
    }
    false
}

/// True when `target` matches one allow-list entry. `site:*.example.com` matches `site:a.example.com` and deeper,
/// never `site:example.com` or `site:evilexample.com`.
fn allowed(allow: &[String], target: &str) -> bool {
    allow.iter().any(|a| {
        if let Some(dom) = a.strip_prefix("site:*.") {
            target
                .strip_prefix("site:")
                .is_some_and(|h| h.len() > dom.len() + 1 && h.ends_with(dom) && h[..h.len() - dom.len()].ends_with('.'))
        } else {
            a == target
        }
    })
}

/// Handles in a template, in order: `{vault:<name>}`. A malformed handle (also a bare `vault:` without the brace)
/// is an error, never passed through (as embodb).
///
/// # Errors
/// `malformed_handle`, `bad_template`, `too_many_handles`.
pub fn handles(template: &str) -> Result<Vec<String>, String> {
    // SECURITY: fail closed on handle look-alikes instead of typing them into a form.
    if template.matches("vault:").count() != template.matches("{vault:").count() {
        return Err("malformed_handle".into());
    }
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(i) = rest.find("{vault:") {
        let after = &rest[i + 7..];
        let end = after.find('}').ok_or("bad_template")?;
        let name = &after[..end];
        if !valid_name(name) {
            return Err("bad_template".into());
        }
        out.push(name.to_string());
        if out.len() > MAX_HANDLES {
            return Err("too_many_handles".into());
        }
        rest = &after[end + 1..];
    }
    Ok(out)
}

/// Loads the vault key, creating the folder and a fresh 256-bit key on first use.
///
/// Where the key comes from, first match wins:
/// 1. the systemd credential `$CREDENTIALS_DIRECTORY/nxdb-vault.key` (32 bytes) when the process runs as a
///    service with `LoadCredentialEncrypted=` (TPM-sealed by `systemd-creds encrypt --with-key=tpm2`);
/// 2. `dir/nxdb-vault.key.dpapi` (Windows: DPAPI-sealed to the user);
/// 3. `dir/nxdb-vault.key` (clear, owner-only). On Windows it is sealed into the `.dpapi` file and removed;
/// 4. a new key: on Windows only the sealed file is written, elsewhere the owner-only clear file.
///
/// `body_dir` is the body the key protects: a key folder (or credential folder) inside it is refused, so a copied
/// body never carries its own key.
///
/// # Errors
/// `io`, `bad_key` (wrong length or type, a sealed file that does not open for this user, or on Windows a file
/// owned by another account), `key_not_private` (Unix: other accounts can read or change the key file, or another
/// account owns it), `entropy`, `key_in_body`.
pub fn load_or_create_key(dir: &Path, body_dir: &Path) -> Result<[u8; 32], String> {
    let cred = std::env::var_os("CREDENTIALS_DIRECTORY").map(std::path::PathBuf::from);
    load_or_create_key_from(dir, body_dir, cred.as_deref())
}

/// Reads a regular file of at most `cap` bytes without following a link (CWE-59, CWE-400). With `private`, a file that
/// other accounts can read or change, or that another account owns, is refused on Unix (`key_not_private`).
fn read_regular(path: &Path, cap: u64, private: bool) -> Result<Option<Vec<u8>>, String> {
    let m = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("io".into()),
    };
    if !m.file_type().is_file() || m.len() > cap {
        return Err("bad_key".into());
    }
    #[cfg(windows)]
    {
        // SECURITY: a key file planted by another account is refused (CWE-283).
        if !crate::winacl::owned_by_current_user(path).map_err(|_| "io".to_string())? {
            return Err("bad_key".into());
        }
        crate::winacl::restrict_to_owner(path).map_err(|_| "io".to_string())?;
    }
    use std::io::Read;
    let mut b = Vec::new();
    let f = std::fs::File::open(path).map_err(|_| "io".to_string())?;
    // SECURITY: a clear key that may have been copied or planted is refused, and never quietly repaired (CWE-732,
    // CWE-345). The check asks the open file, so it is about exactly the bytes that are read (CWE-367).
    #[cfg(unix)]
    if private && !f.metadata().is_ok_and(|m| crate::sign::owner_only(&m)) {
        return Err("key_not_private".into());
    }
    #[cfg(not(unix))]
    let _ = private; // Windows: the owner and the access list were checked above, for every key file.
    f.take(cap + 1).read_to_end(&mut b).map_err(|_| "io".to_string())?;
    if b.len() as u64 > cap {
        return Err("bad_key".into());
    }
    Ok(Some(b))
}

/// Writes a new owner-only file (create-new: never replaces an existing one) and syncs it.
fn write_new_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    // SECURITY: the owner's alone before a key byte is written (CWE-732).
    let mut f = crate::sign::create_private(path)?;
    if f.write_all(bytes).and_then(|_| f.sync_all()).is_err() {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err("io".into());
    }
    Ok(())
}

/// Seals `key` into `sealed` (Windows), checking the blob opens again before it counts as written.
fn write_sealed(sealed: &Path, key: &[u8; 32]) -> Result<(), String> {
    let blob = crate::keyseal::seal(key, SEAL_PURPOSE).ok_or_else(|| "io".to_string())?;
    if crate::keyseal::unseal(&blob, SEAL_PURPOSE).as_deref() != Some(&key[..]) {
        return Err("io".into());
    }
    write_new_private(sealed, &blob)
}

/// `load_or_create_key` with the credential folder given (None = no systemd credential).
pub fn load_or_create_key_from(dir: &Path, body_dir: &Path, cred_dir: Option<&Path>) -> Result<[u8; 32], String> {
    if let Some(k) = find_key(dir, body_dir, cred_dir)? {
        return Ok(k);
    }
    create_key(dir, body_dir)
}

/// Loads an EXISTING vault key (same sources and order as `load_or_create_key`) and never creates one: read-only
/// commands use it, so pointing them at the wrong key folder cannot mint a second key for a body (PC-NXDB-24
/// finding, 2026-12-20).
///
/// # Errors
/// `no_key` when no source holds a key; otherwise as `load_or_create_key`.
pub fn load_key(dir: &Path, body_dir: &Path) -> Result<[u8; 32], String> {
    let cred = std::env::var_os("CREDENTIALS_DIRECTORY").map(std::path::PathBuf::from);
    load_key_from(dir, body_dir, cred.as_deref())
}

/// `load_key` with the credential folder given.
pub fn load_key_from(dir: &Path, body_dir: &Path, cred_dir: Option<&Path>) -> Result<[u8; 32], String> {
    find_key(dir, body_dir, cred_dir)?.ok_or_else(|| "no_key".to_string())
}

/// True when the body already holds sealed vault fields (so a new key would not open them).
pub fn has_fields(b: &Body) -> Result<bool, String> {
    Ok(!b.stores()?.scan(KIND, "", 1).is_empty())
}

/// The body's fields without values ([`Vault::list`]). No key is needed: names and rules are not sealed, and a person whose
/// key is lost must still see what there is.
///
/// # Errors
/// `store`, body read errors.
pub fn fields(b: &Body) -> Result<Vec<FieldInfo>, String> {
    fields_at(b, now_ms())
}

/// [`fields`] at `now`.
fn fields_at(b: &Body, now: i64) -> Result<Vec<FieldInfo>, String> {
    let r = b.stores()?;
    r.scan(KIND, "", usize::MAX)
        .into_iter()
        .map(|(name, v)| {
            let s: Sealed = serde_json::from_value(v).map_err(|_| "store".to_string())?;
            let uses_today = uses_since(r, &name, now - DAY_MS)?;
            Ok(FieldInfo {
                policy: Policy {
                    allow: s.allow,
                    ask_first: s.ask_first,
                    max_per_day: s.max_per_day.min(1000),
                },
                name,
                uses_today,
            })
        })
        .collect()
}

/// Removes the field `name` ([`Vault::forget`]); returns whether it existed. No key is needed, since nothing is opened: this
/// is the way on when the key is lost.
///
/// # Errors
/// `bad_name`, body write errors.
pub fn forget_field(b: &mut Body, name: &str) -> Result<bool, String> {
    if !valid_name(name) {
        return Err("bad_name".into());
    }
    if b.stores()?.get(KIND, name).is_none() {
        return Ok(false);
    }
    let mut sets = vec![RecSet::del(KIND, name)];
    if b.stores()?.get(KIND_RATE, name).is_some() {
        sets.push(RecSet::del(KIND_RATE, name));
    }
    b.stores_write(sets)?;
    Ok(true)
}

/// The vault key for a program that serves the body `b`: an existing key is loaded, and a new one is made only for a
/// body without sealed fields. Pointed at the wrong key folder, a server must not mint a second key: fields written
/// with it could not be opened with the first one, and the other way round. For the same reason the key of another
/// body is refused as soon as this one holds fields.
///
/// # Errors
/// `no_key` when the body holds fields but no source holds a key; `wrong_key` when the key opens none of them; otherwise
/// as [`load_or_create_key`].
pub fn load_or_first_key(b: &Body, dir: &Path, body_dir: &Path) -> Result<Vault, String> {
    let key = match load_key(dir, body_dir) {
        Err(e) if e == "no_key" && !has_fields(b)? => load_or_create_key(dir, body_dir),
        other => other,
    }?;
    Vault::for_body(&key, b)
}

/// Steps 1-3 of the key lookup: `Ok(None)` when no source holds a key.
fn find_key(dir: &Path, body_dir: &Path, cred_dir: Option<&Path>) -> Result<Option<[u8; 32]>, String> {
    // SECURITY: the key never lives in the folder it protects (NIST SC-12, SC-28).
    let abs = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    if abs(dir).starts_with(abs(body_dir)) {
        return Err("key_in_body".into());
    }
    // 1. systemd credential (decrypted by systemd into a private, per-service folder; TPM-bound when sealed so).
    if let Some(c) = cred_dir {
        if abs(c).starts_with(abs(body_dir)) {
            return Err("key_in_body".into());
        }
        // The owner and mode of a credential are systemd's business: it keeps the file root-owned and gives the
        // service account access through an ACL, which shows as a group bit. So only the key folder's own clear
        // key below must be private to this account.
        if let Some(b) = read_regular(&c.join(VAULT_KEY_CREDENTIAL), 32, false)? {
            return b.try_into().map(Some).map_err(|_| "bad_key".to_string());
        }
    }
    let sealed = dir.join(VAULT_KEY_SEALED_FILE);
    let path = dir.join(VAULT_KEY_FILE);
    // 2. sealed key (only Windows writes one; elsewhere it cannot be opened and is refused, never ignored).
    if let Some(blob) = read_regular(&sealed, crate::keyseal::MAX_SEALED_BYTES as u64, false)? {
        let k = crate::keyseal::unseal(&blob, SEAL_PURPOSE).ok_or_else(|| "bad_key".to_string())?;
        let key: [u8; 32] = k.try_into().map_err(|_| "bad_key".to_string())?;
        // A clear copy left by an interrupted migration is removed once the sealed one is known to open.
        if crate::keyseal::available() && path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        return Ok(Some(key));
    }
    // 3. clear key file (as written before sealing existed, and on platforms without sealing).
    if let Some(b) = read_regular(&path, 32, true)? {
        let key: [u8; 32] = b.try_into().map_err(|_| "bad_key".to_string())?;
        if crate::keyseal::available() {
            // SECURITY: migrate to the sealed form, then remove the clear key (CWE-312). The clear file is only
            // removed after the sealed one is on disk and opens, so a crash leaves at least one usable key.
            write_sealed(&sealed, &key)?;
            std::fs::remove_file(&path).map_err(|_| "io".to_string())?;
        }
        return Ok(Some(key));
    }
    Ok(None)
}

/// Step 4: a new key in `dir` (sealed where the OS can seal) for the body in `body_dir`.
fn create_key(dir: &Path, body_dir: &Path) -> Result<[u8; 32], String> {
    let sealed = dir.join(VAULT_KEY_SEALED_FILE);
    let path = dir.join(VAULT_KEY_FILE);
    // 4. new key.
    // SECURITY: a folder made here is owner-only from the first moment (CWE-276, CWE-732).
    crate::sign::make_key_dir(dir).map_err(|_| "io".to_string())?;
    // SECURITY: `find_key` compared the paths as written; a link or `..` could still lead into the body. Asked only for
    // a new key, so a vault that already has its key there keeps opening (NIST SC-12, CWE-59).
    if crate::sign::really_inside(dir, body_dir) {
        return Err("key_in_body".into());
    }
    let mut key = [0u8; 32];
    // SECURITY: OS CSPRNG (CWE-338).
    SystemRandom::new().fill(&mut key).map_err(|_| "entropy".to_string())?;
    if crate::keyseal::available() {
        // SECURITY: on Windows the key is never written in clear (NIST SC-28).
        write_sealed(&sealed, &key)?;
    } else {
        write_new_private(&path, &key)?;
    }
    Ok(key)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Successful uses of `name` at or after `since`.
fn uses_since(r: &dyn RecordsView, name: &str, since: i64) -> Result<u32, String> {
    let times: Vec<i64> = get_as(r, KIND_RATE, name)?.unwrap_or_default();
    Ok(times.iter().filter(|t| **t >= since).count() as u32)
}

/// The fact vault on a body: the AES-256-GCM key; the data lives in the body's records.
pub struct Vault {
    key: LessSafeKey,
}

impl Vault {
    /// A vault with the 256-bit `key` (from [`load_or_create_key`]).
    ///
    /// # Errors
    /// `bad_key`.
    pub fn new(key: &[u8; 32]) -> Result<Self, String> {
        let k = UnboundKey::new(&AES_256_GCM, key).map_err(|_| "bad_key".to_string())?;
        Ok(Self {
            key: LessSafeKey::new(k),
        })
    }

    /// A vault for the body `b`, whose fields `key` must fit: it opens at least one of them, or there is none yet. One is
    /// enough, so that a body whose fields were stored under two keys (possible before 2026-12-26) can still be used with
    /// each of them.
    ///
    /// # Errors
    /// `bad_key`, `wrong_key`, `store`, body read errors.
    ///
    /// # Security
    /// NIST SC-12, CWE-345: fields stored under a second key would be lost with either of the two. The opened value is dropped
    /// at once and never returned.
    pub fn for_body(key: &[u8; 32], b: &Body) -> Result<Self, String> {
        let v = Self::new(key)?;
        let fields = b.stores()?.scan(KIND, "", usize::MAX);
        let none = fields.is_empty();
        for (name, value) in fields {
            let s: Sealed = serde_json::from_value(value).map_err(|_| "store".to_string())?;
            if v.open_value(&name, &s).is_ok() {
                return Ok(v);
            }
        }
        if none {
            Ok(v)
        } else {
            Err("wrong_key".into())
        }
    }

    /// Stores or replaces a field. `value` comes from the person (stdin), never from a model.
    ///
    /// # Errors
    /// `bad_name`, `bad_value` (empty, > 4 KiB, NUL), `bad_policy`, `entropy`, `crypto`, body write errors.
    pub fn put(&self, b: &mut Body, name: &str, value: &str, policy: &Policy) -> Result<(), String> {
        if !valid_name(name) {
            return Err("bad_name".into());
        }
        if value.is_empty() || value.len() > MAX_VALUE || value.contains('\0') {
            return Err("bad_value".into());
        }
        if policy.allow.is_empty()
            || policy.allow.len() > MAX_ALLOW
            || !policy.allow.iter().all(|a| valid_target(a, true))
            || !(1..=1000).contains(&policy.max_per_day)
        {
            return Err("bad_policy".into());
        }
        let mut nonce = [0u8; NONCE_LEN];
        // SECURITY: a fresh random nonce per encryption; never reused with this key (SP 800-38D 8.2.2).
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "entropy".to_string())?;
        let mut buf = value.as_bytes().to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                // SECURITY: the field name is authenticated, so a ciphertext copied to another field fails to open.
                Aad::from(name.as_bytes()),
                &mut buf,
            )
            .map_err(|_| "crypto".to_string())?;
        let s = Sealed {
            nonce: hex(&nonce),
            ct: hex(&buf),
            allow: policy.allow.clone(),
            ask_first: policy.ask_first,
            max_per_day: policy.max_per_day,
            updated_ms: now_ms(),
        };
        b.stores_write(vec![RecSet::put(KIND, name, to_value(&s)?)])
    }

    /// Removes a field (its use log stays, without values). Returns whether it existed. The ciphertext stays in
    /// the journal's history until [`Vault::forget_exact`] or `Body::trim`.
    ///
    /// # Errors
    /// `bad_name`, body write errors.
    pub fn forget(&self, b: &mut Body, name: &str) -> Result<bool, String> {
        forget_field(b, name)
    }

    /// [`Vault::forget`], then `Body::trim`, so no file of the body holds the field's ciphertext any more.
    ///
    /// # Errors
    /// As [`Vault::forget`] and `Body::trim`.
    pub fn forget_exact(&self, b: &mut Body, name: &str) -> Result<bool, String> {
        let gone = self.forget(b, name)?;
        if gone {
            b.trim()?;
        }
        Ok(gone)
    }

    fn sealed(r: &dyn RecordsView, name: &str) -> Result<Option<Sealed>, String> {
        get_as(r, KIND, name).map_err(|_| "store".to_string())
    }

    /// Fields without values: what a model may see, by name.
    ///
    /// # Errors
    /// `store`, body read errors.
    pub fn list(&self, b: &Body) -> Result<Vec<FieldInfo>, String> {
        self.list_at(b, now_ms())
    }

    /// [`Vault::list`] at `now`.
    ///
    /// # Errors
    /// As [`Vault::list`].
    pub fn list_at(&self, b: &Body, now: i64) -> Result<Vec<FieldInfo>, String> {
        fields_at(b, now)
    }

    /// Decides one handle for `target` without decrypting: `Ok((true, _))` ready, `Ok((false, _))` needs approval.
    fn decide(r: &dyn RecordsView, name: &str, target: &str, now: i64) -> Result<(bool, Sealed), String> {
        let s = Self::sealed(r, name)?.ok_or("unknown_field")?;
        // SECURITY: deny by default; only listed targets (NIST AC-3).
        if !allowed(&s.allow, target) {
            return Err("not_allowed".into());
        }
        if uses_since(r, name, now - DAY_MS)? >= s.max_per_day.min(1000) {
            return Err("rate_limited".into());
        }
        Ok((!s.ask_first, s))
    }

    /// Which handles of `template` can be filled for `target` now (no values, safe for models). A field that this key does not
    /// open is refused with `crypto`, as [`Vault::fill`] would.
    ///
    /// # Errors
    /// `bad_template`, `malformed_handle`, `too_many_handles`, `bad_target`, `store`.
    pub fn check(&self, b: &Body, template: &str, target: &str) -> Result<TemplateCheck, String> {
        self.check_at(b, template, target, now_ms())
    }

    /// [`Vault::check`] at `now`.
    ///
    /// # Errors
    /// As [`Vault::check`].
    pub fn check_at(&self, b: &Body, template: &str, target: &str, now: i64) -> Result<TemplateCheck, String> {
        if !valid_target(target, false) {
            return Err("bad_target".into());
        }
        let r = b.stores()?;
        let mut c = TemplateCheck::default();
        for h in handles(template)? {
            // The value is opened to see that the key fits, and dropped.
            let fits = |(ready, s): (bool, Sealed)| self.open_value(&h, &s).map(|_| (ready, ()));
            match Self::decide(r, &h, target, now).and_then(fits) {
                Ok((true, _)) => c.ready.push(h),
                Ok((false, _)) => c.needs_approval.push(h),
                Err(e) if e == "store" => return Err(e),
                Err(e) => c.refused.push((h, e)),
            }
        }
        Ok(c)
    }

    /// Executor only: replaces every `{vault:name}` in `template` with its value for `target`. All or nothing:
    /// any refused handle refuses the whole template and nothing is returned. Every decision is logged without
    /// values, as one journal record per fill.
    ///
    /// # Errors
    /// `bad_template`, `malformed_handle`, `too_many_handles`, `bad_target`, `unknown_field`, `not_allowed`,
    /// `rate_limited`, `needs_approval`, `crypto` (tampered field or wrong key), `store`, body write errors.
    pub fn fill(&self, b: &mut Body, template: &str, target: &str, approved: bool) -> Result<String, String> {
        self.fill_at(b, template, target, approved, now_ms())
    }

    /// [`Vault::fill`] at `now`.
    ///
    /// # Errors
    /// As [`Vault::fill`].
    pub fn fill_at(
        &self,
        b: &mut Body,
        template: &str,
        target: &str,
        approved: bool,
        now: i64,
    ) -> Result<String, String> {
        if !valid_target(target, false) {
            return Err("bad_target".into());
        }
        let names = handles(template)?;
        let mut values = Vec::with_capacity(names.len());
        let mut failed: Option<(String, String)> = None;
        {
            let r = b.stores()?;
            for n in &names {
                let res = Self::decide(r, n, target, now).and_then(|(ready, s)| {
                    if !ready && !approved {
                        return Err("needs_approval".to_string());
                    }
                    self.open_value(n, &s)
                });
                match res {
                    Ok(v) => values.push(v),
                    Err(e) => {
                        failed = Some((n.clone(), e));
                        break;
                    }
                }
            }
        }
        if let Some((n, e)) = failed {
            // SECURITY: the refusal is logged (name, target, outcome), never a value (CWE-532, NIST AU-2).
            self.log(b, now, target, vec![(n, e.clone())], &[])?;
            return Err(e);
        }
        let mut out = String::with_capacity(template.len());
        let mut rest = template;
        for (n, v) in names.iter().zip(&values) {
            let tag = format!("{{vault:{n}}}");
            let i = rest.find(&tag).ok_or("bad_template")?;
            out.push_str(&rest[..i]);
            out.push_str(v);
            rest = &rest[i + tag.len()..];
        }
        out.push_str(rest);
        let entries = names.iter().map(|n| (n.clone(), "ok".to_string())).collect();
        self.log(b, now, target, entries, &names)?;
        Ok(out)
    }

    /// Writes one fill's log and, for successes, each field's rate times, as one journal record.
    fn log(&self, b: &mut Body, now: i64, target: &str, e: Vec<(String, String)>, ok: &[String]) -> Result<(), String> {
        b.stores_change(|r| {
            let id = get_as::<i64>(r, KIND_META, "ids")?.unwrap_or(0) + 1;
            let mut sets = vec![
                RecSet::put(
                    KIND_USE,
                    &format!("{id:020}"),
                    to_value(&UseLog {
                        at: now,
                        target: target.into(),
                        e,
                    })?,
                ),
                RecSet::put(KIND_META, "ids", serde_json::json!(id)),
            ];
            let mut per: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
            for n in ok {
                *per.entry(n.as_str()).or_default() += 1;
            }
            for (n, k) in per {
                let mut times: Vec<i64> = get_as(r, KIND_RATE, n)?.unwrap_or_default();
                // Keep only the last 24 hours, then the newest 1,064 (cap 1,000 plus one template): bounded record.
                times.retain(|t| *t >= now - DAY_MS);
                times.extend(std::iter::repeat_n(now, k));
                let excess = times.len().saturating_sub(1000 + MAX_HANDLES);
                times.drain(..excess);
                sets.push(RecSet::put(KIND_RATE, n, to_value(&times)?));
            }
            Ok(((), sets))
        })
    }

    fn open_value(&self, name: &str, s: &Sealed) -> Result<String, String> {
        let nonce: [u8; NONCE_LEN] = unhex(&s.nonce)
            .and_then(|n| n.try_into().ok())
            .ok_or_else(|| "crypto".to_string())?;
        let mut ct = unhex(&s.ct).ok_or_else(|| "crypto".to_string())?;
        // SECURITY: GCM tag check; a tampered field, a moved field or a wrong key fails closed (CWE-353).
        let plain = self
            .key
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(name.as_bytes()), &mut ct)
            .map_err(|_| "crypto".to_string())?;
        String::from_utf8(plain.to_vec()).map_err(|_| "crypto".to_string())
    }

    /// Names of fields whose value (4 bytes or longer) appears in `text`, case-insensitively. Use it on model
    /// transcripts, logs and packs before they leave the machine: a non-empty result is a leak.
    ///
    /// # Errors
    /// `store`, `crypto`, body read errors.
    pub fn leak_scan(&self, b: &Body, text: &str) -> Result<Vec<String>, String> {
        let hay = text.to_lowercase();
        let mut hits = Vec::new();
        for (name, v) in b.stores()?.scan(KIND, "", usize::MAX) {
            let s: Sealed = serde_json::from_value(v).map_err(|_| "store".to_string())?;
            let val = self.open_value(&name, &s)?;
            if val.len() >= 4 && hay.contains(&val.to_lowercase()) {
                hits.push(name);
            }
        }
        Ok(hits)
    }

    /// The use log (no values), newest first, at most `limit` rows (capped at 10,000): (name, target, at_ms,
    /// outcome), as embodb `uses`.
    ///
    /// # Errors
    /// `store`, body read errors.
    pub fn uses(&self, b: &Body, limit: usize) -> Result<Vec<(String, String, i64, String)>, String> {
        let cap = limit.min(10_000);
        let mut out = Vec::new();
        let logs = b.stores()?.scan(KIND_USE, "", usize::MAX);
        for (_, v) in logs.into_iter().rev() {
            if out.len() >= cap {
                break;
            }
            let l: UseLog = serde_json::from_value(v).map_err(|_| "store".to_string())?;
            for (n, o) in l.e.into_iter().rev() {
                if out.len() >= cap {
                    break;
                }
                out.push((n, l.target.clone(), l.at, o));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(std::path::PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("nxdb-vault-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Tmp(d)
    }
    fn pol(allow: &[&str], ask: bool, max: u32) -> Policy {
        Policy {
            allow: allow.iter().map(|s| s.to_string()).collect(),
            ask_first: ask,
            max_per_day: max,
        }
    }

    /// nexus-embodb's EMB-17 flow on a body: blind fill, policies, all-or-nothing, rate cap, leak scan, use log,
    /// and no plain value in any body file.
    #[test]
    fn key_sources_credential_sealed_and_clear() {
        let t = tmp("keysrc");
        let body_dir = t.0.join("body");
        let keys = t.0.join("keys");
        // New key: sealed only where the OS can seal, else the owner-only clear file.
        let k1 = load_or_create_key_from(&keys, &body_dir, None).unwrap();
        assert_eq!(keys.join(VAULT_KEY_SEALED_FILE).exists(), crate::keyseal::available());
        assert_eq!(keys.join(VAULT_KEY_FILE).exists(), !crate::keyseal::available());
        assert_eq!(load_or_create_key_from(&keys, &body_dir, None).unwrap(), k1);
        #[cfg(unix)]
        if !crate::keyseal::available() {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(keys.join(VAULT_KEY_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "clear key must be owner-only");
            let folder = std::fs::metadata(&keys).unwrap().permissions().mode();
            assert_eq!(folder & 0o777, 0o700, "a key folder made here is owner-only too");
        }
        // The read-only lookup finds the same key and never creates one.
        assert_eq!(load_key_from(&keys, &body_dir, None).unwrap(), k1);
        let empty = t.0.join("empty-keys");
        assert_eq!(load_key_from(&empty, &body_dir, None).unwrap_err(), "no_key");
        assert!(!empty.exists(), "load_key must not create anything");
        // A systemd credential wins over the key folder; a folder without the credential falls through.
        let cred = t.0.join("creds");
        std::fs::create_dir_all(&cred).unwrap();
        assert_eq!(load_or_create_key_from(&keys, &body_dir, Some(&cred)).unwrap(), k1);
        std::fs::write(cred.join(VAULT_KEY_CREDENTIAL), [9u8; 32]).unwrap();
        assert_eq!(
            load_or_create_key_from(&keys, &body_dir, Some(&cred)).unwrap(),
            [9u8; 32]
        );
        // Wrong length credential, or a credential folder inside the body: refused, not skipped.
        std::fs::write(cred.join(VAULT_KEY_CREDENTIAL), [9u8; 31]).unwrap();
        assert_eq!(
            load_or_create_key_from(&keys, &body_dir, Some(&cred)).unwrap_err(),
            "bad_key"
        );
        assert_eq!(
            load_or_create_key_from(&keys, &body_dir, Some(&body_dir.join("c"))).unwrap_err(),
            "key_in_body"
        );
        // A sealed file that does not open for this user (or on a platform without sealing) is refused.
        let other = t.0.join("other-keys");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join(VAULT_KEY_SEALED_FILE), b"not a sealed blob").unwrap();
        assert_eq!(load_or_create_key_from(&other, &body_dir, None).unwrap_err(), "bad_key");
        // Migration: a clear key from before sealing keeps working (and is sealed + removed where possible).
        let old = t.0.join("old-keys");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join(VAULT_KEY_FILE), [5u8; 32]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let (f, mode) = (old.join(VAULT_KEY_FILE), std::fs::Permissions::from_mode);
            // A key other accounts can read is refused and left as it is, by the read-only lookup too.
            std::fs::set_permissions(&f, mode(0o644)).unwrap();
            assert_eq!(
                load_or_create_key_from(&old, &body_dir, None).unwrap_err(),
                "key_not_private"
            );
            assert_eq!(load_key_from(&old, &body_dir, None).unwrap_err(), "key_not_private");
            assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o644);
            std::fs::set_permissions(&f, mode(0o600)).unwrap();
        }
        assert_eq!(load_or_create_key_from(&old, &body_dir, None).unwrap(), [5u8; 32]);
        assert_eq!(old.join(VAULT_KEY_FILE).exists(), !crate::keyseal::available());
        assert_eq!(load_or_create_key_from(&old, &body_dir, None).unwrap(), [5u8; 32]);
        #[cfg(unix)]
        {
            // A link is never followed (CWE-59).
            let ln = t.0.join("link-keys");
            std::fs::create_dir_all(&ln).unwrap();
            std::os::unix::fs::symlink(keys.join(VAULT_KEY_FILE), ln.join(VAULT_KEY_FILE)).unwrap();
            assert_eq!(load_or_create_key_from(&ln, &body_dir, None).unwrap_err(), "bad_key");
        }
        // A new key never lands in the body, not even through `..` or a link. A key that is already there opens.
        let inner = body_dir.join("keys");
        let around = keys.join("..").join(body_dir.file_name().unwrap()).join("keys");
        assert_eq!(
            load_or_create_key_from(&around, &body_dir, None).unwrap_err(),
            "key_in_body"
        );
        assert!(!inner.join(VAULT_KEY_FILE).exists(), "no key was written");
        #[cfg(unix)]
        {
            let ln = t.0.join("link-to-body");
            std::os::unix::fs::symlink(&inner, &ln).unwrap();
            assert_eq!(
                load_or_create_key_from(&ln, &body_dir, None).unwrap_err(),
                "key_in_body"
            );
            write_new_private(&inner.join(VAULT_KEY_FILE), &[7u8; 32]).unwrap();
            assert_eq!(load_or_create_key_from(&ln, &body_dir, None).unwrap(), [7u8; 32]);
        }
    }

    #[test]
    fn emb17_blind_fill_policies_and_no_plain_value_on_disk() {
        let t = tmp("flow");
        let body_dir = t.0.join("body");
        let key = load_or_create_key(&t.0.join("keys"), &body_dir).unwrap();
        assert_eq!(
            load_or_create_key(&t.0.join("keys"), &body_dir).unwrap(),
            key,
            "same key on reload"
        );
        assert_eq!(
            load_or_create_key(&body_dir.join("k"), &body_dir).unwrap_err(),
            "key_in_body"
        );
        let v = Vault::new(&key).unwrap();
        let mut b = Body::create(&body_dir).unwrap();
        v.put(
            &mut b,
            "address.home.street",
            "12 Quiet Lane",
            &pol(&["site:*.shop.example"], false, 3),
        )
        .unwrap();
        v.put(&mut b, "card.expiry", "11/29", &pol(&["app:wallet"], true, 5))
            .unwrap();
        let tpl = "Street: {vault:address.home.street}";
        assert_eq!(
            v.fill_at(&mut b, tpl, "site:www.shop.example", false, 1_000).unwrap(),
            "Street: 12 Quiet Lane"
        );
        assert_eq!(
            v.fill_at(&mut b, tpl, "site:shop.example", false, 1_001).unwrap_err(),
            "not_allowed"
        );
        assert_eq!(
            v.fill_at(&mut b, tpl, "site:evilshop.example", false, 1_002)
                .unwrap_err(),
            "not_allowed"
        );
        let both = "{vault:card.expiry} {vault:address.home.street}";
        assert_eq!(
            v.fill_at(&mut b, both, "app:wallet", true, 1_003).unwrap_err(),
            "not_allowed",
            "all or nothing"
        );
        assert_eq!(
            v.fill_at(&mut b, "{vault:card.expiry}", "app:wallet", false, 1_004)
                .unwrap_err(),
            "needs_approval"
        );
        assert_eq!(
            v.fill_at(&mut b, "{vault:card.expiry}", "app:wallet", true, 1_005)
                .unwrap(),
            "11/29"
        );
        let c = v
            .check_at(&b, "{vault:card.expiry}{vault:nope}", "app:wallet", 1_006)
            .unwrap();
        assert_eq!((c.needs_approval.len(), c.refused[0].1.as_str()), (1, "unknown_field"));
        v.fill_at(&mut b, tpl, "site:a.shop.example", false, 2_000).unwrap();
        v.fill_at(&mut b, tpl, "site:a.shop.example", false, 3_000).unwrap();
        assert_eq!(
            v.fill_at(&mut b, tpl, "site:a.shop.example", false, 4_000).unwrap_err(),
            "rate_limited"
        );
        // A day later the cap has room again.
        v.fill_at(&mut b, tpl, "site:a.shop.example", false, 1_000 + DAY_MS + 1)
            .unwrap();
        assert_eq!(
            v.handles_leak(&b, "my street is 12 QUIET lane"),
            ["address.home.street"]
        );
        let log = v.uses(&b, 3).unwrap();
        assert_eq!(
            log[0],
            (
                "address.home.street".into(),
                "site:a.shop.example".into(),
                1_000 + DAY_MS + 1,
                "ok".into()
            )
        );
        assert_eq!(log[1].3, "rate_limited");
        drop(b);
        // SECURITY: no body file holds a plain value (journal and checkpoint carry ciphertext only).
        for e in std::fs::read_dir(&body_dir).unwrap().flatten() {
            let bytes = std::fs::read(e.path()).unwrap_or_default();
            assert!(
                !bytes.windows(13).any(|w| w == b"12 Quiet Lane"),
                "{}",
                e.path().display()
            );
        }
        let mut b = Body::open_rw(&body_dir).unwrap();
        let l = v.list_at(&b, 4_000).unwrap();
        assert_eq!(
            l.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
            ["address.home.street", "card.expiry"]
        );
        assert_eq!(l[0].uses_today, 3);
        assert!(v.forget_exact(&mut b, "card.expiry").unwrap());
        assert!(!v.forget(&mut b, "card.expiry").unwrap());
        assert_eq!(
            v.fill_at(&mut b, "{vault:card.expiry}", "app:wallet", true, 5_000)
                .unwrap_err(),
            "unknown_field"
        );
    }

    #[test]
    fn the_key_of_another_body_is_refused_once_there_are_fields() {
        let t = tmp("other-key");
        std::fs::create_dir_all(&t.0).unwrap();
        let (a, c) = (t.0.join("a"), t.0.join("c"));
        let (ka, kc) = (t.0.join("ka"), t.0.join("kc"));
        let mut b1 = Body::create(&a).unwrap();
        let mut b2 = Body::create(&c).unwrap();
        let v1 = load_or_first_key(&b1, &ka, &a).unwrap();
        v1.put(&mut b1, "a.b", "value one", &pol(&["app:x"], false, 5)).unwrap();
        let v2 = load_or_first_key(&b2, &kc, &c).unwrap();
        v2.put(&mut b2, "a.b", "value two", &pol(&["app:x"], false, 5)).unwrap();
        assert!(load_or_first_key(&b1, &ka, &a).is_ok());
        assert_eq!(load_or_first_key(&b1, &kc, &a).err().unwrap(), "wrong_key");
        // A body whose fields were stored under two keys: each key opens it, and `check` says which field it cannot fill.
        v2.put(&mut b1, "c.d", "value three", &pol(&["app:x"], false, 5))
            .unwrap();
        for (dir, ready, refused) in [(&ka, "a.b", "c.d"), (&kc, "c.d", "a.b")] {
            let v = load_or_first_key(&b1, dir, &a).unwrap();
            let got = v.check(&b1, "{vault:a.b}{vault:c.d}", "app:x").unwrap();
            assert_eq!(got.ready, [ready]);
            assert_eq!(got.refused, [(refused.to_string(), "crypto".to_string())]);
        }
        // A body without fields has nothing that a key must fit.
        let e = t.0.join("e");
        assert!(load_or_first_key(&Body::create(&e).unwrap(), &ka, &e).is_ok());
    }

    #[test]
    fn handles_policies_wrong_key_and_moved_ciphertext_fail_closed() {
        assert_eq!(handles("a vault:x.y b").unwrap_err(), "malformed_handle");
        assert_eq!(handles("{vault:Bad}").unwrap_err(), "bad_template");
        assert_eq!(handles("{vault:a").unwrap_err(), "bad_template");
        assert_eq!(handles(&"{vault:a}".repeat(65)).unwrap_err(), "too_many_handles");
        assert!(!valid_target("site:*.x.com", false) && valid_target("site:*.x.com", true));
        assert!(!valid_target("site:X.com", false) && !valid_target("ftp:x", false));
        let t = tmp("bad");
        let mut b = Body::create(&t.0).unwrap();
        let v = Vault::new(&[7u8; 32]).unwrap();
        let seq = b.status().unwrap().seq;
        assert_eq!(
            v.put(&mut b, "a..b", "v", &pol(&["app:x"], false, 1)).unwrap_err(),
            "bad_name"
        );
        assert_eq!(
            v.put(&mut b, "a", "", &pol(&["app:x"], false, 1)).unwrap_err(),
            "bad_value"
        );
        assert_eq!(
            v.put(&mut b, "a", "v\0", &pol(&["app:x"], false, 1)).unwrap_err(),
            "bad_value"
        );
        assert_eq!(v.put(&mut b, "a", "v", &pol(&[], false, 1)).unwrap_err(), "bad_policy");
        assert_eq!(
            v.put(&mut b, "a", "v", &pol(&["app:x"], false, 0)).unwrap_err(),
            "bad_policy"
        );
        assert_eq!(
            v.put(&mut b, "a", "v", &pol(&["app:x y"], false, 1)).unwrap_err(),
            "bad_policy"
        );
        assert_eq!(b.status().unwrap().seq, seq, "refused puts write nothing");
        v.put(&mut b, "a", "secret-a", &pol(&["app:x"], false, 9)).unwrap();
        v.put(&mut b, "b", "secret-b", &pol(&["app:x"], false, 9)).unwrap();
        // Wrong key: the GCM tag fails.
        let w = Vault::new(&[8u8; 32]).unwrap();
        assert_eq!(w.fill_at(&mut b, "{vault:a}", "app:x", false, 1).unwrap_err(), "crypto");
        // A ciphertext moved to another field fails (the name is associated data).
        let moved = b.stores().unwrap().get(KIND, "a").unwrap();
        b.stores_write(vec![RecSet::put(KIND, "b", moved)]).unwrap();
        assert_eq!(v.fill_at(&mut b, "{vault:b}", "app:x", false, 2).unwrap_err(), "crypto");
        assert_eq!(v.fill_at(&mut b, "{vault:a}", "app:x", false, 3).unwrap(), "secret-a");
    }

    impl Vault {
        fn handles_leak(&self, b: &Body, text: &str) -> Vec<String> {
            self.leak_scan(b, text).unwrap()
        }
    }
}
