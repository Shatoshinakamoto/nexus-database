// =============================================================================
// File: crates/nxdb/src/snapshot.rs
// Purpose: NXDB-57, sharing a store read-only (plan sections 2.9, 2.11, 2.14; DBA-11 / DBA-12 of the `.dbrt` plan).
//          A **snapshot** is a frozen copy of one store generation in a new folder plus `snapshot.nxdbp`, a manifest
//          partition that lists every file with its size, SHA-256 and (partition files) Merkle root, optionally
//          signed with the NXDB-10b Ed25519 key (`snapshot.nxdbp.sig`). Three ways to use one:
//            * remote mirror (`open_remote`): a reader fetches the manifest, checks it against a trusted key or a
//              pinned root, fetches the router and the sliced sketch, and then fetches only the partitions a query
//              routes to, by byte range, each checked against the manifest before the store may open it;
//            * pull (`pull`): a replica / peer import copies every file, checks each one, and publishes the folder
//              only when all passed (the result is itself a snapshot, so a peer can serve it on: mesh sharing);
//            * server (snapshot_server.rs): range reads of listed files plus `query` and `context` routes.
//          Sources of bytes are behind [`RangeSource`]: a local folder (a peer's disk, a USB copy, tests) or the
//          snapshot server over HTTP (loopback only here; a TLS terminator / tunnel carries it further, plan O-1).
//          Per-token remote weights are out on purpose (owner decision O-2, DBA-12): this moves whole partitions
//          or whole per-prompt contexts, never per-token data.
// Inputs:  a store folder (operator), a new snapshot folder path, a key folder (operator), trusted public keys or a
//          pinned root (operator), manifest / signature / file bytes from a source (UNTRUSTED: capped, verified).
// Outputs: snapshot folders, mirror cache folders, pull folders (all new paths or content-addressed), JSON reports.
// Security controls:
//   - Integrity (NIST SI-7, CWE-345, CWE-353, CWE-354): every listed file has its SHA-256 over all its bytes, so a
//     single changed byte anywhere (also in padding a partition root does not cover) is refused; partition files
//     also have their Merkle root checked against the manifest, and the store checks the router's root for each
//     partition again on open and every chunk on read. A file is published only after its checks passed, through
//     a temp file and a no-clobber publish (CWE-367); a failed fetch leaves nothing behind.
//   - Authenticity (CWE-347, NIST IA-9): deny by default. A remote open or pull needs trusted Ed25519 keys (the
//     manifest's signature is checked with sign.rs) or the manifest root pinned out of band.
//   - Paths (CWE-22, CWE-59): only allow-listed names are ever listed, requested or written: `router.nxdbp`,
//     `sketch-sliced.nxdbp` and `parts/pNNNNNN.nxdbp`; links and other special files are refused when copying or
//     serving; a mirror's folder is named by the manifest root (hex), never by text from the source.
//   - Privacy (CWE-359): a snapshot holds only what answers queries; the id index, edit history, research cache,
//     imports and journals are never copied (they can hold private links or edit history).
//   - SSRF (CWE-918): the HTTP source accepts only `http://` URLs whose host is a loopback IP literal or
//     `localhost` (mapped to 127.0.0.1 without DNS), no user info, query or fragment, never follows redirects.
//   - Caps (CWE-400, CWE-770): manifest JSON 256 MiB, 1,000,000 files, one range request at most 8 MiB, HTTP
//     response head 16 KiB, connect 5 s and read 30 s timeouts; every length is checked before allocating.
//   - Errors are short and never contain file contents (CWE-209).
// Limits (honest): plain HTTP only, bound to loopback (TLS 1.3 / HTTP/2 with accounts is NXDB-64); one fetch at a
//          time per mirror (a mutex); a mirror cache is not evicted (it is at most the snapshot's size).
// Dependencies: partition.rs, sign.rs, sliced.rs, store.rs; serde, serde_json, sha2 (pinned). No new dependency.
// =============================================================================

use crate::partition::{self, PartitionReader, PartitionWriter, SegmentKind};
use crate::sign;
use crate::store::{self, PartFetch, Store};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Manifest file name inside a snapshot folder.
pub const MANIFEST_FILE: &str = "snapshot.nxdbp";
/// Detached signature of the manifest (sign.rs format).
pub const SIG_FILE: &str = "snapshot.nxdbp.sig";
/// Manifest format label (JSON field and partition attribute `snapshot_format`).
pub const FORMAT: &str = "nxdb-snapshot-v1";
/// The JSON segment inside the manifest partition.
const SEGMENT: &str = "snapshot/json";
/// Partition files that a store keeps beside `parts/` for its owner only: the edits (texts), the id index, the lesson
/// memory (texts), the research cache (links and texts) and the import list (names). A snapshot never carries them, and
/// `nxdb serve` never hands them out. A new file of that kind belongs in this list.
pub const PRIVATE_FILES: [&str; 5] = [
    store::EDITS_FILE,
    store::IDS_FILE,
    crate::lessons::LESSONS_FILE,
    store::RESEARCH_FILE,
    store::IMPORTS_FILE,
];
/// Attribute of the manifest partition (since 2026-12-26): how many edits the store had had when the snapshot was made. A
/// snapshot carries no edit log, so `store log` in a pulled store needs it to know which edits have no entry. Older nxdb
/// programs ignore it.
const GENERATION_ATTR: &str = "edits_generation";
/// Top-level store files a snapshot carries (allow-list; everything else of a store stays private).
pub const TOP_FILES: [&str; 2] = ["router.nxdbp", crate::sliced::SLICED_FILE];
/// Largest manifest JSON.
const MAX_MANIFEST_JSON: u64 = 256 << 20;
/// Largest manifest file fetched from a source.
pub const MAX_MANIFEST_FILE: u64 = MAX_MANIFEST_JSON + (16 << 20);
/// Most files in one snapshot.
const MAX_FILES: usize = 1_000_000;
/// Largest single listed file (a partition's documents are capped at 1 GiB; routers well below).
const MAX_FILE_BYTES: u64 = 4 << 30;
/// Largest byte range one request asks for or a server answers.
pub const MAX_RANGE: u64 = 8 << 20;
/// Largest HTTP response head.
const MAX_HEAD: usize = 16 << 10;
/// Cap of the body of an error answer (a short JSON text).
const MAX_ERROR_BODY: u64 = 4 << 10;
/// Largest JSON response body the HTTP client accepts (context / query answers).
pub const MAX_JSON_RESPONSE: u64 = 16 << 20;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// How long one request may go on asking a server that is busy (answer 429, or 503 with a time to wait), from its first
/// byte on: no wait begins that would end later. The server's budget is counted in windows of one minute, so a little more
/// than one window always reaches the next one. The time of the last answer itself is not in it (see [`IO_TIMEOUT`]).
///
/// SECURITY: bounded, so a server that is always busy cannot hold a question for ever (CWE-400, CWE-835).
const BUSY_WAIT: Duration = Duration::from_secs(75);
/// Shortest wait before a request is sent again, also when the server says 0 seconds, so there are at most 75 repeats.
const BUSY_MIN: Duration = Duration::from_secs(1);

/// One listed file of a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapFile {
    /// `router.nxdbp`, `sketch-sliced.nxdbp` or `parts/pNNNNNN.nxdbp`.
    pub path: String,
    pub bytes: u64,
    /// SHA-256 of every byte of the file (64 lowercase hex).
    pub sha256: String,
    /// Merkle root of the partition (every listed file is a partition file).
    pub root: String,
}

/// A snapshot manifest (`nxdb-snapshot-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    /// Free text naming the snapshot (sign.rs label rules).
    pub label: String,
    pub created_unix_ms: u64,
    /// Root of the store's router (the store's own root of trust).
    pub router_root: String,
    pub files: Vec<SnapFile>,
}

impl Manifest {
    /// Sum of listed file sizes.
    pub fn total_bytes(&self) -> u64 {
        self.files.iter().fold(0u64, |a, f| a.saturating_add(f.bytes))
    }
}

/// What `create` wrote.
#[derive(Debug, Clone, Serialize)]
pub struct CreateReport {
    pub snapshot: String,
    /// Merkle root of `snapshot.nxdbp`: the snapshot's identity (pin it, or trust the signer).
    pub snapshot_root: String,
    pub router_root: String,
    pub files: usize,
    pub bytes: u64,
    /// The sliced sketch was built for the snapshot (the store had none).
    pub sliced_built: bool,
    /// Public key of the signer, when signed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_by: Option<String>,
    pub seconds: f64,
}

/// How a reader decides to trust a snapshot (deny by default: one of the two is required).
#[derive(Debug, Clone)]
pub enum Trust {
    /// Trusted Ed25519 public keys: the manifest must carry a valid signature by one of them.
    Keys(Vec<[u8; 32]>),
    /// The manifest's Merkle root, learned out of band.
    Pin(String),
}

fn now_ms() -> u64 {
    sign::now_ms()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// True for a path a snapshot may list: a top-level allow-listed file or `parts/pNNNNNN.nxdbp`.
///
/// Security: the only names ever joined to a folder path (CWE-22).
pub fn valid_listed_path(p: &str) -> bool {
    TOP_FILES.contains(&p) || p.strip_prefix("parts/").is_some_and(store::is_part_file)
}

/// Structural checks of a manifest read from anywhere (CWE-20).
fn check(m: &Manifest) -> Result<(), String> {
    if m.format != FORMAT {
        return Err("not an nxdb snapshot manifest".into());
    }
    if !sign::valid_label(&m.label) && !m.label.is_empty() {
        return Err("snapshot label not allowed".into());
    }
    if !is_hex64(&m.router_root) {
        return Err("bad router root".into());
    }
    if m.files.len() > MAX_FILES {
        return Err("too many files".into());
    }
    let mut seen = std::collections::HashSet::new();
    for f in &m.files {
        if !valid_listed_path(&f.path) {
            return Err("a listed file name is not allowed".into());
        }
        if !seen.insert(f.path.as_str()) {
            return Err("a file is listed twice".into());
        }
        if !is_hex64(&f.sha256) || !is_hex64(&f.root) || f.bytes > MAX_FILE_BYTES {
            return Err("bad file entry".into());
        }
    }
    for t in TOP_FILES {
        if !seen.contains(t) {
            return Err(format!("the manifest does not list {t}"));
        }
    }
    let router = m
        .files
        .iter()
        .find(|f| f.path == "router.nxdbp")
        .map(|f| f.root.as_str());
    if router != Some(m.router_root.as_str()) {
        return Err("router root differs from the router's entry".into());
    }
    Ok(())
}

/// Reads and checks a manifest partition. Returns the manifest and the file's Merkle root.
pub fn read_manifest(path: &Path) -> Result<(Manifest, String), String> {
    let mut r = PartitionReader::open(path).map_err(|_| "snapshot manifest is not a valid partition".to_string())?;
    if r.manifest().attrs.get("snapshot_format").map(String::as_str) != Some(FORMAT) {
        return Err("not an nxdb snapshot manifest".into());
    }
    let root = r.manifest().root.clone();
    let len = r
        .segment(SEGMENT)
        .map(|s| s.length)
        .ok_or("snapshot manifest has no JSON")?;
    if len > MAX_MANIFEST_JSON {
        return Err("snapshot manifest too large".into());
    }
    // SECURITY: chunk-verified read, length capped before allocating (CWE-400, CWE-354).
    let json = r
        .read_range(SEGMENT, 0, len, MAX_MANIFEST_JSON)
        .map_err(|_| "snapshot manifest does not verify".to_string())?;
    let m: Manifest = serde_json::from_slice(&json).map_err(|_| "snapshot manifest is not valid JSON".to_string())?;
    check(&m)?;
    Ok((m, root))
}

/// Where the store in a folder came from, when the folder is a snapshot or was pulled from one.
pub(crate) struct Origin {
    /// Edits the store had had when the snapshot was made. None: a snapshot made before 2026-12-26, which does not say.
    pub generation: Option<u64>,
    /// Root of the router in the snapshot.
    pub router_root: String,
}

/// Reads [`Origin`] from the manifest in `dir`. None: no manifest there, or one that does not pass its checks.
pub(crate) fn origin(dir: &Path) -> Option<Origin> {
    let path = dir.join(MANIFEST_FILE);
    let (m, root) = read_manifest(&path).ok()?;
    // SECURITY: the attribute is covered by the manifest's root like the list of files (CWE-345).
    let r = PartitionReader::open(&path)
        .ok()
        .filter(|r| r.manifest().root == root)?;
    let generation = r.manifest().attrs.get(GENERATION_ATTR).and_then(|g| g.parse().ok());
    Some(Origin {
        generation,
        router_root: m.router_root,
    })
}

/// Streams `src` to the new file `dest` (create_new), returning (bytes, SHA-256 hex). The file is synced.
fn copy_hashing(src: &Path, dest: &Path) -> Result<(u64, String), String> {
    let mut i = File::open(src).map_err(|_| format!("cannot read {}", src.display()))?;
    // SECURITY: create_new never replaces or follows an existing name (CWE-59, CWE-367).
    let mut o = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map_err(|_| format!("cannot write {}", dest.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let k = i.read(&mut buf).map_err(|_| format!("cannot read {}", src.display()))?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        o.write_all(&buf[..k])
            .map_err(|_| format!("cannot write {}", dest.display()))?;
        n += k as u64;
    }
    o.sync_all().map_err(|_| format!("cannot write {}", dest.display()))?;
    Ok((n, partition::hex(&h.finalize())))
}

/// SHA-256 of a file's bytes and its length.
fn sha256_file(p: &Path) -> Result<(u64, String), String> {
    let mut f = File::open(p).map_err(|_| format!("cannot read {}", p.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let k = f.read(&mut buf).map_err(|_| format!("cannot read {}", p.display()))?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    Ok((n, partition::hex(&h.finalize())))
}

/// A regular file that is not a link (CWE-59).
fn regular_file(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file())
}

/// Writes the manifest partition to the new path `dest`; returns its root. `generation`: the edits the store has had.
fn write_manifest(dest: &Path, m: &Manifest, generation: u64) -> Result<String, String> {
    let json = serde_json::to_vec(m).map_err(|e| e.to_string())?;
    if json.len() as u64 > MAX_MANIFEST_JSON {
        return Err("snapshot manifest larger than 256 MiB".into());
    }
    let reserve = 16 * 1024 + (json.len() as u64 >> 20) * 80;
    let mut w = PartitionWriter::create(dest, 1 << 20, reserve).map_err(|e| e.to_string())?;
    w.set_attr("snapshot_format", FORMAT);
    w.set_attr(GENERATION_ATTR, &generation.to_string());
    w.add_segment(
        SEGMENT,
        SegmentKind::Meta,
        BTreeMap::new(),
        &mut &json[..],
        json.len() as u64,
    )
    .map_err(|e| e.to_string())?;
    Ok(w.finish().map_err(|e| e.to_string())?.root)
}

/// NXDB-57: makes a snapshot of the store at `store_dir` in the NEW folder `out`.
///
/// The store must use the v2 router and have no teach / forget edits in force (`nxdb store compact` folds them):
/// then the router alone names every partition and its root, and the snapshot can be opened without reading any
/// partition. Copies `router.nxdbp`, `sketch-sliced.nxdbp` (built in the copy when the store has none) and every
/// partition file under the store's edit lock, fully verifies each copy, opens the copy as a store once, then writes
/// the manifest and, with `key_dir`, signs it.
///
/// # Errors
/// An existing `out`, a store that is not v2, has edits in force or has partitions on the warm or archive tier, a link or
/// unfinished write in `parts/`, a partition that does not verify, or a write failure (the half-made folder is then
/// removed).
///
/// # Security
/// Only allow-listed files are copied (no id index, history or research cache: CWE-359); links refused (CWE-59);
/// every partition verified before it is listed (a corrupt file is never signed, NIST SI-7); new files only.
pub fn create(store_dir: &Path, out: &Path, label: &str, key_dir: Option<&Path>) -> Result<CreateReport, String> {
    let t0 = Instant::now();
    if !label.is_empty() && !sign::valid_label(label) {
        return Err("label: up to 128 letters, digits, space and ._:-@/".into());
    }
    // A folder without a store is said in words, as every other command does.
    let rr = store::open_router(store_dir)?;
    if rr.manifest().attrs.get("store_format").map(String::as_str) != Some(store::STORE_FORMAT) {
        return Err("not an nxdb store".into());
    }
    if rr.manifest().attrs.get("router_format").map(String::as_str) != Some(store::ROUTER_FORMAT) {
        return Err("the store uses the v1 router; run `nxdb store compact` once, then snapshot it".into());
    }
    drop(rr);
    // SECURITY: never adopt an existing folder (CWE-59, CWE-367): the snapshot is written only into a folder made
    // here.
    std::fs::create_dir(out).map_err(|_| format!("cannot create {} (it must not exist)", out.display()))?;
    let res = (|| {
        std::fs::create_dir(out.join("parts")).map_err(|e| e.to_string())?;
        // SECURITY: hold the store's edit lock while copying, so no edit lands between two files (NIST SI-7).
        let _lock = store::edit::lock(store_dir)?;
        // Only `parts/` is copied: a snapshot without the partitions of the other tiers would look complete.
        store::tiers::refuse_if_tiered(store_dir)?;
        if store::edits_in_force(store_dir)? {
            return Err("the store has teach / forget edits in force; run `nxdb store compact` first".to_string());
        }
        let mut names: Vec<String> = Vec::new();
        for e in std::fs::read_dir(store_dir.join("parts")).map_err(|_| "cannot list parts".to_string())? {
            let e = e.map_err(|_| "cannot list parts".to_string())?;
            let n = e.file_name().to_string_lossy().into_owned();
            let md = std::fs::symlink_metadata(e.path()).map_err(|_| "cannot list parts".to_string())?;
            if !md.file_type().is_file() {
                return Err(format!("parts/{n} is a link, folder or special file; refused"));
            }
            if !store::is_part_file(&n) {
                return Err(format!(
                    "parts/{n} is not a partition file name (unfinished write?); refused"
                ));
            }
            names.push(n);
        }
        if names.len() > MAX_FILES {
            return Err("too many partitions".into());
        }
        names.sort();
        let mut todo: Vec<String> = vec!["router.nxdbp".to_string()];
        let sliced_src = store_dir.join(crate::sliced::SLICED_FILE);
        let have_sliced = std::fs::symlink_metadata(&sliced_src).is_ok();
        if have_sliced {
            todo.push(crate::sliced::SLICED_FILE.to_string());
        }
        todo.extend(names.iter().map(|n| format!("parts/{n}")));
        let mut files = Vec::with_capacity(todo.len());
        for p in &todo {
            let src = store_dir.join(p);
            if !regular_file(&src) {
                return Err(format!("{p} is a link or special file; refused"));
            }
            let dst = out.join(p);
            let (bytes, sha256) = copy_hashing(&src, &dst)?;
            files.push(snap_entry(&dst, p, bytes, sha256)?);
        }
        let mut sliced_built = false;
        if !have_sliced {
            crate::sliced::build(out, crate::sliced::DEFAULT_MAX_GROUPS)?;
            let p = crate::sliced::SLICED_FILE;
            let (bytes, sha256) = sha256_file(&out.join(p))?;
            files.push(snap_entry(&out.join(p), p, bytes, sha256)?);
            sliced_built = true;
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let router_root = files
            .iter()
            .find(|f| f.path == "router.nxdbp")
            .map(|f| f.root.clone())
            .ok_or("no router")?;
        // Self-check: the copy opens as a store with the sliced sketch and without reading a partition.
        let generation = Store::open_with(out, 1024, crate::sliced::SlicedUse::Ram)
            .map_err(|e| format!("the copy does not open: {e}"))?
            .generation();
        let m = Manifest {
            format: FORMAT.into(),
            label: label.to_string(),
            created_unix_ms: now_ms(),
            router_root: router_root.clone(),
            files,
        };
        check(&m)?;
        let snapshot_root = write_manifest(&out.join(MANIFEST_FILE), &m, generation)?;
        let signed_by = match key_dir {
            None => None,
            Some(k) => {
                let (key, _) = sign::load_or_create_key(k).map_err(|e| e.to_string())?;
                let s = sign::sign_partition(&out.join(MANIFEST_FILE), &key, label, now_ms(), &out.join(SIG_FILE))
                    .map_err(|e| e.to_string())?;
                Some(s.public_key)
            }
        };
        Ok(CreateReport {
            snapshot: out.display().to_string(),
            snapshot_root,
            router_root,
            files: m.files.len(),
            bytes: m.total_bytes(),
            sliced_built,
            signed_by,
            seconds: t0.elapsed().as_secs_f64(),
        })
    })();
    if res.is_err() {
        // The folder was created by this call: remove the half-made snapshot.
        let _ = std::fs::remove_dir_all(out);
    }
    res
}

/// Listed entry for a copied file: opens and fully verifies the partition (a corrupt file is never listed).
fn snap_entry(dst: &Path, p: &str, bytes: u64, sha256: String) -> Result<SnapFile, String> {
    let mut r = PartitionReader::open(dst).map_err(|e| format!("{p}: {e}"))?;
    r.verify_all().map_err(|e| format!("{p} does not verify: {e}"))?;
    Ok(SnapFile {
        path: p.to_string(),
        bytes,
        sha256,
        root: r.manifest().root.clone(),
    })
}

/// Result of checking a snapshot folder against its manifest.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub snapshot_root: String,
    pub files: usize,
    pub bytes: u64,
    /// Listed files that are missing, changed or links (at most 100 named).
    pub bad: Vec<String>,
    /// Partition files present but not listed (planted; at most 100 named).
    pub unlisted: Vec<String>,
    /// Signer, when trusted keys were given and the signature verified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_by: Option<String>,
    /// What this run did NOT check, one plain sentence each; left out when nothing was skipped, so that `ok` is never
    /// read as more than it says (CWE-347).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_checked: Vec<String>,
    pub seconds: f64,
}

/// Checks a snapshot folder: every listed file present, a regular file, of the listed size and SHA-256; no
/// unlisted partition file; with `trusted` keys, the manifest's signature. Without keys the report says in
/// `not_checked` that nobody's signature was looked at.
///
/// # Security
/// Run by the server before it serves (a changed file is refused at start; clients check every byte anyway).
pub fn verify_dir(dir: &Path, trusted: Option<&[[u8; 32]]>) -> Result<VerifyReport, String> {
    let t0 = Instant::now();
    let (m, root) = read_manifest(&dir.join(MANIFEST_FILE))?;
    let has_sig = std::fs::symlink_metadata(dir.join(SIG_FILE)).is_ok();
    let mut not_checked = Vec::new();
    let signed_by = match trusted {
        // Asked for a signer, but there is no signature: say that, not "i/o error".
        Some(_) if !has_sig => {
            return Err(
                "the snapshot is not signed; ask its maker for the snapshot_root and pass --pin-root HEX".into(),
            )
        }
        Some(keys) => Some(check_signature(&dir.join(MANIFEST_FILE), &dir.join(SIG_FILE), keys)?),
        None => {
            not_checked.push(
                if has_sig {
                    "who made it: the signature file was not checked; pass --trust HEX (the maker's public key) or \
                     --pin-root HEX"
                } else {
                    "who made it: the snapshot is not signed; compare snapshot_root with the one its maker gave you \
                     (--pin-root HEX)"
                }
                .to_string(),
            );
            None
        }
    };
    let mut bad = Vec::new();
    for f in &m.files {
        let p = dir.join(&f.path);
        let ok = regular_file(&p) && sha256_file(&p).is_ok_and(|(n, h)| n == f.bytes && h == f.sha256);
        if !ok && bad.len() < 100 {
            bad.push(f.path.clone());
        }
    }
    let listed: std::collections::HashSet<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
    let mut unlisted = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir.join("parts")) {
        for e in rd.flatten() {
            let n = format!("parts/{}", e.file_name().to_string_lossy());
            if !listed.contains(n.as_str()) && unlisted.len() < 100 {
                unlisted.push(n);
            }
        }
    }
    unlisted.sort();
    Ok(VerifyReport {
        ok: bad.is_empty() && unlisted.is_empty(),
        snapshot_root: root,
        files: m.files.len(),
        bytes: m.total_bytes(),
        bad,
        unlisted,
        signed_by,
        not_checked,
        seconds: t0.elapsed().as_secs_f64(),
    })
}

/// Checks the detached signature `sig` over the manifest at `manifest` with `trusted` keys; returns the signer.
fn check_signature(manifest: &Path, sig: &Path, trusted: &[[u8; 32]]) -> Result<String, String> {
    let s = sign::read_signature(sig).map_err(|e| e.to_string())?;
    // SECURITY: deny by default; only operator-listed keys; signed root must equal the manifest's root (CWE-347).
    let v = sign::verify_signature(manifest, &s, trusted, now_ms()).map_err(|e| e.to_string())?;
    Ok(v.publisher)
}

// ----------------------------------------------------------------------------------------------------------------
// Sources of snapshot bytes
// ----------------------------------------------------------------------------------------------------------------

/// Where snapshot bytes come from. `path` is [`MANIFEST_FILE`], [`SIG_FILE`] or a listed path.
///
/// # Security
/// Implementations return bytes only; every caller treats them as untrusted and checks them against the manifest
/// (CWE-345). `len` is at most [`MAX_RANGE`] for listed files.
pub trait RangeSource: Send + Sync {
    /// The whole manifest or signature file, at most `cap` bytes (None: the source has no such file).
    fn small(&self, path: &str, cap: u64) -> Result<Option<Vec<u8>>, String>;
    /// `len` bytes at `offset` of listed file `path`.
    fn range(&self, path: &str, offset: u64, len: u64) -> Result<Vec<u8>, String>;
}

/// A snapshot folder on a local or mounted disk (a peer's copy, a USB drive, tests).
pub struct DirSource {
    root: PathBuf,
}

impl DirSource {
    /// Source reading from snapshot folder `root`.
    pub fn new(root: &Path) -> DirSource {
        DirSource {
            root: root.to_path_buf(),
        }
    }

    /// Opens an allow-listed name inside the folder, refusing links (CWE-22, CWE-59).
    fn open(&self, path: &str) -> Result<Option<File>, String> {
        if !(path == MANIFEST_FILE || path == SIG_FILE || valid_listed_path(path)) {
            return Err("file name not allowed".into());
        }
        let p = self.root.join(path);
        match std::fs::symlink_metadata(&p) {
            Err(_) => Ok(None),
            Ok(m) if !m.file_type().is_file() => Err("not a regular file".into()),
            Ok(_) => File::open(&p).map(Some).map_err(|_| "cannot read".to_string()),
        }
    }
}

impl RangeSource for DirSource {
    fn small(&self, path: &str, cap: u64) -> Result<Option<Vec<u8>>, String> {
        let Some(f) = self.open(path)? else {
            return Ok(None);
        };
        let mut v = Vec::new();
        f.take(cap + 1)
            .read_to_end(&mut v)
            .map_err(|_| "cannot read".to_string())?;
        if v.len() as u64 > cap {
            return Err("file too large".into());
        }
        Ok(Some(v))
    }

    fn range(&self, path: &str, offset: u64, len: u64) -> Result<Vec<u8>, String> {
        if len > MAX_RANGE {
            return Err("range too large".into());
        }
        let mut f = self.open(path)?.ok_or("no such file")?;
        f.seek(SeekFrom::Start(offset)).map_err(|_| "cannot read".to_string())?;
        let mut v = vec![0u8; len as usize];
        f.read_exact(&mut v).map_err(|_| "short read".to_string())?;
        Ok(v)
    }
}

/// The snapshot server (snapshot_server.rs) over plain HTTP/1.1 on loopback.
pub struct HttpSource {
    addr: SocketAddr,
    host: String,
    prefix: String,
    token: Option<String>,
    /// HTTP requests made (any route).
    pub requests: AtomicU64,
    /// Response bytes received (heads and bodies).
    pub bytes_in: AtomicU64,
    /// Requests sent again because the server was busy (answer 429, or 503 with a time to wait).
    pub asked_again: AtomicU64,
    /// Called with the time before each wait for a busy server, so a program can say why it stands still.
    on_wait: Option<fn(Duration)>,
    /// How long one request may go on asking a busy server: [`BUSY_WAIT`].
    busy_for: Duration,
}

/// The answer to one request, after the waits for a busy server.
struct Answer {
    status: u16,
    body: Vec<u8>,
    /// This request was sent more than once.
    waited: bool,
    /// The seconds the server asked to wait in this last answer.
    retry_after: Option<u64>,
}

impl Answer {
    /// The error text for a status that is not the wanted one; a busy server is named as the cause, because the way back
    /// differs.
    fn text(&self) -> String {
        let why = match (self.status, self.retry_after) {
            (429, _) => "too many requests",
            (503, Some(_)) => "it is busy",
            (s, _) => return format!("server answered {s}"),
        };
        let waited = if self.waited { ", also after waiting" } else { "" };
        let next = match self.retry_after {
            Some(s) if s > BUSY_WAIT.as_secs() => format!("it asks to wait {s} s, longer than this command waits"),
            Some(s) => format!("it asks to wait {s} s more"),
            None => "ask again in a minute".into(),
        };
        format!("server answered {}: {why}{waited}; {next}", self.status)
    }
}

/// The wait before a request is sent again to a busy server: what the server asked for (`Retry-After`, in seconds),
/// else 1, 2, 4, ... seconds by `attempt` (0 for the first). `None` when that wait does not fit into `left`, the rest of
/// the time this request may still wait.
///
/// Security: both bounds are the client's own, so the number of the server decides nothing but a wait inside them
/// (CWE-400).
fn busy_wait(attempt: u32, retry_after: Option<u64>, left: Duration) -> Option<Duration> {
    let w = match retry_after {
        Some(s) => Duration::from_secs(s),
        None => Duration::from_secs(1 << attempt.min(5)),
    };
    let w = w.max(BUSY_MIN);
    (w <= left).then_some(w)
}

/// Parses `http://HOST[:PORT][/PREFIX]` with a loopback host into (address, Host header, path prefix).
///
/// Security (CWE-918): scheme `http` only, host a loopback IP literal or `localhost` (never resolved through DNS),
/// no user info, query or fragment, prefix of allow-listed characters without `..`.
pub fn parse_loopback_url(url: &str) -> Result<(SocketAddr, String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("only http:// URLs to this machine are allowed (put a TLS tunnel in front for other hosts)")?;
    if rest.contains(['@', '?', '#', '\\']) || rest.chars().any(|c| c.is_control() || c == ' ') {
        return Err("URL user info, query, fragment or spaces are not allowed".into());
    }
    let (auth, prefix) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
        None => (rest, ""),
    };
    if prefix.len() > 256
        || prefix.contains("..")
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
    {
        return Err("URL path not allowed".into());
    }
    let (host, port) = if let Some(h) = auth.strip_prefix('[') {
        let (h, p) = h.split_once(']').ok_or("bad IPv6 host")?;
        (h, p.strip_prefix(':'))
    } else {
        match auth.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (auth, None),
        }
    };
    let port: u16 = match port {
        None => 80,
        Some(p) => p.parse().map_err(|_| "bad port".to_string())?,
    };
    let ip: IpAddr = if host.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        host.parse()
            .map_err(|_| "host must be an IP address or localhost".to_string())?
    };
    // SECURITY: loopback only (CWE-918). Plain HTTP must not leave the machine; a TLS terminator / tunnel listening
    // on loopback carries it further (owner decision O-1: HTTPS).
    if !ip.is_loopback() {
        return Err("only loopback hosts are allowed for plain HTTP (127.0.0.1, ::1, localhost)".into());
    }
    let addr = SocketAddr::new(ip, port);
    let host = match ip {
        IpAddr::V6(_) => format!("[{ip}]:{port}"),
        IpAddr::V4(_) => format!("{ip}:{port}"),
    };
    Ok((addr, host, prefix.to_string()))
}

impl HttpSource {
    /// Source for the snapshot server at `url` (see [`parse_loopback_url`]); `token` is sent as a bearer token
    /// (signed-in identity on a public gateway).
    pub fn new(url: &str, token: Option<String>) -> Result<HttpSource, String> {
        let (addr, host, prefix) = parse_loopback_url(url)?;
        if let Some(t) = &token {
            if t.is_empty() || t.len() > 256 || !t.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) {
                return Err("token: 1..256 of A-Z a-z 0-9 - _ .".into());
            }
        }
        Ok(HttpSource {
            addr,
            host,
            prefix,
            token,
            requests: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            asked_again: AtomicU64::new(0),
            on_wait: None,
            busy_for: BUSY_WAIT,
        })
    }

    /// Calls `f` before each wait for a busy server (see [`HttpSource::request`]).
    pub fn tell_waits(self, f: fn(Duration)) -> HttpSource {
        HttpSource {
            on_wait: Some(f),
            ..self
        }
    }

    /// One request; returns (status, body). Bodies over `cap` are refused before they are read. A server that is busy
    /// (answer 429, or 503 with a time to wait) is asked again after that wait, for at most 75 seconds; then the answer is
    /// returned like any other status. Every route here only reads, so asking twice changes nothing on the server.
    pub fn request(
        &self,
        method: &str,
        target: &str,
        extra: &str,
        body: &[u8],
        cap: u64,
    ) -> Result<(u16, Vec<u8>), String> {
        self.ask(method, target, extra, body, cap).map(|a| (a.status, a.body))
    }

    /// [`HttpSource::request`] with what its error text needs.
    fn ask(&self, method: &str, target: &str, extra: &str, body: &[u8], cap: u64) -> Result<Answer, String> {
        let start = Instant::now();
        let mut attempt = 0;
        loop {
            let (status, v, retry_after) = self.request_once(method, target, extra, body, cap)?;
            // SECURITY: the clock counts, not the sum of the waits, so a server that is slow to say "busy" cannot
            // stretch the bound (CWE-400).
            let left = self.busy_for.saturating_sub(start.elapsed());
            let wait = match status {
                429 => busy_wait(attempt, retry_after, left),
                503 if retry_after.is_some() => busy_wait(attempt, retry_after, left),
                _ => None,
            };
            let Some(w) = wait else {
                return Ok(Answer {
                    status,
                    body: v,
                    waited: attempt > 0,
                    retry_after,
                });
            };
            self.asked_again.fetch_add(1, Ordering::Relaxed);
            if let Some(f) = self.on_wait {
                f(w);
            }
            std::thread::sleep(w);
            attempt += 1;
        }
    }

    /// Sends one request on a new connection; returns (status, body, `Retry-After` in seconds).
    fn request_once(
        &self,
        method: &str,
        target: &str,
        extra: &str,
        body: &[u8],
        cap: u64,
    ) -> Result<(u16, Vec<u8>, Option<u64>), String> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let mut s =
            TcpStream::connect_timeout(&self.addr, CONNECT_TIMEOUT).map_err(|_| "cannot connect".to_string())?;
        s.set_read_timeout(Some(IO_TIMEOUT)).map_err(|_| "socket".to_string())?;
        s.set_write_timeout(Some(IO_TIMEOUT))
            .map_err(|_| "socket".to_string())?;
        let _ = s.set_nodelay(true);
        let auth = match &self.token {
            Some(t) => format!("Authorization: Bearer {t}\r\n"),
            None => String::new(),
        };
        let head = format!(
            "{method} {}{target} HTTP/1.1\r\nHost: {}\r\n{auth}{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
            self.prefix,
            self.host,
            body.len()
        );
        s.write_all(head.as_bytes()).map_err(|_| "cannot send".to_string())?;
        s.write_all(body).map_err(|_| "cannot send".to_string())?;
        let ResponseHead {
            status,
            len,
            used,
            retry_after,
        } = read_response_head(&mut s)?;
        let len = len.ok_or("response without Content-Length")?;
        // The text of an error is longer than a small range that was asked for: it gets its own small cap, so the
        // answer is told by its status and not as "response too large".
        let cap = if status >= 400 { cap.max(MAX_ERROR_BODY) } else { cap };
        // SECURITY: cap before allocating (CWE-400).
        if len > cap {
            return Err("response too large".into());
        }
        let mut v = vec![0u8; len as usize];
        s.read_exact(&mut v).map_err(|_| "short response".to_string())?;
        self.bytes_in.fetch_add(used as u64 + len, Ordering::Relaxed);
        Ok((status, v, retry_after))
    }

    fn route(path: &str) -> String {
        match path {
            MANIFEST_FILE => "/v1/snapshot/manifest".into(),
            SIG_FILE => "/v1/snapshot/signature".into(),
            p => format!("/v1/snapshot/files/{p}"),
        }
    }

    /// POSTs JSON to `route` (`/v1/query` or `/v1/context`) and returns the JSON answer.
    pub fn post_json(&self, route: &str, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        let b = serde_json::to_vec(body).map_err(|e| e.to_string())?;
        let a = self.ask(
            "POST",
            route,
            "Content-Type: application/json\r\n",
            &b,
            MAX_JSON_RESPONSE,
        )?;
        if a.status != 200 {
            return Err(a.text());
        }
        serde_json::from_slice(&a.body).map_err(|_| "answer is not JSON".to_string())
    }
}

/// What a response head says.
struct ResponseHead {
    status: u16,
    /// `Content-Length`.
    len: Option<u64>,
    /// Bytes of the head itself.
    used: usize,
    /// `Retry-After` in whole seconds; a date or anything else counts as not sent.
    retry_after: Option<u64>,
}

/// Reads an HTTP/1.1 response head (capped). Leftover body bytes are not expected because the head is read byte-wise
/// up to the blank line.
fn read_response_head(s: &mut TcpStream) -> Result<ResponseHead, String> {
    let mut head = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    // SECURITY: head capped at 16 KiB (CWE-400); read byte-wise so no body byte is consumed.
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD {
            return Err("response head too large".into());
        }
        let n = s.read(&mut b).map_err(|_| "no response".to_string())?;
        if n == 0 {
            return Err("connection closed".into());
        }
        head.push(b[0]);
    }
    let text = std::str::from_utf8(&head).map_err(|_| "bad response head".to_string())?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or("bad response")?;
    let mut parts = status_line.splitn(3, ' ');
    if !parts.next().is_some_and(|v| v.starts_with("HTTP/1.")) {
        return Err("not an HTTP/1.x response".into());
    }
    let status: u16 = parts.next().and_then(|c| c.parse().ok()).ok_or("bad status")?;
    let mut len = None;
    let mut retry_after = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("retry-after") {
                retry_after = v.trim().parse::<u64>().ok();
            } else if k.trim().eq_ignore_ascii_case("content-length") {
                if len.is_some() {
                    return Err("duplicate Content-Length".into());
                }
                len = Some(v.trim().parse::<u64>().map_err(|_| "bad Content-Length".to_string())?);
            } else if k.trim().eq_ignore_ascii_case("transfer-encoding") {
                return Err("chunked responses are not accepted".into());
            }
        }
    }
    Ok(ResponseHead {
        status,
        len,
        used: head.len(),
        retry_after,
    })
}

impl RangeSource for HttpSource {
    fn small(&self, path: &str, cap: u64) -> Result<Option<Vec<u8>>, String> {
        let a = self.ask("GET", &Self::route(path), "", &[], cap)?;
        match a.status {
            200 => Ok(Some(a.body)),
            404 => Ok(None),
            _ => Err(a.text()),
        }
    }

    fn range(&self, path: &str, offset: u64, len: u64) -> Result<Vec<u8>, String> {
        if !valid_listed_path(path) || len == 0 || len > MAX_RANGE {
            return Err("bad range request".into());
        }
        let last = offset.checked_add(len - 1).ok_or("range overflow")?;
        let extra = format!("Range: bytes={offset}-{last}\r\n");
        let a = self.ask("GET", &Self::route(path), &extra, &[], len)?;
        if a.status != 206 || a.body.len() as u64 != len {
            return Err(format!("{} (for a range)", a.text()));
        }
        Ok(a.body)
    }
}

// ----------------------------------------------------------------------------------------------------------------
// Remote mirror and pull
// ----------------------------------------------------------------------------------------------------------------

/// Counters of one mirror (or pull).
#[derive(Debug, Clone, Default, Serialize)]
pub struct FetchStats {
    /// Files fetched and published.
    pub files: u64,
    /// Bytes of those files (also the bytes the source sent, without protocol overhead).
    pub bytes: u64,
    /// Range requests (or reads) made.
    pub ranges: u64,
    /// Fetches refused because a check failed (changed byte, wrong size or root).
    pub refused: u64,
    /// Time spent hashing and checking roots (the verify cost), milliseconds.
    pub verify_ms: f64,
    /// Time spent waiting for bytes, milliseconds.
    pub transfer_ms: f64,
}

/// A trusted manifest: the snapshot's files by path and how it was trusted.
struct Trusted {
    manifest: Manifest,
    root: String,
    publisher: Option<String>,
    /// The manifest and signature bytes as received.
    manifest_bytes: Vec<u8>,
    sig_bytes: Option<Vec<u8>>,
}

/// Fetches the manifest (and signature) from `src` into `scratch` and checks it against `trust`.
fn fetch_trusted(src: &dyn RangeSource, scratch: &Path, trust: &Trust) -> Result<Trusted, String> {
    let manifest_bytes = src
        .small(MANIFEST_FILE, MAX_MANIFEST_FILE)?
        .ok_or("the source has no snapshot manifest")?;
    let sig_bytes = match trust {
        Trust::Keys(_) => src.small(SIG_FILE, sign::MAX_SIG_FILE)?,
        Trust::Pin(_) => None,
    };
    std::fs::create_dir_all(scratch).map_err(|_| "cannot create the cache folder".to_string())?;
    let mp = scratch.join(format!(".{MANIFEST_FILE}.in-{}", std::process::id()));
    let sp = scratch.join(format!(".{SIG_FILE}.in-{}", std::process::id()));
    let _ = std::fs::remove_file(&mp);
    let _ = std::fs::remove_file(&sp);
    let res = (|| {
        write_new(&mp, &manifest_bytes)?;
        let (manifest, root) = read_manifest(&mp)?;
        let publisher = match trust {
            Trust::Pin(want) => {
                // SECURITY: the pinned root binds every listed size, hash and root (CWE-345).
                if &root != want {
                    return Err("the snapshot's root is not the pinned root; refused".to_string());
                }
                None
            }
            Trust::Keys(keys) => {
                let sb = sig_bytes
                    .as_ref()
                    .ok_or("the snapshot is not signed; refused (pin its root instead)")?;
                write_new(&sp, sb)?;
                Some(check_signature(&mp, &sp, keys)?)
            }
        };
        Ok(Trusted {
            manifest,
            root,
            publisher,
            manifest_bytes: manifest_bytes.clone(),
            sig_bytes: sig_bytes.clone(),
        })
    })();
    let _ = std::fs::remove_file(&mp);
    let _ = std::fs::remove_file(&sp);
    res
}

/// Writes `bytes` to the new file `p` and syncs it.
fn write_new(p: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(p)
        .map_err(|_| format!("cannot write {}", p.display()))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|_| format!("cannot write {}", p.display()))
}

/// Fetches listed file `f` from `src` into the new path `dest`, range by range, and publishes it only when its
/// length, SHA-256 and root match the manifest. Counts into `stats`.
///
/// # Security
/// Untrusted bytes go to a temp file that is removed on any failure; the final name appears only after every check
/// passed (NIST SI-7, CWE-345, CWE-367).
fn fetch_file(src: &dyn RangeSource, f: &SnapFile, dest: &Path, stats: &Mutex<FetchStats>) -> Result<(), String> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let name = dest.file_name().ok_or("bad name")?.to_string_lossy().into_owned();
    let tmp = dest.with_file_name(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let mut transfer = Duration::ZERO;
    let mut verify = Duration::ZERO;
    let mut ranges = 0u64;
    let res = (|| {
        let mut o = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|_| "cannot write the cache".to_string())?;
        let mut h = Sha256::new();
        let mut off = 0u64;
        while off < f.bytes {
            let len = (f.bytes - off).min(MAX_RANGE);
            let t = Instant::now();
            let data = src.range(&f.path, off, len)?;
            transfer += t.elapsed();
            ranges += 1;
            if data.len() as u64 != len {
                return Err("short range".to_string());
            }
            let t = Instant::now();
            h.update(&data);
            verify += t.elapsed();
            o.write_all(&data).map_err(|_| "cannot write the cache".to_string())?;
            off += len;
        }
        let t = Instant::now();
        // SECURITY: every byte against the signed manifest (CWE-345, CWE-353).
        if partition::hex(&h.finalize()) != f.sha256 {
            return Err(format!("{}: bytes differ from the snapshot manifest; refused", f.path));
        }
        o.sync_all().map_err(|_| "cannot write the cache".to_string())?;
        drop(o);
        // SECURITY: the partition's Merkle root (recomputed from its manifest) must be the listed root.
        let r = PartitionReader::open(&tmp).map_err(|_| format!("{}: not a valid partition; refused", f.path))?;
        if r.manifest().root != f.root {
            return Err(format!(
                "{}: partition root differs from the snapshot manifest; refused",
                f.path
            ));
        }
        verify += t.elapsed();
        partition::publish_no_clobber(&tmp, dest).map_err(|_| "cannot publish the cache file".to_string())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    if let Ok(mut s) = stats.lock() {
        s.ranges += ranges;
        s.transfer_ms += transfer.as_secs_f64() * 1e3;
        s.verify_ms += verify.as_secs_f64() * 1e3;
        match &res {
            Ok(()) => {
                s.files += 1;
                s.bytes += f.bytes;
            }
            Err(_) => s.refused += 1,
        }
    }
    res
}

/// A lazily fetched remote snapshot: implements [`PartFetch`] for the store opened on its cache folder.
pub struct Mirror {
    src: Arc<dyn RangeSource>,
    dir: PathBuf,
    files: HashMap<String, SnapFile>,
    /// One fetch at a time (simple and enough for per-prompt retrieval; parallel fetches are a later step).
    gate: Mutex<()>,
    stats: Mutex<FetchStats>,
}

impl Mirror {
    /// Counters so far.
    pub fn stats(&self) -> FetchStats {
        self.stats.lock().map(|s| s.clone()).unwrap_or_default()
    }

    /// The cache folder holding this snapshot (`<cache>/<snapshot root>`).
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl PartFetch for Mirror {
    fn fetch(&self, path: &Path, root: &str) -> Result<(), String> {
        let name = path.file_name().ok_or("bad name")?.to_string_lossy().into_owned();
        let rel = format!("parts/{name}");
        let f = self.files.get(&rel).ok_or("partition not in the snapshot")?;
        // SECURITY: the file must be in this mirror's folder and the router's expected root must be the manifest's
        // (two independent lists agree, CWE-345); anything else is refused.
        if path != self.dir.join("parts").join(&name) || f.root != root {
            return Err("partition does not match the snapshot".into());
        }
        let _g = self.gate.lock().map_err(|_| "mirror lock poisoned".to_string())?;
        if path.exists() {
            return Ok(());
        }
        fetch_file(self.src.as_ref(), f, path, &self.stats)
    }
}

/// What `open_remote` did.
#[derive(Debug, Clone, Serialize)]
pub struct OpenReport {
    pub snapshot_root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_by: Option<String>,
    pub label: String,
    pub files: usize,
    pub snapshot_bytes: u64,
    /// Files fetched at open (router and sliced sketch) and their bytes.
    pub open_files_fetched: u64,
    pub open_bytes_fetched: u64,
    /// Bytes of the manifest (and signature) fetched.
    pub manifest_bytes: u64,
    pub open_ms: f64,
    pub cache: String,
}

/// NXDB-57: opens a remote snapshot read-only. Fetches and checks the manifest against `trust`, fetches the
/// router and sliced sketch into `<cache>/<snapshot root>/` (or re-checks them if already cached), opens the store
/// there with the sliced sketch (in RAM when `sliced_in_ram`, else read per query) and sets a fetcher, so each
/// partition a query routes to is fetched by byte range and checked before it is read.
///
/// # Errors
/// An untrusted, unsigned or malformed manifest, a cached file that does not match, or a fetch that fails a check.
///
/// # Security
/// See the module header: deny by default (trusted key or pinned root), every byte checked, content-addressed
/// cache folder, allow-listed names (CWE-22, CWE-345, CWE-347).
pub fn open_remote(
    src: Arc<dyn RangeSource>,
    cache: &Path,
    trust: &Trust,
    sliced_in_ram: bool,
) -> Result<(Store, Arc<Mirror>, OpenReport), String> {
    let t0 = Instant::now();
    let t = fetch_trusted(src.as_ref(), cache, trust)?;
    let dir = cache.join(&t.root);
    std::fs::create_dir_all(dir.join("parts")).map_err(|_| "cannot create the cache folder".to_string())?;
    let mp = dir.join(MANIFEST_FILE);
    if mp.exists() {
        // SECURITY: a cached manifest must be the same bytes (its name is its root; a swapped file is refused).
        if !regular_file(&mp) || read_manifest(&mp).map(|(_, r)| r).ok().as_deref() != Some(t.root.as_str()) {
            return Err("the cached manifest differs from its folder name; remove the cache folder".into());
        }
    } else {
        let tmp = dir.join(format!(".{MANIFEST_FILE}.tmp-{}", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        write_new(&tmp, &t.manifest_bytes)?;
        partition::publish_no_clobber(&tmp, &mp).map_err(|_| "cannot publish the manifest".to_string())?;
    }
    let stats = Mutex::new(FetchStats::default());
    for f in t.manifest.files.iter().filter(|f| !f.path.starts_with("parts/")) {
        let p = dir.join(&f.path);
        if p.exists() {
            // SECURITY: a cached file is re-checked against the manifest before the store trusts it (CWE-345).
            let ok = regular_file(&p) && sha256_file(&p).is_ok_and(|(n, h)| n == f.bytes && h == f.sha256);
            if !ok {
                return Err(format!(
                    "cached {} differs from the snapshot; remove the cache folder",
                    f.path
                ));
            }
            continue;
        }
        fetch_file(src.as_ref(), f, &p, &stats)?;
    }
    let mut st = Store::open_with(
        &dir,
        1024,
        if sliced_in_ram {
            crate::sliced::SlicedUse::Ram
        } else {
            crate::sliced::SlicedUse::Disk
        },
    )?;
    let opened = stats.lock().map(|s| s.clone()).unwrap_or_default();
    let mirror = Arc::new(Mirror {
        src,
        dir: dir.clone(),
        files: t.manifest.files.iter().map(|f| (f.path.clone(), f.clone())).collect(),
        gate: Mutex::new(()),
        stats: Mutex::new(FetchStats::default()),
    });
    st.set_fetcher(mirror.clone());
    let rep = OpenReport {
        snapshot_root: t.root,
        signed_by: t.publisher,
        label: t.manifest.label.clone(),
        files: t.manifest.files.len(),
        snapshot_bytes: t.manifest.total_bytes(),
        open_files_fetched: opened.files,
        open_bytes_fetched: opened.bytes,
        manifest_bytes: (t.manifest_bytes.len() + t.sig_bytes.as_ref().map_or(0, Vec::len)) as u64,
        open_ms: t0.elapsed().as_secs_f64() * 1e3,
        cache: dir.display().to_string(),
    };
    Ok((st, mirror, rep))
}

/// What `pull` copied.
#[derive(Debug, Clone, Serialize)]
pub struct PullReport {
    pub snapshot: String,
    pub snapshot_root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_by: Option<String>,
    pub stats: FetchStats,
    pub seconds: f64,
}

/// NXDB-57: replica pull / peer import. Copies a whole snapshot from `src` into the NEW folder `out`: manifest
/// (and signature) checked against `trust`, every file fetched by range and checked, then the folder is published
/// by one rename. The result is a snapshot folder another peer can serve or pull from (mesh sharing).
///
/// # Security
/// Deny by default (trusted key or pinned root); every byte checked (CWE-345, CWE-347); the work folder is a new
/// sibling `.<name>.pull-<pid>` removed on failure, so a half pull never looks like a snapshot (CWE-367).
pub fn pull(src: &dyn RangeSource, out: &Path, trust: &Trust) -> Result<PullReport, String> {
    let t0 = Instant::now();
    if std::fs::symlink_metadata(out).is_ok() {
        return Err(format!("{} exists; pull writes a new folder", out.display()));
    }
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = out
        .file_name()
        .ok_or("bad output folder")?
        .to_string_lossy()
        .into_owned();
    let work = parent.join(format!(".{name}.pull-{}", std::process::id()));
    std::fs::create_dir(&work).map_err(|_| "cannot create the work folder".to_string())?;
    let res = (|| {
        let t = fetch_trusted(src, &work, trust)?;
        std::fs::create_dir(work.join("parts")).map_err(|e| e.to_string())?;
        let stats = Mutex::new(FetchStats::default());
        for f in &t.manifest.files {
            fetch_file(src, f, &work.join(&f.path), &stats)?;
        }
        write_new(&work.join(MANIFEST_FILE), &t.manifest_bytes)?;
        if let Some(s) = &t.sig_bytes {
            write_new(&work.join(SIG_FILE), s)?;
        }
        // SECURITY: no-clobber publish of the folder: rename fails if `out` appeared meanwhile on most systems;
        // checked again just before to narrow the window (documented limit, CWE-367).
        if std::fs::symlink_metadata(out).is_ok() {
            return Err(format!("{} appeared while pulling; refused", out.display()));
        }
        std::fs::rename(&work, out).map_err(|_| "cannot publish the pulled folder".to_string())?;
        Ok(PullReport {
            snapshot: out.display().to_string(),
            snapshot_root: t.root,
            signed_by: t.publisher,
            stats: stats.lock().map(|s| s.clone()).unwrap_or_default(),
            seconds: t0.elapsed().as_secs_f64(),
        })
    })();
    if res.is_err() {
        let _ = std::fs::remove_dir_all(&work);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_url_rules() {
        assert!(parse_loopback_url("http://127.0.0.1:8080").is_ok());
        assert!(parse_loopback_url("http://localhost:1/x/y").is_ok());
        assert!(parse_loopback_url("http://[::1]:9").is_ok());
        for bad in [
            "https://127.0.0.1",
            "http://10.0.0.1:80",
            "http://example.com",
            "http://user@127.0.0.1",
            "http://127.0.0.1/a?b",
            "http://127.0.0.1/../x",
            "http://169.254.169.254/",
            "file:///etc/passwd",
        ] {
            assert!(parse_loopback_url(bad).is_err(), "{bad}");
        }
    }

    /// Findings of 2026-12-26, 31: a busy server made a whole question fail. The client now asks again after the wait
    /// the server names, and gives up inside its own bound.
    #[test]
    fn a_busy_server_is_asked_again() {
        // A server that gives one scripted answer for each connection.
        let answers = [
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 23\r\n\r\n{\"error\":\"rate_limited\"}",
            "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 206 Partial Content\r\nContent-Length: 4\r\n\r\nabcd",
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 9999\r\nContent-Length: 0\r\n\r\n",
        ];
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for a in answers {
                let (mut s, _) = l.accept().unwrap();
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    s.read_exact(&mut b).unwrap();
                    head.push(b[0]);
                }
                s.write_all(a.as_bytes()).unwrap();
            }
        });
        let src = HttpSource::new(&url, None).unwrap();
        // The text of the 429 is longer than the 4 bytes that were asked for; that must not hide the status.
        assert_eq!(src.range("router.nxdbp", 0, 4).unwrap(), b"abcd");
        assert_eq!(src.asked_again.load(Ordering::Relaxed), 2);
        // 503 without a time to wait is a fault of the server, not a queue: said at once.
        assert!(src.range("router.nxdbp", 0, 4).unwrap_err().contains("503"));
        // A wait longer than the client allows is not begun; the reason is named.
        let e = src.range("router.nxdbp", 0, 4).unwrap_err();
        assert!(
            e.contains("too many requests; it asks to wait 9999 s, longer than"),
            "{e}"
        );
        assert_eq!(src.asked_again.load(Ordering::Relaxed), 2);
        server.join().unwrap();
        // Without a number of the server the waits double, and all of them together stay inside the bound.
        let (mut left, mut waits) = (BUSY_WAIT, Vec::new());
        while let Some(w) = busy_wait(waits.len() as u32, None, left) {
            left -= w;
            waits.push(w.as_secs());
        }
        assert_eq!(waits, [1, 2, 4, 8, 16, 32]);
        // `Retry-After: 0` does not make a client hammer the server.
        assert_eq!(busy_wait(0, Some(0), BUSY_WAIT), Some(BUSY_MIN));
    }

    /// The time a busy server takes to answer counts too: the waits alone would leave room for a third request here.
    #[test]
    fn a_slow_busy_server_cannot_stretch_the_bound() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        // The thread ends with the test program: it would wait for a request that must not come.
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                let mut b = [0u8; 1024];
                let _ = s.read(&mut b);
                std::thread::sleep(Duration::from_millis(300));
                let _ = s.write_all(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let mut src = HttpSource::new(&url, None).unwrap();
        src.busy_for = Duration::from_millis(2250);
        let e = src.range("router.nxdbp", 0, 4).unwrap_err();
        assert!(e.contains("too many requests, also after waiting"), "{e}");
        assert_eq!(src.requests.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn listed_path_allow_list() {
        assert!(valid_listed_path("router.nxdbp"));
        assert!(valid_listed_path("parts/p000001.nxdbp"));
        for bad in [
            "ids.nxdbp",
            "../router.nxdbp",
            "parts/../router.nxdbp",
            "parts/x.nxdbp",
            "/etc/passwd",
        ] {
            assert!(!valid_listed_path(bad), "{bad}");
        }
    }
}
