// =============================================================================
// File: crates/nxdb/src/catalog.rs
// Purpose: NXDB-59, the database catalog: the one root file over an NXDB database's split files (plan section 2.14).
//          A database is a folder holding member stores, embodied bodies (NXDB-58.0, kind `embodied`; captured under
//          the body's writer lock after a full chain check) and `catalog.nxdbp`, which lists
//          every file of every member with its size and Merkle root (partition files) or SHA-256 (other files), a
//          generation number, the root of the catalog before it and the root of generation 0, the **genesis**
//          catalog. Each commit writes the next generation to `catalogs/gNNNNNNNN.nxdbp` and then replaces
//          `catalog.nxdbp` with the same bytes, so the chain of catalogs leads back to genesis and the genesis root
//          is the database's lasting identity (what a server or a replica names it by).
//            init    writes the genesis catalog of an empty database
//            commit  scans the members (each under its store's edit lock, so a member is captured between edits)
//                    and writes the next generation; members can be added or removed in the same commit
//            verify  checks today's files against a generation: missing, changed and unlisted (planted) files
//            log     checks the chain of generations back to genesis
// Inputs:  a database folder (operator-chosen path), member names and relative paths (operator input), member files
//          (UNTRUSTED bytes: partitions are parsed by the partition reader with its caps).
// Outputs: catalog partition files; JSON reports (paths, sizes, roots; never file contents).
// Security controls:
//   - Integrity (NIST SI-7, AU-10, CWE-345): every listed file has a root or SHA-256; a catalog is itself a
//     chunk-verified partition (so `nxdb sign` can sign a whole database by its catalog root); each generation names
//     the previous one's root; a changed, missing or added file is reported, and the chain check stops at the first
//     generation that does not link.
//   - Paths (CWE-22, CWE-59): member names allow-listed; member paths relative, allow-listed parts, no `.` / `..`,
//     at most 4 parts, nested members refused; every folder and file is checked with symlink_metadata and links are
//     refused, so a catalog never follows a link out of the database folder.
//   - Atomic commit (CWE-367): the generation file is written with a no-clobber publish, then `catalog.nxdbp` is
//     replaced by an atomic rename after a sync; a crash leaves the old or the new catalog, never a mix. One
//     committer at a time (OS advisory lock on `catalog.lock`, released by the OS if the process dies; CWE-667).
//   - Caps (CWE-400): catalog JSON 256 MiB, 4,096 members, 1,000,000 files per member, 4,000,000 files in all,
//     1,000,000 generations walked, report lists 100 paths per kind.
//   - Unfinished writes: a member holding `.next` or temp files is refused at commit (open the store once so it
//     recovers), so a catalog never records a half-done edit.
// Limits (honest): store files are still rewritten in place by edits, so an older generation's files may be gone;
//          `verify --generation N` says which. Snapshots that keep every old file (content-addressed partition names)
//          are a later step of NXDB-59. Volatile counters (`research-hits.bin`) and the lock file are not listed.
// Dependencies: partition.rs (reader / writer), store_edit.rs (the store's edit lock); serde, serde_json, sha2
//          (pinned). No new dependency.
// =============================================================================

use crate::partition::{hex, PartitionReader, PartitionWriter, SegmentKind};
use crate::store::edit as store_edit;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The current catalog, in the database folder.
pub const CATALOG_FILE: &str = "catalog.nxdbp";
/// Folder of every generation's catalog (`gNNNNNNNN.nxdbp`).
pub const CATALOGS_DIR: &str = "catalogs";
/// Advisory lock file (one committer at a time).
pub const LOCK_FILE: &str = "catalog.lock";
/// Format name, in the catalog JSON and as the partition attribute `catalog_format`.
pub const FORMAT: &str = "nxdb-catalog-v1";
/// The JSON segment inside a catalog partition.
const SEGMENT: &str = "catalog/json";

const MAX_CATALOG_BYTES: u64 = 256 << 20;
const MAX_MEMBERS: usize = 4096;
const MAX_FILES_PER_MEMBER: usize = 1_000_000;
const MAX_FILES: usize = 4_000_000;
const MAX_GENERATIONS: u64 = 1_000_000;
const MAX_PATH_PARTS: usize = 4;
/// Deepest folder level scanned inside a member (a store has `parts/` one level down).
const MAX_SCAN_DEPTH: usize = 4;
const MAX_LISTED: usize = 100;
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Files inside a member that are never listed: the store's lock file (no data), the research hit counter
/// (statistics a read updates, not content) and a body's tail index (NXDB-58.11d: a cache of the journal that a
/// writer rewrites; readers check it against the checkpoint and journal, and work without it).
const UNLISTED_BY_DESIGN: [&str; 4] = [
    store_edit::LOCK_FILE,
    "research-hits.bin",
    crate::body::LOCK_FILE,
    crate::body::TAIL_FILE,
];

/// One listed file of a member: its path inside the member, size, and either the partition Merkle root (`.nxdbp`
/// files) or the SHA-256 of its bytes (every other file).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub path: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// One member of the database: a store today (models with NXDB-60).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub name: String,
    /// `store` or `embodied` (NXDB-58.0, a body folder); other kinds are refused when read.
    pub kind: String,
    /// Folder relative to the database folder, `/`-separated.
    pub path: String,
    /// For a store: the router's root when the member was captured (the store's own root of trust).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_root: Option<String>,
    pub files: Vec<FileEntry>,
}

/// A catalog (`nxdb-catalog-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub format: String,
    pub database: String,
    pub generation: u64,
    pub created_unix_ms: u64,
    /// Root of the previous generation's catalog (None for genesis).
    pub prev_root: Option<String>,
    /// Root of the genesis catalog (None for genesis itself, whose own root is the database's identity).
    pub genesis_root: Option<String>,
    pub members: Vec<Member>,
}

/// What `init` and `commit` wrote.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CommitReport {
    pub database: String,
    pub generation: u64,
    pub catalog_root: String,
    /// The database's identity: the genesis catalog's root.
    pub genesis_root: String,
    pub members: usize,
    pub files: usize,
    pub bytes: u64,
    pub seconds: f64,
}

/// One member's check against a catalog.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MemberCheck {
    pub name: String,
    pub files: usize,
    pub missing: usize,
    pub changed: usize,
    pub unlisted: usize,
    /// Up to 100 paths of each kind, member-relative.
    pub missing_paths: Vec<String>,
    pub changed_paths: Vec<String>,
    pub unlisted_paths: Vec<String>,
}

/// What `verify` found.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerifyReport {
    pub database: String,
    pub generation: u64,
    pub catalog_root: String,
    pub genesis_root: String,
    /// Every chunk of every partition was read (`--full`); otherwise manifests, sizes and other files' hashes.
    pub full: bool,
    pub ok: bool,
    /// What this run did NOT check, one plain sentence each; left out when nothing was skipped.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_checked: Vec<String>,
    pub members: Vec<MemberCheck>,
    pub seconds: f64,
}

/// One generation in the log.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LogEntry {
    pub generation: u64,
    pub root: String,
    pub created_unix_ms: u64,
    pub members: usize,
    pub files: usize,
}

/// What `log` found.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CatalogLog {
    pub database: String,
    pub generations: u64,
    pub chain_ok: bool,
    /// First generation that is unreadable or does not link to the one before it.
    pub first_bad_generation: Option<u64>,
    pub genesis_root: String,
    pub current_root: String,
    /// `catalog.nxdbp` is the newest generation file.
    pub current_is_latest: bool,
    pub tail: Vec<LogEntry>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Database names: 1..=64 of `[A-Za-z0-9._-]`, not starting with `.` (CWE-20).
pub fn valid_database_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with('.')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Member names: 1..=32 of `[a-z0-9_-]` (the same rule as MCP store names).
pub fn valid_member_name(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
}

/// Member paths: relative, `/`-separated, 1..=4 parts of `[A-Za-z0-9._-]` (1..=128 bytes each), no `.` or `..`, no
/// part that starts with `.`, and not a name the database folder itself uses (CWE-22).
pub fn valid_member_path(s: &str) -> bool {
    let parts: Vec<&str> = s.split('/').collect();
    !s.is_empty()
        && s.len() <= 512
        && parts.len() <= MAX_PATH_PARTS
        && parts.iter().all(|p| {
            (1..=128).contains(&p.len())
                && !p.starts_with('.')
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
        && parts[0] != CATALOGS_DIR
        && parts[0] != CATALOG_FILE
        && parts[0] != LOCK_FILE
}

/// A member file path (member-relative): 1..=8 parts of `[A-Za-z0-9._-]`, no `.` or `..`.
fn valid_file_path(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 1024
        && s.split('/').count() <= MAX_SCAN_DEPTH + 1
        && s.split('/').all(|p| {
            (1..=255).contains(&p.len())
                && p != "."
                && p != ".."
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Checks a parsed catalog against every rule a reader relies on (fail closed).
fn check(c: &Catalog) -> Result<(), String> {
    let bad = |m: &str| Err(format!("catalog refused: {m}"));
    if c.format != FORMAT {
        return bad("unknown format");
    }
    if !valid_database_name(&c.database) {
        return bad("database name not allowed");
    }
    match (c.generation, &c.prev_root, &c.genesis_root) {
        (0, None, None) => {}
        (0, _, _) => return bad("genesis names a previous catalog"),
        (_, Some(p), Some(g)) if is_hex64(p) && is_hex64(g) => {}
        _ => return bad("a later generation must name its previous and genesis roots"),
    }
    if c.members.len() > MAX_MEMBERS {
        return bad("too many members");
    }
    let mut names = BTreeSet::new();
    let mut total = 0usize;
    for m in &c.members {
        if !valid_member_name(&m.name) || !names.insert(m.name.as_str()) {
            return bad("member name not allowed or repeated");
        }
        if m.kind != "store" && m.kind != "embodied" {
            return bad("unknown member kind");
        }
        if !valid_member_path(&m.path) {
            return bad("member path not allowed");
        }
        if m.router_root.as_deref().is_some_and(|r| !is_hex64(r)) {
            return bad("bad router root");
        }
        if m.files.len() > MAX_FILES_PER_MEMBER {
            return bad("too many files in a member");
        }
        total += m.files.len();
        let mut prev: Option<&str> = None;
        for f in &m.files {
            if !valid_file_path(&f.path) || prev.is_some_and(|p| p >= f.path.as_str()) {
                return bad("file path not allowed, repeated or out of order");
            }
            prev = Some(&f.path);
            match (&f.root, &f.sha256) {
                (Some(r), None) if is_hex64(r) => {}
                (None, Some(h)) if is_hex64(h) => {}
                _ => return bad("a file needs exactly one of root and sha256"),
            }
        }
    }
    if total > MAX_FILES {
        return bad("too many files");
    }
    // Nested members would list the same files twice and let one member hide inside another.
    let mut paths: Vec<&str> = c.members.iter().map(|m| m.path.as_str()).collect();
    paths.sort_unstable();
    for w in paths.windows(2) {
        if w[0] == w[1] || w[1].starts_with(&format!("{}/", w[0])) {
            return bad("member paths overlap");
        }
    }
    Ok(())
}

/// Reads and checks a catalog partition; returns it with its Merkle root. Every chunk is verified.
pub fn read_catalog(path: &Path) -> Result<(Catalog, String), String> {
    let mut r = PartitionReader::open(path).map_err(|e| format!("cannot open the catalog: {e}"))?;
    if r.manifest().attrs.get("catalog_format").map(String::as_str) != Some(FORMAT) {
        return Err("not an nxdb catalog".into());
    }
    let len = r.segment(SEGMENT).ok_or("catalog has no catalog/json segment")?.length;
    if len > MAX_CATALOG_BYTES {
        return Err("catalog larger than 256 MiB".into());
    }
    let raw = r
        .read_range(SEGMENT, 0, len, MAX_CATALOG_BYTES)
        .map_err(|e| format!("catalog does not verify: {e}"))?;
    let c: Catalog = serde_json::from_slice(&raw).map_err(|_| "catalog JSON refused".to_string())?;
    check(&c)?;
    Ok((c, r.manifest().root.clone()))
}

/// Path of generation `g`'s catalog file.
pub fn generation_path(db: &Path, g: u64) -> PathBuf {
    db.join(CATALOGS_DIR).join(format!("g{g:08}.nxdbp"))
}

/// Writes `c` as a catalog partition at `dest` (no-clobber when `replace` is false); returns its root.
fn write_catalog(dest: &Path, c: &Catalog, replace: bool) -> Result<String, String> {
    let json = serde_json::to_vec(c).map_err(|e| e.to_string())?;
    if json.len() as u64 > MAX_CATALOG_BYTES {
        return Err("catalog larger than 256 MiB".into());
    }
    // Manifest room: one chunk hash line per MiB of JSON, plus headroom.
    let reserve = 16 * 1024 + (json.len() as u64 >> 20) * 80;
    let mut w = if replace {
        PartitionWriter::create_replacing(dest, 1 << 20, reserve)
    } else {
        PartitionWriter::create(dest, 1 << 20, reserve)
    }
    .map_err(|e| e.to_string())?;
    w.set_attr("catalog_format", FORMAT);
    w.set_attr("generation", &c.generation.to_string());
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

/// The held catalog lock; released when dropped (and by the OS when the process dies).
struct CatalogLock {
    _file: File,
}

/// Takes the database's commit lock, waiting up to 5 s for another committer.
///
/// # Errors
/// Also when the database folder is missing: said in words, before a file is made (CWE-209: without its path).
fn lock(db: &Path) -> Result<CatalogLock, String> {
    if !db.is_dir() {
        return Err("no nxdb database there: the folder is missing or is no folder".into());
    }
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(db.join(LOCK_FILE))
        .map_err(|_| "cannot open the catalog lock (is the folder writable?)".to_string())?;
    let t0 = Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(CatalogLock { _file: f }),
            Err(TryLockError::WouldBlock) if t0.elapsed() < LOCK_WAIT => std::thread::sleep(Duration::from_millis(5)),
            Err(TryLockError::WouldBlock) => return Err("another process is committing this database".into()),
            Err(TryLockError::Error(_)) => return Err("cannot lock the database for a commit".into()),
        }
    }
}

/// Checks that `rel` names a real folder inside `db`, with no link anywhere on the way (CWE-59).
fn member_dir(db: &Path, rel: &str) -> Result<PathBuf, String> {
    if !valid_member_path(rel) {
        return Err(format!(
            "member path {rel:?} is not allowed (relative, 1..4 parts of A-Z a-z 0-9 . _ -)"
        ));
    }
    let mut p = db.to_path_buf();
    for part in rel.split('/') {
        p.push(part);
        let md = std::fs::symlink_metadata(&p).map_err(|_| format!("member folder {rel} not found"))?;
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(format!("member path {rel} is a link or not a folder"));
        }
    }
    Ok(p)
}

/// SHA-256 of a file's bytes, streamed.
fn sha256_file(p: &Path) -> Result<String, String> {
    let mut f = File::open(p).map_err(|_| format!("cannot read {}", p.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|_| format!("cannot read {}", p.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

/// A file's member-relative path and kind while scanning.
enum Found {
    File(String, u64),
    Link(String),
    Unfinished(String),
}

/// Lists every regular file under `dir` (member-relative paths, sorted), at most [`MAX_SCAN_DEPTH`] folders deep and
/// [`MAX_FILES_PER_MEMBER`] files. Links and other special files come back as `Link`; `.next` and temp files as
/// `Unfinished`. Files in [`UNLISTED_BY_DESIGN`] at the member's top level are skipped.
fn scan(dir: &Path) -> Result<Vec<Found>, String> {
    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(dir.to_path_buf(), String::new(), 0)];
    while let Some((abs, rel, depth)) = stack.pop() {
        let rd = std::fs::read_dir(&abs).map_err(|_| format!("cannot list {}", abs.display()))?;
        for e in rd {
            let e = e.map_err(|_| format!("cannot list {}", abs.display()))?;
            let name = e.file_name().to_string_lossy().into_owned();
            let r = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let md = std::fs::symlink_metadata(e.path()).map_err(|_| format!("cannot read {r}"))?;
            if rel.is_empty() && UNLISTED_BY_DESIGN.contains(&name.as_str()) && md.is_file() {
                continue;
            }
            if md.file_type().is_symlink() {
                out.push(Found::Link(r));
            } else if md.is_dir() {
                if depth + 1 > MAX_SCAN_DEPTH {
                    return Err(format!("{r}: folders nested deeper than {MAX_SCAN_DEPTH} levels"));
                }
                stack.push((e.path(), r, depth + 1));
            } else if !md.is_file() {
                out.push(Found::Link(r));
            } else if name.ends_with(".next") || (name.starts_with('.') && name.contains(".tmp-")) {
                out.push(Found::Unfinished(r));
            } else {
                out.push(Found::File(r, md.len()));
            }
            if out.len() > MAX_FILES_PER_MEMBER {
                return Err(format!("more than {MAX_FILES_PER_MEMBER} files in one member"));
            }
        }
    }
    out.sort_by(|a, b| key(a).cmp(key(b)));
    Ok(out)
}

fn key(f: &Found) -> &str {
    match f {
        Found::File(p, _) | Found::Link(p) | Found::Unfinished(p) => p,
    }
}

/// Lists every file of a member folder with its size and root (partitions, fully verified) or SHA-256. Refuses
/// links, unfinished writes and file names outside the allow-list.
fn capture_files(name: &str, dir: &Path) -> Result<(Vec<FileEntry>, u64), String> {
    let mut files = Vec::new();
    let mut bytes = 0u64;
    for f in scan(dir)? {
        match f {
            Found::Link(p) => return Err(format!("member {name}: {p} is a link or special file; refused")),
            Found::Unfinished(p) => {
                return Err(format!(
                    "member {name}: {p} is an unfinished write; open the member once for writing (any store \
                     command, or `nxdb body fold`) so it recovers, then commit again"
                ))
            }
            Found::File(p, len) => {
                if !valid_file_path(&p) {
                    return Err(format!("member {name}: file name {p:?} is not allowed in a catalog"));
                }
                let abs = dir.join(&p);
                let (root, sha256) = if p.ends_with(".nxdbp") {
                    let mut r = PartitionReader::open(&abs).map_err(|e| format!("member {name}: {p}: {e}"))?;
                    r.verify_all()
                        .map_err(|e| format!("member {name}: {p} does not verify: {e}"))?;
                    (Some(r.manifest().root.clone()), None)
                } else {
                    (None, Some(sha256_file(&abs)?))
                };
                bytes = bytes.saturating_add(len);
                files.push(FileEntry {
                    path: p,
                    bytes: len,
                    root,
                    sha256,
                });
            }
        }
    }
    Ok((files, bytes))
}

/// Captures one member: a body folder (NXDB-58.0, it holds `body.nxdbp`) or a store.
fn capture_member(db: &Path, name: &str, rel: &str) -> Result<(Member, u64), String> {
    let dir = member_dir(db, rel)?;
    if std::fs::symlink_metadata(dir.join(crate::body::CHECKPOINT_FILE)).is_ok_and(|m| m.is_file()) {
        capture_body(name, rel, &dir)
    } else {
        capture_store(db, name, rel)
    }
}

/// Captures one body member (kind `embodied`) under the body's writer lock: the whole journal chain and the
/// checkpoint are verified first (`Body::verify`), then every file is listed. A journal that ends in an unfinished
/// write is refused (it would be cut by the next writer, so its hash would not last).
fn capture_body(name: &str, rel: &str, dir: &Path) -> Result<(Member, u64), String> {
    // SECURITY: hold the body's writer lock so no record lands between the check and the listing (NIST SI-7).
    let _lock = crate::body::lock(dir).map_err(|e| format!("member {name}: {e}"))?;
    let v = crate::body::Body::verify(dir).map_err(|e| format!("member {name}: {e}"))?;
    if v.torn_tail {
        return Err(format!(
            "member {name}: the body journal ends in an unfinished write; run `nxdb body fold` once, then commit again"
        ));
    }
    let (files, bytes) = capture_files(name, dir)?;
    Ok((
        Member {
            name: name.to_string(),
            kind: "embodied".into(),
            path: rel.to_string(),
            router_root: None,
            files,
        },
        bytes,
    ))
}

/// Captures one store member under its edit lock: every file's size and root / SHA-256, every partition fully
/// verified. Refuses links, unfinished writes and file names outside the allow-list.
fn capture_store(db: &Path, name: &str, rel: &str) -> Result<(Member, u64), String> {
    let dir = member_dir(db, rel)?;
    let router = dir.join("router.nxdbp");
    let rr = PartitionReader::open(&router).map_err(|_| format!("member {name}: {rel} is not an nxdb store"))?;
    if rr.manifest().attrs.get("store_format").map(String::as_str) != Some(crate::store::STORE_FORMAT) {
        return Err(format!("member {name}: {rel} is not an nxdb store"));
    }
    drop(rr);
    // SECURITY: hold the store's edit lock while reading it, so no edit lands between two files (a consistent
    // capture; NIST SI-7). Editors wait up to 5 s, then report the store busy.
    let _lock = store_edit::lock(&dir).map_err(|e| format!("member {name}: {e}"))?;
    let (files, bytes) = capture_files(name, &dir)?;
    let router_root = files
        .iter()
        .find(|f| f.path == "router.nxdbp")
        .and_then(|f| f.root.clone());
    Ok((
        Member {
            name: name.to_string(),
            kind: "store".into(),
            path: rel.to_string(),
            router_root,
            files,
        },
        bytes,
    ))
}

/// NXDB-59: creates database folder `db` (absent or empty) with its genesis catalog (generation 0, no members).
///
/// # Errors
/// A bad name, a folder that holds anything, or a write failure.
///
/// # Security
/// Refuses a non-empty folder or a link (never adopts files it did not write; CWE-59); the genesis file is written
/// no-clobber and synced.
pub fn init(db: &Path, database: &str) -> Result<CommitReport, String> {
    let t0 = Instant::now();
    if !valid_database_name(database) {
        return Err("database names: 1..64 of A-Z a-z 0-9 . _ - (not starting with .)".into());
    }
    match std::fs::symlink_metadata(db) {
        Ok(md) if md.file_type().is_symlink() || !md.is_dir() => {
            return Err("the database path is a link or a file".into())
        }
        Ok(_) => {
            if std::fs::read_dir(db).map_err(|e| e.to_string())?.next().is_some() {
                return Err("the database folder is not empty".into());
            }
        }
        Err(_) => std::fs::create_dir(db).map_err(|_| "cannot create the database folder".to_string())?,
    }
    std::fs::create_dir(db.join(CATALOGS_DIR)).map_err(|_| "cannot create the catalogs folder".to_string())?;
    let _l = lock(db)?;
    let c = Catalog {
        format: FORMAT.into(),
        database: database.into(),
        generation: 0,
        created_unix_ms: now_ms(),
        prev_root: None,
        genesis_root: None,
        members: Vec::new(),
    };
    let root = write_catalog(&generation_path(db, 0), &c, false)?;
    write_catalog(&db.join(CATALOG_FILE), &c, true)?;
    Ok(CommitReport {
        database: database.into(),
        generation: 0,
        catalog_root: root.clone(),
        genesis_root: root,
        members: 0,
        files: 0,
        bytes: 0,
        seconds: t0.elapsed().as_secs_f64(),
    })
}

/// NXDB-59: writes the next generation: today's members (minus `remove`, plus `add` as (name, relative path)) each
/// captured under its store's edit lock.
///
/// # Errors
/// Not a database, a damaged current catalog, a bad or repeated name or path, overlapping members, a member that
/// is not a store, holds a link, an unfinished write or a file that does not verify.
///
/// # Security
/// One committer at a time; the generation file is published no-clobber before `catalog.nxdbp` is replaced by an
/// atomic rename, so a crash leaves a whole catalog; the current catalog must match the newest generation file
/// (else the commit stops rather than fork the chain; NIST AU-10).
pub fn commit(db: &Path, add: &[(String, String)], remove: &[String]) -> Result<CommitReport, String> {
    let t0 = Instant::now();
    let _l = lock(db)?;
    let (cur, cur_root) = read_current(db)?;
    let next_gen = cur
        .generation
        .checked_add(1)
        .filter(|g| *g < MAX_GENERATIONS)
        .ok_or("too many generations")?;
    let (_, latest_root) = read_catalog(&generation_path(db, cur.generation))?;
    if latest_root != cur_root {
        return Err("catalog.nxdbp does not match its generation file; run `nxdb db log` and repair first".into());
    }
    if generation_path(db, next_gen).exists() {
        return Err("a newer generation file exists; run `nxdb db log` and repair first".into());
    }
    let mut members: Vec<(String, String)> = Vec::new();
    for m in &cur.members {
        if !remove.contains(&m.name) {
            members.push((m.name.clone(), m.path.clone()));
        }
    }
    for r in remove {
        if !cur.members.iter().any(|m| &m.name == r) {
            return Err(format!("no member named {r}"));
        }
    }
    for (n, p) in add {
        if !valid_member_name(n) {
            return Err("member names: 1..32 of a-z 0-9 _ -".into());
        }
        if members.iter().any(|(x, _)| x == n) {
            return Err(format!(
                "member {n} exists (remove it first, or commit without --add to refresh it)"
            ));
        }
        members.push((n.clone(), p.clone()));
    }
    if members.len() > MAX_MEMBERS {
        return Err("too many members".into());
    }
    let mut out = Vec::new();
    let mut bytes = 0u64;
    for (n, p) in &members {
        let (m, b) = capture_member(db, n, p)?;
        bytes = bytes.saturating_add(b);
        out.push(m);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    let c = Catalog {
        format: FORMAT.into(),
        database: cur.database.clone(),
        generation: next_gen,
        created_unix_ms: now_ms(),
        prev_root: Some(cur_root.clone()),
        genesis_root: Some(cur.genesis_root.clone().unwrap_or(cur_root)),
        members: out,
    };
    check(&c)?;
    let root = write_catalog(&generation_path(db, next_gen), &c, false)?;
    let root2 = write_catalog(&db.join(CATALOG_FILE), &c, true)?;
    debug_assert_eq!(root, root2);
    Ok(CommitReport {
        database: c.database.clone(),
        generation: next_gen,
        catalog_root: root,
        genesis_root: c.genesis_root.clone().unwrap_or_default(),
        members: c.members.len(),
        files: c.members.iter().map(|m| m.files.len()).sum(),
        bytes,
        seconds: t0.elapsed().as_secs_f64(),
    })
}

/// NXDB-59: opens a `"store"` member through the current catalog after verifying its files (missing,
/// changed, and unlisted files are refused).
///
/// # Security
/// Fails closed (NIST SI-7, CWE-345): refuses non-store members, symlinked paths, missing/changed
/// files, and unlisted files in the member folder before opening `Store`.
pub fn open_verified_store(db: &Path, member: &str, sketch_ram_mb: u64) -> Result<crate::store::Store, String> {
    if !valid_member_name(member) {
        return Err(format!("invalid member name: {member}"));
    }
    let (c, _) = load(db, None)?;
    let m = c
        .members
        .iter()
        .find(|m| m.name == member)
        .ok_or_else(|| format!("member not in catalog: {member}"))?;
    if m.kind != "store" {
        return Err(format!("member {member} is kind {}, expected store", m.kind));
    }
    let rep = verify(db, None, false)?;
    let chk = rep
        .members
        .iter()
        .find(|mc| mc.name == member)
        .ok_or_else(|| format!("member check missing for {member}"))?;
    if chk.missing > 0 || chk.changed > 0 || chk.unlisted > 0 {
        return Err(format!(
            "catalog verification failed for {member}: missing={} changed={} unlisted={}",
            chk.missing, chk.changed, chk.unlisted
        ));
    }
    let dir = member_dir(db, &m.path)?;
    crate::store::Store::open(&dir, sketch_ram_mb)
}

/// Reads the current catalog of the database in `db`.
///
/// # Errors
/// As `read_catalog`; a folder that is missing or holds no catalog is said in words, without its path (CWE-209).
fn read_current(db: &Path) -> Result<(Catalog, String), String> {
    let file = db.join(CATALOG_FILE);
    match std::fs::symlink_metadata(&file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(format!(
            "no nxdb database there: the folder is missing or holds no {CATALOG_FILE}"
        )),
        _ => read_catalog(&file),
    }
}

/// Reads generation `g` (None: the current catalog).
///
/// # Errors
/// As [`read_current`]; a generation that this database does not have is said in words.
pub fn load(db: &Path, g: Option<u64>) -> Result<(Catalog, String), String> {
    match g {
        None => read_current(db),
        Some(g) => {
            let file = generation_path(db, g);
            if matches!(std::fs::symlink_metadata(&file), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
                // Correctness: a wrong folder is named as such, not as a missing generation.
                let now = read_current(db)?.0.generation;
                return Err(format!(
                    "this database has no generation {g} (the current one is {now}; `nxdb db log` lists them)"
                ));
            }
            let (c, r) = read_catalog(&file)?;
            if c.generation != g {
                return Err(format!("generation file {g} holds generation {}", c.generation));
            }
            Ok((c, r))
        }
    }
}

/// NXDB-59: checks today's files against generation `g` (None: the current catalog). `full` reads every chunk of
/// every partition; otherwise each partition's manifest (its root) and size, and every other file's SHA-256.
///
/// # Security
/// Read-only. A link where a file should be counts as changed; any extra file inside a member is reported as
/// unlisted (a planted file), never trusted.
pub fn verify(db: &Path, g: Option<u64>, full: bool) -> Result<VerifyReport, String> {
    let t0 = Instant::now();
    let (c, root) = load(db, g)?;
    let mut members = Vec::new();
    let mut ok = true;
    for m in &c.members {
        let mut chk = MemberCheck {
            name: m.name.clone(),
            files: m.files.len(),
            missing: 0,
            changed: 0,
            unlisted: 0,
            missing_paths: Vec::new(),
            changed_paths: Vec::new(),
            unlisted_paths: Vec::new(),
        };
        let push = |v: &mut Vec<String>, n: &mut usize, p: &str| {
            *n += 1;
            if v.len() < MAX_LISTED {
                v.push(p.to_string());
            }
        };
        let dir = match member_dir(db, &m.path) {
            Ok(d) => d,
            Err(_) => {
                for f in &m.files {
                    push(&mut chk.missing_paths, &mut chk.missing, &f.path);
                }
                ok = false;
                members.push(chk);
                continue;
            }
        };
        let listed: BTreeSet<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
        for f in &m.files {
            let abs = dir.join(&f.path);
            let md = match std::fs::symlink_metadata(&abs) {
                Ok(md) => md,
                Err(_) => {
                    push(&mut chk.missing_paths, &mut chk.missing, &f.path);
                    continue;
                }
            };
            let same = md.is_file()
                && md.len() == f.bytes
                && match (&f.root, &f.sha256) {
                    (Some(r), _) => PartitionReader::open(&abs)
                        .ok()
                        .filter(|rd| &rd.manifest().root == r)
                        .is_some_and(|mut rd| !full || rd.verify_all().is_ok()),
                    (None, Some(h)) => sha256_file(&abs).ok().as_ref() == Some(h),
                    (None, None) => false,
                };
            if !same {
                push(&mut chk.changed_paths, &mut chk.changed, &f.path);
            }
        }
        match scan(&dir) {
            Ok(found) => {
                for f in found {
                    let p = key(&f);
                    if !listed.contains(p) {
                        push(&mut chk.unlisted_paths, &mut chk.unlisted, p);
                    }
                }
            }
            // SECURITY: a folder that cannot be listed (too deep, unreadable) is never reported clean (fail closed).
            Err(e) => push(
                &mut chk.unlisted_paths,
                &mut chk.unlisted,
                &format!("(not listed: {e})"),
            ),
        }
        ok &= chk.missing == 0 && chk.changed == 0 && chk.unlisted == 0;
        members.push(chk);
    }
    // The quick check compares a partition's size and manifest only. Say so in words, with the amount left unread, so
    // that nobody takes its `ok` for a check of the contents.
    let mut not_checked = Vec::new();
    if !full {
        let (n, bytes) = c
            .members
            .iter()
            .flat_map(|m| &m.files)
            .filter(|f| f.root.is_some())
            .fold((0usize, 0u64), |(n, b), f| (n + 1, b.saturating_add(f.bytes)));
        if n > 0 {
            not_checked.push(format!(
                "the contents of {n} partition files ({bytes} bytes): only their size and manifest were compared; add \
                 --full to read every byte"
            ));
        }
    }
    Ok(VerifyReport {
        database: c.database.clone(),
        generation: c.generation,
        catalog_root: root.clone(),
        genesis_root: c.genesis_root.clone().unwrap_or(root),
        full,
        ok,
        not_checked,
        members,
        seconds: t0.elapsed().as_secs_f64(),
    })
}

/// NXDB-59: walks `catalogs/g00000000.nxdbp` onwards and checks the chain: each file verifies, holds its own
/// generation, names the previous file's root and the genesis root; stops at the first gap or break. `last` limits
/// the entries shown.
///
/// # Security
/// Read-only; fail closed: nothing after a break is counted as part of the chain (NIST AU-10, CWE-345).
pub fn log(db: &Path, last: usize) -> Result<CatalogLog, String> {
    let (cur, cur_root) = read_current(db)?;
    let mut entries: Vec<LogEntry> = Vec::new();
    let mut chain_ok = true;
    let mut first_bad = None;
    let mut prev: Option<String> = None;
    let mut genesis = String::new();
    let mut g = 0u64;
    while g < MAX_GENERATIONS {
        let p = generation_path(db, g);
        if !p.exists() {
            break;
        }
        let linked = match read_catalog(&p) {
            Ok((c, root)) => {
                let good = c.generation == g
                    && c.database == cur.database
                    && c.prev_root == prev
                    && (g == 0 || c.genesis_root.as_deref() == Some(genesis.as_str()));
                if good {
                    if g == 0 {
                        genesis = root.clone();
                    }
                    entries.push(LogEntry {
                        generation: g,
                        root: root.clone(),
                        created_unix_ms: c.created_unix_ms,
                        members: c.members.len(),
                        files: c.members.iter().map(|m| m.files.len()).sum(),
                    });
                    prev = Some(root);
                }
                good
            }
            Err(_) => false,
        };
        if !linked {
            chain_ok = false;
            first_bad = Some(g);
            break;
        }
        g += 1;
    }
    if entries.is_empty() && first_bad.is_none() {
        chain_ok = false;
        first_bad = Some(0);
    }
    let latest = entries.last().map(|e| e.root.clone());
    let current_is_latest = chain_ok && latest.as_deref() == Some(cur_root.as_str());
    let generations = entries.len() as u64;
    let skip = entries.len().saturating_sub(last);
    Ok(CatalogLog {
        database: cur.database,
        generations,
        chain_ok,
        first_bad_generation: first_bad,
        genesis_root: genesis,
        current_root: cur_root,
        current_is_latest,
        tail: entries.split_off(skip),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny store built the normal way, inside `db/<rel>` (the corpus is written outside the database folder).
    fn tiny_store(db: &Path, rel: &str) {
        let dir = db.join(rel);
        std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
        let docs = [
            (
                "Place",
                "Stream",
                "River",
                "the gunnison river flows west through colorado canyons",
            ),
            (
                "Place",
                "Stream",
                "River",
                "the colorado river carved the grand canyon over ages",
            ),
            (
                "Agent",
                "Athlete",
                "Runner",
                "a runner won the city marathon in record time",
            ),
            (
                "Agent",
                "Athlete",
                "Runner",
                "the sprinter trained on the track every morning",
            ),
        ];
        let mut s = String::new();
        for (i, (a, b, c, t)) in docs.iter().enumerate() {
            let shard = format!("{a}/{b}/{c}/s000");
            s.push_str(
                &serde_json::json!({"id": 100 + i, "l1": a, "l2": b, "l3": c, "shard": shard, "text": t}).to_string(),
            );
            s.push('\n');
        }
        let corpus = db.with_extension(format!("{}.jsonl", rel.replace('/', "_")));
        std::fs::write(&corpus, s).unwrap();
        crate::store::build(&corpus, &dir, 4).unwrap();
        std::fs::remove_file(&corpus).unwrap();
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-cat-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn genesis_commit_verify_and_log_chain() {
        let db = tmp("chain");
        let g0 = init(&db, "demo").unwrap();
        assert_eq!(g0.generation, 0);
        assert_eq!(g0.catalog_root, g0.genesis_root);
        tiny_store(&db, "stores/wiki");
        let g1 = commit(&db, &[("wiki".into(), "stores/wiki".into())], &[]).unwrap();
        assert_eq!(g1.generation, 1);
        assert_eq!(g1.genesis_root, g0.genesis_root);
        assert!(g1.files >= 2, "router and at least one partition listed");
        let v = verify(&db, None, true).unwrap();
        assert!(v.ok, "{v:?}");
        // A refresh with no change gives a new generation with the same members.
        let g2 = commit(&db, &[], &[]).unwrap();
        assert_eq!(g2.generation, 2);
        let l = log(&db, 10).unwrap();
        assert!(l.chain_ok && l.current_is_latest && l.generations == 3, "{l:?}");
        assert_eq!(l.genesis_root, g0.genesis_root);
        // Generation 1 still describes today's files.
        assert!(verify(&db, Some(1), false).unwrap().ok);
        std::fs::remove_dir_all(&db).unwrap();
    }

    #[test]
    fn an_embodied_body_is_a_member_and_its_new_records_show_as_changes() {
        let db = tmp("body");
        init(&db, "demo").unwrap();
        std::fs::create_dir_all(db.join("bodies")).unwrap();
        let mut b = crate::body::Body::create(&db.join("bodies/agent")).unwrap();
        b.task_add(None, "first step", None, 1).unwrap();
        drop(b);
        let g = commit(&db, &[("agent".into(), "bodies/agent".into())], &[]).unwrap();
        let (c, _) = load(&db, None).unwrap();
        assert_eq!(c.members[0].kind, "embodied");
        assert_eq!(g.files, 2, "checkpoint and journal listed, lock file not");
        assert!(verify(&db, None, true).unwrap().ok);
        // While a writer holds the body, a commit waits for the lock and then reports it busy.
        let mut b = crate::body::Body::open_rw(&db.join("bodies/agent")).unwrap();
        assert!(commit(&db, &[], &[]).unwrap_err().contains("another process"));
        b.task_add(None, "second step", None, 1).unwrap();
        drop(b);
        let v = verify(&db, None, false).unwrap();
        assert_eq!(
            v.members[0].changed_paths,
            vec!["body-00000000000000000000.journal".to_string()]
        );
        assert!(commit(&db, &[], &[]).is_ok());
        assert!(verify(&db, None, true).unwrap().ok);
        // A body whose journal was edited is refused at commit.
        let jp = db.join("bodies/agent/body-00000000000000000000.journal");
        let raw = std::fs::read_to_string(&jp).unwrap();
        std::fs::write(&jp, raw.replace("second step", "secund step")).unwrap();
        assert!(commit(&db, &[], &[]).unwrap_err().contains("hash"));
        std::fs::remove_dir_all(&db).unwrap();
    }

    #[test]
    fn planted_changed_and_missing_files_are_reported() {
        let db = tmp("tamper");
        init(&db, "demo").unwrap();
        tiny_store(&db, "stores/wiki");
        commit(&db, &[("wiki".into(), "stores/wiki".into())], &[]).unwrap();
        let store = db.join("stores/wiki");
        // Planted file.
        std::fs::write(store.join("parts/p999999.nxdbp"), b"planted").unwrap();
        // Changed file: flip one byte at the end of the router (a data chunk, so the full check catches it).
        let router = store.join("router.nxdbp");
        let mut bytes = std::fs::read(&router).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&router, &bytes).unwrap();
        let v = verify(&db, None, true).unwrap();
        assert!(!v.ok && v.not_checked.is_empty(), "{:?}", v.not_checked);
        assert_eq!(v.members[0].unlisted_paths, vec!["parts/p999999.nxdbp".to_string()]);
        assert_eq!(v.members[0].changed_paths, vec!["router.nxdbp".to_string()]);
        // Missing file.
        std::fs::remove_file(store.join("ids.nxdbp")).unwrap();
        let v = verify(&db, None, false).unwrap();
        assert_eq!(v.members[0].missing_paths, vec!["ids.nxdbp".to_string()]);
        // A commit refuses a store whose files do not verify.
        assert!(commit(&db, &[], &[]).is_err());
        std::fs::remove_dir_all(&db).unwrap();
    }

    /// The quick check cannot see a changed content byte; its report says which contents it did not read.
    #[test]
    fn the_quick_check_says_what_it_did_not_read() {
        let db = tmp("quick");
        init(&db, "demo").unwrap();
        assert!(
            verify(&db, None, false).unwrap().not_checked.is_empty(),
            "nothing to read in an empty database"
        );
        tiny_store(&db, "stores/wiki");
        commit(&db, &[("wiki".into(), "stores/wiki".into())], &[]).unwrap();
        let router = db.join("stores/wiki/router.nxdbp");
        let mut bytes = std::fs::read(&router).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&router, &bytes).unwrap();
        let quick = verify(&db, None, false).unwrap();
        assert!(quick.ok, "same size, same manifest");
        assert_eq!(quick.not_checked.len(), 1);
        assert!(quick.not_checked[0].contains("--full"), "{:?}", quick.not_checked);
        let full = verify(&db, None, true).unwrap();
        assert!(!full.ok && full.not_checked.is_empty());
        std::fs::remove_dir_all(&db).unwrap();
    }

    #[test]
    fn a_broken_chain_is_found_and_stops_commits() {
        let db = tmp("broken");
        init(&db, "demo").unwrap();
        tiny_store(&db, "stores/wiki");
        commit(&db, &[("wiki".into(), "stores/wiki".into())], &[]).unwrap();
        commit(&db, &[], &[]).unwrap();
        // Replace generation 1 with a different but valid catalog (a rewritten history).
        let (mut c1, _) = load(&db, Some(1)).unwrap();
        c1.created_unix_ms += 1;
        std::fs::remove_file(generation_path(&db, 1)).unwrap();
        write_catalog(&generation_path(&db, 1), &c1, false).unwrap();
        let l = log(&db, 10).unwrap();
        assert!(!l.chain_ok);
        assert_eq!(l.first_bad_generation, Some(2), "generation 2 no longer links to 1");
        // catalog.nxdbp replaced by an older generation: commit refuses to fork the chain.
        let (c0, _) = load(&db, Some(0)).unwrap();
        write_catalog(&db.join(CATALOG_FILE), &c0, true).unwrap();
        assert!(commit(&db, &[], &[]).is_err());
        std::fs::remove_dir_all(&db).unwrap();
    }

    #[test]
    fn names_paths_links_and_overlaps_are_refused() {
        assert!(valid_member_path("stores/wiki"));
        for bad in [
            "",
            "/abs",
            "../up",
            "a/../b",
            "a//b",
            ".hidden",
            "catalogs",
            "catalog.nxdbp",
            "a/b/c/d/e",
        ] {
            assert!(!valid_member_path(bad), "{bad}");
        }
        assert!(!valid_member_name("Wiki"));
        assert!(!valid_database_name(".x"));
        let db = tmp("rules");
        init(&db, "demo").unwrap();
        assert!(init(&db, "demo").is_err(), "not empty");
        tiny_store(&db, "stores/wiki");
        assert!(commit(
            &db,
            &[("x".into(), "stores".into()), ("y".into(), "stores/wiki".into())],
            &[]
        )
        .is_err());
        assert!(commit(&db, &[("x".into(), "../outside".into())], &[]).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(db.join("stores/wiki"), db.join("linked")).unwrap();
            assert!(
                commit(&db, &[("x".into(), "linked".into())], &[]).is_err(),
                "a linked member is refused"
            );
        }
        // Overlapping member paths are refused by the catalog check itself.
        let mut c = load(&db, None).unwrap().0;
        for (n, p) in [("a", "stores"), ("b", "stores/wiki")] {
            c.members.push(Member {
                name: n.into(),
                kind: "store".into(),
                path: p.into(),
                router_root: None,
                files: Vec::new(),
            });
        }
        assert!(check(&c).unwrap_err().contains("overlap"));
        // An unfinished write is refused.
        std::fs::write(db.join("stores/wiki/router.nxdbp.next"), b"x").unwrap();
        let e = commit(&db, &[("wiki".into(), "stores/wiki".into())], &[]).unwrap_err();
        assert!(e.contains("unfinished"), "{e}");
        std::fs::remove_file(db.join("stores/wiki/router.nxdbp.next")).unwrap();
        commit(&db, &[("wiki".into(), "stores/wiki".into())], &[]).unwrap();

        // NXDB-59: open_verified_store succeeds on a clean catalog and refuses planted/tampered files.
        let st = open_verified_store(&db, "wiki", 64).unwrap();
        drop(st);
        std::fs::write(db.join("stores/wiki/planted.txt"), b"unlisted").unwrap();
        let err = open_verified_store(&db, "wiki", 64).err().unwrap();
        assert!(err.contains("unlisted=1"), "{err}");
        std::fs::remove_dir_all(&db).unwrap();
    }
}
