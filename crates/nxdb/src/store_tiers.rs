// =============================================================================
// File: crates/nxdb/src/store_tiers.rs
// Purpose: Tiers in use (plan row NXDB-56; catdb parity DBA-2 and DBA-4). A store's partition files live on one of
//          three tiers:
//            hot      the store's own `parts/` folder (put the store on the fastest drive);
//            warm     `<warm_dir>/<tag>/pNNNNNN.nxdbp` (a slower or bigger drive), still read by queries;
//            archive  sealed archive files `<archive_dir>/<tag>/aNNNNNN.nxar`, not read by queries until restored.
//          Queries count partition uses (cheap, in RAM; flushed to `tiers-uses.json` once per CLI run); a planner
//          turns the counts into promote / demote moves; the mover copies each file to its new tier, verifies it,
//          charges the destination drive's wear budget (wear.rs, background writes: refused over budget) and only
//          then removes the old copy. Archives are sealed: SHA-256 per partition, the partition's Merkle root, and a
//          manifest whose seal (SHA-256) names the previous seal, so the archives form a hash chain. An archive can
//          be detached (moved to offline media) and re-attached; re-attach verifies every byte before anything in it
//          is used, so a changed byte is refused.
//
//          Files in a store folder (all optional; a store without them is all hot, as before):
//            tiers.nxdbt       JSON `nxdb-tiers-v1`: tag, tier folders, policy, where each non-hot partition is,
//                              and the seal chain (written atomically under the store's edit lock)
//            tiers-uses.json   JSON `nxdb-tier-uses-v1`: queries counted and per-partition use counts
//          In each `<tier folder>/<tag>/` lies `store-owner.json` (`nxdb-tier-owner-v1`): the path of the store these
//          files belong to.
//          Archive file `aNNNNNN.nxar` (`nxdb-archive-v1`), no padding, so every byte is covered by a hash:
//            0..8          magic `NXDBARC1`
//            8..M          the partition files, back to back, in manifest order
//            M..M+L        manifest JSON (format, tag, seq, created_ms, prev_seal, entries: file, root, offset,
//                          bytes, sha256)
//            last 16       L (u64 LE) and the end magic `NXDBARCE`
//          seal = SHA-256("nxdb-archive-seal-v1" 0x00 || manifest JSON); the store records every seal in order.
//
// Inputs:  store folders (tier state and use files are local state but parsed as untrusted: caps, strict JSON,
//          allow-listed names), archive files handed back by an operator (UNTRUSTED: may come from removable media),
//          tier folder paths from the operator, query reports.
// Outputs: moved partition files, sealed archives, tier / use state files, JSON reports.
// Security controls:
//   - Integrity before use (NIST SI-7, CWE-345, CWE-354): every copied partition is checked chunk by chunk
//     (`verify_all`) and its Merkle root compared with the root the store committed for it, BEFORE its state entry
//     changes and before the old copy is removed. Re-attach checks the seal against the recorded seal and the
//     recorded chain, the store tag, the entry layout and the SHA-256 of every entry over the bytes copied into the
//     store's archive folder, so what is checked is what will be read (no check-then-use window on the medium,
//     CWE-367). Restoring a partition from an archive checks the seal, the entry's SHA-256 and the root again.
//   - Never lose data (CWE-459, CWE-662): copies go to a new temp file, are fsynced and published without clobber;
//     the tier state is replaced atomically; the source is removed only after the state names the new place, and a
//     path written in the same run is never on the removal list. A crash at any point leaves at least one verified
//     copy that the state or the hot-first rule finds.
//   - A copied store (`cp -r`) carries the tag of the original, so both read the same tier folders. The owner note
//     tells them apart: only the store it names removes, writes, seals or detaches files there. A copy, or a store
//     without a note, leaves them alone and says so (`claim` settles it after a store was moved).
//   - Forgetting (CWE-212, CWE-459): `Store::forget` removes the partition's older warm copy at once (`after_forget`)
//     and names what may still hold the text: a warm copy it could not or must not remove, and every sealed archive
//     made from that partition. Archives are never changed: they are the person's own sealed files. An old copy that
//     could not be removed is reported (`not_removed`) and stays in the state until it is gone.
//   - Path traversal and links (CWE-22, CWE-59): only allow-listed names (`p` + 6 digits + `.nxdbp`, `a` + 6
//     digits + `.nxar`) become file names, always inside `<tier>/<tag>`; tier folders are absolute, canonical and
//     not links; files are opened with O_NOFOLLOW on Unix and their type checked on the handle.
//   - Resource bounds (CWE-400, CWE-190): state, use and manifest sizes capped before parsing; counts saturate;
//     archive offsets checked with checked arithmetic.
//   - Wear (NIST SC-5): every move is charged to its destination drive as a background write before it starts and
//     refused when the drive's daily NXDB budget is used; the charge is settled to the bytes really written.
//   - Concurrency (CWE-362): moves, seals, detach and attach hold the store's edit lock, so they never interleave
//     with teach / forget / compact. Readers are not locked: a partition moved under an open store is found again
//     at its new place (`relocate`) and its root checked, so a reader never serves a wrong file.
//   - Errors are one line without file contents (CWE-209).
// Dependencies: partition.rs (reader, no-clobber publish), store.rs (open, committed roots), wear.rs, storage.rs,
//          serde / serde_json / sha2 / ring (CSPRNG for the tag), libc (O_NOFOLLOW). No new dependency.
// =============================================================================

use super::{edit, QueryReport, Store};
use crate::partition::{hex, publish_no_clobber, temp_path_for, PartitionReader};
use crate::sliced::SlicedUse;
use crate::{storage, wear};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Tier state file in a store folder.
pub const TIERS_FILE: &str = "tiers.nxdbt";
/// Use counts file in a store folder.
pub const USES_FILE: &str = "tiers-uses.json";
/// Format tags.
pub const TIERS_FORMAT: &str = "nxdb-tiers-v1";
pub const USES_FORMAT: &str = "nxdb-tier-uses-v1";
pub const ARCHIVE_FORMAT: &str = "nxdb-archive-v1";
/// Note in `<tier folder>/<tag>/` that names the store the files belong to.
pub const OWNER_FILE: &str = "store-owner.json";
pub const OWNER_FORMAT: &str = "nxdb-tier-owner-v1";
/// Archive magic at the start and at the end of the file.
pub const ARCHIVE_MAGIC: [u8; 8] = *b"NXDBARC1";
pub const ARCHIVE_END: [u8; 8] = *b"NXDBARCE";
/// Domain separation for the seal hash, so a seal can never be confused with another NXDB hash.
const SEAL_DOMAIN: &[u8] = b"nxdb-archive-seal-v1\0";
/// Largest tier state / use file read. SECURITY: CWE-400.
const MAX_STATE_BYTES: u64 = 64 << 20;
/// Largest archive manifest read. SECURITY: CWE-400.
const MAX_MANIFEST_BYTES: u64 = 64 << 20;
/// Most partitions in one archive, and largest archive.
pub const MAX_ARCHIVE_ENTRIES: usize = 65_536;
pub const MAX_ARCHIVE_BYTES: u64 = 1 << 40;
/// Most seals kept in one store's chain.
const MAX_SEALS: usize = 1_000_000;
/// Longest tier folder path accepted.
const MAX_DIR_BYTES: usize = 4096;
/// Largest owner note read (a path and a format tag). SECURITY: CWE-400.
const MAX_OWNER_BYTES: u64 = 64 << 10;
/// Copy buffer.
const BUF: usize = 1 << 20;

/// Where a partition lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Hot,
    Warm,
    Archive,
}

impl Tier {
    /// Parses `hot`, `warm` or `archive`.
    pub fn parse(s: &str) -> Option<Tier> {
        match s {
            "hot" => Some(Tier::Hot),
            "warm" => Some(Tier::Warm),
            "archive" => Some(Tier::Archive),
            _ => None,
        }
    }
}

/// When partitions move. Ages are counted in queries (the store's own clock), not in wall time, so an idle store
/// never demotes anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Queries without a use before a hot partition goes warm (0 = never).
    pub warm_after: u64,
    /// Queries without a use before a warm (or hot) partition is sealed into an archive (0 = never).
    pub archive_after: u64,
    /// Uses since the last apply that bring a warm or archived partition back to hot (0 = never).
    pub promote_uses: u64,
    /// Most bytes of partition files on the hot tier (0 = no cap); the least used go warm first.
    pub hot_max_bytes: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            warm_after: 2_000,
            archive_after: 20_000,
            promote_uses: 3,
            hot_max_bytes: 0,
        }
    }
}

/// A partition that is not hot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Placed {
    pub tier: Tier,
    /// Merkle root the partition had when it moved (the store's committed root).
    pub root: String,
    /// Archive file holding it (tier archive only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive: Option<String>,
}

/// One sealed archive in the store's chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealRec {
    pub archive: String,
    pub seq: u64,
    pub seal: String,
    pub prev: Option<String>,
    pub parts: Vec<String>,
    /// Size of the archive file; 0 once the person said that the detached file is deleted (`deleted`). The record
    /// itself stays: the next seal names it, so the chain needs it.
    pub bytes: u64,
    /// False after `detach` until a verified `attach`.
    pub attached: bool,
    pub created_ms: u64,
}

impl SealRec {
    /// True when the person reported the detached archive file as deleted ([`deleted`]).
    pub fn is_deleted(&self) -> bool {
        !self.attached && self.bytes == 0
    }
}

/// `store-owner.json` in a tier folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerNote {
    format: String,
    /// Canonical path of the store folder.
    store: String,
}

/// Who the files in one tier folder of a store belong to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Folder {
    /// This store.
    Ours,
    /// The store at another path (`at`). With `there` that store still uses the folder, so this one is its copy; without,
    /// this store was moved from there, or is the copy of a store that cannot be seen now.
    Other { at: String, there: bool },
    /// The folder is there but holds no (readable) note.
    NoNote,
    /// The folder is not there (drive not connected), or is a link.
    Away,
}

impl Folder {
    /// Why this store must not write to or remove from the folder (`which`: `warm` or `archive`); None when it is
    /// this store's own. Each text says what to do next.
    fn refusal(&self, which: &str) -> Option<String> {
        match self {
            Folder::Ours => None,
            Folder::Other { at, there: true } => Some(format!(
                "the {which} folder belongs to the store at {at}, and this store is a copy of it. A copy leaves those \
                 files alone: bring its partitions back with `move --to hot --all`"
            )),
            // `claim` comes first: only the owner removes older copies, which may hold text that was forgotten since.
            Folder::Other { at, there: false } => Some(format!(
                "the {which} folder belongs to the store at {at}, which is not there now. If this store was moved from \
                 there, run `nxdb store tiers <store> claim` once, before anything else. If it is a copy, leave the \
                 folder to that store: bring this one's partitions back with `move --to hot --all`"
            )),
            Folder::NoNote => Some(format!(
                "the {which} folder does not say which store it belongs to (an older nxdb made it): if no copy of \
                 this store uses it, run `nxdb store tiers <store> claim` once"
            )),
            Folder::Away => Some(format!(
                "the {which} folder is not there: connect its drive and try again (if the drive is gone for good, \
                 `nxdb store tiers <store> claim` makes a new folder)"
            )),
        }
    }

    /// One word (or the other store's path) for [`status`].
    fn word(&self) -> String {
        match self {
            Folder::Ours => "own".into(),
            Folder::Other { at, .. } => format!("belongs to {at}"),
            Folder::NoNote => "unclaimed".into(),
            Folder::Away => "not connected".into(),
        }
    }
}

/// `tiers.nxdbt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierState {
    pub format: String,
    /// Random 16 hex digits naming this store's subfolder in the tier folders (so stores can share a folder).
    pub tag: String,
    pub warm_dir: String,
    pub archive_dir: String,
    pub policy: Policy,
    pub placed: BTreeMap<String, Placed>,
    pub seals: Vec<SealRec>,
}

/// Use counts of one partition.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UseRec {
    pub total: u64,
    /// Uses since the last apply.
    pub recent: u64,
    /// Query number of the last use (1-based; 0 = never used).
    pub last: u64,
}

/// `tiers-uses.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Uses {
    pub format: String,
    pub queries: u64,
    pub parts: BTreeMap<String, UseRec>,
}

impl Default for Uses {
    fn default() -> Self {
        Uses {
            format: USES_FORMAT.into(),
            queries: 0,
            parts: BTreeMap::new(),
        }
    }
}

/// One entry of an archive manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveEntry {
    pub file: String,
    pub root: String,
    pub offset: u64,
    pub bytes: u64,
    pub sha256: String,
}

/// Archive manifest (hashed into the seal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveManifest {
    pub format: String,
    pub tag: String,
    pub seq: u64,
    pub created_ms: u64,
    pub prev_seal: Option<String>,
    pub entries: Vec<ArchiveEntry>,
}

// ----------------------------------------------------------------------------------------------------------------
// Names, hex, files
// ----------------------------------------------------------------------------------------------------------------

/// `a` + 6 digits + `.nxar`.
fn is_archive_file(n: &str) -> bool {
    n.len() == 12 && n.starts_with('a') && n.ends_with(".nxar") && n[1..7].bytes().all(|c| c.is_ascii_digit())
}

fn archive_name(seq: u64) -> String {
    format!("a{seq:06}.nxar")
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_tag(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Opens an existing regular file for reading without following a link at the last component.
///
/// Security: O_NOFOLLOW on Unix (CWE-59); the type is checked on the opened handle (CWE-367).
fn open_plain(p: &Path) -> Result<(File, u64), String> {
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: refuse a link (CWE-59) and never block on a FIFO.
        o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    if std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_file()) {
        return Err("a tier file is a link or special file; refused".into());
    }
    let f = o.open(p).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "file not found".to_string()
        } else {
            "cannot open the file (a link or special file is refused)".to_string()
        }
    })?;
    let md = f.metadata().map_err(|_| "cannot read the file".to_string())?;
    if !md.is_file() {
        return Err("not a regular file; refused".into());
    }
    Ok((f, md.len()))
}

/// Creates `p` new (never replaces), mode 0600 on Unix.
fn create_new(p: &Path) -> Result<File, String> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: owner-only (CWE-732); create_new refuses an existing name or link (CWE-59, CWE-367).
        o.mode(0o600);
    }
    o.open(p)
        .map_err(|_| "cannot create a temp file in a tier folder".to_string())
}

/// Reads a capped small file (state / uses); None when missing.
fn read_capped(p: &Path) -> Result<Option<Vec<u8>>, String> {
    let (f, len) = match open_plain(p) {
        Ok(x) => x,
        Err(e) if e == "file not found" => return Ok(None),
        Err(e) => return Err(e),
    };
    // SECURITY: size checked before reading (CWE-400).
    if len > MAX_STATE_BYTES {
        return Err("tier state file too large".into());
    }
    let mut v = Vec::with_capacity(len as usize);
    f.take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut v)
        .map_err(|_| "cannot read a tier state file".to_string())?;
    Ok(Some(v))
}

/// Writes `bytes` to `p` atomically: new temp file, fsync, rename over, folder sync (Unix).
///
/// Security: a crash leaves the old or the new file, never a half-written one (CWE-367, CWE-662).
fn write_atomic(p: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = temp_path_for(p).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&tmp);
    let res = (|| {
        let mut f = create_new(&tmp)?;
        f.write_all(bytes)
            .map_err(|_| "cannot write a tier state file".to_string())?;
        f.sync_all().map_err(|_| "cannot sync a tier state file".to_string())?;
        std::fs::rename(&tmp, p).map_err(|_| "cannot replace a tier state file".to_string())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res?;
    sync_dir(p.parent().unwrap_or(Path::new(".")));
    Ok(())
}

fn sync_dir(d: &Path) {
    #[cfg(unix)]
    if let Ok(f) = File::open(d) {
        let _ = f.sync_all();
    }
    #[cfg(not(unix))]
    let _ = d;
}

/// Removes the outdated copy `p` of a partition. True when it is gone; false when it could not be removed, and also
/// when its folder is not there: the drive is then not connected and the copy may still be on it (CWE-212).
fn remove_old_copy(p: &Path) -> bool {
    match std::fs::remove_file(p) {
        Ok(()) => {
            sync_dir(p.parent().unwrap_or(Path::new(".")));
            true
        }
        Err(e) => e.kind() == std::io::ErrorKind::NotFound && p.parent().is_some_and(Path::is_dir),
    }
}

/// Checks a tier folder from the state file or the operator: absolute, bounded, no NUL.
fn check_dir(s: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(s);
    if s.is_empty() || s.len() > MAX_DIR_BYTES || s.contains('\0') || !p.is_absolute() {
        return Err("a tier folder must be an absolute path".into());
    }
    Ok(p)
}

/// `<tier dir>/<tag>`, created when `create`. SECURITY: the folder must be a real folder, not a link (CWE-59).
fn tier_sub(base: &str, tag: &str, create: bool) -> Result<PathBuf, String> {
    let d = check_dir(base)?.join(tag);
    if create {
        std::fs::create_dir_all(&d).map_err(|_| "cannot create a tier folder".to_string())?;
    }
    match std::fs::symlink_metadata(&d) {
        Ok(m) if m.is_dir() => Ok(d),
        Ok(_) => Err("a tier folder is a link or a file; refused".into()),
        Err(_) if !create => Ok(d),
        Err(_) => Err("cannot read a tier folder".into()),
    }
}

/// The store's path as written in owner notes (canonical, so a link or `..` names the same store).
fn store_path(dir: &Path) -> Result<String, String> {
    let c = std::fs::canonicalize(dir).map_err(|_| "cannot resolve the store folder".to_string())?;
    Ok(c.to_string_lossy().into_owned())
}

/// True when the paths `a` and `b` lead to one and the same folder, for example through a link that was left at a store's old
/// place.
///
/// Security: only the resolved paths count. File numbers (inodes) are not unique on every network drive, and a copy that is
/// taken for the original could delete its files (CWE-459). What cannot be resolved counts as another folder.
fn same_folder(a: &Path, b: &Path) -> bool {
    matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(x), Ok(y)) if x == y)
}

/// Writes the owner note into the existing folder `sub` (`<tier folder>/<tag>`).
fn write_owner(sub: &Path, store: &str) -> Result<(), String> {
    let note = OwnerNote {
        format: OWNER_FORMAT.into(),
        store: store.into(),
    };
    let b = serde_json::to_vec_pretty(&note).map_err(|e| e.to_string())?;
    write_atomic(&sub.join(OWNER_FILE), &b)
}

// ----------------------------------------------------------------------------------------------------------------
// State files
// ----------------------------------------------------------------------------------------------------------------

impl TierState {
    /// Loads `tiers.nxdbt` from a store folder; None when the store has no tiers.
    pub fn load(dir: &Path) -> Result<Option<TierState>, String> {
        let Some(b) = read_capped(&dir.join(TIERS_FILE))? else {
            return Ok(None);
        };
        let s: TierState = serde_json::from_slice(&b).map_err(|_| "tiers.nxdbt is not valid".to_string())?;
        s.check()?;
        Ok(Some(s))
    }

    /// Validates every field (the file is local state but may have been edited: CWE-20).
    fn check(&self) -> Result<(), String> {
        let bad = |w: &str| Err(format!("tiers.nxdbt is not valid ({w})"));
        if self.format != TIERS_FORMAT || !is_tag(&self.tag) {
            return bad("format or tag");
        }
        check_dir(&self.warm_dir)?;
        check_dir(&self.archive_dir)?;
        if self.seals.len() > MAX_SEALS || self.placed.len() > super::MAX_PARTITIONS {
            return bad("too many entries");
        }
        let mut prev: Option<&str> = None;
        for (i, s) in self.seals.iter().enumerate() {
            // SECURITY: the recorded chain itself must be unbroken (NIST AU-10 style linking).
            if s.seq != i as u64 + 1
                || s.archive != archive_name(s.seq)
                || !is_hex64(&s.seal)
                || s.prev.as_deref() != prev
                || s.parts.is_empty()
                || s.parts.len() > MAX_ARCHIVE_ENTRIES
                || !s.parts.iter().all(|n| super::is_part_file(n))
            {
                return bad("seal chain");
            }
            prev = Some(&s.seal);
        }
        for (n, p) in &self.placed {
            if !super::is_part_file(n) || !is_hex64(&p.root) {
                return bad("placement");
            }
            match (p.tier, &p.archive) {
                (Tier::Warm, None) => {}
                (Tier::Archive, Some(a)) if self.seal(a).is_some_and(|s| s.parts.contains(n)) => {}
                _ => return bad("placement"),
            }
        }
        Ok(())
    }

    fn seal(&self, archive: &str) -> Option<&SealRec> {
        self.seals.iter().find(|s| s.archive == archive)
    }

    fn save(&self, dir: &Path) -> Result<u64, String> {
        let b = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        write_atomic(&dir.join(TIERS_FILE), &b)?;
        Ok(b.len() as u64)
    }

    /// Tier of partition file `n` (hot when not placed).
    pub fn tier_of(&self, n: &str) -> Tier {
        self.placed.get(n).map_or(Tier::Hot, |p| p.tier)
    }

    fn warm_path(&self, n: &str) -> Result<PathBuf, String> {
        Ok(tier_sub(&self.warm_dir, &self.tag, false)?.join(n))
    }

    fn archive_path(&self, a: &str) -> Result<PathBuf, String> {
        Ok(tier_sub(&self.archive_dir, &self.tag, false)?.join(a))
    }

    /// Who `<base>/<tag>` belongs to, seen from the store at `dir`.
    ///
    /// Security: a copy of a store folder has the same tag, so the tag alone says nothing about who may delete there
    /// (CWE-459, CWE-841). Anything but an exact, readable note counts as not ours (deny by default, NIST AC-3).
    fn folder(&self, dir: &Path, base: &str) -> Folder {
        let Ok(sub) = tier_sub(base, &self.tag, false) else {
            return Folder::Away;
        };
        if !sub.is_dir() {
            return Folder::Away;
        }
        // SECURITY: bounded read of a plain file, never through a link (CWE-400, CWE-59).
        let note = open_plain(&sub.join(OWNER_FILE)).ok().and_then(|(f, len)| {
            let mut v = Vec::new();
            (len <= MAX_OWNER_BYTES).then(|| f.take(MAX_OWNER_BYTES).read_to_end(&mut v).ok())??;
            serde_json::from_slice::<OwnerNote>(&v)
                .ok()
                .filter(|n| n.format == OWNER_FORMAT)
        });
        match note {
            None => Folder::NoNote,
            Some(n) if store_path(dir).is_ok_and(|p| p == n.store) => Folder::Ours,
            // The name in the note still leads here (a link at the old place): this store, not a copy of it.
            Some(n) if same_folder(Path::new(&n.store), dir) => Folder::Ours,
            Some(n) => {
                let there = TierState::load(Path::new(&n.store)).is_ok_and(|o| o.is_some_and(|o| o.tag == self.tag));
                Folder::Other { at: n.store, there }
            }
        }
    }

    fn warm_folder(&self, dir: &Path) -> Folder {
        self.folder(dir, &self.warm_dir)
    }

    fn archive_folder(&self, dir: &Path) -> Folder {
        self.folder(dir, &self.archive_dir)
    }

    /// True when the warm file of partition `n` is the one that this state put there: the state names it as warm, and it
    /// has the root that was noted then.
    ///
    /// Security: the name alone shows nothing. After an older backup of the store was put back, the file can be a newer
    /// one, and the only copy of the state that was replaced (CWE-459, NIST CP-9). Only the manifest is read, no data.
    fn is_known_copy(&self, n: &str) -> bool {
        self.placed.get(n).is_some_and(|p| {
            p.tier == Tier::Warm
                && self
                    .warm_path(n)
                    .is_ok_and(|w| file_root(&w).as_deref() == Some(p.root.as_str()))
        })
    }

    /// Partition files in this store's own warm folder that this state does not use and did not put there: older copies
    /// that a program lost sight of (a store that was moved, nxdb before 2026-12-26), that a crash left, or files of
    /// another state of this store (a backup that was put back at the same place). Empty when the folder is not this
    /// store's own or cannot be read.
    ///
    /// Security: such a file may hold text that was forgotten since, so it must not stay unseen (CWE-212, CWE-459). It may
    /// also be the only copy that another state of the store has, and nothing in the file tells the two apart, so it is
    /// named here and removed only on the person's word ([`MoveOptions::remove_unlisted`]).
    fn unlisted_warm(&self, dir: &Path) -> Vec<String> {
        if self.warm_folder(dir) != Folder::Ours {
            return Vec::new();
        }
        let Some(d) = tier_sub(&self.warm_dir, &self.tag, false)
            .ok()
            .and_then(|s| std::fs::read_dir(s).ok())
        else {
            return Vec::new();
        };
        let mut v: Vec<String> = d
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| super::is_part_file(n))
            // A warm partition without a file in `parts/` is read from here; whether it is whole is for `verify` to say.
            .filter(|n| self.tier_of(n) != Tier::Warm || (dir.join("parts").join(n).exists() && !self.is_known_copy(n)))
            .collect();
        v.sort();
        v
    }

    /// Archives in this store's own archive folder that its seal chain does not know: another state of the store made them
    /// (an older backup was put back since). With `part`, only the ones that hold a partition of this name or cannot be
    /// read.
    ///
    /// Security: such an archive can hold a text that is forgotten here, so it is named (CWE-212). It is never changed.
    fn unlisted_archives(&self, dir: &Path, part: Option<&str>) -> Vec<String> {
        if self.archive_folder(dir) != Folder::Ours {
            return Vec::new();
        }
        let Ok(sub) = tier_sub(&self.archive_dir, &self.tag, false) else {
            return Vec::new();
        };
        let may_hold = |a: &String| {
            part.is_none_or(|n| {
                read_archive_manifest(&sub.join(a))
                    .and_then(|(json, ..)| serde_json::from_slice::<ArchiveManifest>(&json).map_err(|e| e.to_string()))
                    .map_or(true, |m| m.entries.iter().any(|e| e.file == n))
            })
        };
        let mut v: Vec<String> = std::fs::read_dir(&sub)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|a| is_archive_file(a) && self.seal(a).is_none() && may_hold(a))
            .collect();
        v.sort();
        v
    }

    /// Partitions that are only in archive `a` (their place, not every partition it was made from).
    fn only_in(&self, a: &str) -> usize {
        self.placed.values().filter(|p| p.archive.as_deref() == Some(a)).count()
    }
}

impl Uses {
    /// Loads `tiers-uses.json` (empty when missing).
    pub fn load(dir: &Path) -> Result<Uses, String> {
        let Some(b) = read_capped(&dir.join(USES_FILE))? else {
            return Ok(Uses::default());
        };
        let u: Uses = serde_json::from_slice(&b).map_err(|_| "tiers-uses.json is not valid".to_string())?;
        // SECURITY: CWE-20 on local state.
        if u.format != USES_FORMAT
            || u.parts.len() > super::MAX_PARTITIONS
            || !u
                .parts
                .iter()
                .all(|(n, r)| super::is_part_file(n) && r.last <= u.queries)
        {
            return Err("tiers-uses.json is not valid".into());
        }
        Ok(u)
    }

    fn save(&self, dir: &Path) -> Result<u64, String> {
        let b = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        write_atomic(&dir.join(USES_FILE), &b)?;
        Ok(b.len() as u64)
    }
}

// ----------------------------------------------------------------------------------------------------------------
// Store integration (read path)
// ----------------------------------------------------------------------------------------------------------------

/// Warm-tier paths of a store's partitions (empty when the store has no tiers). Used by `Store::open`.
pub(crate) fn warm_paths(dir: &Path) -> Result<HashMap<String, PathBuf>, String> {
    let Some(s) = TierState::load(dir)? else {
        return Ok(HashMap::new());
    };
    let mut m = HashMap::new();
    for (n, p) in &s.placed {
        if p.tier == Tier::Warm {
            m.insert(n.clone(), s.warm_path(n)?);
        }
    }
    Ok(m)
}

/// The file a store reads for partition `n`: the hot copy in `parts/` when there is one (a teach / forget always
/// publishes there), else its warm copy, else the `parts/` path (missing: an archived partition is reported
/// unreadable by queries until it is restored).
pub(crate) fn resolve(dir: &Path, n: &str, warm: &HashMap<String, PathBuf>) -> PathBuf {
    let hot = dir.join("parts").join(n);
    match warm.get(n) {
        Some(w) if !hot.exists() => w.clone(),
        _ => hot,
    }
}

/// Where partition `n` is now, for a store handle that opened it before a tier move (None: no tier state or not
/// readable). The caller still checks the file's root (NIST SI-7).
pub(crate) fn relocate(dir: &Path, n: &str) -> Option<PathBuf> {
    if !super::is_part_file(n) {
        return None;
    }
    let warm = warm_paths(dir).ok()?;
    Some(resolve(dir, n, &warm))
}

/// Refuses whole-store maintenance (compact, slice, index-ids) while partitions are on the warm or archive tier:
/// those commands read every partition from `parts/`. A partition that is in `parts/` and keeps a warm entry only
/// because of an outdated copy on a drive that is not connected does not count.
pub(crate) fn refuse_if_tiered(dir: &Path) -> Result<(), String> {
    let Some(s) = TierState::load(dir)? else {
        return Ok(());
    };
    let parts = dir.join("parts");
    match s.placed.keys().filter(|n| !parts.join(n).exists()).count() {
        0 => Ok(()),
        n => Err(format!(
            "{} on the warm or archive tier: run `nxdb store tiers <store> move --to hot --all --wear-ledger FILE` first",
            if n == 1 { "1 partition is".into() } else { format!("{n} partitions are") }
        )),
    }
}

/// Follow-up of a forget in partition `n`, whose new file was just published in `parts/` (the caller holds the edit
/// lock and the forget is committed): removes the older warm copy, drops its placement, and returns the places that
/// may still hold the forgotten text:
///   - `warm`: the older copy could not be removed (folder not connected, no permission) or must not be (the folder
///     belongs to another store: this one is a copy); its placement stays, so the next `store tiers apply` tries again.
///     Also when the file there is not the copy that this state made ([`TierState::unlisted_warm`]);
///   - `aNNNNNN.nxar`: a sealed archive that was made from this partition and was not reported deleted. Left out when
///     `never_sealed` says that the text came in after the last compaction, because only compacted partitions are
///     sealed (asked only when there is such an archive). An archive in the store's own folder that its chain does not
///     know is always named when it holds a partition of this name;
///   - `tiers`: the tier state cannot be read, so nothing is known about other copies.
///
/// Never an error: the forget itself is done. [`forget_advice`] turns the list into steps.
///
/// Security: CWE-212, CWE-459. Only the allow-listed partition name inside this store's own `<warm>/<tag>` is ever
/// removed (CWE-22), and only an outdated copy that this state made itself: the root the store committed a moment ago is
/// that of the hot file, and the file in the warm folder has the root that the state noted for it. Any other file there
/// can be the only copy of another state of this store (a backup was put back), so it stays and is named (CWE-459, NIST
/// CP-9).
/// Sealed archives belong to the person, so they are named and never changed. Names only, no paths (CWE-209).
pub(crate) fn after_forget(dir: &Path, n: &str, never_sealed: impl FnOnce() -> bool) -> Vec<String> {
    let mut st = match TierState::load(dir) {
        Ok(Some(s)) if super::is_part_file(n) => s,
        Ok(_) => return Vec::new(), // no tiers: `parts/` holds the only copy, and it was just replaced
        Err(_) => return vec!["tiers".into()],
    };
    let mut left = Vec::new();
    let was_warm = st.tier_of(n) == Tier::Warm;
    let old = st.warm_path(n).ok();
    let there = old.as_deref().is_some_and(Path::exists);
    if was_warm || there {
        // SECURITY: the forget's rename must be on disk before the only other copy goes: a power cut between the two
        // would leave neither (CWE-662). Stores without tiers never pay for this sync.
        sync_dir(&dir.join("parts"));
        let ours = st.warm_folder(dir) == Folder::Ours && (!there || st.is_known_copy(n));
        let gone = ours && old.is_some_and(|w| remove_old_copy(&w));
        if !gone {
            left.push("warm".into());
        } else if was_warm {
            st.placed.remove(n);
            // Not fatal when it fails: the next apply or move drops the entry.
            let _ = st.save(dir);
        }
    }
    let made_from = |s: &&SealRec| !s.is_deleted() && s.parts.iter().any(|p| p == n);
    let archives: Vec<String> = st.seals.iter().filter(made_from).map(|s| s.archive.clone()).collect();
    if !archives.is_empty() && !never_sealed() {
        left.extend(archives);
    }
    left.extend(st.unlisted_archives(dir, Some(n)));
    left
}

/// What to do about each place in a forget's `text_may_remain_in` (`left`), as lines for the person. The commands name
/// the store in quotes, so they work for a path with spaces.
///
/// Security: CWE-212, CWE-459: an archive may hold the only copy of other partitions, so the steps say first how many,
/// and never tell the person to delete a file that something still depends on.
pub fn forget_advice(dir: &Path, left: &[String]) -> Vec<String> {
    let st = dir.display();
    let mut out = Vec::new();
    if left.iter().any(|l| l == "tiers") {
        out.push(format!(
            "tiers: tiers.nxdbt cannot be read, so nothing is known about copies on other drives. See `nxdb store \
             tiers \"{st}\" status`"
        ));
    }
    let Ok(Some(ts)) = TierState::load(dir) else {
        return out;
    };
    let apply = format!("`nxdb store tiers \"{st}\" apply --wear-ledger FILE`");
    if left.iter().any(|l| l == "warm") {
        out.push(match ts.warm_folder(dir) {
            Folder::Ours if !ts.unlisted_warm(dir).is_empty() => format!(
                "warm: the warm folder holds files that this store does not use, and one of them is of this partition. If you \
                 put back an older backup of the store, they can be the only copy of what was newer: keep them, and bring \
                 the newer store back. If not, look at them with `nxdb store tiers \"{st}\" apply --dry-run \
                 --remove-unlisted`, then remove them with `nxdb store tiers \"{st}\" apply --remove-unlisted \
                 --wear-ledger FILE`"
            ),
            Folder::Ours => format!("warm: the older copy could not be removed (no permission?). Then run {apply}"),
            Folder::Away => {
                format!("warm: the older copy could not be reached. Connect the warm drive, then run {apply}")
            }
            f => format!(
                "warm: the older copy was left alone: {}",
                f.refusal("warm").unwrap_or_default()
            ),
        });
    }
    for a in left.iter().filter(|l| is_archive_file(l) && ts.seal(l).is_none()) {
        out.push(format!(
            "{a}: this archive lies in the store's archive folder, but the store does not know it: another state of the \
             store made it, and an older backup was put back since. It holds another form of this partition, or it cannot \
             be read. When no state of the store needs it any more, delete the file yourself"
        ));
    }
    let archives: Vec<&SealRec> = left.iter().filter_map(|l| ts.seal(l)).collect();
    if archives.is_empty() {
        return out;
    }
    out.push("sealed archives are never changed. To remove the text from them:".into());
    if archives.iter().any(|s| s.attached || ts.only_in(&s.archive) > 0) {
        out.push(format!(
            "bring every partition back: `nxdb store tiers \"{st}\" move --to hot --all --wear-ledger FILE`. Go on \
             only when the report says \"refused\": 0"
        ));
    }
    for s in archives {
        let a = &s.archive;
        let only = match ts.only_in(a) {
            0 => String::new(),
            1 => " (1 partition exists only in this archive: do not delete it before that)".into(),
            n => format!(" ({n} partitions exist only in this archive: do not delete it before that)"),
        };
        let done = format!("then run `nxdb store tiers \"{st}\" deleted {a}`");
        out.push(if s.attached {
            format!(
                "{a}{only}: `nxdb store tiers \"{st}\" detach {a} --to DIR` (an existing folder), delete DIR/{a}, {done}"
            )
        } else if only.is_empty() {
            format!("{a} is detached: delete the file where you keep it, {done}")
        } else {
            format!(
                "{a}{only} is detached: first `nxdb store tiers \"{st}\" attach FILE --wear-ledger FILE`, bring every \
                 partition back, detach it again, delete the file, {done}"
            )
        });
    }
    out
}

/// The Merkle root in the manifest of the partition file at `p`; `None` when it is missing, a link or no partition. The
/// data is not checked against it.
fn file_root(p: &Path) -> Option<String> {
    let (f, _) = open_plain(p).ok()?;
    PartitionReader::from_file(f).ok().map(|r| r.manifest().root.clone())
}

/// The next step when partition `n` cannot be read because of its tier: it is in an archive, or on a warm drive that
/// is not connected. None when its tier is not the reason.
pub(crate) fn unreadable_hint(dir: &Path, n: &str) -> Option<String> {
    let st = TierState::load(dir).ok()??;
    let p = st.placed.get(n)?;
    let Some(a) = p.archive.as_deref() else {
        return (st.warm_folder(dir) == Folder::Away).then(|| {
            format!("partition {n} is on the warm drive, which is not connected: connect it, then try again")
        });
    };
    let back = format!("`nxdb store tiers <store> move --to hot --part {n} --wear-ledger FILE`, then try again");
    Some(if st.seal(a).is_some_and(|s| s.attached) {
        format!("partition {n} is in archive {a}: run {back}")
    } else {
        format!(
            "partition {n} is in archive {a}, which is detached: run `nxdb store tiers <store> attach FILE \
             --wear-ledger FILE` with that file, then {back}"
        )
    })
}

// ----------------------------------------------------------------------------------------------------------------
// Use counting
// ----------------------------------------------------------------------------------------------------------------

/// Use counts of queries run on one open store, kept in RAM until [`flush_uses`].
pub struct UseTally {
    shard_file: HashMap<String, String>,
    queries: u64,
    /// file -> (uses, query number of the last use within this tally)
    counts: BTreeMap<String, (u64, u64)>,
}

impl UseTally {
    /// A tally for `store` (maps the shard names in query reports to partition files).
    pub fn new(store: &Store) -> UseTally {
        let shard_file = store
            .index
            .partitions
            .iter()
            .zip(&store.files)
            .filter_map(|(p, f)| Some((p.name.clone(), f.file_name()?.to_str()?.to_string())))
            .collect();
        UseTally {
            shard_file,
            queries: 0,
            counts: BTreeMap::new(),
        }
    }

    /// Counts one query: every partition it selected (read, listed or unreadable) is used once. Cost: a hash lookup
    /// per selected partition.
    pub fn add(&mut self, r: &QueryReport) {
        let used: BTreeSet<String> = r
            .order
            .iter()
            .chain(&r.partitions_unreadable)
            .filter_map(|s| self.shard_file.get(s).cloned())
            .collect();
        self.add_files(used.iter().map(String::as_str));
    }

    /// Counts one question that used these partition files (each name once).
    fn add_files<'a>(&mut self, files: impl IntoIterator<Item = &'a str>) {
        self.queries += 1;
        for f in files {
            let e = match self.counts.get_mut(f) {
                Some(e) => e,
                None => self.counts.entry(f.to_string()).or_insert((0, 0)),
            };
            e.0 = e.0.saturating_add(1);
            e.1 = self.queries;
        }
    }

    /// Queries counted so far.
    pub fn queries(&self) -> u64 {
        self.queries
    }
}

/// Questions after which a program that stays open writes its use counts.
const USES_FLUSH_AFTER: u64 = 64;
/// Longest time between two such writes, and the pause after one that failed.
const USES_FLUSH_EVERY: Duration = Duration::from_secs(60);
/// How long a command that is about to end waits for another editor before it gives up its counts.
pub const USES_WAIT: Duration = Duration::from_millis(250);

/// The use counts of one open store that writes them itself ([`Store::count_uses`]).
///
/// Security: memory is bounded by the number of partitions (CWE-400). A write takes the store's edit lock without
/// waiting, so that counting never holds up an answer; counts that could not be written are kept and tried again.
pub struct UseLog {
    dir: PathBuf,
    tally: UseTally,
    /// When a write was last tried, and whether it failed.
    last: Instant,
    failed: bool,
}

impl UseLog {
    /// An empty log for the store folder `dir`.
    pub(super) fn new(dir: &Path) -> UseLog {
        UseLog {
            dir: dir.to_path_buf(),
            tally: UseTally {
                shard_file: HashMap::new(),
                queries: 0,
                counts: BTreeMap::new(),
            },
            last: Instant::now(),
            failed: false,
        }
    }

    /// Counts one question that used the partition files `files`, and writes the counts when it is time.
    pub(super) fn note<'a>(&mut self, files: impl IntoIterator<Item = &'a str>) {
        self.tally.add_files(files);
        let waited = self.last.elapsed() >= USES_FLUSH_EVERY;
        if waited || (!self.failed && self.tally.queries >= USES_FLUSH_AFTER) {
            // A failure (another editor, a folder that cannot be written) is tried again after USES_FLUSH_EVERY.
            let _ = self.flush(Duration::ZERO);
        }
    }

    /// Writes counts that have waited for [`USES_FLUSH_EVERY`]; for a program that waits for questions, so that the last
    /// ones before a pause are not kept in memory only.
    pub(super) fn write_when_due(&mut self) {
        if self.tally.queries > 0 && self.last.elapsed() >= USES_FLUSH_EVERY {
            // As in `note`: a failure is tried again after USES_FLUSH_EVERY.
            let _ = self.flush(Duration::ZERO);
        }
    }

    /// Writes the counts now, waiting at most `wait` for another editor. A store without tiers has no use for them:
    /// they are dropped, and no file is made.
    ///
    /// # Errors
    /// As for [`flush_uses`]; the counts are kept.
    pub(super) fn flush(&mut self, wait: Duration) -> Result<(), String> {
        self.last = Instant::now();
        if self.tally.queries > 0 && self.dir.join(TIERS_FILE).is_file() {
            let written = flush_uses_within(&self.dir, &self.tally, wait);
            self.failed = written.is_err();
            written?;
        }
        self.tally.queries = 0;
        self.tally.counts.clear();
        Ok(())
    }
}

impl Drop for UseLog {
    fn drop(&mut self) {
        // The program ends or closes the store: the last chance. Nobody is left to tell when it fails.
        let _ = self.flush(Duration::ZERO);
    }
}

/// What a flush wrote.
#[derive(Debug, Clone, Serialize)]
pub struct FlushReport {
    pub queries: u64,
    pub partitions: usize,
    pub bytes_written: u64,
}

/// Adds a tally to `tiers-uses.json` (under the store's edit lock; atomic replace).
pub fn flush_uses(dir: &Path, t: &UseTally) -> Result<FlushReport, String> {
    flush_uses_within(dir, t, Duration::from_secs(5))
}

/// [`flush_uses`], waiting at most `wait` for another editor of the store.
pub fn flush_uses_within(dir: &Path, t: &UseTally, wait: Duration) -> Result<FlushReport, String> {
    if t.queries == 0 {
        return Ok(FlushReport {
            queries: 0,
            partitions: 0,
            bytes_written: 0,
        });
    }
    let _lock = edit::lock_once_within(dir, wait)?;
    let mut u = Uses::load(dir)?;
    let base = u.queries;
    for (n, (c, last)) in &t.counts {
        let e = u.parts.entry(n.clone()).or_default();
        // SECURITY: counters saturate (CWE-190).
        e.total = e.total.saturating_add(*c);
        e.recent = e.recent.saturating_add(*c);
        e.last = base.saturating_add(*last);
    }
    u.queries = base.saturating_add(t.queries);
    let bytes_written = u.save(dir)?;
    Ok(FlushReport {
        queries: t.queries,
        partitions: t.counts.len(),
        bytes_written,
    })
}

// ----------------------------------------------------------------------------------------------------------------
// Planner (pure)
// ----------------------------------------------------------------------------------------------------------------

/// A partition as the planner sees it.
#[derive(Debug, Clone)]
pub struct PartView {
    pub file: String,
    pub bytes: u64,
    pub tier: Tier,
    /// False while the partition has edits in force (`store compact` first): it may go warm, not archive.
    pub archivable: bool,
    /// For an archived partition: its archive is attached (restorable).
    pub restorable: bool,
}

/// One planned move.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Move {
    pub file: String,
    pub from: Tier,
    pub to: Tier,
    pub bytes: u64,
    pub reason: String,
}

/// Plans moves from use counts. Deterministic (ties by file name).
///
/// Rules: hot unused for `warm_after` queries -> warm; hot or warm unused for `archive_after` -> archive (only
/// archivable ones); warm or attached-archive used `promote_uses` times since the last apply -> hot; then while the
/// hot tier is over `hot_max_bytes`, the least used hot partitions (fewest recent uses, oldest last use) go warm.
pub fn plan_moves(policy: &Policy, queries: u64, parts: &[PartView], uses: &BTreeMap<String, UseRec>) -> Vec<Move> {
    let zero = UseRec::default();
    let mut target: Vec<(Tier, &'static str)> = Vec::with_capacity(parts.len());
    for p in parts {
        let u = uses.get(&p.file).unwrap_or(&zero);
        let age = queries.saturating_sub(u.last);
        let promote = policy.promote_uses > 0 && u.recent >= policy.promote_uses;
        let archive = policy.archive_after > 0 && age >= policy.archive_after && p.archivable;
        let t = match p.tier {
            Tier::Hot if archive => (Tier::Archive, "unused for archive_after queries"),
            Tier::Hot if policy.warm_after > 0 && age >= policy.warm_after => {
                (Tier::Warm, "unused for warm_after queries")
            }
            Tier::Warm if promote => (Tier::Hot, "used promote_uses times"),
            Tier::Warm if archive => (Tier::Archive, "unused for archive_after queries"),
            Tier::Archive if promote && p.restorable => (Tier::Hot, "used promote_uses times"),
            t => (t, ""),
        };
        target.push(t);
    }
    if policy.hot_max_bytes > 0 {
        let mut hot: u64 = parts
            .iter()
            .zip(&target)
            .filter(|(_, t)| t.0 == Tier::Hot)
            .map(|(p, _)| p.bytes)
            .fold(0u64, u64::saturating_add);
        if hot > policy.hot_max_bytes {
            let mut order: Vec<usize> = (0..parts.len()).filter(|&i| target[i].0 == Tier::Hot).collect();
            order.sort_by_key(|&i| {
                let u = uses.get(&parts[i].file).unwrap_or(&zero);
                (u.recent, u.last, std::cmp::Reverse(parts[i].file.clone()))
            });
            for i in order {
                if hot <= policy.hot_max_bytes {
                    break;
                }
                hot = hot.saturating_sub(parts[i].bytes);
                // A partition that was going to be promoted stays where it is; a hot one goes warm.
                target[i] = match parts[i].tier {
                    Tier::Hot => (Tier::Warm, "hot tier over hot_max_bytes"),
                    t => (t, ""),
                };
            }
        }
    }
    parts
        .iter()
        .zip(target)
        .filter(|(p, t)| p.tier != t.0)
        .map(|(p, t)| Move {
            file: p.file.clone(),
            from: p.tier,
            to: t.0,
            bytes: p.bytes,
            reason: t.1.into(),
        })
        .collect()
}

// ----------------------------------------------------------------------------------------------------------------
// Copy + verify
// ----------------------------------------------------------------------------------------------------------------

/// Copies `len` bytes from `src` (at its current position) into a new temp file next to `dest`, hashing them; then
/// checks the copy as a partition (every chunk, root == `root`) and publishes it at `dest` without clobber. An
/// existing `dest` that is this partition and whole is kept (an earlier interrupted move); any other is replaced.
/// Returns (bytes written, SHA-256 of the copied bytes).
///
/// Security: what is verified is the new file itself, after it was synced, so the copy that will be read is the
/// copy that was checked (NIST SI-7, CWE-367); the temp file is removed on any failure (CWE-459).
fn copy_partition(src: &mut dyn Read, len: u64, dest: &Path, root: &str) -> Result<(u64, [u8; 32]), String> {
    let tmp = temp_path_for(dest).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&tmp);
    let res = (|| -> Result<[u8; 32], String> {
        let out = create_new(&tmp)?;
        let sha = copy_hashed(src, len, &mut wear::Counted(&out))?;
        out.sync_all()
            .map_err(|_| "cannot sync a copied partition".to_string())?;
        drop(out);
        let mut r = PartitionReader::open(&tmp).map_err(|e| format!("copied partition: {e}"))?;
        // SECURITY: the copy must be exactly the committed partition (NIST SI-7, CWE-345).
        if r.manifest().root != root {
            return Err("the partition's root is not the one the store committed; refused".into());
        }
        r.verify_all()
            .map_err(|e| format!("copied partition failed its check: {e}"))?;
        Ok(sha)
    })();
    let sha = match res {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    };
    if let Ok((f, _)) = open_plain(dest) {
        // SECURITY: kept only when every chunk is good: the source is removed next, and a damaged file with the right root
        // would then be the only one (NIST SI-7, CWE-354).
        let same = PartitionReader::from_file(f).is_ok_and(|mut r| r.manifest().root == root && r.verify_all().is_ok());
        if same {
            let _ = std::fs::remove_file(&tmp);
            return Ok((len, sha));
        }
        // A stale or damaged copy in our own tier folder: replaced (allow-listed name, CWE-22).
        std::fs::remove_file(dest).map_err(|_| "cannot replace a stale tier copy".to_string())?;
    }
    publish_no_clobber(&tmp, dest).map_err(|e| e.to_string())?;
    Ok((len, sha))
}

/// Copies exactly `len` bytes, returning their SHA-256. A short source fails.
fn copy_hashed(src: &mut dyn Read, len: u64, out: &mut dyn Write) -> Result<[u8; 32], String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; BUF];
    let mut left = len;
    while left > 0 {
        let take = (left.min(BUF as u64)) as usize;
        src.read_exact(&mut buf[..take])
            .map_err(|_| "source ended early".to_string())?;
        h.update(&buf[..take]);
        out.write_all(&buf[..take])
            .map_err(|_| "cannot write a tier copy".to_string())?;
        left -= take as u64;
    }
    Ok(h.finalize().into())
}

/// Hashes exactly `len` bytes from `src`.
fn hash_n(src: &mut dyn Read, len: u64) -> Result<[u8; 32], String> {
    copy_hashed(src, len, &mut std::io::sink())
}

// ----------------------------------------------------------------------------------------------------------------
// Archives
// ----------------------------------------------------------------------------------------------------------------

fn seal_of(json: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(SEAL_DOMAIN);
    h.update(json);
    hex(&h.finalize())
}

/// Writes a sealed archive at `dest` (new) from `(file, root, path)` sources. Every source is checked as a
/// partition first (root == the committed root, every chunk), then copied with its SHA-256.
fn write_archive(
    dest: &Path,
    tag: &str,
    seq: u64,
    prev: Option<&str>,
    sources: &[(String, String, PathBuf)],
) -> Result<(ArchiveManifest, String, u64), String> {
    if sources.is_empty() || sources.len() > MAX_ARCHIVE_ENTRIES {
        return Err("an archive holds 1 to 65,536 partitions".into());
    }
    let tmp = temp_path_for(dest).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&tmp);
    let res = (|| -> Result<(ArchiveManifest, String, u64), String> {
        let mut out = std::io::BufWriter::with_capacity(BUF, create_new(&tmp)?);
        out.write_all(&ARCHIVE_MAGIC)
            .map_err(|_| "cannot write an archive".to_string())?;
        let mut off = ARCHIVE_MAGIC.len() as u64;
        let mut entries = Vec::with_capacity(sources.len());
        for (file, root, path) in sources {
            let (f, len) = open_plain(path).map_err(|e| format!("{file}: {e}"))?;
            let mut r = PartitionReader::from_file(f.try_clone().map_err(|_| "cannot read a partition".to_string())?)
                .map_err(|e| format!("{file}: {e}"))?;
            // SECURITY: only the committed, fully checked partition is sealed (NIST SI-7).
            if r.manifest().root != *root {
                return Err(format!("{file}: root is not the committed one; not sealed"));
            }
            r.verify_all().map_err(|e| format!("{file}: {e}"))?;
            let mut f = f;
            f.seek(SeekFrom::Start(0))
                .map_err(|_| "cannot read a partition".to_string())?;
            let sha = copy_hashed(&mut f, len, &mut wear::Counted(&mut out))?;
            entries.push(ArchiveEntry {
                file: file.clone(),
                root: root.clone(),
                offset: off,
                bytes: len,
                sha256: hex(&sha),
            });
            off = off.checked_add(len).ok_or("archive too large")?;
        }
        let m = ArchiveManifest {
            format: ARCHIVE_FORMAT.into(),
            tag: tag.into(),
            seq,
            created_ms: wear::now_ms(),
            prev_seal: prev.map(str::to_string),
            entries,
        };
        let json = serde_json::to_vec(&m).map_err(|e| e.to_string())?;
        out.write_all(&json)
            .map_err(|_| "cannot write an archive".to_string())?;
        out.write_all(&(json.len() as u64).to_le_bytes())
            .map_err(|_| "cannot write an archive".to_string())?;
        out.write_all(&ARCHIVE_END)
            .map_err(|_| "cannot write an archive".to_string())?;
        let f = out.into_inner().map_err(|_| "cannot write an archive".to_string())?;
        f.sync_all().map_err(|_| "cannot sync an archive".to_string())?;
        let total = off + json.len() as u64 + 16;
        if total > MAX_ARCHIVE_BYTES {
            return Err("archive too large".into());
        }
        Ok((m, seal_of(&json), total))
    })();
    match res {
        Ok(x) => {
            publish_no_clobber(&tmp, dest).map_err(|e| e.to_string())?;
            Ok(x)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Reads the text of an archive's manifest; nothing in it is checked yet. Returns it with the open file and the place
/// where the manifest starts. The error is the reason alone.
///
/// Security: bounds before any allocation (CWE-400, CWE-125); never through a link (CWE-59).
fn read_archive_manifest(path: &Path) -> Result<(Vec<u8>, File, u64), String> {
    let (mut f, len) = open_plain(path)?;
    if !(24..=MAX_ARCHIVE_BYTES).contains(&len) {
        return Err("size out of bounds".into());
    }
    let mut head = [0u8; 8];
    f.read_exact(&mut head).map_err(|_| "unreadable")?;
    let mut foot = [0u8; 16];
    f.seek(SeekFrom::Start(len - 16)).map_err(|_| "unreadable")?;
    f.read_exact(&mut foot).map_err(|_| "unreadable")?;
    if head != ARCHIVE_MAGIC || foot[8..] != ARCHIVE_END {
        return Err("not an NXDB archive".into());
    }
    let mlen = u64::from_le_bytes(foot[..8].try_into().expect("8 bytes"));
    if mlen == 0 || mlen > MAX_MANIFEST_BYTES || mlen > len - 24 {
        return Err("manifest length out of bounds".into());
    }
    let mstart = len - 16 - mlen;
    let mut json = vec![0u8; mlen as usize];
    f.seek(SeekFrom::Start(mstart)).map_err(|_| "unreadable")?;
    f.read_exact(&mut json).map_err(|_| "unreadable")?;
    Ok((json, f, mstart))
}

/// Reads and checks an archive's footer and manifest against the recorded seal (no entry bytes read).
/// Returns the manifest and the open file.
fn open_archive(path: &Path, rec: &SealRec, tag: &str) -> Result<(ArchiveManifest, File), String> {
    let bad = |w: &str| format!("archive {} refused: {w}", rec.archive);
    let (json, f, mstart) = read_archive_manifest(path).map_err(|e| bad(&e))?;
    // SECURITY: the manifest must hash to the seal the store recorded, before it is parsed (NIST SI-7, CWE-345).
    if seal_of(&json) != rec.seal {
        return Err(bad(
            "its seal is not the recorded one (changed or not this store's archive)",
        ));
    }
    let m: ArchiveManifest = serde_json::from_slice(&json).map_err(|_| bad("manifest not valid"))?;
    if m.format != ARCHIVE_FORMAT || m.tag != tag || m.seq != rec.seq || m.prev_seal != rec.prev {
        return Err(bad("format, store tag, number or previous seal do not match the chain"));
    }
    if m.entries.is_empty() || m.entries.len() > MAX_ARCHIVE_ENTRIES || m.entries.len() != rec.parts.len() {
        return Err(bad("entry count"));
    }
    // SECURITY: entries are back to back from byte 8 to the manifest: no byte of the file is outside a hash.
    let mut off = ARCHIVE_MAGIC.len() as u64;
    let mut names = BTreeSet::new();
    for (e, want) in m.entries.iter().zip(&rec.parts) {
        if &e.file != want
            || !super::is_part_file(&e.file)
            || !names.insert(e.file.as_str())
            || !is_hex64(&e.root)
            || !is_hex64(&e.sha256)
            || e.offset != off
            || e.bytes == 0
        {
            return Err(bad("entry layout"));
        }
        off = off.checked_add(e.bytes).ok_or_else(|| bad("entry layout"))?;
    }
    if off != mstart {
        return Err(bad("entry layout"));
    }
    Ok((m, f))
}

/// Verifies a whole archive: seal, chain, layout and the SHA-256 of every entry (one sequential pass).
pub(crate) fn verify_archive(path: &Path, rec: &SealRec, tag: &str) -> Result<ArchiveManifest, String> {
    let (m, mut f) = open_archive(path, rec, tag)?;
    f.seek(SeekFrom::Start(ARCHIVE_MAGIC.len() as u64))
        .map_err(|_| "archive unreadable".to_string())?;
    let mut r = std::io::BufReader::with_capacity(BUF, f);
    for e in &m.entries {
        let got = hash_n(&mut r, e.bytes)?;
        // SECURITY: a changed byte anywhere in an entry changes its hash: refused (CWE-354).
        if hex(&got) != e.sha256 {
            return Err(format!(
                "archive {} refused: {} changed (SHA-256 mismatch)",
                rec.archive, e.file
            ));
        }
    }
    Ok(m)
}

// ----------------------------------------------------------------------------------------------------------------
// Operations (under the edit lock)
// ----------------------------------------------------------------------------------------------------------------

/// Options for operations that write.
#[derive(Debug, Clone, Default)]
pub struct MoveOptions {
    /// Wear ledger to charge (None: moves are not charged; the CLI requires one).
    pub ledger: Option<PathBuf>,
    /// Plan only.
    pub dry_run: bool,
    /// `apply` only: also remove the files of [`ApplyReport::unlisted_warm`] whose partition is whole in `parts/`.
    pub remove_unlisted: bool,
}

/// One move as done.
#[derive(Debug, Clone, Serialize)]
pub struct MoveResult {
    pub file: String,
    pub from: Tier,
    pub to: Tier,
    pub bytes: u64,
    pub reason: String,
    pub done: bool,
    /// Why it was not done (wear budget, check failure, detached archive).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

/// One new seal.
#[derive(Debug, Clone, Serialize)]
pub struct SealReport {
    pub archive: String,
    pub seq: u64,
    pub seal: String,
    pub prev: Option<String>,
    pub partitions: usize,
    pub bytes: u64,
    pub seal_ms: f64,
    pub verify_ms: f64,
}

/// What an apply / move did.
#[derive(Debug, Clone, Serialize)]
pub struct ApplyReport {
    /// Questions counted so far; left out for `move`, which does not look at the counts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queries: Option<u64>,
    /// Whose questions the plan rests on ([`USES_COUNTED`]); left out for `move`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uses_counted: Option<&'static str>,
    pub moves: Vec<MoveResult>,
    pub done: usize,
    pub refused: usize,
    /// Bytes written to destination tiers (partition copies and archives).
    pub bytes_moved: u64,
    /// Bytes charged to wear ledgers after settling.
    pub wear_charged: u64,
    pub sealed: Option<SealReport>,
    /// Outdated copies that are still there or may be (folder not connected, no permission): full paths, so the
    /// person can remove them. Left out when there are none. They may hold text that was forgotten since.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_removed: Vec<String>,
    /// Copies in the warm folder that were kept because the partition's file in `parts/` is damaged (full paths). One of them
    /// may be the only good copy. Left out when there are none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kept_copies: Vec<String>,
    /// Partition files in the store's own warm folder that this store does not use: older copies, or files of another state
    /// of the store. They stay unless [`MoveOptions::remove_unlisted`] is set. Left out when there are none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unlisted_warm: Vec<String>,
    /// The ones of them that this run removed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub removed_unlisted: Vec<String>,
    /// Set when warm copies were left in place because the folder is not this store's own (a copied or moved store):
    /// how many, why, and what to do. Their paths are not listed: another store may need the files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub left_in_place: Option<String>,
    pub state_bytes_written: u64,
    pub ms: f64,
    pub dry_run: bool,
}

/// Everything an operation needs, loaded under the lock.
struct Ctx {
    dir: PathBuf,
    st: TierState,
    store: Store,
    by_name: HashMap<String, usize>,
    /// Partitions that are hot and still have a warm placement: the older copy there is outdated and must go
    /// (`reconcile`). The placement stays until the copy is really gone. With [`MoveOptions::remove_unlisted`] also the
    /// ones with a warm file that no placement names.
    leftover: BTreeSet<String>,
}

impl Ctx {
    fn load(dir: &Path) -> Result<Ctx, String> {
        let st = TierState::load(dir)?.ok_or(NO_TIERS)?;
        // Edit-only open: committed roots and partition files without the word models (cheap, NXDB-38b).
        let store = Store::open_inner(dir, 0, SlicedUse::OneShot, false)?;
        if store.router_format != super::ROUTER_FORMAT {
            return Err("tiers need a v2 router: run `nxdb store compact` first".into());
        }
        let by_name = store
            .files
            .iter()
            .enumerate()
            .filter_map(|(i, f)| Some((f.file_name()?.to_str()?.to_string(), i)))
            .collect();
        Ok(Ctx {
            dir: dir.to_path_buf(),
            st,
            store,
            by_name,
            leftover: BTreeSet::new(),
        })
    }

    fn root(&self, n: &str) -> Result<&str, String> {
        let p = *self
            .by_name
            .get(n)
            .ok_or_else(|| format!("{n} is not a partition of this store"))?;
        Ok(&self.store.metas[p].root)
    }

    fn hot_path(&self, n: &str) -> PathBuf {
        self.dir.join("parts").join(n)
    }

    /// The tier partition `n` is read from.
    fn tier_of(&self, n: &str) -> Tier {
        if self.leftover.contains(n) {
            Tier::Hot
        } else {
            self.st.tier_of(n)
        }
    }

    /// True when `parts/` holds partition `n` with the root the store committed.
    fn hot_is_committed(&self, n: &str) -> bool {
        self.root(n)
            .is_ok_and(|root| file_root(&self.hot_path(n)).as_deref() == Some(root))
    }

    /// Checks every chunk of partition `n` in `parts/`, and that it is the one the store committed. Asked before the last
    /// other copy of it goes: the header and manifest alone do not show a damaged chunk (NIST SI-7, CWE-354).
    fn check_hot(&self, n: &str) -> Result<(), String> {
        let (f, _) = open_plain(&self.hot_path(n))?;
        let mut r = PartitionReader::from_file(f).map_err(|e| e.to_string())?;
        if r.manifest().root != self.root(n)? {
            return Err("root is not the committed one".into());
        }
        r.verify_all().map(|_| ()).map_err(|e| e.to_string())
    }

    /// Size of partition file `n` where it is now (0 when not readable there).
    fn size(&self, n: &str) -> u64 {
        let p = match self.tier_of(n) {
            Tier::Hot => self.hot_path(n),
            Tier::Warm => match self.st.warm_path(n) {
                Ok(p) => p,
                Err(_) => return 0,
            },
            Tier::Archive => {
                return self
                    .st
                    .placed
                    .get(n)
                    .and_then(|p| p.archive.as_deref())
                    .and_then(|a| self.st.seal(a))
                    .map_or(0, |s| s.bytes / s.parts.len().max(1) as u64);
            }
        };
        std::fs::symlink_metadata(p).map_or(0, |m| m.len())
    }

    /// Settles placements the files contradict: a partition with a hot copy (a teach / forget published one, or a
    /// crash came after the state was saved) is hot; placements of files no longer in the store are dropped.
    ///
    /// The outdated warm copy of a hot partition is left to `execute`, which removes it and only then drops the
    /// placement (`leftover`): a copy on a drive that is not connected is remembered until it can be removed.
    ///
    /// SECURITY: a warm file that the state does not name, or that is not the one it noted, is taken for an older copy only
    /// when the person said so (`remove_unlisted`): it may belong to another state of this store, which has no other copy
    /// (CWE-459, NIST CP-9). The state then lets go of its name, so that nothing later counts on it.
    fn reconcile(&mut self, remove_unlisted: bool) {
        let other: BTreeSet<String> = self.st.unlisted_warm(&self.dir).into_iter().collect();
        if remove_unlisted {
            for n in &other {
                if self.hot_is_committed(n) {
                    self.leftover.insert(n.clone());
                }
            }
        }
        let names: Vec<String> = self.st.placed.keys().cloned().collect();
        for n in names {
            if self.root(&n).is_err() {
                self.st.placed.remove(&n);
            } else if self.hot_is_committed(&n) {
                if self.st.tier_of(&n) == Tier::Warm && !other.contains(&n) {
                    self.leftover.insert(n);
                } else {
                    self.st.placed.remove(&n);
                }
            }
        }
    }

    fn views(&self) -> Vec<PartView> {
        let edited: BTreeSet<&str> = self
            .store
            .edits
            .as_ref()
            .map(|e| e.parts.keys().map(String::as_str).collect())
            .unwrap_or_default();
        self.by_name
            .keys()
            .map(|n| {
                let tier = self.tier_of(n);
                let restorable = tier == Tier::Archive
                    && self
                        .st
                        .placed
                        .get(n)
                        .and_then(|p| p.archive.as_deref())
                        .and_then(|a| self.st.seal(a))
                        .is_some_and(|s| s.attached);
                PartView {
                    file: n.clone(),
                    bytes: self.size(n),
                    tier,
                    archivable: !edited.contains(n.as_str()),
                    restorable,
                }
            })
            .collect::<Vec<_>>()
    }
}

/// Charges `bytes` to the drive holding `dest_dir` as a background write. None when no ledger is given.
fn charge(ledger: Option<&Path>, dest_dir: &Path, bytes: u64) -> Result<Option<wear::Decision>, String> {
    let Some(l) = ledger else {
        return Ok(None);
    };
    let drive = wear::DriveRef::of(&storage::detect_class(dest_dir), dest_dir);
    wear::with_ledger(l, |led| {
        led.charge(&drive, wear::WriteKind::Background, bytes, wear::now_ms(), true)
    })
    .map(Some)
    .map_err(|e| format!("wear ledger: {e}"))
}

/// The text for a move that the day's budget does not allow; `planned` bytes were asked for.
fn over_budget(d: &wear::Decision, planned: u64) -> String {
    let size = wear::human_bytes;
    format!(
        "wear budget: drive {} has used {} of {} today and this move writes {}",
        d.drive,
        size(d.used_before),
        size(d.budget.unwrap_or(0)),
        size(planned)
    )
}

/// Replaces a planned charge with what was really written. A copy that failed is settled to the bytes it had sent by then
/// (`wear::bytes_sent` since its start): they wore the drive too.
fn settle(ledger: Option<&Path>, d: &Option<wear::Decision>, actual: u64) {
    if let (Some(l), Some(d)) = (ledger, d) {
        let _ = wear::with_ledger(l, |led| led.settle(d, actual));
    }
}

/// Initialises tiers for a store: creates `<warm>/<tag>` and `<archive>/<tag>` and writes `tiers.nxdbt`.
pub fn init(dir: &Path, warm: &Path, archive: &Path, policy: Policy) -> Result<TierState, String> {
    super::check_store(dir)?;
    let _lock = edit::lock(dir)?;
    if dir.join(TIERS_FILE).exists() {
        return Err("tiers.nxdbt exists (use `nxdb store tiers <store> policy` to change the policy)".into());
    }
    let mut b = [0u8; 8];
    // SECURITY: the tag comes from the OS CSPRNG (no guessable shared folder names).
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b)
        .map_err(|_| "no OS randomness".to_string())?;
    let canon = |p: &Path| -> Result<String, String> {
        std::fs::create_dir_all(p).map_err(|_| "cannot create a tier folder".to_string())?;
        let c = std::fs::canonicalize(p).map_err(|_| "cannot resolve a tier folder".to_string())?;
        c.to_str()
            .map(str::to_string)
            .ok_or("tier folder path is not UTF-8".into())
    };
    let st = TierState {
        format: TIERS_FORMAT.into(),
        tag: hex(&b),
        warm_dir: canon(warm)?,
        archive_dir: canon(archive)?,
        policy,
        placed: BTreeMap::new(),
        seals: Vec::new(),
    };
    st.check()?;
    let me = store_path(dir)?;
    write_owner(&tier_sub(&st.warm_dir, &st.tag, true)?, &me)?;
    write_owner(&tier_sub(&st.archive_dir, &st.tag, true)?, &me)?;
    st.save(dir)?;
    Ok(st)
}

/// What [`claim`] did.
#[derive(Debug, Clone, Serialize)]
pub struct ClaimReport {
    /// This store, as the notes now name it.
    pub store: String,
    /// Who the warm and archive folder belonged to before (`own`, `unclaimed`, `not connected`, `belongs to PATH`).
    pub warm_folder_was: String,
    pub archive_folder_was: String,
    /// Partition files in the warm folder that this store does not use: older copies, or files of another state of the store.
    /// `apply --remove-unlisted` removes each one whose partition is whole in `parts/`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unlisted_warm: Vec<String>,
}

/// Makes this store the owner of its tier folders: for a store that was moved, for one whose tiers an older program
/// made, and for a drive that is gone for good (missing folders are made again, empty).
///
/// Errors: refused while the store named in a note is still there with the same tag: this one is then its copy, and
/// owning the folders would let it delete the other's partitions.
///
/// Security: the person's explicit word is needed before anything in the folders can be removed (CWE-459, NIST AC-3).
pub fn claim(dir: &Path) -> Result<ClaimReport, String> {
    let _lock = edit::lock(dir)?;
    let st = TierState::load(dir)?.ok_or(NO_TIERS)?;
    let (warm, arch) = (st.warm_folder(dir), st.archive_folder(dir));
    for f in [&warm, &arch] {
        if let Folder::Other { at, there: true } = f {
            return Err(format!(
                "the store at {at} is still there and uses these tier folders; this store is a copy of it. Bring \
                 the copy's partitions back with `move --to hot --all`, delete tiers.nxdbt in the copy, and run \
                 `init` there with folders of its own. (If {at} is only another name of this very folder, use that name)"
            ));
        }
    }
    let me = store_path(dir)?;
    write_owner(&tier_sub(&st.warm_dir, &st.tag, true)?, &me)?;
    write_owner(&tier_sub(&st.archive_dir, &st.tag, true)?, &me)?;
    Ok(ClaimReport {
        store: me,
        warm_folder_was: warm.word(),
        archive_folder_was: arch.word(),
        unlisted_warm: st.unlisted_warm(dir),
    })
}

/// Changes the policy.
pub fn set_policy(dir: &Path, policy: Policy) -> Result<TierState, String> {
    let _lock = edit::lock(dir)?;
    let mut st = TierState::load(dir)?.ok_or(NO_TIERS)?;
    st.policy = policy;
    st.save(dir)?;
    Ok(st)
}

/// Plans moves from the recorded use counts (read-only).
pub fn plan(dir: &Path) -> Result<ApplyReport, String> {
    apply(
        dir,
        &MoveOptions {
            dry_run: true,
            ..MoveOptions::default()
        },
    )
}

/// Plans moves from the use counts and does them (charging the wear ledger; refused over budget), then resets the
/// `recent` counts so a promotion needs fresh use. A partition whose move was refused (the budget of the day, a folder
/// that is not connected) keeps its count, so the next apply tries again.
pub fn apply(dir: &Path, opts: &MoveOptions) -> Result<ApplyReport, String> {
    let _lock = edit::lock(dir)?;
    let mut cx = Ctx::load(dir)?;
    let uses = Uses::load(dir)?;
    cx.reconcile(opts.remove_unlisted);
    let views = cx.views();
    let mut moves = plan_moves(&cx.st.policy, uses.queries, &views, &uses.parts);
    moves.sort_by(|a, b| a.file.cmp(&b.file));
    let mut rep = execute(&mut cx, moves, opts)?;
    rep.queries = Some(uses.queries);
    rep.uses_counted = Some(USES_COUNTED);
    if !opts.dry_run {
        let mut u = uses;
        let refused: BTreeSet<&str> = rep.moves.iter().filter(|m| !m.done).map(|m| m.file.as_str()).collect();
        for (file, r) in u.parts.iter_mut() {
            if !refused.contains(file.as_str()) {
                r.recent = 0;
            }
        }
        rep.state_bytes_written += u.save(dir)?;
    }
    Ok(rep)
}

/// Moves named partitions (or all, with an empty list and `all`) to tier `to`, whatever their use.
pub fn move_parts(
    dir: &Path,
    files: &[String],
    all: bool,
    to: Tier,
    opts: &MoveOptions,
) -> Result<ApplyReport, String> {
    let _lock = edit::lock(dir)?;
    let mut cx = Ctx::load(dir)?;
    // Files that the state does not name are never removed by the way: `apply` has an option of its own for them.
    cx.reconcile(false);
    let views = cx.views();
    let want: BTreeSet<&str> = files.iter().map(String::as_str).collect();
    for f in &want {
        if !cx.by_name.contains_key(*f) {
            return Err(format!("{f} is not a partition of this store"));
        }
    }
    let mut moves = Vec::new();
    for v in views {
        if !(all || want.contains(v.file.as_str())) || v.tier == to {
            continue;
        }
        if to == Tier::Archive && !v.archivable {
            return Err(format!(
                "{} has edits in force: run `nxdb store compact` before archiving it",
                v.file
            ));
        }
        moves.push(Move {
            file: v.file,
            from: v.tier,
            to,
            bytes: v.bytes,
            reason: "operator".into(),
        });
    }
    moves.sort_by(|a, b| a.file.cmp(&b.file));
    execute(&mut cx, moves, opts)
}

/// A copy to remove once the state names the place that replaces it.
struct OldCopy {
    file: String,
    path: PathBuf,
    /// On the warm tier (else in `parts/`).
    warm: bool,
}

/// Does `moves`: file copies first (each verified), one archive for every move to the archive tier, then the
/// state is saved, then the old copies are removed (`remove_old_copies`).
fn execute(cx: &mut Ctx, moves: Vec<Move>, opts: &MoveOptions) -> Result<ApplyReport, String> {
    let t0 = Instant::now();
    let ledger = opts.ledger.as_deref();
    let mut results: Vec<MoveResult> = moves
        .iter()
        .map(|m| MoveResult {
            file: m.file.clone(),
            from: m.from,
            to: m.to,
            bytes: m.bytes,
            reason: m.reason.clone(),
            done: false,
            refused: None,
        })
        .collect();
    let mut rep = ApplyReport {
        queries: None,
        uses_counted: None,
        moves: Vec::new(),
        done: 0,
        refused: 0,
        bytes_moved: 0,
        wear_charged: 0,
        sealed: None,
        not_removed: Vec::new(),
        kept_copies: Vec::new(),
        unlisted_warm: cx.st.unlisted_warm(&cx.dir),
        removed_unlisted: Vec::new(),
        left_in_place: None,
        state_bytes_written: 0,
        ms: 0.0,
        dry_run: opts.dry_run,
    };
    if opts.dry_run {
        rep.moves = results;
        return Ok(rep);
    }
    let mut remove_after = Vec::new();
    for n in &cx.leftover {
        remove_after.push(OldCopy {
            file: n.clone(),
            path: cx.st.warm_path(n)?,
            warm: true,
        });
    }
    let (warm, archive) = (cx.st.warm_folder(&cx.dir), cx.st.archive_folder(&cx.dir));
    let mut to_seal: Vec<usize> = Vec::new();
    for (i, m) in moves.iter().enumerate() {
        // SECURITY: a store writes only into tier folders that are its own, so a copied store never replaces or
        // blocks a file of the original (CWE-459), and nothing is written below an empty mount point.
        let blocked = match m.to {
            _ if m.from == Tier::Warm && warm == Folder::Away => warm.refusal("warm"),
            Tier::Warm => warm.refusal("warm"),
            Tier::Archive => archive.refusal("archive").or_else(|| {
                // The state has one place per partition: sealing it would lose sight of the outdated warm copy.
                (cx.leftover.contains(&m.file) && warm != Folder::Ours)
                    .then(|| warm.refusal("warm"))
                    .flatten()
            }),
            Tier::Hot => None,
        };
        if blocked.is_some() {
            results[i].refused = blocked;
            continue;
        }
        if m.to == Tier::Archive {
            to_seal.push(i);
            continue;
        }
        match move_one(cx, m, ledger) {
            Ok((written, charged, old)) => {
                results[i].done = true;
                results[i].bytes = written;
                rep.bytes_moved += written;
                rep.wear_charged += charged;
                if let Some(path) = old {
                    remove_after.push(OldCopy {
                        file: m.file.clone(),
                        path,
                        warm: m.from == Tier::Warm,
                    });
                }
            }
            Err(e) => results[i].refused = Some(e),
        }
    }
    if !to_seal.is_empty() {
        match seal_moves(cx, &moves, &to_seal, ledger) {
            Ok((sr, charged, old, refused)) => {
                for (i, why) in refused {
                    results[i].refused = Some(why);
                }
                for &i in &to_seal {
                    if results[i].refused.is_none() {
                        results[i].done = true;
                    }
                }
                rep.bytes_moved += sr.as_ref().map_or(0, |s| s.bytes);
                rep.wear_charged += charged;
                rep.sealed = sr;
                remove_after.extend(old);
            }
            Err(e) => {
                for &i in &to_seal {
                    results[i].refused = Some(e.clone());
                }
            }
        }
    }
    // Commit point: the state names every new place (verified copies) before any old copy is removed.
    rep.state_bytes_written = cx.st.save(&cx.dir)?;
    sync_dir(&cx.dir.join("parts"));
    // SECURITY: the new warm copy of a partition has the same path as its outdated one, which it replaced: it is the
    // only good copy now and must stay (CWE-459).
    let fresh: BTreeSet<&str> = moves
        .iter()
        .zip(&results)
        .filter(|(m, r)| r.done && m.to == Tier::Warm)
        .map(|(m, _)| m.file.as_str())
        .collect();
    remove_after.retain(|o| !(o.warm && fresh.contains(o.file.as_str())));
    remove_old_copies(cx, remove_after, &warm, &mut rep);
    sync_dir(&cx.dir.join("parts"));
    // What is still there, and what this run took away on the person's word.
    let before = std::mem::replace(&mut rep.unlisted_warm, cx.st.unlisted_warm(&cx.dir));
    rep.removed_unlisted = before
        .into_iter()
        .filter(|n| cx.leftover.contains(n) && cx.st.warm_path(n).is_ok_and(|p| !p.exists()))
        .collect();
    rep.done = results.iter().filter(|r| r.done).count();
    rep.refused = results.iter().filter(|r| r.refused.is_some()).count();
    rep.moves = results;
    rep.ms = t0.elapsed().as_secs_f64() * 1e3;
    Ok(rep)
}

/// Removes copies that are no longer needed and settles their placements. A warm copy that stays (no permission, drive
/// not connected) keeps or gets a warm placement, so the next `apply` and every forget know about it.
///
/// Security: only allow-listed partition names inside the store's own folders reach here (CWE-22). A copy that stays is
/// reported: it may hold text that was forgotten since (CWE-212). Warm files of another store are never touched. A copy that
/// is no longer needed because the partition is in `parts/` goes only after that file passed a full check (NIST SI-7).
fn remove_old_copies(cx: &mut Ctx, old: Vec<OldCopy>, warm: &Folder, rep: &mut ApplyReport) {
    let mut foreign = 0usize;
    let mut changed = false;
    for o in old {
        if !o.warm {
            if !remove_old_copy(&o.path) {
                rep.not_removed.push(o.path.display().to_string());
            }
            continue;
        }
        let gone = match warm {
            // A copy has no claim on the original's file: it only stops counting on it.
            Folder::Other { there: true, .. } => {
                foreign += 1;
                true
            }
            // `claim` may settle this later, so the entry stays: a store that was moved must not lose sight of its own
            // older copies, which may hold text that is forgotten later (CWE-212).
            Folder::NoNote | Folder::Other { there: false, .. } => {
                foreign += 1;
                false
            }
            Folder::Ours | Folder::Away => {
                // SECURITY: the file in `parts/` was not written by this run, so nothing has shown yet that it is whole. A
                // damaged one must not cost its last good copy (CWE-354, NIST CP-9). Moves of this run were checked.
                if cx.leftover.contains(&o.file) && o.path.exists() && cx.check_hot(&o.file).is_err() {
                    rep.kept_copies.push(o.path.display().to_string());
                    continue;
                }
                let gone = remove_old_copy(&o.path);
                if !gone {
                    rep.not_removed.push(o.path.display().to_string());
                }
                gone
            }
        };
        let tier = cx.st.tier_of(&o.file);
        if gone && tier == Tier::Warm {
            cx.st.placed.remove(&o.file);
            changed = true;
        } else if !gone && tier == Tier::Hot {
            if let Ok(root) = cx.root(&o.file).map(str::to_string) {
                let p = Placed {
                    tier: Tier::Warm,
                    root,
                    archive: None,
                };
                cx.st.placed.insert(o.file, p);
                changed = true;
            }
        }
    }
    if foreign > 0 {
        rep.left_in_place = Some(format!(
            "{foreign} copies in the warm folder were left alone: {}",
            warm.refusal("warm").unwrap_or_default()
        ));
    }
    if changed {
        // Not fatal when it fails: the entries only name copies that are gone or outdated; the next run settles them.
        rep.state_bytes_written += cx.st.save(&cx.dir).unwrap_or(0);
    }
}

/// One file move (hot <-> warm, archive -> hot / warm). Returns (bytes written, bytes charged, old copy to remove).
fn move_one(cx: &mut Ctx, m: &Move, ledger: Option<&Path>) -> Result<(u64, u64, Option<PathBuf>), String> {
    let root = cx.root(&m.file)?.to_string();
    let dest = match m.to {
        Tier::Hot => cx.hot_path(&m.file),
        Tier::Warm => tier_sub(&cx.st.warm_dir, &cx.st.tag, true)?.join(&m.file),
        Tier::Archive => return Err("internal: archive moves are sealed".into()),
    };
    let dest_dir = dest.parent().unwrap_or(Path::new(".")).to_path_buf();
    // SECURITY: a file there that the state does not name, with other content, may be the only copy of another state of this
    // store: it is not replaced without the person's word (CWE-459, NIST CP-9).
    let unknown = cx.st.tier_of(&m.file) != Tier::Warm && !cx.leftover.contains(&m.file);
    if m.to == Tier::Warm && unknown && dest.exists() && file_root(&dest).as_deref() != Some(root.as_str()) {
        // `apply` removes such a file only for a partition that is whole in `parts/`.
        let first = if m.from == Tier::Hot {
            ""
        } else {
            "bring the partition back with `move --to hot`, then "
        };
        return Err(format!(
            "the warm folder holds another file of this name, which this store does not use (`unlisted_warm`), so it is \
             left alone. If no other state of the store needs it: {first}`apply --remove-unlisted` removes such files"
        ));
    }
    // The source and its exact size (the charge must be known before writing).
    let (src_path, mut src, len, entry_sha): (Option<PathBuf>, File, u64, Option<String>) = match m.from {
        Tier::Hot | Tier::Warm => {
            let p = if m.from == Tier::Hot {
                cx.hot_path(&m.file)
            } else {
                cx.st.warm_path(&m.file)?
            };
            let (f, len) = open_plain(&p).map_err(|e| format!("{}: {e}", m.file))?;
            (Some(p), f, len, None)
        }
        Tier::Archive => {
            let a = cx
                .st
                .placed
                .get(&m.file)
                .and_then(|p| p.archive.clone())
                .ok_or("no archive recorded")?;
            let rec = cx.st.seal(&a).ok_or("no seal recorded")?.clone();
            if !rec.attached {
                return Err(format!("archive {a} is detached: attach it first"));
            }
            let (man, mut f) = open_archive(&cx.st.archive_path(&a)?, &rec, &cx.st.tag)?;
            let e = man
                .entries
                .iter()
                .find(|e| e.file == m.file)
                .ok_or("partition not in its archive")?;
            if e.root != root {
                return Err("archived root is not the committed one; refused".into());
            }
            f.seek(SeekFrom::Start(e.offset))
                .map_err(|_| "archive unreadable".to_string())?;
            (None, f, e.bytes, Some(e.sha256.clone()))
        }
    };
    let d = charge(ledger, &dest_dir, len)?;
    if let Some(d) = &d {
        if !d.allowed {
            return Err(over_budget(d, len));
        }
    }
    let sent = wear::bytes_sent();
    let res = copy_partition(&mut src, len, &dest, &root);
    let (written, sha) = match res {
        Ok(x) => x,
        Err(e) => {
            settle(ledger, &d, wear::bytes_sent().saturating_sub(sent));
            return Err(e);
        }
    };
    settle(ledger, &d, written);
    // SECURITY: an archived entry must also match its sealed SHA-256 (CWE-354).
    if let Some(want) = entry_sha {
        if hex(&sha) != want {
            let _ = std::fs::remove_file(&dest);
            return Err("archived entry changed (SHA-256 mismatch); refused".into());
        }
    }
    match m.to {
        Tier::Hot => {
            cx.st.placed.remove(&m.file);
        }
        _ => {
            cx.st.placed.insert(
                m.file.clone(),
                Placed {
                    tier: Tier::Warm,
                    root,
                    archive: None,
                },
            );
        }
    }
    Ok((written, d.as_ref().map_or(0, |_| written), src_path))
}

type SealOutcome = (Option<SealReport>, u64, Vec<OldCopy>, Vec<(usize, String)>);

/// Seals the partitions of `moves[idx]` into one new archive chained to the last seal.
fn seal_moves(cx: &mut Ctx, moves: &[Move], idx: &[usize], ledger: Option<&Path>) -> Result<SealOutcome, String> {
    let adir = tier_sub(&cx.st.archive_dir, &cx.st.tag, true)?;
    let seq = cx.st.seals.len() as u64 + 1;
    let name = archive_name(seq);
    let dest = adir.join(&name);
    let mut sources = Vec::new();
    let mut olds = Vec::new();
    let mut refused = Vec::new();
    let mut planned = 0u64;
    let mut kept = Vec::new();
    for &i in idx {
        let m = &moves[i];
        let p = match m.from {
            Tier::Hot => cx.hot_path(&m.file),
            Tier::Warm => cx.st.warm_path(&m.file)?,
            Tier::Archive => continue,
        };
        let len = std::fs::symlink_metadata(&p).map_or(0, |x| x.len());
        planned = planned.saturating_add(len);
        sources.push((m.file.clone(), cx.root(&m.file)?.to_string(), p.clone()));
        olds.push(OldCopy {
            file: m.file.clone(),
            path: p,
            warm: m.from == Tier::Warm,
        });
        kept.push(i);
    }
    if sources.is_empty() {
        return Ok((None, 0, Vec::new(), refused));
    }
    // SECURITY: an archive of another state of this store is never replaced, and nothing is written before that is said
    // (CWE-459, NIST CP-9).
    if dest.symlink_metadata().is_ok() {
        return Err(format!(
            "the archive folder already holds {name}, which this store does not know (`unlisted_archives`): another state of \
             the store made it, and an older backup was put back since. It is left alone. If no state of the store needs it, \
             move it out of the folder or delete it yourself, then try again"
        ));
    }
    let d = charge(ledger, &adir, planned)?;
    if let Some(d) = &d {
        if !d.allowed {
            let why = over_budget(d, planned);
            refused.extend(kept.iter().map(|&i| (i, why.clone())));
            return Ok((None, 0, Vec::new(), refused));
        }
    }
    let t0 = Instant::now();
    let sent = wear::bytes_sent();
    let prev = cx.st.seals.last().map(|s| s.seal.clone());
    let (man, seal, bytes) = match write_archive(&dest, &cx.st.tag, seq, prev.as_deref(), &sources) {
        Ok(x) => x,
        Err(e) => {
            settle(ledger, &d, wear::bytes_sent().saturating_sub(sent));
            return Err(e);
        }
    };
    settle(ledger, &d, bytes);
    let seal_ms = t0.elapsed().as_secs_f64() * 1e3;
    let rec = SealRec {
        archive: name.clone(),
        seq,
        seal: seal.clone(),
        prev: prev.clone(),
        parts: man.entries.iter().map(|e| e.file.clone()).collect(),
        bytes,
        attached: true,
        created_ms: man.created_ms,
    };
    // Read back before the sources go: the archive on disk must verify (catches write errors).
    let t1 = Instant::now();
    if let Err(e) = verify_archive(&dest, &rec, &cx.st.tag) {
        let _ = std::fs::remove_file(&dest);
        return Err(e);
    }
    let verify_ms = t1.elapsed().as_secs_f64() * 1e3;
    for e in &man.entries {
        cx.st.placed.insert(
            e.file.clone(),
            Placed {
                tier: Tier::Archive,
                root: e.root.clone(),
                archive: Some(name.clone()),
            },
        );
    }
    cx.st.seals.push(rec);
    let charged = d.as_ref().map_or(0, |_| bytes);
    Ok((
        Some(SealReport {
            archive: name,
            seq,
            seal,
            prev,
            partitions: man.entries.len(),
            bytes,
            seal_ms,
            verify_ms,
        }),
        charged,
        olds,
        refused,
    ))
}

/// What detach / attach did.
#[derive(Debug, Clone, Serialize)]
pub struct AttachReport {
    pub archive: String,
    pub seal: String,
    pub partitions: usize,
    pub bytes: u64,
    /// Partitions that are only in this archive. While it is not 0, the file must not be deleted.
    pub only_here: usize,
    pub copy_ms: f64,
    pub verify_ms: f64,
    pub attached: bool,
}

/// Detaches a sealed archive: copies it to `to_dir` (new file), verifies the copy completely, marks the archive
/// detached and removes it from the store's archive folder. Its partitions stay on the archive tier; queries report
/// them unreadable until it is attached again and they are restored (`only_here` counts them).
///
/// Errors: refused when the archive folder is not this store's own (a copied store would take the original's file).
pub fn detach(dir: &Path, archive: &str, to_dir: &Path) -> Result<AttachReport, String> {
    if !is_archive_file(archive) {
        return Err("archive names look like a000001.nxar".into());
    }
    let _lock = edit::lock(dir)?;
    let mut st = TierState::load(dir)?.ok_or(NO_TIERS)?;
    let rec = st.seal(archive).ok_or("no such archive in this store")?.clone();
    if !rec.attached {
        return Err("the archive is already detached".into());
    }
    // SECURITY: the file is removed from the folder below, so the folder must be this store's own (CWE-459).
    if let Some(why) = st.archive_folder(dir).refusal("archive") {
        return Err(why);
    }
    let src = st.archive_path(archive)?;
    let dest = to_dir.join(archive);
    if std::fs::symlink_metadata(&dest).is_ok() {
        return Err("the destination already holds a file with this name".into());
    }
    let t0 = Instant::now();
    let (mut f, len) = open_plain(&src)?;
    if !to_dir.is_dir() {
        return Err("--to must name a folder that exists".into());
    }
    let tmp = temp_path_for(&dest).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&tmp);
    let copied = (|| -> Result<(), String> {
        let mut out = create_new(&tmp)?;
        copy_hashed(&mut f, len, &mut out)?;
        out.sync_all().map_err(|_| "cannot sync the detached copy".to_string())
    })();
    if let Err(e) = copied {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    let copy_ms = t0.elapsed().as_secs_f64() * 1e3;
    let t1 = Instant::now();
    // SECURITY: the copy that leaves must verify before the store's copy is removed (no silent loss, CWE-459).
    if let Err(e) = verify_archive(&tmp, &rec, &st.tag) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    let verify_ms = t1.elapsed().as_secs_f64() * 1e3;
    publish_no_clobber(&tmp, &dest).map_err(|e| e.to_string())?;
    for s in st.seals.iter_mut().filter(|s| s.archive == archive) {
        s.attached = false;
    }
    st.save(dir)?;
    let _ = std::fs::remove_file(&src);
    Ok(AttachReport {
        archive: archive.into(),
        seal: rec.seal,
        partitions: rec.parts.len(),
        bytes: len,
        only_here: st.only_in(archive),
        copy_ms,
        verify_ms,
        attached: false,
    })
}

/// Records that the person deleted a detached archive file, so that forgets stop naming it. Nothing is deleted here,
/// and the seal record stays (the chain needs it). A copy that turns up again can still be attached.
///
/// Errors: refused while the archive is attached, and while partitions are only in it: they would be lost.
pub fn deleted(dir: &Path, archive: &str) -> Result<SealRec, String> {
    let _lock = edit::lock(dir)?;
    let mut st = TierState::load(dir)?.ok_or(NO_TIERS)?;
    let only = st.only_in(archive);
    let i = st
        .seals
        .iter()
        .position(|s| s.archive == archive)
        .ok_or("no such archive in this store")?;
    if st.seals[i].attached {
        return Err(format!(
            "{archive} is still attached: detach it first, then delete the detached file"
        ));
    }
    if only > 0 {
        return Err(format!(
            "{only} partitions exist only in {archive}: attach it and bring them back before you delete it"
        ));
    }
    st.seals[i].bytes = 0;
    st.save(dir)?;
    Ok(st.seals[i].clone())
}

/// Re-attaches a detached archive from `file`: copies it into the store's archive folder (unless it is already
/// there), then verifies the copy completely (seal == recorded seal, chain, store tag, layout, every entry's
/// SHA-256, and for every partition that is still only in it: root == the root the store committed) before marking it
/// attached. Any changed byte is refused and the copy removed. Entries of partitions that were brought back earlier are
/// only checked as sealed bytes: the store reads their newer copy, never the one in the archive.
pub fn attach(dir: &Path, file: &Path, ledger: Option<&Path>) -> Result<AttachReport, String> {
    let name = file
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| is_archive_file(n))
        .ok_or("archive names look like a000001.nxar")?
        .to_string();
    let _lock = edit::lock(dir)?;
    let cx = Ctx::load(dir)?;
    let mut st = cx.st.clone();
    let rec = st
        .seal(&name)
        .ok_or("no such archive in this store's seal chain")?
        .clone();
    if rec.attached {
        return Err("the archive is already attached".into());
    }
    if let Some(why) = st.archive_folder(dir).refusal("archive") {
        return Err(why);
    }
    let adir = tier_sub(&st.archive_dir, &st.tag, true)?;
    let dest = adir.join(&name);
    let in_place = std::fs::canonicalize(file).ok() == std::fs::canonicalize(&dest).ok() && dest.exists();
    let t0 = Instant::now();
    let (check, tmp) = if in_place {
        (dest.clone(), None)
    } else {
        let (mut f, len) = open_plain(file)?;
        // Cheap refusal first: a manifest that is not the recorded one is never copied.
        open_archive(file, &rec, &st.tag)?;
        let d = charge(ledger, &adir, len)?;
        if let Some(d) = d.as_ref().filter(|d| !d.allowed) {
            return Err(over_budget(d, len));
        }
        let sent = wear::bytes_sent();
        let tmp = temp_path_for(&dest).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(&tmp);
        let copied = (|| -> Result<(), String> {
            let out = create_new(&tmp)?;
            copy_hashed(&mut f, len, &mut wear::Counted(&out))?;
            out.sync_all().map_err(|_| "cannot sync the attached copy".to_string())
        })();
        let written = match copied {
            Ok(()) => len,
            Err(_) => wear::bytes_sent().saturating_sub(sent),
        };
        settle(ledger, &d, written);
        if let Err(e) = copied {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        (tmp.clone(), Some(tmp))
    };
    let copy_ms = t0.elapsed().as_secs_f64() * 1e3;
    let t1 = Instant::now();
    // SECURITY: verify every byte of the copy that will be read (NIST SI-7, CWE-345, CWE-367).
    let verified = verify_archive(&check, &rec, &st.tag).and_then(|m| {
        for e in &m.entries {
            let Some(p) = st.placed.get(&e.file).filter(|p| p.archive.as_deref() == Some(&name)) else {
                continue; // brought back before the detach, or sealed again later: read from its other place
            };
            if p.root != e.root || cx.root(&e.file)? != e.root {
                return Err(format!(
                    "archive {name} refused: {} is not the store's committed partition",
                    e.file
                ));
            }
        }
        Ok(m)
    });
    let m = match verified {
        Ok(m) => m,
        Err(e) => {
            if let Some(t) = &tmp {
                let _ = std::fs::remove_file(t);
            }
            return Err(e);
        }
    };
    let verify_ms = t1.elapsed().as_secs_f64() * 1e3;
    if let Some(t) = &tmp {
        publish_no_clobber(t, &dest).map_err(|e| e.to_string())?;
    }
    let bytes = std::fs::symlink_metadata(&dest).map_or(0, |x| x.len());
    for s in st.seals.iter_mut().filter(|s| s.archive == name) {
        s.attached = true;
        s.bytes = bytes; // 0 when it had been reported as deleted
    }
    st.save(dir)?;
    Ok(AttachReport {
        only_here: st.only_in(&name),
        archive: name,
        seal: rec.seal,
        partitions: m.entries.len(),
        bytes,
        copy_ms,
        verify_ms,
        attached: true,
    })
}

/// Said wherever use counts decide or are shown: a partition that only an uncounted program reads looks unused.
pub const USES_COUNTED: &str = "questions of `nxdb store query` and of commands started with --count-uses (compose, \
     explain, compose-batch, sweep-slices, serve, mcp); a partition that only other programs read looks unused";

/// What a command says when the store was never given tiers.
pub const NO_TIERS: &str = "the store has no tiers: run `nxdb store tiers <store> init --warm DIR --archive DIR` first";

/// Tier summary.
#[derive(Debug, Clone, Serialize)]
pub struct StatusReport {
    pub tag: String,
    pub warm_dir: String,
    pub archive_dir: String,
    /// Who the files in each tier folder belong to: `own`, `unclaimed`, `not connected` or `belongs to PATH`.
    pub warm_folder: String,
    pub archive_folder: String,
    pub policy: Policy,
    pub queries: u64,
    /// Whose questions `queries` counts ([`USES_COUNTED`]).
    pub uses_counted: &'static str,
    pub hot: (usize, u64),
    pub warm: (usize, u64),
    pub archive: (usize, u64),
    pub seals: Vec<SealRec>,
}

/// Counts and bytes per tier, the seal chain and the policy (read-only).
pub fn status(dir: &Path) -> Result<StatusReport, String> {
    let mut cx = Ctx::load(dir)?;
    cx.reconcile(false); // in RAM only: counts each partition where it is read from
    let uses = Uses::load(dir)?;
    let (mut hot, mut warm, mut arch) = ((0, 0u64), (0, 0u64), (0, 0u64));
    for v in cx.views() {
        let slot = match v.tier {
            Tier::Hot => &mut hot,
            Tier::Warm => &mut warm,
            Tier::Archive => &mut arch,
        };
        slot.0 += 1;
        slot.1 = slot.1.saturating_add(v.bytes);
    }
    Ok(StatusReport {
        tag: cx.st.tag.clone(),
        warm_dir: cx.st.warm_dir.clone(),
        archive_dir: cx.st.archive_dir.clone(),
        warm_folder: cx.st.warm_folder(dir).word(),
        archive_folder: cx.st.archive_folder(dir).word(),
        policy: cx.st.policy.clone(),
        queries: uses.queries,
        uses_counted: USES_COUNTED,
        hot,
        warm,
        archive: arch,
        seals: cx.st.seals.clone(),
    })
}

/// Result of a full check.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    /// True when nothing in `errors`: every partition and archive that could be looked at is as committed.
    pub ok: bool,
    pub warm_checked: usize,
    pub archives_checked: usize,
    pub archives_detached: usize,
    /// Partitions with a good hot copy and an outdated warm one (an edit came after the move). Not an error: queries
    /// read the hot copy, and the next apply removes the other.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub outdated_warm: Vec<String>,
    /// Partition files in the store's own warm folder that the state does not name: older copies, maybe with text that
    /// was forgotten since, or files of another state of the store. `apply --remove-unlisted` removes them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unlisted_warm: Vec<String>,
    /// Archives in the store's own archive folder that its seal chain does not know: another state of the store made them.
    /// They may hold text that was forgotten here; nothing in the program changes or deletes them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unlisted_archives: Vec<String>,
    pub bytes: u64,
    pub ms: f64,
    pub errors: Vec<String>,
}

/// Checks every warm partition (every chunk, committed root) and every attached archive (whole archive and roots).
pub fn verify(dir: &Path) -> Result<VerifyReport, String> {
    let t0 = Instant::now();
    let cx = Ctx::load(dir)?;
    let mut rep = VerifyReport {
        ok: false,
        warm_checked: 0,
        archives_checked: 0,
        archives_detached: 0,
        outdated_warm: Vec::new(),
        unlisted_warm: cx.st.unlisted_warm(dir),
        unlisted_archives: cx.st.unlisted_archives(dir, None),
        bytes: 0,
        ms: 0.0,
        errors: Vec::new(),
    };
    for (n, p) in &cx.st.placed {
        if p.tier != Tier::Warm {
            continue;
        }
        if cx.hot_is_committed(n) {
            if rep.unlisted_warm.contains(n) {
                continue; // not the copy that this state made: looked at below
            }
            rep.outdated_warm.push(n.clone());
            // The next apply gives this copy up, so the other one has to be good.
            if let Err(e) = cx.check_hot(n) {
                rep.errors.push(format!("{n} in parts/: {e}"));
            }
            continue;
        }
        let r = (|| -> Result<u64, String> {
            let (f, len) = open_plain(&cx.st.warm_path(n)?)?;
            let mut r = PartitionReader::from_file(f).map_err(|e| e.to_string())?;
            if r.manifest().root != cx.root(n)? {
                return Err("root is not the committed one".into());
            }
            r.verify_all().map_err(|e| e.to_string())?;
            Ok(len)
        })();
        match r {
            Ok(b) => {
                rep.warm_checked += 1;
                rep.bytes += b;
            }
            Err(e) => rep.errors.push(format!("{n}: {e}")),
        }
    }
    for n in &rep.unlisted_warm {
        if cx.hot_is_committed(n) {
            if let Err(e) = cx.check_hot(n) {
                rep.errors.push(format!("{n} in parts/: {e}"));
            }
        }
    }
    for s in &cx.st.seals {
        if !s.attached {
            rep.archives_detached += 1;
            continue;
        }
        let r = cx
            .st
            .archive_path(&s.archive)
            .and_then(|p| verify_archive(&p, s, &cx.st.tag));
        match r {
            Ok(_) => {
                rep.archives_checked += 1;
                rep.bytes += s.bytes;
            }
            Err(e) => rep.errors.push(e),
        }
    }
    rep.ok = rep.errors.is_empty();
    rep.ms = t0.elapsed().as_secs_f64() * 1e3;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::build;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-tiers-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A small store: 7 documents, 6 partitions, with warm and archive folders beside it.
    fn store(tag: &str) -> (PathBuf, PathBuf) {
        let d = tmp(tag);
        let docs = [
            ("A", "X", "x1", "s000", "red apple fruit sweet orchard"),
            ("A", "X", "x1", "s001", "green apple fruit sour orchard"),
            ("A", "X", "x2", "s000", "banana yellow fruit tropical"),
            ("A", "Y", "y1", "s000", "carrot root vegetable orange"),
            ("B", "Z", "z1", "s000", "river flows into the sea delta"),
            ("B", "Z", "z1", "s000", "mountain river valley stream water"),
            ("B", "Z", "z2", "s000", "desert sand dune dry heat"),
        ];
        let mut s = String::new();
        for (i, (a, b, c, sh, t)) in docs.iter().enumerate() {
            let shard = format!("{a}/{b}/{c}/{sh}");
            s.push_str(
                &serde_json::json!({"id": 100 + i, "l1": a, "l2": b, "l3": c, "shard": shard, "text": t}).to_string(),
            );
            s.push('\n');
        }
        std::fs::write(d.join("corpus.jsonl"), s).unwrap();
        build(&d.join("corpus.jsonl"), &d.join("store"), 4).unwrap();
        (d.join("store"), d)
    }

    /// Documents that hold all words of `q` in a row, not the ones that a query names for a shorter run of them.
    fn found(st: &Store, q: &str) -> Vec<u64> {
        let r = st.query(q, 8, 4, 8, true);
        let whole = r.path != "span" || r.span_words == q.split_whitespace().count();
        r.matches.iter().filter(|_| whole).map(|m| m.id).collect()
    }

    fn policy() -> Policy {
        Policy {
            warm_after: 3,
            archive_after: 0,
            promote_uses: 2,
            hot_max_bytes: 0,
        }
    }

    fn part_of(st: &Store, q: &str) -> String {
        let r = st.query(q, 8, 4, 8, true);
        let shard = &r.matches[0].shard;
        let p = st.index.partitions.iter().position(|p| &p.name == shard).unwrap();
        st.files[p].file_name().unwrap().to_str().unwrap().to_string()
    }

    #[test]
    fn planner_rules() {
        let pv = |f: &str, tier: Tier, bytes: u64| PartView {
            file: f.into(),
            bytes,
            tier,
            archivable: true,
            restorable: true,
        };
        let parts = vec![
            pv("p000000.nxdbp", Tier::Hot, 10),
            pv("p000001.nxdbp", Tier::Hot, 10),
            pv("p000002.nxdbp", Tier::Warm, 10),
            pv("p000003.nxdbp", Tier::Archive, 10),
            pv("p000004.nxdbp", Tier::Warm, 10),
        ];
        let mut uses = BTreeMap::new();
        uses.insert(
            "p000001.nxdbp".to_string(),
            UseRec {
                total: 9,
                recent: 1,
                last: 100,
            },
        );
        uses.insert(
            "p000002.nxdbp".to_string(),
            UseRec {
                total: 5,
                recent: 5,
                last: 99,
            },
        );
        uses.insert(
            "p000003.nxdbp".to_string(),
            UseRec {
                total: 2,
                recent: 2,
                last: 98,
            },
        );
        let pol = Policy {
            warm_after: 10,
            archive_after: 50,
            promote_uses: 2,
            hot_max_bytes: 0,
        };
        let m = plan_moves(&pol, 100, &parts, &uses);
        let got: Vec<(&str, Tier)> = m.iter().map(|m| (m.file.as_str(), m.to)).collect();
        // p0 never used (age 100): archive; p1 used now: stays; p2 used 5x: hot; p3 restorable + used: hot;
        // p4 never used: archive.
        assert_eq!(
            got,
            vec![
                ("p000000.nxdbp", Tier::Archive),
                ("p000002.nxdbp", Tier::Hot),
                ("p000003.nxdbp", Tier::Hot),
                ("p000004.nxdbp", Tier::Archive)
            ]
        );
        // Hot cap: 3 would be hot (p1, p2, p3); cap 20 sends the least used (p1: recent 1) warm.
        let capped = Policy {
            hot_max_bytes: 20,
            ..pol.clone()
        };
        let m = plan_moves(&capped, 100, &parts, &uses);
        assert!(m.iter().any(|m| m.file == "p000001.nxdbp" && m.to == Tier::Warm));
        // Not archivable (edits in force): goes warm instead.
        let mut p2 = parts.clone();
        p2[0].archivable = false;
        let m = plan_moves(&pol, 100, &p2, &uses);
        assert!(m.iter().any(|m| m.file == "p000000.nxdbp" && m.to == Tier::Warm));
        // An idle store (no queries) moves nothing.
        assert!(plan_moves(&pol, 0, &parts[..2], &BTreeMap::new()).is_empty());
    }

    #[test]
    fn demote_promote_by_use_and_queries_follow() {
        let (dir, base) = store("cycle");
        init(&dir, &base.join("warm"), &base.join("arch"), policy()).unwrap();
        let st = Store::open(&dir, 64).unwrap();
        let apple = part_of(&st, "red apple");
        // Four queries on "desert": every other partition is unused for 4 >= warm_after queries.
        let mut t = UseTally::new(&st);
        for _ in 0..4 {
            t.add(&st.query("desert sand", 8, 4, 8, true));
        }
        let f = flush_uses(&dir, &t).unwrap();
        assert!(f.bytes_written > 0 && f.queries == 4);
        let rep = apply(&dir, &MoveOptions::default()).unwrap();
        assert!(rep.done >= 4, "{rep:?}");
        assert!(rep
            .moves
            .iter()
            .any(|m| m.file == apple && m.to == Tier::Warm && m.done));
        assert!(!dir.join("parts").join(&apple).exists());
        // The handle opened before the move still answers (relocate + root check), and so does a new one.
        assert_eq!(found(&st, "red apple"), vec![100]);
        let st2 = Store::open(&dir, 64).unwrap();
        assert_eq!(found(&st2, "red apple"), vec![100]);
        assert_eq!(found(&st2, "desert sand"), vec![106]);
        // Two uses of apple bring it back.
        let mut t = UseTally::new(&st2);
        t.add(&st2.query("red apple", 8, 4, 8, true));
        t.add(&st2.query("red apple", 8, 4, 8, true));
        flush_uses(&dir, &t).unwrap();
        let rep = apply(&dir, &MoveOptions::default()).unwrap();
        assert!(
            rep.moves.iter().any(|m| m.file == apple && m.to == Tier::Hot && m.done),
            "{rep:?}"
        );
        assert!(dir.join("parts").join(&apple).exists());
        assert_eq!(found(&Store::open(&dir, 64).unwrap(), "red apple"), vec![100]);
        // Whole-store maintenance is refused while partitions are tiered, allowed after promote --all.
        assert!(super::super::edit::compact(&dir, false).unwrap_err().contains("tier"));
        move_parts(&dir, &[], true, Tier::Hot, &MoveOptions::default()).unwrap();
        assert!(TierState::load(&dir).unwrap().unwrap().placed.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Findings of 2026-12-26, 46: a program that waits for the next question kept the counts of the last ones in memory,
    /// and a stopped server lost them. The clock is looked at without a question now.
    #[test]
    fn counts_that_waited_a_minute_are_written_without_a_question() {
        let (dir, base) = store("due");
        init(&dir, &base.join("warm"), &base.join("arch"), policy()).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        st.count_uses();
        st.query("red apple", 8, 4, 8, true);
        st.note_use([0]);
        let written = || Uses::load(&dir).unwrap().queries;
        st.write_uses_when_due();
        assert_eq!(written(), 0, "not due yet");
        if let Some(l) = &st.uses {
            let mut l = l.lock().unwrap();
            // `None`: the machine is on for less than a minute.
            let Some(t) = l.last.checked_sub(USES_FLUSH_EVERY) else {
                return;
            };
            l.last = t;
        }
        st.write_uses_when_due();
        let n = written();
        assert!(n >= 1);
        st.write_uses_when_due();
        assert_eq!(written(), n, "each count once");
        drop(st);
        assert_eq!(written(), n);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn moves_refused_over_wear_budget_and_nothing_lost() {
        let (dir, base) = store("wear");
        init(&dir, &base.join("warm"), &base.join("arch"), policy()).unwrap();
        let ledger = base.join("wear.json");
        let s = TierState::load(&dir).unwrap().unwrap();
        let warm = tier_sub(&s.warm_dir, &s.tag, false).unwrap();
        let drive = wear::DriveRef::of(&storage::detect_class(&warm), &warm);
        let mut l = wear::Ledger::load(&ledger).unwrap();
        let w = l.drive_mut(&drive.key, drive.class, drive.capacity_bytes);
        // About 5 bytes a day: every move is over budget.
        w.rating = Some(wear::Rating {
            endurance_tb: 0.001,
            over_years: 50.0,
            source: wear::RatingSource::Operator,
            basis: "test".into(),
        });
        w.share_pct = 0.1;
        l.save(&ledger).unwrap();
        let opts = MoveOptions {
            ledger: Some(ledger.clone()),
            dry_run: false,
            ..MoveOptions::default()
        };
        let rep = move_parts(&dir, &[], true, Tier::Warm, &opts).unwrap();
        assert_eq!(rep.done, 0);
        assert_eq!(rep.refused, 6);
        assert!(rep.moves[0].refused.as_ref().unwrap().contains("wear budget"));
        assert_eq!(super::super::list_parts(&dir).unwrap().len(), 6);
        // With a big budget the same move goes through and is charged exactly the bytes written.
        let mut l = wear::Ledger::load(&ledger).unwrap();
        l.drive_mut(&drive.key, drive.class, None)
            .rating
            .as_mut()
            .unwrap()
            .endurance_tb = 1000.0;
        l.save(&ledger).unwrap();
        let rep = move_parts(&dir, &[], true, Tier::Warm, &opts).unwrap();
        assert_eq!(rep.done, 6);
        assert_eq!(rep.wear_charged, rep.bytes_moved);
        let day = wear::utc_day(wear::now_ms());
        let used = wear::Ledger::load(&ledger).unwrap().drives[&drive.key].days[&day].background;
        assert_eq!(used, rep.bytes_moved);
        assert_eq!(found(&Store::open(&dir, 64).unwrap(), "river flows"), vec![104]);
        // A copy that fails its check was written, too, so it stays charged (tests that run beside this one can add to it).
        let name = rep.moves[0].file.clone();
        let file = TierState::load(&dir).unwrap().unwrap().warm_path(&name).unwrap();
        let mut b = std::fs::read(&file).unwrap();
        let at = PartitionReader::open(&file).unwrap().manifest().segments[0].offset as usize;
        b[at] ^= 1;
        std::fs::write(&file, &b).unwrap();
        let bad = move_parts(&dir, std::slice::from_ref(&name), false, Tier::Hot, &opts).unwrap();
        assert!(bad.moves[0].refused.as_ref().unwrap().contains("failed its check"));
        let after: u64 = wear::Ledger::load(&ledger).unwrap().drives[&drive.key]
            .days
            .values()
            .map(|d| d.background)
            .sum();
        assert!(after >= used + b.len() as u64, "{after} {used}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn seal_chain_detach_attach_and_changed_byte_refused() {
        let (dir, base) = store("seal");
        init(&dir, &base.join("warm"), &base.join("arch"), policy()).unwrap();
        let st = Store::open(&dir, 64).unwrap();
        let apple = part_of(&st, "red apple");
        let desert = part_of(&st, "desert sand");
        let o = MoveOptions::default();
        let r1 = move_parts(&dir, std::slice::from_ref(&apple), false, Tier::Archive, &o).unwrap();
        let s1 = r1.sealed.unwrap();
        let r2 = move_parts(&dir, std::slice::from_ref(&desert), false, Tier::Archive, &o).unwrap();
        let s2 = r2.sealed.unwrap();
        // Chained: the second seal names the first.
        assert_eq!(s2.prev.as_deref(), Some(s1.seal.as_str()));
        assert_eq!(s1.prev, None);
        // Archived partitions are not served (reported unreadable), others are.
        let st = Store::open(&dir, 64).unwrap();
        let q = st.query("red apple", 8, 4, 8, true);
        assert!(q.matches.is_empty() && !q.partitions_unreadable.is_empty());
        assert_eq!(found(&st, "river flows"), vec![104]);
        assert_eq!(verify(&dir).unwrap().errors, Vec::<String>::new());
        // Detach the first archive to "offline media".
        let off = base.join("offline");
        std::fs::create_dir_all(&off).unwrap();
        let d = detach(&dir, &s1.archive, &off).unwrap();
        assert!(!d.attached);
        let detached = off.join(&s1.archive);
        // Restoring from a detached archive is refused.
        let rr = move_parts(&dir, std::slice::from_ref(&apple), false, Tier::Hot, &o).unwrap();
        assert!(rr.moves[0].refused.as_ref().unwrap().contains("detached"));
        // A changed byte anywhere in the detached file is refused on attach: in an entry, in the manifest, in the
        // footer, in the magic. The store's state does not change.
        let good = std::fs::read(&detached).unwrap();
        let n = good.len();
        for pos in [0usize, 8, 100, n / 2, n - 40, n - 12, n - 1] {
            let mut bad = good.clone();
            bad[pos] ^= 0x01;
            let p = base.join("bad").join(&s1.archive);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, &bad).unwrap();
            let e = attach(&dir, &p, None).unwrap_err();
            assert!(e.contains("refused") || e.contains("not an NXDB"), "byte {pos}: {e}");
            assert!(!TierState::load(&dir).unwrap().unwrap().seals[0].attached);
        }
        // The second archive's file presented under the first's name: refused (seal is not the recorded one).
        let swapped = base.join("swap").join(&s1.archive);
        std::fs::create_dir_all(swapped.parent().unwrap()).unwrap();
        let s2path = TierState::load(&dir)
            .unwrap()
            .unwrap()
            .archive_path(&s2.archive)
            .unwrap();
        std::fs::copy(&s2path, &swapped).unwrap();
        assert!(attach(&dir, &swapped, None).unwrap_err().contains("seal"));
        // The real file attaches, after a full verify, and the partition comes back and answers.
        let a = attach(&dir, &detached, None).unwrap();
        assert!(a.attached && a.partitions == 1);
        let rr = move_parts(&dir, std::slice::from_ref(&apple), false, Tier::Hot, &o).unwrap();
        assert!(rr.moves[0].done, "{rr:?}");
        assert_eq!(found(&Store::open(&dir, 64).unwrap(), "red apple"), vec![100]);
        // A changed byte in an attached archive is refused when restoring from it.
        let mut raw = std::fs::read(&s2path).unwrap();
        raw[20] ^= 0x01;
        std::fs::write(&s2path, &raw).unwrap();
        let rr = move_parts(&dir, std::slice::from_ref(&desert), false, Tier::Hot, &o).unwrap();
        assert!(!rr.moves[0].done);
        assert!(!verify(&dir).unwrap().errors.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn tampered_warm_copy_is_never_served_and_state_is_validated() {
        let (dir, base) = store("tamper");
        init(&dir, &base.join("warm"), &base.join("arch"), policy()).unwrap();
        let st = Store::open(&dir, 64).unwrap();
        let apple = part_of(&st, "red apple");
        move_parts(
            &dir,
            std::slice::from_ref(&apple),
            false,
            Tier::Warm,
            &MoveOptions::default(),
        )
        .unwrap();
        let s = TierState::load(&dir).unwrap().unwrap();
        let w = s.warm_path(&apple).unwrap();
        // Change one byte of the stored document text (inside a chunk the query reads).
        let mut raw = std::fs::read(&w).unwrap();
        let at = raw.windows(9).position(|x| x == b"red apple").unwrap();
        raw[at] ^= 0x01;
        std::fs::write(&w, &raw).unwrap();
        let st = Store::open(&dir, 64).unwrap();
        let q = st.query("red apple", 8, 4, 8, true);
        assert!(q.matches.is_empty() && !q.partitions_unreadable.is_empty());
        assert!(!verify(&dir).unwrap().errors.is_empty());
        // A traversal name in the state file is refused (CWE-22).
        let txt = std::fs::read_to_string(dir.join(TIERS_FILE)).unwrap();
        std::fs::write(dir.join(TIERS_FILE), txt.replace(&apple, "../p000001.nxdbp")).unwrap();
        assert!(TierState::load(&dir).is_err());
        assert!(Store::open(&dir, 64).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn teach_on_a_warm_partition_publishes_hot_and_reconciles() {
        let (dir, base) = store("teach");
        init(&dir, &base.join("warm"), &base.join("arch"), policy()).unwrap();
        move_parts(&dir, &[], true, Tier::Warm, &MoveOptions::default()).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        st.forget(100).unwrap();
        assert!(found(&st, "red apple").is_empty());
        let r = st.teach("A/X/x1", "blue apple from the warm tier", None).unwrap();
        assert_eq!(found(&st, "blue apple"), vec![r.id]);
        let z = st.teach("B/Z/z2", "camel caravan crosses", None).unwrap();
        drop(st);
        // The taught partition has a hot copy and an outdated warm one: named, not an error.
        let v = verify(&dir).unwrap();
        assert_eq!((v.errors, v.outdated_warm), (Vec::<String>::new(), vec![z.partition]));
        let st = Store::open(&dir, 64).unwrap();
        assert_eq!(found(&st, "blue apple"), vec![r.id]);
        assert_eq!(found(&st, "green apple"), vec![101]);
        // The edited partitions have a hot copy now; an apply reconciles their placements.
        let before = TierState::load(&dir).unwrap().unwrap().placed.len();
        apply(&dir, &MoveOptions::default()).unwrap();
        let after = TierState::load(&dir).unwrap().unwrap().placed.len();
        assert!(after < before, "{before} -> {after}");
        // Edited partitions cannot be archived until compact.
        let edited = r.partition.clone();
        let e = move_parts(&dir, &[edited], false, Tier::Archive, &MoveOptions::default()).unwrap_err();
        assert!(e.contains("compact"));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// True when any file under `d` holds the bytes `what`.
    fn on_disk(d: &Path, what: &str) -> bool {
        std::fs::read_dir(d).unwrap().flatten().any(|e| {
            let p = e.path();
            if e.file_type().unwrap().is_dir() {
                on_disk(&p, what)
            } else {
                std::fs::read(&p)
                    .unwrap()
                    .windows(what.len())
                    .any(|w| w == what.as_bytes())
            }
        })
    }

    #[test]
    fn forget_removes_the_warm_copy_and_an_open_handle_stops_answering() {
        let (dir, base) = store("forgetwarm");
        init(&dir, &base.join("warm"), &base.join("arch"), policy()).unwrap();
        move_parts(&dir, &[], true, Tier::Warm, &MoveOptions::default()).unwrap();
        let old = Store::open(&dir, 64).unwrap(); // a program that was running before
        assert_eq!(found(&old, "red apple"), vec![100]);
        let mut st = Store::open(&dir, 64).unwrap();
        // An edit first, so the warm copy is outdated twice when the forget comes.
        st.teach("A/X/x1", "blue apple from the warm tier", None).unwrap();
        let r = st.forget(100).unwrap();
        assert!(r.text_may_remain_in.is_empty(), "{:?}", r.text_may_remain_in);
        let s = TierState::load(&dir).unwrap().unwrap();
        assert!(!s.warm_path(&r.partition).unwrap().exists());
        assert!(!s.placed.contains_key(&r.partition));
        assert!(!on_disk(&base.join("warm"), "red apple"));
        assert!(!on_disk(&dir, "red apple fruit"));
        assert!(
            found(&old, "red apple").is_empty(),
            "the running program has no copy left to answer from"
        );
        assert_eq!(verify(&dir).unwrap().errors, Vec::<String>::new());
        let st = Store::open(&dir, 64).unwrap();
        assert_eq!(found(&st, "green apple"), vec![101]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn forget_names_the_archives_that_keep_the_text() {
        let (dir, base) = store("forgetarch");
        let o = MoveOptions::default();
        init(&dir, &base.join("warm"), &base.join("arch"), policy()).unwrap();
        let apple = part_of(&Store::open(&dir, 64).unwrap(), "red apple");
        let one = std::slice::from_ref(&apple);
        let a = move_parts(&dir, one, false, Tier::Archive, &o)
            .unwrap()
            .sealed
            .unwrap()
            .archive;
        // On the archive tier the document cannot be forgotten; the message says what to do first.
        let e = Store::open(&dir, 64).unwrap().forget(100).unwrap_err();
        assert!(e.contains(&a) && e.contains("move --to hot"), "{e}");
        move_parts(&dir, one, false, Tier::Hot, &o).unwrap();
        let file = TierState::load(&dir).unwrap().unwrap().archive_path(&a).unwrap();
        let sealed = std::fs::read(&file).unwrap();
        let r = Store::open(&dir, 64).unwrap().forget(100).unwrap();
        assert_eq!(r.text_may_remain_in, vec![a.clone()]);
        assert_eq!(
            std::fs::read(&file).unwrap(),
            sealed,
            "a sealed archive is never changed"
        );
        assert!(verify(&dir).unwrap().errors.is_empty());
        // The documented way to remove it: detach, then delete the file where it was put.
        let off = base.join("off");
        std::fs::create_dir_all(&off).unwrap();
        detach(&dir, &a, &off).unwrap();
        std::fs::remove_file(off.join(&a)).unwrap();
        assert!(!on_disk(&base.join("arch"), "red apple") && !on_disk(&dir, "red apple fruit"));
        assert!(verify(&dir).unwrap().errors.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn an_unreachable_warm_folder_is_reported_and_retried() {
        let (dir, base) = store("forgetaway");
        let o = MoveOptions::default();
        let (warm, away) = (base.join("warm"), base.join("away"));
        init(&dir, &warm, &base.join("arch"), policy()).unwrap();
        move_parts(&dir, &[], true, Tier::Warm, &o).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        let r = st.teach("A/X/x1", "blue apple from the warm tier", None).unwrap();
        // The drive is taken away; the forget works on the hot copy and says what it could not reach.
        std::fs::rename(&warm, &away).unwrap();
        let f = st.forget(100).unwrap();
        assert_eq!(
            (f.partition.as_str(), &f.text_may_remain_in[..]),
            (r.partition.as_str(), &["warm".to_string()][..])
        );
        drop(st);
        let rep = apply(&dir, &o).unwrap();
        assert!(
            rep.not_removed.iter().any(|p| p.ends_with(&f.partition)),
            "{:?}",
            rep.not_removed
        );
        assert!(TierState::load(&dir)
            .unwrap()
            .unwrap()
            .placed
            .contains_key(&f.partition));
        // Back again: the next apply removes the copy.
        std::fs::rename(&away, &warm).unwrap();
        assert!(on_disk(&warm, "red apple"));
        let rep = apply(&dir, &o).unwrap();
        assert!(rep.not_removed.is_empty(), "{:?}", rep.not_removed);
        assert!(!on_disk(&warm, "red apple"));
        assert!(!TierState::load(&dir)
            .unwrap()
            .unwrap()
            .placed
            .contains_key(&f.partition));
        // A drive that never comes back: the outdated copy stays on record (a later forget must still name it), but it
        // does not block whole-store maintenance, because every partition is in parts/.
        let mut st = Store::open(&dir, 64).unwrap();
        let r = st.teach("B/Z/z2", "camel caravan crosses", None).unwrap();
        drop(st);
        move_parts(&dir, &[], true, Tier::Hot, &o).unwrap();
        move_parts(&dir, std::slice::from_ref(&r.partition), false, Tier::Warm, &o).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        let t = st.teach("B/Z/z2", "camel caravan rests", None).unwrap();
        assert_eq!(t.partition, r.partition);
        std::fs::rename(&warm, &away).unwrap();
        for _ in 0..2 {
            let rep = move_parts(&dir, &[], true, Tier::Hot, &o).unwrap();
            assert_eq!((rep.refused, rep.not_removed.len()), (0, 1), "{rep:?}");
        }
        let f = st.forget(t.id).unwrap();
        assert_eq!(f.text_may_remain_in, vec!["warm".to_string()]);
        assert!(forget_advice(&dir, &f.text_may_remain_in)[0].contains("Connect the warm drive"));
        drop(st);
        assert_eq!(status(&dir).unwrap().warm.0, 0);
        super::super::edit::compact(&dir, false).unwrap();
        // Nothing is written below the empty place of the drive; `claim` makes a new folder when it is really gone.
        let rep = move_parts(&dir, std::slice::from_ref(&r.partition), false, Tier::Warm, &o).unwrap();
        assert!(
            rep.moves[0].refused.as_ref().unwrap().contains("connect its drive"),
            "{rep:?}"
        );
        assert!(!warm.exists());
        claim(&dir).unwrap();
        let rep = apply(&dir, &o).unwrap();
        assert!(rep.not_removed.is_empty(), "{rep:?}");
        assert!(TierState::load(&dir).unwrap().unwrap().placed.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Every document that should be there answers, from a store opened now.
    fn answers(dir: &Path, want: &[(&str, u64)]) {
        let st = Store::open(dir, 64).unwrap();
        for (q, id) in want {
            assert!(found(&st, q).contains(id), "{q}: {:?}", found(&st, q));
        }
        assert_eq!(verify(dir).unwrap().errors, Vec::<String>::new());
    }

    #[test]
    fn a_new_warm_copy_survives_the_removal_of_the_outdated_one() {
        // By name: warm, edit, warm again. The new copy gets the path of the outdated one.
        let (dir, base) = store("warmagain");
        let o = MoveOptions::default();
        init(&dir, &base.join("warm"), &base.join("arch"), policy()).unwrap();
        move_parts(&dir, &[], true, Tier::Warm, &o).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        let blue = st.teach("A/X/x1", "blue apple from the warm tier", None).unwrap();
        drop(st);
        let rep = move_parts(&dir, &[], true, Tier::Warm, &o).unwrap();
        assert_eq!((rep.done, rep.refused, rep.not_removed.len()), (1, 0, 0), "{rep:?}");
        answers(
            &dir,
            &[("blue apple", blue.id), ("green apple", 101), ("desert sand", 106)],
        );

        // By plan: forget with the drive away, drive back, and the printed `apply` finds the partition unused.
        let (warm, away) = (base.join("warm"), base.join("away"));
        std::fs::rename(&warm, &away).unwrap();
        // With the drive away, an edited partition on it stops the open; the message names the drive.
        let e = Store::open(&dir, 64).err().unwrap();
        assert!(e.contains("warm drive, which is not connected"), "{e}");
        std::fs::rename(&away, &warm).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        let pink = st.teach("A/X/x1", "pink apple, taught later", None).unwrap();
        std::fs::rename(&warm, &away).unwrap();
        assert_eq!(st.forget(pink.id).unwrap().text_may_remain_in, vec!["warm".to_string()]);
        std::fs::rename(&away, &warm).unwrap();
        let mut t = UseTally::new(&st);
        for _ in 0..4 {
            t.add(&st.query("river flows", 8, 4, 8, true));
        }
        drop(st);
        flush_uses(&dir, &t).unwrap();
        let rep = apply(&dir, &o).unwrap();
        assert!(
            rep.moves
                .iter()
                .any(|m| m.file == pink.partition && m.to == Tier::Warm && m.done),
            "{rep:?}"
        );
        answers(
            &dir,
            &[("red apple", 100), ("green apple", 101), ("blue apple", blue.id)],
        );
        assert!(!on_disk(&warm, "pink apple"));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// `cp -r` for a store folder.
    fn copy_dir(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap().flatten() {
            let t = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_dir(&e.path(), &t);
            } else {
                std::fs::copy(e.path(), &t).unwrap();
            }
        }
    }

    #[test]
    fn a_copied_store_never_touches_the_tier_files_of_the_original() {
        let (dir, base) = store("copied");
        let o = MoveOptions::default();
        init(&dir, &base.join("warm"), &base.join("arch"), policy()).unwrap();
        let desert = part_of(&Store::open(&dir, 64).unwrap(), "desert sand");
        move_parts(&dir, std::slice::from_ref(&desert), false, Tier::Archive, &o).unwrap();
        for p in super::super::list_parts(&dir).unwrap() {
            move_parts(&dir, &[p], false, Tier::Warm, &o).unwrap();
        }
        let copy = base.join("copy");
        copy_dir(&dir, &copy);
        let whole = |d: &Path| answers(d, &[("red apple", 100), ("green apple", 101), ("river flows", 104)]);
        whole(&copy); // reading the shared files works as before
        assert!(status(&copy).unwrap().warm_folder.starts_with("belongs to "));

        // A forget in the copy works there and leaves the original's only copy alone.
        let mut st = Store::open(&copy, 64).unwrap();
        let f = st.forget(100).unwrap();
        assert!(f.text_may_remain_in.contains(&"warm".to_string()));
        assert!(forget_advice(&copy, &f.text_may_remain_in)[0].contains("left alone"));
        drop(st);
        whole(&dir);
        // So do moves: nothing is written or sealed in the folders, and nothing is removed from them.
        let r = move_parts(&copy, &[], true, Tier::Hot, &o).unwrap();
        assert_eq!(r.refused, 0, "{r:?}");
        assert!(
            r.left_in_place.as_ref().unwrap().contains("belongs to the store at"),
            "{r:?}"
        );
        whole(&dir);
        for to in [Tier::Warm, Tier::Archive] {
            let one = part_of(&Store::open(&copy, 64).unwrap(), "river flows");
            let r = move_parts(&copy, &[one], false, to, &o).unwrap();
            assert!(r.moves[0].refused.as_ref().unwrap().contains("belongs to"), "{r:?}");
        }
        assert!(detach(&copy, "a000001.nxar", &base).unwrap_err().contains("belongs to"));
        assert!(claim(&copy).unwrap_err().contains("still there"));
        whole(&dir);
        // The copy got everything back (also from the archive) and can be compacted.
        answers(&copy, &[("green apple", 101), ("desert sand", 106)]);
        super::super::edit::compact(&copy, false).unwrap();
        whole(&dir);

        // A store that was moved: its folders are named by the old path until the person says so once.
        let moved = base.join("moved");
        std::fs::rename(&dir, &moved).unwrap();
        let f = Store::open(&moved, 64).unwrap().forget(100).unwrap();
        assert!(f.text_may_remain_in.contains(&"warm".to_string()));
        assert!(claim(&moved).unwrap().warm_folder_was.starts_with("belongs to "));
        assert_eq!(status(&moved).unwrap().archive_folder, "own");
        apply(&moved, &o).unwrap();
        assert!(!on_disk(&base.join("warm"), "red apple"));
        answers(&moved, &[("green apple", 101), ("river flows", 104)]);

        // Folders without a note (made before there was one) are treated like someone else's.
        let s = TierState::load(&moved).unwrap().unwrap();
        std::fs::remove_file(s.warm_path(OWNER_FILE).unwrap()).unwrap();
        let river = part_of(&Store::open(&moved, 64).unwrap(), "river flows");
        let r = move_parts(&moved, std::slice::from_ref(&river), false, Tier::Hot, &o).unwrap();
        assert!(
            r.left_in_place.is_some() && s.warm_path(&river).unwrap().exists(),
            "{r:?}"
        );
        claim(&moved).unwrap();
        apply(&moved, &o).unwrap();
        assert!(!s.warm_path(&river).unwrap().exists());
        answers(&moved, &[("green apple", 101), ("river flows", 104)]);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Findings of 2026-12-26, 37: a moved store that brought its partitions back before `claim` lost sight of the old warm
    /// copies, and a text forgotten later stayed readable there without a word.
    #[test]
    fn a_moved_store_never_loses_sight_of_its_older_copies() {
        let (dir, base) = store("movedfirst");
        let o = MoveOptions::default();
        let warm = base.join("warm");
        init(&dir, &warm, &base.join("arch"), policy()).unwrap();
        move_parts(&dir, &[], true, Tier::Warm, &o).unwrap();
        let moved = base.join("moved");
        std::fs::rename(&dir, &moved).unwrap();
        let r = move_parts(&moved, &[], true, Tier::Hot, &o).unwrap();
        let said = r.left_in_place.as_ref().unwrap();
        assert!(
            r.refused == 0 && said.contains("claim") && said.contains("before anything else"),
            "{r:?}"
        );
        let f = Store::open(&moved, 64).unwrap().forget(100).unwrap();
        assert!(f.text_may_remain_in.contains(&"warm".to_string()));
        assert!(!verify(&moved).unwrap().outdated_warm.is_empty());
        claim(&moved).unwrap();
        apply(&moved, &o).unwrap();
        assert!(!on_disk(&warm, "apple") && !on_disk(&warm, "river"));
        answers(&moved, &[("green apple", 101), ("river flows", 104)]);

        // The state of an older nxdb names no such copy: `verify`, `claim` and `apply` tell, and `apply` removes it when the
        // person says so.
        let river = part_of(&Store::open(&moved, 64).unwrap(), "river flows");
        let left = TierState::load(&moved).unwrap().unwrap().warm_path(&river).unwrap();
        let hot = moved.join("parts").join(&river);
        std::fs::copy(&hot, &left).unwrap();
        assert_eq!(verify(&moved).unwrap().unlisted_warm, std::slice::from_ref(&river));
        assert_eq!(claim(&moved).unwrap().unlisted_warm, std::slice::from_ref(&river));
        let r = apply(&moved, &o).unwrap();
        assert!(
            left.exists() && r.unlisted_warm == [river.clone()] && r.removed_unlisted.is_empty(),
            "{r:?}"
        );
        let yes = MoveOptions {
            remove_unlisted: true,
            ..MoveOptions::default()
        };
        let r = apply(
            &moved,
            &MoveOptions {
                dry_run: true,
                ..yes.clone()
            },
        )
        .unwrap();
        assert!(left.exists() && r.unlisted_warm == [river.clone()], "{r:?}");
        let r = apply(&moved, &yes).unwrap();
        assert!(
            !left.exists() && r.unlisted_warm.is_empty() && r.removed_unlisted == [river.clone()],
            "{r:?}"
        );
        assert!(verify(&moved).unwrap().unlisted_warm.is_empty());

        // Never the only good one: with a damaged file in `parts/` the copy stays, also when only one byte of the data is
        // changed and the header and manifest are whole. That holds for a copy that the state names, too.
        let good = std::fs::read(&hot).unwrap();
        let at = good.windows(5).position(|w| w == b"river").unwrap();
        let mut bad = good.clone();
        bad[at] ^= 1;
        std::fs::copy(&hot, &left).unwrap();
        for damaged in [&b"damaged"[..], &bad] {
            std::fs::write(&hot, damaged).unwrap();
            let _ = apply(&moved, &yes);
            assert!(left.exists());
        }
        let r = apply(&moved, &yes).unwrap();
        assert!(r.kept_copies.len() == 1 && r.removed_unlisted.is_empty(), "{r:?}");
        let v = verify(&moved).unwrap();
        assert!(!v.ok && v.errors[0].contains("in parts/"), "{v:?}");
        let mut st = TierState::load(&moved).unwrap().unwrap();
        let root = Ctx::load(&moved).unwrap().root(&river).unwrap().to_string();
        let placed = Placed {
            tier: Tier::Warm,
            root,
            archive: None,
        };
        st.placed.insert(river.clone(), placed);
        st.save(&moved).unwrap();
        let r = apply(&moved, &o).unwrap();
        assert!(left.exists() && r.kept_copies.len() == 1, "{r:?}");
        assert!(!verify(&moved).unwrap().ok);
        std::fs::write(&hot, good).unwrap();
        apply(&moved, &o).unwrap();
        assert!(!left.exists() && verify(&moved).unwrap().ok);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A backup that is put back at the store's own place owns the tier folders by name, but the files there can be newer than
    /// it is, and the only ones of the store it replaced. `apply` and `move` never delete or replace them by themselves.
    #[test]
    fn a_restored_backup_never_deletes_the_newer_files_of_the_warm_folder() {
        let (dir, base) = store("backup");
        let o = MoveOptions::default();
        let warm = base.join("warm");
        init(&dir, &warm, &base.join("arch"), policy()).unwrap();
        let backup = base.join("backup");
        copy_dir(&dir, &backup);
        let mut st = Store::open(&dir, 64).unwrap();
        let blue = st.teach("A/X/x1", "blue apple, taught later", None).unwrap();
        drop(st);
        move_parts(&dir, &[], true, Tier::Warm, &o).unwrap();
        let live = base.join("live");
        std::fs::rename(&dir, &live).unwrap();
        std::fs::rename(&backup, &dir).unwrap();

        let r = apply(&dir, &o).unwrap();
        assert!(r.unlisted_warm.len() == 6 && r.removed_unlisted.is_empty(), "{r:?}");
        let river = part_of(&Store::open(&dir, 64).unwrap(), "river flows");
        let r = move_parts(&dir, &[river, blue.partition.clone()], false, Tier::Warm, &o).unwrap();
        let refused = |m: &&MoveResult| m.refused.is_some();
        // The file with the later text is not replaced by the older one; an equal one is taken as it is.
        assert_eq!(
            r.moves.iter().filter(refused).map(|m| &m.file).collect::<Vec<_>>(),
            [&blue.partition]
        );
        answers(&dir, &[("red apple", 100), ("river flows", 104)]);

        // The newer state still has everything when it comes back.
        std::fs::rename(&dir, &backup).unwrap();
        std::fs::rename(&live, &dir).unwrap();
        assert!(verify(&dir).unwrap().ok);
        answers(
            &dir,
            &[("blue apple", blue.id), ("river flows", 104), ("desert sand", 106)],
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The same when the backup names a warm copy of its own (it was made after a teach): the file of that name can be a
    /// newer one since. Neither `apply`, nor a move, nor a `forget` in the backup deletes it, and the reports name it.
    #[test]
    fn a_restored_backup_with_its_own_warm_copies_leaves_newer_files_alone() {
        let (dir, base) = store("backupwarm");
        let o = MoveOptions::default();
        let (warm, arch) = (base.join("warm"), base.join("arch"));
        init(&dir, &warm, &arch, policy()).unwrap();
        move_parts(&dir, &[], true, Tier::Warm, &o).unwrap();
        let mut st = Store::open(&dir, 64).unwrap();
        let white = st
            .teach("A/X/x1", "white apple, taught before the backup", None)
            .unwrap();
        let grey = st
            .teach("A/X/x1", "grey apple, taught before the backup", None)
            .unwrap();
        drop(st);
        let backup = base.join("backup");
        copy_dir(&dir, &backup);
        // The store goes on: the only copy of its newer partition is the warm one.
        let mut st = Store::open(&dir, 64).unwrap();
        let blue = st.teach("A/X/x1", "blue apple, taught later", None).unwrap();
        let early = [&white, &grey]
            .into_iter()
            .find(|t| t.partition == blue.partition)
            .unwrap();
        drop(st);
        let part = std::slice::from_ref(&blue.partition);
        assert_eq!(move_parts(&dir, part, false, Tier::Warm, &o).unwrap().refused, 0);
        let live = base.join("live");
        std::fs::rename(&dir, &live).unwrap();
        std::fs::rename(&backup, &dir).unwrap();

        let v = verify(&dir).unwrap();
        assert!(
            v.ok && v.unlisted_warm == part && !v.outdated_warm.contains(&part[0]),
            "{v:?}"
        );
        // The placement still names the file in both cases: first a forget on its own, then `apply`, then a move.
        let again = base.join("again");
        copy_dir(&dir, &again);
        let f = Store::open(&dir, 64).unwrap().forget(early.id).unwrap();
        assert_eq!(f.text_may_remain_in, ["warm"]);
        assert!(forget_advice(&dir, &f.text_may_remain_in)[0].contains("keep them"));
        assert!(on_disk(&warm, "blue apple"));
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::rename(&again, &dir).unwrap();
        let r = apply(&dir, &o).unwrap();
        assert!(
            r.unlisted_warm == part && r.removed_unlisted.is_empty() && on_disk(&warm, "blue apple"),
            "{r:?}"
        );
        let r = move_parts(&dir, part, false, Tier::Warm, &o).unwrap();
        assert!(r.refused == 1 && on_disk(&warm, "blue apple"), "{r:?}");
        answers(
            &dir,
            &[("white apple", white.id), ("grey apple", grey.id), ("river flows", 104)],
        );

        // The newer state still has everything when it comes back.
        std::fs::rename(&dir, &backup).unwrap();
        std::fs::rename(&live, &dir).unwrap();
        assert!(verify(&dir).unwrap().ok);
        answers(
            &dir,
            &[
                ("blue apple", blue.id),
                ("white apple", white.id),
                ("grey apple", grey.id),
            ],
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An archive that a later state of the store made is unknown to a backup that was put back. It can hold a text that
    /// is forgotten in the backup, so it is named, and never replaced or deleted.
    #[test]
    fn an_archive_of_another_state_is_named_and_left_alone() {
        let (dir, base) = store("backuparch");
        let o = MoveOptions::default();
        let arch = base.join("arch");
        init(&dir, &base.join("warm"), &arch, policy()).unwrap();
        let backup = base.join("backup");
        copy_dir(&dir, &backup);
        let st = Store::open(&dir, 64).unwrap();
        let (apple, sand) = (part_of(&st, "red apple"), part_of(&st, "desert sand"));
        drop(st);
        move_parts(&dir, std::slice::from_ref(&apple), false, Tier::Archive, &o).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::rename(&backup, &dir).unwrap();

        let a = "a000001.nxar".to_string();
        assert_eq!(verify(&dir).unwrap().unlisted_archives, std::slice::from_ref(&a));
        let mut st = Store::open(&dir, 64).unwrap();
        let f = st.forget(100).unwrap();
        assert_eq!(f.text_may_remain_in, std::slice::from_ref(&a));
        let said = forget_advice(&dir, &f.text_may_remain_in);
        assert!(said.len() == 1 && said[0].contains("does not know it"), "{said:?}");
        // A partition that is not in it: no word about it.
        assert!(st.forget(104).unwrap().text_may_remain_in.is_empty());
        drop(st);
        // The next archive would get the same name: refused with the reason, and the file is as it was.
        let file = TierState::load(&dir).unwrap().unwrap().archive_dir.clone();
        let file = tier_sub(&file, &TierState::load(&dir).unwrap().unwrap().tag, false)
            .unwrap()
            .join(&a);
        let was = std::fs::read(&file).unwrap();
        let r = move_parts(&dir, std::slice::from_ref(&sand), false, Tier::Archive, &o).unwrap();
        assert!(r.refused == 1 && format!("{r:?}").contains("does not know"), "{r:?}");
        assert!(std::fs::read(&file).unwrap() == was);
        answers(&dir, &[("green apple", 101), ("mountain river", 105)]);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A link at the old place of a moved store leads to the store itself: it is no copy, and nothing has to be claimed.
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_old_place_does_not_make_a_store_a_copy() {
        let (dir, base) = store("linked");
        let o = MoveOptions::default();
        let warm = base.join("warm");
        init(&dir, &warm, &base.join("arch"), policy()).unwrap();
        move_parts(&dir, &[], true, Tier::Warm, &o).unwrap();
        let moved = base.join("moved");
        std::fs::rename(&dir, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &dir).unwrap();
        assert_eq!(status(&moved).unwrap().warm_folder, "own");
        let r = move_parts(&moved, &[], true, Tier::Hot, &o).unwrap();
        assert!(r.refused == 0 && r.left_in_place.is_none(), "{r:?}");
        assert!(!on_disk(&warm, "apple"));
        claim(&moved).unwrap();
        std::fs::remove_file(&dir).unwrap();
        assert_eq!(status(&moved).unwrap().warm_folder, "own");
        answers(&moved, &[("red apple", 100), ("river flows", 104)]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn the_steps_for_an_archive_never_cost_another_partition() {
        let (dir, base) = store("archsteps");
        let o = MoveOptions::default();
        init(&dir, &base.join("warm"), &base.join("arch"), policy()).unwrap();
        let apple = part_of(&Store::open(&dir, 64).unwrap(), "red apple");
        move_parts(&dir, &[], true, Tier::Archive, &o).unwrap();
        move_parts(&dir, std::slice::from_ref(&apple), false, Tier::Hot, &o).unwrap();
        let f = Store::open(&dir, 64).unwrap().forget(100).unwrap();
        let a = "a000001.nxar".to_string();
        assert_eq!(f.text_may_remain_in, vec![a.clone()]);
        let said = forget_advice(&dir, &f.text_may_remain_in).join("\n");
        assert!(said.contains("5 partitions exist only in this archive"), "{said}");
        assert!(
            said.contains("\"refused\": 0") && said.contains("detach a000001.nxar"),
            "{said}"
        );
        assert!(deleted(&dir, &a).unwrap_err().contains("still attached"));

        // Detached too early: the report counts what is only in it, and the archive can still come back although one of
        // its partitions was brought back and edited before.
        let off = base.join("off");
        assert!(detach(&dir, &a, &off).unwrap_err().contains("exists"));
        std::fs::create_dir_all(&off).unwrap();
        assert_eq!(detach(&dir, &a, &off).unwrap().only_here, 5);
        assert!(forget_advice(&dir, &f.text_may_remain_in)
            .join("\n")
            .contains("attach FILE"));
        assert!(deleted(&dir, &a).unwrap_err().contains("exist only in"));
        let hint = Store::open(&dir, 64).unwrap().forget(106).unwrap_err();
        assert!(hint.contains("detached") && hint.contains("attach FILE"), "{hint}");
        attach(&dir, &off.join(&a), None).unwrap();
        assert_eq!(move_parts(&dir, &[], true, Tier::Hot, &o).unwrap().refused, 0);
        std::fs::remove_file(off.join(&a)).unwrap();
        assert_eq!(detach(&dir, &a, &off).unwrap().only_here, 0);
        assert!(forget_advice(&dir, &f.text_may_remain_in)
            .join("\n")
            .contains("deleted a000001.nxar"));

        // A text that came in after the last compaction was never sealed, so no archive is named for it. One that was
        // there before is still named, also when it was forgotten and taught again.
        let mut st = Store::open(&dir, 64).unwrap();
        let t = st.teach("A/X/x1", "plum, never archived", None).unwrap();
        assert_eq!(t.partition, apple);
        assert!(st.forget(t.id).unwrap().text_may_remain_in.is_empty());
        let again = st.teach("A/X/x1", "red apple fruit sweet orchard", None).unwrap();
        assert_eq!(st.forget(again.id).unwrap().text_may_remain_in, vec![a.clone()]);
        // Deleted and reported: later forgets no longer name it, and the seal chain stays whole.
        std::fs::remove_file(off.join(&a)).unwrap();
        assert!(deleted(&dir, &a).unwrap().is_deleted());
        let again = st.teach("A/X/x1", "red apple fruit sweet orchard", None).unwrap();
        assert!(st.forget(again.id).unwrap().text_may_remain_in.is_empty());
        drop(st);
        super::super::edit::compact(&dir, false).unwrap();
        let r = move_parts(&dir, std::slice::from_ref(&apple), false, Tier::Archive, &o).unwrap();
        assert!(r.sealed.unwrap().prev.is_some());
        assert_eq!(verify(&dir).unwrap().errors, Vec::<String>::new());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_crash_after_a_forget_on_a_warm_partition_is_finished_on_open() {
        let (dir, base) = store("forgetcrash");
        let o = MoveOptions::default();
        init(&dir, &base.join("warm"), &base.join("arch"), policy()).unwrap();
        let apple = part_of(&Store::open(&dir, 64).unwrap(), "red apple");
        move_parts(&dir, std::slice::from_ref(&apple), false, Tier::Warm, &o).unwrap();
        let before = std::fs::read(dir.join(TIERS_FILE)).unwrap();
        let warm = TierState::load(&dir).unwrap().unwrap().warm_path(&apple).unwrap();
        let old = std::fs::read(&warm).unwrap();
        Store::open(&dir, 64).unwrap().forget(100).unwrap();
        let hot = dir.join("parts").join(&apple);
        let next = dir.join("parts").join(format!("{apple}.next"));
        // The disk after a power cut that lost the rename in parts/: without, then with the outdated warm copy.
        for warm_left in [false, true] {
            std::fs::rename(&hot, &next).unwrap();
            std::fs::write(dir.join(TIERS_FILE), &before).unwrap();
            if warm_left {
                std::fs::write(&warm, &old).unwrap();
            }
            let st = Store::open(&dir, 64).unwrap();
            assert!(found(&st, "red apple").is_empty(), "warm_left {warm_left}");
            assert_eq!(found(&st, "green apple"), vec![101]);
            assert!(hot.exists() && !next.exists());
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
