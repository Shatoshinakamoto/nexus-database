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
//     the tier state is replaced atomically; the source is removed only after the state names the new place. A
//     crash at any point leaves at least one verified copy that the state or the hot-first rule finds.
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
use std::time::Instant;

/// Tier state file in a store folder.
pub const TIERS_FILE: &str = "tiers.nxdbt";
/// Use counts file in a store folder.
pub const USES_FILE: &str = "tiers-uses.json";
/// Format tags.
pub const TIERS_FORMAT: &str = "nxdb-tiers-v1";
pub const USES_FORMAT: &str = "nxdb-tier-uses-v1";
pub const ARCHIVE_FORMAT: &str = "nxdb-archive-v1";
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
    pub bytes: u64,
    /// False after `detach` until a verified `attach`.
    pub attached: bool,
    pub created_ms: u64,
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
/// those commands read every partition from `parts/`.
pub(crate) fn refuse_if_tiered(dir: &Path) -> Result<(), String> {
    match TierState::load(dir)? {
        Some(s) if !s.placed.is_empty() => Err(format!(
            "{} partitions are on the warm or archive tier: run `nxdb tier promote <store> --all` first",
            s.placed.len()
        )),
        _ => Ok(()),
    }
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
        self.queries += 1;
        let mut seen = BTreeSet::new();
        for s in r.order.iter().chain(&r.partitions_unreadable) {
            if let Some(f) = self.shard_file.get(s) {
                if seen.insert(f) {
                    let e = self.counts.entry(f.clone()).or_insert((0, 0));
                    e.0 = e.0.saturating_add(1);
                    e.1 = self.queries;
                }
            }
        }
    }

    /// Queries counted so far.
    pub fn queries(&self) -> u64 {
        self.queries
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
    if t.queries == 0 {
        return Ok(FlushReport {
            queries: 0,
            partitions: 0,
            bytes_written: 0,
        });
    }
    let _lock = edit::lock_once(dir)?;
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
/// existing `dest` with the right root is kept (an earlier interrupted move); one with another root is replaced.
/// Returns (bytes written, SHA-256 of the copied bytes).
///
/// Security: what is verified is the new file itself, after it was synced, so the copy that will be read is the
/// copy that was checked (NIST SI-7, CWE-367); the temp file is removed on any failure (CWE-459).
fn copy_partition(src: &mut dyn Read, len: u64, dest: &Path, root: &str) -> Result<(u64, [u8; 32]), String> {
    let tmp = temp_path_for(dest).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&tmp);
    let res = (|| -> Result<[u8; 32], String> {
        let mut out = create_new(&tmp)?;
        let sha = copy_hashed(src, len, &mut out)?;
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
        let same = PartitionReader::from_file(f).is_ok_and(|r| r.manifest().root == root);
        if same {
            let _ = std::fs::remove_file(&tmp);
            return Ok((len, sha));
        }
        // A stale copy (another root) in our own tier folder: replaced (allow-listed name, CWE-22).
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
            let sha = copy_hashed(&mut f, len, &mut out)?;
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

/// Reads and checks an archive's footer and manifest against the recorded seal (no entry bytes read).
/// Returns the manifest and the open file.
fn open_archive(path: &Path, rec: &SealRec, tag: &str) -> Result<(ArchiveManifest, File), String> {
    let (mut f, len) = open_plain(path)?;
    let bad = |w: &str| format!("archive {} refused: {w}", rec.archive);
    // SECURITY: bounds before any allocation (CWE-400, CWE-125).
    if !(24..=MAX_ARCHIVE_BYTES).contains(&len) {
        return Err(bad("size out of bounds"));
    }
    let mut head = [0u8; 8];
    f.read_exact(&mut head).map_err(|_| bad("unreadable"))?;
    let mut foot = [0u8; 16];
    f.seek(SeekFrom::Start(len - 16)).map_err(|_| bad("unreadable"))?;
    f.read_exact(&mut foot).map_err(|_| bad("unreadable"))?;
    if head != ARCHIVE_MAGIC || foot[8..] != ARCHIVE_END {
        return Err(bad("not an NXDB archive"));
    }
    let mlen = u64::from_le_bytes(foot[..8].try_into().expect("8 bytes"));
    if mlen == 0 || mlen > MAX_MANIFEST_BYTES || mlen > len - 24 {
        return Err(bad("manifest length out of bounds"));
    }
    let mstart = len - 16 - mlen;
    let mut json = vec![0u8; mlen as usize];
    f.seek(SeekFrom::Start(mstart)).map_err(|_| bad("unreadable"))?;
    f.read_exact(&mut json).map_err(|_| bad("unreadable"))?;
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
    pub queries: u64,
    pub moves: Vec<MoveResult>,
    pub done: usize,
    pub refused: usize,
    /// Bytes written to destination tiers (partition copies and archives).
    pub bytes_moved: u64,
    /// Bytes charged to wear ledgers after settling.
    pub wear_charged: u64,
    pub sealed: Option<SealReport>,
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
}

impl Ctx {
    fn load(dir: &Path) -> Result<Ctx, String> {
        let st = TierState::load(dir)?.ok_or("the store has no tiers: run `nxdb tier init` first")?;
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

    /// Size of partition file `n` where it is now (0 when not readable there).
    fn size(&self, n: &str) -> u64 {
        let p = match self.st.tier_of(n) {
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

    /// Drops placements the files contradict: a partition with a hot copy (a teach / forget published one, or a
    /// crash came after the state was saved) is hot; placements of files no longer in the store are dropped.
    /// Returns stale warm copies to remove after the state is saved.
    fn reconcile(&mut self) -> Vec<PathBuf> {
        let mut stale = Vec::new();
        let names: Vec<String> = self.st.placed.keys().cloned().collect();
        for n in names {
            let Ok(root) = self.root(&n).map(str::to_string) else {
                self.st.placed.remove(&n);
                continue;
            };
            let hot = self.hot_path(&n);
            let hot_ok = open_plain(&hot)
                .is_ok_and(|(f, _)| PartitionReader::from_file(f).is_ok_and(|r| r.manifest().root == root));
            if hot_ok {
                if let Some(p) = self.st.placed.remove(&n) {
                    if p.tier == Tier::Warm {
                        if let Ok(w) = self.st.warm_path(&n) {
                            stale.push(w);
                        }
                    }
                }
            }
        }
        stale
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
                let tier = self.st.tier_of(n);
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
        return Err("tiers.nxdbt exists (use `nxdb tier policy` to change the policy)".into());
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
    tier_sub(&st.warm_dir, &st.tag, true)?;
    tier_sub(&st.archive_dir, &st.tag, true)?;
    st.save(dir)?;
    Ok(st)
}

/// Changes the policy.
pub fn set_policy(dir: &Path, policy: Policy) -> Result<TierState, String> {
    let _lock = edit::lock(dir)?;
    let mut st = TierState::load(dir)?.ok_or("the store has no tiers")?;
    st.policy = policy;
    st.save(dir)?;
    Ok(st)
}

/// Plans moves from the recorded use counts (read-only).
pub fn plan(dir: &Path) -> Result<ApplyReport, String> {
    apply(
        dir,
        &MoveOptions {
            ledger: None,
            dry_run: true,
        },
    )
}

/// Plans moves from the use counts and does them (charging the wear ledger; refused over budget), then resets the
/// `recent` counts so a promotion needs fresh use.
pub fn apply(dir: &Path, opts: &MoveOptions) -> Result<ApplyReport, String> {
    let _lock = edit::lock(dir)?;
    let mut cx = Ctx::load(dir)?;
    let uses = Uses::load(dir)?;
    let stale = cx.reconcile();
    let views = cx.views();
    let mut moves = plan_moves(&cx.st.policy, uses.queries, &views, &uses.parts);
    moves.sort_by(|a, b| a.file.cmp(&b.file));
    let mut rep = execute(&mut cx, moves, opts, stale)?;
    rep.queries = uses.queries;
    if !opts.dry_run {
        let mut u = uses;
        for r in u.parts.values_mut() {
            r.recent = 0;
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
    let stale = cx.reconcile();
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
    execute(&mut cx, moves, opts, stale)
}

/// Does `moves`: file copies first (each verified), one archive for every move to the archive tier, then the
/// state is saved once, then the old copies are removed.
fn execute(cx: &mut Ctx, moves: Vec<Move>, opts: &MoveOptions, stale: Vec<PathBuf>) -> Result<ApplyReport, String> {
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
        queries: 0,
        moves: Vec::new(),
        done: 0,
        refused: 0,
        bytes_moved: 0,
        wear_charged: 0,
        sealed: None,
        state_bytes_written: 0,
        ms: 0.0,
        dry_run: opts.dry_run,
    };
    if opts.dry_run {
        rep.moves = results;
        return Ok(rep);
    }
    let mut remove_after: Vec<PathBuf> = stale;
    let mut to_seal: Vec<usize> = Vec::new();
    for (i, m) in moves.iter().enumerate() {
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
                if let Some(o) = old {
                    remove_after.push(o);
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
    for p in remove_after {
        // SECURITY: only allow-listed partition names inside the store's own tier folders reach here (CWE-22).
        let _ = std::fs::remove_file(&p);
    }
    sync_dir(&cx.dir.join("parts"));
    rep.done = results.iter().filter(|r| r.done).count();
    rep.refused = results.iter().filter(|r| r.refused.is_some()).count();
    rep.moves = results;
    rep.ms = t0.elapsed().as_secs_f64() * 1e3;
    Ok(rep)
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
            return Err(format!(
                "wear budget: drive {} has {} of {} bytes used today",
                d.drive,
                d.used_before,
                d.budget.unwrap_or(0)
            ));
        }
    }
    let res = copy_partition(&mut src, len, &dest, &root);
    let (written, sha) = match res {
        Ok(x) => x,
        Err(e) => {
            settle(ledger, &d, 0);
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

type SealOutcome = (Option<SealReport>, u64, Vec<PathBuf>, Vec<(usize, String)>);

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
        olds.push(p);
        kept.push(i);
    }
    if sources.is_empty() {
        return Ok((None, 0, Vec::new(), refused));
    }
    let d = charge(ledger, &adir, planned)?;
    if let Some(d) = &d {
        if !d.allowed {
            let why = format!(
                "wear budget: drive {} has {} of {} bytes used today",
                d.drive,
                d.used_before,
                d.budget.unwrap_or(0)
            );
            refused.extend(kept.iter().map(|&i| (i, why.clone())));
            return Ok((None, 0, Vec::new(), refused));
        }
    }
    let t0 = Instant::now();
    let prev = cx.st.seals.last().map(|s| s.seal.clone());
    let (man, seal, bytes) = match write_archive(&dest, &cx.st.tag, seq, prev.as_deref(), &sources) {
        Ok(x) => x,
        Err(e) => {
            settle(ledger, &d, 0);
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
    pub copy_ms: f64,
    pub verify_ms: f64,
    pub attached: bool,
}

/// Detaches a sealed archive: copies it to `to_dir` (new file), verifies the copy completely, marks the archive
/// detached and removes it from the store's archive folder. Its partitions stay on the archive tier; queries report
/// them unreadable until it is attached again and they are restored.
pub fn detach(dir: &Path, archive: &str, to_dir: &Path) -> Result<AttachReport, String> {
    if !is_archive_file(archive) {
        return Err("archive names look like a000001.nxar".into());
    }
    let _lock = edit::lock(dir)?;
    let mut st = TierState::load(dir)?.ok_or("the store has no tiers")?;
    let rec = st.seal(archive).ok_or("no such archive in this store")?.clone();
    if !rec.attached {
        return Err("the archive is already detached".into());
    }
    let src = st.archive_path(archive)?;
    let dest = to_dir.join(archive);
    if std::fs::symlink_metadata(&dest).is_ok() {
        return Err("the destination already holds a file with this name".into());
    }
    let t0 = Instant::now();
    let (mut f, len) = open_plain(&src)?;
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
        copy_ms,
        verify_ms,
        attached: false,
    })
}

/// Re-attaches a detached archive from `file`: copies it into the store's archive folder (unless it is already
/// there), then verifies the copy completely (seal == recorded seal, chain, store tag, layout, every entry's
/// SHA-256, every entry's root == the root the store committed) before marking it attached. Any changed byte is
/// refused and the copy removed.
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
        if d.as_ref().is_some_and(|d| !d.allowed) {
            return Err("wear budget: the archive drive's daily budget is used".into());
        }
        let tmp = temp_path_for(&dest).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(&tmp);
        let copied = (|| -> Result<(), String> {
            let mut out = create_new(&tmp)?;
            copy_hashed(&mut f, len, &mut out)?;
            out.sync_all().map_err(|_| "cannot sync the attached copy".to_string())
        })();
        settle(ledger, &d, if copied.is_ok() { len } else { 0 });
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
            let placed_ok = st
                .placed
                .get(&e.file)
                .is_some_and(|p| p.tier == Tier::Archive && p.archive.as_deref() == Some(&name) && p.root == e.root);
            if !placed_ok || cx.root(&e.file)? != e.root {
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
    for s in st.seals.iter_mut().filter(|s| s.archive == name) {
        s.attached = true;
    }
    st.save(dir)?;
    Ok(AttachReport {
        archive: name,
        seal: rec.seal,
        partitions: m.entries.len(),
        bytes: std::fs::symlink_metadata(&dest).map_or(0, |x| x.len()),
        copy_ms,
        verify_ms,
        attached: true,
    })
}

/// Tier summary.
#[derive(Debug, Clone, Serialize)]
pub struct StatusReport {
    pub tag: String,
    pub warm_dir: String,
    pub archive_dir: String,
    pub policy: Policy,
    pub queries: u64,
    pub hot: (usize, u64),
    pub warm: (usize, u64),
    pub archive: (usize, u64),
    pub seals: Vec<SealRec>,
}

/// Counts and bytes per tier, the seal chain and the policy (read-only).
pub fn status(dir: &Path) -> Result<StatusReport, String> {
    let cx = Ctx::load(dir)?;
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
        policy: cx.st.policy.clone(),
        queries: uses.queries,
        hot,
        warm,
        archive: arch,
        seals: cx.st.seals.clone(),
    })
}

/// Result of a full check.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub warm_checked: usize,
    pub archives_checked: usize,
    pub archives_detached: usize,
    pub bytes: u64,
    pub ms: f64,
    pub errors: Vec<String>,
}

/// Checks every warm partition (every chunk, committed root) and every attached archive (whole archive and roots).
pub fn verify(dir: &Path) -> Result<VerifyReport, String> {
    let t0 = Instant::now();
    let cx = Ctx::load(dir)?;
    let mut rep = VerifyReport {
        warm_checked: 0,
        archives_checked: 0,
        archives_detached: 0,
        bytes: 0,
        ms: 0.0,
        errors: Vec::new(),
    };
    for (n, p) in &cx.st.placed {
        if p.tier != Tier::Warm {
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

    fn found(st: &Store, q: &str) -> Vec<u64> {
        st.query(q, 8, 4, 8, true).matches.iter().map(|m| m.id).collect()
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
        drop(st);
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
}
