// =============================================================================
// File: crates/nxdb/src/body_saga.rs
// Purpose: NXDB-58.18 (EMB-18 of nexus-embodb carried into NXDB, plan section 2.16): the saga journal of an embodied
//          body. Every effector call is recorded with its target, a reversibility class (`undoable`, `compensable`,
//          `irreversible`) and its compensating action. Reverse rollback ("undo the last N steps") walks the steps
//          of a session newest first and stops cleanly at the first irreversible step; an irreversible step is
//          refused unless the person's approval is recorded with it (`approved_by_person`).
//          Same operations, checks, limits, error codes and outputs as nexus-embodb `saga.rs`. What NXDB changes:
//          the steps are records of the body's hash-chained journal (kinds `saga_step`, `saga_rollback`,
//          `saga_meta`) instead of rows of a separate SQLite file, so they are verified with the rest of the body
//          and can be read as of any past moment (`Body::history_at`); a rollback is ONE journal record (all of its
//          marks or none, as embodb's transaction).
//          This file also holds the body's *saga files*: bytes too large for a 16 KiB record value (compensating
//          payloads over 512 B here, kept file copies in `body_saga_fs.rs`) are kept as files in
//          `<body>/saga-files/<sha256>`, content-addressed, owner-only, and checked against the record's SHA-256
//          and length on every read.
// Inputs:  session ids, action kinds, targets, compensating actions and the approval bit from an executor
//          (UNTRUSTED; the approval bit must come from the person's own CLI, never from a model tool).
// Outputs: step sequence numbers, entries newest first, rollback plans with the exact compensating payloads.
// Trust boundaries: executor/model input -> this module -> body journal; body folder files (`saga-files/`) are
//          re-checked on every read (they could be damaged or replaced on disk).
// Security controls:
//   - Hard human gate (OWASP LLM06, NIST AC-3, CWE-862): `irreversible` is refused with `needs_approval` unless
//     `approved_by_person` is true; MCP servers must refuse a model-supplied `true` (embodb `approval_not_from_model`).
//   - Input validation (CWE-20): session / action kind 1..64 of `[A-Za-z0-9._:/-]`; target and compensation target
//     1..512 printable; compensation kind as the session rule; payload <= 16 KiB without NUL.
//   - Bounds (CWE-400, CWE-770): <= 50,000 steps, rollback window 1..=500, each record value < 16 KiB.
//   - Saga files (CWE-22, CWE-59, CWE-367, CWE-732, NIST SI-7): fixed names (64 hex) inside a fixed subfolder,
//     never a model path; the folder must be a real folder (no link), created 0700 / owner-only ACL; files are
//     written to a `create_new` temp name, synced, renamed, 0600 / owner-only ACL; read with `O_NOFOLLOW` (Unix),
//     type and length checked on the open handle, then the SHA-256 is compared: a mismatch is an error, never data.
//   - Errors are short fixed codes (CWE-209).
// Dependencies: serde, serde_json, sha2 (via body_atlas::sha256_hex), libc (Unix O_NOFOLLOW), windows-sys (via
//          winacl, Windows owner-only ACL); all already pinned in Cargo.toml.
// =============================================================================

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::body::Body;
use crate::body_atlas::sha256_hex;
use crate::body_records::{get_as, to_value, RecSet, Records, RecordsView};

/// Maximum compensating payload bytes (nexus-embodb `MAX_PAYLOAD_BYTES`).
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
/// Maximum retained saga steps before refusal (nexus-embodb `MAX_SAGA_ROWS`).
pub const MAX_SAGA_ROWS: i64 = 50_000;
/// Steps one rollback walks at most (nexus-embodb clamps the window to 1..=500).
pub const MAX_ROLLBACK: usize = 500;
/// Records kind of one step: key `<session> <seq, 20 digits>`.
pub const KIND_STEP: &str = "saga_step";
/// Records kind of one rollback: key `<session> <rollback id, 20 digits>`, value the steps it reverted.
pub const KIND_ROLLBACK: &str = "saga_rollback";
/// Records kind of the counters (`seq`, `rollback`).
pub const KIND_META: &str = "saga_meta";
/// NXDB-70: Resumable skill run checkpoint kind (key `<session_id>`, never stores typed values).
pub const KIND_RUN_CHECKPOINT: &str = "run_checkpoint";
/// Record kinds whose values may name saga files: this module's steps and the file-journal steps of
/// `body_saga_fs` (kind `saga_fs_step`), the rehearsal runs of `body_rehearsal` (kind `reh_run`, whose large
/// diffs are kept files too), large device attributes of `body_world` (`world_state`), demo steps of `body_demo`
/// (`demo_trace`) and the document twin's unit lists and edit copies (`doctwin_doc`, `doctwin_edit`), so
/// `files_gc` never removes a file any of them still names.
pub const SAGA_FILE_KINDS: [&str; 7] = [
    KIND_STEP,
    "saga_fs_step",
    "reh_run",
    "world_state",
    "demo_trace",
    "doctwin_doc",
    "doctwin_edit",
];
/// Subfolder of the body folder that keeps saga bytes too large for a record value.
pub const FILES_DIR: &str = "saga-files";
/// Bytes kept inline (hex) in a record; larger ones go to `saga-files/`.
pub const MAX_INLINE_BYTES: usize = 512;
/// Largest saga file (the file journal's copy cap, 16 MiB).
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------------------------------------------
// Kept bytes: inline hex for small ones, content-addressed files for large ones.
// ---------------------------------------------------------------------------------------------------------------

/// Bytes a saga record keeps: their SHA-256 and length, and either the bytes inline (hex) or a file
/// `saga-files/<sha256>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    pub sha: String,
    pub len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
}

fn hex_enc(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

fn hex_dec(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let v = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| Some((v(p[0])? << 4) | v(p[1])?))
        .collect()
}

/// True for a lower-case 64-hex SHA-256 (the only file names `saga-files/` holds).
fn is_sha(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// The saga files folder of the body in folder `body`; created owner-only when `create` and missing.
///
/// # Errors
/// `saga_files_refused` (a link or a file at the folder's name), `saga_files_io`.
///
/// # Security
/// The folder is a fixed name inside the body folder, never a model path (CWE-22); a link there is refused
/// (CWE-59); a new folder is 0700 / owner-only ACL (CWE-732).
fn files_dir(body: &Path, create: bool) -> Result<PathBuf, String> {
    let d = body.join(FILES_DIR);
    match std::fs::symlink_metadata(&d) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => Err("saga_files_refused".into()),
        Ok(_) => Ok(d),
        Err(_) if !create => Ok(d),
        Err(_) => {
            // SECURITY: owner-only from the start on Unix (0700; CWE-732); Windows gets an owner ACL below.
            #[cfg(unix)]
            let b = {
                use std::os::unix::fs::DirBuilderExt;
                let mut b = std::fs::DirBuilder::new();
                b.mode(0o700);
                b
            };
            #[cfg(not(unix))]
            let b = std::fs::DirBuilder::new();
            b.create(&d).map_err(|_| "saga_files_io".to_string())?;
            #[cfg(windows)]
            crate::winacl::restrict_dir_to_owner(&d).map_err(|_| "saga_files_io".to_string())?;
            sync_dir(body)?;
            Ok(d)
        }
    }
}

/// Syncs a folder so a new name survives a crash (Unix; Windows has no folder handle sync).
fn sync_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| "saga_files_io".to_string())?;
    let _ = dir;
    Ok(())
}

/// Opens `p` for reading without following a link at its last component, and checks on the open handle that it
/// is a regular file. Returns the file and its length.
///
/// # Errors
/// `Err(None)` when nothing is there; `Err(Some(()))` for a link, a special file or another failure.
///
/// # Security
/// Unix: `O_NOFOLLOW | O_NONBLOCK` (CWE-59; a FIFO cannot block), type checked on the handle (CWE-367).
pub(crate) fn open_nofollow(p: &Path) -> Result<(std::fs::File, u64), Option<()>> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => return Err(Some(())),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(None),
        Err(_) => return Err(Some(())),
    }
    let f = o.open(p).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            None
        } else {
            Some(())
        }
    })?;
    let md = f.metadata().map_err(|_| Some(()))?;
    if !md.is_file() {
        return Err(Some(()));
    }
    Ok((f, md.len()))
}

/// Reads file bytes kept under `sha` and checks them.
fn read_file_checked(dir: &Path, sha: &str, len: u64) -> Result<Vec<u8>, String> {
    if !is_sha(sha) || len > MAX_FILE_BYTES {
        return Err("damaged_saga_file".into());
    }
    let (f, n) = match open_nofollow(&dir.join(sha)) {
        Ok(x) => x,
        Err(None) => return Err("saga_file_missing".into()),
        Err(Some(())) => return Err("damaged_saga_file".into()),
    };
    if n != len {
        return Err("damaged_saga_file".into());
    }
    let mut b = Vec::with_capacity(len as usize);
    // SECURITY: never read more than the record says (CWE-400), whatever grew on disk since the length check.
    f.take(len + 1)
        .read_to_end(&mut b)
        .map_err(|_| "saga_files_io".to_string())?;
    // SECURITY: the bytes must hash to the record's SHA-256, else they are refused, never used (NIST SI-7).
    if b.len() as u64 != len || sha256_hex(&b) != sha {
        return Err("damaged_saga_file".into());
    }
    Ok(b)
}

/// Keeps `bytes` for a record: inline when at most [`MAX_INLINE_BYTES`], else as `saga-files/<sha256>` (written
/// and synced BEFORE the record that names it, so a record never names a file that is not there).
///
/// # Errors
/// `read_only`, `too_large`, `saga_files_refused`, `saga_files_io`.
///
/// # Security
/// Content-addressed fixed names (CWE-22); temp file `create_new` (CWE-59, CWE-377), 0600 / owner-only ACL
/// (CWE-732); an existing file of that name is reused only when it checks out, else replaced atomically.
pub fn keep(body: &Body, bytes: &[u8]) -> Result<Kept, String> {
    let sha = sha256_hex(bytes);
    let len = bytes.len() as u64;
    if len > MAX_FILE_BYTES {
        return Err("too_large".into());
    }
    if bytes.len() <= MAX_INLINE_BYTES {
        return Ok(Kept {
            sha,
            len,
            hex: Some(hex_enc(bytes)),
        });
    }
    // SECURITY: no side file from a body that cannot write its record (no file without its journal record).
    if !body.writable() {
        return Err("read_only".into());
    }
    let d = files_dir(body.dir(), true)?;
    if read_file_checked(&d, &sha, len).is_err() {
        write_file(&d, &sha, bytes)?;
    }
    Ok(Kept { sha, len, hex: None })
}

/// Writes `bytes`, whose SHA-256 is `sha`, into the saga files folder `d` (synced, owner-only, whole or not at all).
fn write_file(d: &Path, sha: &str, bytes: &[u8]) -> Result<(), String> {
    // `.<sha>.tmp-<pid>`: the catalog treats it as an unfinished write; `files_gc` removes leftovers.
    let tmp = d.join(format!(".{sha}.tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let wrote = (|| -> std::io::Result<()> {
        let mut o = std::fs::OpenOptions::new();
        // SECURITY: create_new refuses a file or link planted at the temp name (CWE-59, CWE-377).
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // SECURITY: owner-only from the first byte (CWE-732).
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        #[cfg(windows)]
        crate::winacl::restrict_to_owner(&tmp)?;
        std::fs::rename(&tmp, d.join(sha))
    })();
    if wrote.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err("saga_files_io".into());
    }
    sync_dir(d)
}

/// The bytes of `k`, checked against its SHA-256 and length.
///
/// # Errors
/// `damaged_saga_file` (wrong hash, length, type or a bad inline text), `saga_file_missing`, `saga_files_io`.
pub fn kept_bytes(body: &Body, k: &Kept) -> Result<Vec<u8>, String> {
    match &k.hex {
        Some(h) => {
            let b = hex_dec(h).ok_or("damaged_saga_file")?;
            if b.len() as u64 != k.len || sha256_hex(&b) != k.sha {
                return Err("damaged_saga_file".into());
            }
            Ok(b)
        }
        None => {
            let d = files_dir(body.dir(), false)?;
            read_file_checked(&d, &k.sha, k.len)
        }
    }
}

/// Every saga file a current record names (`sha` and `len` of each file-kept [`Kept`] in the saga kinds).
fn live_files(r: &Records) -> BTreeMap<String, u64> {
    fn walk(v: &serde_json::Value, out: &mut BTreeMap<String, u64>) {
        match v {
            serde_json::Value::Object(m) => {
                // A Kept without inline bytes names a file.
                if let (Some(serde_json::Value::String(s)), Some(l), None) = (m.get("sha"), m.get("len"), m.get("hex"))
                {
                    if let (Some(n), true) = (l.as_u64(), is_sha(s)) {
                        out.insert(s.clone(), n);
                    }
                }
                m.values().for_each(|x| walk(x, out));
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut out = BTreeMap::new();
    for kind in SAGA_FILE_KINDS {
        for (_, v) in r.scan(kind, "", usize::MAX) {
            walk(&v, &mut out);
        }
    }
    out
}

/// True for the name of a saga file (64 hex) or of an unfinished write of one (`.<64 hex>.tmp-<digits>`).
pub(crate) fn is_file_name(name: &str) -> bool {
    is_sha(name)
        || name
            .strip_prefix('.')
            .and_then(|r| r.split_once(".tmp-"))
            .is_some_and(|(s, p)| is_sha(s) && !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
}

/// Copies the saga files the records `r` name from the body folder `from` into the new body folder `to`
/// (NXDB-87, `body_fork.rs`). Returns (copied, missing): a file that is gone or does not match its record is counted
/// and left out, so what needs it answers `saga_file_missing` in the copy.
///
/// # Errors
/// `saga_files_refused` (a link or a file at the folder's name), `saga_files_io` (a write that failed).
pub(crate) fn copy_files(r: &Records, from: &Path, to: &Path) -> Result<(u64, u64), String> {
    let (mut copied, mut missing) = (0, 0);
    let src = files_dir(from, false)?;
    for (sha, len) in live_files(r) {
        // SECURITY: only bytes that hash to the record's SHA-256 are written (NIST SI-7).
        match read_file_checked(&src, &sha, len) {
            Ok(b) => {
                write_file(&files_dir(to, true)?, &sha, &b)?;
                copied += 1;
            }
            Err(_) => missing += 1,
        }
    }
    Ok((copied, missing))
}

/// Removes saga files no current record names (left by a refused or crashed write, or by steps whose copies are
/// no longer needed) and temp leftovers. Returns how many files were removed. History views (`history_at`) of
/// steps whose files were removed answer `saga_file_missing`.
///
/// # Errors
/// `read_only`, `saga_files_refused`, `saga_files_io`.
///
/// # Security
/// Only names of the exact patterns (64 hex, `.<64 hex>.tmp-<digits>`) that are regular files are removed (CWE-22).
pub fn files_gc(body: &Body) -> Result<usize, String> {
    if !body.writable() {
        return Err("read_only".into());
    }
    let d = files_dir(body.dir(), false)?;
    if std::fs::symlink_metadata(&d).is_err() {
        return Ok(0);
    }
    let live = live_files(body.stores()?);
    let mut n = 0;
    for e in std::fs::read_dir(&d)
        .map_err(|_| "saga_files_io".to_string())?
        .flatten()
    {
        let name = e.file_name().to_string_lossy().into_owned();
        if is_file_name(&name) && !live.contains_key(&name) && e.file_type().is_ok_and(|t| t.is_file()) {
            std::fs::remove_file(e.path()).map_err(|_| "saga_files_io".to_string())?;
            n += 1;
        }
    }
    sync_dir(&d)?;
    Ok(n)
}

// ---------------------------------------------------------------------------------------------------------------
// The EMB-18 saga journal.
// ---------------------------------------------------------------------------------------------------------------

/// Reversibility guarantee attached to an action in the saga journal (nexus-embodb `Reversibility`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reversibility {
    /// Action has a direct native inverse (e.g. `code_undo`, `doc_undo`, toggle revert).
    Undoable,
    /// Action requires an explicit compensating call (e.g. move file back, delete created draft).
    Compensable,
    /// Action cannot be compensated once committed (e.g. external network send, payment, unlink).
    Irreversible,
}

impl Reversibility {
    /// Parses `undoable` / `compensable` / `irreversible`.
    ///
    /// # Errors
    /// `bad_reversibility`.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "undoable" => Ok(Self::Undoable),
            "compensable" => Ok(Self::Compensable),
            "irreversible" => Ok(Self::Irreversible),
            _ => Err("bad_reversibility".into()),
        }
    }
}

/// Action required to reverse a recorded step (nexus-embodb `CompensatingAction`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompensatingAction {
    pub kind: String,
    pub target: String,
    pub payload_json: String,
}

/// One step in the saga log (nexus-embodb `SagaEntry`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SagaEntry {
    pub seq: i64,
    pub session: String,
    pub action_kind: String,
    pub target: String,
    pub reversibility: Reversibility,
    pub compensating: Option<CompensatingAction>,
    pub approved_by_person: bool,
    pub reverted: bool,
    pub created_ms: i64,
    pub reverted_ms: Option<i64>,
}

/// Result of rolling back one or more steps in reverse order (nexus-embodb `RollbackPlan`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct RollbackPlan {
    pub undone_seqs: Vec<i64>,
    pub skipped_irreversible: Vec<i64>,
    pub stopped_at_irreversible: bool,
    pub actions: Vec<CompensatingAction>,
}

/// A compensating action as stored (payload as [`Kept`] bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompRec {
    kind: String,
    target: String,
    payload: Kept,
}

/// One step as stored (`saga_step` value). Immutable once written; reverts are `saga_rollback` records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StepRec {
    seq: i64,
    session: String,
    action_kind: String,
    target: String,
    reversibility: Reversibility,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    comp: Option<CompRec>,
    approved_by_person: bool,
    created_ms: i64,
}

/// One rollback as stored (`saga_rollback` value): the steps it reverted and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RollbackRec {
    at_ms: i64,
    seqs: Vec<i64>,
}

/// nexus-embodb `printable`: 1..=`max` bytes without control characters.
pub(crate) fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// nexus-embodb `check_token`: 1..=`max` bytes of `[A-Za-z0-9._:/-]`.
fn check_token(s: &str, max: usize, code: &str) -> Result<(), String> {
    let ok = !s.is_empty() && s.len() <= max && s.chars().all(|c| c.is_ascii_alphanumeric() || "._:-/".contains(c));
    if ok {
        Ok(())
    } else {
        Err(code.to_string())
    }
}

fn check_comp(c: &CompensatingAction) -> Result<(), String> {
    check_token(&c.kind, 64, "bad_compensation")?;
    // SECURITY: bounded payload without NUL (CWE-20, CWE-400).
    if !printable(&c.target, 512) || c.payload_json.len() > MAX_PAYLOAD_BYTES || c.payload_json.contains('\0') {
        return Err("bad_compensation".into());
    }
    Ok(())
}

/// Milliseconds since the Unix epoch (0 if the clock is before 1970).
pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Key of a step or rollback: `<session> <n, 20 digits>` (a space never appears in a session, so one session's
/// keys are exactly the prefix `<session> `, in number order).
fn key(session: &str, n: i64) -> String {
    format!("{session} {n:020}")
}

fn meta_i64(r: &dyn RecordsView, k: &str) -> Result<i64, String> {
    Ok(get_as::<i64>(r, KIND_META, k)?.unwrap_or(0))
}

/// The saga journal (EMB-18) over a body. Holds no state but an optional fixed clock (tests, replays).
#[derive(Debug, Default, Clone)]
pub struct SagaJournal {
    clock: Option<i64>,
}

impl SagaJournal {
    /// A journal using the system clock.
    pub fn new() -> Self {
        Self::default()
    }

    /// Uses `ms` as "now" for every later call (`None`: the system clock again).
    pub fn set_clock(&mut self, ms: Option<i64>) {
        self.clock = ms;
    }

    fn now(&self) -> i64 {
        self.clock.unwrap_or_else(now_ms)
    }

    /// Records an executed or about-to-execute action and returns its sequence number (1, 2, ...; never reused).
    ///
    /// Hard enforcement (as nexus-embodb):
    /// - `Irreversible` without `approved_by_person == true` -> `needs_approval`;
    /// - `Compensable` without a compensating action -> `missing_compensation`.
    ///
    /// # Errors
    /// `bad_session`, `bad_action`, `bad_target`, `needs_approval`, `missing_compensation`, `bad_compensation`,
    /// `saga_full`, `read_only`, saga file and journal errors.
    ///
    /// # Security
    /// Every input is checked before anything is written (CWE-20); a payload over 512 B is kept as a checked saga
    /// file; the step and the counter are one journal record (all or nothing).
    // Same arguments as nexus-embodb `Saga::record` plus the body, so callers port one to one.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        body: &mut Body,
        session: &str,
        action_kind: &str,
        target: &str,
        reversibility: Reversibility,
        compensating: Option<&CompensatingAction>,
        approved_by_person: bool,
    ) -> Result<i64, String> {
        check_token(session, 64, "bad_session")?;
        check_token(action_kind, 64, "bad_action")?;
        if !printable(target, 512) {
            return Err("bad_target".into());
        }
        // SECURITY: the human gate is enforced here, not by a prompt (OWASP LLM06, CWE-862).
        if reversibility == Reversibility::Irreversible && !approved_by_person {
            return Err("needs_approval".into());
        }
        if reversibility == Reversibility::Compensable && compensating.is_none() {
            return Err("missing_compensation".into());
        }
        if let Some(c) = compensating {
            check_comp(c)?;
        }
        if body.stores()?.count(KIND_STEP) as i64 >= MAX_SAGA_ROWS {
            return Err("saga_full".into());
        }
        let comp = match compensating {
            Some(c) => Some(CompRec {
                kind: c.kind.clone(),
                target: c.target.clone(),
                payload: keep(body, c.payload_json.as_bytes())?,
            }),
            None => None,
        };
        let created_ms = self.now();
        body.stores_change(|r| {
            let seq = meta_i64(r, "seq")?.checked_add(1).ok_or("saga_full")?;
            let rec = StepRec {
                seq,
                session: session.to_string(),
                action_kind: action_kind.to_string(),
                target: target.to_string(),
                reversibility,
                comp,
                approved_by_person,
                created_ms,
            };
            Ok((
                seq,
                vec![
                    RecSet::put(KIND_STEP, &key(session, seq), to_value(&rec)?),
                    RecSet::put(KIND_META, "seq", serde_json::json!(seq)),
                ],
            ))
        })
    }

    /// Walks up to `limit` (clamped to 1..=500) un-reverted steps of `session` newest first, marks the reversible
    /// ones reverted and returns their compensating actions; stops at the first irreversible step.
    ///
    /// # Errors
    /// `bad_session`, `read_only`, `damaged_saga_step`, saga file and journal errors.
    pub fn rollback_last(&self, body: &mut Body, session: &str, limit: usize) -> Result<RollbackPlan, String> {
        check_token(session, 64, "bad_session")?;
        let lim = limit.clamp(1, MAX_ROLLBACK);
        self.apply_rollback(body, session, move |e: Vec<(StepRec, Option<i64>)>| {
            e.into_iter().take(lim).collect()
        })
    }

    /// Walks every un-reverted step of `session` recorded at or after `since_ms` (among the newest 500 un-reverted,
    /// as nexus-embodb) newest first, as [`SagaJournal::rollback_last`].
    ///
    /// # Errors
    /// As [`SagaJournal::rollback_last`].
    pub fn rollback_since(&self, body: &mut Body, session: &str, since_ms: i64) -> Result<RollbackPlan, String> {
        check_token(session, 64, "bad_session")?;
        self.apply_rollback(body, session, move |e: Vec<(StepRec, Option<i64>)>| {
            e.into_iter()
                .take(MAX_ROLLBACK)
                .filter(|(s, _)| s.created_ms >= since_ms)
                .collect()
        })
    }

    /// Decides and writes one rollback (one journal record), then reads the compensating payloads.
    fn apply_rollback(
        &self,
        body: &mut Body,
        session: &str,
        pick: impl FnOnce(Vec<(StepRec, Option<i64>)>) -> Vec<(StepRec, Option<i64>)>,
    ) -> Result<RollbackPlan, String> {
        let at_ms = self.now();
        let (plan_steps, plan) = body.stores_change(|r| {
            let active: Vec<_> = entries(r, Some(session))?
                .into_iter()
                .filter(|(_, rev)| rev.is_none())
                .collect();
            let mut plan = RollbackPlan::default();
            let mut undone = Vec::new();
            for (s, _) in pick(active) {
                if s.reversibility == Reversibility::Irreversible {
                    plan.skipped_irreversible.push(s.seq);
                    plan.stopped_at_irreversible = true;
                    break;
                }
                plan.undone_seqs.push(s.seq);
                undone.push(s);
            }
            if undone.is_empty() {
                return Ok(((undone, plan), Vec::new()));
            }
            let id = meta_i64(r, "rollback")?.checked_add(1).ok_or("saga_full")?;
            let rec = RollbackRec {
                at_ms,
                seqs: plan.undone_seqs.clone(),
            };
            // SECURITY: one record carries every mark of this rollback: all of them or none (crash-safe).
            let sets = vec![
                RecSet::put(KIND_ROLLBACK, &key(session, id), to_value(&rec)?),
                RecSet::put(KIND_META, "rollback", serde_json::json!(id)),
            ];
            Ok(((undone, plan), sets))
        })?;
        let mut plan = plan;
        for s in &plan_steps {
            if let Some(c) = &s.comp {
                plan.actions.push(comp_action(body, c)?);
            }
        }
        Ok(plan)
    }

    /// Lists recorded steps newest first (one session or all), at most `limit` (clamped to 1..=500).
    ///
    /// # Errors
    /// `bad_session`, `damaged_saga_step`, saga file errors.
    pub fn list(&self, body: &Body, session: Option<&str>, limit: usize) -> Result<Vec<SagaEntry>, String> {
        if let Some(s) = session {
            check_token(s, 64, "bad_session")?;
        }
        let e = entries(body.stores()?, session)?;
        e.into_iter()
            .take(limit.clamp(1, MAX_ROLLBACK))
            .map(|(s, rev)| entry(body, s, rev))
            .collect()
    }
}

fn comp_action(body: &Body, c: &CompRec) -> Result<CompensatingAction, String> {
    let p = kept_bytes(body, &c.payload)?;
    Ok(CompensatingAction {
        kind: c.kind.clone(),
        target: c.target.clone(),
        payload_json: String::from_utf8(p).map_err(|_| "damaged_saga_file")?,
    })
}

fn entry(body: &Body, s: StepRec, rev: Option<i64>) -> Result<SagaEntry, String> {
    let compensating = match &s.comp {
        Some(c) => Some(comp_action(body, c)?),
        None => None,
    };
    Ok(SagaEntry {
        seq: s.seq,
        session: s.session,
        action_kind: s.action_kind,
        target: s.target,
        reversibility: s.reversibility,
        compensating,
        approved_by_person: s.approved_by_person,
        reverted: rev.is_some(),
        created_ms: s.created_ms,
        reverted_ms: rev,
    })
}

/// Steps of one session (or all) newest first, each with the time it was reverted (if it was).
///
/// # Security
/// Every stored value is decoded strictly (`deny_unknown_fields`) and its key must match its contents; a bad one
/// is `damaged_saga_step` (fail closed, never a default).
fn entries(r: &dyn RecordsView, session: Option<&str>) -> Result<Vec<(StepRec, Option<i64>)>, String> {
    let prefix = session.map(|s| format!("{s} ")).unwrap_or_default();
    let mut reverted: BTreeMap<i64, i64> = BTreeMap::new();
    for (_, v) in r.scan(KIND_ROLLBACK, &prefix, usize::MAX) {
        let rb: RollbackRec = serde_json::from_value(v).map_err(|_| "damaged_saga_step")?;
        for s in rb.seqs {
            reverted.entry(s).or_insert(rb.at_ms);
        }
    }
    let mut out = Vec::new();
    for (k, v) in r.scan(KIND_STEP, &prefix, usize::MAX) {
        let s: StepRec = serde_json::from_value(v).map_err(|_| "damaged_saga_step")?;
        if k != key(&s.session, s.seq) {
            return Err("damaged_saga_step".into());
        }
        let rev = reverted.get(&s.seq).copied();
        out.push((s, rev));
    }
    out.sort_by_key(|x| std::cmp::Reverse(x.0.seq));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-saga-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// embodb tests/part2.rs `emb18_saga_irreversible_gate_and_reverse_rollback`, on a body.
    #[test]
    fn emb18_saga_irreversible_gate_and_reverse_rollback() {
        let d = tmp("emb18");
        let mut b = Body::create(&d).unwrap();
        let saga = SagaJournal::new();
        assert_eq!(
            saga.record(
                &mut b,
                "sess1",
                "send_email",
                "alice@example.org",
                Reversibility::Irreversible,
                None,
                false
            )
            .unwrap_err(),
            "needs_approval"
        );
        assert_eq!(
            saga.record(
                &mut b,
                "sess1",
                "move_file",
                "a.txt",
                Reversibility::Compensable,
                None,
                true
            )
            .unwrap_err(),
            "missing_compensation"
        );
        saga.record(
            &mut b,
            "sess1",
            "send_invoice",
            "inv-101",
            Reversibility::Irreversible,
            None,
            true,
        )
        .unwrap();
        let comp = CompensatingAction {
            kind: "rename".into(),
            target: "draft_renamed.txt".into(),
            payload_json: r#"{"restore":"draft.txt"}"#.into(),
        };
        saga.record(
            &mut b,
            "sess1",
            "rename",
            "draft.txt",
            Reversibility::Compensable,
            Some(&comp),
            false,
        )
        .unwrap();
        saga.record(
            &mut b,
            "sess1",
            "set_theme",
            "dark",
            Reversibility::Undoable,
            None,
            false,
        )
        .unwrap();
        let plan = saga.rollback_last(&mut b, "sess1", 10).unwrap();
        assert_eq!(plan.undone_seqs.len(), 2);
        assert!(plan.stopped_at_irreversible);
        assert_eq!(plan.actions.len(), 1);
        assert_eq!(plan.actions[0].kind, "rename");
        assert_eq!(plan.actions[0], comp);
        drop(b);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn validation_list_since_large_payload_reopen_and_history() {
        let d = tmp("more");
        let mut b = Body::create(&d).unwrap();
        let mut j = SagaJournal::new();
        for (s, k, t, code) in [
            ("", "a", "t", "bad_session"),
            ("s s", "a", "t", "bad_session"),
            ("s", "a b", "t", "bad_action"),
            ("s", "a", "", "bad_target"),
            ("s", "a", "x\ny", "bad_target"),
        ] {
            assert_eq!(
                j.record(&mut b, s, k, t, Reversibility::Undoable, None, false)
                    .unwrap_err(),
                code
            );
        }
        let bad = CompensatingAction {
            kind: "k".into(),
            target: "t".into(),
            payload_json: "a\0b".into(),
        };
        assert_eq!(
            j.record(&mut b, "s", "a", "t", Reversibility::Compensable, Some(&bad), false)
                .unwrap_err(),
            "bad_compensation"
        );
        // A payload over 512 B is kept as a saga file, read back exactly.
        let big = CompensatingAction {
            kind: "restore".into(),
            target: "doc".into(),
            payload_json: format!("{{\"text\":\"{}\"}}", "\u{1}q\"".repeat(5000)),
        };
        assert!(big.payload_json.len() <= MAX_PAYLOAD_BYTES);
        j.set_clock(Some(1_000));
        j.record(
            &mut b,
            "s",
            "edit",
            "doc",
            Reversibility::Compensable,
            Some(&big),
            false,
        )
        .unwrap();
        j.set_clock(Some(2_000));
        j.record(&mut b, "s", "edit", "doc2", Reversibility::Undoable, None, false)
            .unwrap();
        j.record(&mut b, "other", "x", "y", Reversibility::Undoable, None, false)
            .unwrap();
        let all = j.list(&b, None, 50).unwrap();
        assert_eq!(all.iter().map(|e| e.seq).collect::<Vec<_>>(), [3, 2, 1]);
        assert_eq!(all[2].compensating.as_ref().unwrap(), &big);
        assert_eq!(j.list(&b, Some("s"), 1).unwrap()[0].seq, 2);
        assert_eq!(std::fs::read_dir(d.join(FILES_DIR)).unwrap().count(), 1);
        // Since 1,500 ms: only step 2.
        j.set_clock(Some(3_000));
        let p = j.rollback_since(&mut b, "s", 1_500).unwrap();
        assert_eq!(p.undone_seqs, [2]);
        assert!(p.actions.is_empty());
        let moment = b.status().unwrap().last_t;
        drop(b);
        // Reopen (crash recovery: everything recorded is there), then roll back the rest.
        let mut b = Body::open_rw(&d).unwrap();
        let e = j.list(&b, Some("s"), 10).unwrap();
        assert!(e[0].reverted && e[0].reverted_ms == Some(3_000) && !e[1].reverted);
        let p = j.rollback_last(&mut b, "s", 10).unwrap();
        assert_eq!(p.undone_seqs, [1]);
        assert_eq!(p.actions, vec![big.clone()]);
        // Nothing left: an empty plan writes nothing.
        let seq = b.status().unwrap().seq;
        assert_eq!(j.rollback_last(&mut b, "s", 10).unwrap(), RollbackPlan::default());
        assert_eq!(b.status().unwrap().seq, seq);
        // The counter survives: the next step is 4.
        assert_eq!(
            j.record(&mut b, "s", "a", "t", Reversibility::Undoable, None, false)
                .unwrap(),
            4
        );
        // A damaged saga file is refused, never used.
        let f = std::fs::read_dir(d.join(FILES_DIR))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        std::fs::write(&f, b"tampered").unwrap();
        assert_eq!(j.list(&b, Some("s"), 10).unwrap_err(), "damaged_saga_file");
        drop(b);
        // History: as of the first rollback's moment, step 1 was not reverted yet.
        let h = Body::history_at(&d, moment).unwrap();
        assert_eq!(j.list(&h, Some("other"), 10).unwrap().len(), 1);
        assert!(Body::verify(&d).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn read_only_body_and_files_gc() {
        let d = tmp("gc");
        let mut b = Body::create(&d).unwrap();
        let j = SagaJournal::new();
        let big = CompensatingAction {
            kind: "k".into(),
            target: "t".into(),
            payload_json: "x".repeat(2000),
        };
        j.record(&mut b, "s", "a", "t", Reversibility::Compensable, Some(&big), false)
            .unwrap();
        // An orphan (never recorded) and a temp leftover are removed; the named file stays.
        let fd = d.join(FILES_DIR);
        std::fs::write(fd.join("ab".repeat(32)), b"orphan").unwrap();
        std::fs::write(fd.join(format!(".{}.tmp-1", "cd".repeat(32))), b"t").unwrap();
        std::fs::write(fd.join("README"), b"not ours").unwrap();
        assert_eq!(files_gc(&b).unwrap(), 2);
        assert!(fd.join("README").exists());
        assert_eq!(j.list(&b, None, 5).unwrap()[0].compensating.as_ref().unwrap(), &big);
        drop(b);
        let mut r = Body::open(&d).unwrap();
        assert_eq!(
            j.record(&mut r, "s", "a", "t", Reversibility::Compensable, Some(&big), false)
                .unwrap_err(),
            "read_only"
        );
        assert_eq!(files_gc(&r).unwrap_err(), "read_only");
        // A link at the saga files folder is refused.
        #[cfg(unix)]
        {
            drop(r);
            let out = tmp("gc-out");
            std::fs::create_dir_all(&out).unwrap();
            std::fs::remove_dir_all(&fd).unwrap();
            std::os::unix::fs::symlink(&out, &fd).unwrap();
            let mut b = Body::open_rw(&d).unwrap();
            assert_eq!(
                j.record(&mut b, "s", "a", "t", Reversibility::Compensable, Some(&big), false)
                    .unwrap_err(),
                "saga_files_refused"
            );
            assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
            let _ = std::fs::remove_dir_all(&out);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn hex_round_trip() {
        let b: Vec<u8> = (0..=255).collect();
        assert_eq!(hex_dec(&hex_enc(&b)).unwrap(), b);
        assert!(hex_dec("0").is_none() && hex_dec("zz").is_none() && hex_dec("AB").is_none());
    }

    #[test]
    fn nxdb70_skill_run_resume_checks_screen_and_marks_diverged() {
        let d = tmp("nxdb70-resume");
        let mut b = Body::create(&d).unwrap();
        let digest = "ab".repeat(32);
        let screen_fp = "cd".repeat(32);
        let cp =
            save_run_checkpoint(&mut b, "sess-1", &digest, 4, &screen_fp, "awaiting_person").expect("save checkpoint");
        assert_eq!(cp.step_index, 4);
        assert_eq!(cp.status, "paused");

        let resumed = resume_run_checkpoint(&mut b, "sess-1", &screen_fp).expect("resume matching screen");
        assert_eq!(resumed.step_index, 4);
        assert_eq!(resumed.skill_digest, digest);

        // Screen changed: must mark diverged and refuse resume.
        let other_fp = "ef".repeat(32);
        assert_eq!(
            resume_run_checkpoint(&mut b, "sess-1", &other_fp).unwrap_err(),
            "diverged"
        );
        let after = load_run_checkpoint(&b, "sess-1").expect("load").expect("present");
        assert_eq!(after.status, "diverged");
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// NXDB-70: Persisted skill run position (skill digest + step index + screen fingerprint; never a typed value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunCheckpoint {
    pub session_id: String,
    pub skill_digest: String,
    pub step_index: u32,
    pub screen_fingerprint: String,
    pub paused_reason: String,
    pub status: String, // paused | diverged
}

fn valid_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Journals a paused skill run position (`KIND_RUN_CHECKPOINT`), never storing typed input values.
pub fn save_run_checkpoint(
    body: &mut Body,
    session_id: &str,
    skill_digest: &str,
    step_index: u32,
    screen_fingerprint: &str,
    paused_reason: &str,
) -> Result<RunCheckpoint, String> {
    if session_id.trim().is_empty() || session_id.len() > 64 {
        return Err("invalid_session_id".into());
    }
    if !valid_hex_64(skill_digest) || !valid_hex_64(screen_fingerprint) {
        return Err("invalid_digest".into());
    }
    if paused_reason.trim().is_empty() || paused_reason.len() > 64 {
        return Err("invalid_reason".into());
    }
    let cp = RunCheckpoint {
        session_id: session_id.to_string(),
        skill_digest: skill_digest.to_string(),
        step_index,
        screen_fingerprint: screen_fingerprint.to_string(),
        paused_reason: paused_reason.to_string(),
        status: "paused".to_string(),
    };
    let val = to_value(&cp).map_err(|e| e.to_string())?;
    body.stores_change(|_| Ok(((), vec![RecSet::put(KIND_RUN_CHECKPOINT, session_id, val)])))?;
    Ok(cp)
}

/// Loads the saved checkpoint for `session_id`, if any.
pub fn load_run_checkpoint(body: &Body, session_id: &str) -> Result<Option<RunCheckpoint>, String> {
    get_as::<RunCheckpoint>(body.stores()?, KIND_RUN_CHECKPOINT, session_id)
}

/// Resumes a paused skill run only if the re-read screen fingerprint matches; otherwise marks `diverged`.
pub fn resume_run_checkpoint(
    body: &mut Body,
    session_id: &str,
    current_screen_fingerprint: &str,
) -> Result<RunCheckpoint, String> {
    if !valid_hex_64(current_screen_fingerprint) {
        return Err("invalid_digest".into());
    }
    let mut cp = load_run_checkpoint(body, session_id)?.ok_or_else(|| "checkpoint_not_found".to_string())?;
    if cp.status != "paused" {
        return Err(cp.status);
    }
    if cp.screen_fingerprint != current_screen_fingerprint {
        cp.status = "diverged".to_string();
        let val = to_value(&cp).map_err(|e| e.to_string())?;
        body.stores_change(|_| Ok(((), vec![RecSet::put(KIND_RUN_CHECKPOINT, session_id, val)])))?;
        return Err("diverged".into());
    }
    Ok(cp)
}
