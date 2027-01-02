// =============================================================================
// File: crates/nxdb/src/knowledge_branch.rs
// Purpose: Persistent Git-for-Knowledge branches over document catalogs (UNXDB-1; audit 2026-12-19 items
//          "Zero-Copy Catalog Branching (nxdb branch)" and "Three-Way Verified Catalog Merge", both STUB in
//          branch_proof.rs, which stays as the in-memory demo). A repository folder holds:
//            commits/<id>.json  one immutable commit: parents, the full catalog (document key -> SHA-256 of the
//                               document text) and a message; <id> = SHA-256 of the file's exact bytes
//            refs/<branch>      the commit id a branch points at
//            lock               held while a writer changes refs (create-new file)
//          A branch is one ref file: creating one copies no documents and no catalog (zero copy). Commit ids chain
//          through their parents, so every commit names its whole ancestry (Merkle-style ancestry proof).
//          `merge` is a real three-way merge: it finds the merge base (nearest common ancestor), takes each side's
//          change against the base, and refuses (or resolves by an explicit strategy) keys both sides changed
//          differently.
// Inputs:  branch names, document keys and digests from the operator (CLI), commit files from disk (untrusted:
//          could have been edited), a routed store for `snapshot_store`.
// Outputs: commit files and refs in the repository folder; JSON reports (diff, merge, log, verify).
// Trust boundaries: the repository folder is operator-owned; its file contents are treated as untrusted input.
// Security controls:
//   - Every commit read is hashed and compared with its file name before use; a changed commit is refused
//     (fail closed, NIST SI-7, CWE-345). `verify` re-checks every commit and ref.
//   - Branch names, keys and ids are allow-listed before they touch a path (path traversal CWE-22, CWE-20);
//     ids must be 64 lowercase hex.
//   - Files are read through a size cap (`take`), never `metadata().len()` then read (TOCTOU CWE-367, CWE-400);
//     catalogs are capped at MAX_DOCS entries and ancestry walks at MAX_WALK commits (CWE-400).
//   - Writes go to a new temp file, are synced, then renamed; refs change only under the repository lock and only
//     if the ref still holds the commit the writer read (compare-and-swap, CWE-362).
//   - Unix: folder 0700, files 0600; Windows: owner-only inherited ACL on each folder (NIST AC-3, AC-6).
// Dependencies: serde/serde_json (commit files), sha2 (ids). No new crate.
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Commit file format tag.
pub const COMMIT_FORMAT: &str = "nxdb-kbranch-commit-v1";
/// Most documents one catalog may name.
pub const MAX_DOCS: usize = 1_000_000;
/// Longest document key, bytes.
pub const MAX_KEY: usize = 256;
/// Longest branch name, bytes.
pub const MAX_BRANCH: usize = 64;
/// Longest commit message, bytes.
pub const MAX_MESSAGE: usize = 1024;
/// Largest commit file read, bytes (a million 64-byte keys with digests fits).
pub const MAX_COMMIT_BYTES: u64 = 256 << 20;
/// Most commits an ancestry walk visits.
pub const MAX_WALK: usize = 100_000;

/// One immutable commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Commit {
    pub format: String,
    /// Parent commit ids: none for the root, one for an edit, two for a merge (first = the branch merged into).
    pub parents: Vec<String>,
    /// Document key -> lowercase hex SHA-256 of the document text.
    pub docs: BTreeMap<String, String>,
    pub message: String,
    pub unix_ms: u64,
}

/// Keys that differ between two catalogs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Diff {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub removed: Vec<String>,
}

/// How `merge` treats a key both sides changed differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    /// Refuse the merge and list the conflicts (default).
    Fail,
    /// Keep the destination branch's version.
    Ours,
    /// Take the merged-in branch's version.
    Theirs,
}

/// What a merge did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MergeReport {
    /// `fast_forward`, `up_to_date`, `merged` or `conflicts`.
    pub outcome: String,
    pub base: String,
    /// New head of the destination branch (unchanged when `conflicts` or `up_to_date`).
    pub head: String,
    /// Keys taken from the merged-in branch (empty when the merge was refused: nothing was written).
    pub taken: Vec<String>,
    /// Keys both sides changed differently (resolved by the strategy, or the reason the merge was refused).
    pub conflicts: Vec<String>,
}

/// One log line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogEntry {
    pub id: String,
    pub parents: Vec<String>,
    pub message: String,
    pub unix_ms: u64,
    pub docs: usize,
}

/// What `verify` checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    pub commits: usize,
    pub branches: usize,
}

/// A branch repository folder.
pub struct Repo {
    dir: PathBuf,
}

/// True for 64 lowercase hex characters.
pub fn valid_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Branch names: 1..=64 of `[A-Za-z0-9._-]`, not starting with `.` (so never `.`, `..` or a hidden file).
///
/// Security: the name becomes a file name under `refs/`; no separator or parent step can pass (CWE-22).
pub fn valid_branch(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_BRANCH
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Document keys: 1..=256 bytes, no control characters (they are printed in reports, CWE-117).
pub fn valid_key(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_KEY && !s.chars().any(char::is_control)
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Checks a catalog's shape: entry count, keys and digests (CWE-20, CWE-400).
fn check_docs(docs: &BTreeMap<String, String>) -> Result<(), String> {
    if docs.len() > MAX_DOCS {
        return Err(format!("a catalog holds at most {MAX_DOCS} documents"));
    }
    for (k, v) in docs {
        if !valid_key(k) {
            return Err(format!(
                "document keys must be 1 to {MAX_KEY} bytes without control characters"
            ));
        }
        if !valid_id(v) {
            return Err("document digests must be 64 lowercase hex".into());
        }
    }
    Ok(())
}

/// Reads at most `cap` bytes of `p`; more is an error.
///
/// Security: the cap is enforced on the bytes actually read (`take(cap + 1)`), so a file that grows between a size
/// check and the read cannot bypass it (CWE-367, CWE-400).
fn read_capped(p: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let f = File::open(p).map_err(|e| format!("cannot open {}: {e}", p.display()))?;
    let mut buf = Vec::new();
    f.take(cap + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", p.display()))?;
    if buf.len() as u64 > cap {
        return Err(format!("{} is larger than {cap} bytes", p.display()));
    }
    Ok(buf)
}

/// Writes `bytes` to `dst` through a synced temp file and a rename (no torn file after a crash).
fn write_atomic(dst: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = dst.parent().ok_or("no parent folder")?;
    let tmp = dir.join(format!(
        ".tmp-{}-{}",
        std::process::id(),
        dst.file_name().and_then(|n| n.to_str()).unwrap_or("x")
    ));
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: owner-only file (NIST AC-3).
        o.mode(0o600);
    }
    let res = (|| {
        let mut f = o.open(&tmp).map_err(|e| format!("cannot create temp file: {e}"))?;
        f.write_all(bytes).map_err(|e| format!("cannot write temp file: {e}"))?;
        f.sync_all().map_err(|e| format!("cannot sync temp file: {e}"))?;
        fs::rename(&tmp, dst).map_err(|e| format!("cannot publish {}: {e}", dst.display()))?;
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn mkdir_private(p: &Path) -> Result<(), String> {
    #[cfg(unix)]
    let b = {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = fs::DirBuilder::new();
        // SECURITY: owner-only folder (NIST AC-3).
        b.mode(0o700);
        b
    };
    #[cfg(not(unix))]
    let b = fs::DirBuilder::new();
    b.create(p).map_err(|e| format!("cannot create {}: {e}", p.display()))?;
    // SECURITY: owner-only, inherited ACL on Windows, so files created inside are private too (NIST AC-3, CWE-732).
    #[cfg(windows)]
    crate::winacl::restrict_dir_to_owner(p).map_err(|e| format!("cannot restrict {}: {e}", p.display()))?;
    Ok(())
}

/// The repository's writer lock; released (file removed) on drop.
struct Lock(PathBuf);

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl Repo {
    /// Creates a repository in `dir` (which must not exist) with branch `main` on an empty root commit.
    ///
    /// Errors: `dir` exists, or any file error.
    pub fn init(dir: &Path) -> Result<Repo, String> {
        if dir.symlink_metadata().is_ok() {
            // SECURITY: never adopt an existing folder or a link planted at the path (CWE-59).
            return Err(format!("{} already exists", dir.display()));
        }
        mkdir_private(dir)?;
        mkdir_private(&dir.join("commits"))?;
        mkdir_private(&dir.join("refs"))?;
        let r = Repo { dir: dir.to_path_buf() };
        let root = r.write_commit(&Commit {
            format: COMMIT_FORMAT.into(),
            parents: vec![],
            docs: BTreeMap::new(),
            message: "root".into(),
            unix_ms: now_ms(),
        })?;
        write_atomic(&r.ref_path("main"), format!("{root}\n").as_bytes())?;
        Ok(r)
    }

    /// Opens an existing repository (its folders must exist and be real folders, not links).
    pub fn open(dir: &Path) -> Result<Repo, String> {
        for sub in ["", "commits", "refs"] {
            let p = dir.join(sub);
            let m = p
                .symlink_metadata()
                .map_err(|_| format!("{} is not a branch repository", dir.display()))?;
            // SECURITY: a link here could point reads and writes elsewhere (CWE-59).
            if !m.is_dir() {
                return Err(format!("{} is not a branch repository", dir.display()));
            }
        }
        Ok(Repo { dir: dir.to_path_buf() })
    }

    fn ref_path(&self, branch: &str) -> PathBuf {
        self.dir.join("refs").join(branch)
    }

    fn commit_path(&self, id: &str) -> PathBuf {
        self.dir.join("commits").join(format!("{id}.json"))
    }

    fn lock(&self) -> Result<Lock, String> {
        let p = self.dir.join("lock");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)
            .map_err(|_| "another writer holds the branch repository lock (remove `lock` if no writer runs)")?;
        Ok(Lock(p))
    }

    /// Writes a commit (idempotent: the same bytes give the same id) and returns its id.
    fn write_commit(&self, c: &Commit) -> Result<String, String> {
        check_docs(&c.docs)?;
        let bytes = serde_json::to_vec(c).map_err(|e| e.to_string())?;
        let id = digest(&bytes);
        let p = self.commit_path(&id);
        if p.symlink_metadata().is_err() {
            write_atomic(&p, &bytes)?;
        }
        Ok(id)
    }

    /// Reads commit `id`, refusing a file whose bytes do not hash to its id.
    pub fn commit(&self, id: &str) -> Result<Commit, String> {
        if !valid_id(id) {
            return Err("commit ids are 64 lowercase hex".into());
        }
        let bytes = read_capped(&self.commit_path(id), MAX_COMMIT_BYTES)?;
        // SECURITY: content addressing: an edited commit no longer matches its name and is refused (CWE-345).
        if digest(&bytes) != id {
            return Err(format!("commit {id} does not match its hash (changed on disk)"));
        }
        let c: Commit = serde_json::from_slice(&bytes).map_err(|_| format!("commit {id} is not a valid commit"))?;
        if c.format != COMMIT_FORMAT || c.parents.len() > 2 || c.parents.iter().any(|p| !valid_id(p)) {
            return Err(format!("commit {id} is not a valid commit"));
        }
        check_docs(&c.docs)?;
        Ok(c)
    }

    /// The commit id branch `name` points at.
    pub fn head(&self, name: &str) -> Result<String, String> {
        if !valid_branch(name) {
            return Err(format!(
                "branch names are 1 to {MAX_BRANCH} of A-Z a-z 0-9 . _ - and do not start with ."
            ));
        }
        let b = read_capped(&self.ref_path(name), 128).map_err(|_| format!("branch {name} not found"))?;
        let id = String::from_utf8_lossy(&b).trim().to_string();
        if !valid_id(&id) {
            return Err(format!("branch {name} holds no valid commit id"));
        }
        Ok(id)
    }

    /// Branch names, sorted.
    pub fn branches(&self) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for e in fs::read_dir(self.dir.join("refs")).map_err(|e| e.to_string())? {
            let e = e.map_err(|e| e.to_string())?;
            if let Some(n) = e.file_name().to_str() {
                if valid_branch(n) {
                    out.push(n.to_string());
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// Moves `branch` from `expect` (None: the branch must not exist) to `to`. Caller holds the lock.
    fn set_ref(&self, branch: &str, expect: Option<&str>, to: &str) -> Result<(), String> {
        let now = self.head(branch).ok();
        // SECURITY: compare-and-swap under the lock: a ref changed since it was read is not overwritten (CWE-362).
        if now.as_deref() != expect {
            return Err(format!("branch {branch} changed while this command ran; run it again"));
        }
        write_atomic(&self.ref_path(branch), format!("{to}\n").as_bytes())
    }

    /// Creates branch `name` at the head of `from`. Copies nothing but the commit id.
    pub fn create_branch(&self, name: &str, from: &str) -> Result<String, String> {
        if !valid_branch(name) {
            return Err(format!(
                "branch names are 1 to {MAX_BRANCH} of A-Z a-z 0-9 . _ - and do not start with ."
            ));
        }
        let _l = self.lock()?;
        let at = self.head(from)?;
        self.commit(&at)?;
        if self.ref_path(name).symlink_metadata().is_ok() {
            return Err(format!("branch {name} already exists"));
        }
        self.set_ref(name, None, &at)?;
        Ok(at)
    }

    /// Deletes branch `name` (its commits stay: other branches may share them). `main` cannot be deleted.
    pub fn delete_branch(&self, name: &str) -> Result<(), String> {
        self.head(name)?;
        if name == "main" {
            return Err("main cannot be deleted".into());
        }
        let _l = self.lock()?;
        fs::remove_file(self.ref_path(name)).map_err(|e| e.to_string())
    }

    /// Adds a commit on `branch`: `puts` set keys to digests, `deletes` remove keys. Returns the new head.
    ///
    /// Errors: unknown branch, invalid key or digest, deleting a key that is not there, or an empty change.
    pub fn commit_changes(
        &self,
        branch: &str,
        puts: &BTreeMap<String, String>,
        deletes: &BTreeSet<String>,
        message: &str,
    ) -> Result<String, String> {
        if message.len() > MAX_MESSAGE || message.chars().any(|c| c.is_control() && c != '\n') {
            return Err(format!(
                "messages are at most {MAX_MESSAGE} bytes without control characters"
            ));
        }
        check_docs(puts)?;
        let _l = self.lock()?;
        let head = self.head(branch)?;
        let mut docs = self.commit(&head)?.docs;
        let before = docs.clone();
        for k in deletes {
            if docs.remove(k).is_none() {
                return Err(format!("cannot delete {k:?}: not in branch {branch}"));
            }
        }
        for (k, v) in puts {
            docs.insert(k.clone(), v.clone());
        }
        if docs == before {
            return Err("nothing changed".into());
        }
        let id = self.write_commit(&Commit {
            format: COMMIT_FORMAT.into(),
            parents: vec![head.clone()],
            docs,
            message: message.into(),
            unix_ms: now_ms(),
        })?;
        self.set_ref(branch, Some(&head), &id)?;
        Ok(id)
    }

    /// Replaces the whole catalog of `branch` with `docs` (one commit), e.g. a snapshot of a store.
    pub fn commit_catalog(
        &self,
        branch: &str,
        docs: BTreeMap<String, String>,
        message: &str,
    ) -> Result<String, String> {
        let head = self.head(branch)?;
        let old = self.commit(&head)?.docs;
        let deletes: BTreeSet<String> = old.keys().filter(|k| !docs.contains_key(*k)).cloned().collect();
        let puts: BTreeMap<String, String> = docs.into_iter().filter(|(k, v)| old.get(k) != Some(v)).collect();
        self.commit_changes(branch, &puts, &deletes, message)
    }

    /// Catalog differences from `base` to `head` (each a branch name or a commit id).
    pub fn diff(&self, base: &str, head: &str) -> Result<Diff, String> {
        let a = self.commit(&self.resolve(base)?)?.docs;
        let b = self.commit(&self.resolve(head)?)?.docs;
        Ok(diff_docs(&a, &b))
    }

    /// A branch name or a commit id to a commit id.
    pub fn resolve(&self, rev: &str) -> Result<String, String> {
        if valid_id(rev) {
            Ok(rev.to_string())
        } else {
            self.head(rev)
        }
    }

    /// All ancestors of `id` (itself included) with their distance, breadth first, at most MAX_WALK.
    fn ancestors(&self, id: &str) -> Result<BTreeMap<String, usize>, String> {
        let mut seen = BTreeMap::new();
        let mut q = VecDeque::from([(id.to_string(), 0usize)]);
        while let Some((c, d)) = q.pop_front() {
            if seen.contains_key(&c) {
                continue;
            }
            if seen.len() >= MAX_WALK {
                return Err(format!("history deeper than {MAX_WALK} commits"));
            }
            let parents = self.commit(&c)?.parents;
            seen.insert(c, d);
            for p in parents {
                q.push_back((p, d + 1));
            }
        }
        Ok(seen)
    }

    /// The merge base of two commits: the common ancestor nearest to both (smallest summed distance, then id).
    pub fn merge_base(&self, a: &str, b: &str) -> Result<String, String> {
        let aa = self.ancestors(a)?;
        let bb = self.ancestors(b)?;
        aa.iter()
            .filter_map(|(c, da)| bb.get(c).map(|db| (da + db, c.clone())))
            .min()
            .map(|(_, c)| c)
            .ok_or_else(|| "the branches share no history".into())
    }

    /// Merges branch `src` into branch `dst` (three-way against their merge base).
    ///
    /// For each key: unchanged on one side takes the other side's version (including a delete); the same change on
    /// both sides is kept; different changes are conflicts, which refuse the merge with `Strategy::Fail` (nothing is
    /// written) or are resolved by `Ours` / `Theirs`. Two keys that each side alone may hold but no store can hold
    /// together (one document number in two topics, or one text under two numbers of a topic) are conflicts too
    /// ([`cannot_live_together`]): without this the merge would report success and `branch apply` refuse the result.
    ///
    /// A document that one side moved to another key is two changes, a delete and a new key. When the new key loses, the
    /// delete is not taken either ([`moved_and_lost`]): else the text would be under no key, although neither side gave
    /// it up.
    pub fn merge(&self, src: &str, dst: &str, strategy: Strategy, message: &str) -> Result<MergeReport, String> {
        if message.len() > MAX_MESSAGE || message.chars().any(|c| c.is_control() && c != '\n') {
            return Err(format!(
                "messages are at most {MAX_MESSAGE} bytes without control characters"
            ));
        }
        let _l = self.lock()?;
        let theirs_id = self.head(src)?;
        let ours_id = self.head(dst)?;
        let base_id = self.merge_base(&ours_id, &theirs_id)?;
        let report = |outcome: &str, head: &str, taken: Vec<String>, conflicts: Vec<String>| MergeReport {
            outcome: outcome.into(),
            base: base_id.clone(),
            head: head.into(),
            taken,
            conflicts,
        };
        if base_id == theirs_id {
            return Ok(report("up_to_date", &ours_id, vec![], vec![]));
        }
        let theirs = self.commit(&theirs_id)?.docs;
        if base_id == ours_id {
            let taken = diff_keys(&self.commit(&ours_id)?.docs, &theirs);
            self.set_ref(dst, Some(&ours_id), &theirs_id)?;
            return Ok(report("fast_forward", &theirs_id, taken, vec![]));
        }
        let base = self.commit(&base_id)?.docs;
        let ours = self.commit(&ours_id)?.docs;
        let keys: BTreeSet<&String> = base.keys().chain(ours.keys()).chain(theirs.keys()).collect();
        let (mut merged, mut conflicts) = (BTreeMap::new(), Vec::new());
        for k in keys {
            let (b, o, t) = (base.get(k), ours.get(k), theirs.get(k));
            let pick = if o == t || t == b {
                o
            } else if o == b {
                t
            } else {
                conflicts.push(k.clone());
                match strategy {
                    Strategy::Fail | Strategy::Ours => o,
                    Strategy::Theirs => t,
                }
            };
            if let Some(v) = pick {
                merged.insert(k.clone(), v.clone());
            }
        }
        let (winner, loser) = match strategy {
            Strategy::Theirs => (&theirs, &ours),
            Strategy::Fail | Strategy::Ours => (&ours, &theirs),
        };
        // Each key above is fine by itself; some pairs are not. The losing key goes back to the winner's version, which
        // may be another text, so the check is repeated. It ends: every round leaves fewer keys of the losing side.
        loop {
            let pairs = cannot_live_together(&merged, &ours, &theirs);
            for (from_ours, from_theirs) in &pairs {
                let losing = if strategy == Strategy::Theirs {
                    from_ours
                } else {
                    from_theirs
                };
                match winner.get(losing) {
                    Some(v) => merged.insert(losing.clone(), v.clone()),
                    None => merged.remove(losing),
                };
                conflicts.extend([from_ours.clone(), from_theirs.clone()]);
            }
            let lost = moved_and_lost(&merged, &base, winner, loser);
            if pairs.is_empty() && lost.is_empty() {
                break;
            }
            for (k, v) in lost {
                conflicts.push(k.clone());
                merged.insert(k, v);
            }
        }
        conflicts.sort();
        conflicts.dedup();
        if !conflicts.is_empty() && strategy == Strategy::Fail {
            // SECURITY/correctness: nothing is written when the merge is refused (fail closed), so nothing was taken.
            return Ok(report("conflicts", &ours_id, vec![], conflicts));
        }
        // What the merge changes on `dst`: every key whose version now comes from `src`, deletes included.
        let taken = diff_keys(&ours, &merged);
        let msg = if message.is_empty() {
            format!("merge {src} into {dst}")
        } else {
            message.to_string()
        };
        let id = self.write_commit(&Commit {
            format: COMMIT_FORMAT.into(),
            parents: vec![ours_id.clone(), theirs_id],
            docs: merged,
            message: msg,
            unix_ms: now_ms(),
        })?;
        self.set_ref(dst, Some(&ours_id), &id)?;
        Ok(report("merged", &id, taken, conflicts))
    }

    /// The first-parent history of `rev`, newest first, at most `limit` entries.
    pub fn log(&self, rev: &str, limit: usize) -> Result<Vec<LogEntry>, String> {
        let mut id = Some(self.resolve(rev)?);
        let mut out = Vec::new();
        while let Some(c) = id {
            if out.len() >= limit.min(MAX_WALK) {
                break;
            }
            let cm = self.commit(&c)?;
            id = cm.parents.first().cloned();
            out.push(LogEntry {
                id: c,
                parents: cm.parents,
                message: cm.message,
                unix_ms: cm.unix_ms,
                docs: cm.docs.len(),
            });
        }
        Ok(out)
    }

    /// Checks every commit file (hash, format, parents present) and every branch (points at a valid commit).
    pub fn verify(&self) -> Result<VerifyReport, String> {
        let mut ids = Vec::new();
        for e in fs::read_dir(self.dir.join("commits")).map_err(|e| e.to_string())? {
            let e = e.map_err(|e| e.to_string())?;
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with(".tmp-") {
                continue;
            }
            match n.strip_suffix(".json") {
                Some(id) if valid_id(id) => ids.push(id.to_string()),
                _ => return Err(format!("unexpected file in commits/: {n:?}")),
            }
        }
        let set: BTreeSet<&String> = ids.iter().collect();
        for id in &ids {
            for p in self.commit(id)?.parents {
                if !set.contains(&p) {
                    return Err(format!("commit {id} names a missing parent {p}"));
                }
            }
        }
        let branches = self.branches()?;
        for b in &branches {
            let h = self.head(b)?;
            if !set.contains(&h) {
                return Err(format!("branch {b} points at a missing commit {h}"));
            }
        }
        Ok(VerifyReport {
            commits: ids.len(),
            branches: branches.len(),
        })
    }
}

fn diff_docs(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> Diff {
    let mut d = Diff::default();
    for (k, v) in b {
        match a.get(k) {
            None => d.added.push(k.clone()),
            Some(o) if o != v => d.modified.push(k.clone()),
            _ => {}
        }
    }
    d.removed = a.keys().filter(|k| !b.contains_key(*k)).cloned().collect();
    d
}

/// Pairs of keys (one only `ours` holds like this, one only `theirs` holds like this) that no store can hold together:
/// the same document number in two topics, or the same text under two numbers of one topic (branch_apply.rs refuses
/// both). This is the normal case when both sides taught a new document, because `store teach` takes the next free
/// number on each. A pair that one side already holds by itself is not reported: the merge did not make it. Keys that
/// are not `<topic>#<id>`, such as an operator's `notes/ops`, have no number and never clash.
///
/// Returns: the pairs in key order, each as (key of `ours`, key of `theirs`).
fn cannot_live_together(
    merged: &BTreeMap<String, String>,
    ours: &BTreeMap<String, String>,
    theirs: &BTreeMap<String, String>,
) -> Vec<(String, String)> {
    use crate::branch_apply::parse_key;
    // The keys of `merged` whose version is that of `side` and not that of `other`.
    let only = |side: &BTreeMap<String, String>, other: &BTreeMap<String, String>| -> Vec<(String, String)> {
        merged
            .iter()
            .filter(|(k, v)| side.get(*k) == Some(*v) && other.get(*k) != Some(*v))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    let (mut by_id, mut by_text) = (BTreeMap::new(), BTreeMap::new());
    let mine = only(ours, theirs);
    for (k, text) in &mine {
        if let Ok((topic, id)) = parse_key(k) {
            by_id.insert(id, k);
            by_text.insert((topic, text), k);
        }
    }
    let mut pairs = BTreeSet::new();
    for (k, text) in &only(theirs, ours) {
        let Ok((topic, id)) = parse_key(k) else { continue };
        for o in by_id.get(&id).into_iter().chain(by_text.get(&(topic, text))) {
            pairs.insert(((*o).clone(), k.clone()));
        }
    }
    pairs.into_iter().collect()
}

/// Documents that the `loser` moved to another key and that `merged` holds under no key at all, because the new key went
/// to the `winner`: (key, text digest) as the winner holds them.
///
/// A text that the loser holds only where the merge `base` had it already was not moved, so a delete on each side of two
/// copies of one text stays what both asked for.
fn moved_and_lost(
    merged: &BTreeMap<String, String>,
    base: &BTreeMap<String, String>,
    winner: &BTreeMap<String, String>,
    loser: &BTreeMap<String, String>,
) -> Vec<(String, String)> {
    let kept: BTreeSet<&String> = merged.values().collect();
    let moved: BTreeSet<&String> = loser
        .iter()
        .filter(|(k, v)| base.get(*k) != Some(*v))
        .map(|(_, v)| v)
        .collect();
    winner
        .iter()
        .filter(|(k, v)| !merged.contains_key(*k) && !kept.contains(v) && moved.contains(v))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn diff_keys(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> Vec<String> {
    let d = diff_docs(a, b);
    let mut v: Vec<String> = d.added.into_iter().chain(d.modified).chain(d.removed).collect();
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-kb-{name}-{}-{}", std::process::id(), now_ms()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    fn puts(kv: &[(&str, &str)]) -> BTreeMap<String, String> {
        kv.iter().map(|(k, v)| (k.to_string(), digest(v.as_bytes()))).collect()
    }

    fn del(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|k| k.to_string()).collect()
    }

    #[test]
    fn branch_is_zero_copy_and_persists() {
        let d = tmp("persist");
        let r = Repo::init(&d).unwrap();
        let h1 = r
            .commit_changes("main", &puts(&[("a", "1"), ("b", "2")]), &del(&[]), "two")
            .unwrap();
        let files_before = fs::read_dir(d.join("commits")).unwrap().count();
        assert_eq!(r.create_branch("exp", "main").unwrap(), h1);
        // Zero copy: a branch adds a ref only, no commit or catalog.
        assert_eq!(fs::read_dir(d.join("commits")).unwrap().count(), files_before);
        drop(r);
        let r = Repo::open(&d).unwrap();
        assert_eq!(r.head("exp").unwrap(), h1);
        assert_eq!(r.branches().unwrap(), vec!["exp", "main"]);
        assert_eq!(
            r.verify().unwrap(),
            VerifyReport {
                commits: 2,
                branches: 2
            }
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn three_way_merge_takes_each_side_and_refuses_conflicts() {
        let d = tmp("merge");
        let r = Repo::init(&d).unwrap();
        r.commit_changes("main", &puts(&[("a", "1"), ("b", "2"), ("c", "3")]), &del(&[]), "base")
            .unwrap();
        r.create_branch("exp", "main").unwrap();
        // exp: changes a, deletes c, adds d.  main: changes b, adds e.
        r.commit_changes("exp", &puts(&[("a", "1x"), ("d", "4")]), &del(&["c"]), "exp")
            .unwrap();
        r.commit_changes("main", &puts(&[("b", "2y"), ("e", "5")]), &del(&[]), "main")
            .unwrap();
        let m = r.merge("exp", "main", Strategy::Fail, "").unwrap();
        assert_eq!(m.outcome, "merged");
        assert!(m.conflicts.is_empty());
        let got = r.commit(&r.head("main").unwrap()).unwrap();
        assert_eq!(got.docs, puts(&[("a", "1x"), ("b", "2y"), ("d", "4"), ("e", "5")]));
        assert_eq!(got.parents.len(), 2);
        // Merging again changes nothing.
        assert_eq!(
            r.merge("exp", "main", Strategy::Fail, "").unwrap().outcome,
            "up_to_date"
        );

        // Conflict: both change "a" differently -> refused, nothing written.
        r.commit_changes("exp", &puts(&[("a", "from-exp"), ("only-exp", "1")]), &del(&[]), "x")
            .unwrap();
        r.commit_changes("main", &puts(&[("a", "from-main")]), &del(&[]), "y")
            .unwrap();
        let before = r.head("main").unwrap();
        let m = r.merge("exp", "main", Strategy::Fail, "").unwrap();
        assert_eq!(
            (m.outcome.as_str(), m.conflicts.clone()),
            ("conflicts", vec!["a".to_string()])
        );
        // Nothing was written, so nothing was taken, also not the key that only exp changed (B15 of 2026-12-22).
        assert!(m.taken.is_empty(), "{:?}", m.taken);
        assert_eq!(r.head("main").unwrap(), before);
        // Theirs resolves it to exp's version.
        let m = r.merge("exp", "main", Strategy::Theirs, "take exp").unwrap();
        assert_eq!(m.outcome, "merged");
        assert_eq!(r.commit(&m.head).unwrap().docs["a"], digest(b"from-exp"));
        r.verify().unwrap();
        fs::remove_dir_all(&d).unwrap();
    }

    /// C9 of 2026-12-22: both sides taught a new document and `store teach` gave both the same number, or both taught the
    /// same text. The merge said "merged" and only `branch apply` refused the result.
    #[test]
    fn keys_no_store_can_hold_together_are_conflicts() {
        let d = tmp("clash");
        let r = Repo::init(&d).unwrap();
        r.commit_changes("main", &puts(&[("t/a#1", "one"), ("t/a#5", "five")]), &del(&[]), "base")
            .unwrap();
        for b in ["num", "text", "move", "swap"] {
            r.create_branch(b, "main").unwrap();
        }
        let docs = |id: &str| r.commit(id).unwrap().docs;

        // One number in two topics. Keys without a number never clash.
        r.commit_changes(
            "num",
            &puts(&[("t/b#2", "from src"), ("notes/ops", "a")]),
            &del(&[]),
            "",
        )
        .unwrap();
        r.commit_changes(
            "main",
            &puts(&[("t/c#2", "from dst"), ("notes/sec", "a")]),
            &del(&[]),
            "",
        )
        .unwrap();
        let before = r.head("main").unwrap();
        r.create_branch("ours", "main").unwrap();
        let m = r.merge("num", "main", Strategy::Fail, "").unwrap();
        assert_eq!(m.outcome, "conflicts");
        assert_eq!(m.conflicts, ["t/b#2", "t/c#2"]);
        assert!(m.taken.is_empty(), "{:?}", m.taken);
        assert_eq!(r.head("main").unwrap(), before, "nothing was written");
        let m = r.merge("num", "ours", Strategy::Ours, "").unwrap();
        assert_eq!(
            (m.outcome.as_str(), &m.taken[..]),
            ("merged", &["notes/ops".to_string()][..])
        );
        assert!(docs(&m.head).contains_key("t/c#2") && !docs(&m.head).contains_key("t/b#2"));
        let m = r.merge("num", "main", Strategy::Theirs, "").unwrap();
        assert_eq!(m.taken, ["notes/ops", "t/b#2", "t/c#2"], "the dropped key changed too");
        assert!(docs(&m.head).contains_key("t/b#2") && !docs(&m.head).contains_key("t/c#2"));

        // One text under two numbers of a topic.
        r.commit_changes("text", &puts(&[("t/a#7", "same words")]), &del(&[]), "")
            .unwrap();
        r.commit_changes("main", &puts(&[("t/a#8", "same words")]), &del(&[]), "")
            .unwrap();
        assert_eq!(
            r.merge("text", "main", Strategy::Fail, "").unwrap().conflicts,
            ["t/a#7", "t/a#8"]
        );
        // The same text in two topics is allowed in a store, so it is no conflict here.
        r.commit_changes("main", &puts(&[("t/z#8", "same words")]), &del(&["t/a#8"]), "")
            .unwrap();
        assert_eq!(r.merge("text", "main", Strategy::Fail, "").unwrap().outcome, "merged");

        // A document moved to another topic keeps its number: no clash, the old key is gone.
        r.commit_changes("move", &puts(&[("t/b#5", "five")]), &del(&["t/a#5"]), "")
            .unwrap();
        let m = r.merge("move", "main", Strategy::Fail, "").unwrap();
        assert_eq!(
            (m.outcome.as_str(), docs(&m.head).contains_key("t/a#5")),
            ("merged", false)
        );

        // A losing key that existed before goes back to the winner's text; it is not deleted.
        r.commit_changes("swap", &puts(&[("t/a#1", "new words")]), &del(&[]), "")
            .unwrap();
        r.commit_changes("main", &puts(&[("t/a#9", "new words")]), &del(&[]), "")
            .unwrap();
        let m = r.merge("swap", "main", Strategy::Ours, "").unwrap();
        assert_eq!(m.conflicts, ["t/a#1", "t/a#9"]);
        assert_eq!(docs(&m.head)["t/a#1"], digest(b"one"));
        r.verify().unwrap();
        fs::remove_dir_all(&d).unwrap();
    }

    /// A document that one side moved keeps a key when its new key loses the merge: else its text would be gone, although
    /// neither side deleted it. The same for both directions, and a plain delete stays a delete.
    #[test]
    fn a_moved_document_is_not_lost_when_its_new_key_loses() {
        for (mover, teacher, strategy) in [("side", "main", Strategy::Ours), ("main", "side", Strategy::Theirs)] {
            let d = tmp("moved");
            let r = Repo::init(&d).unwrap();
            r.commit_changes("main", &puts(&[("t/a#0", "zero"), ("t/a#1", "one")]), &del(&[]), "base")
                .unwrap();
            r.create_branch("side", "main").unwrap();
            r.commit_changes(mover, &puts(&[("t/z#4", "zero")]), &del(&["t/a#0", "t/a#1"]), "move")
                .unwrap();
            r.commit_changes(teacher, &puts(&[("t/a#4", "other")]), &del(&[]), "teach")
                .unwrap();
            let m = r.merge("side", "main", strategy, "").unwrap();
            assert_eq!(m.conflicts, ["t/a#0", "t/a#4", "t/z#4"]);
            let docs = r.commit(&m.head).unwrap().docs;
            assert_eq!(docs.keys().collect::<Vec<_>>(), ["t/a#0", "t/a#4"], "{mover}");
            assert_eq!(docs["t/a#0"], digest(b"zero"));
            fs::remove_dir_all(&d).unwrap();
        }
    }

    #[test]
    fn fast_forward_and_delete_versus_change_conflict() {
        let d = tmp("ff");
        let r = Repo::init(&d).unwrap();
        r.commit_changes("main", &puts(&[("k", "v")]), &del(&[]), "k").unwrap();
        r.create_branch("f", "main").unwrap();
        let h = r.commit_changes("f", &puts(&[("n", "1")]), &del(&[]), "n").unwrap();
        let m = r.merge("f", "main", Strategy::Fail, "").unwrap();
        assert_eq!((m.outcome.as_str(), m.head.as_str()), ("fast_forward", h.as_str()));
        // One side deletes k, the other changes it: a conflict, kept by Ours.
        r.commit_changes("f", &BTreeMap::new(), &del(&["k"]), "rm").unwrap();
        r.commit_changes("main", &puts(&[("k", "v2")]), &del(&[]), "ch")
            .unwrap();
        assert_eq!(r.merge("f", "main", Strategy::Fail, "").unwrap().conflicts, vec!["k"]);
        let m = r.merge("f", "main", Strategy::Ours, "").unwrap();
        assert_eq!(r.commit(&m.head).unwrap().docs["k"], digest(b"v2"));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn tampered_commits_and_hostile_names_are_refused() {
        let d = tmp("tamper");
        let r = Repo::init(&d).unwrap();
        let h = r.commit_changes("main", &puts(&[("a", "1")]), &del(&[]), "a").unwrap();
        for bad in ["", "../x", "a/b", ".hidden", "x\0", &"n".repeat(65)] {
            assert!(r.create_branch(bad, "main").is_err(), "{bad:?}");
        }
        assert!(r.commit("../../etc/passwd").is_err());
        assert!(r
            .commit_changes("main", &puts(&[("bad\nkey", "1")]), &del(&[]), "x")
            .is_err());
        assert!(r
            .commit_changes("main", &BTreeMap::new(), &del(&["missing"]), "x")
            .is_err());
        assert!(
            r.commit_changes("main", &BTreeMap::new(), &del(&[]), "x").is_err(),
            "empty change"
        );
        // Edit the commit file: reading it (and verify) now fails closed.
        let p = d.join("commits").join(format!("{h}.json"));
        let mut b = fs::read(&p).unwrap();
        let i = b.iter().position(|c| *c == b'"').unwrap();
        b.insert(i, b' ');
        fs::write(&p, &b).unwrap();
        assert!(r.commit(&h).unwrap_err().contains("does not match"));
        assert!(r.verify().is_err());
        assert!(r.commit_changes("main", &puts(&[("z", "1")]), &del(&[]), "z").is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn lock_blocks_a_second_writer_and_init_refuses_existing() {
        let d = tmp("lock");
        let r = Repo::init(&d).unwrap();
        assert!(Repo::init(&d).is_err());
        let l = r.lock().unwrap();
        assert!(r.create_branch("x", "main").unwrap_err().contains("lock"));
        drop(l);
        r.create_branch("x", "main").unwrap();
        assert!(r.delete_branch("main").is_err());
        r.delete_branch("x").unwrap();
        assert!(r.head("x").is_err());
        fs::remove_dir_all(&d).unwrap();
    }
}
