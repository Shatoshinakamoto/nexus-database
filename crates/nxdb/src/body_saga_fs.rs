// =============================================================================
// File: crates/nxdb/src/body_saga_fs.rs
// Purpose: NXDB-58.18 second half (EMB-18b of nexus-embodb carried into NXDB, plan section 2.16): the file-acting
//          saga journal, "undo for the real world". `body_saga.rs` RECORDS effector calls and emits rollback plans;
//          this journal PERFORMS file and settings actions itself, keeps what it needs, and undoes them exactly.
//          Every action is recorded with a reversibility class:
//            - `undoable`: the journal holds what it needs to restore the exact earlier state and runs the undo
//              itself (file write / create / move / delete-to-journal / mkdir, one JSON settings key);
//            - `compensable`: the action happened outside the journal (an app, a site) and has a compensating
//              action the executor must run; undo lists it as due;
//            - `irreversible`: send, pay, delete without trash, or a file too large to keep a copy of. Refused
//              without a matching approval only the person can grant (`approve`, CLI only).
//          Undo walks steps newest first and, before restoring a step, checks that the world still looks exactly
//          as the step left it (SHA-256 of the file or settings value); when it changed since, undo STOPS there
//          and reports a conflict instead of destroying that change. "Undo the last ten minutes" is `undo_since`.
//          Same operations, checks, limits, intents, statuses, error codes and reports as nexus-embodb
//          `saga_fs.rs`. What NXDB changes: steps are records of the body's hash-chained journal (verified with
//          the body, readable as of a past moment) instead of rows of a separate SQLite file; kept file copies are
//          `body_saga::keep` bytes (inline when <= 512 B, else a content-addressed, SHA-256-checked file in
//          `<body>/saga-files/`), written BEFORE the file they protect is changed; and the body folder itself is
//          outside every root (an agent can never act on the journal that judges it).
// Inputs:  relative paths, bytes, JSON values and intents from an agent (UNTRUSTED); approvals from the person.
// Outputs: files under the configured root; step records; undo reports.
// Store layout (records kinds):
//   - `saga_fs_step` key `{id:020}` -> [`StepRec`] (the step; `before` is a kept copy)
//   - `saga_fs_saga` key `{id:020}` -> [`SagaRec`] (label, start, step count)
//   - `saga_fs_sidx` key `{saga:020}/{id:020}` -> true (steps of a saga in order)
//   - `saga_fs_pend` key `{id:020}` -> {saga, sha} while a step waits for approval
//   - `saga_fs_done` key `{id:020}` -> at_ms while a step is `done` (undo candidates)
//   - `saga_fs_meta` keys `saga_ids`, `step_ids` (counters), `copies` (bytes kept by done / conflict steps)
// Security controls:
//   - Root confinement (CWE-22, CWE-59): relative paths only (`body_code::safe_rel`), canonical parent under the
//     canonical root, the target never a link; the body folder is refused even when it lies under the root.
//     Writes are temp file (`create_new`, 0600) + fsync + rename (CWE-377).
//   - Irreversible actions are gated by the journal, not the prompt: an approval step bound to the exact intent
//     (SHA-256 of the intent text) and saga, granted outside the model's tools, consumed once (NIST AC-3, OWASP
//     LLM06 excessive agency, CWE-862).
//   - Undo never overwrites a change it did not make (CWE-367): state precondition per step; stops at the first
//     conflict so later steps are not undone out of order.
//   - Caps (CWE-400, CWE-770): one kept copy <= 16 MiB, all kept copies <= 256 MiB, texts <= 2 KiB, 10,000 steps
//     per saga, settings files <= 4 MiB.
//   - Fail closed (CWE-703): a damaged step or kept copy is an error, never a default. Errors are short fixed codes
//     (CWE-209).
// Dependencies: serde, serde_json, ring (temp names from the system CSPRNG) — all pinned already; crate::body,
//          crate::body_records, crate::body_saga (kept bytes), crate::body_code (`safe_rel`, `norm_sep`),
//          crate::body_receipts (`printable`, `now_ms`), crate::body_atlas (`sha256_hex`).
// =============================================================================

use std::io::Write;
use std::path::{Path, PathBuf};

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::body::Body;
use crate::body_atlas::sha256_hex;
use crate::body_code::{norm_sep, safe_rel};
use crate::body_receipts::{now_ms, printable};
use crate::body_records::{get_as, to_value, RecSet, RecordsView};
use crate::body_saga::{keep, kept_bytes, Kept};

/// Largest file copy kept for one step; a bigger delete / overwrite is irreversible and needs approval.
pub const MAX_COPY: usize = 16 * 1024 * 1024;
/// Largest total of kept copies in one body.
pub const MAX_TOTAL_COPIES: i64 = 256 * 1024 * 1024;
/// Largest intent / compensation / label text.
pub const MAX_TEXT: usize = 2048;
/// Most steps in one saga.
pub const MAX_STEPS: i64 = 10_000;
/// Largest settings file handled by `set_json`.
pub const MAX_SETTINGS: usize = 4 * 1024 * 1024;

/// Step records (the kind `body_saga::SAGA_FILE_KINDS` reserves, so `files_gc` keeps their copies).
pub const KIND_STEP: &str = "saga_fs_step";
/// Saga records.
pub const KIND_SAGA: &str = "saga_fs_saga";
/// Steps of a saga, in order.
pub const KIND_SIDX: &str = "saga_fs_sidx";
/// Steps waiting for the person's approval.
pub const KIND_PEND: &str = "saga_fs_pend";
/// Steps in status `done`.
pub const KIND_DONE: &str = "saga_fs_done";
/// Counters.
pub const KIND_META: &str = "saga_fs_meta";

/// Reversibility of one step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// The journal restores the exact earlier state itself.
    Undoable,
    /// The executor must run a recorded compensating action.
    Compensable,
    /// Cannot be taken back; needs the person's approval first.
    Irreversible,
}

impl Class {
    fn as_str(self) -> &'static str {
        match self {
            Class::Undoable => "undoable",
            Class::Compensable => "compensable",
            Class::Irreversible => "irreversible",
        }
    }

    /// Parses `undoable` / `compensable` / `irreversible`.
    ///
    /// # Errors
    /// `bad_class`.
    pub fn parse(s: &str) -> Result<Class, String> {
        match s {
            "undoable" => Ok(Class::Undoable),
            "compensable" => Ok(Class::Compensable),
            "irreversible" => Ok(Class::Irreversible),
            _ => Err("bad_class".into()),
        }
    }
}

/// One journal step as shown to a model or the person (no kept copies). Same fields as embodb.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StepInfo {
    pub id: i64,
    pub saga: i64,
    pub at_ms: i64,
    pub op: String,
    pub class: String,
    pub intent: String,
    pub compensation: Option<String>,
    pub status: String,
}

/// What an undo did. Same fields as embodb.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct UndoReport {
    /// Steps restored exactly by the journal.
    pub restored: Vec<i64>,
    /// Compensating actions the executor must now run: (step, compensation).
    pub compensations_due: Vec<(i64, String)>,
    /// Steps that cannot be taken back: (step, intent).
    pub irreversible: Vec<(i64, String)>,
    /// The step where undo stopped because the world changed since (that change is kept).
    pub stopped_at: Option<i64>,
}

/// A stored step (embodb's `steps` row).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepRec {
    pub id: i64,
    pub saga: i64,
    pub at_ms: i64,
    pub op: String,
    pub class: String,
    pub intent: String,
    pub intent_sha: String,
    pub path: Option<String>,
    pub path2: Option<String>,
    /// Earlier bytes / canonical JSON value; `None` with `before_present == false` means "did not exist".
    pub before: Option<Kept>,
    pub before_present: bool,
    /// State the step left (file SHA-256 or JSON value SHA-256).
    pub after_sha: Option<String>,
    pub compensation: Option<String>,
    pub status: String,
}

/// A stored saga.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SagaRec {
    pub label: String,
    pub started_ms: i64,
    /// Steps recorded in it (approval requests included, as embodb's COUNT(*)).
    pub steps: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendRec {
    saga: i64,
    sha: String,
}

/// The file-acting saga journal over a body, acting on files under one root.
#[derive(Debug, Clone)]
pub struct FileSaga {
    root: PathBuf,
    body_dir: PathBuf,
    clock: Option<i64>,
}

/// Canonical JSON text (sorted keys, no spaces) so equal values hash equally (embodb `canon`, byte for byte).
fn canon(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let inner: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", Value::String((*k).clone()), canon(&m[*k])))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canon).collect::<Vec<_>>().join(",")),
        _ => v.to_string(),
    }
}

/// True for a settings key: 1..=8 dot-separated segments of `[A-Za-z0-9_-]`, each 1..=64 bytes.
fn valid_key(k: &str) -> bool {
    let segs: Vec<&str> = k.split('.').collect();
    !k.is_empty()
        && segs.len() <= 8
        && segs.iter().all(|s| {
            !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

fn id_key(id: i64) -> String {
    format!("{id:020}")
}

fn meta(r: &dyn RecordsView, k: &str) -> Result<i64, String> {
    Ok(get_as::<i64>(r, KIND_META, k)?.unwrap_or(0))
}

fn load_step(r: &dyn RecordsView, id: i64) -> Result<Option<StepRec>, String> {
    get_as::<StepRec>(r, KIND_STEP, &id_key(id))
}

/// Bytes a step counts toward [`MAX_TOTAL_COPIES`] (embodb: `LENGTH(before)` of `done` / `conflict` rows).
fn counted(s: &StepRec) -> i64 {
    match (&s.before, s.status.as_str()) {
        (Some(k), "done" | "conflict") => i64::try_from(k.len).unwrap_or(i64::MAX),
        _ => 0,
    }
}

/// The sets that store `new` in place of `old` (None: a new step), keeping every index and the copy total right.
fn put_step(r: &dyn RecordsView, old: Option<&StepRec>, new: &StepRec) -> Result<Vec<RecSet>, String> {
    let k = id_key(new.id);
    let mut sets = vec![RecSet::put(KIND_STEP, &k, to_value(new)?)];
    let was = old.map(|o| o.status.as_str());
    if was != Some(new.status.as_str()) {
        if was == Some("pending_approval") {
            sets.push(RecSet::del(KIND_PEND, &k));
        }
        if new.status == "pending_approval" {
            let p = PendRec {
                saga: new.saga,
                sha: new.intent_sha.clone(),
            };
            sets.push(RecSet::put(KIND_PEND, &k, to_value(&p)?));
        }
        if was == Some("done") {
            sets.push(RecSet::del(KIND_DONE, &k));
        }
    }
    if new.status == "done" {
        // at_ms may change when an approved step is filled, so the index value is always rewritten.
        sets.push(RecSet::put(KIND_DONE, &k, serde_json::json!(new.at_ms)));
    }
    let delta = counted(new) - old.map_or(0, counted);
    if delta != 0 {
        let total = meta(r, "copies")?.saturating_add(delta).max(0);
        sets.push(RecSet::put(KIND_META, "copies", serde_json::json!(total)));
    }
    Ok(sets)
}

/// Turns every approval that was given and not yet used back into a request (NXDB-87: in a fork, `Body::fork_at`).
/// Returns how many.
///
/// # Errors
/// `store` (a damaged step), body write errors.
///
/// # Security
/// One approval of the person stands for one action. The body the fork was taken from still holds it, so the copy must
/// ask again (OWASP LLM06, CWE-862).
pub(crate) fn withdraw_approvals(body: &mut Body) -> Result<usize, String> {
    let given: Vec<StepRec> = body
        .stores()?
        .scan(KIND_STEP, "", usize::MAX)
        .into_iter()
        .map(|(_, v)| serde_json::from_value::<StepRec>(v).map_err(|_| "store".to_string()))
        .filter(|s| s.as_ref().map_or(true, |s| s.status == "approved"))
        .collect::<Result<_, _>>()?;
    for old in &given {
        let mut new = old.clone();
        new.status = "pending_approval".into();
        body.stores_change(|r| Ok(((), put_step(r, Some(old), &new)?)))?;
    }
    Ok(given.len())
}

impl FileSaga {
    /// A journal acting on files under `root` for `body`.
    ///
    /// # Errors
    /// `bad_root` (missing, not a folder), `io`.
    pub fn open(body: &Body, root: impl AsRef<Path>) -> Result<FileSaga, String> {
        let root = std::fs::canonicalize(root.as_ref()).map_err(|_| "bad_root".to_string())?;
        if !root.is_dir() {
            return Err("bad_root".into());
        }
        let body_dir = std::fs::canonicalize(body.dir()).map_err(|_| "io".to_string())?;
        Ok(FileSaga {
            root,
            body_dir,
            clock: None,
        })
    }

    /// Uses `ms` as "now" for every later call (`None`: the system clock again).
    pub fn set_clock(&mut self, ms: Option<i64>) {
        self.clock = ms;
    }

    fn now(&self) -> i64 {
        self.clock.unwrap_or_else(now_ms)
    }

    /// Starts a saga (one task's actions). `label`: 1..=2 KiB printable.
    ///
    /// # Errors
    /// `bad_text`, journal errors.
    pub fn begin(&self, body: &mut Body, label: &str) -> Result<i64, String> {
        if !printable(label, MAX_TEXT) {
            return Err("bad_text".into());
        }
        let started_ms = self.now();
        body.stores_change(|r| {
            let id = meta(r, "saga_ids")?.checked_add(1).ok_or("store")?;
            let s = SagaRec {
                label: label.to_string(),
                started_ms,
                steps: 0,
            };
            Ok((
                id,
                vec![
                    RecSet::put(KIND_SAGA, &id_key(id), to_value(&s)?),
                    RecSet::put(KIND_META, "saga_ids", serde_json::json!(id)),
                ],
            ))
        })
    }

    // ----- path handling ---------------------------------------------------------------------------------------

    /// Resolves a relative path for an action. The parent must exist under the root; the target itself must not
    /// be a link. Returns the full path and the metadata of what is there.
    ///
    /// # Security
    /// CWE-22 (relative only + canonical parent under root), CWE-59 (links refused); the body folder is refused
    /// even under the root (the agent never edits its own journal).
    fn target(&self, rel: &str) -> Result<(PathBuf, Option<std::fs::Metadata>), String> {
        let rel = safe_rel(rel)?;
        let full = self.root.join(&rel);
        let parent = full.parent().ok_or("bad_path")?;
        let cp = std::fs::canonicalize(parent).map_err(|_| "no_parent".to_string())?;
        if !cp.starts_with(&self.root) {
            return Err("bad_path".into());
        }
        let full = cp.join(full.file_name().ok_or("bad_path")?);
        // SECURITY: the body folder (journal, checkpoints, saga files) is never a target (CWE-22, NIST SI-7).
        if full.starts_with(&self.body_dir) || self.body_dir.starts_with(&full) {
            return Err("bad_path".into());
        }
        match std::fs::symlink_metadata(&full) {
            Ok(m) if m.file_type().is_symlink() => Err("bad_path".into()),
            Ok(m) => Ok((full, Some(m))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((full, None)),
            Err(_) => Err("io".into()),
        }
    }

    fn read_file(path: &Path, m: &std::fs::Metadata) -> Result<Option<Vec<u8>>, String> {
        if !m.file_type().is_file() {
            return Err("not_a_file".into());
        }
        if m.len() > MAX_COPY as u64 {
            return Ok(None); // too large to keep a copy: the caller treats the action as irreversible
        }
        std::fs::read(path).map(Some).map_err(|_| "io".into())
    }

    /// Atomic write (temp in the same folder, fsync, rename). New files are 0600 on Unix; an existing file keeps
    /// its permissions.
    fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
        let dir = path.parent().ok_or("bad_path")?;
        let perms = std::fs::metadata(path).ok().map(|m| m.permissions());
        let mut rnd = [0u8; 12];
        // SECURITY: unpredictable temp name from the system CSPRNG (CWE-377).
        SystemRandom::new().fill(&mut rnd).map_err(|_| "entropy".to_string())?;
        let tmp = dir.join(format!(
            ".nxdb-saga-{}.tmp",
            rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        let res = (|| -> std::io::Result<()> {
            let mut o = std::fs::OpenOptions::new();
            // SECURITY: create_new refuses an existing file or link at the temp name (CWE-59, CWE-377).
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(&tmp)?;
            f.write_all(bytes)?;
            if let Some(p) = perms {
                f.set_permissions(p)?;
            }
            f.sync_all()?;
            std::fs::rename(&tmp, path)
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err("io".into());
        }
        Ok(())
    }

    // ----- approvals -------------------------------------------------------------------------------------------

    fn step_count(&self, body: &Body, saga: i64) -> Result<i64, String> {
        match get_as::<SagaRec>(body.stores()?, KIND_SAGA, &id_key(saga))? {
            Some(s) => Ok(s.steps),
            None => Err("unknown_saga".into()),
        }
    }

    /// Inserts a new step (a fresh id, the saga's count + 1) built by `mk` from its id.
    fn insert(&self, body: &mut Body, saga: i64, mk: impl FnOnce(i64) -> StepRec) -> Result<i64, String> {
        body.stores_change(|r| {
            let mut s = get_as::<SagaRec>(r, KIND_SAGA, &id_key(saga))?.ok_or("unknown_saga")?;
            let id = meta(r, "step_ids")?.checked_add(1).ok_or("store")?;
            let rec = mk(id);
            let mut sets = put_step(r, None, &rec)?;
            s.steps += 1;
            sets.push(RecSet::put(KIND_SAGA, &id_key(saga), to_value(&s)?));
            sets.push(RecSet::put(
                KIND_SIDX,
                &format!("{saga:020}/{id:020}"),
                serde_json::json!(true),
            ));
            sets.push(RecSet::put(KIND_META, "step_ids", serde_json::json!(id)));
            Ok((id, sets))
        })
    }

    /// Asks for approval of an irreversible intent: stores a `pending_approval` step.
    fn request(&self, body: &mut Body, saga: i64, op: &str, intent: &str) -> Result<i64, String> {
        let at_ms = self.now();
        self.insert(body, saga, |id| StepRec {
            id,
            saga,
            at_ms,
            op: op.to_string(),
            class: "irreversible".into(),
            intent: intent.to_string(),
            intent_sha: sha256_hex(intent.as_bytes()),
            path: None,
            path2: None,
            before: None,
            before_present: false,
            after_sha: None,
            compensation: None,
            status: "pending_approval".into(),
        })
    }

    /// Moves step `id` from status `from` to `to`; `false` when it is not in `from`.
    fn transition(&self, body: &mut Body, id: i64, from: &[&str], to: &str) -> Result<bool, String> {
        body.stores_change(|r| {
            let Some(old) = load_step(r, id)? else {
                return Ok((false, vec![]));
            };
            if !from.contains(&old.status.as_str()) {
                return Ok((false, vec![]));
            }
            let mut new = old.clone();
            new.status = to.to_string();
            Ok((true, put_step(r, Some(&old), &new)?))
        })
    }

    /// The person approves a pending irreversible step. Only for the person's own CLI, never a model tool.
    ///
    /// # Errors
    /// `unknown_step`, `not_pending`.
    pub fn approve(&self, body: &mut Body, step: i64) -> Result<StepInfo, String> {
        if !self.transition(body, step, &["pending_approval"], "approved")? {
            self.step(body, step)?;
            return Err("not_pending".into());
        }
        self.step(body, step)
    }

    /// Checks an approval for an irreversible action: same saga, same exact intent, approved, not used. Returns
    /// the step id to fill in. Without one, records a request (once per open intent) and fails `needs_approval`.
    fn gate(&self, body: &mut Body, saga: i64, op: &str, intent: &str, approval: Option<i64>) -> Result<i64, String> {
        let sha = sha256_hex(intent.as_bytes());
        let Some(id) = approval else {
            // Re-use an open request for the same intent so asking twice does not pile up steps.
            let open = body
                .stores()?
                .scan(KIND_PEND, "", usize::MAX)
                .into_iter()
                .any(|(_, v)| serde_json::from_value::<PendRec>(v).is_ok_and(|p| p.saga == saga && p.sha == sha));
            if !open {
                self.step_count(body, saga)?;
                self.request(body, saga, op, intent)?;
            }
            return Err("needs_approval".into());
        };
        match load_step(body.stores()?, id)? {
            // SECURITY: the approval is bound to this saga and the exact intent text, and used once (CWE-862).
            Some(s) if s.saga == saga && s.intent_sha == sha && s.status == "approved" => Ok(id),
            _ => Err("approval_mismatch".into()),
        }
    }

    /// Pending approvals, oldest first (for the person's CLI / desktop list).
    ///
    /// # Errors
    /// `store` (a damaged step).
    pub fn pending(&self, body: &Body) -> Result<Vec<StepInfo>, String> {
        let r = body.stores()?;
        let mut out = Vec::new();
        for (k, _) in r.scan(KIND_PEND, "", usize::MAX) {
            let id: i64 = k.parse().map_err(|_| "store")?;
            out.push(info(&load_step(r, id)?.ok_or("store")?));
        }
        Ok(out)
    }

    // ----- recording -------------------------------------------------------------------------------------------

    /// Records a performed step: fills an approved request (`fill`) or inserts a new `done` step.
    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        body: &mut Body,
        saga: i64,
        fill: Option<i64>,
        op: &str,
        class: Class,
        intent: &str,
        path: Option<&str>,
        path2: Option<&str>,
        before: Option<Kept>,
        after_sha: Option<&str>,
        compensation: Option<&str>,
    ) -> Result<i64, String> {
        let at_ms = self.now();
        let before_present = before.is_some();
        if let Some(id) = fill {
            // Consume the approval: the request becomes the step itself (embodb UPDATE ... WHERE status='approved').
            body.stores_change(|r| {
                let Some(old) = load_step(r, id)? else {
                    return Ok(((), vec![]));
                };
                if old.status != "approved" {
                    return Ok(((), vec![]));
                }
                let mut new = old.clone();
                new.at_ms = at_ms;
                new.path = path.map(str::to_string);
                new.path2 = path2.map(str::to_string);
                new.before = before;
                new.before_present = before_present;
                new.after_sha = after_sha.map(str::to_string);
                new.compensation = compensation.map(str::to_string);
                new.status = "done".into();
                Ok(((), put_step(r, Some(&old), &new)?))
            })?;
            return Ok(id);
        }
        self.insert(body, saga, |id| StepRec {
            id,
            saga,
            at_ms,
            op: op.to_string(),
            class: class.as_str().to_string(),
            intent: intent.to_string(),
            intent_sha: sha256_hex(intent.as_bytes()),
            path: path.map(str::to_string),
            path2: path2.map(str::to_string),
            before,
            before_present,
            after_sha: after_sha.map(str::to_string),
            compensation: compensation.map(str::to_string),
            status: "done".into(),
        })
    }

    fn precheck(&self, body: &Body, saga: i64, extra_copy: usize) -> Result<(), String> {
        if self.step_count(body, saga)? >= MAX_STEPS {
            return Err("too_many_steps".into());
        }
        if meta(body.stores()?, "copies")?.saturating_add(extra_copy as i64) > MAX_TOTAL_COPIES {
            return Err("journal_full".into());
        }
        Ok(())
    }

    /// Writes (creates or replaces) a file. Undoable when the earlier content fits a copy (or there was none);
    /// otherwise irreversible and gated by `approval`.
    ///
    /// # Errors
    /// `bad_path`, `no_parent`, `not_a_file`, `too_large`, `needs_approval`, `approval_mismatch`, `journal_full`,
    /// `too_many_steps`, `unknown_saga`, `io`, saga file and journal errors.
    pub fn write(
        &self,
        body: &mut Body,
        saga: i64,
        rel: &str,
        bytes: &[u8],
        approval: Option<i64>,
    ) -> Result<StepInfo, String> {
        if bytes.len() > MAX_COPY {
            return Err("too_large".into());
        }
        let (full, m) = self.target(rel)?;
        let before = match &m {
            Some(m) => Some(Self::read_file(&full, m)?),
            None => None,
        };
        let rel = norm_sep(rel);
        let after = sha256_hex(bytes);
        let intent = format!("write {rel} sha256={after}");
        let (class, fill) = match &before {
            Some(None) => (
                Class::Irreversible,
                Some(self.gate(body, saga, "write", &intent, approval)?),
            ),
            _ => (Class::Undoable, None),
        };
        let copy = before.as_ref().and_then(|b| b.as_deref());
        self.precheck(body, saga, copy.map_or(0, <[u8]>::len))?;
        // The earlier bytes are kept (and synced) BEFORE the file is replaced.
        let kept = copy.map(|c| keep(body, c)).transpose()?;
        Self::atomic_write(&full, bytes)?;
        let id = self.record(
            body,
            saga,
            fill,
            "write",
            class,
            &intent,
            Some(&rel),
            None,
            kept,
            Some(&after),
            None,
        )?;
        self.step(body, id)
    }

    /// Creates a folder (parent must exist). Undo removes it when it is empty again.
    ///
    /// # Errors
    /// `exists`, path errors, `io`, journal errors.
    pub fn mkdir(&self, body: &mut Body, saga: i64, rel: &str) -> Result<StepInfo, String> {
        let (full, m) = self.target(rel)?;
        if m.is_some() {
            return Err("exists".into());
        }
        self.precheck(body, saga, 0)?;
        std::fs::create_dir(&full).map_err(|_| "io".to_string())?;
        let rel = norm_sep(rel);
        let intent = format!("mkdir {rel}");
        let id = self.record(
            body,
            saga,
            None,
            "mkdir",
            Class::Undoable,
            &intent,
            Some(&rel),
            None,
            None,
            None,
            None,
        )?;
        self.step(body, id)
    }

    /// Moves or renames a file or folder. Refuses to replace anything at `to` (that would lose data silently).
    ///
    /// # Errors
    /// `unknown_file`, `exists`, path errors, `io`, journal errors.
    pub fn move_path(&self, body: &mut Body, saga: i64, from: &str, to: &str) -> Result<StepInfo, String> {
        let (f, fm) = self.target(from)?;
        let (t, tm) = self.target(to)?;
        let fm = fm.ok_or("unknown_file")?;
        if tm.is_some() {
            return Err("exists".into());
        }
        if fm.is_dir() && t.starts_with(&f) {
            return Err("bad_path".into());
        }
        self.precheck(body, saga, 0)?;
        // Fingerprint what moved so undo can tell if it changed at its new place.
        let after = if fm.is_file() {
            Some(sha256_hex(&std::fs::read(&f).map_err(|_| "io".to_string())?))
        } else {
            None
        };
        std::fs::rename(&f, &t).map_err(|_| "io".to_string())?;
        let (from, to) = (norm_sep(from), norm_sep(to));
        let intent = format!("move {from} -> {to}");
        let id = self.record(
            body,
            saga,
            None,
            "move",
            Class::Undoable,
            &intent,
            Some(&from),
            Some(&to),
            None,
            after.as_deref(),
            None,
        )?;
        self.step(body, id)
    }

    /// Deletes a file into the journal (undoable). A file over the copy cap would be gone for good:
    /// irreversible, gated by `approval`.
    ///
    /// # Errors
    /// `unknown_file`, `not_a_file`, `needs_approval`, `approval_mismatch`, `journal_full`, path errors, `io`.
    pub fn delete(&self, body: &mut Body, saga: i64, rel: &str, approval: Option<i64>) -> Result<StepInfo, String> {
        let (full, m) = self.target(rel)?;
        let m = m.ok_or("unknown_file")?;
        let copy = Self::read_file(&full, &m)?;
        let rel = norm_sep(rel);
        let intent = format!("delete {rel}");
        let (class, fill) = match &copy {
            Some(_) => (Class::Undoable, None),
            None => (
                Class::Irreversible,
                Some(self.gate(body, saga, "delete", &intent, approval)?),
            ),
        };
        self.precheck(body, saga, copy.as_ref().map_or(0, Vec::len))?;
        let kept = copy.as_deref().map(|c| keep(body, c)).transpose()?;
        std::fs::remove_file(&full).map_err(|_| "io".to_string())?;
        let id = self.record(
            body,
            saga,
            fill,
            "delete",
            class,
            &intent,
            Some(&rel),
            None,
            kept,
            None,
            None,
        )?;
        self.step(body, id)
    }

    /// Sets one key of a JSON settings file (object at the top; dotted keys walk nested objects, creating them).
    /// The journal keeps only that key's earlier value, so undo restores it without touching other keys changed
    /// meanwhile.
    ///
    /// # Errors
    /// `bad_key`, `not_a_file`, `bad_json`, `too_large`, path errors, `io`, journal errors.
    pub fn set_json(
        &self,
        body: &mut Body,
        saga: i64,
        rel: &str,
        key: &str,
        value: &Value,
    ) -> Result<StepInfo, String> {
        if !valid_key(key) {
            return Err("bad_key".into());
        }
        let (full, m) = self.target(rel)?;
        let mut doc: Value = match &m {
            Some(m) => {
                if !m.is_file() || m.len() > MAX_SETTINGS as u64 {
                    return Err("not_a_file".into());
                }
                serde_json::from_slice(&std::fs::read(&full).map_err(|_| "io".to_string())?)
                    .map_err(|_| "bad_json".to_string())?
            }
            None => Value::Object(serde_json::Map::default()),
        };
        if canon(value).len() > MAX_SETTINGS / 4 {
            return Err("too_large".into());
        }
        // When an intermediate object is missing, the step sets the first missing segment to a nested object
        // instead, so undo removes exactly what was created (no empty objects left behind).
        let segs: Vec<&str> = key.split('.').collect();
        let mut depth = 0;
        {
            let mut look = &doc;
            while depth + 1 < segs.len() {
                match look.get(segs[depth]) {
                    Some(v) if v.is_object() => {
                        look = v;
                        depth += 1;
                    }
                    Some(_) => return Err("bad_json".into()),
                    None => break,
                }
            }
        }
        let mut eff_value = value.clone();
        for s in segs[depth + 1..].iter().rev() {
            let mut m = serde_json::Map::new();
            m.insert((*s).to_string(), eff_value);
            eff_value = Value::Object(m);
        }
        let mut cur = &mut doc;
        for s in &segs[..depth] {
            cur = cur.get_mut(*s).ok_or("bad_json")?;
        }
        let eff_key = segs[..=depth].join(".");
        let obj = cur.as_object_mut().ok_or("bad_json")?;
        let last = segs[depth];
        let before = obj.get(last).map(canon);
        let vtext = canon(&eff_value);
        obj.insert(last.to_string(), eff_value);
        let out = serde_json::to_vec_pretty(&doc).map_err(|_| "bad_json".to_string())?;
        if out.len() > MAX_SETTINGS {
            return Err("too_large".into());
        }
        self.precheck(body, saga, before.as_ref().map_or(0, String::len))?;
        let kept = before.as_deref().map(|b| keep(body, b.as_bytes())).transpose()?;
        Self::atomic_write(&full, &out)?;
        let rel = norm_sep(rel);
        let intent = if vtext.len() > 256 {
            format!("set {rel} {eff_key} sha256={}", sha256_hex(vtext.as_bytes()))
        } else {
            format!("set {rel} {eff_key}={vtext}")
        };
        let after = sha256_hex(vtext.as_bytes());
        let id = self.record(
            body,
            saga,
            None,
            "set_json",
            Class::Undoable,
            &intent,
            Some(&rel),
            Some(&eff_key),
            kept,
            Some(&after),
            None,
        )?;
        self.step(body, id)
    }

    /// Records an action done OUTSIDE the journal by an executor (click Send, create a draft, pay).
    /// `compensable` needs a compensation text; `irreversible` needs an approval of this exact intent;
    /// `undoable` is refused (the journal cannot undo what it did not do).
    ///
    /// # Errors
    /// `bad_text`, `bad_class`, `needs_compensation`, `needs_approval`, `approval_mismatch`, journal errors.
    pub fn external(
        &self,
        body: &mut Body,
        saga: i64,
        class: Class,
        intent: &str,
        compensation: Option<&str>,
        approval: Option<i64>,
    ) -> Result<StepInfo, String> {
        if !printable(intent, MAX_TEXT) {
            return Err("bad_text".into());
        }
        let intent = format!("external {intent}");
        let fill = match class {
            Class::Undoable => return Err("bad_class".into()),
            Class::Compensable => {
                if !compensation.is_some_and(|c| printable(c, MAX_TEXT)) {
                    return Err("needs_compensation".into());
                }
                None
            }
            Class::Irreversible => Some(self.gate(body, saga, "external", &intent, approval)?),
        };
        self.precheck(body, saga, 0)?;
        let id = self.record(
            body,
            saga,
            fill,
            "external",
            class,
            &intent,
            None,
            None,
            None,
            None,
            compensation,
        )?;
        self.step(body, id)
    }

    /// The executor ran a due compensation.
    ///
    /// # Errors
    /// `not_due`.
    pub fn compensated(&self, body: &mut Body, step: i64) -> Result<StepInfo, String> {
        if !self.transition(body, step, &["compensation_due"], "compensated")? {
            return Err("not_due".into());
        }
        self.step(body, step)
    }

    // ----- reading ---------------------------------------------------------------------------------------------

    /// One step.
    ///
    /// # Errors
    /// `unknown_step`, `store`.
    pub fn step(&self, body: &Body, id: i64) -> Result<StepInfo, String> {
        Ok(info(&load_step(body.stores()?, id)?.ok_or("unknown_step")?))
    }

    /// Steps of a saga, oldest first (at most 10,000).
    ///
    /// # Errors
    /// `store`.
    pub fn steps(&self, body: &Body, saga: i64) -> Result<Vec<StepInfo>, String> {
        Ok(saga_steps(body.stores()?, saga, 10_000)?.iter().map(info).collect())
    }

    // ----- undo ------------------------------------------------------------------------------------------------

    /// Undoes one saga, newest step first.
    ///
    /// # Errors
    /// `unknown_saga`, path, `io`, saga file and journal errors.
    pub fn undo(&self, body: &mut Body, saga: i64) -> Result<UndoReport, String> {
        self.step_count(body, saga)?;
        let mut ids: Vec<i64> = saga_steps(body.stores()?, saga, usize::MAX)?
            .into_iter()
            .filter(|s| s.status == "done")
            .map(|s| s.id)
            .collect();
        ids.reverse();
        self.undo_ids(body, &ids)
    }

    /// Undoes every step taken at or after `since_ms`, across sagas, newest first ("undo the last ten minutes").
    ///
    /// # Errors
    /// As [`FileSaga::undo`].
    pub fn undo_since(&self, body: &mut Body, since_ms: i64) -> Result<UndoReport, String> {
        let mut ids = Vec::new();
        for (k, v) in body.stores()?.scan(KIND_DONE, "", usize::MAX) {
            if v.as_i64().ok_or("store")? >= since_ms {
                ids.push(k.parse::<i64>().map_err(|_| "store")?);
            }
        }
        ids.reverse();
        self.undo_ids(body, &ids)
    }

    fn undo_ids(&self, body: &mut Body, ids: &[i64]) -> Result<UndoReport, String> {
        let mut rep = UndoReport::default();
        for &id in ids {
            let s = load_step(body.stores()?, id)?.ok_or("store")?;
            match s.class.as_str() {
                "compensable" => {
                    self.transition(body, id, &["done"], "compensation_due")?;
                    rep.compensations_due
                        .push((id, s.compensation.clone().unwrap_or_default()));
                    continue;
                }
                "irreversible" if s.op == "external" || s.op == "delete" => {
                    rep.irreversible.push((id, s.intent.clone()));
                    continue;
                }
                _ => {}
            }
            let before = match &s.before {
                Some(k) => Some(kept_bytes(body, k)?),
                None => None,
            };
            let (path, path2, after) = (s.path.as_deref(), s.path2.as_deref(), s.after_sha.as_deref());
            let ok = match s.op.as_str() {
                "write" => self.undo_write(path, before.as_deref(), s.before_present, after, &s.class)?,
                "mkdir" => self.undo_mkdir(path)?,
                "move" => self.undo_move(path, path2, after)?,
                "delete" => self.undo_delete(path, before.as_deref())?,
                "set_json" => self.undo_set(path, path2, before.as_deref(), s.before_present, after)?,
                _ => false,
            };
            if ok {
                self.transition(body, id, &["done"], "undone")?;
                rep.restored.push(id);
            } else if s.class == "irreversible" {
                // An irreversible overwrite: the file can't be restored; listed, and undo goes on.
                rep.irreversible.push((id, s.intent.clone()));
            } else {
                // SECURITY: the world changed since this step; keep that change and stop (CWE-367).
                self.transition(body, id, &["done"], "conflict")?;
                rep.stopped_at = Some(id);
                break;
            }
        }
        Ok(rep)
    }

    fn current_sha(&self, rel: &str) -> Result<Option<String>, String> {
        let (full, m) = self.target(rel)?;
        match m {
            Some(m) if m.is_file() => Ok(Some(sha256_hex(&std::fs::read(&full).map_err(|_| "io".to_string())?))),
            Some(_) => Ok(Some(String::new())),
            None => Ok(None),
        }
    }

    fn undo_write(
        &self,
        rel: Option<&str>,
        before: Option<&[u8]>,
        present: bool,
        after: Option<&str>,
        class: &str,
    ) -> Result<bool, String> {
        let rel = rel.ok_or("store")?;
        if class == "irreversible" || self.current_sha(rel)?.as_deref() != after {
            return Ok(false);
        }
        let (full, _) = self.target(rel)?;
        if present {
            Self::atomic_write(&full, before.unwrap_or_default())?;
        } else {
            std::fs::remove_file(&full).map_err(|_| "io".to_string())?;
        }
        Ok(true)
    }

    fn undo_mkdir(&self, rel: Option<&str>) -> Result<bool, String> {
        let (full, m) = self.target(rel.ok_or("store")?)?;
        // Only an empty folder is removed; anything put there since stays (and stops the undo).
        Ok(m.is_some_and(|m| m.is_dir()) && std::fs::remove_dir(&full).is_ok())
    }

    fn undo_move(&self, from: Option<&str>, to: Option<&str>, after: Option<&str>) -> Result<bool, String> {
        let (from, to) = (from.ok_or("store")?, to.ok_or("store")?);
        let (f, fm) = self.target(from)?;
        let (t, tm) = self.target(to)?;
        let Some(tm) = tm else { return Ok(false) };
        if fm.is_some() {
            return Ok(false);
        }
        if let Some(a) = after {
            if !tm.is_file() || self.current_sha(to)?.as_deref() != Some(a) {
                return Ok(false);
            }
        }
        Ok(std::fs::rename(&t, &f).is_ok())
    }

    fn undo_delete(&self, rel: Option<&str>, before: Option<&[u8]>) -> Result<bool, String> {
        let (full, m) = self.target(rel.ok_or("store")?)?;
        if m.is_some() {
            return Ok(false); // something new is there: keep it
        }
        Self::atomic_write(&full, before.ok_or("store")?)?;
        Ok(true)
    }

    fn undo_set(
        &self,
        rel: Option<&str>,
        key: Option<&str>,
        before: Option<&[u8]>,
        present: bool,
        after: Option<&str>,
    ) -> Result<bool, String> {
        let (rel, key) = (rel.ok_or("store")?, key.ok_or("store")?);
        let (full, m) = self.target(rel)?;
        let Some(m) = m else { return Ok(false) };
        if !m.is_file() || m.len() > MAX_SETTINGS as u64 {
            return Ok(false);
        }
        let Ok(mut doc) = serde_json::from_slice::<Value>(&std::fs::read(&full).map_err(|_| "io".to_string())?) else {
            return Ok(false);
        };
        let segs: Vec<&str> = key.split('.').collect();
        let mut cur = &mut doc;
        for s in &segs[..segs.len() - 1] {
            match cur.get_mut(*s) {
                Some(v) => cur = v,
                None => return Ok(false),
            }
        }
        let Some(obj) = cur.as_object_mut() else {
            return Ok(false);
        };
        let last = segs[segs.len() - 1];
        // Precondition: the key still holds exactly what this step wrote.
        if obj.get(last).map(|v| sha256_hex(canon(v).as_bytes())).as_deref() != after {
            return Ok(false);
        }
        if present {
            let Ok(v) = serde_json::from_slice::<Value>(before.unwrap_or_default()) else {
                return Ok(false);
            };
            obj.insert(last.to_string(), v);
        } else {
            obj.remove(last);
        }
        let out = serde_json::to_vec_pretty(&doc).map_err(|_| "bad_json".to_string())?;
        Self::atomic_write(&full, &out)?;
        Ok(true)
    }
}

fn info(s: &StepRec) -> StepInfo {
    StepInfo {
        id: s.id,
        saga: s.saga,
        at_ms: s.at_ms,
        op: s.op.clone(),
        class: s.class.clone(),
        intent: s.intent.clone(),
        compensation: s.compensation.clone(),
        status: s.status.clone(),
    }
}

fn saga_steps(r: &dyn RecordsView, saga: i64, limit: usize) -> Result<Vec<StepRec>, String> {
    let mut out = Vec::new();
    for (k, _) in r.scan(KIND_SIDX, &format!("{saga:020}/"), limit) {
        let id: i64 = k.rsplit('/').next().and_then(|x| x.parse().ok()).ok_or("store")?;
        out.push(load_step(r, id)?.ok_or("store")?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch folder removed on drop.
    struct Tmp(PathBuf);
    impl Tmp {
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("nxdb-sfs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }

    fn setup(name: &str) -> (Tmp, Body, FileSaga, PathBuf) {
        let t = tmp(name);
        let root = t.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let body = Body::create(&t.path().join("body")).unwrap();
        let fs = FileSaga::open(&body, &root).unwrap();
        (t, body, fs, root)
    }

    #[test]
    fn write_move_delete_set_undo_exactly() {
        let (_t, mut b, fs, root) = setup("flow");
        std::fs::write(root.join("a.txt"), b"old").unwrap();
        std::fs::write(root.join("s.json"), br#"{"keep":1,"x":{"y":2}}"#).unwrap();
        let big = vec![7u8; 4096];
        std::fs::write(root.join("big.bin"), &big).unwrap();
        let s = fs.begin(&mut b, "task").unwrap();
        fs.write(&mut b, s, "a.txt", b"new", None).unwrap();
        fs.write(&mut b, s, "n.txt", b"fresh", None).unwrap();
        fs.mkdir(&mut b, s, "d").unwrap();
        fs.move_path(&mut b, s, "n.txt", "d/n.txt").unwrap();
        fs.delete(&mut b, s, "big.bin", None).unwrap();
        fs.set_json(&mut b, s, "s.json", "x.y", &serde_json::json!(3)).unwrap();
        fs.set_json(&mut b, s, "s.json", "p.q.r", &serde_json::json!("v"))
            .unwrap();
        let st = fs
            .external(&mut b, s, Class::Compensable, "draft made", Some("delete draft"), None)
            .unwrap();
        assert_eq!(st.intent, "external draft made");
        // Reopen: every step and kept copy is in the body.
        drop(b);
        let mut b = Body::open_rw(&_t.path().join("body")).unwrap();
        let rep = fs.undo(&mut b, s).unwrap();
        assert_eq!(rep.stopped_at, None);
        assert_eq!(rep.compensations_due, vec![(st.id, "delete draft".to_string())]);
        assert_eq!(rep.restored.len(), 7);
        assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"old");
        assert!(!root.join("n.txt").exists() && !root.join("d").exists());
        assert_eq!(std::fs::read(root.join("big.bin")).unwrap(), big);
        let v: Value = serde_json::from_slice(&std::fs::read(root.join("s.json")).unwrap()).unwrap();
        assert_eq!(v, serde_json::json!({"keep":1,"x":{"y":2}}));
        assert_eq!(meta(b.stores().unwrap(), "copies").unwrap(), 0);
        fs.compensated(&mut b, st.id).unwrap();
        assert_eq!(fs.compensated(&mut b, st.id).unwrap_err(), "not_due");
    }

    #[test]
    fn undo_stops_at_a_change_it_did_not_make() {
        let (_t, mut b, fs, root) = setup("conflict");
        let s = fs.begin(&mut b, "t").unwrap();
        let w1 = fs.write(&mut b, s, "a", b"1", None).unwrap();
        let w2 = fs.write(&mut b, s, "b", b"2", None).unwrap();
        std::fs::write(root.join("a"), b"person").unwrap();
        let rep = fs.undo(&mut b, s).unwrap();
        assert_eq!(rep.restored, vec![w2.id]);
        assert_eq!(rep.stopped_at, Some(w1.id));
        assert_eq!(std::fs::read(root.join("a")).unwrap(), b"person");
        assert_eq!(fs.step(&b, w1.id).unwrap().status, "conflict");
    }

    #[test]
    fn irreversible_needs_the_exact_approval_once() {
        let (_t, mut b, fs, _root) = setup("approve");
        let s = fs.begin(&mut b, "t").unwrap();
        assert_eq!(
            fs.external(&mut b, s, Class::Irreversible, "send mail", None, None)
                .unwrap_err(),
            "needs_approval"
        );
        assert_eq!(
            fs.external(&mut b, s, Class::Irreversible, "send mail", None, None)
                .unwrap_err(),
            "needs_approval"
        );
        let p = fs.pending(&b).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(
            fs.external(&mut b, s, Class::Irreversible, "send mail", None, Some(p[0].id))
                .unwrap_err(),
            "approval_mismatch"
        );
        fs.approve(&mut b, p[0].id).unwrap();
        assert_eq!(fs.approve(&mut b, p[0].id).unwrap_err(), "not_pending");
        assert_eq!(fs.approve(&mut b, 999).unwrap_err(), "unknown_step");
        assert_eq!(
            fs.external(&mut b, s, Class::Irreversible, "send other", None, Some(p[0].id))
                .unwrap_err(),
            "approval_mismatch"
        );
        let done = fs
            .external(&mut b, s, Class::Irreversible, "send mail", None, Some(p[0].id))
            .unwrap();
        assert_eq!((done.id, done.status.as_str()), (p[0].id, "done"));
        // Used once.
        assert_eq!(
            fs.external(&mut b, s, Class::Irreversible, "send mail", None, Some(p[0].id))
                .unwrap_err(),
            "approval_mismatch"
        );
        let rep = fs.undo(&mut b, s).unwrap();
        assert_eq!(rep.irreversible, vec![(done.id, "external send mail".to_string())]);
    }

    #[test]
    fn paths_outside_root_links_and_the_body_are_refused() {
        let t = tmp("paths");
        // Root holds the body folder: the body must still be out of reach.
        let mut b = Body::create(&t.path().join("body")).unwrap();
        let fs = FileSaga::open(&b, t.path()).unwrap();
        let s = fs.begin(&mut b, "t").unwrap();
        for p in ["../x", "/etc/passwd", "a/../../x", "C:/x", "", "body/journal", "body"] {
            assert!(fs.write(&mut b, s, p, b"x", None).is_err(), "{p}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/tmp", t.path().join("ln")).unwrap();
            assert_eq!(fs.write(&mut b, s, "ln", b"x", None).unwrap_err(), "bad_path");
            assert!(fs.write(&mut b, s, "ln/x", b"x", None).is_err());
        }
        assert_eq!(
            fs.set_json(&mut b, s, "s.json", "a..b", &serde_json::json!(1))
                .unwrap_err(),
            "bad_key"
        );
        assert_eq!(fs.begin(&mut b, "").unwrap_err(), "bad_text");
        assert_eq!(fs.write(&mut b, 99, "z", b"x", None).unwrap_err(), "unknown_saga");
    }
}
