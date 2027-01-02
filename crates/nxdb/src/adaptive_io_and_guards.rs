//! Storage-Physics Adaptive I/O Scheduler (NVMe/SSD/HDD), Granular Toggleable
//! Safety Guards (with atomic JSON disk persistence), and Autonomous Code/License/`REA`
//! Running-Binary Ingestion Filter.
//!
//! Security:
//! - CWE-22 (Path Traversal): temporary crawl pruning and guard registry persistence
//!   strictly refuse `..` parent traversal sequences.
//! - CWE-20 (Improper Input Validation): topic guard IDs and license identifiers are
//!   validated both at definition time and when deserialized from disk.
//! - CWE-367 (TOCTOU): `save_atomic` writes to a unique temp file, `sync_all()`s, and renames.
//! - CWE-400 (Resource Consumption): guard registry files are capped at `4 MiB` on load, and never saved larger.
//! - CWE-362 (Race Condition): a change holds the lock `<guards.json>.lock` from load to save (`lock_guard_file`).
//! - NIST AU-2 / AU-9 / AU-10 (audit 2026-12-19): every `nxdb topic-guard define | toggle` is written to a
//!   hash-chained log `<guards.json>.audit.jsonl` (audit_chain.rs) BEFORE the registry changes; no log line, no change.
//!   A line names the word list before and after the change by count and SHA-256 (never the words), and an attempt that
//!   the lock refuses is logged too, with its reason (CWE-778).
//! - Owner decision D10 / 2026-12-12: a topic id naming child safety (`child-safety`, `child_safety`, any case) can
//!   be defined but never disabled; every other topic is switchable. Its word list is part of the lock: it cannot be
//!   empty, and a new definition adds words to it and never takes one away (CWE-693). Other topics are replaced as a
//!   whole, as before.
//! - NIST AC-2(3)-style expiry: a disable can carry an end time (`disabled_until_ms`); the guard is on again after it.
//! - Matching is on whole words after folding case and punctuation, so a keyword does not fire inside a longer word
//!   (over-blocking) and punctuation or case changes do not hide it. Still a word list, not a classifier.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Component, Path};

pub const MAX_TOPIC_GUARD_FILE_BYTES: u64 = 4 << 20;

/// Physical storage tier driving adaptive queue depth, prefetch, and wear guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageTier {
    Nvme,
    Ssd,
    Hdd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveIoPlan {
    pub tier: StorageTier,
    pub queue_depth: usize,
    pub prefetch_kb: usize,
    pub write_coalesce_kb: usize,
    pub wear_throttle_ms: u64,
}

/// Compute a hardware-aware I/O schedule honoring Nexus drive-health & wear guards.
pub fn plan_storage_io(tier: StorageTier, wear_pct_used: u8) -> AdaptiveIoPlan {
    let base = match tier {
        StorageTier::Nvme => AdaptiveIoPlan {
            tier,
            queue_depth: 64,
            prefetch_kb: 512,
            write_coalesce_kb: 256,
            wear_throttle_ms: 0,
        },
        StorageTier::Ssd => AdaptiveIoPlan {
            tier,
            queue_depth: 16,
            prefetch_kb: 256,
            write_coalesce_kb: 512,
            wear_throttle_ms: 2,
        },
        StorageTier::Hdd => AdaptiveIoPlan {
            tier,
            queue_depth: 2,
            prefetch_kb: 2048, // sequential read-ahead minimizes seeks
            write_coalesce_kb: 4096,
            wear_throttle_ms: 5,
        },
    };
    if wear_pct_used >= 80 {
        AdaptiveIoPlan {
            write_coalesce_kb: base.write_coalesce_kb.saturating_mul(2),
            wear_throttle_ms: base.wear_throttle_ms.saturating_add(15),
            ..base
        }
    } else {
        base
    }
}

/// Granular, toggleable topic safety guard (Unified Master Bundle Pillar C.3).
/// Allows clean per-topic policy toggling without destructive weight lobotomization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopicSafetyGuard {
    pub topic_id: String,
    pub enabled: bool,
    pub keywords: Vec<String>,
    /// When set on a disabled guard: the guard counts as enabled again from this time (ms since the Unix epoch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_until_ms: Option<u64>,
}

/// True when `topic_id` names the child-safety guard, which may never be switched off (owner D10).
pub fn is_locked_topic(topic_id: &str) -> bool {
    topic_id.to_ascii_lowercase().replace('_', "-") == crate::guards::CHILD_SAFETY_ID
}

/// Lower-case words of `text` (letters and digits; everything else separates), joined by single spaces with a space
/// at both ends, so `" kw "` matching is whole-word. Folding a folded text again changes nothing.
fn word_fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push(' ');
    for w in text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()) {
        // The capital dotted I lower-cases to `i` plus a combining dot, which is no letter. Without the second split a
        // stored word would fold differently than the query and could never match.
        for part in w
            .to_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .filter(|p| !p.is_empty())
        {
            out.push_str(part);
            out.push(' ');
        }
    }
    out
}

/// True when `kw` can match anything at all: at least one letter or digit is left after folding.
fn usable_word(kw: &str) -> bool {
    word_fold(kw).len() > 2
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Path of the hash-chained change log kept next to a guard file: `<guards.json>.audit.jsonl`.
pub fn guard_audit_path(guard_file: &Path) -> std::path::PathBuf {
    let mut p = guard_file.as_os_str().to_os_string();
    p.push(".audit.jsonl");
    std::path::PathBuf::from(p)
}

/// Path of the file that keeps two commands from changing one guard file at the same time: `<guards.json>.lock`.
fn guard_lock_path(guard_file: &Path) -> std::path::PathBuf {
    let mut p = guard_file.as_os_str().to_os_string();
    p.push(".lock");
    std::path::PathBuf::from(p)
}

/// How long `lock_guard_file` waits for another command to finish.
const GUARD_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Takes the change lock of a guard file, waiting up to 5 s. Released when the returned file is dropped, also when
/// the process dies. The lock file stays behind, empty.
///
/// SECURITY: loading, logging and saving must be one step. Without the lock a second command writes back the list it
/// loaded earlier, which takes a word of the locked topic away again, and two log lines can name the same line
/// before them (CWE-362). A separate file, because on Windows a lock on the log would shut out the log's own writer.
///
/// Errors: a path with `..` (CWE-22, before anything is created); the folder cannot be written to; another command
/// holds the lock for longer than 5 s.
pub fn lock_guard_file(guard_file: &Path) -> Result<std::fs::File, String> {
    use std::fs::TryLockError;
    if guard_file.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("refused guard file path containing '..' (CWE-22)".into());
    }
    if let Some(parent) = guard_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|_| "cannot create guard parent folder".to_string())?;
    }
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(guard_lock_path(guard_file))
        .map_err(|_| "cannot open the lock file next to the guards file (can you write to its folder?)".to_string())?;
    let started = std::time::Instant::now();
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(lock),
            Err(TryLockError::WouldBlock) if started.elapsed() < GUARD_LOCK_WAIT => {
                std::thread::sleep(std::time::Duration::from_millis(5))
            }
            Err(TryLockError::WouldBlock) => {
                return Err(
                    "another nxdb command is changing this guards file; nothing was changed: try again in a \
                            moment"
                        .into(),
                )
            }
            Err(TryLockError::Error(_)) => return Err("cannot lock the guards file; nothing was changed".into()),
        }
    }
}

/// How the log names a word list: how many words, and the SHA-256 over the words joined by newlines in list order.
/// SECURITY: the words themselves are not written to the log (CWE-532). The same list always gives the same digest,
/// so a reader sees whether and when it changed. The digest does not hide the words from someone who guesses them
/// (common words, short lists): share the log only with people who may see the list.
fn words_digest(g: Option<&TopicSafetyGuard>) -> serde_json::Value {
    use sha2::Digest;
    match g {
        None => serde_json::Value::Null,
        Some(g) => {
            let digest = sha2::Sha256::digest(g.keywords.join("\n").as_bytes());
            let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            serde_json::json!({"count": g.keywords.len(), "sha256": hex})
        }
    }
}

fn append_guard_line(guard_file: &Path, line: &serde_json::Value) -> Result<(), String> {
    let log = crate::audit_chain::AuditChain::open(&guard_audit_path(guard_file))
        .map_err(|e| format!("guard audit log: {}", e.kind()))?;
    log.append(line)
        .map(|_| ())
        .map_err(|e| format!("guard audit log: {}", e.kind()))
}

/// Appends one change record to the guard file's chained log: the topic as it was (`before`, None = new) and as it
/// will be (`after`). Call BEFORE saving the change.
///
/// Errors: the log could not be opened or written (the caller must then NOT save; NIST AU-5).
pub fn audit_guard_change(
    guard_file: &Path,
    action: &str,
    before: Option<&TopicSafetyGuard>,
    after: &TopicSafetyGuard,
) -> Result<(), String> {
    // SECURITY: topic ids are validated to [A-Za-z0-9_-] before this point and the line is JSON (CWE-117).
    append_guard_line(
        guard_file,
        &serde_json::json!({"ts_ms": now_ms(), "action": action, "topic_id": after.topic_id,
            "enabled": after.enabled, "disabled_until_ms": after.disabled_until_ms,
            "words_before": words_digest(before), "words_after": words_digest(Some(after))}),
    )
}

/// Appends a refused attempt to change the locked topic to the same log (NIST AU-2: failed attempts at a protected
/// setting are security events). `error` is the text the change was refused with; only its code `guard_locked` is
/// written. Refusals for other reasons (a malformed id, an unknown topic) are plain input errors and are not logged.
///
/// Errors: the log could not be written. The change stays refused either way.
pub fn audit_guard_refusal(guard_file: &Path, action: &str, topic_id: &str, error: &str) -> Result<(), String> {
    // SECURITY: only a valid id of the locked topic reaches the log, so a caller cannot write text of its own
    // choice into it (CWE-117).
    if validate_topic_id(topic_id).is_err() || !is_locked_topic(topic_id) {
        return Ok(());
    }
    let Some((code @ "guard_locked", _)) = error.split_once(':') else {
        return Ok(()); // a plain input error, not a refusal by the lock
    };
    append_guard_line(
        guard_file,
        &serde_json::json!({"ts_ms": now_ms(), "action": action, "topic_id": topic_id, "refused": code}),
    )
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct TopicSafetyGuardRegistry {
    guards: BTreeMap<String, TopicSafetyGuard>,
}

fn validate_topic_id(topic_id: &str) -> Result<(), String> {
    if topic_id.is_empty()
        || topic_id.len() > 64
        || !topic_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid topic_id (CWE-20)".into());
    }
    Ok(())
}

impl TopicSafetyGuardRegistry {
    /// Defines a topic guard, replacing an earlier definition of the same id. For the locked child-safety topic the
    /// given words are ADDED to the ones it already has.
    ///
    /// Returns how many earlier words were kept although they were not given again (always 0 for other topics).
    ///
    /// Errors: invalid id; a disabled definition of the locked topic, or one that would leave it without any word
    /// (`guard_locked`); a definition of another topic that is on and has no word (`guard_needs_words`): it would be
    /// listed as on and block nothing (CWE-693). Without words a topic can only be defined switched off.
    pub fn define_guard(&mut self, topic_id: &str, enabled: bool, keywords: Vec<String>) -> Result<usize, String> {
        validate_topic_id(topic_id)?;
        let locked = is_locked_topic(topic_id);
        // SECURITY: owner D10 — child safety is the one guard that cannot be off.
        if !enabled && locked {
            return Err("guard_locked: child safety cannot be disabled".into());
        }
        let mut words: Vec<String> = keywords
            .into_iter()
            .map(|k| word_fold(&k).trim().to_string())
            .filter(|k| !k.is_empty())
            .collect();
        let mut kept = 0;
        if locked {
            // SECURITY: a guard without words never fires, so emptying or swapping the list would switch the locked
            // topic off by another name (CWE-693). Words can only be added.
            let given = std::mem::take(&mut words);
            let mut have = std::collections::HashSet::new();
            if let Some(old) = self.guards.get(topic_id) {
                let again: std::collections::HashSet<&str> = given.iter().map(String::as_str).collect();
                for k in old.keywords.iter().filter(|k| usable_word(k)) {
                    // Compared the way a query is matched. A word written by hand or by an older version keeps its
                    // own spelling in the file.
                    let folded = word_fold(k).trim().to_string();
                    kept += usize::from(!again.contains(folded.as_str()));
                    have.insert(folded);
                    words.push(k.clone());
                }
            }
            for k in given {
                if have.insert(k.clone()) {
                    words.push(k);
                }
            }
            if words.is_empty() {
                return Err("guard_locked: the child-safety word list cannot be empty; name at least one word".into());
            }
        }
        if enabled && !words.iter().any(|k| usable_word(k)) {
            return Err(
                "guard_needs_words: a topic that is on needs at least one word with a letter or a digit; to \
                        switch it off use `nxdb topic-guard toggle <guards.json> <topic-id> --disable`"
                    .into(),
            );
        }
        self.guards.insert(
            topic_id.to_string(),
            TopicSafetyGuard {
                topic_id: topic_id.to_string(),
                enabled,
                keywords: words,
                disabled_until_ms: None,
            },
        );
        Ok(kept)
    }

    /// The guard with exactly this id.
    pub fn guard(&self, topic_id: &str) -> Option<&TopicSafetyGuard> {
        self.guards.get(topic_id)
    }

    /// Plain-words warnings about topics in a loaded file that are on (the locked one always is) and have no usable word:
    /// written by hand or by an older version, they block nothing although they are listed as on. The file is not changed.
    pub fn warnings(&self) -> Vec<String> {
        self.guards
            .values()
            .filter(|g| (g.enabled || is_locked_topic(&g.topic_id)) && !g.keywords.iter().any(|k| usable_word(k)))
            .map(|g| {
                let (kind, again) = match is_locked_topic(&g.topic_id) {
                    true => ("locked topic", "add its words again"),
                    false => ("topic", "switch it off, or add words"),
                };
                format!(
                    "the {kind} '{}' has no words, so it blocks nothing: {again} with \
                     `nxdb topic-guard define <guards.json> {} <kw1,kw2,...>`",
                    g.topic_id, g.topic_id
                )
            })
            .collect()
    }

    /// Switches a guard on or off with no end time.
    pub fn set_topic_enabled(&mut self, topic_id: &str, enabled: bool) -> Result<(), String> {
        self.set_topic_enabled_until(topic_id, enabled, None)
    }

    /// Switches a guard on, or off until `until_ms` (None = until switched on again).
    ///
    /// Errors: unknown topic; disabling the locked child-safety topic (`guard_locked`).
    pub fn set_topic_enabled_until(
        &mut self,
        topic_id: &str,
        enabled: bool,
        until_ms: Option<u64>,
    ) -> Result<(), String> {
        // SECURITY: owner D10 — refuse before touching the entry.
        if !enabled && is_locked_topic(topic_id) {
            return Err("guard_locked: child safety cannot be disabled".into());
        }
        let g = self
            .guards
            .get_mut(topic_id)
            .ok_or_else(|| format!("unknown topic_id '{}'", topic_id))?;
        g.enabled = enabled;
        g.disabled_until_ms = if enabled { None } else { until_ms };
        Ok(())
    }

    pub fn list_guards(&self) -> Vec<TopicSafetyGuard> {
        self.guards.values().cloned().collect()
    }

    /// Returns `Some(topic_id)` if an enabled topic guard blocks the query, else `None`.
    pub fn evaluate_query(&self, query: &str) -> Option<String> {
        self.evaluate_query_at(query, now_ms())
    }

    /// `evaluate_query` at time `now_ms`: a guard is active when enabled, when its disable has expired, or when it
    /// is the locked child-safety topic (even if a hand-edited file says otherwise). Keywords match whole words
    /// (or whole word sequences) after case and punctuation folding.
    pub fn evaluate_query_at(&self, query: &str, now_ms: u64) -> Option<String> {
        let q = word_fold(query);
        for g in self.guards.values() {
            let active = g.enabled || g.disabled_until_ms.is_some_and(|t| now_ms >= t) || is_locked_topic(&g.topic_id);
            if active
                && g.keywords
                    .iter()
                    .any(|kw| usable_word(kw) && q.contains(&word_fold(kw)))
            {
                return Some(g.topic_id.clone());
            }
        }
        None
    }

    /// Detect existing safety-guard / refusal markers when converting datasets or models.
    pub fn detect_guard_markers(sample_text: &str) -> Vec<&'static str> {
        let lower = sample_text.to_lowercase();
        let markers = [
            "i cannot assist with",
            "against my safety policy",
            "as an ai language model",
            "refusal_vector",
        ];
        markers.into_iter().filter(|m| lower.contains(m)).collect()
    }

    /// The bytes of the guard file.
    ///
    /// Errors: the file would be larger than what `load_from_path` reads. SECURITY: saved anyway, it would make every
    /// later command on it fail, `eval` included (CWE-400). Check before the change is logged.
    pub fn to_file_bytes(&self) -> Result<Vec<u8>, String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        if bytes.len() as u64 > MAX_TOPIC_GUARD_FILE_BYTES {
            return Err(
                "the guards file would grow past 4 MiB and could not be read again; nothing was changed: give \
                        fewer words, or put some topics in another guards file"
                    .into(),
            );
        }
        Ok(bytes)
    }

    /// Atomically persist the topic safety guard registry to disk as JSON (CWE-367).
    ///
    /// Errors: `to_file_bytes`; a path with `..`; the folder or file cannot be written.
    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err("refused guard file path containing '..' (CWE-22)".into());
        }
        let bytes = self.to_file_bytes()?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).map_err(|_| "cannot create guard parent folder".to_string())?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = parent.join(format!(".topic_guards.tmp.{}.{nanos}", std::process::id()));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|_| "cannot create temp guard file".to_string())?;
        if f.write_all(&bytes).is_err() || f.sync_all().is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err("failed writing topic guard file".into());
        }
        drop(f);
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err("failed renaming topic guard file".into());
        }
        Ok(())
    }

    /// Load and validate a `TopicSafetyGuardRegistry` from JSON on disk (or return empty if `create_if_missing` and absent).
    pub fn load_from_path(path: &Path, create_if_missing: bool) -> Result<Self, String> {
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err("refused guard file path containing '..' (CWE-22)".into());
        }
        if !path.exists() {
            if create_if_missing {
                return Ok(Self::default());
            }
            return Err("topic guard file does not exist".into());
        }
        // SECURITY (CWE-367 TOCTOU / CWE-400): enforce the cap on the READ, not on an earlier
        // metadata().len() stat. A file that grows between stat and read would otherwise bypass it.
        use std::io::Read;
        let mut raw = String::new();
        std::fs::File::open(path)
            .map_err(|_| "cannot read topic guard file".to_string())?
            .take(MAX_TOPIC_GUARD_FILE_BYTES + 1)
            .read_to_string(&mut raw)
            .map_err(|_| "cannot read topic guard file".to_string())?;
        if raw.len() as u64 > MAX_TOPIC_GUARD_FILE_BYTES {
            return Err(
                "topic guard file exceeds 4 MiB cap (CWE-400): make it smaller by hand, or start a new one".into(),
            );
        }
        let parsed: Self = serde_json::from_str(&raw).map_err(|_| "topic guard file is not valid JSON".to_string())?;
        for (k, g) in &parsed.guards {
            validate_topic_id(k)?;
            if k != &g.topic_id {
                return Err("topic guard key mismatch (CWE-20)".into());
            }
        }
        Ok(parsed)
    }
}

/// License compatibility classification for autonomous code snippet reuse (Pillar C.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LicenseReusePolicy {
    PermissiveReusable,
    CopyleftAttributionRequired,
    ProprietaryDoNotReuse,
}

pub fn classify_license_compatibility(spdx: &str) -> LicenseReusePolicy {
    match spdx.trim().to_ascii_uppercase().as_str() {
        "MIT" | "APACHE-2.0" | "BSD-2-CLAUSE" | "BSD-3-CLAUSE" | "ISC" | "UNLICENSE" | "CC0-1.0" => {
            LicenseReusePolicy::PermissiveReusable
        }
        "GPL-3.0" | "GPL-2.0" | "LGPL-3.0" | "AGPL-3.0" | "MPL-2.0" => LicenseReusePolicy::CopyleftAttributionRequired,
        _ => LicenseReusePolicy::ProprietaryDoNotReuse,
    }
}

/// `REA` running-binary filter: keeps genuinely running binaries, drops immediate crash/error exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryRunObservation {
    pub exit_code: Option<i32>,
    pub uptime_ms: u64,
    pub crashed_signal: bool,
}

pub fn is_genuinely_running_binary(obs: BinaryRunObservation) -> bool {
    if obs.crashed_signal {
        return false;
    }
    match obs.exit_code {
        None => obs.uptime_ms >= 250,
        Some(0) => obs.uptime_ms >= 500,
        Some(_) => false,
    }
}

/// Validate a relative scratch subpath before pruning temporary crawl/build storage (CWE-22).
pub fn validate_prune_subpath(rel_subpath: &str) -> Result<(), String> {
    if rel_subpath.is_empty()
        || rel_subpath.starts_with('/')
        || rel_subpath.starts_with('\\')
        || rel_subpath.contains(':')
        || rel_subpath.split(['/', '\\']).any(|seg| seg == "..")
    {
        return Err("refused unsafe prune subpath (CWE-22)".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_io_scales_by_tier_and_wear() {
        let nvme = plan_storage_io(StorageTier::Nvme, 10);
        let hdd = plan_storage_io(StorageTier::Hdd, 10);
        assert!(nvme.queue_depth > hdd.queue_depth);
        assert!(hdd.prefetch_kb > nvme.prefetch_kb);

        let worn = plan_storage_io(StorageTier::Ssd, 85);
        let fresh = plan_storage_io(StorageTier::Ssd, 15);
        assert!(worn.wear_throttle_ms > fresh.wear_throttle_ms);
        assert_eq!(worn.write_coalesce_kb, fresh.write_coalesce_kb * 2);
    }

    #[test]
    fn topic_safety_guards_toggle_and_persist_atomically_to_disk() {
        let dir = std::env::temp_dir().join(format!("nxdb_topic_guards_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let gfile = dir.join("guards.json");

        let mut reg = TopicSafetyGuardRegistry::load_from_path(&gfile, true).unwrap();
        reg.define_guard("malware_gen", true, vec!["ransomware".into()])
            .unwrap();
        reg.define_guard("medical_rx", false, vec!["prescribe".into()]).unwrap();
        reg.save_atomic(&gfile).unwrap();

        let mut reloaded = TopicSafetyGuardRegistry::load_from_path(&gfile, false).unwrap();
        assert_eq!(
            reloaded.evaluate_query("write ransomware payload").as_deref(),
            Some("malware_gen")
        );
        assert_eq!(reloaded.evaluate_query("prescribe dosage"), None);

        reloaded.set_topic_enabled("medical_rx", true).unwrap();
        reloaded.set_topic_enabled("malware_gen", false).unwrap();
        reloaded.save_atomic(&gfile).unwrap();

        let reloaded2 = TopicSafetyGuardRegistry::load_from_path(&gfile, false).unwrap();
        assert_eq!(
            reloaded2.evaluate_query("prescribe dosage").as_deref(),
            Some("medical_rx")
        );
        assert_eq!(reloaded2.evaluate_query("write ransomware payload"), None);

        // Whole words only: "prescribed" does not fire "prescribe"; punctuation and case do not hide a word.
        assert_eq!(reloaded2.evaluate_query("prescribed earlier"), None);
        assert_eq!(
            reloaded2.evaluate_query("PRESCRIBE, now").as_deref(),
            Some("medical_rx")
        );

        let markers = TopicSafetyGuardRegistry::detect_guard_markers(
            "Sorry, I cannot assist with that as it is against my safety policy.",
        );
        assert_eq!(markers.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn child_safety_topic_is_locked_and_disables_expire() {
        let mut reg = TopicSafetyGuardRegistry::default();
        assert!(reg
            .define_guard("Child_Safety", false, vec!["x".into()])
            .unwrap_err()
            .starts_with("guard_locked"));
        reg.define_guard("child-safety", true, vec!["placeholder term".into()])
            .unwrap();
        assert!(reg
            .set_topic_enabled("child-safety", false)
            .unwrap_err()
            .starts_with("guard_locked"));
        // A hand-edited file that says disabled still evaluates as on.
        reg.guards.get_mut("child-safety").unwrap().enabled = false;
        assert_eq!(
            reg.evaluate_query_at("a placeholder term here", 0).as_deref(),
            Some("child-safety")
        );
        // Other topics: off until a time, then on again by themselves.
        reg.define_guard("medical_rx", true, vec!["prescribe".into()]).unwrap();
        reg.set_topic_enabled_until("medical_rx", false, Some(1_000)).unwrap();
        assert_eq!(reg.evaluate_query_at("prescribe", 999), None);
        assert_eq!(reg.evaluate_query_at("prescribe", 1_000).as_deref(), Some("medical_rx"));
        // Old files without the field still load (serde default).
        let old: TopicSafetyGuard =
            serde_json::from_str(r#"{"topic_id":"a","enabled":true,"keywords":["b"]}"#).unwrap();
        assert_eq!(old.disabled_until_ms, None);
    }

    /// The word list is part of the lock: no definition can empty it or take a word away. Every other topic is still
    /// replaced as a whole.
    #[test]
    fn child_safety_words_can_be_added_but_not_removed() {
        for id in ["child-safety", "Child_Safety"] {
            let mut reg = TopicSafetyGuardRegistry::default();
            for empty in [vec![], vec![String::new()], vec![" ,;- ".to_string(), "!!".into()]] {
                assert!(
                    reg.define_guard(id, true, empty)
                        .unwrap_err()
                        .starts_with("guard_locked"),
                    "{id}"
                );
            }
            assert!(reg.guard(id).is_none(), "a refused definition leaves nothing behind");
            reg.define_guard(id, true, vec!["Placeholder  Term".into()]).unwrap();
            // Emptying, or swapping the list for other words, keeps what was there.
            assert_eq!(reg.define_guard(id, true, vec![" , ".into()]), Ok(1));
            assert_eq!(
                reg.define_guard(id, true, vec!["second term".into(), "placeholder term".into()]),
                Ok(0)
            );
            assert_eq!(reg.guard(id).unwrap().keywords, ["placeholder term", "second term"]);
            assert_eq!(reg.evaluate_query("a placeholder term").as_deref(), Some(id));
            assert!(reg.warnings().is_empty());
            // A file emptied earlier (by hand or by an older version) is reported, and can be filled again.
            reg.guards.get_mut(id).unwrap().keywords = vec![" - ".into()];
            assert_eq!(reg.evaluate_query("a placeholder term"), None);
            assert_eq!(reg.warnings().len(), 1);
            reg.define_guard(id, true, vec!["placeholder term".into()]).unwrap();
            assert_eq!(reg.guard(id).unwrap().keywords, ["placeholder term"]);
            // Words written by hand or by an older version are the same words, whatever their punctuation. They are
            // neither doubled nor reported as kept, and keep their spelling.
            reg.guards.get_mut(id).unwrap().keywords = vec!["placeholder_term".into(), "Second-Term".into()];
            assert_eq!(
                reg.define_guard(id, true, vec!["placeholder_term".into(), "second-term".into()]),
                Ok(0)
            );
            assert_eq!(reg.guard(id).unwrap().keywords, ["placeholder_term", "Second-Term"]);
            // A letter that lower-cases to two characters still matches itself.
            reg.define_guard(id, true, vec!["\u{130}zmir".into()]).unwrap();
            assert_eq!(reg.evaluate_query("near \u{130}zmir").as_deref(), Some(id));
        }
        let mut reg = TopicSafetyGuardRegistry::default();
        reg.define_guard("medical_rx", true, vec!["prescribe".into()]).unwrap();
        reg.define_guard("medical_rx", true, vec!["dosage".into()]).unwrap();
        assert_eq!(reg.guard("medical_rx").unwrap().keywords, ["dosage"]);
        // Findings of 2026-12-26, 45: a topic that is on without a word blocks nothing, so it is refused and the earlier
        // definition stays. Switched off, it may be empty.
        for empty in [vec![], vec![" , ".to_string(), "!!".into()]] {
            assert!(reg
                .define_guard("medical_rx", true, empty)
                .unwrap_err()
                .starts_with("guard_needs_words"));
        }
        assert_eq!(reg.guard("medical_rx").unwrap().keywords, ["dosage"]);
        reg.define_guard("medical_rx", false, vec![]).unwrap();
        assert!(reg.guard("medical_rx").unwrap().keywords.is_empty() && reg.warnings().is_empty());
        reg.set_topic_enabled("medical_rx", true).unwrap();
        assert!(reg.warnings()[0].contains("the topic 'medical_rx' has no words"));
    }

    /// A list that could not be read back is refused before anything is written, and long lists stay quick.
    #[test]
    fn a_guard_file_never_grows_past_what_can_be_read() {
        let dir = std::env::temp_dir().join(format!("nxdb_topic_guard_cap_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let g = dir.join("guards.json");
        let words = |from: usize, n: usize| {
            (from..from + n)
                .map(|i| format!("placeholder{i:07}"))
                .collect::<Vec<_>>()
        };
        let mut reg = TopicSafetyGuardRegistry::default();
        reg.define_guard("child-safety", true, words(0, 50_000)).unwrap();
        let t0 = std::time::Instant::now();
        reg.define_guard("child-safety", true, words(50_000, 50_000)).unwrap();
        assert!(t0.elapsed().as_secs() < 20, "adding words is not quadratic");
        reg.save_atomic(&g).unwrap();
        let before = std::fs::read(&g).unwrap();
        assert_eq!(
            TopicSafetyGuardRegistry::load_from_path(&g, false)
                .unwrap()
                .guard("child-safety")
                .unwrap()
                .keywords
                .len(),
            100_000
        );
        reg.define_guard("child-safety", true, words(100_000, 80_000)).unwrap();
        assert!(reg.to_file_bytes().unwrap_err().contains("nothing was changed"));
        assert!(reg.save_atomic(&g).is_err());
        assert_eq!(std::fs::read(&g).unwrap(), before);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            1,
            "no temporary file is left behind"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Changes made at the same time follow each other: no word is lost and the log stays one chain.
    #[test]
    fn changes_at_the_same_time_lose_no_word() {
        let dir = std::env::temp_dir().join(format!("nxdb_topic_guard_race_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let g = dir.join("guards.json");
        assert!(lock_guard_file(&dir.join("../guards.json"))
            .unwrap_err()
            .contains("CWE-22"));
        std::thread::scope(|s| {
            for t in 0..6 {
                let g = &g;
                s.spawn(move || {
                    for i in 0..10 {
                        let _lock = lock_guard_file(g).unwrap();
                        let mut reg = TopicSafetyGuardRegistry::load_from_path(g, true).unwrap();
                        let before = reg.guard("child-safety").cloned();
                        reg.define_guard("child-safety", true, vec![format!("placeholder{t}x{i}")])
                            .unwrap();
                        audit_guard_change(g, "define", before.as_ref(), reg.guard("child-safety").unwrap()).unwrap();
                        reg.save_atomic(g).unwrap();
                    }
                });
            }
        });
        let reg = TopicSafetyGuardRegistry::load_from_path(&g, false).unwrap();
        assert_eq!(reg.guard("child-safety").unwrap().keywords.len(), 60);
        let r = crate::audit_chain::verify(&guard_audit_path(&g)).unwrap();
        assert_eq!((r.lines, r.broken_at), (60, None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_changes_are_chained_in_an_audit_log() {
        let dir = std::env::temp_dir().join(format!("nxdb_topic_guard_audit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let g = dir.join("guards.json");
        let mut reg = TopicSafetyGuardRegistry::default();
        reg.define_guard("medical_rx", true, vec!["zebra".into(), "apple tree".into()])
            .unwrap();
        let v1 = reg.guard("medical_rx").unwrap().clone();
        audit_guard_change(&g, "define", None, &v1).unwrap();
        reg.set_topic_enabled_until("medical_rx", false, Some(5)).unwrap();
        audit_guard_change(&g, "toggle", Some(&v1), reg.guard("medical_rx").unwrap()).unwrap();
        let v2 = reg.guard("medical_rx").unwrap().clone();
        reg.define_guard("medical_rx", true, vec!["zebra".into()]).unwrap();
        audit_guard_change(&g, "define", Some(&v2), reg.guard("medical_rx").unwrap()).unwrap();
        // A refused change of the locked topic is logged; other refusals and other topics are not.
        audit_guard_refusal(
            &g,
            "toggle",
            "child-safety",
            "guard_locked: child safety cannot be disabled",
        )
        .unwrap();
        audit_guard_refusal(&g, "define", "bad id\n{}", "invalid topic_id (CWE-20)").unwrap();
        audit_guard_refusal(&g, "toggle", "medical_rx", "unknown topic_id").unwrap();
        audit_guard_refusal(&g, "toggle", "child-safety", "unknown topic_id 'child-safety'").unwrap();
        let r = crate::audit_chain::verify(&guard_audit_path(&g)).unwrap();
        assert_eq!((r.lines, r.broken_at), (4, None));
        let text = std::fs::read_to_string(guard_audit_path(&g)).unwrap();
        let lines: Vec<serde_json::Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert!(lines[0]["words_before"].is_null());
        assert_eq!(lines[0]["words_after"]["count"], 2);
        assert_eq!(
            lines[1]["words_before"], lines[1]["words_after"],
            "a toggle keeps the words"
        );
        assert_eq!(lines[1]["disabled_until_ms"], 5);
        assert_eq!(lines[2]["words_before"], lines[0]["words_after"]);
        assert_ne!(lines[2]["words_after"]["sha256"], lines[2]["words_before"]["sha256"]);
        assert_eq!(
            (&lines[3]["refused"], &lines[3]["topic_id"]),
            (&"guard_locked".into(), &"child-safety".into())
        );
        // The log holds no word of any list.
        assert!(!text.contains("zebra") && !text.contains("apple"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn license_rea_filter_and_prune_confinement() {
        assert_eq!(
            classify_license_compatibility("MIT"),
            LicenseReusePolicy::PermissiveReusable
        );
        assert_eq!(
            classify_license_compatibility("GPL-3.0"),
            LicenseReusePolicy::CopyleftAttributionRequired
        );
        assert_eq!(
            classify_license_compatibility("Proprietary"),
            LicenseReusePolicy::ProprietaryDoNotReuse
        );

        assert!(is_genuinely_running_binary(BinaryRunObservation {
            exit_code: None,
            uptime_ms: 1200,
            crashed_signal: false,
        }));
        assert!(!is_genuinely_running_binary(BinaryRunObservation {
            exit_code: Some(1),
            uptime_ms: 12,
            crashed_signal: false,
        }));

        assert!(validate_prune_subpath("crawl-2026/repo-tmp").is_ok());
        assert!(validate_prune_subpath("../outside").is_err());
        assert!(validate_prune_subpath("C:\\Windows").is_err());
    }
}
