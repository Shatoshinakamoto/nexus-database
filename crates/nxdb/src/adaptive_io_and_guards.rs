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
//! - CWE-400 (Resource Consumption): guard registry files are capped at `4 MiB` on load.
//! - NIST AU-2 / AU-9 / AU-10 (audit 2026-12-19): every `nxdb topic-guard define | toggle` is written to a
//!   hash-chained log `<guards.json>.audit.jsonl` (audit_chain.rs) BEFORE the registry changes; no log line, no change.
//! - Owner decision D10 / 2026-12-12: a topic id naming child safety (`child-safety`, `child_safety`, any case) can
//!   be defined but never disabled; every other topic is switchable.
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
/// at both ends, so `" kw "` matching is whole-word.
fn word_fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push(' ');
    for w in text.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()) {
        out.push_str(&w.to_lowercase());
        out.push(' ');
    }
    out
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

/// Appends one change record to the guard file's chained log. Call BEFORE saving the change.
///
/// Errors: the log could not be opened or written (the caller must then NOT save; NIST AU-5).
pub fn audit_guard_change(guard_file: &Path, action: &str, topic_id: &str, enabled: bool, until: Option<u64>) -> Result<(), String> {
    let log = crate::audit_chain::AuditChain::open(&guard_audit_path(guard_file))
        .map_err(|e| format!("guard audit log: {}", e.kind()))?;
    // SECURITY: topic ids are validated to [A-Za-z0-9_-] before this point and the line is JSON (CWE-117).
    log.append(&serde_json::json!({"ts_ms": now_ms(), "action": action, "topic_id": topic_id,
        "enabled": enabled, "disabled_until_ms": until}))
        .map(|_| ())
        .map_err(|e| format!("guard audit log: {}", e.kind()))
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
    /// Defines (or replaces) a topic guard.
    ///
    /// Errors: invalid id; a disabled definition of the locked child-safety topic.
    pub fn define_guard(&mut self, topic_id: &str, enabled: bool, keywords: Vec<String>) -> Result<(), String> {
        validate_topic_id(topic_id)?;
        // SECURITY: owner D10 — child safety is the one guard that cannot be off.
        if !enabled && is_locked_topic(topic_id) {
            return Err("guard_locked: child safety cannot be disabled".into());
        }
        self.guards.insert(
            topic_id.to_string(),
            TopicSafetyGuard {
                topic_id: topic_id.to_string(),
                enabled,
                keywords: keywords
                    .into_iter()
                    .map(|k| word_fold(&k).trim().to_string())
                    .filter(|k| !k.is_empty())
                    .collect(),
                disabled_until_ms: None,
            },
        );
        Ok(())
    }

    /// Switches a guard on or off with no end time.
    pub fn set_topic_enabled(&mut self, topic_id: &str, enabled: bool) -> Result<(), String> {
        self.set_topic_enabled_until(topic_id, enabled, None)
    }

    /// Switches a guard on, or off until `until_ms` (None = until switched on again).
    ///
    /// Errors: unknown topic; disabling the locked child-safety topic (`guard_locked`).
    pub fn set_topic_enabled_until(&mut self, topic_id: &str, enabled: bool, until_ms: Option<u64>) -> Result<(), String> {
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
                && g.keywords.iter().any(|kw| {
                    let k = word_fold(kw);
                    k.len() > 2 && q.contains(&k)
                })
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
        markers
            .into_iter()
            .filter(|m| lower.contains(m))
            .collect()
    }

    /// Atomically persist the topic safety guard registry to disk as JSON (CWE-367).
    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err("refused guard file path containing '..' (CWE-22)".into());
        }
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
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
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
            return Err("topic guard file exceeds 4 MiB cap (CWE-400)".into());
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
        "GPL-3.0" | "GPL-2.0" | "LGPL-3.0" | "AGPL-3.0" | "MPL-2.0" => {
            LicenseReusePolicy::CopyleftAttributionRequired
        }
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
        reg.define_guard("medical_rx", false, vec!["prescribe".into()])
            .unwrap();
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
        assert_eq!(reloaded2.evaluate_query("PRESCRIBE, now").as_deref(), Some("medical_rx"));

        let markers = TopicSafetyGuardRegistry::detect_guard_markers(
            "Sorry, I cannot assist with that as it is against my safety policy.",
        );
        assert_eq!(markers.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn child_safety_topic_is_locked_and_disables_expire() {
        let mut reg = TopicSafetyGuardRegistry::default();
        assert!(reg.define_guard("Child_Safety", false, vec!["x".into()]).unwrap_err().starts_with("guard_locked"));
        reg.define_guard("child-safety", true, vec!["placeholder term".into()]).unwrap();
        assert!(reg.set_topic_enabled("child-safety", false).unwrap_err().starts_with("guard_locked"));
        // A hand-edited file that says disabled still evaluates as on.
        reg.guards.get_mut("child-safety").unwrap().enabled = false;
        assert_eq!(reg.evaluate_query_at("a placeholder term here", 0).as_deref(), Some("child-safety"));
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

    #[test]
    fn guard_changes_are_chained_in_an_audit_log() {
        let dir = std::env::temp_dir().join(format!("nxdb_topic_guard_audit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let g = dir.join("guards.json");
        audit_guard_change(&g, "define", "medical_rx", true, None).unwrap();
        audit_guard_change(&g, "toggle", "medical_rx", false, Some(5)).unwrap();
        let r = crate::audit_chain::verify(&guard_audit_path(&g)).unwrap();
        assert_eq!((r.lines, r.broken_at), (2, None));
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
