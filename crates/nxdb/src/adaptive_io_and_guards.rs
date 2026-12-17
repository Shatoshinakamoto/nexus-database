//! Storage-Physics Adaptive I/O Scheduler (NVMe/SSD/HDD), Granular Toggleable
//! Safety Guards, and Autonomous Code/License/`REA` Running-Binary Ingestion Filter.
//!
//! Security:
//! - CWE-22 (Path Traversal): temporary crawl pruning strictly confines targets inside
//!   the approved scratch root and refuses `..` or absolute escapes.
//! - CWE-20 (Improper Input Validation): topic guard IDs and license identifiers are
//!   validated before registration or policy evaluation.

use std::collections::BTreeMap;

/// Physical storage tier driving adaptive queue depth, prefetch, and wear guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageTier {
    Nvme,
    Ssd,
    Hdd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone)]
pub struct TopicSafetyGuard {
    pub topic_id: String,
    pub enabled: bool,
    pub keywords: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct TopicSafetyGuardRegistry {
    guards: BTreeMap<String, TopicSafetyGuard>,
}

impl TopicSafetyGuardRegistry {
    pub fn define_guard(
        &mut self,
        topic_id: &str,
        enabled: bool,
        keywords: Vec<String>,
    ) -> Result<(), String> {
        if topic_id.is_empty()
            || !topic_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("invalid topic_id".into());
        }
        self.guards.insert(
            topic_id.to_string(),
            TopicSafetyGuard {
                topic_id: topic_id.to_string(),
                enabled,
                keywords: keywords.into_iter().map(|k| k.to_lowercase()).collect(),
            },
        );
        Ok(())
    }

    pub fn set_topic_enabled(&mut self, topic_id: &str, enabled: bool) -> Result<(), String> {
        let g = self
            .guards
            .get_mut(topic_id)
            .ok_or_else(|| format!("unknown topic_id '{}'", topic_id))?;
        g.enabled = enabled;
        Ok(())
    }

    /// Returns `Some(topic_id)` if an enabled topic guard blocks the query, else `None`.
    pub fn evaluate_query(&self, query: &str) -> Option<String> {
        let q = query.to_lowercase();
        for g in self.guards.values() {
            if g.enabled && g.keywords.iter().any(|kw| !kw.is_empty() && q.contains(kw)) {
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
}

/// License compatibility classification for autonomous code snippet reuse (Pillar C.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    fn topic_safety_guards_toggle_cleanly_without_collateral_impact() {
        let mut reg = TopicSafetyGuardRegistry::default();
        reg.define_guard("malware_gen", true, vec!["ransomware".into()])
            .unwrap();
        reg.define_guard("medical_rx", false, vec!["prescribe".into()])
            .unwrap();

        assert_eq!(
            reg.evaluate_query("write ransomware payload").as_deref(),
            Some("malware_gen")
        );
        assert_eq!(reg.evaluate_query("prescribe dosage"), None);

        reg.set_topic_enabled("medical_rx", true).unwrap();
        assert_eq!(
            reg.evaluate_query("prescribe dosage").as_deref(),
            Some("medical_rx")
        );
        reg.set_topic_enabled("malware_gen", false).unwrap();
        assert_eq!(reg.evaluate_query("write ransomware payload"), None);

        let markers = TopicSafetyGuardRegistry::detect_guard_markers(
            "Sorry, I cannot assist with that as it is against my safety policy.",
        );
        assert_eq!(markers.len(), 2);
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
