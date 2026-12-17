// =============================================================================
// File: crates/nxdb/src/autopilot_redact.rs
// Purpose: Implements `UNXDB-5` (Adaptive Sketch & Tier Autopilot across RAM,
//          NVMe, and HDD using Count-Min hotness, NVMe queue depth, and HDD
//          `avoid_random` physics) and `UNXDB-9` (PII & Secret Redaction
//          Compactor for safe `share.lessons` / public benchmark export).
// Security Controls:
//   - CWE-200 / CWE-532: strips emails, bearer tokens, PEM key headers, and
//     IPv4 addresses before sharing lessons or exporting diagnostic text.
//   - CWE-400: enforces RAM ceiling strictly during tier promotion.
// Dependencies: `serde`.
// =============================================================================

use serde::{Deserialize, Serialize};

/// Storage tier managed by `TierAutopilot` (`UNXDB-5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageTier {
    Ram,
    Nvme,
    Hdd,
}

/// Partition hotness & size telemetry fed to `TierAutopilot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionHeat {
    pub partition_id: String,
    pub bytes: u64,
    /// Count-Min Sketch estimated query hits over the sliding window.
    pub cms_hits: u64,
    /// True for random-access structures (sketches, indices) that must never land on HDD.
    pub random_access: bool,
}

/// Recommended tier assignment produced by `plan_tier_autopilot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotAssignment {
    pub partition_id: String,
    pub tier: StorageTier,
    pub reason: String,
}

/// Assigns partitions across RAM, NVMe, and HDD respecting `ram_budget_bytes` and HDD `avoid_random`.
pub fn plan_tier_autopilot(
    partitions: &[PartitionHeat],
    ram_budget_bytes: u64,
    nvme_budget_bytes: u64,
    nvme_queue_high: bool,
) -> Vec<AutopilotAssignment> {
    let mut sorted = partitions.to_vec();
    // Hottest partitions first; break ties deterministically by partition_id.
    sorted.sort_by(|a, b| b.cms_hits.cmp(&a.cms_hits).then_with(|| a.partition_id.cmp(&b.partition_id)));

    let mut ram_used = 0u64;
    let mut nvme_used = 0u64;
    let mut out = Vec::with_capacity(sorted.len());

    for p in sorted {
        let wants_ram = p.cms_hits >= 10 || (nvme_queue_high && p.random_access);
        if wants_ram && ram_used.saturating_add(p.bytes) <= ram_budget_bytes {
            ram_used += p.bytes;
            out.push(AutopilotAssignment {
                partition_id: p.partition_id,
                tier: StorageTier::Ram,
                reason: if nvme_queue_high { "promoted to RAM under NVMe queue pressure" } else { "hot CMS partition pinned in RAM" }.into(),
            });
        } else if (p.random_access || p.cms_hits >= 2) && nvme_used.saturating_add(p.bytes) <= nvme_budget_bytes {
            nvme_used += p.bytes;
            out.push(AutopilotAssignment {
                partition_id: p.partition_id,
                tier: StorageTier::Nvme,
                reason: if p.random_access { "random-access sketch/index kept off HDD" } else { "warm partition placed on NVMe" }.into(),
            });
        } else if p.random_access && ram_used.saturating_add(p.bytes) <= ram_budget_bytes {
            ram_used += p.bytes;
            out.push(AutopilotAssignment {
                partition_id: p.partition_id,
                tier: StorageTier::Ram,
                reason: "random-access fallback to RAM (avoid_random HDD rule)".into(),
            });
        } else {
            out.push(AutopilotAssignment {
                partition_id: p.partition_id,
                tier: StorageTier::Hdd,
                reason: "cold sequential archive tier".into(),
            });
        }
    }
    out
}

/// Redacts common PII & secret tokens before exporting lessons or public telemetry (`UNXDB-9`).
///
/// # Security
/// Strips emails, `Bearer ...` tokens, PEM private-key blocks, and IPv4 literals (CWE-200 / CWE-532).
pub fn redact_for_export(input: &str) -> (String, usize) {
    let mut redactions = 0usize;
    let mut out_lines = Vec::new();
    let mut in_pem = false;

    for line in input.lines() {
        if line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----") {
            in_pem = true;
            redactions += 1;
            out_lines.push("[REDACTED_PRIVATE_KEY]".to_string());
            continue;
        }
        if in_pem {
            if line.contains("-----END") && line.contains("PRIVATE KEY-----") {
                in_pem = false;
            }
            continue;
        }

        let mut tokens: Vec<String> = Vec::new();
        let mut prev_bearer = false;
        for raw_tok in line.split_whitespace() {
            if prev_bearer {
                tokens.push("[REDACTED_TOKEN]".into());
                redactions += 1;
                prev_bearer = false;
                continue;
            }
            if raw_tok.eq_ignore_ascii_case("bearer") {
                tokens.push(raw_tok.to_string());
                prev_bearer = true;
                continue;
            }
            let clean = raw_tok.trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '(' | ')' | '<' | '>'));
            let is_email = clean.contains('@') && clean.contains('.') && !clean.starts_with('@') && !clean.ends_with('@');
            let is_ipv4 = clean.parse::<std::net::Ipv4Addr>().is_ok();
            if is_email {
                tokens.push("[REDACTED_EMAIL]".into());
                redactions += 1;
            } else if is_ipv4 {
                tokens.push("[REDACTED_IP]".into());
                redactions += 1;
            } else {
                tokens.push(raw_tok.to_string());
            }
        }
        out_lines.push(tokens.join(" "));
    }
    (out_lines.join("\n"), redactions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autopilot_pins_hot_and_keeps_random_off_hdd() {
        let parts = vec![
            PartitionHeat { partition_id: "hot-sketch".into(), bytes: 64, cms_hits: 50, random_access: true },
            PartitionHeat { partition_id: "warm-index".into(), bytes: 64, cms_hits: 4, random_access: true },
            PartitionHeat { partition_id: "cold-archive".into(), bytes: 1024, cms_hits: 0, random_access: false },
        ];
        let plan = plan_tier_autopilot(&parts, 100, 128, false);
        assert_eq!(plan[0].tier, StorageTier::Ram);
        assert_eq!(plan[1].tier, StorageTier::Nvme);
        assert_eq!(plan[2].tier, StorageTier::Hdd);
    }

    #[test]
    fn redaction_compactor_strips_email_ip_bearer_and_pem() {
        let sample = "Contact alice@example.com at 10.0.0.42 with Authorization: Bearer secret123\n-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\nok";
        let (clean, count) = redact_for_export(sample);
        assert_eq!(count, 4);
        assert!(!clean.contains("alice@example.com"));
        assert!(!clean.contains("10.0.0.42"));
        assert!(!clean.contains("secret123"));
        assert!(clean.contains("[REDACTED_PRIVATE_KEY]"));
    }
}
