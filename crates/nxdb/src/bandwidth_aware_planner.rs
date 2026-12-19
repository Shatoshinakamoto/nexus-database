//! Bandwidth-Aware Partition Planner for `nxdb` (Video `26oVpZpUFmg` & IBM NorthPole `JIRjEr_0W7U`):
//! Ranks memory/storage tiers by effective GB/s throughput rather than raw GB capacity,
//! with JSON device profile loading and Colibri 3-tier fallback reporting.
//!
//! Security:
//! - CWE-20 (Input Validation): rejects non-finite or negative capacities/bandwidths.
//! - CWE-22 (Path Traversal): rejects device profile paths containing `..`.
//! - CWE-400 (Resource Bounds): caps device JSON files at `1 MiB` and `1,024` devices.

use serde::{Deserialize, Serialize};
use std::path::{Component, Path};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TierDevice {
    pub id: String,
    pub capacity_gb: f64,
    pub bandwidth_gb_s: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BandwidthPlanReport {
    pub required_gb: f64,
    pub selected_tier: Option<TierDevice>,
    pub estimated_scan_ms: Option<f64>,
    pub ranked_candidates: Vec<TierDevice>,
    pub recommendation: String,
}

/// Default local multi-tier hardware profile (VRAM -> System DDR -> PCIe Gen4 NVMe -> SATA SSD).
pub fn default_host_tier_profile() -> Vec<TierDevice> {
    vec![
        TierDevice {
            id: "hot-gpu-vram-20gb".into(),
            capacity_gb: 20.0,
            bandwidth_gb_s: 800.0,
        },
        TierDevice {
            id: "warm-system-ram-64gb".into(),
            capacity_gb: 64.0,
            bandwidth_gb_s: 38.1,
        },
        TierDevice {
            id: "cold-nvme-gen4-2tb".into(),
            capacity_gb: 2000.0,
            bandwidth_gb_s: 7.0,
        },
        TierDevice {
            id: "archive-sata-ssd-4tb".into(),
            capacity_gb: 4000.0,
            bandwidth_gb_s: 0.55,
        },
    ]
}

/// Load a custom list of `TierDevice`s from a bounded JSON file on disk.
pub fn load_devices_json(path: &Path) -> Result<Vec<TierDevice>, String> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("refused devices JSON path containing '..' (CWE-22)".into());
    }
    // SECURITY (CWE-367 TOCTOU / CWE-400): cap on the read, not on a prior metadata().len().
    use std::io::Read;
    const DEVICES_JSON_CAP: u64 = 1 << 20;
    let mut raw = String::new();
    std::fs::File::open(path)
        .map_err(|_| "cannot read devices JSON file".to_string())?
        .take(DEVICES_JSON_CAP + 1)
        .read_to_string(&mut raw)
        .map_err(|_| "cannot read devices JSON file".to_string())?;
    if raw.len() as u64 > DEVICES_JSON_CAP {
        return Err("devices JSON exceeds 1 MiB cap (CWE-400)".into());
    }
    let devs: Vec<TierDevice> = serde_json::from_str(&raw).map_err(|_| "invalid devices JSON array".to_string())?;
    if devs.is_empty() || devs.len() > 1024 {
        return Err("devices JSON must contain 1..=1024 entries (CWE-20)".into());
    }
    for d in &devs {
        if !d.capacity_gb.is_finite() || d.capacity_gb <= 0.0 || !d.bandwidth_gb_s.is_finite() || d.bandwidth_gb_s <= 0.0
        {
            return Err("device capacity_gb and bandwidth_gb_s must be finite positive numbers (CWE-20)".into());
        }
    }
    Ok(devs)
}

/// Select the highest-bandwidth tier that can hold `required_gb` (even if another tier has more raw capacity).
pub fn pick_fastest_fitting_tier(devices: &[TierDevice], required_gb: f64) -> Option<&TierDevice> {
    if !required_gb.is_finite() || required_gb <= 0.0 {
        return None;
    }
    devices
        .iter()
        .filter(|d| d.capacity_gb >= required_gb)
        .max_by(|a, b| a.bandwidth_gb_s.total_cmp(&b.bandwidth_gb_s))
}

/// Build a full bandwidth-first placement plan report for CLI / MCP callers.
pub fn plan_bandwidth_tiers(devices: &[TierDevice], required_gb: f64) -> Result<BandwidthPlanReport, String> {
    if !required_gb.is_finite() || required_gb <= 0.0 {
        return Err("required_gb must be a positive finite number (CWE-20)".into());
    }
    let mut ranked: Vec<TierDevice> = devices.to_vec();
    ranked.sort_by(|a, b| b.bandwidth_gb_s.total_cmp(&a.bandwidth_gb_s));
    let selected = pick_fastest_fitting_tier(&ranked, required_gb).cloned();
    let estimated_scan_ms = selected
        .as_ref()
        .map(|d| (required_gb / d.bandwidth_gb_s.max(0.001)) * 1000.0);
    let recommendation = match &selected {
        Some(d) => format!(
            "Place {:.2} GB working set on '{}' ({:.1} GB/s, {:.2} ms full-pass scan).",
            required_gb,
            d.id,
            d.bandwidth_gb_s,
            estimated_scan_ms.unwrap_or(0.0)
        ),
        None => format!(
            "No single tier holds {:.2} GB; split across 3-tier Hot-GPU / Warm-RAM / Cold-NVMe-Engram.",
            required_gb
        ),
    };
    Ok(BandwidthPlanReport {
        required_gb,
        selected_tier: selected,
        estimated_scan_ms,
        ranked_candidates: ranked,
        recommendation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_devices_json_rejects_a_file_over_the_cap() {
        // SECURITY (CWE-367/400): the cap is enforced on the read, so an oversized file is refused
        // even though the function no longer trusts a prior metadata() stat.
        let dir = std::env::temp_dir().join(format!("nxdb_bw_cap_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("devices.json");
        // Just over the 1 MiB cap: a valid JSON array opener followed by filler.
        let mut big = String::from("[\n");
        big.push_str(&" ".repeat((1 << 20) + 16));
        std::fs::write(&path, big.as_bytes()).unwrap();
        let err = load_devices_json(&path).unwrap_err();
        assert!(err.contains("1 MiB cap"), "oversized devices JSON must be refused, got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn picks_smaller_higher_bandwidth_tier_over_larger_slower_tier() {
        let devs = vec![
            TierDevice {
                id: "ram-128gb-slow".into(),
                capacity_gb: 128.0,
                bandwidth_gb_s: 38.0,
            },
            TierDevice {
                id: "vram-12gb-fast".into(),
                capacity_gb: 12.0,
                bandwidth_gb_s: 360.0,
            },
            TierDevice {
                id: "vram-16gb-narrow".into(),
                capacity_gb: 16.0,
                bandwidth_gb_s: 288.0,
            },
        ];
        let best = pick_fastest_fitting_tier(&devs, 10.0).unwrap();
        assert_eq!(best.id, "vram-12gb-fast");

        let plan = plan_bandwidth_tiers(&devs, 10.0).unwrap();
        assert_eq!(plan.selected_tier.unwrap().id, "vram-12gb-fast");
        assert!(plan.estimated_scan_ms.unwrap() < 40.0);
    }
}
