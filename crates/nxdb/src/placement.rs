// =============================================================================
// File: crates/nxdb/src/placement.rs
// Purpose: Storage-aware tier placement for NXDB partitions (plan row NXDB-3).
//          Given storage tiers (RAM, NVMe, SSD, HDD, network) with capacities
//          and measured/typical speeds, and partitions (category stores,
//          expert extents, adapter files) with size, access heat and access
//          pattern, decide which partition lives on which tier and predict
//          the read cost of a routed query. This is the "adapt to NVMe / SSD /
//          HDD" half of the owner's ask, as a planner the runtime can follow.
// Inputs:  `PlacementInput` (JSON from the operator or from the runtime).
// Outputs: `PlacementPlan` (assignment per partition + predicted costs).
// Trust boundaries: input JSON is operator/runtime data; validated here.
// Security controls:
//   - Input validation: counts, names and numeric ranges are bounded and
//     NaN/negative values refused (CWE-20, CWE-1284, ASVS V5.1).
//   - Resource bounds: at most MAX_PARTITIONS / MAX_TIERS, O(n log n) work
//     (CWE-400).
//   - Strain guard: a tier's planned sustained read load is capped at a
//     fraction of its measured throughput (drive safeguards DRV rows);
//     random-access partitions are kept off seek-bound tiers when possible.
// Dependencies: serde (typed JSON), crate::storage (device profiles).
// =============================================================================

use crate::storage::DeviceProfile;
use serde::{Deserialize, Serialize};

/// Hard caps on input size (CWE-400).
pub const MAX_PARTITIONS: usize = 1_000_000;
pub const MAX_TIERS: usize = 16;
const MAX_NAME: usize = 128;

/// How a partition is read when a query routes to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessPattern {
    /// Read whole, front to back (expert extents, sealed archives).
    Sequential,
    /// Many small reads (postings, B-tree pages, vector index probes).
    Random,
}

/// One storage tier the planner may place partitions on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tier {
    pub name: String,
    pub profile: DeviceProfile,
    /// Bytes this tier may use for partitions.
    pub capacity_bytes: u64,
}

/// One partition to place.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Partition {
    pub id: String,
    pub bytes: u64,
    /// Expected reads per query routed anywhere (0..=1 is the share of
    /// queries that touch it; may exceed 1 for multi-read partitions).
    pub heat: f64,
    /// Bytes actually read per touch (<= bytes). Postings read a slice; an
    /// expert extent reads all of it.
    pub bytes_per_touch: u64,
    /// Small reads per touch for Random partitions (e.g. 4 for 4 page reads).
    #[serde(default = "one")]
    pub reads_per_touch: u32,
    pub pattern: AccessPattern,
}

fn one() -> u32 {
    1
}

/// Planner input.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlacementInput {
    /// Tiers, any order; the planner sorts them by speed.
    pub tiers: Vec<Tier>,
    pub partitions: Vec<Partition>,
    /// Expected queries per second, used by the strain guard. 0 disables it.
    #[serde(default)]
    pub queries_per_sec: f64,
    /// Max share (0.05..=1.0) of a tier's throughput the plan may use.
    #[serde(default = "default_strain")]
    pub max_tier_load: f64,
}

fn default_strain() -> f64 {
    0.5
}

/// Where one partition was placed and what a touch costs there.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Assignment {
    pub partition: String,
    pub tier: String,
    /// Predicted microseconds per touch on that tier.
    pub touch_us: f64,
    /// Why it landed here (for operators).
    pub reason: String,
}

/// Planner output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlacementPlan {
    pub assignments: Vec<Assignment>,
    /// Partitions that did not fit anywhere.
    pub unplaced: Vec<String>,
    /// Expected read microseconds per query: sum(heat * touch_us).
    pub expected_query_read_us: f64,
    /// Same if everything sat on the slowest tier (baseline to compare).
    pub slowest_tier_query_read_us: f64,
    /// Bytes used per tier, same order as `tier_names`.
    pub tier_names: Vec<String>,
    pub tier_used_bytes: Vec<u64>,
    /// Planned share of each tier's throughput at `queries_per_sec`.
    pub tier_load: Vec<f64>,
    pub warnings: Vec<String>,
}

/// Validation error (message is safe to show; no internals).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanError(pub String);

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for PlanError {}

fn finite_nonneg(x: f64) -> bool {
    x.is_finite() && x >= 0.0
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_NAME && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:".contains(c))
}

/// Predicted microseconds for one touch of `p` on device `d`.
///
/// Sequential: one seek/latency + bytes / throughput.
/// Random: reads_per_touch * latency + bytes / throughput.
pub fn touch_cost_us(p: &Partition, d: &DeviceProfile) -> f64 {
    let mbps = d.seq_read_mb_s.max(1e-3);
    let transfer_us = p.bytes_per_touch as f64 / mbps; // bytes / (MB/s) = us
    match p.pattern {
        AccessPattern::Sequential => d.random_read_us + transfer_us,
        AccessPattern::Random => p.reads_per_touch.max(1) as f64 * d.random_read_us + transfer_us,
    }
}

/// Validates the input (see module security notes).
pub fn validate(input: &PlacementInput) -> Result<(), PlanError> {
    if input.tiers.is_empty() || input.tiers.len() > MAX_TIERS {
        return Err(PlanError(format!("tiers must be 1..={MAX_TIERS}")));
    }
    if input.partitions.len() > MAX_PARTITIONS {
        return Err(PlanError(format!("at most {MAX_PARTITIONS} partitions")));
    }
    if !finite_nonneg(input.queries_per_sec) {
        return Err(PlanError("queries_per_sec must be finite and >= 0".into()));
    }
    if !(input.max_tier_load.is_finite() && (0.05..=1.0).contains(&input.max_tier_load)) {
        return Err(PlanError("max_tier_load must be within 0.05..=1.0".into()));
    }
    for t in &input.tiers {
        if !valid_name(&t.name) {
            return Err(PlanError("tier name must be 1-128 chars of [A-Za-z0-9-_./:]".into()));
        }
        if !(t.profile.seq_read_mb_s.is_finite() && t.profile.seq_read_mb_s > 0.0)
            || !finite_nonneg(t.profile.random_read_us)
        {
            return Err(PlanError(format!(
                "tier {}: speeds must be finite and positive",
                t.name
            )));
        }
    }
    for p in &input.partitions {
        if !valid_name(&p.id) {
            return Err(PlanError("partition id must be 1-128 chars of [A-Za-z0-9-_./:]".into()));
        }
        if !finite_nonneg(p.heat) {
            return Err(PlanError(format!("partition {}: heat must be finite and >= 0", p.id)));
        }
        if p.bytes_per_touch > p.bytes {
            return Err(PlanError(format!("partition {}: bytes_per_touch > bytes", p.id)));
        }
    }
    Ok(())
}

/// Builds a placement plan.
///
/// Algorithm (greedy, documented as such - not optimal knapsack):
/// 1. Sort tiers fastest first by the cost of a reference 64 KiB random touch.
/// 2. Sort partitions by benefit density: heat * (cost on slowest tier -
///    cost on fastest tier) / bytes, highest first. That puts small, hot,
///    latency-sensitive partitions on RAM/NVMe first.
/// 3. Place each partition on the fastest tier with room, skipping a tier if
///    it is seek-bound (`avoid_random`) and the partition is Random, unless
///    no other tier has room (then warn), and skipping tiers whose strain
///    budget would be exceeded.
///
/// Errors: `PlanError` from `validate`.
pub fn plan(input: &PlacementInput) -> Result<PlacementPlan, PlanError> {
    validate(input)?;
    let reference = Partition {
        id: "ref".into(),
        bytes: 65_536,
        heat: 1.0,
        bytes_per_touch: 65_536,
        reads_per_touch: 1,
        pattern: AccessPattern::Random,
    };
    let mut order: Vec<usize> = (0..input.tiers.len()).collect();
    order.sort_by(|&a, &b| {
        touch_cost_us(&reference, &input.tiers[a].profile)
            .partial_cmp(&touch_cost_us(&reference, &input.tiers[b].profile))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let fastest = &input.tiers[order[0]].profile;
    let slowest = &input.tiers[*order.last().unwrap_or(&order[0])].profile;

    let mut parts: Vec<&Partition> = input.partitions.iter().collect();
    let density = |p: &Partition| -> f64 {
        let gain = (touch_cost_us(p, slowest) - touch_cost_us(p, fastest)).max(0.0);
        p.heat * gain / (p.bytes.max(1) as f64)
    };
    parts.sort_by(|a, b| density(b).partial_cmp(&density(a)).unwrap_or(std::cmp::Ordering::Equal));

    let n = input.tiers.len();
    let mut used = vec![0u64; n];
    // Planned busy-microseconds per second on each tier (strain guard).
    let mut busy_us = vec![0f64; n];
    let budget_us = input.max_tier_load * 1e6;
    let mut out = PlacementPlan {
        assignments: Vec::with_capacity(parts.len()),
        unplaced: Vec::new(),
        expected_query_read_us: 0.0,
        slowest_tier_query_read_us: 0.0,
        tier_names: input.tiers.iter().map(|t| t.name.clone()).collect(),
        tier_used_bytes: Vec::new(),
        tier_load: Vec::new(),
        warnings: Vec::new(),
    };

    for p in parts {
        out.slowest_tier_query_read_us += p.heat * touch_cost_us(p, slowest);
        let mut chosen: Option<(usize, String)> = None;
        let mut fallback: Option<usize> = None;
        for &ti in &order {
            let t = &input.tiers[ti];
            // SECURITY/robustness: checked add so huge sizes cannot wrap (CWE-190).
            let fits = used[ti].checked_add(p.bytes).is_some_and(|u| u <= t.capacity_bytes);
            if !fits {
                continue;
            }
            let cost = touch_cost_us(p, &t.profile);
            let load = input.queries_per_sec * p.heat * cost;
            if input.queries_per_sec > 0.0 && busy_us[ti] + load > budget_us {
                continue; // strain guard: keep this drive under its load cap
            }
            if p.pattern == AccessPattern::Random && t.profile.avoid_random {
                if fallback.is_none() {
                    fallback = Some(ti);
                }
                continue;
            }
            chosen = Some((ti, "fastest tier with room".into()));
            break;
        }
        if chosen.is_none() {
            if let Some(ti) = fallback {
                out.warnings.push(format!(
                    "partition {} is random-access but only fits on seek-bound tier {}",
                    p.id, input.tiers[ti].name
                ));
                chosen = Some((ti, "only tier with room (seek-bound)".into()));
            }
        }
        match chosen {
            Some((ti, reason)) => {
                let t = &input.tiers[ti];
                let cost = touch_cost_us(p, &t.profile);
                used[ti] += p.bytes;
                busy_us[ti] += input.queries_per_sec * p.heat * cost;
                out.expected_query_read_us += p.heat * cost;
                out.assignments.push(Assignment {
                    partition: p.id.clone(),
                    tier: t.name.clone(),
                    touch_us: cost,
                    reason,
                });
            }
            None => out.unplaced.push(p.id.clone()),
        }
    }
    if !out.unplaced.is_empty() {
        out.warnings
            .push(format!("{} partitions did not fit any tier", out.unplaced.len()));
    }
    out.tier_used_bytes = used;
    out.tier_load = busy_us.iter().map(|b| b / 1e6).collect();
    Ok(out)
}

/// Measured hit rate for one MoE expert extent (`NXDB-11`).
#[derive(Debug, Clone)]
pub struct MoeExpertHit {
    pub expert_id: String,
    pub bytes: u64,
    /// Measured activation/hit rate in `[0.0, 1.0]`.
    pub hit_rate: f64,
}

/// Places MoE experts across tiers using measured expert hit rates (`NXDB-11`).
///
/// Security: validates finite non-negative hit rates and delegates to `plan`
/// so size-overflow checks (CWE-190) and strain guards (NIST SC-5) apply uniformly.
pub fn plan_moe_experts(
    tiers: Vec<Tier>,
    experts: &[MoeExpertHit],
    queries_per_sec: f64,
    max_tier_load: f64,
) -> Result<PlacementPlan, PlanError> {
    let partitions = experts
        .iter()
        .map(|e| {
            if !e.hit_rate.is_finite() || e.hit_rate < 0.0 || e.hit_rate > 1.0 {
                return Err(PlanError(format!("expert {} hit_rate must be in [0, 1]", e.expert_id)));
            }
            Ok(Partition {
                id: e.expert_id.clone(),
                bytes: e.bytes,
                heat: e.hit_rate,
                bytes_per_touch: e.bytes.min(4 * 1024 * 1024),
                reads_per_touch: 1,
                pattern: AccessPattern::Sequential,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    plan(&PlacementInput {
        tiers,
        partitions,
        queries_per_sec,
        max_tier_load,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{DeviceClass, DeviceProfile};

    fn tier(name: &str, c: DeviceClass, cap: u64) -> Tier {
        Tier {
            name: name.into(),
            profile: DeviceProfile::typical(c),
            capacity_bytes: cap,
        }
    }
    fn part(id: &str, bytes: u64, heat: f64, pat: AccessPattern) -> Partition {
        Partition {
            id: id.into(),
            bytes,
            heat,
            bytes_per_touch: bytes.min(65_536),
            reads_per_touch: 4,
            pattern: pat,
        }
    }

    #[test]
    fn hot_small_partitions_go_fast_cold_go_slow() {
        let input = PlacementInput {
            tiers: vec![
                tier("hdd", DeviceClass::Hdd, 1 << 40),
                tier("nvme", DeviceClass::Nvme, 10 << 20),
            ],
            partitions: vec![
                part("hot", 4 << 20, 0.9, AccessPattern::Random),
                part("cold", 8 << 20, 0.01, AccessPattern::Sequential),
            ],
            queries_per_sec: 0.0,
            max_tier_load: 0.5,
        };
        let p = plan(&input).unwrap();
        let t = |id: &str| p.assignments.iter().find(|a| a.partition == id).unwrap().tier.clone();
        assert_eq!(t("hot"), "nvme");
        assert_eq!(t("cold"), "hdd");
        assert!(p.expected_query_read_us < p.slowest_tier_query_read_us);
    }

    #[test]
    fn random_partition_on_hdd_only_with_warning() {
        let input = PlacementInput {
            tiers: vec![tier("hdd", DeviceClass::Hdd, 1 << 30)],
            partitions: vec![part("postings", 1 << 20, 0.5, AccessPattern::Random)],
            queries_per_sec: 0.0,
            max_tier_load: 0.5,
        };
        let p = plan(&input).unwrap();
        assert_eq!(p.assignments.len(), 1);
        assert!(p.warnings.iter().any(|w| w.contains("seek-bound")));
    }

    #[test]
    fn strain_guard_moves_load_to_next_tier() {
        // 100 qps * heat 1 * ~(4*80us + 13us) on NVMe ~ 33 ms busy/s = 3.3%;
        // with an 8% cap two such partitions fit, the third spills to SSD
        // (4*100us + 131us = 5.3% there).
        let mut parts = Vec::new();
        for i in 0..3 {
            parts.push(part(&format!("p{i}"), 1 << 20, 1.0, AccessPattern::Random));
        }
        let input = PlacementInput {
            tiers: vec![
                tier("nvme", DeviceClass::Nvme, 1 << 30),
                tier("ssd", DeviceClass::Ssd, 1 << 30),
            ],
            partitions: parts,
            queries_per_sec: 100.0,
            max_tier_load: 0.08,
        };
        let p = plan(&input).unwrap();
        assert!(p.unplaced.is_empty(), "{p:?}");
        assert_eq!(p.assignments.iter().filter(|a| a.tier == "nvme").count(), 2, "{p:?}");
        assert!(p.assignments.iter().any(|a| a.tier == "ssd"), "{p:?}");
        assert!(p.tier_load.iter().all(|&l| l <= 0.08 + 1e-9));
    }

    #[test]
    fn rejects_bad_input() {
        let mut input = PlacementInput {
            tiers: vec![tier("nvme", DeviceClass::Nvme, 1 << 30)],
            partitions: vec![part("ok", 10, 0.1, AccessPattern::Sequential)],
            queries_per_sec: 0.0,
            max_tier_load: 0.5,
        };
        input.partitions[0].heat = f64::NAN;
        assert!(plan(&input).is_err());
        input.partitions[0].heat = 0.1;
        input.partitions[0].id = "../../etc/passwd\n".into();
        assert!(plan(&input).is_err());
        input.partitions[0].id = "ok".into();
        input.max_tier_load = 2.0;
        assert!(plan(&input).is_err());
        input.max_tier_load = 0.5;
        input.tiers.clear();
        assert!(plan(&input).is_err());
    }

    #[test]
    fn overflowing_sizes_do_not_wrap() {
        let input = PlacementInput {
            tiers: vec![tier("nvme", DeviceClass::Nvme, u64::MAX)],
            partitions: vec![
                Partition {
                    id: "a".into(),
                    bytes: u64::MAX,
                    heat: 0.1,
                    bytes_per_touch: 1,
                    reads_per_touch: 1,
                    pattern: AccessPattern::Sequential,
                },
                Partition {
                    id: "b".into(),
                    bytes: u64::MAX,
                    heat: 0.1,
                    bytes_per_touch: 1,
                    reads_per_touch: 1,
                    pattern: AccessPattern::Sequential,
                },
            ],
            queries_per_sec: 0.0,
            max_tier_load: 0.5,
        };
        let p = plan(&input).unwrap();
        assert_eq!(p.assignments.len(), 1);
        assert_eq!(p.unplaced.len(), 1);
    }

    #[test]
    fn nxdb11_moe_expert_placement_from_hit_rates() {
        let tiers = vec![
            tier("ram", DeviceClass::Ram, 200),
            tier("nvme", DeviceClass::Nvme, 1000),
        ];
        let experts = vec![
            MoeExpertHit {
                expert_id: "e-cold".into(),
                bytes: 100,
                hit_rate: 0.05,
            },
            MoeExpertHit {
                expert_id: "e-hot-a".into(),
                bytes: 100,
                hit_rate: 0.90,
            },
            MoeExpertHit {
                expert_id: "e-hot-b".into(),
                bytes: 100,
                hit_rate: 0.75,
            },
        ];
        let p = plan_moe_experts(tiers, &experts, 10.0, 0.5).unwrap();
        assert!(p.unplaced.is_empty());
        let tier_of = |id: &str| p.assignments.iter().find(|a| a.partition == id).unwrap().tier.clone();
        assert_eq!(tier_of("e-hot-a"), "ram");
        assert_eq!(tier_of("e-hot-b"), "ram");
        assert_eq!(tier_of("e-cold"), "nvme");
        assert!(plan_moe_experts(
            vec![tier("ram", DeviceClass::Ram, 100)],
            &[MoeExpertHit {
                expert_id: "bad".into(),
                bytes: 10,
                hit_rate: 1.5
            }],
            1.0,
            0.5
        )
        .is_err());
    }
}
