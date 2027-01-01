// =============================================================================
// File: crates/nxdb/src/four_bucket_ram_guard.rs
// Purpose: Honest 4-bucket KV memory accounting (`weights`, `ssm`, `hot_kv`,
//          `cold_ssd` with checked u64 overflow, `HKV/issues/1`), `FLM-05`
//          1024 MiB free OS RAM floor guard, and `DRV-13` 16 GiB NVMe
//          write-buffer floor check.
// Inputs:  `KvFourBuckets`, `HostFloorSnapshot`, optional batch telemetry.
// Outputs: Checked byte totals, typed refusal errors, and `GuardDecision`.
// Trust boundaries: caller-supplied telemetry numbers; validated fail-closed.
// Security controls: checked arithmetic (CWE-190), input validation (CWE-20),
//                    fail-closed floor enforcement (CWE-636 / NIST SC-5); no I/O.
// Dependencies: serde only.
// =============================================================================

use serde::{Deserialize, Serialize};

/// Canonical schema id for shared physics telemetry checks.
pub const PHYSICS_TELEMETRY_SCHEMA: &str = "nexus.physics_telemetry.v1";
/// `FLM-05`: minimum free OS RAM required before admitting/continuing hot KV allocation.
pub const MIN_FREE_OS_RAM_MIB: u64 = 1024;
/// `DRV-13`: minimum free NVMe write-buffer space required before unthrottled cold paging.
pub const NVME_MIN_WRITE_BUFFER_GIB: u64 = 16;
/// `M/G/1` knee utilization threshold (`rho >= 0.8` triggers load shedding).
pub const RHO_LOAD_SHED_THRESHOLD: f64 = 0.8;
/// Default squared coefficient of variation (`C_s^2`) for `M/G/1` queuing checks.
pub const MG1_CS2_DEFAULT: f64 = 5.06;
/// Host RAM threshold above which the scaled elastic floor rises from 1536 MiB to 2048 MiB.
pub const LARGE_HOST_RAM_THRESHOLD_MIB: u64 = 24_576;
/// Scaled OS RAM floor for `< 24 GiB` hosts (clean-room elastic sizing, Apache-2.0 `ferrous-llm`).
pub const SCALED_FLOOR_SMALL_HOST_MIB: u64 = 1_536;
/// Scaled OS RAM floor for `>= 24 GiB` hosts (clean-room elastic sizing, Apache-2.0 `ferrous-llm`).
pub const SCALED_FLOOR_LARGE_HOST_MIB: u64 = 2_048;
/// Additional transient headroom kept above the OS RAM reserve when sizing elastic cache slots.
pub const ELASTIC_HEADROOM_MARGIN_MIB: u64 = 384;
/// Extra OS free-RAM cushion that forces immediate shrink even inside normal slack hysteresis.
pub const ELASTIC_PRESSURE_MARGIN_MIB: u64 = 256;
/// Minimum slack delta before shrinking elastic slots during normal OS jitter.
pub const ELASTIC_SHRINK_SLACK_BYTES: u64 = 128 * 1024 * 1024;
/// Minimum slack delta before growing elastic slots during normal OS jitter.
pub const ELASTIC_GROW_SLACK_BYTES: u64 = 192 * 1024 * 1024;
const MIB_BYTES: u64 = 1024 * 1024;

/// Honest 4-bucket memory accounting following `ashhart/HKV/issues/1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KvFourBuckets {
    /// Model weights resident in RAM/VRAM (bytes).
    pub weights: u64,
    /// SSM / linear-attention recurrent state (bytes).
    pub ssm: u64,
    /// Active hot decode KV cache in RAM/VRAM (bytes).
    pub hot_kv: u64,
    /// Cold paged KV bytes on NVMe/SSD (bytes).
    pub cold_ssd: u64,
}

/// Machine floor inputs for `FLM-05` and `DRV-13` admission checks.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFloorSnapshot {
    /// Current free OS RAM in MiB (`FLM-05` floor: 1024 MiB).
    pub free_os_ram_mib: u64,
    /// Current free NVMe write-buffer space in GiB (`DRV-13` floor: 16 GiB).
    pub nvme_free_gib: u64,
    /// Measured utilization `rho` in `[0.0, 1.0)` for `M/G/1` load shedding.
    pub utilization_rho: f64,
    /// Squared coefficient of variation (`C_s^2`), must be finite and `>= 0.0`.
    pub cs2: f64,
}

/// Result of evaluating 4-bucket accounting and host floor guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardVerdict {
    /// Sum of `weights + ssm + hot_kv` (bytes).
    pub live_ram_bytes: u64,
    /// Sum of all 4 buckets (`weights + ssm + hot_kv + cold_ssd`, bytes).
    pub total_kv_bytes: u64,
    /// True when `utilization_rho >= 0.8` (HTTP 429 / backpressure).
    pub load_shed_429: bool,
    /// True when `free_os_ram_mib < 1024` (`FLM-05` pause required).
    pub flm05_paused: bool,
    /// True when `nvme_free_gib < 16` (`DRV-13` write-buffer throttle required).
    pub nvme_throttle: bool,
}

/// Deterministic error codes for 4-bucket and floor validation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardError {
    ZeroWeights,
    MissingHotKvForColdSsd,
    ByteOverflow,
    InvalidUtilization,
    InvalidCs2,
    Flm05RamFloorBreach,
    NvmeWriteBufferBelow16Gib,
    InvalidSlotGeometry,
}

impl KvFourBuckets {
    /// Validates honesty rules so SSD-backed runs cannot hide RAM/VRAM buckets.
    pub fn validate_honest(&self) -> Result<(), GuardError> {
        if self.weights == 0 {
            return Err(GuardError::ZeroWeights);
        }
        if self.cold_ssd > 0 && self.hot_kv == 0 {
            return Err(GuardError::MissingHotKvForColdSsd);
        }
        Ok(())
    }

    /// Checked sum of live RAM/VRAM buckets (`weights + ssm + hot_kv`).
    pub fn live_ram_bytes_checked(&self) -> Result<u64, GuardError> {
        self.weights
            .checked_add(self.ssm)
            .and_then(|v| v.checked_add(self.hot_kv))
            .ok_or(GuardError::ByteOverflow)
    }

    /// Checked sum of all four buckets (`weights + ssm + hot_kv + cold_ssd`).
    pub fn total_bytes_checked(&self) -> Result<u64, GuardError> {
        self.live_ram_bytes_checked()?
            .checked_add(self.cold_ssd)
            .ok_or(GuardError::ByteOverflow)
    }
}

/// Checks `FLM-05` (`>= 1024 MiB` free OS RAM).
pub fn check_flm05_ram_floor(free_os_ram_mib: u64) -> Result<(), GuardError> {
    if free_os_ram_mib < MIN_FREE_OS_RAM_MIB {
        return Err(GuardError::Flm05RamFloorBreach);
    }
    Ok(())
}

/// Checks `DRV-13` (`>= 16 GiB` free NVMe write-buffer space).
pub fn check_drv13_nvme_floor(nvme_free_gib: u64) -> Result<(), GuardError> {
    if nvme_free_gib < NVME_MIN_WRITE_BUFFER_GIB {
        return Err(GuardError::NvmeWriteBufferBelow16Gib);
    }
    Ok(())
}

/// Checks that `Dory 2.0` loop counts within a batch are homogeneous (non-empty, all equal).
pub fn is_k_pool_homogeneous(loop_counts: &[u32]) -> bool {
    let Some((&first, rest)) = loop_counts.split_first() else {
        return false;
    };
    first > 0 && rest.iter().all(|&k| k == first)
}

/// Evaluates all 4-bucket honesty, overflow, `FLM-05`, `DRV-13`, and `M/G/1` knee checks.
pub fn evaluate_guard(buckets: &KvFourBuckets, host: &HostFloorSnapshot) -> Result<GuardVerdict, GuardError> {
    if !host.utilization_rho.is_finite() || host.utilization_rho < 0.0 || host.utilization_rho > 1.0 {
        return Err(GuardError::InvalidUtilization);
    }
    if !host.cs2.is_finite() || host.cs2 < 0.0 {
        return Err(GuardError::InvalidCs2);
    }
    buckets.validate_honest()?;
    let live_ram_bytes = buckets.live_ram_bytes_checked()?;
    let total_kv_bytes = buckets.total_bytes_checked()?;
    Ok(GuardVerdict {
        live_ram_bytes,
        total_kv_bytes,
        load_shed_429: host.utilization_rho >= RHO_LOAD_SHED_THRESHOLD,
        flm05_paused: check_flm05_ram_floor(host.free_os_ram_mib).is_err(),
        nvme_throttle: check_drv13_nvme_floor(host.nvme_free_gib).is_err(),
    })
}

/// Strict admission gate: refuses when `FLM-05` or `DRV-13` floors are breached,
/// or when the 4-bucket total overflows or fails honesty validation.
pub fn admit_allocation(
    buckets: &KvFourBuckets,
    additional_bytes: u64,
    host: &HostFloorSnapshot,
) -> Result<u64, GuardError> {
    let verdict = evaluate_guard(buckets, host)?;
    if verdict.flm05_paused {
        return Err(GuardError::Flm05RamFloorBreach);
    }
    if verdict.nvme_throttle {
        return Err(GuardError::NvmeWriteBufferBelow16Gib);
    }
    verdict
        .total_kv_bytes
        .checked_add(additional_bytes)
        .ok_or(GuardError::ByteOverflow)
}

/// Returns a host-scaled free OS RAM floor (`1536 MiB` below `24 GiB`, `2048 MiB` at/above `24 GiB`),
/// always at least `MIN_FREE_OS_RAM_MIB` (`FLM-05`).
///
/// Clean-room policy inspired by Apache-2.0 `ferrous-llm` `src/elastic.rs` (v0.5.0).
pub fn scaled_host_ram_floor_mib(total_os_ram_mib: u64) -> u64 {
    let floor = if total_os_ram_mib >= LARGE_HOST_RAM_THRESHOLD_MIB {
        SCALED_FLOOR_LARGE_HOST_MIB
    } else {
        SCALED_FLOOR_SMALL_HOST_MIB
    };
    floor.max(MIN_FREE_OS_RAM_MIB)
}

/// Inputs for hysteresis-bounded elastic cache slot budgeting.
///
/// Unfilled slots (`current_slots - populated_slots`) are treated as future liabilities, never as
/// additional free OS RAM — only `populated_slots * slot_bytes` counts as recoverable memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElasticBudgetInput {
    pub free_os_ram_mib: u64,
    pub reserve_ram_mib: u64,
    pub slot_bytes: u64,
    pub current_slots: u64,
    pub populated_slots: u64,
    pub floor_slots: u64,
    pub max_slots: u64,
    /// Optional hard byte cap (`0` means unbounded beyond `max_slots` and host allowance).
    pub cap_bytes: u64,
}

/// Action recommended by [`plan_elastic_cache_slots`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElasticAction {
    Grow,
    Shrink,
    Hold,
}

/// Deterministic decision from [`plan_elastic_cache_slots`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElasticBudgetDecision {
    pub action: ElasticAction,
    pub target_slots: u64,
    pub recoverable_bytes: u64,
    pub allowance_bytes: u64,
    pub effective_reserve_mib: u64,
}

/// Plans an elastic cache slot count with asymmetric grow/shrink hysteresis and fail-closed `FLM-05`
/// reserve clamping. Clean-room pure arithmetic inspired by Apache-2.0 `ferrous-llm`
/// `src/tiered/elastic.rs` (v0.5.0).
pub fn plan_elastic_cache_slots(input: &ElasticBudgetInput) -> Result<ElasticBudgetDecision, GuardError> {
    if input.slot_bytes == 0 || input.populated_slots > input.current_slots {
        return Err(GuardError::InvalidSlotGeometry);
    }
    let effective_reserve_mib = input.reserve_ram_mib.max(MIN_FREE_OS_RAM_MIB);
    let recoverable_bytes = input
        .populated_slots
        .checked_mul(input.slot_bytes)
        .ok_or(GuardError::ByteOverflow)?;
    let current_bytes = input
        .current_slots
        .checked_mul(input.slot_bytes)
        .ok_or(GuardError::ByteOverflow)?;
    let free_bytes = input
        .free_os_ram_mib
        .checked_mul(MIB_BYTES)
        .ok_or(GuardError::ByteOverflow)?;
    let available = free_bytes
        .checked_add(recoverable_bytes)
        .ok_or(GuardError::ByteOverflow)?;
    let reserve_with_headroom_bytes = effective_reserve_mib
        .checked_add(ELASTIC_HEADROOM_MARGIN_MIB)
        .and_then(|mib| mib.checked_mul(MIB_BYTES))
        .ok_or(GuardError::ByteOverflow)?;
    let allowance_raw = available.saturating_sub(reserve_with_headroom_bytes);
    let allowance_bytes = if input.cap_bytes == 0 {
        allowance_raw
    } else {
        allowance_raw.min(input.cap_bytes)
    };
    let desired = (allowance_bytes / input.slot_bytes)
        .min(input.max_slots)
        .max(input.floor_slots.min(input.current_slots));
    let slack = allowance_bytes.abs_diff(current_bytes);
    let under_pressure = input.free_os_ram_mib < effective_reserve_mib.saturating_add(ELASTIC_PRESSURE_MARGIN_MIB);
    let (action, target_slots) =
        if desired < input.current_slots && (slack > ELASTIC_SHRINK_SLACK_BYTES || under_pressure) {
            (ElasticAction::Shrink, desired)
        } else if desired > input.current_slots && slack > ELASTIC_GROW_SLACK_BYTES {
            (ElasticAction::Grow, desired)
        } else {
            (ElasticAction::Hold, input.current_slots)
        };
    Ok(ElasticBudgetDecision {
        action,
        target_slots,
        recoverable_bytes,
        allowance_bytes,
        effective_reserve_mib,
    })
}

/// Computes the next power-of-two elastic buffer/window capacity: grows immediately on demand and
/// shrinks by at least half only when `allow_shrink` is true (e.g., on session reset).
/// Clean-room helper inspired by Apache-2.0 `ferrous-llm` `src/elastic.rs` (v0.5.0).
pub fn next_elastic_window_capacity(
    current: u64,
    required: u64,
    min_initial: u64,
    limit: u64,
    allow_shrink: bool,
) -> u64 {
    let base = required.max(min_initial).max(1);
    let rounded = base.checked_next_power_of_two().unwrap_or(limit.max(current));
    let bounded = rounded.min(limit.max(min_initial.min(current)));
    if bounded > current || (allow_shrink && bounded <= current / 2) {
        bounded
    } else {
        current
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_buckets() -> KvFourBuckets {
        // Matches docs/standards/fixtures/cross-language-contracts-v1.json physics_telemetry_v1.healthy_case
        KvFourBuckets {
            weights: 2_147_483_648,
            ssm: 33_554_432,
            hot_kv: 268_435_456,
            cold_ssd: 1_073_741_824,
        }
    }

    fn healthy_host() -> HostFloorSnapshot {
        HostFloorSnapshot {
            free_os_ram_mib: 4096,
            nvme_free_gib: 64,
            utilization_rho: 0.55,
            cs2: MG1_CS2_DEFAULT,
        }
    }

    #[test]
    fn healthy_four_bucket_contract_vector() {
        let v = evaluate_guard(&healthy_buckets(), &healthy_host()).expect("healthy");
        assert_eq!(v.total_kv_bytes, 3_523_215_360);
        assert_eq!(v.live_ram_bytes, 2_449_473_536);
        assert!(!v.load_shed_429);
        assert!(!v.flm05_paused);
        assert!(!v.nvme_throttle);
        assert!(is_k_pool_homogeneous(&[2, 2, 2]));
        assert_eq!(
            admit_allocation(&healthy_buckets(), 4096, &healthy_host()),
            Ok(3_523_219_456)
        );
    }

    #[test]
    fn rejects_overflow_and_dishonest_buckets() {
        let overflow = KvFourBuckets {
            weights: u64::MAX,
            ssm: 1,
            hot_kv: 0,
            cold_ssd: 0,
        };
        assert_eq!(overflow.live_ram_bytes_checked(), Err(GuardError::ByteOverflow));
        assert_eq!(
            evaluate_guard(&overflow, &healthy_host()),
            Err(GuardError::ByteOverflow)
        );

        let cold_overflow = KvFourBuckets {
            weights: u64::MAX - 2,
            ssm: 1,
            hot_kv: 1,
            cold_ssd: 1,
        };
        assert_eq!(cold_overflow.total_bytes_checked(), Err(GuardError::ByteOverflow));

        let zero_weights = KvFourBuckets {
            weights: 0,
            ssm: 10,
            hot_kv: 10,
            cold_ssd: 0,
        };
        assert_eq!(
            evaluate_guard(&zero_weights, &healthy_host()),
            Err(GuardError::ZeroWeights)
        );

        let hidden_hot_kv = KvFourBuckets {
            weights: 1024,
            ssm: 0,
            hot_kv: 0,
            cold_ssd: 4096,
        };
        assert_eq!(
            evaluate_guard(&hidden_hot_kv, &healthy_host()),
            Err(GuardError::MissingHotKvForColdSsd)
        );
    }

    #[test]
    fn enforces_flm05_drv13_mg1_and_k_pool_negative_vectors() {
        let mut h = healthy_host();
        h.utilization_rho = 0.82;
        assert!(evaluate_guard(&healthy_buckets(), &h).unwrap().load_shed_429);

        let mut h = healthy_host();
        h.free_os_ram_mib = 512;
        assert!(evaluate_guard(&healthy_buckets(), &h).unwrap().flm05_paused);
        assert_eq!(
            admit_allocation(&healthy_buckets(), 1, &h),
            Err(GuardError::Flm05RamFloorBreach)
        );

        let mut h = healthy_host();
        h.nvme_free_gib = 12;
        assert!(evaluate_guard(&healthy_buckets(), &h).unwrap().nvme_throttle);
        assert_eq!(
            admit_allocation(&healthy_buckets(), 1, &h),
            Err(GuardError::NvmeWriteBufferBelow16Gib)
        );

        assert_eq!(check_flm05_ram_floor(1024), Ok(()));
        assert_eq!(check_flm05_ram_floor(1023), Err(GuardError::Flm05RamFloorBreach));
        assert_eq!(check_drv13_nvme_floor(16), Ok(()));
        assert_eq!(check_drv13_nvme_floor(15), Err(GuardError::NvmeWriteBufferBelow16Gib));

        assert!(!is_k_pool_homogeneous(&[2, 4, 2]));
        assert!(!is_k_pool_homogeneous(&[]));
        assert!(!is_k_pool_homogeneous(&[0, 0]));
    }

    #[test]
    fn rejects_non_finite_host_metrics() {
        let mut h = healthy_host();
        h.utilization_rho = f64::NAN;
        assert_eq!(
            evaluate_guard(&healthy_buckets(), &h),
            Err(GuardError::InvalidUtilization)
        );
        h.utilization_rho = 0.5;
        h.cs2 = -1.0;
        assert_eq!(evaluate_guard(&healthy_buckets(), &h), Err(GuardError::InvalidCs2));
    }

    #[test]
    fn elastic_cache_budget_handles_unfilled_liabilities_hysteresis_and_flm05_clamp() {
        assert_eq!(scaled_host_ram_floor_mib(8_192), 1_536);
        assert_eq!(scaled_host_ram_floor_mib(24_575), 1_536);
        assert_eq!(scaled_host_ram_floor_mib(24_576), 2_048);
        assert_eq!(scaled_host_ram_floor_mib(65_536), 2_048);

        let slot = 16 * MIB_BYTES;
        // 32 slots allocated, 32 populated (512 MiB recoverable). Reserve 1536 + 384 = 1920 MiB.
        // free = 2432 MiB => available = 2944 MiB => allowance = 1024 MiB (64 slots);
        // slack vs 512 MiB is 512 MiB > 192 MiB => Grow.
        let grow = plan_elastic_cache_slots(&ElasticBudgetInput {
            free_os_ram_mib: 2_432,
            reserve_ram_mib: 1_536,
            slot_bytes: slot,
            current_slots: 32,
            populated_slots: 32,
            floor_slots: 16,
            max_slots: 128,
            cap_bytes: 0,
        })
        .unwrap();
        assert_eq!(grow.action, ElasticAction::Grow);
        assert_eq!(grow.target_slots, 64);

        // Same free RAM, 0 populated slots => unfilled slots do NOT count as recoverable RAM.
        // available = 2432 MiB => allowance = 512 MiB = 32 slots => Hold (not Grow).
        let empty_hold = plan_elastic_cache_slots(&ElasticBudgetInput {
            free_os_ram_mib: 2_432,
            reserve_ram_mib: 1_536,
            slot_bytes: slot,
            current_slots: 32,
            populated_slots: 0,
            floor_slots: 16,
            max_slots: 128,
            cap_bytes: 0,
        })
        .unwrap();
        assert_eq!(empty_hold.action, ElasticAction::Hold);
        assert_eq!(empty_hold.recoverable_bytes, 0);
        assert_eq!(empty_hold.target_slots, 32);

        // Hard byte cap clamps growth cleanly.
        let capped = plan_elastic_cache_slots(&ElasticBudgetInput {
            free_os_ram_mib: 5_200,
            reserve_ram_mib: 1_536,
            slot_bytes: slot,
            current_slots: 32,
            populated_slots: 32,
            floor_slots: 16,
            max_slots: 128,
            cap_bytes: 1_024 * MIB_BYTES,
        })
        .unwrap();
        assert_eq!(capped.action, ElasticAction::Grow);
        assert_eq!(capped.target_slots, 64);

        // Pressure shrink triggers immediately when free RAM drops below reserve + 256 MiB.
        let shrink = plan_elastic_cache_slots(&ElasticBudgetInput {
            free_os_ram_mib: 1_700,
            reserve_ram_mib: 1_536,
            slot_bytes: slot,
            current_slots: 32,
            populated_slots: 32,
            floor_slots: 16,
            max_slots: 128,
            cap_bytes: 0,
        })
        .unwrap();
        assert_eq!(shrink.action, ElasticAction::Shrink);
        assert_eq!(shrink.target_slots, 18);

        // Floor prevents shrinking below floor_slots (bounded by current_slots).
        let floored = plan_elastic_cache_slots(&ElasticBudgetInput {
            free_os_ram_mib: 512,
            reserve_ram_mib: 1_536,
            slot_bytes: slot,
            current_slots: 32,
            populated_slots: 16,
            floor_slots: 16,
            max_slots: 128,
            cap_bytes: 0,
        })
        .unwrap();
        assert_eq!(floored.action, ElasticAction::Shrink);
        assert_eq!(floored.target_slots, 16);

        // Caller reserve below FLM-05 (1024 MiB) is clamped up fail-closed.
        let clamped = plan_elastic_cache_slots(&ElasticBudgetInput {
            free_os_ram_mib: 2_048,
            reserve_ram_mib: 256,
            slot_bytes: slot,
            current_slots: 32,
            populated_slots: 32,
            floor_slots: 16,
            max_slots: 128,
            cap_bytes: 0,
        })
        .unwrap();
        assert_eq!(clamped.effective_reserve_mib, MIN_FREE_OS_RAM_MIB);

        // Invalid geometry and overflow rejected cleanly.
        assert_eq!(
            plan_elastic_cache_slots(&ElasticBudgetInput {
                free_os_ram_mib: 2_048,
                reserve_ram_mib: 1_536,
                slot_bytes: 0,
                current_slots: 10,
                populated_slots: 0,
                floor_slots: 1,
                max_slots: 10,
                cap_bytes: 0,
            }),
            Err(GuardError::InvalidSlotGeometry)
        );
        assert_eq!(
            plan_elastic_cache_slots(&ElasticBudgetInput {
                free_os_ram_mib: 2_048,
                reserve_ram_mib: 1_536,
                slot_bytes: slot,
                current_slots: 4,
                populated_slots: 5,
                floor_slots: 1,
                max_slots: 10,
                cap_bytes: 0,
            }),
            Err(GuardError::InvalidSlotGeometry)
        );
        assert_eq!(
            plan_elastic_cache_slots(&ElasticBudgetInput {
                free_os_ram_mib: u64::MAX,
                reserve_ram_mib: 1_536,
                slot_bytes: slot,
                current_slots: 1,
                populated_slots: 1,
                floor_slots: 1,
                max_slots: 10,
                cap_bytes: 0,
            }),
            Err(GuardError::ByteOverflow)
        );
    }

    #[test]
    fn elastic_window_capacity_grows_on_demand_and_shrinks_only_on_reset() {
        assert_eq!(next_elastic_window_capacity(1_024, 15, 1_024, 64_000, true), 1_024);
        assert_eq!(next_elastic_window_capacity(1_024, 1_024, 1_024, 64_000, false), 1_024);
        assert_eq!(next_elastic_window_capacity(1_024, 1_025, 1_024, 64_000, false), 2_048);
        assert_eq!(next_elastic_window_capacity(1_024, 11_133, 1_024, 64_000, true), 16_384);
        assert_eq!(
            next_elastic_window_capacity(32_768, 32_769, 1_024, 64_000, false),
            64_000
        );
        assert_eq!(next_elastic_window_capacity(64_000, 500, 1_024, 64_000, false), 64_000);
        assert_eq!(next_elastic_window_capacity(64_000, 500, 1_024, 64_000, true), 1_024);
        assert_eq!(next_elastic_window_capacity(256, 32, 1_024, 128, true), 256);
    }
}
