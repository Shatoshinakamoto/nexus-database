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
}
