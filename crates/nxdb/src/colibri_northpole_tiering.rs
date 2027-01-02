//! Colibri 3-Tier Hierarchical Expert Residency (Hot GPU -> Warm RAM -> Cold NVMe),
//! IBM NorthPole Load-Once Locality & Batch-Amortized Bandwidth Math, Whitepaper v5/v6
//! `I(B, T)` roofline analysis (§2.14), and Smith Chart `|Γ|` impedance gating (§3.2).

use serde::{Deserialize, Serialize};

/// Upper `|Γ|` bound for a well-matched link (`VSWR <= 2:1`, `0.5 <= z <= 2.0`).
pub const SMITH_MATCHED_MAX_GAMMA: f64 = 1.0 / 3.0;
/// Lower `|Γ|` bound for severe mismatch / fetch stall risk (`z >= 5.0` when `Γ > 0`).
pub const SMITH_MISMATCH_MIN_GAMMA: f64 = 2.0 / 3.0;
/// Relative tolerance band around the roofline ridge point treated as balanced.
const RIDGE_BALANCE_TOL: f64 = 1e-6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartitionResidency {
    HotGpuVram,
    WarmPinnedRam,
    ColdNvmeStream,
}

/// Roofline regime comparing arithmetic intensity `I(B, T)` to `I_ridge = P_peak / B_mem`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RooflineRegime {
    ComputeBound,
    MemoryOrSsdBound,
    Balanced,
}

/// Symmetric Smith Chart reflection band derived from `|Γ|`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpedanceBand {
    Matched,
    ModerateMismatch,
    Mismatched,
}

/// Combined placement status returned by [`advise_tier_placement`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlacementStatus {
    ComputeBound,
    MemoryOrSsdBound,
    ImpedanceMismatchedStallRisk,
}

/// Inputs for batch-amortized `I(B, T)` roofline evaluation (Whitepaper v5 §2.14).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RooflineInput {
    pub batch_size: u64,
    pub seq_len_tokens: u64,
    pub active_params: f64,
    pub bytes_per_active_param: f64,
    pub hot_kv_bytes_per_token: f64,
    pub peak_flops_per_sec: f64,
    pub mem_bandwidth_bytes_per_sec: f64,
    pub efficiency: f64,
}

/// Deterministic roofline evaluation summary.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RooflineReport {
    pub flops: f64,
    pub bytes_moved: f64,
    pub intensity_flops_per_byte: f64,
    pub ridge_point_flops_per_byte: f64,
    pub effective_flops_per_sec: f64,
    pub effective_tokens_per_sec: f64,
    pub regime: RooflineRegime,
}

/// Smith Chart reflection evaluation between load (`Z_L = T_fetch`) and source (`Z_0 = T_compute`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SmithImpedanceReport {
    /// Signed reflection coefficient `(Z_L - Z_0) / (Z_L + Z_0)` in `[-1.0, 1.0]`.
    pub gamma_signed: f64,
    /// Reflection magnitude `|Γ|` in `[0.0, 1.0]`.
    pub gamma_abs: f64,
    pub band: ImpedanceBand,
    /// True only when fetch latency severely exceeds compute time (`gamma_signed >= 2/3`).
    pub fetch_stall_risk: bool,
}

/// Input request for [`advise_tier_placement`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TierAdviceRequest {
    pub hits_per_min: u64,
    pub partition_bytes: u64,
    pub free_vram_bytes: u64,
    pub free_ram_bytes: u64,
    pub roofline: RooflineInput,
    pub fetch_time_ms: f64,
    pub compute_time_ms: f64,
}

/// Explicit tier placement advice combining Colibri residency, roofline, and Smith Chart `|Γ|`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TierPlacementAdvice {
    pub base_residency: PartitionResidency,
    pub recommended_residency: PartitionResidency,
    pub status: PlacementStatus,
    pub roofline: RooflineReport,
    pub impedance: SmithImpedanceReport,
    pub reason: &'static str,
}

/// Compute per-user amortized byte movement when `batch_users` share one weight/partition read.
pub fn amortized_partition_bytes(partition_bytes: u64, batch_users: usize) -> u64 {
    partition_bytes / (batch_users.max(1) as u64)
}

/// Place a partition into Hot GPU, Warm RAM, or Cold NVMe based on access heat & tier budgets.
pub fn choose_colibri_residency(
    hits_per_min: u64,
    partition_bytes: u64,
    free_vram_bytes: u64,
    free_ram_bytes: u64,
) -> PartitionResidency {
    if hits_per_min >= 50 && partition_bytes <= free_vram_bytes {
        PartitionResidency::HotGpuVram
    } else if hits_per_min >= 10 && partition_bytes <= free_ram_bytes {
        PartitionResidency::WarmPinnedRam
    } else {
        PartitionResidency::ColdNvmeStream
    }
}

/// Compute arithmetic intensity `I = FLOPs / bytes_moved` with explicit finite and positive-byte bounds.
pub fn arithmetic_intensity(flops: f64, bytes_moved: f64) -> Result<f64, &'static str> {
    if !flops.is_finite() || flops < 0.0 {
        return Err("flops must be finite and >= 0");
    }
    if !bytes_moved.is_finite() || bytes_moved <= 0.0 {
        return Err("bytes_moved must be finite and > 0");
    }
    let intensity = flops / bytes_moved;
    if !intensity.is_finite() {
        return Err("arithmetic intensity overflow");
    }
    Ok(intensity)
}

/// Compute batch-amortized arithmetic intensity `I(B, T)` (Whitepaper v5 §2.14):
/// `I(B, T) = (2 * B * N_act) / (b * N_act + B * T * d_kv_hot)`.
pub fn batch_arithmetic_intensity(
    batch_size: u64,
    seq_len_tokens: u64,
    active_params: f64,
    bytes_per_active_param: f64,
    hot_kv_bytes_per_token: f64,
) -> Result<f64, &'static str> {
    if batch_size == 0 {
        return Err("batch_size must be >= 1");
    }
    if !active_params.is_finite() || active_params <= 0.0 {
        return Err("active_params must be finite and > 0");
    }
    if !bytes_per_active_param.is_finite() || bytes_per_active_param <= 0.0 {
        return Err("bytes_per_active_param must be finite and > 0");
    }
    if !hot_kv_bytes_per_token.is_finite() || hot_kv_bytes_per_token < 0.0 {
        return Err("hot_kv_bytes_per_token must be finite and >= 0");
    }
    let b = batch_size as f64;
    let t = seq_len_tokens as f64;
    let flops = 2.0 * b * active_params;
    let weight_bytes = bytes_per_active_param * active_params;
    let kv_bytes = b * t * hot_kv_bytes_per_token;
    let bytes_moved = weight_bytes + kv_bytes;
    arithmetic_intensity(flops, bytes_moved)
}

/// Evaluate `I(B, T)` against the hardware ridge point `I_ridge = P_peak / B_mem`.
pub fn evaluate_roofline(input: &RooflineInput) -> Result<RooflineReport, &'static str> {
    if !input.peak_flops_per_sec.is_finite() || input.peak_flops_per_sec <= 0.0 {
        return Err("peak_flops_per_sec must be finite and > 0");
    }
    if !input.mem_bandwidth_bytes_per_sec.is_finite() || input.mem_bandwidth_bytes_per_sec <= 0.0 {
        return Err("mem_bandwidth_bytes_per_sec must be finite and > 0");
    }
    if !input.efficiency.is_finite() || !(0.0 < input.efficiency && input.efficiency <= 1.0) {
        return Err("efficiency must be finite in (0, 1]");
    }
    let intensity = batch_arithmetic_intensity(
        input.batch_size,
        input.seq_len_tokens,
        input.active_params,
        input.bytes_per_active_param,
        input.hot_kv_bytes_per_token,
    )?;
    let flops_per_token = 2.0 * input.active_params;
    let flops = (input.batch_size as f64) * flops_per_token;
    let bytes_moved = input.bytes_per_active_param * input.active_params
        + (input.batch_size as f64) * (input.seq_len_tokens as f64) * input.hot_kv_bytes_per_token;
    let ridge = input.peak_flops_per_sec / input.mem_bandwidth_bytes_per_sec;
    let raw_effective = input
        .peak_flops_per_sec
        .min(intensity * input.mem_bandwidth_bytes_per_sec);
    let effective_flops_per_sec = input.efficiency * raw_effective;
    let effective_tokens_per_sec = effective_flops_per_sec / flops_per_token;
    if !ridge.is_finite()
        || !bytes_moved.is_finite()
        || !effective_flops_per_sec.is_finite()
        || !effective_tokens_per_sec.is_finite()
    {
        return Err("roofline computation overflow");
    }
    let regime = if intensity > ridge * (1.0 + RIDGE_BALANCE_TOL) {
        RooflineRegime::ComputeBound
    } else if intensity < ridge * (1.0 - RIDGE_BALANCE_TOL) {
        RooflineRegime::MemoryOrSsdBound
    } else {
        RooflineRegime::Balanced
    };
    Ok(RooflineReport {
        flops,
        bytes_moved,
        intensity_flops_per_byte: intensity,
        ridge_point_flops_per_byte: ridge,
        effective_flops_per_sec,
        effective_tokens_per_sec,
        regime,
    })
}

/// Compute signed Smith Chart reflection coefficient `(Z_L - Z_0) / (Z_L + Z_0)`.
///
/// Normalizes both positive finite impedances by `max(Z_L, Z_0)` so extreme finite magnitudes
/// never overflow the sum in the denominator (CWE-190 / NaN guard).
fn smith_reflection_signed(load_impedance: f64, characteristic_impedance: f64) -> Result<f64, &'static str> {
    if !load_impedance.is_finite() || load_impedance <= 0.0 {
        return Err("load_impedance must be finite and > 0");
    }
    if !characteristic_impedance.is_finite() || characteristic_impedance <= 0.0 {
        return Err("characteristic_impedance must be finite and > 0");
    }
    let scale = load_impedance.max(characteristic_impedance);
    let zl = load_impedance / scale;
    let z0 = characteristic_impedance / scale;
    let denom = zl + z0;
    if !denom.is_finite() || denom <= 0.0 {
        return Err("impedance sum must be finite and > 0");
    }
    let gamma = ((zl - z0) / denom).clamp(-1.0, 1.0);
    if !gamma.is_finite() {
        return Err("reflection coefficient is not finite");
    }
    Ok(gamma)
}

/// Compute Smith Chart reflection magnitude `|Γ| = |(Z_L - Z_0) / (Z_L + Z_0)|` in `[0.0, 1.0]`.
pub fn smith_reflection_magnitude(load_impedance: f64, characteristic_impedance: f64) -> Result<f64, &'static str> {
    smith_reflection_signed(load_impedance, characteristic_impedance).map(f64::abs)
}

/// Evaluate fetch-vs-compute impedance matching (Whitepaper v5/v6 §3.2).
///
/// `fetch_time_ms` acts as `Z_L` and `compute_time_ms` acts as `Z_0`, so `gamma_signed > 0`
/// means fetching lags compute; `gamma_signed < 0` means fetch finishes ahead of compute.
pub fn evaluate_smith_impedance(
    fetch_time_ms: f64,
    compute_time_ms: f64,
) -> Result<SmithImpedanceReport, &'static str> {
    let gamma_signed = smith_reflection_signed(fetch_time_ms, compute_time_ms)?;
    let gamma_abs = gamma_signed.abs();
    let band = if gamma_abs <= SMITH_MATCHED_MAX_GAMMA {
        ImpedanceBand::Matched
    } else if gamma_abs < SMITH_MISMATCH_MIN_GAMMA {
        ImpedanceBand::ModerateMismatch
    } else {
        ImpedanceBand::Mismatched
    };
    Ok(SmithImpedanceReport {
        gamma_signed,
        gamma_abs,
        band,
        fetch_stall_risk: gamma_signed >= SMITH_MISMATCH_MIN_GAMMA,
    })
}

/// Produce deterministic tier placement advice combining Colibri budgets, `I(B, T)` roofline,
/// and Smith Chart `|Γ|` fetch-vs-compute impedance gating.
pub fn advise_tier_placement(req: &TierAdviceRequest) -> Result<TierPlacementAdvice, &'static str> {
    let roofline = evaluate_roofline(&req.roofline)?;
    let impedance = evaluate_smith_impedance(req.fetch_time_ms, req.compute_time_ms)?;
    let base_residency = choose_colibri_residency(
        req.hits_per_min,
        req.partition_bytes,
        req.free_vram_bytes,
        req.free_ram_bytes,
    );

    let (recommended_residency, status, reason) = if impedance.fetch_stall_risk {
        let promoted = match base_residency {
            PartitionResidency::ColdNvmeStream if req.partition_bytes <= req.free_vram_bytes => {
                PartitionResidency::HotGpuVram
            }
            PartitionResidency::ColdNvmeStream if req.partition_bytes <= req.free_ram_bytes => {
                PartitionResidency::WarmPinnedRam
            }
            PartitionResidency::WarmPinnedRam if req.partition_bytes <= req.free_vram_bytes => {
                PartitionResidency::HotGpuVram
            }
            other => other,
        };
        let msg = if promoted != base_residency {
            "fetch latency dominates compute (|Γ| >= 2/3, stall risk); promote to faster local tier within budget"
        } else {
            "fetch latency dominates compute (|Γ| >= 2/3, stall risk); prefetch or use pipeline stage instead of streaming"
        };
        (promoted, PlacementStatus::ImpedanceMismatchedStallRisk, msg)
    } else if roofline.regime == RooflineRegime::ComputeBound {
        (
            base_residency,
            PlacementStatus::ComputeBound,
            "I(B,T) exceeds hardware ridge point with non-stalling fetch; compute-bound",
        )
    } else {
        (
            base_residency,
            PlacementStatus::MemoryOrSsdBound,
            "I(B,T) is at or below hardware ridge point; memory-bandwidth or SSD-bound",
        )
    };

    Ok(TierPlacementAdvice {
        base_residency,
        recommended_residency,
        status,
        roofline,
        impedance,
        reason,
    })
}

/// Bottleneck reported by the 4-tier additive roofline (Whitepaper v7.0 §2.19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdditiveBottleneck {
    Compute,
    MemoryHierarchy,
}

/// Per-token work across VRAM, RAM, NVMe, and PCIe transfer tiers (Whitepaper v7.0 §2.19).
#[derive(Debug, Clone, PartialEq)]
pub struct AdditiveRooflineInput {
    pub flops_active_gflops: f64,
    pub peak_gflops: f64,
    pub bytes_hot_gb: f64,
    pub bw_vram_gbs: f64,
    pub bytes_warm_gb: f64,
    pub bw_ram_gbs: f64,
    pub bytes_cold_gb: f64,
    pub bw_nvme_gbs: f64,
    pub bytes_xfer_gb: f64,
    pub bw_pcie_gbs: f64,
}

/// Output of the 4-tier additive roofline model.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AdditiveRooflineReport {
    pub compute_time_sec: f64,
    pub memory_time_sec: f64,
    pub token_time_sec: f64,
    pub tok_per_sec_ceil: f64,
    pub bottleneck: AdditiveBottleneck,
}

/// Evaluate `T_tok = max(FLOPs / P_peak, B_hot/BW_VRAM + B_warm/BW_RAM + B_cold/BW_NVMe + B_xfer/BW_PCIe)`.
pub fn evaluate_additive_roofline(input: &AdditiveRooflineInput) -> Result<AdditiveRooflineReport, &'static str> {
    if !input.flops_active_gflops.is_finite() || input.flops_active_gflops < 0.0 {
        return Err("flops_active_gflops must be finite and >= 0");
    }
    if !input.peak_gflops.is_finite() || input.peak_gflops <= 0.0 {
        return Err("peak_gflops must be finite and > 0");
    }
    let tiers = [
        (input.bytes_hot_gb, input.bw_vram_gbs),
        (input.bytes_warm_gb, input.bw_ram_gbs),
        (input.bytes_cold_gb, input.bw_nvme_gbs),
        (input.bytes_xfer_gb, input.bw_pcie_gbs),
    ];
    let mut mem_sec = 0.0;
    for (bytes_gb, bw_gbs) in tiers {
        if !bytes_gb.is_finite() || bytes_gb < 0.0 {
            return Err("tier bytes must be finite and >= 0");
        }
        if !bw_gbs.is_finite() || bw_gbs < 0.0 || (bytes_gb > 0.0 && bw_gbs <= 0.0) {
            return Err("active tier bandwidth must be finite and > 0");
        }
        if bytes_gb > 0.0 {
            mem_sec += bytes_gb / bw_gbs;
        }
    }
    let compute_sec = input.flops_active_gflops / input.peak_gflops;
    let token_sec = compute_sec.max(mem_sec);
    if !compute_sec.is_finite() || !mem_sec.is_finite() || !token_sec.is_finite() || token_sec <= 0.0 {
        return Err("computed token latency must be finite and > 0");
    }
    let bottleneck = if compute_sec >= mem_sec {
        AdditiveBottleneck::Compute
    } else {
        AdditiveBottleneck::MemoryHierarchy
    };
    Ok(AdditiveRooflineReport {
        compute_time_sec: compute_sec,
        memory_time_sec: mem_sec,
        token_time_sec: token_sec,
        tok_per_sec_ceil: 1.0 / token_sec,
        bottleneck,
    })
}

/// Output of the lossless entropy-coding cost gate (Whitepaper v7.0 §2.20).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RansCostGateReport {
    pub breakeven_bandwidth_mbs: f64,
    pub storage_bandwidth_mbs: f64,
    pub rans_wins: bool,
}

/// Evaluate `storage_bandwidth_mbs < decompress_mbs * (1 - ratio)`.
pub fn evaluate_rans_cost_gate(
    storage_bandwidth_mbs: f64,
    decompress_mbs: f64,
    ratio: f64,
) -> Result<RansCostGateReport, &'static str> {
    if !storage_bandwidth_mbs.is_finite() || storage_bandwidth_mbs <= 0.0 {
        return Err("storage_bandwidth_mbs must be finite and > 0");
    }
    if !decompress_mbs.is_finite() || decompress_mbs <= 0.0 {
        return Err("decompress_mbs must be finite and > 0");
    }
    if !ratio.is_finite() || ratio <= 0.0 || ratio >= 1.0 {
        return Err("ratio must be finite and in (0, 1)");
    }
    let breakeven = decompress_mbs * (1.0 - ratio);
    if !breakeven.is_finite() {
        return Err("computed breakeven overflowed finite bounds");
    }
    Ok(RansCostGateReport {
        breakeven_bandwidth_mbs: breakeven,
        storage_bandwidth_mbs,
        rans_wins: storage_bandwidth_mbs < breakeven,
    })
}

/// Planning report for opt-in unbuffered direct I/O (`FILE_FLAG_NO_BUFFERING` / `O_DIRECT`)
/// and sequential startup preloading (FerrousLLM `FLM-04`, `Apache-2.0` design reference).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DirectIoPlan {
    pub os_page_cache_bypass: bool,
    pub recommended_queue_depth: u8,
    pub sector_align_bytes: u32,
    pub preload_recommended: bool,
    pub fit_ratio: f64,
    pub min_free_os_ram_bytes: u64,
    pub reason: &'static str,
}

/// Evaluate whether a cold multi-GB store or model should bypass the OS page cache (`QD=4..8`),
/// and whether `>=70%` fits inside `ram_plus_vram_budget_bytes` to justify sequential preloading.
pub fn plan_direct_io_bypass(
    store_bytes: u64,
    avail_os_ram_bytes: u64,
    ram_plus_vram_budget_bytes: u64,
    sector_align_bytes: u32,
) -> Result<DirectIoPlan, &'static str> {
    if store_bytes == 0 {
        return Err("store_bytes must be > 0");
    }
    if sector_align_bytes == 0 || !sector_align_bytes.is_power_of_two() || sector_align_bytes < 512 {
        return Err("sector_align_bytes must be a power of two >= 512");
    }
    let fit_ratio = (ram_plus_vram_budget_bytes as f64) / (store_bytes as f64);
    let bypass = store_bytes > avail_os_ram_bytes.saturating_div(2);
    let qd = if !bypass {
        1
    } else if store_bytes >= 16_000_000_000 {
        8
    } else {
        4
    };
    let preload = fit_ratio >= 0.70;
    let reserve_floor = avail_os_ram_bytes.min(1_073_741_824); // preserve >=1 GiB OS headroom when available
    let reason = if bypass && preload {
        "store exceeds 50% of free OS RAM; bypass OS page cache (QD=4..8) and sequentially preload >=70% hot slice"
    } else if bypass {
        "store exceeds 50% of free OS RAM; bypass OS page cache (QD=4..8) and skip preload to avoid RAM thrash"
    } else {
        "store fits comfortably inside free OS RAM; buffered I/O with optional preload is sufficient"
    };
    Ok(DirectIoPlan {
        os_page_cache_bypass: bypass,
        recommended_queue_depth: qd,
        sector_align_bytes,
        preload_recommended: preload,
        fit_ratio,
        min_free_os_ram_bytes: reserve_floor,
        reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rtx_4090_input(batch_size: u64, hot_kv_bytes_per_token: f64) -> RooflineInput {
        RooflineInput {
            batch_size,
            seq_len_tokens: 1_000_000,
            active_params: 4.4e9,
            bytes_per_active_param: 0.5,
            hot_kv_bytes_per_token,
            peak_flops_per_sec: 165.2e12,
            mem_bandwidth_bytes_per_sec: 1_008e9,
            efficiency: 1.0,
        }
    }

    #[test]
    fn colibri_northpole_nxdb_residency_and_batch_amortization() {
        assert_eq!(amortized_partition_bytes(16_000_000, 16), 1_000_000);
        assert_eq!(
            choose_colibri_residency(120, 500, 1000, 2000),
            PartitionResidency::HotGpuVram
        );
        assert_eq!(
            choose_colibri_residency(25, 500, 1000, 2000),
            PartitionResidency::WarmPinnedRam
        );
        assert_eq!(
            choose_colibri_residency(2, 500, 1000, 2000),
            PartitionResidency::ColdNvmeStream
        );
    }

    #[test]
    fn arithmetic_intensity_matches_whitepaper_v5_worked_table() {
        // Whitepaper §2.14: 2.2 GB active Q4 (4.4B params), 1M-token session.
        let raw_b1 = evaluate_roofline(&rtx_4090_input(1, 25_000.0)).unwrap();
        assert!((raw_b1.intensity_flops_per_byte - 0.3235).abs() < 1e-3);
        assert!((raw_b1.effective_tokens_per_sec - 37.06).abs() < 0.2);
        assert_eq!(raw_b1.regime, RooflineRegime::MemoryOrSsdBound);

        let hkv_b1 = evaluate_roofline(&rtx_4090_input(1, 52.0)).unwrap();
        assert!((hkv_b1.intensity_flops_per_byte - 3.9076).abs() < 1e-3);
        assert!((hkv_b1.effective_tokens_per_sec - 447.6).abs() < 0.5);
        assert_eq!(hkv_b1.regime, RooflineRegime::MemoryOrSsdBound);

        let hkv_b16 = evaluate_roofline(&rtx_4090_input(16, 52.0)).unwrap();
        assert!((hkv_b16.intensity_flops_per_byte - 46.438).abs() < 1e-2);
        assert_eq!(hkv_b16.regime, RooflineRegime::MemoryOrSsdBound);

        // On a lower-ridge device (e.g., peak = 40 TFLOP/s, bw = 1 TB/s -> ridge = 40 FLOP/byte), B=16 turns compute-bound.
        let mut low_ridge = rtx_4090_input(16, 52.0);
        low_ridge.peak_flops_per_sec = 40e12;
        low_ridge.mem_bandwidth_bytes_per_sec = 1e12;
        let report = evaluate_roofline(&low_ridge).unwrap();
        assert!((report.ridge_point_flops_per_byte - 40.0).abs() < 1e-9);
        assert_eq!(report.regime, RooflineRegime::ComputeBound);

        // Exactly at the ridge point -> Balanced.
        let balanced = RooflineInput {
            batch_size: 1,
            seq_len_tokens: 0,
            active_params: 1e9,
            bytes_per_active_param: 0.5, // I = 2 / 0.5 = 4.0 FLOP/byte
            hot_kv_bytes_per_token: 0.0,
            peak_flops_per_sec: 4e12,
            mem_bandwidth_bytes_per_sec: 1e12, // ridge = 4.0
            efficiency: 0.8,
        };
        let bal_rep = evaluate_roofline(&balanced).unwrap();
        assert_eq!(bal_rep.regime, RooflineRegime::Balanced);
        assert!((bal_rep.effective_flops_per_sec - 3.2e12).abs() < 1.0);
    }

    #[test]
    fn roofline_rejects_invalid_inputs() {
        assert!(arithmetic_intensity(-1.0, 10.0).is_err());
        assert!(arithmetic_intensity(f64::NAN, 10.0).is_err());
        assert!(arithmetic_intensity(10.0, 0.0).is_err());
        assert!(arithmetic_intensity(10.0, f64::INFINITY).is_err());
        assert!(batch_arithmetic_intensity(0, 100, 1e9, 0.5, 52.0).is_err());
        assert!(batch_arithmetic_intensity(1, 100, 0.0, 0.5, 52.0).is_err());
        assert!(batch_arithmetic_intensity(1, 100, 1e9, -0.5, 52.0).is_err());
        assert!(batch_arithmetic_intensity(1, 100, 1e9, 0.5, f64::NAN).is_err());

        let mut bad_eff = rtx_4090_input(1, 52.0);
        bad_eff.efficiency = 1.1;
        assert!(evaluate_roofline(&bad_eff).is_err());
        bad_eff.efficiency = 0.0;
        assert!(evaluate_roofline(&bad_eff).is_err());
        bad_eff.efficiency = 0.5;
        bad_eff.mem_bandwidth_bytes_per_sec = 0.0;
        assert!(evaluate_roofline(&bad_eff).is_err());
        bad_eff.mem_bandwidth_bytes_per_sec = 1e12;
        bad_eff.peak_flops_per_sec = f64::INFINITY;
        assert!(evaluate_roofline(&bad_eff).is_err());
    }

    #[test]
    fn smith_chart_reflection_handles_match_extreme_mismatch_and_invalid_inputs() {
        // Exact match: Z_L == Z_0 -> |Γ| == 0.
        assert_eq!(smith_reflection_magnitude(50.0, 50.0).unwrap(), 0.0);
        let matched = evaluate_smith_impedance(5.0, 5.0).unwrap();
        assert_eq!(matched.gamma_signed, 0.0);
        assert_eq!(matched.gamma_abs, 0.0);
        assert_eq!(matched.band, ImpedanceBand::Matched);
        assert!(!matched.fetch_stall_risk);

        // Extreme slow-fetch mismatch: Z_L = 1000, Z_0 = 1 -> Γ ≈ 999/1001 ≈ 0.998.
        let slow = evaluate_smith_impedance(1_000.0, 1.0).unwrap();
        assert!((slow.gamma_abs - 999.0 / 1001.0).abs() < 1e-12);
        assert!(slow.gamma_signed > 0.99);
        assert_eq!(slow.band, ImpedanceBand::Mismatched);
        assert!(slow.fetch_stall_risk);

        // Extreme fast-fetch mismatch: symmetric |Γ|, but fetch finishes early (no stall risk).
        let fast = evaluate_smith_impedance(1.0, 1_000.0).unwrap();
        assert!((fast.gamma_abs - 999.0 / 1001.0).abs() < 1e-12);
        assert!(fast.gamma_signed < -0.99);
        assert_eq!(fast.band, ImpedanceBand::Mismatched);
        assert!(!fast.fetch_stall_risk);

        // Huge finite impedances must not overflow sum in denominator.
        let huge = smith_reflection_magnitude(f64::MAX, f64::MAX / 2.0).unwrap();
        assert!((huge - 1.0 / 3.0).abs() < 1e-12);

        // Moderate mismatch: z = 3 -> Γ = 0.5.
        let mid = evaluate_smith_impedance(30.0, 10.0).unwrap();
        assert!((mid.gamma_abs - 0.5).abs() < 1e-12);
        assert_eq!(mid.band, ImpedanceBand::ModerateMismatch);
        assert!(!mid.fetch_stall_risk);

        // Invalid impedances rejected cleanly.
        for (zl, z0) in [
            (0.0, 10.0),
            (10.0, 0.0),
            (-5.0, 10.0),
            (10.0, -5.0),
            (f64::NAN, 10.0),
            (10.0, f64::NAN),
            (f64::INFINITY, 10.0),
            (10.0, f64::INFINITY),
            (f64::NEG_INFINITY, 10.0),
        ] {
            assert!(
                smith_reflection_magnitude(zl, z0).is_err(),
                "expected err for ({zl}, {z0})"
            );
        }
    }

    #[test]
    fn tier_placement_advice_distinguishes_compute_memory_and_stall_risk() {
        // Memory-bound with matched prefetch.
        let mem = advise_tier_placement(&TierAdviceRequest {
            hits_per_min: 20,
            partition_bytes: 500,
            free_vram_bytes: 1_000,
            free_ram_bytes: 2_000,
            roofline: rtx_4090_input(1, 52.0),
            fetch_time_ms: 4.0,
            compute_time_ms: 4.0,
        })
        .unwrap();
        assert_eq!(mem.base_residency, PartitionResidency::WarmPinnedRam);
        assert_eq!(mem.recommended_residency, PartitionResidency::WarmPinnedRam);
        assert_eq!(mem.status, PlacementStatus::MemoryOrSsdBound);

        // Compute-bound with fast fetch (no stall risk even though |Γ| is high).
        let mut comp_rf = rtx_4090_input(16, 52.0);
        comp_rf.peak_flops_per_sec = 40e12;
        comp_rf.mem_bandwidth_bytes_per_sec = 1e12;
        let comp = advise_tier_placement(&TierAdviceRequest {
            hits_per_min: 100,
            partition_bytes: 500,
            free_vram_bytes: 1_000,
            free_ram_bytes: 2_000,
            roofline: comp_rf,
            fetch_time_ms: 0.1,
            compute_time_ms: 20.0,
        })
        .unwrap();
        assert_eq!(comp.recommended_residency, PartitionResidency::HotGpuVram);
        assert_eq!(comp.status, PlacementStatus::ComputeBound);
        assert!(!comp.impedance.fetch_stall_risk);

        // Severe fetch stall promotes cold partition into VRAM when budget permits.
        let stall_promote = advise_tier_placement(&TierAdviceRequest {
            hits_per_min: 5,
            partition_bytes: 500,
            free_vram_bytes: 1_000,
            free_ram_bytes: 2_000,
            roofline: rtx_4090_input(1, 52.0),
            fetch_time_ms: 60.0,
            compute_time_ms: 5.0,
        })
        .unwrap();
        assert_eq!(stall_promote.base_residency, PartitionResidency::ColdNvmeStream);
        assert_eq!(stall_promote.recommended_residency, PartitionResidency::HotGpuVram);
        assert_eq!(stall_promote.status, PlacementStatus::ImpedanceMismatchedStallRisk);

        // Severe fetch stall without local headroom stays ColdNvmeStream and flags stall risk.
        let stall_tight = advise_tier_placement(&TierAdviceRequest {
            hits_per_min: 5,
            partition_bytes: 5_000,
            free_vram_bytes: 1_000,
            free_ram_bytes: 2_000,
            roofline: rtx_4090_input(1, 52.0),
            fetch_time_ms: 60.0,
            compute_time_ms: 5.0,
        })
        .unwrap();
        assert_eq!(stall_tight.recommended_residency, PartitionResidency::ColdNvmeStream);
        assert_eq!(stall_tight.status, PlacementStatus::ImpedanceMismatchedStallRisk);
    }

    #[test]
    fn additive_roofline_and_rans_cost_gate_match_whitepaper_v7() {
        let rf = evaluate_additive_roofline(&AdditiveRooflineInput {
            flops_active_gflops: 40.0,
            peak_gflops: 50_000.0,
            bytes_hot_gb: 1.8,
            bw_vram_gbs: 360.0,
            bytes_warm_gb: 0.4,
            bw_ram_gbs: 40.0,
            bytes_cold_gb: 0.0,
            bw_nvme_gbs: 0.0,
            bytes_xfer_gb: 0.0,
            bw_pcie_gbs: 0.0,
        })
        .unwrap();
        assert_eq!(rf.bottleneck, AdditiveBottleneck::MemoryHierarchy);
        assert!((rf.token_time_sec - 0.015).abs() < 1e-9);
        assert!((rf.tok_per_sec_ceil - (1.0 / 0.015)).abs() < 1e-6);

        assert!(evaluate_additive_roofline(&AdditiveRooflineInput {
            flops_active_gflops: 1.0,
            peak_gflops: 100.0,
            bytes_hot_gb: 0.0,
            bw_vram_gbs: 0.0,
            bytes_warm_gb: 0.0,
            bw_ram_gbs: 0.0,
            bytes_cold_gb: 1.0,
            bw_nvme_gbs: 0.0,
            bytes_xfer_gb: 0.0,
            bw_pcie_gbs: 0.0,
        })
        .is_err());

        let nvme = evaluate_rans_cost_gate(1_800.0, 450.0, 0.663).unwrap();
        assert!(!nvme.rans_wins);
        assert!(nvme.breakeven_bandwidth_mbs > 150.0 && nvme.breakeven_bandwidth_mbs < 155.0);

        let slow_disk = evaluate_rans_cost_gate(100.0, 450.0, 0.663).unwrap();
        assert!(slow_disk.rans_wins);

        assert!(evaluate_rans_cost_gate(100.0, 450.0, 1.0).is_err());
        assert!(evaluate_rans_cost_gate(f64::NAN, 450.0, 0.5).is_err());
    }

    #[test]
    fn direct_io_bypass_and_preload_thresholds_match_flm04() {
        let large_tight = plan_direct_io_bypass(25_000_000_000, 10_000_000_000, 8_000_000_000, 4096).unwrap();
        assert!(large_tight.os_page_cache_bypass);
        assert_eq!(large_tight.recommended_queue_depth, 8);
        assert!(!large_tight.preload_recommended);
        assert_eq!(large_tight.min_free_os_ram_bytes, 1_073_741_824);

        let preload_ok = plan_direct_io_bypass(12_000_000_000, 16_000_000_000, 10_000_000_000, 4096).unwrap();
        assert!(preload_ok.os_page_cache_bypass);
        assert_eq!(preload_ok.recommended_queue_depth, 4);
        assert!(preload_ok.preload_recommended);

        let small = plan_direct_io_bypass(1_000_000_000, 16_000_000_000, 16_000_000_000, 4096).unwrap();
        assert!(!small.os_page_cache_bypass);
        assert_eq!(small.recommended_queue_depth, 1);
        assert!(small.preload_recommended);

        assert!(plan_direct_io_bypass(0, 1_000, 1_000, 4096).is_err());
        assert!(plan_direct_io_bypass(1_000, 1_000, 1_000, 3000).is_err());
        assert!(plan_direct_io_bypass(1_000, 1_000, 1_000, 256).is_err());
    }
}
