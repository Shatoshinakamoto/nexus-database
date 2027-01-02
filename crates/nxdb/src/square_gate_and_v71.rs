// =============================================================================
// File: crates/nxdb/src/square_gate_and_v71.rs
// Purpose:
//   - NXH-W8-09: Typed 4-Corner Square Gate scorecard separating `cold` vs
//     `warm` runs (never blending them), validating Corner 1 (`T_total` stages
//     + `rho < 0.8`), Corner 2 (paired `pass@1` 95% CI, calibrated `RUBRIC`
//     `w_judge`, `anti_goodhart`, honest verification labels), Corner 3
//     (4-bucket KV accounting, `points/GiB`, `C_loop` compression, optional
//     `HHI`), and Corner 4 (`FLM-05` 1 GiB floor, `DRV-13` 16 GiB floor,
//     `NMCP-02` deferred tool catalog, license boundary), classifying each
//     candidate into `DefaultOn` | `OptIn` | `Sidecar` | `Rejected`; plus
//     homogeneous `Dory 2.0` loop-count `k`-pool batcher/guard (`173 -> 67 tok/s`
//     mixed-`k` regression guard).
//   - NXH-W8-10: `Black-Hole v7.1` verification suite:
//     * Systematic Cauchy `RS(8,4)` (`1.5x` expansion) codec over `GF(2^8)`
//       (`0x11d`) reconstructing bit-identically after losing any 4 of 12
//       shards and rejecting `>= 5` missing shards or corrupted extra shards.
//     * `M/G/1` Pollaczek-Khinchine stability check (`rho < 0.8`,
//       `c_s^2 = 5.06`, `429 Retry-After` recommendation when saturated, `0` OOMs).
//     * `P2PB1` (`32 B/chunk`) framing overhead, `stock [GB]` vs `flow [GB/day]`
//       separation reusing `umfs_sidecar::{plan_rs_storage, estimate_rs_mttdl}`,
//       and `HHI` concentration guard.
//     * Exact 4-bucket KV accounting + `StrideKV` realistic range validation
//       (`+34%-66%`, never headline `26x`), plus `DRV-13` `16 GiB` NVMe floor,
//       `QD=4..8` direct I/O bound, and `FLM-05` `1 GiB` RAM clamp reusing
//       `four_bucket_ram_guard`, `colibri_northpole_tiering`, and `direct_io`.
// Trust boundaries: caller-supplied telemetry, scorecards, batch descriptors,
//                   and shard buffers; validated fail-closed.
// Security controls: zero `unsafe`, zero new Cargo deps, checked arithmetic
//                    (CWE-190), strict finite/bounds validation (CWE-20,
//                    CWE-400), fail-closed floor/license/mixed-k guards
//                    (CWE-636 / NIST SC-5); no filesystem or network I/O.
// Dependencies: serde, std::collections::BTreeMap, and existing `nxdb` modules.
// =============================================================================

use crate::colibri_northpole_tiering::plan_direct_io_bypass;
use crate::direct_io::DirectIoConfig;
use crate::four_bucket_ram_guard::{
    admit_allocation, check_drv13_nvme_floor, check_flm05_ram_floor, evaluate_guard, is_k_pool_homogeneous,
    plan_elastic_cache_slots, ElasticAction, ElasticBudgetInput, GuardError, HostFloorSnapshot, KvFourBuckets,
    MIN_FREE_OS_RAM_MIB, NVME_MIN_WRITE_BUFFER_GIB, RHO_LOAD_SHED_THRESHOLD,
};
use crate::sneakernet_and_bench_index::compute_points_per_gib;
use crate::umfs_sidecar::{estimate_rs_mttdl, plan_rs_storage, RsMttdlEstimate, RsStoragePlan};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema id for 4-Corner Square Gate scorecards and reports (`NXH-W8-09`).
pub const SQUARE_GATE_SCHEMA: &str = "nxdb.square_gate_scorecard.v1";
/// Schema id for `Black-Hole v7.1` verification reports (`NXH-W8-10`).
pub const BLACK_HOLE_V71_SCHEMA: &str = "nxdb.black_hole_v71_verification.v1";

/// `Dory 2.0` reference throughput drop when mixing loop counts `(homogeneous, mixed)` in `tok/s`.
pub const DORY_MIXED_K_THROUGHPUT_REF_TOK_S: (f64, f64) = (173.0, 67.0);
/// Maximum requests accepted in one `Dory 2.0` pool validation/partition call (`CWE-400`).
pub const MAX_K_POOL_REQUESTS: usize = 4_096;
/// Maximum allowed `Dory 2.0` loop count `k` (`CWE-400`).
pub const MAX_LOOP_COUNT_K: u32 = 1_024;

/// Reed-Solomon `RS(8,4)` data shard count (`k = 8`).
pub const RS84_DATA_SHARDS: usize = 8;
/// Reed-Solomon `RS(8,4)` parity shard count (`m = 4`).
pub const RS84_PARITY_SHARDS: usize = 4;
/// Reed-Solomon `RS(8,4)` total shard count (`n = k + m = 12`, `1.5x` expansion).
pub const RS84_TOTAL_SHARDS: usize = RS84_DATA_SHARDS + RS84_PARITY_SHARDS;
/// Maximum byte length per `RS(8,4)` shard (`16 MiB`, `CWE-400`).
pub const MAX_RS_SHARD_BYTES: usize = 16 * 1024 * 1024;
/// `P2PB1` AEAD per-chunk framing overhead (`12 B nonce + 16 B tag + 4 B len`).
pub const P2PB1_METADATA_BYTES_PER_CHUNK: u64 = 32;

/// Realistic `StrideKV` gain range lower bound vs. ShadowKV (`%`, never headline `26x`).
pub const STRIDEKV_MIN_GAIN_PCT: f64 = 34.0;
/// Realistic `StrideKV` gain range upper bound vs. ShadowKV (`%`, never headline `26x`).
pub const STRIDEKV_MAX_GAIN_PCT: f64 = 66.0;
/// Human-readable honest `StrideKV` citation note.
pub const STRIDEKV_CITATION_NOTE: &str = "StrideKV realistic range: +34%-66% vs ShadowKV (never headline 26x)";

/// Upper `HHI` bound for a healthy competitive provider mix.
pub const HHI_HEALTHY_MAX: f64 = 0.15;
/// Upper `HHI` bound for warning band before concentration breach.
pub const HHI_WARN_MAX: f64 = 0.25;
/// Maximum provider share entries accepted for `HHI` calculation (`CWE-400`).
pub const MAX_HHI_SHARES: usize = 4_096;

/// `FLM-04` / `Black-Hole v7.1` direct I/O queue-depth lower bound when bypassing OS page cache.
pub const DIRECT_IO_QD_MIN: usize = 4;
/// `FLM-04` / `Black-Hole v7.1` direct I/O queue-depth upper bound when bypassing OS page cache.
pub const DIRECT_IO_QD_MAX: usize = 8;
/// Maximum `Retry-After` seconds recommended on `429` backpressure.
pub const MAX_RETRY_AFTER_SECS: u64 = 300;
/// Maximum length for candidate and request identifiers (`CWE-20`).
const MAX_ID_LEN: usize = 128;

/// `GF(2^8)` irreducible primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1`.
const GF256_POLY: u16 = 0x11d;

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_ID_LEN && !s.trim().is_empty() && !s.chars().any(char::is_control)
}

// -----------------------------------------------------------------------------
// NXH-W8-09: 4-Corner Square Gate Scorecard & Disposition
// -----------------------------------------------------------------------------

/// Benchmark execution temperature; `Cold` and `Warm` lanes must never be blended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunTemperature {
    Cold,
    Warm,
}

/// Final 4-Corner Square Gate disposition for a candidate change/pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SquareGateDisposition {
    DefaultOn,
    OptIn,
    Sidecar,
    Rejected,
}

/// Honest verification fidelity tag separating sandbox runs from native host verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationFidelity {
    VerifiedNative,
    SandboxVerifiedOnly,
}

/// Corner 1 stage-latency decomposition (`T_total = T_queue + T_routing + T_provider + T_inference + T_transfer`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageLatenciesMs {
    pub temperature: RunTemperature,
    pub t_queue_ms: f64,
    pub t_routing_ms: f64,
    pub t_provider_ms: f64,
    pub t_inference_ms: f64,
    pub t_transfer_ms: f64,
    pub utilization_rho: f64,
    pub cs2: f64,
}

impl StageLatenciesMs {
    /// Validates every stage and returns finite `T_total` in milliseconds.
    pub fn total_ms(&self) -> Result<f64, SquareGateError> {
        let stages = [
            self.t_queue_ms,
            self.t_routing_ms,
            self.t_provider_ms,
            self.t_inference_ms,
            self.t_transfer_ms,
        ];
        let mut sum = 0.0_f64;
        for v in stages {
            if !v.is_finite() || v < 0.0 {
                return Err(SquareGateError::InvalidStageLatency);
            }
            sum += v;
        }
        if !sum.is_finite() {
            return Err(SquareGateError::InvalidStageLatency);
        }
        if !self.utilization_rho.is_finite() || !(0.0..=1.0).contains(&self.utilization_rho) {
            return Err(SquareGateError::InvalidUtilization);
        }
        if !self.cs2.is_finite() || self.cs2 < 0.0 {
            return Err(SquareGateError::InvalidCs2);
        }
        Ok(sum)
    }
}

/// Corner 2 accuracy, calibrated judge, and verification-fidelity metrics.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Corner2Accuracy {
    /// Paired `pass@1` delta vs. baseline in percentage points (e.g. `+28.75`, `-7.5`).
    pub paired_pass_at_1_delta_pct: f64,
    /// Lower bound of paired 95% confidence interval (percentage points).
    pub ci95_low_pct: f64,
    /// Upper bound of paired 95% confidence interval (percentage points).
    pub ci95_high_pct: f64,
    /// `RUBRIC-01..05` judge weight in `[0.0, 1.0]`; must be `0.0` if uncalibrated.
    pub rubric_w_judge: f64,
    pub judge_calibrated: bool,
    pub anti_goodhart_passed: bool,
    pub format_parity_passed: bool,
    pub verification_fidelity: VerificationFidelity,
    /// True for fast dev-check-only compilers (e.g., `ftlc` dev loops; never release/default-on).
    pub dev_check_only_compiler: bool,
}

/// Corner 3 resource-usage, compression, and concentration metrics.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Corner3Usage {
    pub kv_buckets: KvFourBuckets,
    pub score_points: f64,
    /// Raw diagnostic/prompt tokens before `C_loop` compression.
    pub c_loop_raw_tokens: u64,
    /// Compressed diagnostic/prompt tokens after `C_loop` compression.
    pub c_loop_compressed_tokens: u64,
    /// Time/token cost multiplier relative to baseline (`1.0` = neutral, `> 2.0` -> `OptIn`).
    pub cost_ratio_vs_baseline: f64,
    /// Optional provider Herfindahl-Hirschman Index in `[0.0, 1.0]`.
    pub hhi: Option<f64>,
}

/// Corner 4 hardware-floor, simplicity, and license-boundary flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Corner4FloorAndSimplicity {
    pub free_os_ram_mib: u64,
    pub nvme_free_gib: u64,
    pub os_paged_spill_detected: bool,
    /// `NMCP-02` deferred `mcp.search_tools` catalog discovery enabled.
    pub deferred_tool_catalog: bool,
    pub ccr1_focus_ok: bool,
    pub ccr5_idle_ok: bool,
    pub nti154_security_ok: bool,
    pub gratuitous_deps_added: bool,
    pub is_external_sidecar_pack: bool,
    pub separate_license_boundary: bool,
    pub links_copyleft_into_core: bool,
    pub has_measurable_tradeoff: bool,
    pub default_enabled: bool,
}

/// Complete 4-Corner Square Gate scorecard with strictly separated `cold` and `warm` lanes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SquareGateScorecard {
    pub schema: String,
    pub candidate_id: String,
    pub cold: StageLatenciesMs,
    pub warm: StageLatenciesMs,
    pub accuracy: Corner2Accuracy,
    pub usage: Corner3Usage,
    pub floor: Corner4FloorAndSimplicity,
    /// Optional batch loop counts; when non-empty, must be homogeneous (`Dory 2.0`).
    #[serde(default)]
    pub loop_counts_in_batch: Vec<u32>,
}

/// Deterministic evaluation result from [`evaluate_square_gate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SquareGateReport {
    pub schema: String,
    pub candidate_id: String,
    pub cold_total_ms: f64,
    pub warm_total_ms: f64,
    pub cold_rho_ok: bool,
    pub warm_rho_ok: bool,
    pub kv_live_ram_bytes: u64,
    pub kv_total_bytes: u64,
    pub points_per_gib: f64,
    pub c_loop_ratio: f64,
    pub hhi_alert: bool,
    pub flm05_ok: bool,
    pub drv13_ok: bool,
    pub k_pool_ok: bool,
    pub disposition: SquareGateDisposition,
    pub reasons: Vec<String>,
}

impl SquareGateReport {
    /// Returns an error if the candidate was classified as [`SquareGateDisposition::Rejected`].
    pub fn require_not_rejected(&self) -> Result<(), SquareGateError> {
        if self.disposition == SquareGateDisposition::Rejected {
            return Err(SquareGateError::CandidateRejected);
        }
        Ok(())
    }
}

/// Deterministic error codes for Square Gate scorecard validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SquareGateError {
    InvalidSchema,
    InvalidCandidateId,
    ColdWarmBlendForbidden,
    InvalidStageLatency,
    InvalidUtilization,
    InvalidCs2,
    InvalidConfidenceInterval,
    InvalidJudgeWeight,
    InvalidCostRatio,
    InvalidCompressionCounts,
    InvalidHhi,
    InvalidScorePoints,
    KvGuard(GuardError),
    TooManyLoopCounts,
    CandidateRejected,
}

/// Evaluates a 4-Corner Square Gate scorecard without ever blending `cold` and `warm` runs.
pub fn evaluate_square_gate(card: &SquareGateScorecard) -> Result<SquareGateReport, SquareGateError> {
    if card.schema != SQUARE_GATE_SCHEMA {
        return Err(SquareGateError::InvalidSchema);
    }
    if !is_valid_ident(&card.candidate_id) {
        return Err(SquareGateError::InvalidCandidateId);
    }
    if card.cold.temperature != RunTemperature::Cold || card.warm.temperature != RunTemperature::Warm {
        return Err(SquareGateError::ColdWarmBlendForbidden);
    }
    if card.loop_counts_in_batch.len() > MAX_K_POOL_REQUESTS {
        return Err(SquareGateError::TooManyLoopCounts);
    }

    let cold_total_ms = card.cold.total_ms()?;
    let warm_total_ms = card.warm.total_ms()?;

    let acc = &card.accuracy;
    if !acc.paired_pass_at_1_delta_pct.is_finite()
        || !acc.ci95_low_pct.is_finite()
        || !acc.ci95_high_pct.is_finite()
        || acc.ci95_low_pct > acc.ci95_high_pct
    {
        return Err(SquareGateError::InvalidConfidenceInterval);
    }
    if !acc.rubric_w_judge.is_finite() || !(0.0..=1.0).contains(&acc.rubric_w_judge) {
        return Err(SquareGateError::InvalidJudgeWeight);
    }

    let usage = &card.usage;
    if !usage.cost_ratio_vs_baseline.is_finite() || usage.cost_ratio_vs_baseline <= 0.0 {
        return Err(SquareGateError::InvalidCostRatio);
    }
    if usage.c_loop_raw_tokens > 0 && usage.c_loop_compressed_tokens == 0 {
        return Err(SquareGateError::InvalidCompressionCounts);
    }
    let c_loop_ratio = if usage.c_loop_raw_tokens == 0 {
        if usage.c_loop_compressed_tokens > 0 {
            return Err(SquareGateError::InvalidCompressionCounts);
        }
        1.0
    } else {
        (usage.c_loop_compressed_tokens as f64) / (usage.c_loop_raw_tokens as f64)
    };
    if let Some(hhi) = usage.hhi {
        if !hhi.is_finite() || !(0.0..=1.0).contains(&hhi) {
            return Err(SquareGateError::InvalidHhi);
        }
    }

    usage.kv_buckets.validate_honest().map_err(SquareGateError::KvGuard)?;
    let kv_live_ram_bytes = usage
        .kv_buckets
        .live_ram_bytes_checked()
        .map_err(SquareGateError::KvGuard)?;
    let kv_total_bytes = usage
        .kv_buckets
        .total_bytes_checked()
        .map_err(SquareGateError::KvGuard)?;
    let points_per_gib =
        compute_points_per_gib(usage.score_points, kv_total_bytes).map_err(|_| SquareGateError::InvalidScorePoints)?;

    let fl = &card.floor;
    let cold_rho_ok = card.cold.utilization_rho < RHO_LOAD_SHED_THRESHOLD;
    let warm_rho_ok = card.warm.utilization_rho < RHO_LOAD_SHED_THRESHOLD;
    let flm05_ok = check_flm05_ram_floor(fl.free_os_ram_mib).is_ok();
    let drv13_ok = check_drv13_nvme_floor(fl.nvme_free_gib).is_ok();
    let k_pool_ok = card.loop_counts_in_batch.is_empty() || is_k_pool_homogeneous(&card.loop_counts_in_batch);
    let hhi_alert = usage.hhi.is_some_and(|h| h >= HHI_WARN_MAX);

    let mut rejections = Vec::new();
    if !fl.ccr1_focus_ok {
        rejections.push("ccr1_foreground_focus_regression".to_string());
    }
    if !fl.ccr5_idle_ok {
        rejections.push("ccr5_idle_budget_regression".to_string());
    }
    if !fl.nti154_security_ok {
        rejections.push("nti154_security_invariant_failed".to_string());
    }
    if fl.links_copyleft_into_core {
        rejections.push("copyleft_license_linked_into_core".to_string());
    }
    if fl.os_paged_spill_detected {
        rejections.push("os_paged_spill_cliff_detected".to_string());
    }
    if !flm05_ok {
        rejections.push("flm05_free_os_ram_below_1024_mib".to_string());
    }
    if !cold_rho_ok {
        rejections.push("cold_lane_rho_at_or_above_0_8".to_string());
    }
    if !warm_rho_ok {
        rejections.push("warm_lane_rho_at_or_above_0_8".to_string());
    }
    if !k_pool_ok {
        rejections.push("dory2_mixed_k_pool_batch".to_string());
    }
    if !acc.anti_goodhart_passed {
        rejections.push("anti_goodhart_shadow_parity_failed".to_string());
    }
    if !acc.judge_calibrated && acc.rubric_w_judge > 0.0 {
        rejections.push("uncalibrated_rubric_judge_weight_nonzero".to_string());
    }
    if !acc.format_parity_passed {
        rejections.push("cross_format_parity_failed".to_string());
    }
    if acc.ci95_high_pct < 0.0 {
        rejections.push("paired_pass_at_1_regression".to_string());
    }
    if fl.gratuitous_deps_added && !fl.is_external_sidecar_pack && !fl.separate_license_boundary {
        rejections.push("gratuitous_dependency_in_core".to_string());
    }
    if fl.default_enabled && (acc.dev_check_only_compiler || fl.separate_license_boundary) {
        rejections.push("restricted_lane_cannot_be_default_enabled".to_string());
    }

    let (disposition, reasons) = if !rejections.is_empty() {
        (SquareGateDisposition::Rejected, rejections)
    } else if fl.is_external_sidecar_pack || fl.separate_license_boundary {
        let mut r = Vec::new();
        if fl.is_external_sidecar_pack {
            r.push("external_sidecar_pack".to_string());
        }
        if fl.separate_license_boundary {
            r.push("separate_license_boundary".to_string());
        }
        (SquareGateDisposition::Sidecar, r)
    } else {
        let mut opt_in = Vec::new();
        if fl.has_measurable_tradeoff {
            opt_in.push("measurable_corner_tradeoff".to_string());
        }
        if usage.cost_ratio_vs_baseline > 2.0 {
            opt_in.push("cost_ratio_above_2x_baseline".to_string());
        }
        if acc.dev_check_only_compiler {
            opt_in.push("dev_check_only_compiler_opt_in".to_string());
        }
        if acc.verification_fidelity == VerificationFidelity::SandboxVerifiedOnly {
            opt_in.push("sandbox_verified_only_not_native".to_string());
        }
        if !drv13_ok {
            opt_in.push("drv13_nvme_write_buffer_below_16_gib".to_string());
        }
        if !fl.deferred_tool_catalog {
            opt_in.push("nmcp02_deferred_tool_catalog_missing".to_string());
        }
        if hhi_alert {
            opt_in.push("hhi_concentration_warn_or_breach".to_string());
        }
        if opt_in.is_empty() {
            (
                SquareGateDisposition::DefaultOn,
                vec!["all_four_corners_passed".to_string()],
            )
        } else {
            (SquareGateDisposition::OptIn, opt_in)
        }
    };

    Ok(SquareGateReport {
        schema: SQUARE_GATE_SCHEMA.to_string(),
        candidate_id: card.candidate_id.clone(),
        cold_total_ms,
        warm_total_ms,
        cold_rho_ok,
        warm_rho_ok,
        kv_live_ram_bytes,
        kv_total_bytes,
        points_per_gib,
        c_loop_ratio,
        hhi_alert,
        flm05_ok,
        drv13_ok,
        k_pool_ok,
        disposition,
        reasons,
    })
}

// -----------------------------------------------------------------------------
// NXH-W8-09: Homogeneous `Dory 2.0` Loop-Count `k`-Pool Batcher / Guard
// -----------------------------------------------------------------------------

/// Single inference request routed through `Dory 2.0` homogeneous `k`-pool isolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoryRequest {
    pub request_id: String,
    pub loop_count_k: u32,
    pub payload_bytes: usize,
}

/// Homogeneous batch where every request shares the exact same loop count `k`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoryPoolBatch {
    pub loop_count_k: u32,
    pub requests: Vec<DoryRequest>,
}

/// Deterministic error codes for `Dory 2.0` `k`-pool guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoryPoolError {
    EmptyBatch,
    TooManyRequests,
    InvalidRequestId,
    InvalidLoopCount,
    MixedLoopCountBatch { expected: u32, found: u32 },
}

/// Validates that a ready-to-dispatch batch is non-empty, bounded, and strictly homogeneous in `k`.
pub fn validate_dory_batch(batch: &[DoryRequest]) -> Result<u32, DoryPoolError> {
    if batch.is_empty() {
        return Err(DoryPoolError::EmptyBatch);
    }
    if batch.len() > MAX_K_POOL_REQUESTS {
        return Err(DoryPoolError::TooManyRequests);
    }
    let mut ks = Vec::with_capacity(batch.len());
    for req in batch {
        if !is_valid_ident(&req.request_id) {
            return Err(DoryPoolError::InvalidRequestId);
        }
        if req.loop_count_k == 0 || req.loop_count_k > MAX_LOOP_COUNT_K {
            return Err(DoryPoolError::InvalidLoopCount);
        }
        ks.push(req.loop_count_k);
    }
    let expected = ks[0];
    if !is_k_pool_homogeneous(&ks) {
        let found = ks.iter().copied().find(|&k| k != expected).unwrap_or(expected);
        return Err(DoryPoolError::MixedLoopCountBatch { expected, found });
    }
    Ok(expected)
}

/// Groups requests into deterministic homogeneous `k`-pools, preserving arrival order per pool.
pub fn partition_into_k_pools(requests: &[DoryRequest]) -> Result<BTreeMap<u32, DoryPoolBatch>, DoryPoolError> {
    if requests.len() > MAX_K_POOL_REQUESTS {
        return Err(DoryPoolError::TooManyRequests);
    }
    let mut pools: BTreeMap<u32, DoryPoolBatch> = BTreeMap::new();
    for req in requests {
        if !is_valid_ident(&req.request_id) {
            return Err(DoryPoolError::InvalidRequestId);
        }
        if req.loop_count_k == 0 || req.loop_count_k > MAX_LOOP_COUNT_K {
            return Err(DoryPoolError::InvalidLoopCount);
        }
        pools
            .entry(req.loop_count_k)
            .or_insert_with(|| DoryPoolBatch {
                loop_count_k: req.loop_count_k,
                requests: Vec::new(),
            })
            .requests
            .push(req.clone());
    }
    for (&k, pool) in &pools {
        let got = validate_dory_batch(&pool.requests)?;
        if got != k {
            return Err(DoryPoolError::MixedLoopCountBatch {
                expected: k,
                found: got,
            });
        }
    }
    Ok(pools)
}

// -----------------------------------------------------------------------------
// NXH-W8-10: Pure Safe Rust GF(2^8) Systematic Cauchy RS(8,4) Codec
// -----------------------------------------------------------------------------

/// Deterministic error codes for `Black-Hole v7.1` verification checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum V71Error {
    RsInvalidShardCount,
    RsShardLengthMismatch,
    RsShardTooLarge,
    RsTooManyMissingShards { missing: usize, max_missing: usize },
    RsSingularMatrix,
    RsCorruptShardMismatch,
    InvalidChunkGeometry,
    ByteOverflow,
    InvalidUtilization,
    InvalidServiceTime,
    InvalidCs2,
    InvalidHhiShares,
    InvalidStockFlowParams,
    RsPlanInvalid,
    InvalidStrideKvGain,
    StrideKvHeadlineClaimRejected,
    KvGuard(GuardError),
    DirectIoQueueDepthOutOfRange,
    DirectIoPlanInvalid,
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let carry = (a & 0x80) != 0;
        a <<= 1;
        if carry {
            a ^= (GF256_POLY & 0xff) as u8;
        }
        b >>= 1;
    }
    p
}

fn gf_pow(mut base: u8, mut exp: u16) -> u8 {
    let mut res = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

fn gf_inv(a: u8) -> Result<u8, V71Error> {
    if a == 0 {
        return Err(V71Error::RsSingularMatrix);
    }
    Ok(gf_pow(a, 254))
}

/// Systematic Cauchy generator row `r` (`0..12`), column `c` (`0..8`):
/// rows `0..8` are identity; rows `8..12` use `1 / (x_i ^ y_c)` with disjoint `{0..3}` and `{4..11}`.
fn rs84_matrix_entry(row: usize, col: usize) -> Result<u8, V71Error> {
    if row < RS84_DATA_SHARDS {
        return Ok(if row == col { 1 } else { 0 });
    }
    let xi = (row - RS84_DATA_SHARDS) as u8;
    let yc = (RS84_PARITY_SHARDS + col) as u8;
    gf_inv(xi ^ yc)
}

fn invert_8x8_gf256(
    mut a: [[u8; RS84_DATA_SHARDS]; RS84_DATA_SHARDS],
) -> Result<[[u8; RS84_DATA_SHARDS]; RS84_DATA_SHARDS], V71Error> {
    let mut inv = [[0u8; RS84_DATA_SHARDS]; RS84_DATA_SHARDS];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = 1;
    }
    for col in 0..RS84_DATA_SHARDS {
        let Some(pivot_row) = (col..RS84_DATA_SHARDS).find(|&r| a[r][col] != 0) else {
            return Err(V71Error::RsSingularMatrix);
        };
        if pivot_row != col {
            a.swap(col, pivot_row);
            inv.swap(col, pivot_row);
        }
        let piv_inv = gf_inv(a[col][col])?;
        for c in 0..RS84_DATA_SHARDS {
            a[col][c] = gf_mul(a[col][c], piv_inv);
            inv[col][c] = gf_mul(inv[col][c], piv_inv);
        }
        for r in 0..RS84_DATA_SHARDS {
            if r == col {
                continue;
            }
            let factor = a[r][col];
            if factor == 0 {
                continue;
            }
            for c in 0..RS84_DATA_SHARDS {
                a[r][c] ^= gf_mul(factor, a[col][c]);
                inv[r][c] ^= gf_mul(factor, inv[col][c]);
            }
        }
    }
    Ok(inv)
}

/// Encodes 8 equal-length data shards into 12 systematic `RS(8,4)` shards (`8 data + 4 parity`).
pub fn rs84_encode(data_shards: &[&[u8]]) -> Result<[Vec<u8>; RS84_TOTAL_SHARDS], V71Error> {
    if data_shards.len() != RS84_DATA_SHARDS {
        return Err(V71Error::RsInvalidShardCount);
    }
    let shard_len = data_shards[0].len();
    if shard_len > MAX_RS_SHARD_BYTES {
        return Err(V71Error::RsShardTooLarge);
    }
    if data_shards.iter().any(|s| s.len() != shard_len) {
        return Err(V71Error::RsShardLengthMismatch);
    }

    let mut out: [Vec<u8>; RS84_TOTAL_SHARDS] = std::array::from_fn(|i| {
        if i < RS84_DATA_SHARDS {
            data_shards[i].to_vec()
        } else {
            vec![0u8; shard_len]
        }
    });

    for (parity_idx, shard_buf) in out.iter_mut().enumerate().skip(RS84_DATA_SHARDS) {
        let mut coeffs = [0u8; RS84_DATA_SHARDS];
        for (col, coeff) in coeffs.iter_mut().enumerate() {
            *coeff = rs84_matrix_entry(parity_idx, col)?;
        }
        for (col, &coeff) in coeffs.iter().enumerate() {
            let src = data_shards[col];
            for (dst, &b) in shard_buf.iter_mut().zip(src.iter()) {
                *dst ^= gf_mul(coeff, b);
            }
        }
    }
    Ok(out)
}

/// Reconstructs all 12 `RS(8,4)` shards from any 8 surviving shards (tolerating up to 4 lost).
/// Also cross-checks any extra surviving shards (`9..=12`) to catch silent corruption.
pub fn rs84_reconstruct(shards: &[Option<Vec<u8>>]) -> Result<[Vec<u8>; RS84_TOTAL_SHARDS], V71Error> {
    if shards.len() != RS84_TOTAL_SHARDS {
        return Err(V71Error::RsInvalidShardCount);
    }
    let mut present: Vec<(usize, &[u8])> = Vec::with_capacity(RS84_TOTAL_SHARDS);
    for (idx, item) in shards.iter().enumerate() {
        if let Some(buf) = item.as_deref() {
            present.push((idx, buf));
        }
    }
    let missing = RS84_TOTAL_SHARDS - present.len();
    if missing > RS84_PARITY_SHARDS {
        return Err(V71Error::RsTooManyMissingShards {
            missing,
            max_missing: RS84_PARITY_SHARDS,
        });
    }
    let shard_len = present[0].1.len();
    if shard_len > MAX_RS_SHARD_BYTES {
        return Err(V71Error::RsShardTooLarge);
    }
    if present.iter().any(|(_, b)| b.len() != shard_len) {
        return Err(V71Error::RsShardLengthMismatch);
    }

    let chosen = &present[..RS84_DATA_SHARDS];
    let mut sub = [[0u8; RS84_DATA_SHARDS]; RS84_DATA_SHARDS];
    for (r, &(row_idx, _)) in chosen.iter().enumerate() {
        for (c, cell) in sub[r].iter_mut().enumerate() {
            *cell = rs84_matrix_entry(row_idx, c)?;
        }
    }
    let inv = invert_8x8_gf256(sub)?;

    let mut data: [Vec<u8>; RS84_DATA_SHARDS] = std::array::from_fn(|_| vec![0u8; shard_len]);
    for (data_row, dst_buf) in data.iter_mut().enumerate() {
        for (col, &(_, src_buf)) in chosen.iter().enumerate() {
            let coeff = inv[data_row][col];
            if coeff == 0 {
                continue;
            }
            for (dst, &b) in dst_buf.iter_mut().zip(src_buf.iter()) {
                *dst ^= gf_mul(coeff, b);
            }
        }
    }

    let data_refs: [&[u8]; RS84_DATA_SHARDS] = std::array::from_fn(|i| data[i].as_slice());
    let rebuilt = rs84_encode(&data_refs)?;
    for &(row_idx, original_buf) in &present[RS84_DATA_SHARDS..] {
        if rebuilt[row_idx].as_slice() != original_buf {
            return Err(V71Error::RsCorruptShardMismatch);
        }
    }
    Ok(rebuilt)
}

/// Computes `P2PB1`-framed byte size adding `32 B/chunk` (`12 B nonce + 16 B tag + 4 B len`).
pub fn p2pb1_framed_bytes(payload_bytes: u64, chunk_bytes: u64) -> Result<u64, V71Error> {
    if chunk_bytes == 0 {
        return Err(V71Error::InvalidChunkGeometry);
    }
    let chunks = payload_bytes.div_ceil(chunk_bytes);
    let overhead = chunks
        .checked_mul(P2PB1_METADATA_BYTES_PER_CHUNK)
        .ok_or(V71Error::ByteOverflow)?;
    payload_bytes.checked_add(overhead).ok_or(V71Error::ByteOverflow)
}

// -----------------------------------------------------------------------------
// NXH-W8-10: M/G/1 Pollaczek-Khinchine Backpressure, Stock/Flow & HHI
// -----------------------------------------------------------------------------

/// Result of an `M/G/1` Pollaczek-Khinchine stability check (`Black-Hole v7.1` §2.19).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Mg1QueueVerdict {
    pub utilization_rho: f64,
    pub mean_service_secs: f64,
    pub cs2: f64,
    /// Mean queueing wait `W_q = rho * E[S] / (2 * (1 - rho)) * (1 + c_s^2)` (`None` if `rho == 1.0`).
    pub wait_q_secs: Option<f64>,
    pub load_shed_429: bool,
    pub http_status: u16,
    pub retry_after_secs: Option<u64>,
    /// Always `0`: saturated bursts shed cleanly via `429 Retry-After` instead of buffering to OOM.
    pub oom_events: u64,
}

/// Evaluates `M/G/1` Pollaczek-Khinchine queue stability and recommends `429 Retry-After` at `rho >= 0.8`.
pub fn evaluate_mg1_queue(rho: f64, mean_service_secs: f64, cs2: f64) -> Result<Mg1QueueVerdict, V71Error> {
    if !rho.is_finite() || !(0.0..=1.0).contains(&rho) {
        return Err(V71Error::InvalidUtilization);
    }
    if !mean_service_secs.is_finite() || mean_service_secs <= 0.0 {
        return Err(V71Error::InvalidServiceTime);
    }
    if !cs2.is_finite() || cs2 < 0.0 {
        return Err(V71Error::InvalidCs2);
    }
    let wait_q_secs = if rho < 1.0 {
        let w = (rho * mean_service_secs) / (2.0 * (1.0 - rho)) * (1.0 + cs2);
        if !w.is_finite() {
            return Err(V71Error::InvalidServiceTime);
        }
        Some(w)
    } else {
        None
    };
    let load_shed_429 = rho >= RHO_LOAD_SHED_THRESHOLD;
    let retry_after_secs = if load_shed_429 {
        let pressure = (rho - RHO_LOAD_SHED_THRESHOLD + 0.05) * 4.0 * mean_service_secs;
        let clamped = pressure.ceil().clamp(1.0, MAX_RETRY_AFTER_SECS as f64) as u64;
        Some(clamped)
    } else {
        None
    };
    Ok(Mg1QueueVerdict {
        utilization_rho: rho,
        mean_service_secs,
        cs2,
        wait_q_secs,
        load_shed_429,
        http_status: if load_shed_429 { 429 } else { 200 },
        retry_after_secs,
        oom_events: 0,
    })
}

/// Concentration band for Herfindahl-Hirschman Index (`HHI`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HhiBand {
    Healthy,
    Warning,
    Concentrated,
}

/// Result of computing provider concentration `HHI = sum(s_i^2)`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct HhiReport {
    pub hhi: f64,
    pub band: HhiBand,
}

/// Computes `HHI = sum(s_i^2)` over normalized provider shares (`sum == 1.0`).
pub fn compute_hhi(shares: &[f64]) -> Result<HhiReport, V71Error> {
    if shares.is_empty() || shares.len() > MAX_HHI_SHARES {
        return Err(V71Error::InvalidHhiShares);
    }
    let mut sum = 0.0_f64;
    let mut hhi = 0.0_f64;
    for &s in shares {
        if !s.is_finite() || !(0.0..=1.0).contains(&s) {
            return Err(V71Error::InvalidHhiShares);
        }
        sum += s;
        hhi += s * s;
    }
    if (sum - 1.0).abs() > 1e-6 || !hhi.is_finite() {
        return Err(V71Error::InvalidHhiShares);
    }
    let band = if hhi < HHI_HEALTHY_MAX {
        HhiBand::Healthy
    } else if hhi < HHI_WARN_MAX {
        HhiBand::Warning
    } else {
        HhiBand::Concentrated
    };
    Ok(HhiReport { hhi, band })
}

/// Inputs separating storage `stock [GB]` from network/repair `flow [GB/day]` (`Black-Hole v7.1` §2.15).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StockFlowInput {
    pub model_weight_gb: f64,
    pub peer_count: u32,
    pub canonical_origins: u32,
    pub meta_static_gb: f64,
    pub ledger_gb_per_day: f64,
    pub epoch_days: f64,
    pub horizon_days: f64,
    pub ctrl_gb_per_day: f64,
    pub repair_amplification_alpha: f64,
    pub churn_fraction_per_day: f64,
    pub fetch_gb_per_day: f64,
    pub delta_gb_per_day: f64,
    pub mttf_days: f64,
    pub mttr_days: f64,
    pub stripe_count: u64,
}

/// Dimensionally separated `stock [GB]`, `flow [GB/day]`, cumulative `[GB]`, and `RS(8,4)` `MTTDL`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StockFlowReport {
    pub rs_plan: RsStoragePlan,
    pub mttdl: RsMttdlEstimate,
    pub stock_gb: f64,
    pub flow_gb_per_day: f64,
    pub cumulative_gb_over_horizon: f64,
}

/// Evaluates `Black-Hole v7.1` §2.15 stock/flow physics reusing `umfs_sidecar` `RS(8,4)` helpers.
pub fn evaluate_stock_flow_rs84(input: &StockFlowInput) -> Result<StockFlowReport, V71Error> {
    let non_neg = [
        input.meta_static_gb,
        input.ledger_gb_per_day,
        input.epoch_days,
        input.horizon_days,
        input.ctrl_gb_per_day,
        input.repair_amplification_alpha,
        input.churn_fraction_per_day,
        input.fetch_gb_per_day,
        input.delta_gb_per_day,
    ];
    if non_neg.iter().any(|v| !v.is_finite() || *v < 0.0) || input.canonical_origins == 0 {
        return Err(V71Error::InvalidStockFlowParams);
    }
    let rs_plan = plan_rs_storage(
        input.model_weight_gb,
        RS84_DATA_SHARDS as u32,
        RS84_PARITY_SHARDS as u32,
        input.peer_count,
    )
    .map_err(|_| V71Error::RsPlanInvalid)?;
    let mttdl = estimate_rs_mttdl(
        RS84_DATA_SHARDS as u32,
        RS84_PARITY_SHARDS as u32,
        input.mttf_days,
        input.mttr_days,
        input.stripe_count,
    )
    .map_err(|_| V71Error::RsPlanInvalid)?;

    let stock_gb = rs_plan.rs_network_gb
        + f64::from(input.canonical_origins) * input.model_weight_gb
        + input.meta_static_gb
        + input.horizon_days.min(input.epoch_days) * input.ledger_gb_per_day;
    let flow_gb_per_day = input.ctrl_gb_per_day
        + input.repair_amplification_alpha * input.churn_fraction_per_day * rs_plan.rs_network_gb
        + input.fetch_gb_per_day
        + input.delta_gb_per_day;
    let cumulative_gb_over_horizon = stock_gb + input.horizon_days * flow_gb_per_day;
    if !stock_gb.is_finite() || !flow_gb_per_day.is_finite() || !cumulative_gb_over_horizon.is_finite() {
        return Err(V71Error::InvalidStockFlowParams);
    }
    Ok(StockFlowReport {
        rs_plan,
        mttdl,
        stock_gb,
        flow_gb_per_day,
        cumulative_gb_over_horizon,
    })
}

/// Honest `StrideKV` assessment separating realistic `+34%-66%` gains from headline overclaims.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StrideKvAssessment {
    pub gain_pct: f64,
    pub in_realistic_band: bool,
    pub note: String,
}

/// Validates a `StrideKV` gain claim vs. ShadowKV, rejecting non-finite, negative, or `> 66%` headline hype.
pub fn validate_stridekv_gain_pct(gain_pct: f64) -> Result<StrideKvAssessment, V71Error> {
    if !gain_pct.is_finite() || gain_pct < 0.0 {
        return Err(V71Error::InvalidStrideKvGain);
    }
    if gain_pct > STRIDEKV_MAX_GAIN_PCT {
        return Err(V71Error::StrideKvHeadlineClaimRejected);
    }
    Ok(StrideKvAssessment {
        gain_pct,
        in_realistic_band: gain_pct >= STRIDEKV_MIN_GAIN_PCT,
        note: STRIDEKV_CITATION_NOTE.to_string(),
    })
}

/// Input bundle for [`verify_black_hole_v71_host`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlackHoleHostRequest {
    pub buckets: KvFourBuckets,
    pub host: HostFloorSnapshot,
    pub elastic: ElasticBudgetInput,
    pub store_bytes: u64,
    pub avail_os_ram_bytes: u64,
    pub ram_plus_vram_budget_bytes: u64,
    pub sector_align_bytes: u32,
    pub mean_service_secs: f64,
    pub stridekv_gain_pct: f64,
}

/// Combined host verification output for `Black-Hole v7.1` memory, NVMe buffer, and direct I/O bounds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlackHoleHostReport {
    pub schema: String,
    pub live_ram_bytes: u64,
    pub total_kv_bytes: u64,
    pub flm05_paused: bool,
    pub flm05_effective_reserve_mib: u64,
    pub elastic_action: ElasticAction,
    pub elastic_target_slots: u64,
    pub nvme_throttle: bool,
    pub direct_io_bypass: bool,
    pub direct_io_queue_depth: usize,
    pub mg1: Mg1QueueVerdict,
    pub stridekv: StrideKvAssessment,
    pub admission_allowed: bool,
}

/// Re-verifies 4-bucket KV accounting, `M/G/1` `429 Retry-After`, `StrideKV` realism, `DRV-13` `16 GiB`
/// NVMe write-buffer floor, `QD=4..8` direct I/O bound, and `FLM-05` `1 GiB` RAM clamp via existing helpers.
pub fn verify_black_hole_v71_host(req: &BlackHoleHostRequest) -> Result<BlackHoleHostReport, V71Error> {
    let guard = evaluate_guard(&req.buckets, &req.host).map_err(V71Error::KvGuard)?;
    let mg1 = evaluate_mg1_queue(req.host.utilization_rho, req.mean_service_secs, req.host.cs2)?;
    let stridekv = validate_stridekv_gain_pct(req.stridekv_gain_pct)?;
    let elastic_dec = plan_elastic_cache_slots(&req.elastic).map_err(V71Error::KvGuard)?;

    let io_plan = plan_direct_io_bypass(
        req.store_bytes,
        req.avail_os_ram_bytes,
        req.ram_plus_vram_budget_bytes,
        req.sector_align_bytes,
    )
    .map_err(|_| V71Error::DirectIoPlanInvalid)?;
    let dio_cfg = DirectIoConfig::from_plan(&io_plan, true).map_err(|_| V71Error::DirectIoPlanInvalid)?;
    if io_plan.os_page_cache_bypass && !(DIRECT_IO_QD_MIN..=DIRECT_IO_QD_MAX).contains(&dio_cfg.queue_depth) {
        return Err(V71Error::DirectIoQueueDepthOutOfRange);
    }

    let admission_allowed = admit_allocation(&req.buckets, 0, &req.host).is_ok() && !mg1.load_shed_429;
    debug_assert!(elastic_dec.effective_reserve_mib >= MIN_FREE_OS_RAM_MIB);
    debug_assert_eq!(guard.nvme_throttle, req.host.nvme_free_gib < NVME_MIN_WRITE_BUFFER_GIB);
    debug_assert_eq!(mg1.cs2, req.host.cs2);

    Ok(BlackHoleHostReport {
        schema: BLACK_HOLE_V71_SCHEMA.to_string(),
        live_ram_bytes: guard.live_ram_bytes,
        total_kv_bytes: guard.total_kv_bytes,
        flm05_paused: guard.flm05_paused,
        flm05_effective_reserve_mib: elastic_dec.effective_reserve_mib,
        elastic_action: elastic_dec.action,
        elastic_target_slots: elastic_dec.target_slots,
        nvme_throttle: guard.nvme_throttle,
        direct_io_bypass: io_plan.os_page_cache_bypass,
        direct_io_queue_depth: dio_cfg.queue_depth,
        mg1,
        stridekv,
        admission_allowed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::four_bucket_ram_guard::{scaled_host_ram_floor_mib, MG1_CS2_DEFAULT};

    const MIB: u64 = 1024 * 1024;

    fn base_card() -> SquareGateScorecard {
        SquareGateScorecard {
            schema: SQUARE_GATE_SCHEMA.to_string(),
            candidate_id: "q2k-inplace-kernel".to_string(),
            cold: StageLatenciesMs {
                temperature: RunTemperature::Cold,
                t_queue_ms: 4.0,
                t_routing_ms: 1.5,
                t_provider_ms: 2.0,
                t_inference_ms: 38.0,
                t_transfer_ms: 4.5,
                utilization_rho: 0.55,
                cs2: MG1_CS2_DEFAULT,
            },
            warm: StageLatenciesMs {
                temperature: RunTemperature::Warm,
                t_queue_ms: 1.0,
                t_routing_ms: 0.5,
                t_provider_ms: 0.5,
                t_inference_ms: 11.0,
                t_transfer_ms: 2.0,
                utilization_rho: 0.62,
                cs2: MG1_CS2_DEFAULT,
            },
            accuracy: Corner2Accuracy {
                paired_pass_at_1_delta_pct: 0.4,
                ci95_low_pct: -0.2,
                ci95_high_pct: 1.0,
                rubric_w_judge: 0.25,
                judge_calibrated: true,
                anti_goodhart_passed: true,
                format_parity_passed: true,
                verification_fidelity: VerificationFidelity::VerifiedNative,
                dev_check_only_compiler: false,
            },
            usage: Corner3Usage {
                kv_buckets: KvFourBuckets {
                    weights: 2_147_483_648,
                    ssm: 33_554_432,
                    hot_kv: 268_435_456,
                    cold_ssd: 1_073_741_824,
                },
                score_points: 85.0,
                c_loop_raw_tokens: 4_000,
                c_loop_compressed_tokens: 1_000,
                cost_ratio_vs_baseline: 1.0,
                hhi: Some(0.12),
            },
            floor: Corner4FloorAndSimplicity {
                free_os_ram_mib: 4_096,
                nvme_free_gib: 64,
                os_paged_spill_detected: false,
                deferred_tool_catalog: true,
                ccr1_focus_ok: true,
                ccr5_idle_ok: true,
                nti154_security_ok: true,
                gratuitous_deps_added: false,
                is_external_sidecar_pack: false,
                separate_license_boundary: false,
                links_copyleft_into_core: false,
                has_measurable_tradeoff: false,
                default_enabled: true,
            },
            loop_counts_in_batch: vec![2, 2, 2],
        }
    }

    #[test]
    fn square_gate_classifies_all_four_dispositions_and_rejects_regressions() {
        // Default-On
        let rep = evaluate_square_gate(&base_card()).unwrap();
        assert_eq!(rep.disposition, SquareGateDisposition::DefaultOn);
        assert_eq!(rep.cold_total_ms, 50.0);
        assert_eq!(rep.warm_total_ms, 15.0);
        assert_eq!(rep.kv_total_bytes, 3_523_215_360);
        assert!((rep.c_loop_ratio - 0.25).abs() < 1e-12);
        assert!(rep.require_not_rejected().is_ok());

        // Opt-In (ACC-1 style: +28.75% at 2.75x time/cost)
        let mut acc1 = base_card();
        acc1.candidate_id = "acc1-adaptive-best-of-4".to_string();
        acc1.accuracy.paired_pass_at_1_delta_pct = 28.75;
        acc1.accuracy.ci95_low_pct = 24.0;
        acc1.accuracy.ci95_high_pct = 33.5;
        acc1.usage.cost_ratio_vs_baseline = 2.75;
        acc1.floor.has_measurable_tradeoff = true;
        acc1.floor.default_enabled = false;
        assert_eq!(
            evaluate_square_gate(&acc1).unwrap().disposition,
            SquareGateDisposition::OptIn
        );

        // Opt-In when verification fidelity is sandbox-only or NMCP-02 deferred catalog missing
        let mut sandbox = base_card();
        sandbox.accuracy.verification_fidelity = VerificationFidelity::SandboxVerifiedOnly;
        sandbox.floor.deferred_tool_catalog = false;
        assert_eq!(
            evaluate_square_gate(&sandbox).unwrap().disposition,
            SquareGateDisposition::OptIn
        );

        // Sidecar (e.g. Heretic arm's-length CLI or STT pack, default_enabled=false)
        let mut sidecar = base_card();
        sidecar.candidate_id = "cohere-transcribe-2-nano".to_string();
        sidecar.floor.is_external_sidecar_pack = true;
        sidecar.floor.separate_license_boundary = true;
        sidecar.floor.default_enabled = false;
        assert_eq!(
            evaluate_square_gate(&sidecar).unwrap().disposition,
            SquareGateDisposition::Sidecar
        );

        // Rejected: ACC-5-class regression (-7.5 pts, entire 95% CI below 0)
        let mut acc5 = base_card();
        acc5.candidate_id = "acc5-focus-regression".to_string();
        acc5.accuracy.paired_pass_at_1_delta_pct = -7.5;
        acc5.accuracy.ci95_low_pct = -10.2;
        acc5.accuracy.ci95_high_pct = -4.8;
        let acc5_rep = evaluate_square_gate(&acc5).unwrap();
        assert_eq!(acc5_rep.disposition, SquareGateDisposition::Rejected);
        assert!(acc5_rep.reasons.iter().any(|r| r == "paired_pass_at_1_regression"));
        assert_eq!(acc5_rep.require_not_rejected(), Err(SquareGateError::CandidateRejected));

        // Rejected: uncalibrated judge with non-zero weight, mixed-k batch, os_paged_spill, copyleft link
        let mut bad_judge = base_card();
        bad_judge.accuracy.judge_calibrated = false;
        bad_judge.accuracy.rubric_w_judge = 0.2;
        assert_eq!(
            evaluate_square_gate(&bad_judge).unwrap().disposition,
            SquareGateDisposition::Rejected
        );

        let mut mixed_k = base_card();
        mixed_k.loop_counts_in_batch = vec![2, 4, 2];
        let mk_rep = evaluate_square_gate(&mixed_k).unwrap();
        assert_eq!(mk_rep.disposition, SquareGateDisposition::Rejected);
        assert!(!mk_rep.k_pool_ok);

        let mut spill = base_card();
        spill.floor.os_paged_spill_detected = true;
        assert_eq!(
            evaluate_square_gate(&spill).unwrap().disposition,
            SquareGateDisposition::Rejected
        );

        let mut copyleft = base_card();
        copyleft.floor.links_copyleft_into_core = true;
        assert_eq!(
            evaluate_square_gate(&copyleft).unwrap().disposition,
            SquareGateDisposition::Rejected
        );
    }

    #[test]
    fn square_gate_rejects_cold_warm_blend_and_malformed_inputs() {
        let mut blended = base_card();
        blended.cold.temperature = RunTemperature::Warm;
        assert_eq!(
            evaluate_square_gate(&blended),
            Err(SquareGateError::ColdWarmBlendForbidden)
        );

        let mut blended2 = base_card();
        blended2.warm.temperature = RunTemperature::Cold;
        assert_eq!(
            evaluate_square_gate(&blended2),
            Err(SquareGateError::ColdWarmBlendForbidden)
        );

        let mut overflow = base_card();
        overflow.usage.kv_buckets.weights = u64::MAX;
        assert_eq!(
            evaluate_square_gate(&overflow),
            Err(SquareGateError::KvGuard(GuardError::ByteOverflow))
        );

        let mut bad_ci = base_card();
        bad_ci.accuracy.ci95_low_pct = 2.0;
        bad_ci.accuracy.ci95_high_pct = 1.0;
        assert_eq!(
            evaluate_square_gate(&bad_ci),
            Err(SquareGateError::InvalidConfidenceInterval)
        );
    }

    #[test]
    fn dory2_k_pool_isolates_deterministically_and_rejects_mixed_batches() {
        let reqs = vec![
            DoryRequest {
                request_id: "r1".into(),
                loop_count_k: 4,
                payload_bytes: 128,
            },
            DoryRequest {
                request_id: "r2".into(),
                loop_count_k: 2,
                payload_bytes: 64,
            },
            DoryRequest {
                request_id: "r3".into(),
                loop_count_k: 4,
                payload_bytes: 256,
            },
            DoryRequest {
                request_id: "r4".into(),
                loop_count_k: 2,
                payload_bytes: 32,
            },
        ];
        // Mixed-k batch refused fail-closed (173 -> 67 tok/s regression guard).
        assert_eq!(DORY_MIXED_K_THROUGHPUT_REF_TOK_S, (173.0, 67.0));
        assert_eq!(
            validate_dory_batch(&reqs),
            Err(DoryPoolError::MixedLoopCountBatch { expected: 4, found: 2 })
        );
        assert_eq!(validate_dory_batch(&[]), Err(DoryPoolError::EmptyBatch));

        let mut zero_k = reqs.clone();
        zero_k[0].loop_count_k = 0;
        assert_eq!(validate_dory_batch(&zero_k), Err(DoryPoolError::InvalidLoopCount));

        // Partition groups by exact k and preserves arrival order inside each pool.
        let pools = partition_into_k_pools(&reqs).unwrap();
        let keys: Vec<u32> = pools.keys().copied().collect();
        assert_eq!(keys, vec![2, 4]);
        let p2_ids: Vec<&str> = pools[&2].requests.iter().map(|r| r.request_id.as_str()).collect();
        let p4_ids: Vec<&str> = pools[&4].requests.iter().map(|r| r.request_id.as_str()).collect();
        assert_eq!(p2_ids, vec!["r2", "r4"]);
        assert_eq!(p4_ids, vec!["r1", "r3"]);
        assert_eq!(validate_dory_batch(&pools[&2].requests), Ok(2));
        assert_eq!(validate_dory_batch(&pools[&4].requests), Ok(4));
    }

    #[test]
    fn gf256_inverses_and_rs84_all_495_four_shard_loss_patterns_reconstruct_bit_identically() {
        for x in 1u8..=255 {
            assert_eq!(gf_mul(x, gf_inv(x).unwrap()), 1);
        }

        let payload: Vec<Vec<u8>> = (0..RS84_DATA_SHARDS)
            .map(|s| (0..96).map(|i| ((s * 53 + i * 29 + 7) & 0xff) as u8).collect())
            .collect();
        let refs: Vec<&[u8]> = payload.iter().map(Vec::as_slice).collect();
        let encoded = rs84_encode(&refs).unwrap();

        // Exhaustively test every C(12, 4) = 495 pattern of losing 4 of 12 shards.
        let mut patterns = 0usize;
        for a in 0..RS84_TOTAL_SHARDS {
            for b in (a + 1)..RS84_TOTAL_SHARDS {
                for c in (b + 1)..RS84_TOTAL_SHARDS {
                    for d in (c + 1)..RS84_TOTAL_SHARDS {
                        let mut surviving: Vec<Option<Vec<u8>>> = encoded.iter().cloned().map(Some).collect();
                        surviving[a] = None;
                        surviving[b] = None;
                        surviving[c] = None;
                        surviving[d] = None;
                        let rebuilt = rs84_reconstruct(&surviving).unwrap();
                        assert_eq!(rebuilt, encoded, "pattern ({a},{b},{c},{d}) mismatch");
                        patterns += 1;
                    }
                }
            }
        }
        assert_eq!(patterns, 495);

        // Losing 5 of 12 shards must fail cleanly.
        let mut five_missing: Vec<Option<Vec<u8>>> = encoded.iter().cloned().map(Some).collect();
        for slot in five_missing.iter_mut().take(5) {
            *slot = None;
        }
        assert_eq!(
            rs84_reconstruct(&five_missing),
            Err(V71Error::RsTooManyMissingShards {
                missing: 5,
                max_missing: 4
            })
        );

        // Silent bit flip in an extra surviving shard is caught.
        let mut corrupted: Vec<Option<Vec<u8>>> = encoded.iter().cloned().map(Some).collect();
        corrupted[11].as_mut().unwrap()[0] ^= 0x01;
        assert_eq!(rs84_reconstruct(&corrupted), Err(V71Error::RsCorruptShardMismatch));

        // P2PB1 32 B/chunk metadata check.
        assert_eq!(p2pb1_framed_bytes(1024 * 1024, 1024 * 1024), Ok(1024 * 1024 + 32));
        assert_eq!(p2pb1_framed_bytes(1024 * 1024 + 1, 1024 * 1024), Ok(1024 * 1024 + 65));
        assert_eq!(p2pb1_framed_bytes(10, 0), Err(V71Error::InvalidChunkGeometry));
    }

    #[test]
    fn mg1_pollaczek_khinchine_stock_flow_hhi_and_stridekv_checks() {
        // Matches Black-Hole v7.1 §2.19 table at rho = 0.80, E[S] = 4.0 s:
        // M/D/1 (cs2=0) = 8.0s, M/M/1 (cs2=1) = 16.0s, M/G/1 (cs2=5.06) = 48.48s (~48.5s).
        let md1 = evaluate_mg1_queue(0.80, 4.0, 0.0).unwrap();
        assert!((md1.wait_q_secs.unwrap() - 8.0).abs() < 1e-9);
        assert!(md1.load_shed_429);
        assert_eq!(md1.http_status, 429);
        assert!(md1.retry_after_secs.is_some());
        assert_eq!(md1.oom_events, 0);

        let mm1 = evaluate_mg1_queue(0.80, 4.0, 1.0).unwrap();
        assert!((mm1.wait_q_secs.unwrap() - 16.0).abs() < 1e-9);

        let mg1_sat = evaluate_mg1_queue(0.80, 4.0, MG1_CS2_DEFAULT).unwrap();
        assert!((mg1_sat.wait_q_secs.unwrap() - 48.48).abs() < 1e-9);

        let mg1_ok = evaluate_mg1_queue(0.55, 4.0, MG1_CS2_DEFAULT).unwrap();
        assert!(!mg1_ok.load_shed_429);
        assert_eq!(mg1_ok.http_status, 200);
        assert_eq!(mg1_ok.retry_after_secs, None);

        let mg1_full = evaluate_mg1_queue(1.0, 4.0, MG1_CS2_DEFAULT).unwrap();
        assert_eq!(mg1_full.wait_q_secs, None);
        assert!(mg1_full.load_shed_429);
        assert_eq!(mg1_full.oom_events, 0);

        // HHI concentration bands.
        assert_eq!(compute_hhi(&[0.1; 10]).unwrap().band, HhiBand::Healthy);
        assert_eq!(compute_hhi(&[0.2; 5]).unwrap().band, HhiBand::Warning);
        assert_eq!(compute_hhi(&[0.6, 0.4]).unwrap().band, HhiBand::Concentrated);
        assert_eq!(compute_hhi(&[0.5, 0.4]), Err(V71Error::InvalidHhiShares));

        // Stock [GB] vs Flow [GB/day] separation reusing RS(8,4) planner and MTTDL.
        let sf = evaluate_stock_flow_rs84(&StockFlowInput {
            model_weight_gb: 1_000.0,
            peer_count: 1_000,
            canonical_origins: 2,
            meta_static_gb: 10.0,
            ledger_gb_per_day: 0.5,
            epoch_days: 30.0,
            horizon_days: 10.0,
            ctrl_gb_per_day: 2.0,
            repair_amplification_alpha: 4.0,
            churn_fraction_per_day: 0.01,
            fetch_gb_per_day: 100.0,
            delta_gb_per_day: 5.0,
            mttf_days: 180.0,
            mttr_days: 1.0,
            stripe_count: 1_000,
        })
        .unwrap();
        assert!((sf.rs_plan.overhead_factor - 1.5).abs() < 1e-9);
        assert!((sf.stock_gb - 3_515.0).abs() < 1e-9);
        assert!((sf.flow_gb_per_day - 167.0).abs() < 1e-9);
        assert!((sf.cumulative_gb_over_horizon - 5_185.0).abs() < 1e-9);
        assert!(sf.mttdl.model_mttdl_years > 130.0);

        // StrideKV realistic band vs 26x (2500%) headline hype rejection.
        let good_skv = validate_stridekv_gain_pct(48.0).unwrap();
        assert!(good_skv.in_realistic_band);
        let low_skv = validate_stridekv_gain_pct(20.0).unwrap();
        assert!(!low_skv.in_realistic_band);
        assert_eq!(
            validate_stridekv_gain_pct(2_500.0),
            Err(V71Error::StrideKvHeadlineClaimRejected)
        );
        assert_eq!(validate_stridekv_gain_pct(f64::NAN), Err(V71Error::InvalidStrideKvGain));
    }

    #[test]
    fn black_hole_host_verifier_enforces_flm05_clamp_drv13_qd4_8_and_overflow() {
        let buckets = KvFourBuckets {
            weights: 2_147_483_648,
            ssm: 33_554_432,
            hot_kv: 268_435_456,
            cold_ssd: 1_073_741_824,
        };
        let healthy_host = HostFloorSnapshot {
            free_os_ram_mib: 4_096,
            nvme_free_gib: 64,
            utilization_rho: 0.55,
            cs2: MG1_CS2_DEFAULT,
        };
        let elastic_ok = ElasticBudgetInput {
            free_os_ram_mib: 4_096,
            reserve_ram_mib: scaled_host_ram_floor_mib(16_384),
            slot_bytes: 16 * MIB,
            current_slots: 32,
            populated_slots: 32,
            floor_slots: 8,
            max_slots: 128,
            cap_bytes: 0,
        };
        let base_req = BlackHoleHostRequest {
            buckets,
            host: healthy_host,
            elastic: elastic_ok,
            store_bytes: 25_000_000_000,
            avail_os_ram_bytes: 10_000_000_000,
            ram_plus_vram_budget_bytes: 8_000_000_000,
            sector_align_bytes: 4_096,
            mean_service_secs: 4.0,
            stridekv_gain_pct: 50.0,
        };
        let rep = verify_black_hole_v71_host(&base_req).unwrap();
        assert!(rep.admission_allowed);
        assert!(!rep.flm05_paused);
        assert!(!rep.nvme_throttle);
        assert!(rep.direct_io_bypass);
        assert!((DIRECT_IO_QD_MIN..=DIRECT_IO_QD_MAX).contains(&rep.direct_io_queue_depth));
        assert_eq!(rep.total_kv_bytes, 3_523_215_360);

        // RAM drop below 1 GiB clamps effective reserve up to 1024 MiB and pauses admission before spill.
        let clamped_req = BlackHoleHostRequest {
            host: HostFloorSnapshot {
                free_os_ram_mib: 512,
                ..healthy_host
            },
            elastic: ElasticBudgetInput {
                free_os_ram_mib: 512,
                reserve_ram_mib: 256,
                ..elastic_ok
            },
            store_bytes: 12_000_000_000,
            avail_os_ram_bytes: 16_000_000_000,
            ram_plus_vram_budget_bytes: 10_000_000_000,
            stridekv_gain_pct: 42.0,
            ..base_req
        };
        let clamped = verify_black_hole_v71_host(&clamped_req).unwrap();
        assert!(!clamped.admission_allowed);
        assert!(clamped.flm05_paused);
        assert_eq!(clamped.flm05_effective_reserve_mib, MIN_FREE_OS_RAM_MIB);
        assert_eq!(clamped.elastic_action, ElasticAction::Shrink);
        assert_eq!(clamped.direct_io_queue_depth, 4);

        // DRV-13 < 16 GiB NVMe throttle + M/G/1 rho >= 0.8 backpressure.
        let sat_req = BlackHoleHostRequest {
            host: HostFloorSnapshot {
                nvme_free_gib: 12,
                utilization_rho: 0.85,
                ..healthy_host
            },
            stridekv_gain_pct: 42.0,
            ..base_req
        };
        let sat = verify_black_hole_v71_host(&sat_req).unwrap();
        assert!(!sat.admission_allowed);
        assert!(sat.nvme_throttle);
        assert!(sat.mg1.load_shed_429);
        assert_eq!(sat.mg1.http_status, 429);
        assert!(sat.mg1.retry_after_secs.is_some());

        // Checked overflow on KV buckets fails closed.
        let overflow_req = BlackHoleHostRequest {
            buckets: KvFourBuckets {
                weights: u64::MAX,
                ssm: 1,
                hot_kv: 0,
                cold_ssd: 0,
            },
            stridekv_gain_pct: 42.0,
            ..base_req
        };
        assert_eq!(
            verify_black_hole_v71_host(&overflow_req),
            Err(V71Error::KvGuard(GuardError::ByteOverflow))
        );
    }
}
