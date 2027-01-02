// =============================================================================
// File: crates/nxdb/src/wave_n9_kv_quant_geometry.rs
// Purpose:
//   - NXH-W9-03: Opt-in `LastKV` (`Zefan-Cai/LastKV`, MIT) selective layer-drop
//     and `FP8-K + INT4-V` planner with honest 4-bucket KV byte accounting,
//     fail-closed opt-in gate, `FLM-05` 1 GiB free OS RAM floor clamp/warning,
//     mandatory `(1.81, 2.50)` prefill slowdown range, and vision-replay KL
//     warning.
//   - NXH-W9-07: Clean-room `Trellis` tile-quantization feasibility model from
//     `danslo/neutrino2-vulkan` (MIT) `FORMAT.md` (`576` weights/tile = `18 * r`
//     bytes for `r in 4..=8`, `1.34 bpw` average reference mode vs. `Q4_K_M`
//     `~4.5 bpw`), embedded `shubhambaid/loop-tax` (Apache-2.0) `bf16check`
//     reference KLD table, and honest closed-runtime / `Fermion-Community-1.1`
//     weights licensing flags.
//   - NXH-W9-08: Pre-peer-review R&D deterministic 3D hyperplane-sign /
//     octant-sector candidate filter (`O_h` 9-plane arrangement, 48 sectors)
//     with bounded insert, configurable Hamming bit-flip and sector-count
//     expansion, and exact L2 top-k scoring over visited candidates.
// Clean-room boundary: zero `KVBits` code, zero closed-source `Neutrino-2`
//   runtime code, and zero non-commercial Samsung `LittleBit` code.
// Trust boundaries: caller-supplied sizing parameters, quant names, and 3D
//   coordinates; validated fail-closed.
// Security controls: zero `unsafe`, zero new Cargo deps, checked arithmetic
//   (CWE-190), strict finite/bounds validation (CWE-20), bounded memory and
//   sector expansion caps (CWE-400), fail-closed opt-in and floor guards
//   (CWE-636 / NIST SC-5); no filesystem or network I/O.
// Dependencies: serde, std only, plus existing `nxdb::{four_bucket_ram_guard,
//   morton_octree_3d}` modules.
// =============================================================================

use crate::four_bucket_ram_guard::{KvFourBuckets, MIN_FREE_OS_RAM_MIB};
use crate::morton_octree_3d::{squared_distance_3d, Bounds3D, SearchHit};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

// -----------------------------------------------------------------------------
// NXH-W9-03 constants (`Zefan-Cai/LastKV`, MIT)
// -----------------------------------------------------------------------------

/// Schema identifier for `LastKV` opt-in plans (`NXH-W9-03`).
pub const LASTKV_PLAN_SCHEMA: &str = "nxdb.wave_n9.lastkv_opt_in_plan.v1";
/// Standing policy default: `LastKV` is opt-in only and never enabled by default.
pub const LASTKV_DEFAULT_ENABLED: bool = false;
/// Reference full BF16 KV cache footprint per token (`20 KiB/tok = 20_480 B/tok`).
pub const LASTKV_FULL_BF16_BYTES_PER_TOK: u64 = 20 * 1024;
/// Reference selective layer-drop BF16 KV footprint per token (`2 KiB/tok = 2_048 B/tok`, `-90%`).
pub const LASTKV_SELECTIVE_BF16_BYTES_PER_TOK: u64 = 2 * 1024;
/// Reference selective layer-drop `FP8-K + INT4-V` KV footprint per token (`792 B/tok`, `25.86x` ref).
pub const LASTKV_FP8K_INT4V_BYTES_PER_TOK: u64 = 792;
/// Reported prefill latency slowdown multiplier range `(min, max)` for `LastKV`.
pub const LASTKV_PREFILL_SLOWDOWN_RANGE: (f64, f64) = (1.81, 2.50);
/// Vision-replay KL degradation warning is always attached to `LastKV` plans.
pub const LASTKV_VISION_REPLAY_KL_WARNING: bool = true;
/// Reference repository / license attribution for `LastKV`.
pub const LASTKV_SOURCE_REF: &str = "Zefan-Cai/LastKV";
/// Reference license identifier for `LastKV`.
pub const LASTKV_SOURCE_LICENSE: &str = "MIT";
/// `FLM-05` minimum free OS RAM floor in bytes (`1 GiB = 1_073_741_824 B`).
pub const FLM05_RAM_FLOOR_BYTES: u64 = MIN_FREE_OS_RAM_MIB * 1024 * 1024;

// -----------------------------------------------------------------------------
// NXH-W9-07 constants (`danslo/neutrino2-vulkan`, MIT + `shubhambaid/loop-tax`, Apache-2.0)
// -----------------------------------------------------------------------------

/// Schema identifier for `Trellis` feasibility reports (`NXH-W9-07`).
pub const TRELLIS_REPORT_SCHEMA: &str = "nxdb.wave_n9.trellis_feasibility.v1";
/// Number of quantized weights per `Trellis` tile (`FORMAT.md`).
pub const TRELLIS_WEIGHTS_PER_TILE: u64 = 576;
/// Bytes per unit of tile rate `r` (`tile_bytes = 18 * r` for `r in 4..=8`).
pub const TRELLIS_BYTES_PER_RATE_UNIT: u64 = 18;
/// Minimum supported `Trellis` tile rate `r` (`72 B/tile = 1.00 bpw`).
pub const TRELLIS_RATE_MIN: u8 = 4;
/// Maximum supported `Trellis` tile rate `r` (`144 B/tile = 2.00 bpw`).
pub const TRELLIS_RATE_MAX: u8 = 8;
/// Average reference `Trellis` effective bit-width (`1.34 bpw` = `67 / 400 B/weight`).
pub const TRELLIS_AVG_REF_BPW: f64 = 1.34;
const TRELLIS_AVG_REF_BYTES_NUM: u128 = 67;
const TRELLIS_AVG_REF_BYTES_DEN: u128 = 400;
/// Reference `Q4_K_M` effective bit-width (`4.5 bpw` = `9 / 16 B/weight`).
pub const TRELLIS_Q4_K_M_BPW: f64 = 4.5;
const Q4_K_M_BYTES_NUM: u128 = 9;
const Q4_K_M_BYTES_DEN: u128 = 16;
/// Official `Neutrino-2` runtime remains closed-source / commercial.
pub const TRELLIS_OFFICIAL_RUNTIME_CLOSED_COMMERCIAL: bool = true;
/// License tag attached to `Neutrino-2` / `Fermion` model weights.
pub const TRELLIS_WEIGHTS_LICENSE: &str = "Fermion-Community-1.1";
/// Clean-room format reference attribution.
pub const TRELLIS_FORMAT_REF: &str = "danslo/neutrino2-vulkan (MIT) FORMAT.md";
/// KLD table reference attribution.
pub const LOOP_TAX_SOURCE_REF: &str = "shubhambaid/loop-tax (Apache-2.0) bf16check";

/// Embedded `shubhambaid/loop-tax` (`Apache-2.0`) `bf16check` reference KLD values.
pub const LOOP_TAX_BF16CHECK_KLD: &[(&str, f64)] = &[
    ("nvfp4", 0.00238),
    ("q8_0", 0.00261),
    ("iq4_nl_ggml", 0.00692),
    ("q4_k_m", 0.01180),
    ("iq4_nl_bf16", 0.01474),
];

// -----------------------------------------------------------------------------
// NXH-W9-08 constants (pre-peer-review R&D 3D hyperplane-sector filter)
// -----------------------------------------------------------------------------

/// Explicitly false until external peer review validates the index bounds and recall curve.
pub const PEER_REVIEWED: bool = false;
/// Maturity status tag for `HyperplaneSectorRAndDIndex`.
pub const STATUS: &str = "PRE_PEER_REVIEW_R_AND_D";
/// Number of deterministic `O_h` symmetry hyperplanes (3 axis + 6 face-diagonal planes).
pub const HYPERPLANE_COUNT: usize = 9;
/// Total theoretical bit-mask slots (`1 << 9 = 512`); at most 48 sectors are geometrically non-empty.
pub const MAX_SECTOR_SLOTS: usize = 1 << HYPERPLANE_COUNT;
/// Hard ceiling on points stored in `HyperplaneSectorRAndDIndex` (`CWE-400`).
pub const MAX_POINTS: usize = 100_000;
const MAX_QUANT_NAME_LEN: usize = 64;

/// Exact cube/octahedral symmetry plane normals (`{ -1, 0, 1 }` coefficients only; zero irrational rounding).
const OH_HYPERPLANES: [[f64; 3]; HYPERPLANE_COUNT] = [
    [1.0, 0.0, 0.0],
    [0.0, 1.0, 0.0],
    [0.0, 0.0, 1.0],
    [1.0, -1.0, 0.0],
    [1.0, 1.0, 0.0],
    [1.0, 0.0, -1.0],
    [1.0, 0.0, 1.0],
    [0.0, 1.0, -1.0],
    [0.0, 1.0, 1.0],
];

// -----------------------------------------------------------------------------
// Shared error type
// -----------------------------------------------------------------------------

/// Deterministic typed error codes returned across Wave W9-C helpers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaveN9Error {
    LastKvOptInRequired,
    ZeroWeights,
    ZeroContextTokens,
    MissingHotKvForColdSsd,
    ArithmeticOverflow(&'static str),
    InvalidTrellisRate(u8),
    ZeroWeightCount,
    UnknownLoopTaxQuant(String),
    NonFiniteValue(&'static str),
    InvalidCapacity(usize),
    CapacityExceeded(usize),
    InvalidSectorExpansion,
}

impl fmt::Display for WaveN9Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LastKvOptInRequired => {
                write!(f, "LastKV activation refused: opt_in_acknowledged must be true")
            }
            Self::ZeroWeights => write!(f, "weights_bytes must be > 0 for honest 4-bucket accounting"),
            Self::ZeroContextTokens => write!(f, "context_tokens must be > 0"),
            Self::MissingHotKvForColdSsd => {
                write!(f, "cold_ssd_bytes > 0 requires hot_kv_bytes > 0")
            }
            Self::ArithmeticOverflow(ctx) => write!(f, "checked integer overflow in {ctx}"),
            Self::InvalidTrellisRate(r) => {
                write!(
                    f,
                    "trellis tile rate r={r} outside valid range {TRELLIS_RATE_MIN}..={TRELLIS_RATE_MAX}"
                )
            }
            Self::ZeroWeightCount => write!(f, "weight_count must be > 0"),
            Self::UnknownLoopTaxQuant(name) => {
                write!(f, "unknown loop-tax bf16check quantization profile: {name}")
            }
            Self::NonFiniteValue(ctx) => write!(f, "non-finite floating-point value in {ctx}"),
            Self::InvalidCapacity(cap) => {
                write!(f, "max_points {cap} must be in 1..={MAX_POINTS}")
            }
            Self::CapacityExceeded(cap) => {
                write!(f, "hyperplane sector index reached configured cap of {cap} points")
            }
            Self::InvalidSectorExpansion => {
                write!(
                    f,
                    "sector expansion requires max_bit_flips in 0..={HYPERPLANE_COUNT} and max_sectors_visited in 1..={MAX_SECTOR_SLOTS}"
                )
            }
        }
    }
}

impl std::error::Error for WaveN9Error {}

// -----------------------------------------------------------------------------
// NXH-W9-03: LastKV opt-in planner
// -----------------------------------------------------------------------------

/// Compression mode evaluated by [`plan_lastkv_opt_in`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LastKvMode {
    /// Selective layer-drop BF16 (`20 KiB/tok -> 2 KiB/tok`, `-90%`, `10.0x` reduction).
    SelectiveLayerDropBf16,
    /// Selective layer-drop with `FP8-K + INT4-V` (`792 B/tok`, `25.86x` ref vs. `20 KiB/tok`).
    #[default]
    SelectiveLayerDropFp8KInt4V,
}

impl LastKvMode {
    /// Exact reference bytes per token for this mode.
    pub const fn bytes_per_token(self) -> u64 {
        match self {
            Self::SelectiveLayerDropBf16 => LASTKV_SELECTIVE_BF16_BYTES_PER_TOK,
            Self::SelectiveLayerDropFp8KInt4V => LASTKV_FP8K_INT4V_BYTES_PER_TOK,
        }
    }
}

/// Honest 4-bucket memory accounting snapshot with checked byte total (`HKV/issues/1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FourBucketBreakdown {
    pub weights_bytes: u64,
    pub ssm_bytes: u64,
    pub hot_kv_bytes: u64,
    pub cold_ssd_bytes: u64,
    pub total_bytes: u64,
}

impl FourBucketBreakdown {
    /// Constructs a validated 4-bucket breakdown using checked addition (`CWE-190`).
    pub fn checked_new(
        weights_bytes: u64,
        ssm_bytes: u64,
        hot_kv_bytes: u64,
        cold_ssd_bytes: u64,
        ctx: &'static str,
    ) -> Result<Self, WaveN9Error> {
        if weights_bytes == 0 {
            return Err(WaveN9Error::ZeroWeights);
        }
        if cold_ssd_bytes > 0 && hot_kv_bytes == 0 {
            return Err(WaveN9Error::MissingHotKvForColdSsd);
        }
        let total_bytes = weights_bytes
            .checked_add(ssm_bytes)
            .and_then(|v| v.checked_add(hot_kv_bytes))
            .and_then(|v| v.checked_add(cold_ssd_bytes))
            .ok_or(WaveN9Error::ArithmeticOverflow(ctx))?;
        Ok(Self {
            weights_bytes,
            ssm_bytes,
            hot_kv_bytes,
            cold_ssd_bytes,
            total_bytes,
        })
    }

    /// Converts to the shared `four_bucket_ram_guard::KvFourBuckets` structure.
    pub const fn to_kv_four_buckets(self) -> KvFourBuckets {
        KvFourBuckets {
            weights: self.weights_bytes,
            ssm: self.ssm_bytes,
            hot_kv: self.hot_kv_bytes,
            cold_ssd: self.cold_ssd_bytes,
        }
    }

    /// Checked sum of live RAM/VRAM buckets (`weights_bytes + ssm_bytes + hot_kv_bytes`).
    pub fn live_ram_bytes(self) -> Result<u64, WaveN9Error> {
        self.weights_bytes
            .checked_add(self.ssm_bytes)
            .and_then(|v| v.checked_add(self.hot_kv_bytes))
            .ok_or(WaveN9Error::ArithmeticOverflow("live_ram_bytes"))
    }
}

/// Configuration for opt-in `LastKV` planning (`default_enabled` defaults to `false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastKvOptInConfig {
    /// Policy flag; always defaults to `false`.
    pub default_enabled: bool,
    /// Must be explicitly `true` before [`plan_lastkv_opt_in`] admits a plan.
    pub opt_in_acknowledged: bool,
    /// Selected `LastKV` compression mode.
    pub mode: LastKvMode,
    /// Resident model weights in bytes (must be `> 0`).
    pub weights_bytes: u64,
    /// Recurrent SSM / linear-attention state in bytes.
    pub ssm_bytes: u64,
    /// Existing cold SSD/NVMe paged KV bytes.
    pub cold_ssd_bytes: u64,
    /// Target sequence length in tokens (must be `> 0`).
    pub context_tokens: u64,
    /// Total currently free OS RAM in bytes before admitting this workload.
    pub available_os_ram_bytes: u64,
}

impl Default for LastKvOptInConfig {
    fn default() -> Self {
        Self {
            default_enabled: LASTKV_DEFAULT_ENABLED,
            opt_in_acknowledged: false,
            mode: LastKvMode::SelectiveLayerDropFp8KInt4V,
            weights_bytes: 0,
            ssm_bytes: 0,
            cold_ssd_bytes: 0,
            context_tokens: 0,
            available_os_ram_bytes: 0,
        }
    }
}

/// Verified `LastKV` opt-in capacity plan with honest 4-bucket totals and `FLM-05` floor clamping.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LastKvOptInPlan {
    pub schema: String,
    pub source_ref: String,
    pub source_license: String,
    pub mode: LastKvMode,
    pub context_tokens: u64,
    pub full_kv_bytes_per_tok: u64,
    pub selective_bf16_bytes_per_tok: u64,
    pub selective_fp8k_int4v_bytes_per_tok: u64,
    pub selected_bytes_per_tok: u64,
    /// Full BF16 (`20 KiB/tok`) honest 4-bucket breakdown.
    pub full_kv_buckets: FourBucketBreakdown,
    /// Selective layer-drop BF16 (`2 KiB/tok`, `-90%`) honest 4-bucket breakdown.
    pub selective_bf16_buckets: FourBucketBreakdown,
    /// Selective layer-drop `FP8-K + INT4-V` (`792 B/tok`, `25.86x` ref) honest 4-bucket breakdown.
    pub selective_fp8k_int4v_buckets: FourBucketBreakdown,
    /// Active selected mode honest 4-bucket breakdown.
    pub selected_buckets: FourBucketBreakdown,
    /// KV reduction factor for selective BF16 (`20_480 / 2_048 = 10.0`).
    pub bf16_drop_reduction_ratio: f64,
    /// KV savings percentage for selective BF16 (`90.0%`).
    pub bf16_drop_savings_pct: f64,
    /// KV reduction factor for `FP8-K + INT4-V` (`20_480 / 792 ≈ 25.86`).
    pub fp8k_int4v_reduction_ratio: f64,
    /// Reduction factor of the selected mode vs. full BF16 KV.
    pub selected_reduction_ratio: f64,
    /// `FLM-05` free OS RAM floor in bytes (`1_073_741_824 B`).
    pub flm05_ram_floor_bytes: u64,
    /// Projected free OS RAM after loading `weights + ssm + selected hot_kv` (saturates at `0`).
    pub projected_free_os_ram_bytes: u64,
    /// True when the workload breaches or cannot preserve the `1 GiB` `FLM-05` OS RAM floor.
    pub flm05_floor_warning: bool,
    /// Hot KV bytes admissible without crossing the `FLM-05` `1 GiB` floor.
    pub flm05_clamped_hot_kv_bytes: u64,
    /// Hot KV bytes that must spill to cold SSD (or be refused) to hold the `FLM-05` floor.
    pub flm05_spilled_to_cold_bytes: u64,
    /// Maximum context length fitting inside `flm05_clamped_hot_kv_bytes` under the selected mode.
    pub flm05_max_context_tokens: u64,
    /// Always `(1.81, 2.50)` prefill latency slowdown range.
    pub prefill_slowdown_range: (f64, f64),
    /// Always `true` to warn callers about vision-replay KL drift.
    pub vision_replay_kl_warning: bool,
}

/// Validates explicit opt-in acknowledgement and builds an honest `LastKV` 4-bucket capacity plan.
pub fn plan_lastkv_opt_in(config: &LastKvOptInConfig) -> Result<LastKvOptInPlan, WaveN9Error> {
    if !config.opt_in_acknowledged {
        return Err(WaveN9Error::LastKvOptInRequired);
    }
    if config.weights_bytes == 0 {
        return Err(WaveN9Error::ZeroWeights);
    }
    if config.context_tokens == 0 {
        return Err(WaveN9Error::ZeroContextTokens);
    }

    let full_hot = config
        .context_tokens
        .checked_mul(LASTKV_FULL_BF16_BYTES_PER_TOK)
        .ok_or(WaveN9Error::ArithmeticOverflow("full_kv_hot_bytes"))?;
    let bf16_hot = config
        .context_tokens
        .checked_mul(LASTKV_SELECTIVE_BF16_BYTES_PER_TOK)
        .ok_or(WaveN9Error::ArithmeticOverflow("selective_bf16_hot_bytes"))?;
    let fp8_hot = config
        .context_tokens
        .checked_mul(LASTKV_FP8K_INT4V_BYTES_PER_TOK)
        .ok_or(WaveN9Error::ArithmeticOverflow("selective_fp8k_int4v_hot_bytes"))?;

    let full_kv_buckets = FourBucketBreakdown::checked_new(
        config.weights_bytes,
        config.ssm_bytes,
        full_hot,
        config.cold_ssd_bytes,
        "full_kv_buckets",
    )?;
    let selective_bf16_buckets = FourBucketBreakdown::checked_new(
        config.weights_bytes,
        config.ssm_bytes,
        bf16_hot,
        config.cold_ssd_bytes,
        "selective_bf16_buckets",
    )?;
    let selective_fp8k_int4v_buckets = FourBucketBreakdown::checked_new(
        config.weights_bytes,
        config.ssm_bytes,
        fp8_hot,
        config.cold_ssd_bytes,
        "selective_fp8k_int4v_buckets",
    )?;

    let selected_buckets = match config.mode {
        LastKvMode::SelectiveLayerDropBf16 => selective_bf16_buckets,
        LastKvMode::SelectiveLayerDropFp8KInt4V => selective_fp8k_int4v_buckets,
    };
    let selected_bytes_per_tok = config.mode.bytes_per_token();

    let base_live_bytes = config
        .weights_bytes
        .checked_add(config.ssm_bytes)
        .ok_or(WaveN9Error::ArithmeticOverflow("base_live_bytes"))?;
    let selected_live_bytes = selected_buckets.live_ram_bytes()?;
    let projected_free_os_ram_bytes = config.available_os_ram_bytes.saturating_sub(selected_live_bytes);

    let usable_after_floor = config.available_os_ram_bytes.saturating_sub(FLM05_RAM_FLOOR_BYTES);
    let max_hot_kv_budget = usable_after_floor.saturating_sub(base_live_bytes);
    let flm05_clamped_hot_kv_bytes = selected_buckets.hot_kv_bytes.min(max_hot_kv_budget);
    let flm05_spilled_to_cold_bytes = selected_buckets.hot_kv_bytes.saturating_sub(flm05_clamped_hot_kv_bytes);
    let flm05_floor_warning =
        config.available_os_ram_bytes < FLM05_RAM_FLOOR_BYTES || projected_free_os_ram_bytes < FLM05_RAM_FLOOR_BYTES;
    let flm05_max_context_tokens = flm05_clamped_hot_kv_bytes / selected_bytes_per_tok;

    let bf16_drop_reduction_ratio = LASTKV_FULL_BF16_BYTES_PER_TOK as f64 / LASTKV_SELECTIVE_BF16_BYTES_PER_TOK as f64;
    let bf16_drop_savings_pct = (1.0 - (1.0 / bf16_drop_reduction_ratio)) * 100.0;
    let fp8k_int4v_reduction_ratio = LASTKV_FULL_BF16_BYTES_PER_TOK as f64 / LASTKV_FP8K_INT4V_BYTES_PER_TOK as f64;
    let selected_reduction_ratio = LASTKV_FULL_BF16_BYTES_PER_TOK as f64 / selected_bytes_per_tok as f64;

    Ok(LastKvOptInPlan {
        schema: LASTKV_PLAN_SCHEMA.to_string(),
        source_ref: LASTKV_SOURCE_REF.to_string(),
        source_license: LASTKV_SOURCE_LICENSE.to_string(),
        mode: config.mode,
        context_tokens: config.context_tokens,
        full_kv_bytes_per_tok: LASTKV_FULL_BF16_BYTES_PER_TOK,
        selective_bf16_bytes_per_tok: LASTKV_SELECTIVE_BF16_BYTES_PER_TOK,
        selective_fp8k_int4v_bytes_per_tok: LASTKV_FP8K_INT4V_BYTES_PER_TOK,
        selected_bytes_per_tok,
        full_kv_buckets,
        selective_bf16_buckets,
        selective_fp8k_int4v_buckets,
        selected_buckets,
        bf16_drop_reduction_ratio,
        bf16_drop_savings_pct,
        fp8k_int4v_reduction_ratio,
        selected_reduction_ratio,
        flm05_ram_floor_bytes: FLM05_RAM_FLOOR_BYTES,
        projected_free_os_ram_bytes,
        flm05_floor_warning,
        flm05_clamped_hot_kv_bytes,
        flm05_spilled_to_cold_bytes,
        flm05_max_context_tokens,
        prefill_slowdown_range: LASTKV_PREFILL_SLOWDOWN_RANGE,
        vision_replay_kl_warning: LASTKV_VISION_REPLAY_KL_WARNING,
    })
}

// -----------------------------------------------------------------------------
// NXH-W9-07: Clean-room Trellis tile math & loop-tax KLD reference
// -----------------------------------------------------------------------------

/// Single entry from the embedded `shubhambaid/loop-tax` (`Apache-2.0`) `bf16check` table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoopTaxKldEntry {
    pub quant: String,
    pub bf16check_kld: f64,
}

/// Looks up a reference `bf16check` KLD value from `shubhambaid/loop-tax` (`Apache-2.0`).
/// Matching is ASCII case-insensitive after trimming surrounding whitespace.
pub fn lookup_loop_tax_kld(quant_name: &str) -> Option<f64> {
    let trimmed = quant_name.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_QUANT_NAME_LEN {
        return None;
    }
    let normalized = trimmed.to_ascii_lowercase();
    LOOP_TAX_BF16CHECK_KLD
        .iter()
        .find(|(name, _)| *name == normalized.as_str())
        .map(|(_, kld)| *kld)
}

/// Input specification for clean-room `Trellis` tile-quantization feasibility evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrellisLoopSpec {
    /// Tile rate `r` in `4..=8` (`tile_bytes = 18 * r` for `576` weights/tile).
    pub rate_r: u8,
    /// Total parameter count to model (must be `> 0`).
    pub weight_count: u64,
    /// When `true`, selects the `1.34 bpw` average reference mode for active VRAM/ratio metrics.
    pub use_avg_ref_mode: bool,
    /// Quantization baseline key in `LOOP_TAX_BF16CHECK_KLD` (e.g., `"q4_k_m"`).
    pub reference_quant: String,
}

impl Default for TrellisLoopSpec {
    fn default() -> Self {
        Self {
            rate_r: 5,
            weight_count: 1_000_000_000,
            use_avg_ref_mode: false,
            reference_quant: "q4_k_m".to_string(),
        }
    }
}

/// Feasibility and licensing report produced by [`evaluate_trellis_loop_feasibility`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrellisFeasibilityReport {
    pub schema: String,
    pub format_ref: String,
    pub kld_source_ref: String,
    pub weights_per_tile: u64,
    pub rate_r: u8,
    pub tile_bytes: u64,
    pub tile_count: u64,
    pub weight_count: u64,
    pub use_avg_ref_mode: bool,
    pub rate_bpw: f64,
    pub avg_ref_bpw: f64,
    pub active_bpw: f64,
    pub tile_vram_bytes: u64,
    pub avg_ref_vram_bytes: u64,
    pub compressed_vram_bytes: u64,
    pub bf16_baseline_bytes: u64,
    pub q4_k_m_baseline_bytes: u64,
    pub compression_ratio_vs_bf16: f64,
    pub compression_ratio_vs_q4_k_m: f64,
    /// Idealized memory-bandwidth-bound speedup vs. `Q4_K_M` (`~4.5 bpw`); real wall-clock speedup
    /// depends on tile-dequant compute and must be benchmarked cold/warm separately.
    pub effective_bandwidth_speedup_vs_q4_k_m: f64,
    pub reference_quant: String,
    pub reference_kld: f64,
    pub loop_tax_kld_table: Vec<LoopTaxKldEntry>,
    pub official_runtime_closed_commercial: bool,
    pub weights_license: String,
}

/// Evaluates clean-room `Trellis` tile-quantization memory savings and embeds `loop-tax` KLD context.
pub fn evaluate_trellis_loop_feasibility(spec: &TrellisLoopSpec) -> Result<TrellisFeasibilityReport, WaveN9Error> {
    if !(TRELLIS_RATE_MIN..=TRELLIS_RATE_MAX).contains(&spec.rate_r) {
        return Err(WaveN9Error::InvalidTrellisRate(spec.rate_r));
    }
    if spec.weight_count == 0 {
        return Err(WaveN9Error::ZeroWeightCount);
    }
    let normalized_quant = spec.reference_quant.trim().to_ascii_lowercase();
    let reference_kld = lookup_loop_tax_kld(&normalized_quant)
        .ok_or_else(|| WaveN9Error::UnknownLoopTaxQuant(spec.reference_quant.clone()))?;

    let tile_bytes = TRELLIS_BYTES_PER_RATE_UNIT
        .checked_mul(u64::from(spec.rate_r))
        .ok_or(WaveN9Error::ArithmeticOverflow("trellis_tile_bytes"))?;
    let tile_count = spec.weight_count.div_ceil(TRELLIS_WEIGHTS_PER_TILE);
    let tile_vram_bytes = tile_count
        .checked_mul(tile_bytes)
        .ok_or(WaveN9Error::ArithmeticOverflow("trellis_tile_vram_bytes"))?;

    let avg_ref_vram_u128 = u128::from(spec.weight_count)
        .checked_mul(TRELLIS_AVG_REF_BYTES_NUM)
        .ok_or(WaveN9Error::ArithmeticOverflow("trellis_avg_ref_vram_bytes"))?
        .div_ceil(TRELLIS_AVG_REF_BYTES_DEN);
    let avg_ref_vram_bytes =
        u64::try_from(avg_ref_vram_u128).map_err(|_| WaveN9Error::ArithmeticOverflow("trellis_avg_ref_vram_bytes"))?;

    let q4_k_m_u128 = u128::from(spec.weight_count)
        .checked_mul(Q4_K_M_BYTES_NUM)
        .ok_or(WaveN9Error::ArithmeticOverflow("q4_k_m_baseline_bytes"))?
        .div_ceil(Q4_K_M_BYTES_DEN);
    let q4_k_m_baseline_bytes =
        u64::try_from(q4_k_m_u128).map_err(|_| WaveN9Error::ArithmeticOverflow("q4_k_m_baseline_bytes"))?;

    let bf16_baseline_bytes = spec
        .weight_count
        .checked_mul(2)
        .ok_or(WaveN9Error::ArithmeticOverflow("bf16_baseline_bytes"))?;

    let rate_bpw = (tile_bytes as f64 * 8.0) / TRELLIS_WEIGHTS_PER_TILE as f64;
    let (active_bpw, compressed_vram_bytes) = if spec.use_avg_ref_mode {
        (TRELLIS_AVG_REF_BPW, avg_ref_vram_bytes)
    } else {
        (rate_bpw, tile_vram_bytes)
    };

    let compression_ratio_vs_bf16 = bf16_baseline_bytes as f64 / compressed_vram_bytes as f64;
    let compression_ratio_vs_q4_k_m = q4_k_m_baseline_bytes as f64 / compressed_vram_bytes as f64;
    let effective_bandwidth_speedup_vs_q4_k_m = compression_ratio_vs_q4_k_m;

    let loop_tax_kld_table = LOOP_TAX_BF16CHECK_KLD
        .iter()
        .map(|(quant, kld)| LoopTaxKldEntry {
            quant: (*quant).to_string(),
            bf16check_kld: *kld,
        })
        .collect();

    Ok(TrellisFeasibilityReport {
        schema: TRELLIS_REPORT_SCHEMA.to_string(),
        format_ref: TRELLIS_FORMAT_REF.to_string(),
        kld_source_ref: LOOP_TAX_SOURCE_REF.to_string(),
        weights_per_tile: TRELLIS_WEIGHTS_PER_TILE,
        rate_r: spec.rate_r,
        tile_bytes,
        tile_count,
        weight_count: spec.weight_count,
        use_avg_ref_mode: spec.use_avg_ref_mode,
        rate_bpw,
        avg_ref_bpw: TRELLIS_AVG_REF_BPW,
        active_bpw,
        tile_vram_bytes,
        avg_ref_vram_bytes,
        compressed_vram_bytes,
        bf16_baseline_bytes,
        q4_k_m_baseline_bytes,
        compression_ratio_vs_bf16,
        compression_ratio_vs_q4_k_m,
        effective_bandwidth_speedup_vs_q4_k_m,
        reference_quant: normalized_quant,
        reference_kld,
        loop_tax_kld_table,
        official_runtime_closed_commercial: TRELLIS_OFFICIAL_RUNTIME_CLOSED_COMMERCIAL,
        weights_license: TRELLIS_WEIGHTS_LICENSE.to_string(),
    })
}

// -----------------------------------------------------------------------------
// NXH-W9-08: Pre-peer-review R&D 3D hyperplane-sign / octant-sector filter
// -----------------------------------------------------------------------------

/// Query expansion bounds for [`HyperplaneSectorRAndDIndex::knn_query`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SectorQueryConfig {
    /// Maximum Hamming bit-flips across the 9 hyperplane signs (`0..=9`).
    pub max_bit_flips: u32,
    /// Hard cap on visited non-empty sectors (`1..=512`, `CWE-400`).
    pub max_sectors_visited: usize,
}

impl Default for SectorQueryConfig {
    fn default() -> Self {
        Self {
            max_bit_flips: 2,
            max_sectors_visited: 16,
        }
    }
}

/// Deterministic query output and visitation telemetry from [`HyperplaneSectorRAndDIndex`].
#[derive(Debug, Clone, PartialEq)]
pub struct SectorQueryReport {
    /// Always `"PRE_PEER_REVIEW_R_AND_D"`.
    pub status: &'static str,
    /// Always `false` until externally peer reviewed.
    pub peer_reviewed: bool,
    pub query_sector: u16,
    pub hits: Vec<SearchHit>,
    pub visited_sectors: usize,
    pub active_sectors: usize,
    pub visited_points: usize,
    pub total_points: usize,
    pub visited_sector_ratio: f64,
    pub visited_point_ratio: f64,
    /// True when `max_sectors_visited` stopped sector expansion before exhausting `max_bit_flips`.
    pub expansion_truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct SectorPoint {
    point_id: u64,
    coords: [f64; 3],
}

#[inline]
fn validate_finite_3d(coords: [f64; 3], ctx: &'static str) -> Result<(), WaveN9Error> {
    if coords.iter().all(|c| c.is_finite()) {
        Ok(())
    } else {
        Err(WaveN9Error::NonFiniteValue(ctx))
    }
}

#[inline]
fn compute_sector_signature(origin: [f64; 3], coords: [f64; 3]) -> Result<u16, WaveN9Error> {
    let dx = coords[0] - origin[0];
    let dy = coords[1] - origin[1];
    let dz = coords[2] - origin[2];
    if !dx.is_finite() || !dy.is_finite() || !dz.is_finite() {
        return Err(WaveN9Error::NonFiniteValue("hyperplane projection delta"));
    }
    let mut mask = 0u16;
    for (bit, normal) in OH_HYPERPLANES.iter().enumerate() {
        let dot = dx * normal[0] + dy * normal[1] + dz * normal[2];
        if !dot.is_finite() {
            return Err(WaveN9Error::NonFiniteValue("hyperplane dot product"));
        }
        if dot >= 0.0 {
            mask |= 1u16 << bit;
        }
    }
    Ok(mask)
}

#[derive(Debug, Clone, Copy)]
struct OrdF64(f64);

impl PartialEq for OrdF64 {
    fn eq(&self, other: &Self) -> bool {
        self.0.total_cmp(&other.0) == Ordering::Equal
    }
}

impl Eq for OrdF64 {}

impl PartialOrd for OrdF64 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OrdF64 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

/// Clean-room deterministic 3D hyperplane-sign / octant-sector candidate filter (R&D only).
///
/// Uses the 9 cube/octahedral symmetry planes (`3` axis + `6` face-diagonal planes) through
/// `origin`, yielding at most 48 geometrically non-empty angular sectors. Because angular sectors
/// do not partition radius from `origin`, recall depends on `max_bit_flips`,
/// `max_sectors_visited`, and point distribution relative to `origin`.
#[derive(Debug, Clone)]
pub struct HyperplaneSectorRAndDIndex {
    origin: [f64; 3],
    max_points: usize,
    len: usize,
    sectors: BTreeMap<u16, Vec<SectorPoint>>,
}

impl HyperplaneSectorRAndDIndex {
    /// Explicit peer-review flag (`false`).
    pub const PEER_REVIEWED: bool = PEER_REVIEWED;
    /// Explicit maturity tag (`"PRE_PEER_REVIEW_R_AND_D"`).
    pub const STATUS: &'static str = STATUS;
    /// Maximum supported point count (`CWE-400`).
    pub const MAX_POINTS: usize = MAX_POINTS;

    /// Creates a new empty index centered at `origin` with cap `MAX_POINTS`.
    pub fn new(origin: [f64; 3]) -> Result<Self, WaveN9Error> {
        Self::with_max_points(origin, MAX_POINTS)
    }

    /// Creates a new empty index centered at `origin` with explicit cap in `1..=MAX_POINTS`.
    pub fn with_max_points(origin: [f64; 3], max_points: usize) -> Result<Self, WaveN9Error> {
        validate_finite_3d(origin, "hyperplane origin")?;
        if max_points == 0 || max_points > MAX_POINTS {
            return Err(WaveN9Error::InvalidCapacity(max_points));
        }
        Ok(Self {
            origin,
            max_points,
            len: 0,
            sectors: BTreeMap::new(),
        })
    }

    /// Creates a new empty index centered at the midpoint of a validated `morton_octree_3d::Bounds3D`.
    pub fn with_bounds_midpoint(bounds: Bounds3D, max_points: usize) -> Result<Self, WaveN9Error> {
        let origin = [
            bounds.min[0] + (bounds.max[0] - bounds.min[0]) * 0.5,
            bounds.min[1] + (bounds.max[1] - bounds.min[1]) * 0.5,
            bounds.min[2] + (bounds.max[2] - bounds.min[2]) * 0.5,
        ];
        Self::with_max_points(origin, max_points)
    }

    pub const fn origin(&self) -> [f64; 3] {
        self.origin
    }

    pub const fn max_points(&self) -> usize {
        self.max_points
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn active_sector_count(&self) -> usize {
        self.sectors.len()
    }

    pub const fn status(&self) -> &'static str {
        STATUS
    }

    pub const fn peer_reviewed(&self) -> bool {
        PEER_REVIEWED
    }

    /// Computes the deterministic 9-bit `O_h` hyperplane-sign sector mask for `coords`.
    pub fn sector_signature(&self, coords: [f64; 3]) -> Result<u16, WaveN9Error> {
        validate_finite_3d(coords, "hyperplane coords")?;
        compute_sector_signature(self.origin, coords)
    }

    /// Inserts a finite 3D point into its hyperplane sector, enforcing `<= max_points`.
    pub fn insert(&mut self, point_id: u64, coords: [f64; 3]) -> Result<u16, WaveN9Error> {
        if self.len >= self.max_points {
            return Err(WaveN9Error::CapacityExceeded(self.max_points));
        }
        let sig = self.sector_signature(coords)?;
        self.sectors
            .entry(sig)
            .or_default()
            .push(SectorPoint { point_id, coords });
        self.len += 1;
        Ok(sig)
    }

    /// Evaluates exact squared L2 top-`k` candidates across matching and Hamming-adjacent sectors,
    /// ordered deterministically by `(dist_sq, point_id)`.
    pub fn knn_query(
        &self,
        query: [f64; 3],
        k: usize,
        config: SectorQueryConfig,
    ) -> Result<SectorQueryReport, WaveN9Error> {
        if config.max_bit_flips > HYPERPLANE_COUNT as u32
            || config.max_sectors_visited == 0
            || config.max_sectors_visited > MAX_SECTOR_SLOTS
        {
            return Err(WaveN9Error::InvalidSectorExpansion);
        }
        let query_sector = self.sector_signature(query)?;
        let active_sectors = self.sectors.len();

        // Collect all active sectors within `max_bit_flips`, ordered deterministically by
        // (hamming_distance, sector_mask), then enforce `max_sectors_visited`.
        let mut eligible: Vec<(u32, u16)> = self
            .sectors
            .keys()
            .filter_map(|&mask| {
                let dist = (mask ^ query_sector).count_ones();
                if dist <= config.max_bit_flips {
                    Some((dist, mask))
                } else {
                    None
                }
            })
            .collect();
        eligible.sort_unstable();

        let expansion_truncated = eligible.len() > config.max_sectors_visited;
        eligible.truncate(config.max_sectors_visited);

        let visited_sectors = eligible.len();
        let mut visited_points = 0usize;
        let mut candidates: Vec<(OrdF64, u64, [f64; 3])> = Vec::new();

        for (_, mask) in eligible {
            if let Some(bucket) = self.sectors.get(&mask) {
                visited_points += bucket.len();
                if k > 0 {
                    for pt in bucket {
                        let dist_sq = squared_distance_3d(pt.coords, query);
                        candidates.push((OrdF64(dist_sq), pt.point_id, pt.coords));
                    }
                }
            }
        }

        let hits = if k == 0 || candidates.is_empty() {
            Vec::new()
        } else {
            candidates.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            candidates.truncate(k.min(candidates.len()));
            candidates
                .into_iter()
                .map(|(dist_sq, point_id, coords)| SearchHit {
                    point_id,
                    coords,
                    dist_sq: dist_sq.0,
                    distance: dist_sq.0.sqrt(),
                })
                .collect()
        };

        let visited_sector_ratio = if active_sectors == 0 {
            0.0
        } else {
            visited_sectors as f64 / active_sectors as f64
        };
        let visited_point_ratio = if self.len == 0 {
            0.0
        } else {
            visited_points as f64 / self.len as f64
        };

        Ok(SectorQueryReport {
            status: STATUS,
            peer_reviewed: PEER_REVIEWED,
            query_sector,
            hits,
            visited_sectors,
            active_sectors,
            visited_points,
            total_points: self.len,
            visited_sector_ratio,
            visited_point_ratio,
            expansion_truncated,
        })
    }
}
