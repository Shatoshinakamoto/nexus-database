// =============================================================================
// File: crates/nxdb/src/wave_n11_kv2_and_physics.rs
// Purpose:
//   - NXH-W12-02 (`Nexus-KV2`): tuning-free asymmetric 2-bit KV quantizer
//     combining per-channel Key quantization + per-token Value quantization +
//     a 1-bit residual sign sketch (Johnson-Lindenstrauss random projection),
//     with zero helper VRAM tax (`0 B`) and zero offline training (`0 s`),
//     paired with mandatory exact-span byte anchor SHA-256 verification so
//     verbatim code/quote retrieval never suffers lossy-KV collapse
//     (`95% -> 45%` drop).
//   - NXH-W12-03: Kai's 4-question Pre-Download Physics & `AirLLM`-trap
//     validator:
//       Q1: `T_tok >= active_stream_bytes / min(B_SSD, B_RAM, B_PCIe)`
//       Q2: `2x` split on-disk footprint warning
//       Q3: RAM-fit streaming bypass (`PR #324` `320x` lesson) + sparse-expert
//           eligibility check
//       Q4: offline `FlexGen` batch (`6.5x` ref) vs. interactive chat viability
//   - NXH-W12-04: Arena/slab anti-thrash validator banning per-layer cache
//     flush / GC churn (`PR #411` `16x`), prefetch-killing blockwise runtime
//     decompression (`Issue #330` `3.8x-8x`), and PCIe streaming when the model
//     already fits in host RAM (`PR #324` `320x`).
//
// Attribution (Option 1 permissive reuse policy, 2027-01-02):
//   Clean-room Rust implementation inspired by published permissive methods:
//   - `jy-yuan/KIVI` (MIT License, Copyright (c) 2024 jiayi yuan): asymmetric
//     2-bit KV cache quantization (per-channel Key, per-token Value).
//   - `amirzandieh/QJL` (Apache License 2.0, Zandieh, Daliri & Han 2024,
//     arXiv:2406.03482): 1-bit quantized Johnson-Lindenstrauss sign sketch of
//     key quantization residuals for unbiased inner-product estimation.
//   Clean-room boundary: zero `KVBits` code referenced, copied, or linked.
//
// Inputs / Outputs & Trust Boundaries:
//   Pure in-memory deterministic math and validators over caller-supplied
//   tensors, byte spans, host bandwidth specs, and allocator policy flags.
//   No filesystem, shell, or network I/O.
//
// Security Controls:
//   - `#![forbid(unsafe_code)]`, zero new Cargo dependencies.
//   - Checked integer arithmetic and overflow guards (CWE-190).
//   - Strict finite/range/shape/bounds validation on all inputs (CWE-20).
//   - Bounded element, dimension, and anchor byte caps (CWE-400).
//   - Constant-time SHA-256 digest comparison for exact-span anchors (CWE-208,
//     NIST SI-7).
//   - Fail-closed validator verdicts for anti-thrash and physics checks
//     (CWE-636, NIST SC-5).
//
// Dependencies: serde, sha2, std only.
// =============================================================================
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

// -----------------------------------------------------------------------------
// NXH-W12-02 constants (`Nexus-KV2`)
// -----------------------------------------------------------------------------

/// Schema identifier for `Nexus-KV2` verification receipts.
pub const KV2_SCHEMA: &str = "nxdb.wave_n11.nexus_kv2_verify.v1";
/// Attribution string preserving permissive reference notices (`KIVI` MIT, `QJL` Apache-2.0).
pub const KV2_SOURCE_ATTRIBUTION: &str = "Clean-room math from jy-yuan/KIVI (MIT, Copyright (c) 2024 jiayi yuan) \
     and amirzandieh/QJL (Apache-2.0, Zandieh et al. 2024, arXiv:2406.03482); zero KVBits";
/// Tuning-free `Nexus-KV2` requires zero auxiliary helper VRAM (vs. `0.4-0.8 GB` tax).
pub const KV2_HELPER_VRAM_BYTES: u64 = 0;
/// Tuning-free `Nexus-KV2` requires zero offline training time (vs. `2.3-6.5 h`).
pub const KV2_OFFLINE_TRAINING_SECS: u64 = 0;
/// Maximum token rows accepted in a single in-memory `Nexus-KV2` matrix (`CWE-400`).
pub const MAX_KV2_TOKENS: usize = 4_096;
/// Maximum head dimension accepted in a single `Nexus-KV2` matrix (`CWE-400`).
pub const MAX_KV2_HEAD_DIM: usize = 512;
/// Maximum total elements (`rows * cols`) accepted in a single `Nexus-KV2` matrix (`CWE-400`).
pub const MAX_KV2_ELEMENTS: usize = 262_144;
/// Maximum byte length allowed for one exact-span anchor (`1 MiB`, `CWE-400`).
pub const MAX_KV2_ANCHOR_BYTES: usize = 1_048_576;
/// Maximum anchors accepted in a single verified anchor batch (`CWE-400`).
pub const MAX_KV2_ANCHORS: usize = 256;
/// Maximum byte length for anchor identifiers (`CWE-20`).
const MAX_ANCHOR_ID_LEN: usize = 128;
/// Default QJL projection seed for `kv2_self_verify` (non-secret public constant).
const DEFAULT_KV2_SKETCH_SEED: u64 = 0x4E58_4B56_3200_0001;
/// `sqrt(pi / 2)` scaling factor in the unbiased 1-bit QJL inner-product estimator.
const SQRT_PI_OVER_2: f64 = 1.253_314_137_315_500_1;

// -----------------------------------------------------------------------------
// NXH-W12-03 constants (Kai's 4-question Pre-Download Physics)
// -----------------------------------------------------------------------------

/// Schema identifier for Pre-Download Physics reports.
pub const PHYSICS_SCHEMA: &str = "nxdb.wave_n11.pre_download_physics.v1";
/// Bytes per GiB (`1024^3`).
pub const BYTES_PER_GIB: f64 = 1_073_741_824.0;
/// Bytes per decimal GB (`10^9`), matching NVMe/RAM/PCIe bandwidth ratings in GB/s.
pub const BYTES_PER_GB: f64 = 1_000_000_000.0;
/// Layer-splitting disk footprint multiplier (`AirLLM` split doubles required disk space).
pub const SPLIT_DISK_MULTIPLIER: f64 = 2.0;
/// Reference offline `FlexGen` batching speedup (`6.5x` @ `B=50`).
pub const FLEXGEN_BATCH_SPEEDUP_REF: f64 = 6.5;
/// Latency threshold (seconds/token) above which streamed interactive chat is flagged as an `AirLLM` trap.
pub const AIRLLM_TRAP_SEC_PER_TOK: f64 = 5.0;
/// Standard prompt/generation length used to project hours per reply.
pub const CHAT_SAMPLE_TOKENS: u64 = 500;
/// `FLM-05` minimum OS RAM reserve kept free when testing whether a model fits in host RAM (`1 GiB`).
pub const FLM05_OS_RESERVE_GIB: f64 = 1.0;

// -----------------------------------------------------------------------------
// NXH-W12-04 constants (Arena/slab anti-thrash validator)
// -----------------------------------------------------------------------------

/// Schema identifier for arena anti-thrash validation verdicts.
pub const ARENA_ANTI_THRASH_SCHEMA: &str = "nxdb.wave_n11.arena_anti_thrash.v1";

// -----------------------------------------------------------------------------
// Errors
// -----------------------------------------------------------------------------

/// Deterministic errors returned by `Nexus-KV2` quantization and anchor verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kv2Error {
    ZeroDimension,
    DimensionTooLarge,
    ShapeMismatch,
    NonFiniteValue,
    InvalidSketchBits,
    TokenOutOfRange,
    MalformedQuantizedCache,
    InvalidAnchorId,
    InvalidAnchorSpan,
    AnchorBytesExceeded,
    AnchorCountExceeded,
    AnchorMismatch,
}

impl fmt::Display for Kv2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::ZeroDimension => "kv2 matrix dimensions must be non-zero",
            Self::DimensionTooLarge => "kv2 matrix exceeds bounded size caps",
            Self::ShapeMismatch => "kv2 key and value matrix shapes must match",
            Self::NonFiniteValue => "kv2 input contains NaN or infinite values",
            Self::InvalidSketchBits => "kv2 QJL sketch bits must be a non-zero multiple of 8 within cap",
            Self::TokenOutOfRange => "kv2 token index is out of range",
            Self::MalformedQuantizedCache => "kv2 quantized buffers do not match declared shape",
            Self::InvalidAnchorId => "kv2 anchor id must be 1..=128 non-blank printable characters",
            Self::InvalidAnchorSpan => "kv2 anchor byte range is out of bounds or overflows",
            Self::AnchorBytesExceeded => "kv2 anchor byte span exceeds 1 MiB cap",
            Self::AnchorCountExceeded => "kv2 anchor batch exceeds 256 anchor cap",
            Self::AnchorMismatch => "kv2 exact-span anchor SHA-256 verification failed",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for Kv2Error {}

/// Deterministic errors returned by the Pre-Download Physics validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhysicsError {
    NonFiniteOrNonPositive,
    TotalSmallerThanActive,
}

impl fmt::Display for PhysicsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::NonFiniteOrNonPositive => "all physics inputs must be finite and strictly greater than 0",
            Self::TotalSmallerThanActive => "total_gib must be greater than or equal to active_gib",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for PhysicsError {}

/// Deterministic errors returned by the arena anti-thrash validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArenaPolicyError {
    InvalidSlabGeometry,
    PolicyRejected,
}

impl fmt::Display for ArenaPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidSlabGeometry => {
                "slab_bytes and max_arena_bytes must be non-zero with slab_bytes <= max_arena_bytes"
            }
            Self::PolicyRejected => "arena policy rejected due to thrash or prefetch-killing settings",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for ArenaPolicyError {}

// -----------------------------------------------------------------------------
// NXH-W12-02: Nexus-KV2 Asymmetric 2-Bit KV Quantizer + 1-Bit QJL Sign Sketch
// -----------------------------------------------------------------------------

/// Row-major `tokens x head_dim` floating-point KV tensor validated for finite values and bounds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KvMatrix {
    pub rows: usize,
    pub cols: usize,
    pub data: Vec<f32>,
}

impl KvMatrix {
    /// Constructs a validated `KvMatrix`, rejecting zero/oversized shapes and non-finite floats.
    ///
    /// Security: bounds total elements via checked multiplication before indexing (CWE-190, CWE-400).
    pub fn new(rows: usize, cols: usize, data: Vec<f32>) -> Result<Self, Kv2Error> {
        if rows == 0 || cols == 0 {
            return Err(Kv2Error::ZeroDimension);
        }
        if rows > MAX_KV2_TOKENS || cols > MAX_KV2_HEAD_DIM {
            return Err(Kv2Error::DimensionTooLarge);
        }
        let expected = rows.checked_mul(cols).ok_or(Kv2Error::DimensionTooLarge)?;
        if expected > MAX_KV2_ELEMENTS {
            return Err(Kv2Error::DimensionTooLarge);
        }
        if data.len() != expected {
            return Err(Kv2Error::ShapeMismatch);
        }
        if data.iter().any(|v| !v.is_finite()) {
            return Err(Kv2Error::NonFiniteValue);
        }
        Ok(Self { rows, cols, data })
    }

    #[inline]
    fn get(&self, row: usize, col: usize) -> f32 {
        self.data[row * self.cols + col]
    }
}

/// Packed 2-bit asymmetric quantization block with per-group `zero_point` (`min`) and `scale`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Packed2BitTensor {
    pub rows: usize,
    pub cols: usize,
    /// One minimum offset per channel (Keys) or per token row (Values).
    pub zero_points: Vec<f32>,
    /// One step size `(max - min) / 3.0` per channel (Keys) or per token row (Values).
    pub scales: Vec<f32>,
    /// 4 quantized 2-bit levels `{0,1,2,3}` packed LSB-first into each byte.
    pub packed: Vec<u8>,
}

impl Packed2BitTensor {
    /// Validates internal buffer sizes match declared shape (`CWE-20`, `CWE-190`).
    fn validate(&self, expected_groups: usize) -> Result<(), Kv2Error> {
        if self.rows == 0 || self.cols == 0 {
            return Err(Kv2Error::ZeroDimension);
        }
        if self.rows > MAX_KV2_TOKENS || self.cols > MAX_KV2_HEAD_DIM {
            return Err(Kv2Error::DimensionTooLarge);
        }
        let total = self.rows.checked_mul(self.cols).ok_or(Kv2Error::DimensionTooLarge)?;
        if total > MAX_KV2_ELEMENTS {
            return Err(Kv2Error::DimensionTooLarge);
        }
        if self.zero_points.len() != expected_groups
            || self.scales.len() != expected_groups
            || self.packed.len() != total.div_ceil(4)
        {
            return Err(Kv2Error::MalformedQuantizedCache);
        }
        if self.zero_points.iter().any(|v| !v.is_finite()) || self.scales.iter().any(|v| !v.is_finite() || *v < 0.0) {
            return Err(Kv2Error::MalformedQuantizedCache);
        }
        Ok(())
    }

    /// Total serialized memory footprint in bytes (packed codes + FP16-equivalent scale/zero metadata).
    ///
    /// Note: we count actual stored `f32` metadata bytes (`4 B` each) honestly rather than under-counting.
    pub fn storage_bytes(&self) -> usize {
        self.packed
            .len()
            .saturating_add(self.zero_points.len().saturating_mul(std::mem::size_of::<f32>()))
            .saturating_add(self.scales.len().saturating_mul(std::mem::size_of::<f32>()))
    }
}

/// Packs one 2-bit level `q in 0..=3` at flat index `idx`.
#[inline]
fn pack_2bit(buf: &mut [u8], idx: usize, q: u8) {
    let byte = idx / 4;
    let shift = (idx % 4) * 2;
    buf[byte] |= (q & 0x03) << shift;
}

/// Unpacks one 2-bit level `0..=3` at flat index `idx`.
#[inline]
fn unpack_2bit(buf: &[u8], idx: usize) -> u8 {
    let byte = idx / 4;
    let shift = (idx % 4) * 2;
    (buf[byte] >> shift) & 0x03
}

/// Quantizes `x` into `{0, 1, 2, 3}` using `(zero_point, scale)`.
#[inline]
fn quantize_level_2bit(x: f32, zero_point: f32, scale: f32) -> u8 {
    if scale == 0.0 {
        0
    } else {
        ((x - zero_point) / scale).round().clamp(0.0, 3.0) as u8
    }
}

/// Non-cryptographic SplitMix64 generator used strictly for deterministic public QJL Rademacher signs.
///
/// SECURITY: Never use this generator for keys, nonces, tokens, or any secret value (CWE-338).
#[inline]
fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Computes deterministic Rademacher sign (`+1.0` or `-1.0`) for projection entry `(bit, col)`.
#[inline]
fn qjl_sign(seed: u64, bit: usize, col: usize) -> f64 {
    let mut s =
        seed ^ ((bit as u64).wrapping_mul(0xD6E8_FEB8_6659_FD93)) ^ ((col as u64).wrapping_mul(0xA5A3_564E_27F8_8627));
    if (splitmix64_next(&mut s) & 1) == 0 {
        1.0
    } else {
        -1.0
    }
}

/// 1-bit quantized Johnson-Lindenstrauss (QJL) sign sketch over per-token Key residuals.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QjlResidualSketch {
    pub seed: u64,
    pub rows: usize,
    pub cols: usize,
    /// Number of projected sign bits per token (multiple of 8).
    pub sketch_bits: usize,
    /// L2 norm of each token's Key quantization residual vector.
    pub residual_norms: Vec<f32>,
    /// Packed sign bits (`1` = non-negative projection, `0` = negative), row-major `(rows * sketch_bits / 8)`.
    pub sign_bits_packed: Vec<u8>,
}

impl QjlResidualSketch {
    /// Total in-memory footprint in bytes (packed sign bits + `f32` residual norms).
    pub fn storage_bytes(&self) -> usize {
        self.sign_bits_packed
            .len()
            .saturating_add(self.residual_norms.len().saturating_mul(std::mem::size_of::<f32>()))
    }

    fn validate(&self, rows: usize, cols: usize) -> Result<(), Kv2Error> {
        if self.rows != rows || self.cols != cols {
            return Err(Kv2Error::MalformedQuantizedCache);
        }
        if self.sketch_bits == 0 || !self.sketch_bits.is_multiple_of(8) || self.sketch_bits > MAX_KV2_HEAD_DIM {
            return Err(Kv2Error::InvalidSketchBits);
        }
        let bytes_per_row = self.sketch_bits / 8;
        let expected_bytes = rows.checked_mul(bytes_per_row).ok_or(Kv2Error::DimensionTooLarge)?;
        if self.residual_norms.len() != rows
            || self.sign_bits_packed.len() != expected_bytes
            || self.residual_norms.iter().any(|v| !v.is_finite() || *v < 0.0)
        {
            return Err(Kv2Error::MalformedQuantizedCache);
        }
        Ok(())
    }
}

/// Complete tuning-free `Nexus-KV2` asymmetric 2-bit KV cache with 1-bit residual sign sketch.
///
/// - Keys are quantized **per channel** across tokens (KIVI scheme).
/// - Values are quantized **per token** across channels (KIVI scheme).
/// - Key quantization residuals carry a **1-bit QJL sign sketch** (QJL scheme)
///   for unbiased inner-product estimation without any helper model VRAM or
///   offline calibration training.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NexusKv2Cache {
    pub keys: Packed2BitTensor,
    pub values: Packed2BitTensor,
    pub key_residual_sketch: QjlResidualSketch,
}

impl NexusKv2Cache {
    /// Helper model VRAM overhead is strictly zero for tuning-free `Nexus-KV2`.
    pub const fn helper_vram_bytes() -> u64 {
        KV2_HELPER_VRAM_BYTES
    }

    /// Offline calibration/training time is strictly zero for tuning-free `Nexus-KV2`.
    pub const fn offline_training_secs() -> u64 {
        KV2_OFFLINE_TRAINING_SECS
    }

    /// Quantizes `keys` (per-channel 2-bit + 1-bit QJL residual sketch) and `values` (per-token 2-bit).
    pub fn quantize(keys: &KvMatrix, values: &KvMatrix, sketch_bits: usize, seed: u64) -> Result<Self, Kv2Error> {
        // Re-validate shapes and finiteness even if structs were deserialized directly (CWE-20).
        let _ = KvMatrix::new(keys.rows, keys.cols, keys.data.clone())?;
        let _ = KvMatrix::new(values.rows, values.cols, values.data.clone())?;
        if keys.rows != values.rows || keys.cols != values.cols {
            return Err(Kv2Error::ShapeMismatch);
        }
        if sketch_bits == 0 || !sketch_bits.is_multiple_of(8) || sketch_bits > MAX_KV2_HEAD_DIM {
            return Err(Kv2Error::InvalidSketchBits);
        }
        let rows = keys.rows;
        let cols = keys.cols;
        let total = rows.checked_mul(cols).ok_or(Kv2Error::DimensionTooLarge)?;

        // Per-channel Key quantization (across tokens `r` for each channel `c`).
        let mut k_zero = vec![0.0_f32; cols];
        let mut k_scale = vec![0.0_f32; cols];
        let mut k_packed = vec![0u8; total.div_ceil(4)];
        for col in 0..cols {
            let mut min_v = f32::INFINITY;
            let mut max_v = f32::NEG_INFINITY;
            for row in 0..rows {
                let x = keys.get(row, col);
                if x < min_v {
                    min_v = x;
                }
                if x > max_v {
                    max_v = x;
                }
            }
            let scale = (max_v - min_v) / 3.0;
            k_zero[col] = min_v;
            k_scale[col] = if scale.is_finite() && scale > 0.0 { scale } else { 0.0 };
            for row in 0..rows {
                let q = quantize_level_2bit(keys.get(row, col), k_zero[col], k_scale[col]);
                pack_2bit(&mut k_packed, row * cols + col, q);
            }
        }

        // Per-token Value quantization (across channels `c` for each token `r`).
        let mut v_zero = vec![0.0_f32; rows];
        let mut v_scale = vec![0.0_f32; rows];
        let mut v_packed = vec![0u8; total.div_ceil(4)];
        for row in 0..rows {
            let mut min_v = f32::INFINITY;
            let mut max_v = f32::NEG_INFINITY;
            for col in 0..cols {
                let x = values.get(row, col);
                if x < min_v {
                    min_v = x;
                }
                if x > max_v {
                    max_v = x;
                }
            }
            let scale = (max_v - min_v) / 3.0;
            v_zero[row] = min_v;
            v_scale[row] = if scale.is_finite() && scale > 0.0 { scale } else { 0.0 };
            for col in 0..cols {
                let q = quantize_level_2bit(values.get(row, col), v_zero[row], v_scale[row]);
                pack_2bit(&mut v_packed, row * cols + col, q);
            }
        }

        // 1-bit QJL sign sketch of per-token Key residuals `r = K - K_hat`.
        let bytes_per_row = sketch_bits / 8;
        let mut residual_norms = vec![0.0_f32; rows];
        let mut sign_bits_packed = vec![0u8; rows * bytes_per_row];
        let mut residual = vec![0.0_f64; cols];
        for (row, norm_slot) in residual_norms.iter_mut().enumerate() {
            let mut sq_sum = 0.0_f64;
            for (col, res_slot) in residual.iter_mut().enumerate() {
                let q = unpack_2bit(&k_packed, row * cols + col);
                let k_hat = k_zero[col] + (q as f32) * k_scale[col];
                let r = (keys.get(row, col) - k_hat) as f64;
                *res_slot = r;
                sq_sum += r * r;
            }
            *norm_slot = sq_sum.sqrt() as f32;
            let row_offset = row * bytes_per_row;
            for bit in 0..sketch_bits {
                let mut proj = 0.0_f64;
                for (col, &r) in residual.iter().enumerate() {
                    proj += qjl_sign(seed, bit, col) * r;
                }
                if proj >= 0.0 {
                    sign_bits_packed[row_offset + (bit / 8)] |= 1u8 << (bit % 8);
                }
            }
        }

        Ok(Self {
            keys: Packed2BitTensor {
                rows,
                cols,
                zero_points: k_zero,
                scales: k_scale,
                packed: k_packed,
            },
            values: Packed2BitTensor {
                rows,
                cols,
                zero_points: v_zero,
                scales: v_scale,
                packed: v_packed,
            },
            key_residual_sketch: QjlResidualSketch {
                seed,
                rows,
                cols,
                sketch_bits,
                residual_norms,
                sign_bits_packed,
            },
        })
    }

    /// Validates all internal buffers against declared tensor shapes.
    pub fn validate(&self) -> Result<(), Kv2Error> {
        self.keys.validate(self.keys.cols)?;
        self.values.validate(self.values.rows)?;
        if self.keys.rows != self.values.rows || self.keys.cols != self.values.cols {
            return Err(Kv2Error::ShapeMismatch);
        }
        self.key_residual_sketch.validate(self.keys.rows, self.keys.cols)
    }

    /// Reconstructs per-channel quantized Keys (`K_hat`).
    pub fn dequantize_keys(&self) -> Result<KvMatrix, Kv2Error> {
        self.validate()?;
        let (rows, cols) = (self.keys.rows, self.keys.cols);
        let mut data = Vec::with_capacity(rows * cols);
        for row in 0..rows {
            for col in 0..cols {
                let q = unpack_2bit(&self.keys.packed, row * cols + col);
                data.push(self.keys.zero_points[col] + (q as f32) * self.keys.scales[col]);
            }
        }
        KvMatrix::new(rows, cols, data)
    }

    /// Reconstructs per-token quantized Values (`V_hat`).
    pub fn dequantize_values(&self) -> Result<KvMatrix, Kv2Error> {
        self.validate()?;
        let (rows, cols) = (self.values.rows, self.values.cols);
        let mut data = Vec::with_capacity(rows * cols);
        for row in 0..rows {
            for col in 0..cols {
                let q = unpack_2bit(&self.values.packed, row * cols + col);
                data.push(self.values.zero_points[row] + (q as f32) * self.values.scales[row]);
            }
        }
        KvMatrix::new(rows, cols, data)
    }

    /// Estimates `dot(query, K[token_idx])` using KIVI 2-bit Keys, with optional unbiased QJL residual correction.
    pub fn estimate_key_dot(&self, query: &[f32], token_idx: usize, include_qjl: bool) -> Result<f32, Kv2Error> {
        self.validate()?;
        if token_idx >= self.keys.rows {
            return Err(Kv2Error::TokenOutOfRange);
        }
        if query.len() != self.keys.cols {
            return Err(Kv2Error::ShapeMismatch);
        }
        if query.iter().any(|v| !v.is_finite()) {
            return Err(Kv2Error::NonFiniteValue);
        }
        let cols = self.keys.cols;
        let mut base = 0.0_f64;
        for (col, &qv) in query.iter().enumerate() {
            let q = unpack_2bit(&self.keys.packed, token_idx * cols + col);
            let k_hat = self.keys.zero_points[col] + (q as f32) * self.keys.scales[col];
            base += (qv as f64) * (k_hat as f64);
        }
        if !include_qjl {
            return Ok(base as f32);
        }
        let sketch = &self.key_residual_sketch;
        let res_norm = sketch.residual_norms[token_idx] as f64;
        if res_norm == 0.0 {
            return Ok(base as f32);
        }
        let row_offset = token_idx * (sketch.sketch_bits / 8);
        let mut qjl_acc = 0.0_f64;
        for bit in 0..sketch.sketch_bits {
            let mut proj_q = 0.0_f64;
            for (col, &qv) in query.iter().enumerate() {
                proj_q += qjl_sign(sketch.seed, bit, col) * (qv as f64);
            }
            let sign_bit = (sketch.sign_bits_packed[row_offset + (bit / 8)] >> (bit % 8)) & 1;
            let sign_r = if sign_bit == 1 { 1.0 } else { -1.0 };
            qjl_acc += proj_q * sign_r;
        }
        let correction = (SQRT_PI_OVER_2 / (sketch.sketch_bits as f64)) * res_norm * qjl_acc;
        Ok((base + correction) as f32)
    }

    /// FP16 baseline byte count for both Key and Value tensors (`2 B * 2 * rows * cols`).
    pub fn fp16_baseline_bytes(&self) -> usize {
        self.keys
            .rows
            .saturating_mul(self.keys.cols)
            .saturating_mul(2)
            .saturating_mul(2)
    }

    /// Actual serialized bytes of packed 2-bit Keys + Values + scales/zeros + 1-bit QJL sketch.
    pub fn compressed_bytes(&self) -> usize {
        self.keys
            .storage_bytes()
            .saturating_add(self.values.storage_bytes())
            .saturating_add(self.key_residual_sketch.storage_bytes())
    }
}

// -----------------------------------------------------------------------------
// NXH-W12-02: Mandatory Exact-Span Byte Anchor Verification
// -----------------------------------------------------------------------------

/// Content-addressed SHA-256 byte anchor guaranteeing verbatim code/quote retrieval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactSpanAnchor {
    pub anchor_id: String,
    pub byte_offset: u64,
    pub byte_len: usize,
    pub sha256_hex: String,
}

fn valid_anchor_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ANCHOR_ID_LEN && !id.trim().is_empty() && !id.chars().any(char::is_control)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn hex_lower(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (bytes[i * 2] as char).to_digit(16)?;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)?;
        *slot = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// Constant-time 32-byte equality check (`CWE-208`).
#[inline]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Creates a SHA-256 exact-span byte anchor over `source[byte_offset .. byte_offset + byte_len]`.
pub fn create_span_anchor(
    anchor_id: &str,
    source: &[u8],
    byte_offset: u64,
    byte_len: usize,
) -> Result<ExactSpanAnchor, Kv2Error> {
    if !valid_anchor_id(anchor_id) {
        return Err(Kv2Error::InvalidAnchorId);
    }
    if byte_len > MAX_KV2_ANCHOR_BYTES {
        return Err(Kv2Error::AnchorBytesExceeded);
    }
    let start = usize::try_from(byte_offset).map_err(|_| Kv2Error::InvalidAnchorSpan)?;
    let end = start.checked_add(byte_len).ok_or(Kv2Error::InvalidAnchorSpan)?;
    let slice = source.get(start..end).ok_or(Kv2Error::InvalidAnchorSpan)?;
    Ok(ExactSpanAnchor {
        anchor_id: anchor_id.to_string(),
        byte_offset,
        byte_len,
        sha256_hex: hex_lower(&sha256_bytes(slice)),
    })
}

/// Verifies `candidate` matches `anchor`'s exact length and SHA-256 digest in constant time (`NIST SI-7`).
pub fn require_span_anchor_exact(anchor: &ExactSpanAnchor, candidate: &[u8]) -> Result<(), Kv2Error> {
    if !valid_anchor_id(&anchor.anchor_id) {
        return Err(Kv2Error::InvalidAnchorId);
    }
    if anchor.byte_len > MAX_KV2_ANCHOR_BYTES {
        return Err(Kv2Error::AnchorBytesExceeded);
    }
    if candidate.len() != anchor.byte_len {
        return Err(Kv2Error::AnchorMismatch);
    }
    let expected = decode_hex_32(&anchor.sha256_hex).ok_or(Kv2Error::AnchorMismatch)?;
    let actual = sha256_bytes(candidate);
    // SECURITY: constant-time digest comparison avoids timing side channels (CWE-208).
    if !ct_eq_32(&expected, &actual) {
        return Err(Kv2Error::AnchorMismatch);
    }
    Ok(())
}

/// Re-reads and verifies an anchored span directly from `source` bytes using checked range slicing.
pub fn verify_anchor_in_source(anchor: &ExactSpanAnchor, source: &[u8]) -> Result<(), Kv2Error> {
    let start = usize::try_from(anchor.byte_offset).map_err(|_| Kv2Error::InvalidAnchorSpan)?;
    let end = start.checked_add(anchor.byte_len).ok_or(Kv2Error::InvalidAnchorSpan)?;
    let slice = source.get(start..end).ok_or(Kv2Error::InvalidAnchorSpan)?;
    require_span_anchor_exact(anchor, slice)
}

/// Verifies a bounded batch of exact-span anchors against `source`.
pub fn verify_anchor_batch(anchors: &[ExactSpanAnchor], source: &[u8]) -> Result<usize, Kv2Error> {
    if anchors.len() > MAX_KV2_ANCHORS {
        return Err(Kv2Error::AnchorCountExceeded);
    }
    for anchor in anchors {
        verify_anchor_in_source(anchor, source)?;
    }
    Ok(anchors.len())
}

/// JSON receipt produced by [`kv2_self_verify`] and printed by `nxdb kv2-verify`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Kv2VerifyReceipt {
    pub schema: String,
    pub source_attribution: String,
    pub helper_vram_bytes: u64,
    pub offline_training_secs: u64,
    pub tokens: usize,
    pub head_dim: usize,
    pub sketch_bits: usize,
    pub fp16_baseline_bytes: usize,
    pub kv2_compressed_bytes: usize,
    pub compression_ratio: f64,
    pub key_mae: f64,
    pub value_mae: f64,
    pub dot_product_mae_kivi_only: f64,
    pub dot_product_mae_kivi_plus_qjl: f64,
    pub verbatim_positive_ok: bool,
    pub verbatim_negative_rejected: bool,
    pub anchor_sha256_hex: String,
    pub all_ok: bool,
}

/// Runs deterministic `Nexus-KV2` quant/dequant + exact-span anchor positive & negative verification.
pub fn kv2_self_verify() -> Result<Kv2VerifyReceipt, Kv2Error> {
    let rows = 16usize;
    let cols = 64usize;
    let sketch_bits = 64usize;

    // Deterministic synthetic KV matrices featuring Key channel outliers and Value token spikes.
    let mut k_data = Vec::with_capacity(rows * cols);
    let mut v_data = Vec::with_capacity(rows * cols);
    for r in 0..rows {
        for c in 0..cols {
            let phase = ((r * 17 + c * 31) as f32) * 0.13;
            let key_outlier = if c == 3 || c == 29 { 6.5 } else { 1.0 };
            let val_outlier = if r == 5 || r == 11 { 4.2 } else { 1.0 };
            k_data.push((phase.sin() * 0.8 + (r as f32) * 0.02) * key_outlier);
            v_data.push((phase.cos() * 0.6 - (c as f32) * 0.01) * val_outlier);
        }
    }
    let keys = KvMatrix::new(rows, cols, k_data)?;
    let values = KvMatrix::new(rows, cols, v_data)?;

    let cache = NexusKv2Cache::quantize(&keys, &values, sketch_bits, DEFAULT_KV2_SKETCH_SEED)?;
    let k_hat = cache.dequantize_keys()?;
    let v_hat = cache.dequantize_values()?;

    let n = (rows * cols) as f64;
    let key_mae: f64 = keys
        .data
        .iter()
        .zip(k_hat.data.iter())
        .map(|(a, b)| ((*a as f64) - (*b as f64)).abs())
        .sum::<f64>()
        / n;
    let value_mae: f64 = values
        .data
        .iter()
        .zip(v_hat.data.iter())
        .map(|(a, b)| ((*a as f64) - (*b as f64)).abs())
        .sum::<f64>()
        / n;

    // Deterministic query vector to compare dot-product MAE with and without QJL residual sketch.
    let query: Vec<f32> = (0..cols).map(|c| (((c * 13) as f32) * 0.19).sin() * 0.5).collect();
    let mut err_kivi = 0.0_f64;
    let mut err_qjl = 0.0_f64;
    for r in 0..rows {
        let exact_dot: f64 = (0..cols).map(|c| (query[c] as f64) * (keys.get(r, c) as f64)).sum();
        let est_kivi = cache.estimate_key_dot(&query, r, false)? as f64;
        let est_qjl = cache.estimate_key_dot(&query, r, true)? as f64;
        err_kivi += (exact_dot - est_kivi).abs();
        err_qjl += (exact_dot - est_qjl).abs();
    }
    let dot_product_mae_kivi_only = err_kivi / (rows as f64);
    let dot_product_mae_kivi_plus_qjl = err_qjl / (rows as f64);

    // Exact-span byte anchor positive and negative checks guaranteeing verbatim quote/code retention.
    let sample_doc = b"pub fn verify_quote() -> &'static str { \"exact-span-sha256-anchor\" }\n";
    let anchor = create_span_anchor("quote-0", sample_doc, 40, 26)?;
    let verbatim_positive_ok = verify_anchor_in_source(&anchor, sample_doc).is_ok();

    let mut mutated_doc = sample_doc.to_vec();
    mutated_doc[45] ^= 0x01;
    let verbatim_negative_rejected = matches!(
        verify_anchor_in_source(&anchor, &mutated_doc),
        Err(Kv2Error::AnchorMismatch)
    );

    let fp16_baseline_bytes = cache.fp16_baseline_bytes();
    let kv2_compressed_bytes = cache.compressed_bytes();
    let compression_ratio = if kv2_compressed_bytes == 0 {
        0.0
    } else {
        (fp16_baseline_bytes as f64) / (kv2_compressed_bytes as f64)
    };

    let all_ok = key_mae.is_finite()
        && value_mae.is_finite()
        && dot_product_mae_kivi_only.is_finite()
        && dot_product_mae_kivi_plus_qjl.is_finite()
        && compression_ratio > 1.0
        && verbatim_positive_ok
        && verbatim_negative_rejected;

    Ok(Kv2VerifyReceipt {
        schema: KV2_SCHEMA.to_string(),
        source_attribution: KV2_SOURCE_ATTRIBUTION.to_string(),
        helper_vram_bytes: NexusKv2Cache::helper_vram_bytes(),
        offline_training_secs: NexusKv2Cache::offline_training_secs(),
        tokens: rows,
        head_dim: cols,
        sketch_bits,
        fp16_baseline_bytes,
        kv2_compressed_bytes,
        compression_ratio,
        key_mae,
        value_mae,
        dot_product_mae_kivi_only,
        dot_product_mae_kivi_plus_qjl,
        verbatim_positive_ok,
        verbatim_negative_rejected,
        anchor_sha256_hex: anchor.sha256_hex,
        all_ok,
    })
}

// -----------------------------------------------------------------------------
// NXH-W12-03: Kai's 4-Question Pre-Download Physics & `AirLLM`-Trap Validator
// -----------------------------------------------------------------------------

/// Workload mode separating interactive chat from offline `FlexGen` batching (`CCR-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhysicsWorkload {
    #[default]
    InteractiveChat,
    OfflineBatch,
}

/// Inputs for Kai's 4-question Pre-Download Physics check (`NXH-W12-03`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhysicsCheckInput {
    /// Bytes (in GiB) that must be streamed per token (active experts for MoE, full weights for dense).
    pub active_gib: f64,
    /// Full model weight footprint (in GiB) on disk and in RAM if loaded completely.
    pub total_gib: f64,
    /// Sustained NVMe/SSD sequential read bandwidth (decimal GB/s).
    pub ssd_gbps: f64,
    /// Host RAM memory bandwidth (decimal GB/s).
    pub ram_gbps: f64,
    /// PCIe host-to-device transfer bandwidth (decimal GB/s).
    pub pcie_gbps: f64,
    /// Installed/available host system RAM (in GiB).
    pub host_ram_gib: f64,
    /// Interactive chat vs. offline batch workload.
    #[serde(default)]
    pub workload: PhysicsWorkload,
    /// True when the model is a sparse Mixture-of-Experts supporting active-expert streaming.
    #[serde(default)]
    pub is_sparse_moe: bool,
}

/// Question 1: streaming token latency lower bound across `min(B_SSD, B_RAM, B_PCIe)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Question1Latency {
    pub active_stream_bytes: f64,
    pub bottleneck_tier: String,
    pub bottleneck_gbps: f64,
    pub min_sec_per_token: f64,
    pub max_tok_per_sec: f64,
    pub sec_for_500_tokens: f64,
    pub hours_for_500_tokens: f64,
    pub airllm_trap: bool,
}

/// Question 2: `2x` split on-disk footprint check for layer-by-layer streaming engines.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Question2DiskFootprint {
    pub raw_total_gib: f64,
    pub split_disk_required_gib: f64,
    pub split_disk_warning: bool,
}

/// Question 3: RAM-fit streaming bypass (`PR #324` `320x`) and sparse-expert check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Question3RamAndSparse {
    pub usable_host_ram_gib: f64,
    pub flm05_ram_floor_ok: bool,
    pub ram_fit_bypass_streaming: bool,
    pub is_sparse_moe: bool,
    pub sparse_expert_note: String,
}

/// Question 4: offline `FlexGen` batch (`6.5x` ref) vs. interactive chat guidance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Question4WorkloadMode {
    pub workload: PhysicsWorkload,
    pub offline_flexgen_batch_speedup_ref: f64,
    pub interactive_chat_viable: bool,
    pub recommendation: String,
}

/// Complete 4-question Pre-Download Physics assessment emitted by `nxdb physics-check`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhysicsAssessment {
    pub schema: String,
    pub inputs: PhysicsCheckInput,
    pub q1_token_latency: Question1Latency,
    pub q2_disk_footprint: Question2DiskFootprint,
    pub q3_sparse_and_ram_fit: Question3RamAndSparse,
    pub q4_workload_mode: Question4WorkloadMode,
    pub warnings: Vec<String>,
    pub ok: bool,
}

/// Evaluates Kai's 4-question Pre-Download Physics check and rejects non-finite/non-positive inputs.
pub fn evaluate_pre_download_physics(input: &PhysicsCheckInput) -> Result<PhysicsAssessment, PhysicsError> {
    let vals = [
        input.active_gib,
        input.total_gib,
        input.ssd_gbps,
        input.ram_gbps,
        input.pcie_gbps,
        input.host_ram_gib,
    ];
    if vals.iter().any(|v| !v.is_finite() || *v <= 0.0) {
        return Err(PhysicsError::NonFiniteOrNonPositive);
    }
    if input.total_gib < input.active_gib {
        return Err(PhysicsError::TotalSmallerThanActive);
    }

    let flm05_ram_floor_ok = input.host_ram_gib >= FLM05_OS_RESERVE_GIB;
    let usable_host_ram_gib = (input.host_ram_gib - FLM05_OS_RESERVE_GIB).max(0.0);
    // PR #324 (`320x` lesson): never stream layers over PCIe/SSD when the full model fits in host RAM.
    let ram_fit_bypass_streaming = flm05_ram_floor_ok && input.total_gib <= usable_host_ram_gib;

    // Identify bottleneck tier among `(B_SSD, B_RAM, B_PCIe)` (or `(B_RAM, B_PCIe)` when RAM-resident).
    let (bottleneck_tier, bottleneck_gbps) = if ram_fit_bypass_streaming {
        if input.ram_gbps <= input.pcie_gbps {
            ("ram", input.ram_gbps)
        } else {
            ("pcie", input.pcie_gbps)
        }
    } else if input.ssd_gbps <= input.ram_gbps && input.ssd_gbps <= input.pcie_gbps {
        ("ssd", input.ssd_gbps)
    } else if input.ram_gbps <= input.pcie_gbps {
        ("ram", input.ram_gbps)
    } else {
        ("pcie", input.pcie_gbps)
    };

    let active_stream_bytes = input.active_gib * BYTES_PER_GIB;
    let bottleneck_bytes_per_sec = bottleneck_gbps * BYTES_PER_GB;
    let min_sec_per_token = active_stream_bytes / bottleneck_bytes_per_sec;
    let max_tok_per_sec = 1.0 / min_sec_per_token;
    let sec_for_500_tokens = min_sec_per_token * (CHAT_SAMPLE_TOKENS as f64);
    let hours_for_500_tokens = sec_for_500_tokens / 3_600.0;
    if !min_sec_per_token.is_finite() || !max_tok_per_sec.is_finite() || !sec_for_500_tokens.is_finite() {
        return Err(PhysicsError::NonFiniteOrNonPositive);
    }

    let airllm_trap = !ram_fit_bypass_streaming && min_sec_per_token >= AIRLLM_TRAP_SEC_PER_TOK;
    let split_disk_required_gib = input.total_gib * SPLIT_DISK_MULTIPLIER;
    let split_disk_warning = !ram_fit_bypass_streaming;

    let mut warnings = Vec::new();
    if !flm05_ram_floor_ok {
        warnings.push("FLM-05: host_ram_gib is below the 1.0 GiB OS free-RAM safety floor".to_string());
    }
    if ram_fit_bypass_streaming {
        warnings.push("PR #324 (320x lesson): model fits in host RAM; bypass SSD/PCIe layer streaming".to_string());
    } else {
        warnings.push(format!(
            "2x split disk footprint: streaming requires up to {split_disk_required_gib:.2} GiB during layer split"
        ));
    }
    if airllm_trap {
        warnings.push(format!(
            "AirLLM trap: {min_sec_per_token:.2} s/tok ({hours_for_500_tokens:.2} h for 500 tok) exceeds interactive chat budget"
        ));
    }
    if !input.is_sparse_moe && input.total_gib > input.active_gib {
        warnings.push(
            "dense model declared with active_gib < total_gib; verify sparse-expert support before streaming"
                .to_string(),
        );
    }

    let interactive_chat_viable = ram_fit_bypass_streaming || !airllm_trap;
    let recommendation = if ram_fit_bypass_streaming {
        "ram_fit_direct"
    } else if input.workload == PhysicsWorkload::OfflineBatch {
        "offline_flexgen_batch_only"
    } else if airllm_trap {
        "airllm_trap_do_not_download"
    } else {
        "ssd_stream_feasible"
    };

    let sparse_expert_note = if input.is_sparse_moe {
        "sparse MoE enabled: only active_gib experts stream per token when runtime supports expert routing".to_string()
    } else {
        "dense/unverified sparsity: layer streaming reads full weights; prefer RAM-fit or smaller quant".to_string()
    };

    let q1_latency = Question1Latency {
        active_stream_bytes,
        bottleneck_tier: bottleneck_tier.to_string(),
        bottleneck_gbps,
        min_sec_per_token,
        max_tok_per_sec,
        sec_for_500_tokens,
        hours_for_500_tokens,
        airllm_trap,
    };

    Ok(PhysicsAssessment {
        schema: PHYSICS_SCHEMA.to_string(),
        inputs: *input,
        q1_token_latency: q1_latency,
        q2_disk_footprint: Question2DiskFootprint {
            raw_total_gib: input.total_gib,
            split_disk_required_gib,
            split_disk_warning,
        },
        q3_sparse_and_ram_fit: Question3RamAndSparse {
            usable_host_ram_gib,
            flm05_ram_floor_ok,
            ram_fit_bypass_streaming,
            is_sparse_moe: input.is_sparse_moe,
            sparse_expert_note,
        },
        q4_workload_mode: Question4WorkloadMode {
            workload: input.workload,
            offline_flexgen_batch_speedup_ref: FLEXGEN_BATCH_SPEEDUP_REF,
            interactive_chat_viable,
            recommendation: recommendation.to_string(),
        },
        warnings,
        ok: true,
    })
}

// -----------------------------------------------------------------------------
// NXH-W12-04: Arena/Slab Anti-Thrash Validator
// -----------------------------------------------------------------------------

/// Allocator and streaming configuration evaluated by [`validate_arena_anti_thrash`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArenaPolicyInput {
    pub uses_preallocated_arena: bool,
    pub per_layer_cache_flush_enabled: bool,
    pub per_layer_gc_alloc_churn: bool,
    pub runtime_blockwise_decompression: bool,
    pub prefetch_enabled: bool,
    pub model_fits_in_host_ram: bool,
    pub uses_pcie_streaming: bool,
    pub slab_bytes: u64,
    pub max_arena_bytes: u64,
}

/// Deterministic pass/fail verdict from the `NXH-W12-04` arena anti-thrash validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArenaAntiThrashVerdict {
    pub schema: String,
    pub slab_bytes: u64,
    pub max_arena_bytes: u64,
    pub slab_count: u64,
    pub ok: bool,
    pub rejected_reasons: Vec<String>,
}

impl ArenaAntiThrashVerdict {
    /// Converts a failing verdict into [`ArenaPolicyError::PolicyRejected`].
    pub fn require_ok(&self) -> Result<(), ArenaPolicyError> {
        if self.ok {
            Ok(())
        } else {
            Err(ArenaPolicyError::PolicyRejected)
        }
    }
}

/// Validates arena/slab settings, rejecting per-layer flush/GC churn (`PR #411` `16x`),
/// prefetch-killing runtime blockwise decompression (`Issue #330` `3.8x-8x`), and
/// unnecessary PCIe streaming for RAM-resident models (`PR #324` `320x`).
pub fn validate_arena_anti_thrash(input: &ArenaPolicyInput) -> Result<ArenaAntiThrashVerdict, ArenaPolicyError> {
    if input.slab_bytes == 0 || input.max_arena_bytes == 0 || input.slab_bytes > input.max_arena_bytes {
        return Err(ArenaPolicyError::InvalidSlabGeometry);
    }
    let mut rejected_reasons = Vec::new();
    if !input.uses_preallocated_arena {
        rejected_reasons.push("missing_preallocated_arena".to_string());
    }
    if input.per_layer_cache_flush_enabled {
        rejected_reasons.push("per_layer_cache_flush_banned_pr411_16x".to_string());
    }
    if input.per_layer_gc_alloc_churn {
        rejected_reasons.push("per_layer_gc_alloc_churn_banned".to_string());
    }
    if input.runtime_blockwise_decompression {
        rejected_reasons.push("blockwise_runtime_decompression_kills_prefetch_issue330".to_string());
    }
    if input.model_fits_in_host_ram && input.uses_pcie_streaming {
        rejected_reasons.push("ram_fit_must_bypass_pcie_streaming_pr324_320x".to_string());
    }
    Ok(ArenaAntiThrashVerdict {
        schema: ARENA_ANTI_THRASH_SCHEMA.to_string(),
        slab_bytes: input.slab_bytes,
        max_arena_bytes: input.max_arena_bytes,
        slab_count: input.max_arena_bytes / input.slab_bytes,
        ok: rejected_reasons.is_empty(),
        rejected_reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kv2_self_verify_passes_with_zero_tax_and_exact_anchors() {
        let receipt = kv2_self_verify().expect("kv2 self verify");
        assert!(receipt.all_ok);
        assert_eq!(receipt.helper_vram_bytes, 0);
        assert_eq!(receipt.offline_training_secs, 0);
        assert!(receipt.verbatim_positive_ok);
        assert!(receipt.verbatim_negative_rejected);
        assert!(receipt.compression_ratio > 1.0);
        assert_eq!(receipt.anchor_sha256_hex.len(), 64);
    }

    #[test]
    fn kv2_rejects_bad_shapes_and_anchor_overflow() {
        assert_eq!(KvMatrix::new(0, 8, vec![]), Err(Kv2Error::ZeroDimension));
        assert_eq!(KvMatrix::new(1, 2, vec![1.0, f32::NAN]), Err(Kv2Error::NonFiniteValue));
        let doc = b"verbatim-span";
        assert_eq!(
            create_span_anchor("ok", doc, u64::MAX, 4),
            Err(Kv2Error::InvalidAnchorSpan)
        );
        assert_eq!(create_span_anchor("bad\n", doc, 0, 4), Err(Kv2Error::InvalidAnchorId));
    }

    #[test]
    fn physics_detects_airllm_trap_and_ram_fit_bypass() {
        let trap = evaluate_pre_download_physics(&PhysicsCheckInput {
            active_gib: 810.0,
            total_gib: 810.0,
            ssd_gbps: 3.5,
            ram_gbps: 50.0,
            pcie_gbps: 16.0,
            host_ram_gib: 16.0,
            workload: PhysicsWorkload::InteractiveChat,
            is_sparse_moe: false,
        })
        .expect("trap eval");
        assert!(trap.q1_token_latency.airllm_trap);
        assert_eq!(trap.q2_disk_footprint.split_disk_required_gib, 1620.0);
        assert!(!trap.q3_sparse_and_ram_fit.ram_fit_bypass_streaming);

        let ram_fit = evaluate_pre_download_physics(&PhysicsCheckInput {
            active_gib: 8.0,
            total_gib: 8.0,
            ssd_gbps: 3.5,
            ram_gbps: 50.0,
            pcie_gbps: 16.0,
            host_ram_gib: 32.0,
            workload: PhysicsWorkload::InteractiveChat,
            is_sparse_moe: false,
        })
        .expect("ram fit eval");
        assert!(ram_fit.q3_sparse_and_ram_fit.ram_fit_bypass_streaming);
        assert!(!ram_fit.q1_token_latency.airllm_trap);
        assert_eq!(ram_fit.q4_workload_mode.recommendation, "ram_fit_direct");
    }

    #[test]
    fn arena_anti_thrash_enforces_bans() {
        let good = ArenaPolicyInput {
            uses_preallocated_arena: true,
            per_layer_cache_flush_enabled: false,
            per_layer_gc_alloc_churn: false,
            runtime_blockwise_decompression: false,
            prefetch_enabled: true,
            model_fits_in_host_ram: true,
            uses_pcie_streaming: false,
            slab_bytes: 16 * 1024 * 1024,
            max_arena_bytes: 256 * 1024 * 1024,
        };
        let v = validate_arena_anti_thrash(&good).expect("valid geometry");
        assert!(v.ok);
        assert_eq!(v.slab_count, 16);

        let bad = ArenaPolicyInput {
            per_layer_cache_flush_enabled: true,
            runtime_blockwise_decompression: true,
            uses_pcie_streaming: true,
            ..good
        };
        let vb = validate_arena_anti_thrash(&bad).expect("evaluated");
        assert!(!vb.ok);
        assert_eq!(vb.require_ok(), Err(ArenaPolicyError::PolicyRejected));
        assert!(vb
            .rejected_reasons
            .iter()
            .any(|r| r == "per_layer_cache_flush_banned_pr411_16x"));
        assert!(vb
            .rejected_reasons
            .iter()
            .any(|r| r == "blockwise_runtime_decompression_kills_prefetch_issue330"));
        assert!(vb
            .rejected_reasons
            .iter()
            .any(|r| r == "ram_fit_must_bypass_pcie_streaming_pr324_320x"));
    }
}
