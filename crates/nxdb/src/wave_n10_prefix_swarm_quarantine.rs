// =============================================================================
// File: crates/nxdb/src/wave_n10_prefix_swarm_quarantine.rs
// Purpose:
//   - NXH-W9-01: Zero-`unsafe` 4-bucket KV & shared-prefix page planner for
//     `4..=64` lightweight `3B-8B` research/browser/crawl/video/transcript
//     agents sharing a frozen prefix (`weights`, `ssm`, `hot_kv`, `cold_ssd`
//     exact checked sum, `FLM-05` 1 GiB free OS RAM floor clamp, rejects
//     `Q4_0` non-QAT for exact-quote RAG, and honestly compares single-stream
//     duplicate KV vs. shared-prefix page reuse without hiding weights/SSM).
//   - NXH-W9-05: Paired `pass@1` retention & token-delta compression gate
//     (`caveman`, `headroom`, `graphify`, `Understand-Anything` evaluations),
//     rejecting savings-only entries with missing accuracy measurements and
//     flagging excessive `pass@1` regression or token expansion.
//   - NXH-W8-12: `OpenLifeQuarantineLedger` (`default_enabled: false`) tracking
//     `PAUSED_NEEDS_HUMAN` CAPTCHA queue items (`0` bypass attempts),
//     `unsolicited_quarantined` airdrop entries (strictly excluded from
//     `spendable_balance`), anti-slop outbound per-domain sliding-window rate
//     and Jaccard similarity checks, and SHA-256 hash-chained signed-receipt
//     audit entries with balance reconciliation.
// Clean-room boundary: zero `llama.blood` or external agent source copied;
//   pure deterministic Rust planning, gating, and quarantine ledger logic.
// Trust boundaries: caller-supplied sizing parameters, benchmark task rows,
//   domains, outbound bodies, airdrop metadata, and receipt signatures;
//   validated fail-closed.
// Security controls: `#![forbid(unsafe_code)]`, zero new Cargo deps, checked
//   arithmetic (CWE-190), strict finite/bounds/control-char validation
//   (CWE-20), bounded queues/domains/audit logs (CWE-400), deny-by-default
//   opt-in and floor guards (CWE-636 / NIST SC-5), constant-time SHA-256
//   chain verification with length-prefixed framing (NIST SI-7 / AU-9 / AU-10 /
//   CWE-208); no filesystem or network I/O.
// Dependencies: serde, sha2, std only, plus `nxdb::four_bucket_ram_guard`.
// =============================================================================
#![forbid(unsafe_code)]

use crate::four_bucket_ram_guard::{KvFourBuckets, MIN_FREE_OS_RAM_MIB};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

// -----------------------------------------------------------------------------
// NXH-W9-01 constants (shared-prefix multi-agent swarm cache planner)
// -----------------------------------------------------------------------------

/// Schema identifier for shared-prefix swarm cache plans (`NXH-W9-01`).
pub const SHARED_PREFIX_PLAN_SCHEMA: &str = "nxdb.wave_n10.shared_prefix_swarm_plan.v1";
/// Minimum agent count supported by the lightweight shared-prefix swarm lane.
pub const MIN_SWARM_AGENTS: u32 = 4;
/// Maximum agent count supported by the lightweight shared-prefix swarm lane.
pub const MAX_SWARM_AGENTS: u32 = 64;
/// Minimum supported lightweight swarm model size in billions of parameters (`3B`).
pub const MIN_SWARM_MODEL_PARAMS_B: f64 = 3.0;
/// Maximum supported lightweight swarm model size in billions of parameters (`8B`).
pub const MAX_SWARM_MODEL_PARAMS_B: f64 = 8.0;
/// Default KV page granularity in tokens.
pub const DEFAULT_SWARM_PAGE_TOKENS: u64 = 64;
/// `FLM-05` minimum free OS RAM floor in bytes (`1 GiB = 1_073_741_824 B`).
pub const FLM05_RAM_FLOOR_BYTES: u64 = MIN_FREE_OS_RAM_MIB * 1024 * 1024;
/// Reference attribution for the swarm lane pattern.
pub const SWARM_LANE_SOURCE_REF: &str = "Heman10x-NGU/llama.blood (MIT pattern; patched Blood >= 0.0.30 gate)";
/// Minimum patched Blood compiler version required before any optional companion lane runs.
pub const BLOOD_MIN_PATCHED_VERSION: &str = "0.0.30";

// -----------------------------------------------------------------------------
// NXH-W9-05 constants (paired token-compression accuracy retention gate)
// -----------------------------------------------------------------------------

/// Schema identifier for paired compression gate receipts (`NXH-W9-05`).
pub const COMPRESSION_GATE_SCHEMA: &str = "nxdb.wave_n10.paired_compression_gate.v1";
/// Hard upper bound on paired evaluation tasks per receipt (`CWE-400`).
pub const MAX_PAIRED_TASKS: usize = 4_096;
/// Default maximum allowed `pass@1` drop in percentage points.
pub const DEFAULT_MAX_PASS_AT_1_DROP_PCT: f64 = 2.0;

// -----------------------------------------------------------------------------
// NXH-W8-12 constants (OpenLife quarantine ledger)
// -----------------------------------------------------------------------------

/// Schema identifier for serialized `OpenLife` quarantine ledgers (`NXH-W8-12`).
pub const OPENLIFE_LEDGER_SCHEMA: &str = "nxdb.wave_n10.openlife_quarantine_ledger.v1";
/// Standing policy default: autonomous OpenLife mode is always OFF at startup.
pub const OPENLIFE_DEFAULT_ENABLED: bool = false;
/// Required pause state emitted on any CAPTCHA / anti-bot challenge (`0` bypass attempts).
pub const STATUS_PAUSED_NEEDS_HUMAN: &str = "PAUSED_NEEDS_HUMAN";
/// Required halt state emitted when spendable balance is insufficient (`0` retry storms).
pub const STATUS_STOPPED_BUDGET_EXHAUSTED: &str = "STOPPED_BUDGET_EXHAUSTED";
/// Mandatory quarantine tag attached to unsolicited token / memecoin airdrops.
pub const UNSOLICITED_QUARANTINED_TAG: &str = "unsolicited_quarantined";
/// Genesis hash (64 lowercase zeroes) for the ledger audit chain.
pub const GENESIS_HASH_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Hard ceiling on hash-chained audit entries (`CWE-400`).
pub const MAX_AUDIT_ENTRIES: usize = 65_536;
/// Hard ceiling on queued CAPTCHA items (`CWE-400`).
pub const MAX_CAPTCHA_QUEUE: usize = 4_096;
/// Hard ceiling on quarantined airdrop records (`CWE-400`).
pub const MAX_QUARANTINE_ITEMS: usize = 16_384;
/// Hard ceiling on distinct outbound domains tracked (`CWE-400`).
pub const MAX_TRACKED_DOMAINS: usize = 4_096;
/// Hard ceiling on outbound history records retained per domain (`CWE-400`).
pub const MAX_OUTBOUND_HISTORY_PER_DOMAIN: usize = 1_024;
/// Default outbound anti-slop cap per domain per window.
pub const DEFAULT_MAX_OUTBOUND_PER_DOMAIN_PER_WINDOW: usize = 3;
/// Default sliding window duration for outbound anti-slop checks (1 hour).
pub const DEFAULT_OUTBOUND_WINDOW_SECS: u64 = 3_600;
/// Default maximum allowed Jaccard similarity against recent outbound messages to the same domain.
pub const DEFAULT_MAX_SIMILARITY_JACCARD: f64 = 0.80;

const MAX_LABEL_LEN: usize = 128;
const MAX_FIELD_LEN: usize = 256;
const MAX_DOMAIN_LEN: usize = 253;
const MAX_BODY_LEN: usize = 4_096;
const MIN_SIG_HEX_LEN: usize = 64;
const MAX_SIG_HEX_LEN: usize = 256;
const AUDIT_DOMAIN_TAG: &[u8] = b"nxdb-openlife-quarantine-audit-v1\0";
const GENESIS_HASH_BYTES: [u8; 32] = [0u8; 32];

// -----------------------------------------------------------------------------
// Shared error type & small pure helpers
// -----------------------------------------------------------------------------

/// Deterministic typed error codes returned across Wave N10 helpers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaveN10Error {
    // NXH-W9-01
    InvalidSwarmAgentCount(u32),
    InvalidSwarmModelSize,
    InvalidSwarmRoles,
    ZeroWeights,
    ZeroSharedPrefixTokens,
    ZeroPageTokens,
    ZeroKvBytesPerToken,
    Q40NonQatRejectedForExactQuoteRag,
    ArithmeticOverflow(&'static str),
    HonestBucketViolation(&'static str),
    // NXH-W9-05
    InvalidGateConfig(&'static str),
    TooManyPairedTasks(usize),
    InsufficientPairedTasks { got: usize, required: usize },
    InvalidTaskId(String),
    DuplicateTaskId(String),
    SavingsOnlyEntryRejected { task_id: String, reason: &'static str },
    InvalidTokenCount { task_id: String },
    // NXH-W8-12
    DefaultEnabledMustBeFalse,
    InvalidPolicy(&'static str),
    OptInRequired,
    AutonomousModeDisabled,
    PausedNeedsHuman,
    BudgetExhausted { requested: u64, available: u64 },
    InvalidField(&'static str),
    InvalidDomain,
    InvalidSignatureHex,
    TimestampRegression { got: u64, last: u64 },
    CapacityExceeded(&'static str),
    QuarantinedAssetNotSpendable(String),
    DuplicateReceiptId(String),
    DuplicateTxRef(String),
    CaptchaItemNotFound(u64),
    HumanAckRequired,
    AuditChainTampered { seq: u64, reason: &'static str },
    InvariantViolation(&'static str),
}

impl fmt::Display for WaveN10Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSwarmAgentCount(n) => {
                write!(
                    f,
                    "agent_count={n} outside valid range {MIN_SWARM_AGENTS}..={MAX_SWARM_AGENTS}"
                )
            }
            Self::InvalidSwarmModelSize => {
                write!(
                    f,
                    "model_params_billions must be finite and within {MIN_SWARM_MODEL_PARAMS_B}..={MAX_SWARM_MODEL_PARAMS_B}"
                )
            }
            Self::InvalidSwarmRoles => write!(f, "roles must be non-empty and contain at most agent_count entries"),
            Self::ZeroWeights => write!(f, "weights_bytes must be > 0 for honest 4-bucket accounting"),
            Self::ZeroSharedPrefixTokens => write!(f, "shared_prefix_tokens must be > 0"),
            Self::ZeroPageTokens => write!(f, "page_tokens must be > 0"),
            Self::ZeroKvBytesPerToken => write!(f, "kv_bytes_per_token must be > 0"),
            Self::Q40NonQatRejectedForExactQuoteRag => {
                write!(
                    f,
                    "Q4_0 non-QAT KV quantization is rejected for exact-quote RAG workloads"
                )
            }
            Self::ArithmeticOverflow(ctx) => write!(f, "checked arithmetic overflow in {ctx}"),
            Self::HonestBucketViolation(ctx) => write!(f, "honest 4-bucket accounting violation in {ctx}"),
            Self::InvalidGateConfig(ctx) => write!(f, "invalid paired compression gate config: {ctx}"),
            Self::TooManyPairedTasks(n) => write!(f, "paired task count {n} exceeds cap {MAX_PAIRED_TASKS}"),
            Self::InsufficientPairedTasks { got, required } => {
                write!(f, "paired task count {got} is below required minimum {required}")
            }
            Self::InvalidTaskId(id) => write!(f, "invalid task_id: {id}"),
            Self::DuplicateTaskId(id) => write!(f, "duplicate task_id in paired receipt: {id}"),
            Self::SavingsOnlyEntryRejected { task_id, reason } => {
                write!(f, "savings-only or unmeasured task '{task_id}' rejected: {reason}")
            }
            Self::InvalidTokenCount { task_id } => write!(f, "task '{task_id}' token counts must be > 0"),
            Self::DefaultEnabledMustBeFalse => write!(f, "OpenLife default_enabled must be false"),
            Self::InvalidPolicy(ctx) => write!(f, "invalid OpenLife quarantine policy: {ctx}"),
            Self::OptInRequired => write!(f, "explicit operator_ack is required to enable autonomous mode"),
            Self::AutonomousModeDisabled => write!(f, "autonomous mode is disabled (default_enabled: false)"),
            Self::PausedNeedsHuman => write!(f, "ledger is {STATUS_PAUSED_NEEDS_HUMAN}; human resolution required"),
            Self::BudgetExhausted { requested, available } => {
                write!(
                    f,
                    "{STATUS_STOPPED_BUDGET_EXHAUSTED}: requested {requested} > available {available}"
                )
            }
            Self::InvalidField(ctx) => write!(f, "invalid field: {ctx}"),
            Self::InvalidDomain => write!(f, "invalid outbound domain"),
            Self::InvalidSignatureHex => {
                write!(
                    f,
                    "signature_hex must be even-length lowercase hex of {MIN_SIG_HEX_LEN}..={MAX_SIG_HEX_LEN} chars"
                )
            }
            Self::TimestampRegression { got, last } => {
                write!(f, "timestamp regression: got {got} < last {last}")
            }
            Self::CapacityExceeded(ctx) => write!(f, "bounded capacity exceeded for {ctx}"),
            Self::QuarantinedAssetNotSpendable(tx_ref) => {
                write!(
                    f,
                    "tx_ref '{tx_ref}' is {UNSOLICITED_QUARANTINED_TAG} and excluded from spendable_balance"
                )
            }
            Self::DuplicateReceiptId(id) => write!(f, "duplicate escrow receipt_id rejected: {id}"),
            Self::DuplicateTxRef(tx_ref) => write!(f, "duplicate tx_ref rejected: {tx_ref}"),
            Self::CaptchaItemNotFound(id) => write!(f, "CAPTCHA queue item {id} not found or already resolved"),
            Self::HumanAckRequired => write!(f, "explicit human_ack is required to resolve a CAPTCHA item"),
            Self::AuditChainTampered { seq, reason } => {
                write!(f, "audit chain tamper detected at seq={seq}: {reason}")
            }
            Self::InvariantViolation(reason) => write!(f, "OpenLife ledger invariant violated: {reason}"),
        }
    }
}

impl std::error::Error for WaveN10Error {}

fn is_valid_text(s: &str, max_len: usize) -> bool {
    !s.is_empty() && s.len() <= max_len && !s.trim().is_empty() && !s.chars().any(char::is_control)
}

fn is_valid_lower_hex(s: &str, min_len: usize, max_len: usize) -> bool {
    s.len() >= min_len
        && s.len() <= max_len
        && s.len().is_multiple_of(2)
        && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; 32];
    let raw = hex.as_bytes();
    for (i, dst) in out.iter_mut().enumerate() {
        let hi = (raw[i * 2] as char).to_digit(16)? as u8;
        let lo = (raw[i * 2 + 1] as char).to_digit(16)? as u8;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn normalize_domain(raw: &str) -> Result<String, WaveN10Error> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > MAX_DOMAIN_LEN || trimmed.contains("..") {
        return Err(WaveN10Error::InvalidDomain);
    }
    if trimmed.starts_with('-') || trimmed.ends_with('-') || trimmed.starts_with('.') {
        return Err(WaveN10Error::InvalidDomain);
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(WaveN10Error::InvalidDomain);
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err(WaveN10Error::InvalidDomain);
        }
    }
    Ok(trimmed)
}

fn tokenize_normalized(body: &str) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    let mut current = String::new();
    for ch in body.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                current.push(lower);
            }
        } else if !current.is_empty() {
            tokens.insert(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.insert(current);
    }
    tokens
}

fn jaccard_similarity(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let intersection = a.intersection(b).count();
    let union = a.len() + b.len() - intersection;
    if union == 0 {
        0.0
    } else {
        intersection as f64 / union as f64
    }
}

fn hash_len_prefixed_str(hasher: &mut Sha256, s: &str) {
    hasher.update((s.len() as u64).to_le_bytes());
    hasher.update(s.as_bytes());
}

// -----------------------------------------------------------------------------
// NXH-W9-01: Shared-prefix multi-agent swarm 4-bucket KV page planner
// -----------------------------------------------------------------------------

/// Lightweight swarm workload roles sharing a frozen prefix (`NXH-W9-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmAgentRole {
    WebBrowse,
    WebCrawl,
    VideoAnalysis,
    TranscriptPull,
    Research,
}

/// KV cache quantization format evaluated by [`plan_shared_prefix_swarm_cache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KvQuantFormat {
    Bf16,
    Fp16,
    Fp8E4m3,
    Q8_0,
    Q4_0NonQat,
    Q4_0Qat,
    Q4KM,
}

impl KvQuantFormat {
    /// Returns `true` for non-QAT `Q4_0`, which must be rejected on exact-quote RAG tasks.
    pub const fn is_q4_0_non_qat(self) -> bool {
        matches!(self, Self::Q4_0NonQat)
    }
}

/// Honest 4-bucket memory snapshot with checked exact byte sum (`HKV/issues/1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmFourBucketSummary {
    pub weights_bytes: u64,
    pub ssm_bytes: u64,
    pub hot_kv_bytes: u64,
    pub cold_ssd_bytes: u64,
    pub total_bytes: u64,
}

impl SwarmFourBucketSummary {
    fn checked_honest(
        weights_bytes: u64,
        ssm_bytes: u64,
        hot_kv_bytes: u64,
        cold_ssd_bytes: u64,
        ctx: &'static str,
    ) -> Result<Self, WaveN10Error> {
        let buckets = KvFourBuckets {
            weights: weights_bytes,
            ssm: ssm_bytes,
            hot_kv: hot_kv_bytes,
            cold_ssd: cold_ssd_bytes,
        };
        buckets
            .validate_honest()
            .map_err(|_| WaveN10Error::HonestBucketViolation(ctx))?;
        let total_bytes = buckets
            .total_bytes_checked()
            .map_err(|_| WaveN10Error::ArithmeticOverflow(ctx))?;
        Ok(Self {
            weights_bytes,
            ssm_bytes,
            hot_kv_bytes,
            cold_ssd_bytes,
            total_bytes,
        })
    }

    fn checked_clamped(
        weights_bytes: u64,
        ssm_bytes: u64,
        hot_kv_bytes: u64,
        cold_ssd_bytes: u64,
        ctx: &'static str,
    ) -> Result<Self, WaveN10Error> {
        let total_bytes = weights_bytes
            .checked_add(ssm_bytes)
            .and_then(|v| v.checked_add(hot_kv_bytes))
            .and_then(|v| v.checked_add(cold_ssd_bytes))
            .ok_or(WaveN10Error::ArithmeticOverflow(ctx))?;
        Ok(Self {
            weights_bytes,
            ssm_bytes,
            hot_kv_bytes,
            cold_ssd_bytes,
            total_bytes,
        })
    }

    /// Converts directly to the shared `four_bucket_ram_guard::KvFourBuckets` struct.
    pub const fn to_kv_four_buckets(self) -> KvFourBuckets {
        KvFourBuckets {
            weights: self.weights_bytes,
            ssm: self.ssm_bytes,
            hot_kv: self.hot_kv_bytes,
            cold_ssd: self.cold_ssd_bytes,
        }
    }

    /// Checked live RAM/VRAM subtotal (`weights_bytes + ssm_bytes + hot_kv_bytes`).
    pub fn live_ram_bytes(self) -> Result<u64, WaveN10Error> {
        self.weights_bytes
            .checked_add(self.ssm_bytes)
            .and_then(|v| v.checked_add(self.hot_kv_bytes))
            .ok_or(WaveN10Error::ArithmeticOverflow("live_ram_bytes"))
    }
}

/// Input specification for [`plan_shared_prefix_swarm_cache`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedPrefixSwarmSpec {
    /// Active lightweight agent count in `4..=64`.
    pub agent_count: u32,
    /// Model parameter count in billions (`3.0..=8.0`).
    pub model_params_billions: f64,
    /// Roles participating in this swarm batch (`1..=agent_count`).
    pub roles: Vec<SwarmAgentRole>,
    /// Shared model weights resident in RAM/VRAM (bytes, must be `> 0`).
    pub weights_bytes: u64,
    /// Per-agent recurrent SSM / linear-attention state (bytes).
    pub ssm_bytes_per_agent: u64,
    /// Existing cold SSD/NVMe paged KV bytes before any `FLM-05` spill.
    pub cold_ssd_bytes: u64,
    /// Frozen shared prefix length in tokens (must be `> 0`).
    pub shared_prefix_tokens: u64,
    /// Divergent suffix length per agent in tokens (`0` allowed for pure prefix prefill).
    pub per_agent_suffix_tokens: u64,
    /// KV cache page size in tokens (must be `> 0`).
    pub page_tokens: u64,
    /// Exact KV bytes per token across active model layers (must be `> 0`).
    pub kv_bytes_per_token: u64,
    /// KV quantization format (`Q4_0NonQat` rejected when `exact_quote_rag == true`).
    pub kv_quant: KvQuantFormat,
    /// When `true`, rejects non-QAT `Q4_0` KV quantization to protect exact-quote fidelity.
    pub exact_quote_rag: bool,
    /// Free OS RAM available on the host before loading this swarm (bytes).
    pub available_os_ram_bytes: u64,
}

/// Recommended lane status emitted by [`plan_shared_prefix_swarm_cache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmLaneDecision {
    SharedPrefixSwarmAdmitted,
    SpillSuffixToColdRequired,
    RefusedRamFloorBreach,
}

/// Complete 4-bucket shared-prefix swarm plan with honest duplicate-KV comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SharedPrefixSwarmPlan {
    pub schema: String,
    pub source_ref: String,
    pub blood_min_patched_version: String,
    pub requires_loopback_auth: bool,
    pub single_chat_b1_lane_unchanged: bool,
    pub agent_count: u32,
    pub model_params_billions: f64,
    pub roles: Vec<SwarmAgentRole>,
    pub kv_quant: KvQuantFormat,
    pub exact_quote_rag: bool,
    pub page_tokens: u64,
    pub page_bytes: u64,
    pub prefix_pages: u64,
    pub prefix_page_waste_tokens: u64,
    pub per_agent_suffix_pages: u64,
    pub total_shared_pages: u64,
    pub total_duplicate_pages: u64,
    pub saved_kv_pages: u64,
    pub saved_kv_bytes: u64,
    /// Single-stream duplicate-KV baseline (`weights + ssm + duplicate hot_kv + cold_ssd`).
    pub duplicate_kv_buckets: SwarmFourBucketSummary,
    /// Shared-prefix reuse plan before `FLM-05` clamping (`weights + ssm + shared hot_kv + cold_ssd`).
    pub shared_prefix_buckets: SwarmFourBucketSummary,
    /// Post-clamp plan accounting for any `FLM-05` 1 GiB spill to cold SSD (conserves total bytes).
    pub clamped_shared_buckets: SwarmFourBucketSummary,
    /// KV-only reuse ratio (`duplicate_hot_kv / shared_hot_kv`).
    pub kv_reuse_ratio: f64,
    /// Honest KV-only savings percentage (`saved_kv_bytes / duplicate_hot_kv * 100`).
    pub kv_savings_pct: f64,
    /// Honest whole-footprint ratio (`duplicate_total / shared_total`, includes weights & SSM).
    pub total_memory_reduction_ratio: f64,
    /// Honest whole-footprint savings percentage (`saved_kv_bytes / duplicate_total * 100`).
    pub total_savings_pct: f64,
    /// Share of shared KV occupied by the frozen prefix (`prefix_kv_bytes / shared_hot_kv_bytes`).
    pub prefix_share_of_shared_kv: f64,
    pub flm05_ram_floor_bytes: u64,
    pub projected_free_os_ram_bytes: u64,
    pub flm05_floor_warning: bool,
    pub flm05_clamped_hot_kv_bytes: u64,
    pub flm05_spilled_to_cold_bytes: u64,
    /// Maximum agents fitting inside RAM while preserving the `FLM-05` 1 GiB floor.
    pub flm05_max_agents_in_ram: u32,
    pub decision: SwarmLaneDecision,
    pub suffix_dominated_note: bool,
}

/// Plans 4-bucket memory and shared-prefix KV page sharing for `4..=64` lightweight `3B-8B` agents.
pub fn plan_shared_prefix_swarm_cache(spec: &SharedPrefixSwarmSpec) -> Result<SharedPrefixSwarmPlan, WaveN10Error> {
    if !(MIN_SWARM_AGENTS..=MAX_SWARM_AGENTS).contains(&spec.agent_count) {
        return Err(WaveN10Error::InvalidSwarmAgentCount(spec.agent_count));
    }
    if !spec.model_params_billions.is_finite()
        || !(MIN_SWARM_MODEL_PARAMS_B..=MAX_SWARM_MODEL_PARAMS_B).contains(&spec.model_params_billions)
    {
        return Err(WaveN10Error::InvalidSwarmModelSize);
    }
    if spec.roles.is_empty() || spec.roles.len() > spec.agent_count as usize {
        return Err(WaveN10Error::InvalidSwarmRoles);
    }
    if spec.weights_bytes == 0 {
        return Err(WaveN10Error::ZeroWeights);
    }
    if spec.shared_prefix_tokens == 0 {
        return Err(WaveN10Error::ZeroSharedPrefixTokens);
    }
    if spec.page_tokens == 0 {
        return Err(WaveN10Error::ZeroPageTokens);
    }
    if spec.kv_bytes_per_token == 0 {
        return Err(WaveN10Error::ZeroKvBytesPerToken);
    }
    if spec.exact_quote_rag && spec.kv_quant.is_q4_0_non_qat() {
        return Err(WaveN10Error::Q40NonQatRejectedForExactQuoteRag);
    }

    let agents_u64 = u64::from(spec.agent_count);
    let page_bytes = spec
        .page_tokens
        .checked_mul(spec.kv_bytes_per_token)
        .ok_or(WaveN10Error::ArithmeticOverflow("page_bytes"))?;

    let prefix_pages = spec.shared_prefix_tokens.div_ceil(spec.page_tokens);
    let prefix_allocated_tokens = prefix_pages
        .checked_mul(spec.page_tokens)
        .ok_or(WaveN10Error::ArithmeticOverflow("prefix_allocated_tokens"))?;
    let prefix_page_waste_tokens = prefix_allocated_tokens - spec.shared_prefix_tokens;

    let per_agent_suffix_pages = spec.per_agent_suffix_tokens.div_ceil(spec.page_tokens);
    let total_suffix_pages = per_agent_suffix_pages
        .checked_mul(agents_u64)
        .ok_or(WaveN10Error::ArithmeticOverflow("total_suffix_pages"))?;
    let total_shared_pages = prefix_pages
        .checked_add(total_suffix_pages)
        .ok_or(WaveN10Error::ArithmeticOverflow("total_shared_pages"))?;

    let dup_pages_per_agent = prefix_pages
        .checked_add(per_agent_suffix_pages)
        .ok_or(WaveN10Error::ArithmeticOverflow("dup_pages_per_agent"))?;
    let total_duplicate_pages = dup_pages_per_agent
        .checked_mul(agents_u64)
        .ok_or(WaveN10Error::ArithmeticOverflow("total_duplicate_pages"))?;
    let saved_kv_pages = total_duplicate_pages - total_shared_pages;

    let prefix_kv_bytes = prefix_pages
        .checked_mul(page_bytes)
        .ok_or(WaveN10Error::ArithmeticOverflow("prefix_kv_bytes"))?;
    let per_agent_suffix_kv_bytes = per_agent_suffix_pages
        .checked_mul(page_bytes)
        .ok_or(WaveN10Error::ArithmeticOverflow("per_agent_suffix_kv_bytes"))?;
    let shared_hot_kv_bytes = total_shared_pages
        .checked_mul(page_bytes)
        .ok_or(WaveN10Error::ArithmeticOverflow("shared_hot_kv_bytes"))?;
    let duplicate_hot_kv_bytes = total_duplicate_pages
        .checked_mul(page_bytes)
        .ok_or(WaveN10Error::ArithmeticOverflow("duplicate_hot_kv_bytes"))?;
    let saved_kv_bytes = duplicate_hot_kv_bytes - shared_hot_kv_bytes;

    let total_ssm_bytes = spec
        .ssm_bytes_per_agent
        .checked_mul(agents_u64)
        .ok_or(WaveN10Error::ArithmeticOverflow("total_ssm_bytes"))?;

    let duplicate_kv_buckets = SwarmFourBucketSummary::checked_honest(
        spec.weights_bytes,
        total_ssm_bytes,
        duplicate_hot_kv_bytes,
        spec.cold_ssd_bytes,
        "duplicate_kv_buckets",
    )?;
    let shared_prefix_buckets = SwarmFourBucketSummary::checked_honest(
        spec.weights_bytes,
        total_ssm_bytes,
        shared_hot_kv_bytes,
        spec.cold_ssd_bytes,
        "shared_prefix_buckets",
    )?;

    let base_live_bytes = spec
        .weights_bytes
        .checked_add(total_ssm_bytes)
        .ok_or(WaveN10Error::ArithmeticOverflow("base_live_bytes"))?;
    let shared_live_bytes = shared_prefix_buckets.live_ram_bytes()?;
    let projected_free_os_ram_bytes = spec.available_os_ram_bytes.saturating_sub(shared_live_bytes);

    let usable_after_floor = spec.available_os_ram_bytes.saturating_sub(FLM05_RAM_FLOOR_BYTES);
    let max_hot_kv_budget = usable_after_floor.saturating_sub(base_live_bytes);
    let flm05_clamped_hot_kv_bytes = shared_hot_kv_bytes.min(max_hot_kv_budget);
    let flm05_spilled_to_cold_bytes = shared_hot_kv_bytes.saturating_sub(flm05_clamped_hot_kv_bytes);
    let flm05_floor_warning =
        spec.available_os_ram_bytes < FLM05_RAM_FLOOR_BYTES || projected_free_os_ram_bytes < FLM05_RAM_FLOOR_BYTES;

    let clamped_cold_ssd_bytes = spec
        .cold_ssd_bytes
        .checked_add(flm05_spilled_to_cold_bytes)
        .ok_or(WaveN10Error::ArithmeticOverflow("clamped_cold_ssd_bytes"))?;
    let clamped_shared_buckets = SwarmFourBucketSummary::checked_clamped(
        spec.weights_bytes,
        total_ssm_bytes,
        flm05_clamped_hot_kv_bytes,
        clamped_cold_ssd_bytes,
        "clamped_shared_buckets",
    )?;

    let flm05_max_agents_in_ram = if max_hot_kv_budget < prefix_kv_bytes {
        0
    } else {
        (max_hot_kv_budget - prefix_kv_bytes)
            .checked_div(per_agent_suffix_kv_bytes)
            .map_or(spec.agent_count, |fitting| fitting.min(agents_u64) as u32)
    };

    let decision =
        if spec.available_os_ram_bytes < FLM05_RAM_FLOOR_BYTES || flm05_clamped_hot_kv_bytes < prefix_kv_bytes {
            SwarmLaneDecision::RefusedRamFloorBreach
        } else if flm05_floor_warning {
            SwarmLaneDecision::SpillSuffixToColdRequired
        } else {
            SwarmLaneDecision::SharedPrefixSwarmAdmitted
        };

    let kv_reuse_ratio = duplicate_hot_kv_bytes as f64 / shared_hot_kv_bytes as f64;
    let kv_savings_pct = (saved_kv_bytes as f64 / duplicate_hot_kv_bytes as f64) * 100.0;
    let total_memory_reduction_ratio =
        duplicate_kv_buckets.total_bytes as f64 / shared_prefix_buckets.total_bytes as f64;
    let total_savings_pct = (saved_kv_bytes as f64 / duplicate_kv_buckets.total_bytes as f64) * 100.0;
    let prefix_share_of_shared_kv = prefix_kv_bytes as f64 / shared_hot_kv_bytes as f64;
    let suffix_dominated_note = prefix_share_of_shared_kv < 0.25;

    Ok(SharedPrefixSwarmPlan {
        schema: SHARED_PREFIX_PLAN_SCHEMA.to_string(),
        source_ref: SWARM_LANE_SOURCE_REF.to_string(),
        blood_min_patched_version: BLOOD_MIN_PATCHED_VERSION.to_string(),
        requires_loopback_auth: true,
        single_chat_b1_lane_unchanged: true,
        agent_count: spec.agent_count,
        model_params_billions: spec.model_params_billions,
        roles: spec.roles.clone(),
        kv_quant: spec.kv_quant,
        exact_quote_rag: spec.exact_quote_rag,
        page_tokens: spec.page_tokens,
        page_bytes,
        prefix_pages,
        prefix_page_waste_tokens,
        per_agent_suffix_pages,
        total_shared_pages,
        total_duplicate_pages,
        saved_kv_pages,
        saved_kv_bytes,
        duplicate_kv_buckets,
        shared_prefix_buckets,
        clamped_shared_buckets,
        kv_reuse_ratio,
        kv_savings_pct,
        total_memory_reduction_ratio,
        total_savings_pct,
        prefix_share_of_shared_kv,
        flm05_ram_floor_bytes: FLM05_RAM_FLOOR_BYTES,
        projected_free_os_ram_bytes,
        flm05_floor_warning,
        flm05_clamped_hot_kv_bytes,
        flm05_spilled_to_cold_bytes,
        flm05_max_agents_in_ram,
        decision,
        suffix_dominated_note,
    })
}

// -----------------------------------------------------------------------------
// NXH-W9-05: Paired pass@1 retention & token-delta compression gate
// -----------------------------------------------------------------------------

/// Single paired evaluation row comparing baseline vs. compressed context/prompt execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairedCompressionTask {
    pub task_id: String,
    pub baseline_tokens: Option<u64>,
    pub compressed_tokens: Option<u64>,
    /// `None` is rejected fail-closed so savings-only entries can never pass.
    pub baseline_pass_at_1: Option<bool>,
    /// `None` is rejected fail-closed so savings-only entries can never pass.
    pub compressed_pass_at_1: Option<bool>,
}

/// Configuration for [`evaluate_paired_compression_gate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairedCompressionGateConfig {
    pub candidate_id: String,
    pub license_spdx: String,
    /// Maximum allowed `pass@1` drop in percentage points (finite, `0.0..=100.0`).
    pub max_pass_at_1_drop_pct: f64,
    /// Minimum required aggregate token savings percentage (finite, `0.0..=100.0`).
    pub min_token_savings_pct: f64,
    /// Minimum number of paired tasks required (`1..=MAX_PAIRED_TASKS`).
    pub min_paired_tasks: usize,
    pub tasks: Vec<PairedCompressionTask>,
}

/// Disposition returned by [`evaluate_paired_compression_gate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionGateDisposition {
    Accepted,
    RejectedAccuracyRegression,
    RejectedInsufficientSavings,
    RejectedTokenExpansion,
}

/// Measured paired receipt returned by [`evaluate_paired_compression_gate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PairedCompressionGateReport {
    pub schema: String,
    pub candidate_id: String,
    pub license_spdx: String,
    pub paired_task_count: usize,
    pub unmeasured_claims_count: usize,
    pub baseline_total_tokens: u64,
    pub compressed_total_tokens: u64,
    /// Signed token delta (`compressed_total_tokens - baseline_total_tokens`); negative means savings.
    pub token_delta: i128,
    /// Aggregate token savings percentage (`(baseline - compressed) / baseline * 100`).
    pub aggregate_token_savings_pct: f64,
    /// Unweighted mean per-task token savings percentage (surfaces Simpson's paradox).
    pub mean_per_task_token_savings_pct: f64,
    pub baseline_pass_count: usize,
    pub compressed_pass_count: usize,
    pub baseline_pass_at_1_pct: f64,
    pub compressed_pass_at_1_pct: f64,
    /// Signed `pass@1` delta in percentage points (`compressed - baseline`).
    pub pass_at_1_delta_pct: f64,
    /// `Some(compressed_pass_count / baseline_pass_count)` when `baseline_pass_count > 0`.
    pub pass_at_1_retention_ratio: Option<f64>,
    pub regressed_task_ids: Vec<String>,
    pub improved_task_ids: Vec<String>,
    pub accepted: bool,
    pub disposition: CompressionGateDisposition,
    pub rejection_reasons: Vec<String>,
}

/// Evaluates paired token savings alongside `pass@1` accuracy retention (`NXH-W9-05`).
///
/// Rejects savings-only or partially measured entries fail-closed with
/// [`WaveN10Error::SavingsOnlyEntryRejected`], and marks excessive accuracy
/// regressions or insufficient savings as `accepted: false` in the returned receipt.
pub fn evaluate_paired_compression_gate(
    config: &PairedCompressionGateConfig,
) -> Result<PairedCompressionGateReport, WaveN10Error> {
    if !is_valid_text(&config.candidate_id, MAX_LABEL_LEN) {
        return Err(WaveN10Error::InvalidGateConfig("candidate_id"));
    }
    if !is_valid_text(&config.license_spdx, MAX_LABEL_LEN) {
        return Err(WaveN10Error::InvalidGateConfig("license_spdx"));
    }
    if !config.max_pass_at_1_drop_pct.is_finite() || !(0.0..=100.0).contains(&config.max_pass_at_1_drop_pct) {
        return Err(WaveN10Error::InvalidGateConfig("max_pass_at_1_drop_pct"));
    }
    if !config.min_token_savings_pct.is_finite() || !(0.0..=100.0).contains(&config.min_token_savings_pct) {
        return Err(WaveN10Error::InvalidGateConfig("min_token_savings_pct"));
    }
    if config.min_paired_tasks == 0 || config.min_paired_tasks > MAX_PAIRED_TASKS {
        return Err(WaveN10Error::InvalidGateConfig("min_paired_tasks"));
    }
    if config.tasks.len() > MAX_PAIRED_TASKS {
        return Err(WaveN10Error::TooManyPairedTasks(config.tasks.len()));
    }
    if config.tasks.len() < config.min_paired_tasks {
        return Err(WaveN10Error::InsufficientPairedTasks {
            got: config.tasks.len(),
            required: config.min_paired_tasks,
        });
    }

    let mut seen_ids = BTreeSet::new();
    let mut baseline_total: u64 = 0;
    let mut compressed_total: u64 = 0;
    let mut sum_per_task_savings_pct = 0.0_f64;
    let mut baseline_pass_count = 0usize;
    let mut compressed_pass_count = 0usize;
    let mut regressed_task_ids = Vec::new();
    let mut improved_task_ids = Vec::new();

    for task in &config.tasks {
        if !is_valid_text(&task.task_id, MAX_LABEL_LEN) {
            return Err(WaveN10Error::InvalidTaskId(task.task_id.clone()));
        }
        if !seen_ids.insert(task.task_id.as_str()) {
            return Err(WaveN10Error::DuplicateTaskId(task.task_id.clone()));
        }
        let base_tok = task
            .baseline_tokens
            .ok_or_else(|| WaveN10Error::SavingsOnlyEntryRejected {
                task_id: task.task_id.clone(),
                reason: "missing baseline_tokens",
            })?;
        let comp_tok = task
            .compressed_tokens
            .ok_or_else(|| WaveN10Error::SavingsOnlyEntryRejected {
                task_id: task.task_id.clone(),
                reason: "missing compressed_tokens",
            })?;
        if base_tok == 0 || comp_tok == 0 {
            return Err(WaveN10Error::InvalidTokenCount {
                task_id: task.task_id.clone(),
            });
        }
        let base_pass = task
            .baseline_pass_at_1
            .ok_or_else(|| WaveN10Error::SavingsOnlyEntryRejected {
                task_id: task.task_id.clone(),
                reason: "missing baseline_pass_at_1 measurement",
            })?;
        let comp_pass = task
            .compressed_pass_at_1
            .ok_or_else(|| WaveN10Error::SavingsOnlyEntryRejected {
                task_id: task.task_id.clone(),
                reason: "missing compressed_pass_at_1 measurement",
            })?;

        baseline_total = baseline_total
            .checked_add(base_tok)
            .ok_or(WaveN10Error::ArithmeticOverflow("baseline_total_tokens"))?;
        compressed_total = compressed_total
            .checked_add(comp_tok)
            .ok_or(WaveN10Error::ArithmeticOverflow("compressed_total_tokens"))?;

        let task_savings_pct = ((i128::from(base_tok) - i128::from(comp_tok)) as f64 / base_tok as f64) * 100.0;
        sum_per_task_savings_pct += task_savings_pct;

        if base_pass {
            baseline_pass_count += 1;
        }
        if comp_pass {
            compressed_pass_count += 1;
        }
        match (base_pass, comp_pass) {
            (true, false) => regressed_task_ids.push(task.task_id.clone()),
            (false, true) => improved_task_ids.push(task.task_id.clone()),
            _ => {}
        }
    }

    regressed_task_ids.sort_unstable();
    improved_task_ids.sort_unstable();

    let n = config.tasks.len();
    let token_delta = i128::from(compressed_total) - i128::from(baseline_total);
    let aggregate_token_savings_pct = ((-token_delta) as f64 / baseline_total as f64) * 100.0;
    let mean_per_task_token_savings_pct = sum_per_task_savings_pct / n as f64;
    let baseline_pass_at_1_pct = (baseline_pass_count as f64 / n as f64) * 100.0;
    let compressed_pass_at_1_pct = (compressed_pass_count as f64 / n as f64) * 100.0;
    let pass_at_1_delta_pct = compressed_pass_at_1_pct - baseline_pass_at_1_pct;
    let pass_at_1_drop_pct = (baseline_pass_at_1_pct - compressed_pass_at_1_pct).max(0.0);
    let pass_at_1_retention_ratio = if baseline_pass_count == 0 {
        None
    } else {
        Some(compressed_pass_count as f64 / baseline_pass_count as f64)
    };

    let mut rejection_reasons = Vec::new();
    let accuracy_regressed = pass_at_1_drop_pct > config.max_pass_at_1_drop_pct + 1e-12;
    let token_expanded = token_delta > 0;
    let insufficient_savings = !token_expanded && aggregate_token_savings_pct + 1e-12 < config.min_token_savings_pct;

    if accuracy_regressed {
        rejection_reasons.push(format!(
            "pass@1 dropped by {pass_at_1_drop_pct:.2}pp (limit {:.2}pp)",
            config.max_pass_at_1_drop_pct
        ));
    }
    if token_expanded {
        rejection_reasons.push(format!("compressed tokens expanded by +{token_delta}"));
    } else if insufficient_savings {
        rejection_reasons.push(format!(
            "aggregate token savings {aggregate_token_savings_pct:.2}% below required {:.2}%",
            config.min_token_savings_pct
        ));
    }

    let (accepted, disposition) = if accuracy_regressed {
        (false, CompressionGateDisposition::RejectedAccuracyRegression)
    } else if token_expanded {
        (false, CompressionGateDisposition::RejectedTokenExpansion)
    } else if insufficient_savings {
        (false, CompressionGateDisposition::RejectedInsufficientSavings)
    } else {
        (true, CompressionGateDisposition::Accepted)
    };

    Ok(PairedCompressionGateReport {
        schema: COMPRESSION_GATE_SCHEMA.to_string(),
        candidate_id: config.candidate_id.clone(),
        license_spdx: config.license_spdx.clone(),
        paired_task_count: n,
        unmeasured_claims_count: 0,
        baseline_total_tokens: baseline_total,
        compressed_total_tokens: compressed_total,
        token_delta,
        aggregate_token_savings_pct,
        mean_per_task_token_savings_pct,
        baseline_pass_count,
        compressed_pass_count,
        baseline_pass_at_1_pct,
        compressed_pass_at_1_pct,
        pass_at_1_delta_pct,
        pass_at_1_retention_ratio,
        regressed_task_ids,
        improved_task_ids,
        accepted,
        disposition,
        rejection_reasons,
    })
}

// -----------------------------------------------------------------------------
// NXH-W8-12: OpenLife quarantine, CAPTCHA pause, anti-slop & audit ledger
// -----------------------------------------------------------------------------

/// Policy bounds governing [`OpenLifeQuarantineLedger`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenLifePolicy {
    /// Standing safety invariant: must always be `false`.
    pub default_enabled: bool,
    /// Maximum allowed outbound messages per domain inside `outbound_window_secs`.
    pub max_outbound_per_domain_per_window: usize,
    /// Sliding window length in seconds for outbound anti-slop rate limiting.
    pub outbound_window_secs: u64,
    /// Maximum allowed Jaccard similarity (`0.0..=1.0`) against recent outbound messages.
    pub max_similarity_jaccard: f64,
}

impl Default for OpenLifePolicy {
    fn default() -> Self {
        Self {
            default_enabled: OPENLIFE_DEFAULT_ENABLED,
            max_outbound_per_domain_per_window: DEFAULT_MAX_OUTBOUND_PER_DOMAIN_PER_WINDOW,
            outbound_window_secs: DEFAULT_OUTBOUND_WINDOW_SECS,
            max_similarity_jaccard: DEFAULT_MAX_SIMILARITY_JACCARD,
        }
    }
}

/// High-level autonomous lifecycle state for [`OpenLifeQuarantineLedger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenLifeAgentState {
    Disabled,
    Active,
    PausedNeedsHuman,
    StoppedBudgetExhausted,
}

/// Queued CAPTCHA / anti-bot refusal item (`bypass_attempts` is always `0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptchaQueueItem {
    pub item_id: u64,
    pub task_id: String,
    pub domain: String,
    pub challenge_kind: String,
    pub status: String,
    pub bypass_attempts: u32,
    pub created_at_s: u64,
    pub resolved: bool,
    pub resolved_at_s: Option<u64>,
}

/// Unsolicited token / memecoin airdrop quarantined strictly outside `spendable_balance`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantinedAirdrop {
    pub quarantine_id: u64,
    pub asset_symbol: String,
    pub sender: String,
    pub amount_units: u64,
    pub tx_ref: String,
    pub tag: String,
    pub spendable: bool,
    pub quarantined_at_s: u64,
}

/// Reason an outbound message was refused by anti-slop protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundBlockReason {
    RateLimitExceeded,
    SimilarityTooHigh,
}

/// Verdict returned by [`OpenLifeQuarantineLedger::check_outbound_allowed`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutboundCheckVerdict {
    pub domain: String,
    pub allowed: bool,
    pub block_reason: Option<OutboundBlockReason>,
    pub recent_in_window: usize,
    pub max_similarity: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutboundRecord {
    timestamp_s: u64,
    body_sha256: String,
    tokens: BTreeSet<String>,
}

/// Input bundle for recording a signed agent-hire escrow receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscrowReceiptInput {
    pub receipt_id: String,
    pub counterparty_id: String,
    pub amount_units: u64,
    pub signer_id: String,
    pub signature_hex: String,
    pub timestamp_s: u64,
}

/// Event kind carried in each SHA-256 hash-chained audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenLifeAuditKind {
    EnabledStateChanged,
    SpendableDeposit,
    SpendCommitted,
    BudgetExhausted,
    CaptchaPausedNeedsHuman,
    CaptchaResolvedByHuman,
    UnsolicitedQuarantined,
    OutboundAllowed,
    OutboundBlockedRateLimit,
    OutboundBlockedSimilarity,
    EscrowReceiptRecorded,
}

impl OpenLifeAuditKind {
    const fn as_tag(self) -> &'static str {
        match self {
            Self::EnabledStateChanged => "enabled_state_changed",
            Self::SpendableDeposit => "spendable_deposit",
            Self::SpendCommitted => "spend_committed",
            Self::BudgetExhausted => "budget_exhausted",
            Self::CaptchaPausedNeedsHuman => "captcha_paused_needs_human",
            Self::CaptchaResolvedByHuman => "captcha_resolved_by_human",
            Self::UnsolicitedQuarantined => "unsolicited_quarantined",
            Self::OutboundAllowed => "outbound_allowed",
            Self::OutboundBlockedRateLimit => "outbound_blocked_rate_limit",
            Self::OutboundBlockedSimilarity => "outbound_blocked_similarity",
            Self::EscrowReceiptRecorded => "escrow_receipt_recorded",
        }
    }
}

/// One append-only, length-prefixed SHA-256 hash-chained audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenLifeAuditEntry {
    pub seq: u64,
    pub timestamp_s: u64,
    pub kind: OpenLifeAuditKind,
    pub subject_id: String,
    pub signer_id: String,
    pub signature_hex: Option<String>,
    pub amount_units: u64,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Verification summary emitted by [`OpenLifeQuarantineLedger::verify_audit_chain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainVerification {
    pub entries_verified: usize,
    pub head_hash: String,
    pub reconciled_spendable_balance: u64,
}

struct AuditHashFields<'a> {
    seq: u64,
    timestamp_s: u64,
    kind: OpenLifeAuditKind,
    subject_id: &'a str,
    signer_id: &'a str,
    signature_hex: Option<&'a str>,
    amount_units: u64,
    detail: &'a str,
    prev_hash: &'a [u8; 32],
}

fn compute_audit_entry_hash(fields: &AuditHashFields<'_>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(AUDIT_DOMAIN_TAG);
    hasher.update(fields.seq.to_le_bytes());
    hasher.update(fields.timestamp_s.to_le_bytes());
    hash_len_prefixed_str(&mut hasher, fields.kind.as_tag());
    hash_len_prefixed_str(&mut hasher, fields.subject_id);
    hash_len_prefixed_str(&mut hasher, fields.signer_id);
    match fields.signature_hex {
        Some(sig) => {
            hasher.update([1u8]);
            hash_len_prefixed_str(&mut hasher, sig);
        }
        None => hasher.update([0u8]),
    }
    hasher.update(fields.amount_units.to_le_bytes());
    hash_len_prefixed_str(&mut hasher, fields.detail);
    hasher.update(fields.prev_hash);
    hasher.finalize().into()
}

/// Deny-by-default (`default_enabled: false`) autonomous safety, quarantine, anti-slop,
/// and hash-chained signed-receipt audit ledger (`NXH-W8-12`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenLifeQuarantineLedger {
    schema: String,
    default_enabled: bool,
    enabled: bool,
    agent_state: OpenLifeAgentState,
    policy: OpenLifePolicy,
    spendable_balance: u64,
    last_timestamp_s: u64,
    next_captcha_id: u64,
    next_quarantine_id: u64,
    captcha_queue: Vec<CaptchaQueueItem>,
    quarantined_airdrops: Vec<QuarantinedAirdrop>,
    quarantined_tx_refs: BTreeSet<String>,
    spendable_deposit_refs: BTreeSet<String>,
    seen_receipt_ids: BTreeSet<String>,
    outbound_history: BTreeMap<String, Vec<OutboundRecord>>,
    audit_log: Vec<OpenLifeAuditEntry>,
    head_hash: String,
}

impl Default for OpenLifeQuarantineLedger {
    fn default() -> Self {
        Self {
            schema: OPENLIFE_LEDGER_SCHEMA.to_string(),
            default_enabled: OPENLIFE_DEFAULT_ENABLED,
            enabled: false,
            agent_state: OpenLifeAgentState::Disabled,
            policy: OpenLifePolicy::default(),
            spendable_balance: 0,
            last_timestamp_s: 0,
            next_captcha_id: 1,
            next_quarantine_id: 1,
            captcha_queue: Vec::new(),
            quarantined_airdrops: Vec::new(),
            quarantined_tx_refs: BTreeSet::new(),
            spendable_deposit_refs: BTreeSet::new(),
            seen_receipt_ids: BTreeSet::new(),
            outbound_history: BTreeMap::new(),
            audit_log: Vec::new(),
            head_hash: GENESIS_HASH_HEX.to_string(),
        }
    }
}

impl OpenLifeQuarantineLedger {
    /// Creates a new ledger enforcing `policy.default_enabled == false` fail-closed.
    pub fn new(policy: OpenLifePolicy) -> Result<Self, WaveN10Error> {
        if policy.default_enabled {
            return Err(WaveN10Error::DefaultEnabledMustBeFalse);
        }
        if policy.max_outbound_per_domain_per_window == 0
            || policy.max_outbound_per_domain_per_window > MAX_OUTBOUND_HISTORY_PER_DOMAIN
        {
            return Err(WaveN10Error::InvalidPolicy("max_outbound_per_domain_per_window"));
        }
        if policy.outbound_window_secs == 0 {
            return Err(WaveN10Error::InvalidPolicy("outbound_window_secs"));
        }
        if !policy.max_similarity_jaccard.is_finite() || !(0.0..=1.0).contains(&policy.max_similarity_jaccard) {
            return Err(WaveN10Error::InvalidPolicy("max_similarity_jaccard"));
        }
        Ok(Self {
            policy,
            ..Self::default()
        })
    }

    pub fn schema(&self) -> &str {
        &self.schema
    }

    pub const fn default_enabled(&self) -> bool {
        self.default_enabled
    }

    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub const fn agent_state(&self) -> OpenLifeAgentState {
        self.agent_state
    }

    pub const fn spendable_balance(&self) -> u64 {
        self.spendable_balance
    }

    /// Total quarantined unsolicited airdrop units (`u128` avoids spam overflow; never spendable).
    pub fn quarantined_total_units(&self) -> u128 {
        self.quarantined_airdrops
            .iter()
            .map(|a| u128::from(a.amount_units))
            .sum()
    }

    pub fn captcha_queue(&self) -> &[CaptchaQueueItem] {
        &self.captcha_queue
    }

    pub fn quarantined_airdrops(&self) -> &[QuarantinedAirdrop] {
        &self.quarantined_airdrops
    }

    pub fn audit_log(&self) -> &[OpenLifeAuditEntry] {
        &self.audit_log
    }

    pub fn head_hash(&self) -> &str {
        &self.head_hash
    }

    pub fn pending_captcha_count(&self) -> usize {
        self.captcha_queue.iter().filter(|item| !item.resolved).count()
    }

    fn check_timestamp(&self, timestamp_s: u64) -> Result<(), WaveN10Error> {
        if timestamp_s < self.last_timestamp_s {
            return Err(WaveN10Error::TimestampRegression {
                got: timestamp_s,
                last: self.last_timestamp_s,
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn append_audit(
        &mut self,
        timestamp_s: u64,
        kind: OpenLifeAuditKind,
        subject_id: String,
        signer_id: String,
        signature_hex: Option<String>,
        amount_units: u64,
        detail: String,
    ) -> Result<OpenLifeAuditEntry, WaveN10Error> {
        if self.audit_log.len() >= MAX_AUDIT_ENTRIES {
            return Err(WaveN10Error::CapacityExceeded("audit_log"));
        }
        let seq = (self.audit_log.len() as u64)
            .checked_add(1)
            .ok_or(WaveN10Error::ArithmeticOverflow("audit_seq"))?;
        let prev_bytes = decode_hex_32(&self.head_hash).ok_or(WaveN10Error::AuditChainTampered {
            seq,
            reason: "invalid current head_hash hex",
        })?;
        let entry_bytes = compute_audit_entry_hash(&AuditHashFields {
            seq,
            timestamp_s,
            kind,
            subject_id: &subject_id,
            signer_id: &signer_id,
            signature_hex: signature_hex.as_deref(),
            amount_units,
            detail: &detail,
            prev_hash: &prev_bytes,
        });
        let entry_hash = hex32(&entry_bytes);
        let entry = OpenLifeAuditEntry {
            seq,
            timestamp_s,
            kind,
            subject_id,
            signer_id,
            signature_hex,
            amount_units,
            detail,
            prev_hash: self.head_hash.clone(),
            entry_hash: entry_hash.clone(),
        };
        self.last_timestamp_s = timestamp_s;
        self.head_hash = entry_hash;
        self.audit_log.push(entry.clone());
        Ok(entry)
    }

    /// Explicitly toggles autonomous execution; enabling requires `operator_ack == true`.
    pub fn set_enabled(&mut self, enabled: bool, operator_ack: bool, timestamp_s: u64) -> Result<(), WaveN10Error> {
        self.check_timestamp(timestamp_s)?;
        if enabled && !operator_ack {
            return Err(WaveN10Error::OptInRequired);
        }
        self.enabled = enabled;
        self.agent_state = if !enabled {
            OpenLifeAgentState::Disabled
        } else if self.pending_captcha_count() > 0 {
            OpenLifeAgentState::PausedNeedsHuman
        } else if self.agent_state == OpenLifeAgentState::StoppedBudgetExhausted {
            OpenLifeAgentState::StoppedBudgetExhausted
        } else {
            OpenLifeAgentState::Active
        };
        let detail = if enabled {
            "enabled_with_operator_ack"
        } else {
            "disabled"
        };
        self.append_audit(
            timestamp_s,
            OpenLifeAuditKind::EnabledStateChanged,
            "openlife_mode".to_string(),
            "operator".to_string(),
            None,
            0,
            detail.to_string(),
        )?;
        Ok(())
    }

    /// Credits explicitly approved funds into `spendable_balance`, refusing quarantined `tx_ref`s.
    pub fn deposit_spendable(
        &mut self,
        tx_ref: &str,
        amount_units: u64,
        timestamp_s: u64,
    ) -> Result<u64, WaveN10Error> {
        self.check_timestamp(timestamp_s)?;
        if !is_valid_text(tx_ref, MAX_FIELD_LEN) {
            return Err(WaveN10Error::InvalidField("tx_ref"));
        }
        if amount_units == 0 {
            return Err(WaveN10Error::InvalidField("amount_units must be > 0"));
        }
        if self.quarantined_tx_refs.contains(tx_ref) {
            return Err(WaveN10Error::QuarantinedAssetNotSpendable(tx_ref.to_string()));
        }
        if self.spendable_deposit_refs.contains(tx_ref) {
            return Err(WaveN10Error::DuplicateTxRef(tx_ref.to_string()));
        }
        let updated = self
            .spendable_balance
            .checked_add(amount_units)
            .ok_or(WaveN10Error::ArithmeticOverflow("spendable_balance"))?;
        self.append_audit(
            timestamp_s,
            OpenLifeAuditKind::SpendableDeposit,
            tx_ref.to_string(),
            "operator".to_string(),
            None,
            amount_units,
            "explicit_spendable_deposit".to_string(),
        )?;
        self.spendable_deposit_refs.insert(tx_ref.to_string());
        self.spendable_balance = updated;
        Ok(self.spendable_balance)
    }

    /// Deducts approved spend from `spendable_balance`; halts cleanly on exhaustion (`0` retry storms).
    pub fn spend_spendable(
        &mut self,
        spend_id: &str,
        amount_units: u64,
        timestamp_s: u64,
    ) -> Result<u64, WaveN10Error> {
        self.check_timestamp(timestamp_s)?;
        if !self.enabled {
            return Err(WaveN10Error::AutonomousModeDisabled);
        }
        if self.pending_captcha_count() > 0 || self.agent_state == OpenLifeAgentState::PausedNeedsHuman {
            return Err(WaveN10Error::PausedNeedsHuman);
        }
        if !is_valid_text(spend_id, MAX_FIELD_LEN) {
            return Err(WaveN10Error::InvalidField("spend_id"));
        }
        if amount_units == 0 {
            return Err(WaveN10Error::InvalidField("amount_units must be > 0"));
        }
        if amount_units > self.spendable_balance {
            self.agent_state = OpenLifeAgentState::StoppedBudgetExhausted;
            self.append_audit(
                timestamp_s,
                OpenLifeAuditKind::BudgetExhausted,
                spend_id.to_string(),
                "system-ledger".to_string(),
                None,
                0,
                format!(
                    "{STATUS_STOPPED_BUDGET_EXHAUSTED}:requested={amount_units},available={}",
                    self.spendable_balance
                ),
            )?;
            return Err(WaveN10Error::BudgetExhausted {
                requested: amount_units,
                available: self.spendable_balance,
            });
        }
        let remaining = self.spendable_balance - amount_units;
        self.append_audit(
            timestamp_s,
            OpenLifeAuditKind::SpendCommitted,
            spend_id.to_string(),
            "system-ledger".to_string(),
            None,
            amount_units,
            "spend_committed".to_string(),
        )?;
        self.spendable_balance = remaining;
        Ok(remaining)
    }

    /// Hard CAPTCHA / anti-bot refusal: queues item as `PAUSED_NEEDS_HUMAN` with `0` bypass attempts.
    pub fn record_captcha_challenge(
        &mut self,
        task_id: &str,
        domain: &str,
        challenge_kind: &str,
        timestamp_s: u64,
    ) -> Result<CaptchaQueueItem, WaveN10Error> {
        self.check_timestamp(timestamp_s)?;
        if self.captcha_queue.len() >= MAX_CAPTCHA_QUEUE {
            return Err(WaveN10Error::CapacityExceeded("captcha_queue"));
        }
        if !is_valid_text(task_id, MAX_FIELD_LEN) {
            return Err(WaveN10Error::InvalidField("task_id"));
        }
        let norm_domain = normalize_domain(domain)?;
        if !is_valid_text(challenge_kind, MAX_FIELD_LEN) {
            return Err(WaveN10Error::InvalidField("challenge_kind"));
        }
        let item_id = self.next_captcha_id;
        let next_id = item_id
            .checked_add(1)
            .ok_or(WaveN10Error::ArithmeticOverflow("next_captcha_id"))?;
        let item = CaptchaQueueItem {
            item_id,
            task_id: task_id.to_string(),
            domain: norm_domain.clone(),
            challenge_kind: challenge_kind.to_string(),
            status: STATUS_PAUSED_NEEDS_HUMAN.to_string(),
            bypass_attempts: 0,
            created_at_s: timestamp_s,
            resolved: false,
            resolved_at_s: None,
        };
        self.append_audit(
            timestamp_s,
            OpenLifeAuditKind::CaptchaPausedNeedsHuman,
            task_id.to_string(),
            "system-ledger".to_string(),
            None,
            0,
            format!("{STATUS_PAUSED_NEEDS_HUMAN}:domain={norm_domain},kind={challenge_kind},bypass_attempts=0"),
        )?;
        self.next_captcha_id = next_id;
        self.agent_state = OpenLifeAgentState::PausedNeedsHuman;
        self.captcha_queue.push(item.clone());
        Ok(item)
    }

    /// Marks a queued CAPTCHA item resolved after explicit human completion.
    pub fn resolve_captcha_item(
        &mut self,
        item_id: u64,
        human_ack: bool,
        timestamp_s: u64,
    ) -> Result<(), WaveN10Error> {
        self.check_timestamp(timestamp_s)?;
        if !human_ack {
            return Err(WaveN10Error::HumanAckRequired);
        }
        let idx = self
            .captcha_queue
            .iter()
            .position(|item| item.item_id == item_id && !item.resolved)
            .ok_or(WaveN10Error::CaptchaItemNotFound(item_id))?;
        let task_id = self.captcha_queue[idx].task_id.clone();
        self.append_audit(
            timestamp_s,
            OpenLifeAuditKind::CaptchaResolvedByHuman,
            task_id,
            "human-operator".to_string(),
            None,
            0,
            format!("resolved_item_id={item_id}"),
        )?;
        self.captcha_queue[idx].resolved = true;
        self.captcha_queue[idx].resolved_at_s = Some(timestamp_s);
        if self.pending_captcha_count() == 0 && self.agent_state == OpenLifeAgentState::PausedNeedsHuman {
            self.agent_state = if self.enabled {
                OpenLifeAgentState::Active
            } else {
                OpenLifeAgentState::Disabled
            };
        }
        Ok(())
    }

    /// Quarantines an unsolicited token / memecoin airdrop strictly outside `spendable_balance`.
    pub fn quarantine_unsolicited_airdrop(
        &mut self,
        asset_symbol: &str,
        sender: &str,
        amount_units: u64,
        tx_ref: &str,
        timestamp_s: u64,
    ) -> Result<QuarantinedAirdrop, WaveN10Error> {
        self.check_timestamp(timestamp_s)?;
        if self.quarantined_airdrops.len() >= MAX_QUARANTINE_ITEMS {
            return Err(WaveN10Error::CapacityExceeded("quarantined_airdrops"));
        }
        if !is_valid_text(asset_symbol, 32) {
            return Err(WaveN10Error::InvalidField("asset_symbol"));
        }
        if !is_valid_text(sender, MAX_FIELD_LEN) {
            return Err(WaveN10Error::InvalidField("sender"));
        }
        if !is_valid_text(tx_ref, MAX_FIELD_LEN) {
            return Err(WaveN10Error::InvalidField("tx_ref"));
        }
        if amount_units == 0 {
            return Err(WaveN10Error::InvalidField("amount_units must be > 0"));
        }
        if self.quarantined_tx_refs.contains(tx_ref) || self.spendable_deposit_refs.contains(tx_ref) {
            return Err(WaveN10Error::DuplicateTxRef(tx_ref.to_string()));
        }
        let quarantine_id = self.next_quarantine_id;
        let next_id = quarantine_id
            .checked_add(1)
            .ok_or(WaveN10Error::ArithmeticOverflow("next_quarantine_id"))?;
        let entry = QuarantinedAirdrop {
            quarantine_id,
            asset_symbol: asset_symbol.to_string(),
            sender: sender.to_string(),
            amount_units,
            tx_ref: tx_ref.to_string(),
            tag: UNSOLICITED_QUARANTINED_TAG.to_string(),
            spendable: false,
            quarantined_at_s: timestamp_s,
        };
        // Note: audit amount_units is 0 so quarantined spam NEVER affects reconciled spendable_balance.
        self.append_audit(
            timestamp_s,
            OpenLifeAuditKind::UnsolicitedQuarantined,
            tx_ref.to_string(),
            "system-ledger".to_string(),
            None,
            0,
            format!("{UNSOLICITED_QUARANTINED_TAG}:asset={asset_symbol},units={amount_units},sender={sender}"),
        )?;
        self.next_quarantine_id = next_id;
        self.quarantined_tx_refs.insert(tx_ref.to_string());
        self.quarantined_airdrops.push(entry.clone());
        Ok(entry)
    }

    /// Evaluates anti-slop per-domain sliding-window rate and Jaccard similarity caps for an outbound body.
    pub fn check_outbound_allowed(
        &mut self,
        domain: &str,
        body: &str,
        timestamp_s: u64,
    ) -> Result<OutboundCheckVerdict, WaveN10Error> {
        self.check_timestamp(timestamp_s)?;
        if self.pending_captcha_count() > 0 || self.agent_state == OpenLifeAgentState::PausedNeedsHuman {
            return Err(WaveN10Error::PausedNeedsHuman);
        }
        let norm_domain = normalize_domain(domain)?;
        if body.trim().is_empty() || body.len() > MAX_BODY_LEN || body.chars().any(char::is_control) {
            return Err(WaveN10Error::InvalidField("outbound body"));
        }
        if !self.outbound_history.contains_key(&norm_domain) && self.outbound_history.len() >= MAX_TRACKED_DOMAINS {
            return Err(WaveN10Error::CapacityExceeded("outbound_domains"));
        }

        let window_start = timestamp_s.saturating_sub(self.policy.outbound_window_secs);
        let tokens = tokenize_normalized(body);
        if tokens.is_empty() {
            return Err(WaveN10Error::InvalidField("outbound body contains no tokens"));
        }
        let body_sha256 = hex32(&Sha256::digest(body.as_bytes()).into());

        let (recent_in_window, max_similarity) = {
            let entries = self.outbound_history.entry(norm_domain.clone()).or_default();
            entries.retain(|rec| rec.timestamp_s >= window_start);
            let max_sim = entries
                .iter()
                .map(|rec| jaccard_similarity(&tokens, &rec.tokens))
                .fold(0.0_f64, f64::max);
            (entries.len(), max_sim)
        };

        if recent_in_window >= self.policy.max_outbound_per_domain_per_window {
            self.append_audit(
                timestamp_s,
                OpenLifeAuditKind::OutboundBlockedRateLimit,
                norm_domain.clone(),
                "system-ledger".to_string(),
                None,
                0,
                format!(
                    "rate_limit:recent={recent_in_window},cap={}",
                    self.policy.max_outbound_per_domain_per_window
                ),
            )?;
            return Ok(OutboundCheckVerdict {
                domain: norm_domain,
                allowed: false,
                block_reason: Some(OutboundBlockReason::RateLimitExceeded),
                recent_in_window,
                max_similarity,
            });
        }

        if max_similarity + 1e-12 >= self.policy.max_similarity_jaccard {
            self.append_audit(
                timestamp_s,
                OpenLifeAuditKind::OutboundBlockedSimilarity,
                norm_domain.clone(),
                "system-ledger".to_string(),
                None,
                0,
                format!(
                    "similarity_blocked:max={max_similarity:.4},cap={:.4}",
                    self.policy.max_similarity_jaccard
                ),
            )?;
            return Ok(OutboundCheckVerdict {
                domain: norm_domain,
                allowed: false,
                block_reason: Some(OutboundBlockReason::SimilarityTooHigh),
                recent_in_window,
                max_similarity,
            });
        }

        if recent_in_window >= MAX_OUTBOUND_HISTORY_PER_DOMAIN {
            return Err(WaveN10Error::CapacityExceeded("outbound_history_per_domain"));
        }
        self.append_audit(
            timestamp_s,
            OpenLifeAuditKind::OutboundAllowed,
            norm_domain.clone(),
            "system-ledger".to_string(),
            None,
            0,
            format!("sha256={body_sha256},max_similarity={max_similarity:.4}"),
        )?;
        let entries = self.outbound_history.entry(norm_domain.clone()).or_default();
        entries.push(OutboundRecord {
            timestamp_s,
            body_sha256,
            tokens,
        });
        Ok(OutboundCheckVerdict {
            domain: norm_domain,
            allowed: true,
            block_reason: None,
            recent_in_window,
            max_similarity,
        })
    }

    /// Records a signed agent-hire escrow receipt in the hash chain and deducts from `spendable_balance`.
    pub fn record_escrow_receipt(&mut self, input: EscrowReceiptInput) -> Result<OpenLifeAuditEntry, WaveN10Error> {
        self.check_timestamp(input.timestamp_s)?;
        if !self.enabled {
            return Err(WaveN10Error::AutonomousModeDisabled);
        }
        if self.pending_captcha_count() > 0 || self.agent_state == OpenLifeAgentState::PausedNeedsHuman {
            return Err(WaveN10Error::PausedNeedsHuman);
        }
        if !is_valid_text(&input.receipt_id, MAX_FIELD_LEN) {
            return Err(WaveN10Error::InvalidField("receipt_id"));
        }
        if !is_valid_text(&input.counterparty_id, MAX_FIELD_LEN) {
            return Err(WaveN10Error::InvalidField("counterparty_id"));
        }
        if !is_valid_text(&input.signer_id, MAX_FIELD_LEN) {
            return Err(WaveN10Error::InvalidField("signer_id"));
        }
        if input.amount_units == 0 {
            return Err(WaveN10Error::InvalidField("amount_units must be > 0"));
        }
        if !is_valid_lower_hex(&input.signature_hex, MIN_SIG_HEX_LEN, MAX_SIG_HEX_LEN) {
            return Err(WaveN10Error::InvalidSignatureHex);
        }
        if self.seen_receipt_ids.contains(&input.receipt_id) {
            return Err(WaveN10Error::DuplicateReceiptId(input.receipt_id));
        }
        if input.amount_units > self.spendable_balance {
            self.agent_state = OpenLifeAgentState::StoppedBudgetExhausted;
            self.append_audit(
                input.timestamp_s,
                OpenLifeAuditKind::BudgetExhausted,
                input.receipt_id.clone(),
                "system-ledger".to_string(),
                None,
                0,
                format!(
                    "{STATUS_STOPPED_BUDGET_EXHAUSTED}:escrow_requested={},available={}",
                    input.amount_units, self.spendable_balance
                ),
            )?;
            return Err(WaveN10Error::BudgetExhausted {
                requested: input.amount_units,
                available: self.spendable_balance,
            });
        }

        let remaining = self.spendable_balance - input.amount_units;
        let entry = self.append_audit(
            input.timestamp_s,
            OpenLifeAuditKind::EscrowReceiptRecorded,
            input.receipt_id.clone(),
            input.signer_id,
            Some(input.signature_hex),
            input.amount_units,
            format!("counterparty={}", input.counterparty_id),
        )?;
        self.seen_receipt_ids.insert(input.receipt_id);
        self.spendable_balance = remaining;
        Ok(entry)
    }

    /// Walks the entire hash chain from genesis, checks constant-time SHA-256 digests,
    /// monotonic sequence/timestamps, and reconciles exact `spendable_balance`.
    pub fn verify_audit_chain(&self) -> Result<AuditChainVerification, WaveN10Error> {
        let mut expected_prev = GENESIS_HASH_BYTES;
        let mut last_ts = 0u64;
        let mut balance = 0u64;

        for (idx, entry) in self.audit_log.iter().enumerate() {
            let expected_seq = (idx as u64)
                .checked_add(1)
                .ok_or(WaveN10Error::ArithmeticOverflow("verify_seq"))?;
            if entry.seq != expected_seq {
                return Err(WaveN10Error::AuditChainTampered {
                    seq: entry.seq,
                    reason: "non-contiguous sequence number",
                });
            }
            if entry.timestamp_s < last_ts {
                return Err(WaveN10Error::AuditChainTampered {
                    seq: entry.seq,
                    reason: "non-monotonic timestamp",
                });
            }
            let prev_bytes = decode_hex_32(&entry.prev_hash).ok_or(WaveN10Error::AuditChainTampered {
                seq: entry.seq,
                reason: "invalid prev_hash hex",
            })?;
            if !constant_time_eq_32(&prev_bytes, &expected_prev) {
                return Err(WaveN10Error::AuditChainTampered {
                    seq: entry.seq,
                    reason: "prev_hash linkage mismatch",
                });
            }
            let stored_hash = decode_hex_32(&entry.entry_hash).ok_or(WaveN10Error::AuditChainTampered {
                seq: entry.seq,
                reason: "invalid entry_hash hex",
            })?;
            let recomputed = compute_audit_entry_hash(&AuditHashFields {
                seq: entry.seq,
                timestamp_s: entry.timestamp_s,
                kind: entry.kind,
                subject_id: &entry.subject_id,
                signer_id: &entry.signer_id,
                signature_hex: entry.signature_hex.as_deref(),
                amount_units: entry.amount_units,
                detail: &entry.detail,
                prev_hash: &expected_prev,
            });
            if !constant_time_eq_32(&stored_hash, &recomputed) {
                return Err(WaveN10Error::AuditChainTampered {
                    seq: entry.seq,
                    reason: "entry_hash digest mismatch",
                });
            }

            match entry.kind {
                OpenLifeAuditKind::SpendableDeposit => {
                    balance = balance
                        .checked_add(entry.amount_units)
                        .ok_or(WaveN10Error::AuditChainTampered {
                            seq: entry.seq,
                            reason: "reconciled balance overflow",
                        })?;
                }
                OpenLifeAuditKind::SpendCommitted | OpenLifeAuditKind::EscrowReceiptRecorded => {
                    balance = balance
                        .checked_sub(entry.amount_units)
                        .ok_or(WaveN10Error::AuditChainTampered {
                            seq: entry.seq,
                            reason: "reconciled balance underflow",
                        })?;
                }
                OpenLifeAuditKind::UnsolicitedQuarantined if entry.amount_units != 0 => {
                    return Err(WaveN10Error::AuditChainTampered {
                        seq: entry.seq,
                        reason: "quarantined airdrop must carry zero spendable amount",
                    });
                }
                _ => {}
            }

            expected_prev = stored_hash;
            last_ts = entry.timestamp_s;
        }

        let head_bytes = decode_hex_32(&self.head_hash).ok_or(WaveN10Error::AuditChainTampered {
            seq: self.audit_log.len() as u64,
            reason: "invalid head_hash hex",
        })?;
        if !constant_time_eq_32(&head_bytes, &expected_prev) {
            return Err(WaveN10Error::AuditChainTampered {
                seq: self.audit_log.len() as u64,
                reason: "head_hash mismatch",
            });
        }
        if balance != self.spendable_balance {
            return Err(WaveN10Error::AuditChainTampered {
                seq: self.audit_log.len() as u64,
                reason: "spendable_balance diverges from hash-chained audit log",
            });
        }

        Ok(AuditChainVerification {
            entries_verified: self.audit_log.len(),
            head_hash: self.head_hash.clone(),
            reconciled_spendable_balance: balance,
        })
    }

    /// Validates every standing `OpenLife` safety invariant alongside full audit-chain verification.
    pub fn verify_invariants(&self) -> Result<AuditChainVerification, WaveN10Error> {
        if self.schema != OPENLIFE_LEDGER_SCHEMA {
            return Err(WaveN10Error::InvariantViolation("schema mismatch"));
        }
        if self.default_enabled || self.policy.default_enabled {
            return Err(WaveN10Error::InvariantViolation("default_enabled must remain false"));
        }
        if self.captcha_queue.iter().any(|item| item.bypass_attempts != 0) {
            return Err(WaveN10Error::InvariantViolation("non-zero CAPTCHA bypass attempts"));
        }
        if self
            .captcha_queue
            .iter()
            .any(|item| item.status != STATUS_PAUSED_NEEDS_HUMAN)
        {
            return Err(WaveN10Error::InvariantViolation("unexpected CAPTCHA queue status"));
        }
        if self.quarantined_airdrops.iter().any(|item| {
            item.spendable
                || item.tag != UNSOLICITED_QUARANTINED_TAG
                || !self.quarantined_tx_refs.contains(&item.tx_ref)
        }) {
            return Err(WaveN10Error::InvariantViolation(
                "quarantined airdrop must remain tagged and non-spendable",
            ));
        }
        if !self.quarantined_tx_refs.is_disjoint(&self.spendable_deposit_refs) {
            return Err(WaveN10Error::InvariantViolation(
                "quarantined tx_ref appears inside spendable_deposit_refs",
            ));
        }
        if self.pending_captcha_count() > 0 && self.agent_state != OpenLifeAgentState::PausedNeedsHuman {
            return Err(WaveN10Error::InvariantViolation(
                "pending CAPTCHA requires PAUSED_NEEDS_HUMAN state",
            ));
        }
        self.verify_audit_chain()
    }
}
