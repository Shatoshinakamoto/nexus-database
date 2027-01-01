// =============================================================================
// File: crates/nxdb/src/sneakernet_and_bench_index.rs
// Purpose:
//   - NXH-ENT-04: Monotonic `.nxskill` / `.nxbundle` revocation tombstone store
//     refusing offline resurrection (by artifact id or SHA-256 digest) and
//     zeroing/wiping cached state on revocation and on reboot mount.
//   - NXH-OSS-08: Cold/warm benchmark archive row & paired 95% CI comparator
//     (`p50`/`p95`/`p99`, peak RSS, 4-bucket KV sum via `four_bucket_ram_guard`,
//     `points/GiB`, and formula-injection-safe `INDEX.csv` export).
// Security controls:
//   - Constant-time SHA-256 compare (CWE-208).
//   - Checked integer sums via `KvFourBuckets` (CWE-190).
//   - Bounded tombstones, cache entries, snapshot size, and sample count (CWE-400).
//   - CSV formula-injection refusal (CWE-1236).
//   - Zero network calls; pure deterministic serialization.
// Dependencies: serde, serde_json, sha2, crate::four_bucket_ram_guard.
// =============================================================================

use crate::four_bucket_ram_guard::{GuardError, KvFourBuckets};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Schema id for serialized NXDB sneakernet revocation tombstone snapshots.
pub const REVOCATION_STORE_SCHEMA: &str = "nxdb.sneakernet.revocation_store.v1";
/// Schema id for standardized cold/warm benchmark archive rows.
pub const BENCH_ARCHIVE_SCHEMA: &str = "nxdb.benchmark_archive_row.v1";
/// Maximum tombstones stored in one revocation store (`CWE-400`).
pub const MAX_TOMBSTONES: usize = 16_384;
/// Maximum cached `.nxskill`/`.nxbundle` artifacts tracked (`CWE-400`).
pub const MAX_CACHED_ARTIFACTS: usize = 4_096;
/// Maximum serialized snapshot size (`CWE-400`).
pub const MAX_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum artifact id length.
pub const MAX_ARTIFACT_ID_LEN: usize = 128;
/// Maximum paired latency samples accepted for 95% CI comparison (`CWE-400`).
pub const MAX_PAIRED_SAMPLES: usize = 10_000;
/// Bytes per binary gibibyte (`2^30`).
pub const BYTES_PER_GIB: f64 = 1_073_741_824.0;
const POINTS_PER_GIB_TOL: f64 = 1e-3;

fn is_valid_id(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !s.contains("..")
}

fn is_lower_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if !is_lower_hex_len(s, 64) {
        return None;
    }
    let mut out = [0u8; 32];
    let raw = s.as_bytes();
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

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Sneakernet package kind governed by the monotonic tombstone store (`NXH-ENT-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    NxSkill,
    NxBundle,
}

impl ArtifactKind {
    #[must_use]
    pub fn extension(self) -> &'static str {
        match self {
            Self::NxSkill => ".nxskill",
            Self::NxBundle => ".nxbundle",
        }
    }
}

/// One monotonic revocation tombstone for `.nxskill` or `.nxbundle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationTombstone {
    pub kind: ArtifactKind,
    pub artifact_id: String,
    pub sha256: String,
    pub revoked_epoch: u64,
    pub reason: String,
}

/// Cached sneakernet artifact record; revoked items are zeroed and marked `wiped = true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedArtifact {
    pub kind: ArtifactKind,
    pub artifact_id: String,
    pub sha256: String,
    pub bytes_resident: u64,
    pub payload: Option<Vec<u8>>,
    pub wiped: bool,
    pub wiped_epoch: Option<u64>,
}

/// Deterministic error codes for revocation tombstone operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TombstoneError {
    InvalidArtifactId,
    ExtensionMismatch,
    InvalidSha256,
    InvalidReason,
    EpochRegression,
    TombstoneRemovalForbidden,
    ArtifactRevoked,
    DigestMismatch,
    CapacityExceeded,
    SnapshotTooLarge,
    InvalidSnapshotJson,
    SchemaMismatch,
}

/// Monotonic `.nxskill` / `.nxbundle` revocation tombstone store (`NXH-ENT-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationTombstoneStore {
    pub schema: String,
    pub monotonic_epoch: u64,
    pub tombstones: BTreeMap<String, RevocationTombstone>,
    pub cache: BTreeMap<String, CachedArtifact>,
    pub wiped_total: u64,
}

impl Default for RevocationTombstoneStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationTombstoneStore {
    /// Creates an empty revocation store at epoch `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            schema: REVOCATION_STORE_SCHEMA.to_string(),
            monotonic_epoch: 0,
            tombstones: BTreeMap::new(),
            cache: BTreeMap::new(),
            wiped_total: 0,
        }
    }

    fn key(kind: ArtifactKind, artifact_id: &str) -> String {
        format!("{}:{artifact_id}", kind.extension())
    }

    fn validate_id_and_kind(kind: ArtifactKind, artifact_id: &str) -> Result<(), TombstoneError> {
        if !is_valid_id(artifact_id, MAX_ARTIFACT_ID_LEN) {
            return Err(TombstoneError::InvalidArtifactId);
        }
        if !artifact_id.ends_with(kind.extension()) {
            return Err(TombstoneError::ExtensionMismatch);
        }
        Ok(())
    }

    fn validate_tombstone(ts: &RevocationTombstone) -> Result<(), TombstoneError> {
        Self::validate_id_and_kind(ts.kind, &ts.artifact_id)?;
        if !is_lower_hex_len(&ts.sha256, 64) {
            return Err(TombstoneError::InvalidSha256);
        }
        if ts.reason.trim().is_empty() || ts.reason.len() > 256 || ts.reason.chars().any(char::is_control) {
            return Err(TombstoneError::InvalidReason);
        }
        Ok(())
    }

    fn is_digest_revoked(&self, digest: &[u8; 32]) -> bool {
        let mut hit = false;
        for ts in self.tombstones.values() {
            if let Some(d) = decode_hex_32(&ts.sha256) {
                hit |= constant_time_eq_32(digest, &d);
            }
        }
        hit
    }

    fn wipe_revoked_cache(&mut self, epoch: u64) -> usize {
        let revoked_keys: Vec<String> = self.tombstones.keys().cloned().collect();
        let revoked_digests: Vec<[u8; 32]> = self
            .tombstones
            .values()
            .filter_map(|t| decode_hex_32(&t.sha256))
            .collect();
        let mut wiped_now = 0usize;

        for (key, item) in &mut self.cache {
            let key_hit = revoked_keys.iter().any(|k| k == key);
            let digest_hit = decode_hex_32(&item.sha256)
                .map(|d| revoked_digests.iter().any(|r| constant_time_eq_32(&d, r)))
                .unwrap_or(true);
            if (key_hit || digest_hit) && (!item.wiped || item.payload.is_some() || item.bytes_resident > 0) {
                if let Some(buf) = item.payload.as_mut() {
                    buf.fill(0);
                }
                item.payload = None;
                item.bytes_resident = 0;
                item.wiped = true;
                item.wiped_epoch = Some(epoch);
                wiped_now += 1;
                self.wiped_total = self.wiped_total.saturating_add(1);
            }
        }
        wiped_now
    }

    /// Applies a monotonic revocation update, refusing epoch rollback and tombstone removal.
    /// Returns the number of cached artifacts wiped in this step.
    pub fn apply_revocations(
        &mut self,
        new_epoch: u64,
        entries: &[RevocationTombstone],
        require_superset: bool,
    ) -> Result<usize, TombstoneError> {
        if new_epoch < self.monotonic_epoch {
            return Err(TombstoneError::EpochRegression);
        }
        for ts in entries {
            Self::validate_tombstone(ts)?;
            if ts.revoked_epoch > new_epoch {
                return Err(TombstoneError::EpochRegression);
            }
        }
        if require_superset {
            for existing_key in self.tombstones.keys() {
                if !entries
                    .iter()
                    .any(|e| &Self::key(e.kind, &e.artifact_id) == existing_key)
                {
                    return Err(TombstoneError::TombstoneRemovalForbidden);
                }
            }
        }
        let added = entries
            .iter()
            .filter(|e| !self.tombstones.contains_key(&Self::key(e.kind, &e.artifact_id)))
            .count();
        if self.tombstones.len().saturating_add(added) > MAX_TOMBSTONES {
            return Err(TombstoneError::CapacityExceeded);
        }
        for ts in entries {
            let k = Self::key(ts.kind, &ts.artifact_id);
            self.tombstones.entry(k).or_insert_with(|| ts.clone());
        }
        self.monotonic_epoch = new_epoch;
        Ok(self.wipe_revoked_cache(new_epoch))
    }

    /// Mounts a `.nxskill` or `.nxbundle` artifact into the local cache if digest-valid and unrevoked.
    pub fn mount_artifact(
        &mut self,
        kind: ArtifactKind,
        artifact_id: &str,
        expected_sha256: &str,
        payload: Vec<u8>,
    ) -> Result<String, TombstoneError> {
        Self::validate_id_and_kind(kind, artifact_id)?;
        let expected_bytes = decode_hex_32(expected_sha256).ok_or(TombstoneError::InvalidSha256)?;
        let actual_hex = sha256_hex(&payload);
        let actual_bytes = decode_hex_32(&actual_hex).ok_or(TombstoneError::InvalidSha256)?;
        if !constant_time_eq_32(&actual_bytes, &expected_bytes) {
            return Err(TombstoneError::DigestMismatch);
        }
        let key = Self::key(kind, artifact_id);
        if self.tombstones.contains_key(&key) || self.is_digest_revoked(&actual_bytes) {
            self.wipe_revoked_cache(self.monotonic_epoch);
            return Err(TombstoneError::ArtifactRevoked);
        }
        if !self.cache.contains_key(&key) && self.cache.len() >= MAX_CACHED_ARTIFACTS {
            return Err(TombstoneError::CapacityExceeded);
        }
        let size = payload.len() as u64;
        self.cache.insert(
            key,
            CachedArtifact {
                kind,
                artifact_id: artifact_id.to_string(),
                sha256: actual_hex.clone(),
                bytes_resident: size,
                payload: Some(payload),
                wiped: false,
                wiped_epoch: None,
            },
        );
        // Receipt digest binding artifact kind, id, epoch, and SHA-256.
        let receipt_input = format!(
            "mount|{}|{artifact_id}|{}|{actual_hex}",
            kind.extension(),
            self.monotonic_epoch
        );
        Ok(sha256_hex(receipt_input.as_bytes()))
    }

    /// Returns whether the cached artifact is wiped (`payload == None`, `bytes_resident == 0`).
    #[must_use]
    pub fn is_wiped(&self, kind: ArtifactKind, artifact_id: &str) -> Option<bool> {
        self.cache
            .get(&Self::key(kind, artifact_id))
            .map(|c| c.wiped && c.payload.is_none() && c.bytes_resident == 0)
    }

    /// Returns true if an artifact id or SHA-256 digest is revoked.
    #[must_use]
    pub fn is_revoked(&self, kind: ArtifactKind, artifact_id: &str, sha256: &str) -> bool {
        if self.tombstones.contains_key(&Self::key(kind, artifact_id)) {
            return true;
        }
        match decode_hex_32(sha256) {
            Some(d) => self.is_digest_revoked(&d),
            None => true,
        }
    }

    /// Exports the tombstone store state as bounded JSON for offline persistence.
    pub fn snapshot_json(&self) -> Result<String, TombstoneError> {
        let raw = serde_json::to_string(self).map_err(|_| TombstoneError::InvalidSnapshotJson)?;
        if raw.len() > MAX_SNAPSHOT_BYTES {
            return Err(TombstoneError::SnapshotTooLarge);
        }
        Ok(raw)
    }

    /// Restores the store after an offline reboot, refusing rollback below `min_epoch`
    /// and immediately wiping any cached artifact matching a tombstone.
    pub fn restore_after_reboot(raw_json: &str, min_epoch: u64) -> Result<Self, TombstoneError> {
        if raw_json.len() > MAX_SNAPSHOT_BYTES {
            return Err(TombstoneError::SnapshotTooLarge);
        }
        let mut store: Self = serde_json::from_str(raw_json).map_err(|_| TombstoneError::InvalidSnapshotJson)?;
        if store.schema != REVOCATION_STORE_SCHEMA {
            return Err(TombstoneError::SchemaMismatch);
        }
        if store.monotonic_epoch < min_epoch {
            return Err(TombstoneError::EpochRegression);
        }
        if store.tombstones.len() > MAX_TOMBSTONES || store.cache.len() > MAX_CACHED_ARTIFACTS {
            return Err(TombstoneError::CapacityExceeded);
        }
        for ts in store.tombstones.values() {
            Self::validate_tombstone(ts)?;
            if ts.revoked_epoch > store.monotonic_epoch {
                return Err(TombstoneError::EpochRegression);
            }
        }
        store.wipe_revoked_cache(store.monotonic_epoch);
        Ok(store)
    }
}

/// Latency distribution quantiles in milliseconds (`p50 <= p95 <= p99`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LatencyQuantilesMs {
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
}

impl LatencyQuantilesMs {
    pub fn validate(&self) -> Result<(), BenchIndexError> {
        for v in [self.p50_ms, self.p95_ms, self.p99_ms] {
            if !v.is_finite() {
                return Err(BenchIndexError::NonFiniteMetric);
            }
            if v < 0.0 {
                return Err(BenchIndexError::NegativeMetric);
            }
        }
        if self.p50_ms > self.p95_ms || self.p95_ms > self.p99_ms {
            return Err(BenchIndexError::QuantileOrderViolation);
        }
        Ok(())
    }
}

/// Standardized cold/warm benchmark archive row (`NXH-OSS-08`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchArchiveRow {
    pub schema: String,
    pub repo: String,
    pub commit_sha: String,
    pub hardware_id: String,
    pub contamination_audit_sha256: String,
    pub cold: LatencyQuantilesMs,
    pub warm: LatencyQuantilesMs,
    pub peak_rss_bytes: u64,
    pub kv_buckets: KvFourBuckets,
    pub score_points: f64,
    pub points_per_gib: f64,
}

/// Deterministic errors for benchmark archive validation and paired CI comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchIndexError {
    InvalidSchema,
    EmptyField,
    UnsafeCsvField,
    InvalidCommitSha,
    InvalidSha256,
    NonFiniteMetric,
    NegativeMetric,
    QuantileOrderViolation,
    ZeroPeakRss,
    PointsPerGibMismatch,
    KvGuardFailed(GuardError),
    SampleSizeMismatch,
    TooFewSamples,
    TooManySamples,
}

/// Verdict for paired 95% CI latency comparison (`candidate - baseline`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CiVerdict {
    Faster,
    Slower,
    Inconclusive,
}

/// Paired 95% CI comparison output across two commits (`NXH-OSS-08`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PairedCiComparison {
    pub n: usize,
    pub mean_diff_ms: f64,
    pub std_dev_ms: f64,
    pub se_ms: f64,
    pub t_crit_95: f64,
    pub ci95_low_ms: f64,
    pub ci95_high_ms: f64,
    pub verdict: CiVerdict,
    pub cold_p95_delta_ms: f64,
    pub warm_p95_delta_ms: f64,
    pub peak_rss_delta_bytes: i128,
    pub kv_total_delta_bytes: i128,
    pub points_per_gib_delta: f64,
}

fn validate_csv_safe(value: &str) -> Result<(), BenchIndexError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(BenchIndexError::EmptyField);
    }
    if value
        .chars()
        .any(|c| c.is_control() || matches!(c, ',' | '"' | '\n' | '\r'))
    {
        return Err(BenchIndexError::UnsafeCsvField);
    }
    if matches!(trimmed.as_bytes().first(), Some(b'=' | b'+' | b'-' | b'@' | b'\t')) {
        return Err(BenchIndexError::UnsafeCsvField);
    }
    Ok(())
}

/// Computes `score_points / (kv_total_bytes / 2^30)`.
pub fn compute_points_per_gib(score_points: f64, kv_total_bytes: u64) -> Result<f64, BenchIndexError> {
    if !score_points.is_finite() {
        return Err(BenchIndexError::NonFiniteMetric);
    }
    if score_points < 0.0 {
        return Err(BenchIndexError::NegativeMetric);
    }
    if kv_total_bytes == 0 {
        return Err(BenchIndexError::KvGuardFailed(GuardError::ZeroWeights));
    }
    let ratio = score_points / ((kv_total_bytes as f64) / BYTES_PER_GIB);
    if !ratio.is_finite() {
        return Err(BenchIndexError::NonFiniteMetric);
    }
    Ok(ratio)
}

/// Validates a benchmark archive row reusing `KvFourBuckets` honesty and overflow checks.
pub fn validate_archive_row(row: &BenchArchiveRow) -> Result<u64, BenchIndexError> {
    if row.schema != BENCH_ARCHIVE_SCHEMA {
        return Err(BenchIndexError::InvalidSchema);
    }
    validate_csv_safe(&row.repo)?;
    validate_csv_safe(&row.hardware_id)?;
    if !(7..=40).contains(&row.commit_sha.len())
        || !row
            .commit_sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(BenchIndexError::InvalidCommitSha);
    }
    if !is_lower_hex_len(&row.contamination_audit_sha256, 64) {
        return Err(BenchIndexError::InvalidSha256);
    }
    row.cold.validate()?;
    row.warm.validate()?;
    if row.peak_rss_bytes == 0 {
        return Err(BenchIndexError::ZeroPeakRss);
    }
    row.kv_buckets
        .validate_honest()
        .map_err(BenchIndexError::KvGuardFailed)?;
    let kv_total = row
        .kv_buckets
        .total_bytes_checked()
        .map_err(BenchIndexError::KvGuardFailed)?;
    let expected_ppg = compute_points_per_gib(row.score_points, kv_total)?;
    if !row.points_per_gib.is_finite() || row.points_per_gib < 0.0 {
        return Err(BenchIndexError::NonFiniteMetric);
    }
    if (row.points_per_gib - expected_ppg).abs() > POINTS_PER_GIB_TOL {
        return Err(BenchIndexError::PointsPerGibMismatch);
    }
    Ok(kv_total)
}

fn t_critical_95(df: usize) -> f64 {
    const TABLE: [f64; 30] = [
        12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.160, 2.145, 2.131,
        2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042,
    ];
    if df == 0 {
        f64::INFINITY
    } else if df <= TABLE.len() {
        TABLE[df - 1]
    } else {
        1.96
    }
}

/// Computes a paired 95% CI comparison (`candidate - baseline`) over matched samples.
pub fn compare_paired_benchmarks(
    baseline: &BenchArchiveRow,
    candidate: &BenchArchiveRow,
    baseline_samples_ms: &[f64],
    candidate_samples_ms: &[f64],
) -> Result<PairedCiComparison, BenchIndexError> {
    let base_kv = validate_archive_row(baseline)?;
    let cand_kv = validate_archive_row(candidate)?;
    if baseline_samples_ms.len() != candidate_samples_ms.len() {
        return Err(BenchIndexError::SampleSizeMismatch);
    }
    let n = baseline_samples_ms.len();
    if n < 2 {
        return Err(BenchIndexError::TooFewSamples);
    }
    if n > MAX_PAIRED_SAMPLES {
        return Err(BenchIndexError::TooManySamples);
    }
    let mut diffs = Vec::with_capacity(n);
    for (&b, &c) in baseline_samples_ms.iter().zip(candidate_samples_ms.iter()) {
        if !b.is_finite() || !c.is_finite() {
            return Err(BenchIndexError::NonFiniteMetric);
        }
        if b < 0.0 || c < 0.0 {
            return Err(BenchIndexError::NegativeMetric);
        }
        diffs.push(c - b);
    }
    let mean_diff_ms = diffs.iter().sum::<f64>() / (n as f64);
    let variance = diffs
        .iter()
        .map(|d| (d - mean_diff_ms) * (d - mean_diff_ms))
        .sum::<f64>()
        / ((n - 1) as f64);
    let std_dev_ms = variance.sqrt();
    let se_ms = std_dev_ms / (n as f64).sqrt();
    let t_crit_95 = t_critical_95(n - 1);
    let margin = t_crit_95 * se_ms;
    let ci95_low_ms = mean_diff_ms - margin;
    let ci95_high_ms = mean_diff_ms + margin;

    let verdict = if ci95_high_ms < 0.0 {
        CiVerdict::Faster
    } else if ci95_low_ms > 0.0 {
        CiVerdict::Slower
    } else {
        CiVerdict::Inconclusive
    };

    Ok(PairedCiComparison {
        n,
        mean_diff_ms,
        std_dev_ms,
        se_ms,
        t_crit_95,
        ci95_low_ms,
        ci95_high_ms,
        verdict,
        cold_p95_delta_ms: candidate.cold.p95_ms - baseline.cold.p95_ms,
        warm_p95_delta_ms: candidate.warm.p95_ms - baseline.warm.p95_ms,
        peak_rss_delta_bytes: i128::from(candidate.peak_rss_bytes) - i128::from(baseline.peak_rss_bytes),
        kv_total_delta_bytes: i128::from(cand_kv) - i128::from(base_kv),
        points_per_gib_delta: candidate.points_per_gib - baseline.points_per_gib,
    })
}

/// Formats one validated row for `HistoryTest/benchmarks/INDEX.csv` (formula-injection safe).
pub fn to_index_csv_row(row: &BenchArchiveRow) -> Result<String, BenchIndexError> {
    let kv_total = validate_archive_row(row)?;
    Ok(format!(
        "{},{},{},{},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{},{},{:.4},{:.4}",
        row.repo,
        row.commit_sha,
        row.hardware_id,
        row.contamination_audit_sha256,
        row.cold.p50_ms,
        row.cold.p95_ms,
        row.cold.p99_ms,
        row.warm.p50_ms,
        row.warm.p95_ms,
        row.warm.p99_ms,
        row.peak_rss_bytes,
        kv_total,
        row.score_points,
        row.points_per_gib,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_row(commit_sha: &str, warm_p95_ms: f64, score_points: f64) -> BenchArchiveRow {
        let kv_buckets = KvFourBuckets {
            weights: 2_147_483_648,
            ssm: 33_554_432,
            hot_kv: 268_435_456,
            cold_ssd: 1_073_741_824,
        };
        let total = kv_buckets.total_bytes_checked().unwrap();
        BenchArchiveRow {
            schema: BENCH_ARCHIVE_SCHEMA.to_string(),
            repo: "nexus-database".to_string(),
            commit_sha: commit_sha.to_string(),
            hardware_id: "win11-nvme-32g".to_string(),
            contamination_audit_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            cold: LatencyQuantilesMs {
                p50_ms: 55.0,
                p95_ms: 95.0,
                p99_ms: 120.0,
            },
            warm: LatencyQuantilesMs {
                p50_ms: 11.0,
                p95_ms: warm_p95_ms,
                p99_ms: warm_p95_ms + 7.0,
            },
            peak_rss_bytes: 4_294_967_296,
            kv_buckets,
            score_points,
            points_per_gib: compute_points_per_gib(score_points, total).unwrap(),
        }
    }

    #[test]
    fn monotonic_tombstone_store_wipes_nxskill_and_nxbundle_and_blocks_reboot_resurrection() {
        let mut store = RevocationTombstoneStore::new();
        let skill_bytes = b"nxskill-v1-offline-recipe".to_vec();
        let skill_hash = sha256_hex(&skill_bytes);
        let bundle_bytes = b"nxbundle-v1-airgap-pack".to_vec();
        let bundle_hash = sha256_hex(&bundle_bytes);

        let r1 = store
            .mount_artifact(
                ArtifactKind::NxSkill,
                "recipe-1.nxskill",
                &skill_hash,
                skill_bytes.clone(),
            )
            .unwrap();
        let r2 = store
            .mount_artifact(
                ArtifactKind::NxBundle,
                "pack-1.nxbundle",
                &bundle_hash,
                bundle_bytes.clone(),
            )
            .unwrap();
        assert_eq!(r1.len(), 64);
        assert_eq!(r2.len(), 64);
        assert_eq!(store.is_wiped(ArtifactKind::NxSkill, "recipe-1.nxskill"), Some(false));
        assert_eq!(store.is_wiped(ArtifactKind::NxBundle, "pack-1.nxbundle"), Some(false));

        // Extension mismatch rejected.
        assert_eq!(
            store.mount_artifact(
                ArtifactKind::NxSkill,
                "wrong.nxbundle",
                &skill_hash,
                skill_bytes.clone()
            ),
            Err(TombstoneError::ExtensionMismatch)
        );

        let ts = vec![RevocationTombstone {
            kind: ArtifactKind::NxSkill,
            artifact_id: "recipe-1.nxskill".to_string(),
            sha256: skill_hash.clone(),
            revoked_epoch: 4,
            reason: "revoked offline key".to_string(),
        }];
        assert_eq!(store.apply_revocations(4, &ts, true), Ok(1));
        assert_eq!(store.is_wiped(ArtifactKind::NxSkill, "recipe-1.nxskill"), Some(true));
        assert_eq!(store.is_wiped(ArtifactKind::NxBundle, "pack-1.nxbundle"), Some(false));

        assert_eq!(
            store.apply_revocations(3, &ts, true),
            Err(TombstoneError::EpochRegression)
        );
        assert_eq!(
            store.apply_revocations(5, &[], true),
            Err(TombstoneError::TombstoneRemovalForbidden)
        );

        let snap = store.snapshot_json().unwrap();
        assert_eq!(
            RevocationTombstoneStore::restore_after_reboot(&snap, 5),
            Err(TombstoneError::EpochRegression)
        );
        let mut after_reboot = RevocationTombstoneStore::restore_after_reboot(&snap, 4).unwrap();
        assert_eq!(
            after_reboot.is_wiped(ArtifactKind::NxSkill, "recipe-1.nxskill"),
            Some(true)
        );
        assert!(after_reboot.is_revoked(ArtifactKind::NxSkill, "recipe-1.nxskill", &skill_hash));

        // Neither same id nor renamed artifact with same digest can resurrect.
        assert_eq!(
            after_reboot.mount_artifact(
                ArtifactKind::NxSkill,
                "recipe-1.nxskill",
                &skill_hash,
                skill_bytes.clone()
            ),
            Err(TombstoneError::ArtifactRevoked)
        );
        assert_eq!(
            after_reboot.mount_artifact(ArtifactKind::NxBundle, "renamed.nxbundle", &skill_hash, skill_bytes),
            Err(TombstoneError::ArtifactRevoked)
        );
    }

    #[test]
    fn bench_archive_row_reuses_four_bucket_guard_and_computes_paired_ci() {
        let baseline = sample_row("aaaaaaa", 28.0, 82.0);
        let slower = sample_row("bbbbbbb", 39.0, 79.0);
        assert_eq!(validate_archive_row(&baseline), Ok(3_523_215_360));
        let csv = to_index_csv_row(&baseline).unwrap();
        assert!(csv.starts_with("nexus-database,aaaaaaa,win11-nvme-32g,"));
        assert!(csv.contains(",3523215360,"));

        let cmp_slower = compare_paired_benchmarks(
            &baseline,
            &slower,
            &[27.5, 28.0, 28.2, 27.9, 28.1],
            &[38.5, 39.2, 39.0, 38.8, 39.4],
        )
        .unwrap();
        assert_eq!(cmp_slower.verdict, CiVerdict::Slower);
        assert!(cmp_slower.ci95_low_ms > 0.0);

        let cmp_inconclusive = compare_paired_benchmarks(
            &baseline,
            &slower,
            &[28.0, 35.0, 22.0, 31.0, 29.0],
            &[35.0, 22.0, 31.0, 28.0, 29.0],
        )
        .unwrap();
        assert_eq!(cmp_inconclusive.verdict, CiVerdict::Inconclusive);

        let mut dishonest = baseline.clone();
        dishonest.kv_buckets.hot_kv = 0;
        assert_eq!(
            validate_archive_row(&dishonest),
            Err(BenchIndexError::KvGuardFailed(GuardError::MissingHotKvForColdSsd))
        );

        let mut bad_csv = baseline.clone();
        bad_csv.hardware_id = "+SUM(A1:A2)".to_string();
        assert_eq!(to_index_csv_row(&bad_csv), Err(BenchIndexError::UnsafeCsvField));

        assert_eq!(
            compare_paired_benchmarks(&baseline, &slower, &[1.0], &[1.0]),
            Err(BenchIndexError::TooFewSamples)
        );
        assert_eq!(
            compare_paired_benchmarks(&baseline, &slower, &[1.0, 2.0], &[1.0]),
            Err(BenchIndexError::SampleSizeMismatch)
        );
    }
}
