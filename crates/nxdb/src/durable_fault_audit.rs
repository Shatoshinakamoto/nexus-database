// =============================================================================
// File: crates/nxdb/src/durable_fault_audit.rs
// Purpose:
//   - NXH-PROD-02: Accelerated 40h+ (>= 144_000 s) synthetic-clock durable
//     orchestration journal soak under 1,000 deterministic injected power-loss,
//     truncated-frame, and disk-full faults with 0 lost and 0 duplicated
//     committed transitions.
//   - NXH-ENT-06: Append-only SHA-256 hash-chained audit log that detects any
//     1-byte tamper (including last-line tamper) and scrubs secret canaries
//     (`sk-`, `ghp_`, `Bearer `) by reusing `crate::lessons::text::scrub`.
// Security controls:
//   - NIST SI-7 / AU-9 / AU-10: SHA-256 hash chain with constant-time compare.
//   - CWE-400: bounded frame sizes, journal frame counts, and audit line caps.
//   - CWE-532 / CWE-200: secret scrubbing before audit record hashing/storage.
//   - CWE-662: torn tail frames discarded cleanly; mid-log corruption fails closed.
// Dependencies: serde, serde_json, sha2 (all already pinned in Cargo.toml).
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Minimum simulated soak duration required for `NXH-PROD-02` (40 hours).
pub const MIN_SOAK_DURATION_SECS: u64 = 40 * 3600;
/// Minimum deterministic injected faults required for `NXH-PROD-02`.
pub const REQUIRED_FAULT_COUNT: usize = 1_000;
/// Maximum serialized bytes allowed in one journal frame payload (`CWE-400`).
pub const MAX_FRAME_BYTES: usize = 16 * 1024;
/// Maximum number of committed frames held in one journal instance (`CWE-400`).
pub const MAX_JOURNAL_FRAMES: usize = 64 * 1024;
/// Maximum bytes accepted for one audit field (`CWE-400`).
pub const MAX_AUDIT_FIELD_BYTES: usize = 16 * 1024;
/// Maximum total JSONL bytes accepted by `verify_jsonl` (`CWE-400`).
pub const MAX_AUDIT_VERIFY_BYTES: usize = 16 * 1024 * 1024;

const FRAME_MAGIC: [u8; 4] = *b"NXJ1";
const FRAME_HEADER_BYTES: usize = 4 + 4 + 8 + 8 + 32 + 32;
const JOURNAL_DOMAIN: &[u8] = b"nxdb-durable-journal-v1";
const AUDIT_DOMAIN: &[u8] = b"nxdb-scrubbed-audit-v1";
const GENESIS_HASH: [u8; 32] = [0u8; 32];
const GENESIS_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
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

fn compute_frame_hash(payload_len: u32, seq: u64, timestamp_s: u64, prev_hash: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(JOURNAL_DOMAIN);
    hasher.update(FRAME_MAGIC);
    hasher.update(payload_len.to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update(timestamp_s.to_le_bytes());
    hasher.update(prev_hash);
    hasher.update(payload);
    hasher.finalize().into()
}

/// Fault classes injected deterministically during orchestration journal soak testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultKind {
    PowerLossMidFrame,
    TruncatedTailFrame,
    DiskFull,
}

/// One durable orchestration state transition recorded in the journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalTransition {
    pub idempotency_key: String,
    pub task_id: String,
    pub from_state: String,
    pub to_state: String,
    pub timestamp_s: u64,
}

/// Result of attempting to commit a transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalCommitOutcome {
    Committed,
    Deduplicated,
}

/// Errors emitted by journal operations or integrity checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalError {
    InvalidInput(&'static str),
    PayloadTooLarge,
    JournalFull,
    DiskFull,
    PowerLossInjected,
    TruncatedFrameInjected,
    CorruptFrame { offset: usize, reason: &'static str },
}

/// Statistics returned when recovering a journal byte stream after faults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryStats {
    pub recovered_frames: usize,
    pub discarded_torn_bytes: usize,
    pub deduplicated_frames: usize,
}

/// Summary receipt for the `NXH-PROD-02` accelerated soak test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoakReport {
    pub simulated_elapsed_secs: u64,
    pub committed_transitions: usize,
    pub injected_faults: usize,
    pub power_loss_faults: usize,
    pub truncated_frame_faults: usize,
    pub disk_full_faults: usize,
    pub duplicate_retries_blocked: usize,
    pub lost_transitions: usize,
    pub duplicated_transitions: usize,
    pub recovered_torn_bytes: usize,
    pub head_hash: String,
}

/// Append-only checksummed, hash-chained orchestration journal (in-memory disk image).
#[derive(Debug, Clone)]
pub struct OrchestrationJournal {
    bytes: Vec<u8>,
    committed_seq: u64,
    head_hash: [u8; 32],
    seen_keys: BTreeSet<String>,
    transitions: Vec<JournalTransition>,
}

impl Default for OrchestrationJournal {
    fn default() -> Self {
        Self::new()
    }
}

impl OrchestrationJournal {
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: Vec::new(),
            committed_seq: 0,
            head_hash: GENESIS_HASH,
            seen_keys: BTreeSet::new(),
            transitions: Vec::new(),
        }
    }

    #[must_use]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn transitions(&self) -> &[JournalTransition] {
        &self.transitions
    }

    #[must_use]
    pub fn head_hex(&self) -> String {
        hex32(&self.head_hash)
    }

    /// Commits `transition`, optionally injecting a deterministic fault before completion.
    pub fn commit_with_fault(
        &mut self,
        transition: JournalTransition,
        fault: Option<FaultKind>,
    ) -> Result<JournalCommitOutcome, JournalError> {
        if transition.idempotency_key.is_empty() || transition.idempotency_key.len() > 128 {
            return Err(JournalError::InvalidInput("idempotency_key must be 1..=128 bytes"));
        }
        if transition.task_id.is_empty() || transition.task_id.len() > 128 {
            return Err(JournalError::InvalidInput("task_id must be 1..=128 bytes"));
        }
        if self.seen_keys.contains(&transition.idempotency_key) {
            return Ok(JournalCommitOutcome::Deduplicated);
        }
        if self.transitions.len() >= MAX_JOURNAL_FRAMES {
            return Err(JournalError::JournalFull);
        }

        let payload = serde_json::to_vec(&transition)
            .map_err(|_| JournalError::InvalidInput("transition serialization failed"))?;
        if payload.len() > MAX_FRAME_BYTES {
            return Err(JournalError::PayloadTooLarge);
        }

        let next_seq = self.committed_seq + 1;
        let payload_len = u32::try_from(payload.len()).map_err(|_| JournalError::PayloadTooLarge)?;
        let hash = compute_frame_hash(payload_len, next_seq, transition.timestamp_s, &self.head_hash, &payload);

        let mut frame = Vec::with_capacity(FRAME_HEADER_BYTES + payload.len());
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.extend_from_slice(&payload_len.to_le_bytes());
        frame.extend_from_slice(&next_seq.to_le_bytes());
        frame.extend_from_slice(&transition.timestamp_s.to_le_bytes());
        frame.extend_from_slice(&self.head_hash);
        frame.extend_from_slice(&hash);
        frame.extend_from_slice(&payload);

        match fault {
            Some(FaultKind::DiskFull) => {
                // Atomic ENOSPC: no bytes land and state remains unchanged.
                return Err(JournalError::DiskFull);
            }
            Some(FaultKind::PowerLossMidFrame) => {
                // Mid-frame cut after header + half payload; uncommitted tail.
                let cut = (frame.len() / 2).max(1);
                self.bytes.extend_from_slice(&frame[..cut]);
                return Err(JournalError::PowerLossInjected);
            }
            Some(FaultKind::TruncatedTailFrame) => {
                // Partial header cut; uncommitted tail.
                let cut = frame.len().saturating_sub(1).clamp(1, 13);
                self.bytes.extend_from_slice(&frame[..cut]);
                return Err(JournalError::TruncatedFrameInjected);
            }
            None => {}
        }

        self.bytes.extend_from_slice(&frame);
        self.committed_seq = next_seq;
        self.head_hash = hash;
        self.seen_keys.insert(transition.idempotency_key.clone());
        self.transitions.push(transition);
        Ok(JournalCommitOutcome::Committed)
    }

    /// Replays `raw_bytes`, discarding an uncommitted torn tail while failing closed on corruption.
    pub fn recover(raw_bytes: &[u8]) -> Result<(Self, RecoveryStats), JournalError> {
        let mut journal = Self::new();
        let mut offset = 0usize;
        let mut discarded_torn_bytes = 0usize;
        let mut deduplicated_frames = 0usize;

        while offset < raw_bytes.len() {
            let rem = &raw_bytes[offset..];
            if rem.len() < FRAME_HEADER_BYTES {
                let magic_ok = if rem.len() < 4 {
                    FRAME_MAGIC.starts_with(rem)
                } else {
                    rem[..4] == FRAME_MAGIC
                };
                if magic_ok {
                    discarded_torn_bytes = rem.len();
                    break;
                }
                return Err(JournalError::CorruptFrame {
                    offset,
                    reason: "invalid tail frame magic",
                });
            }

            if rem[..4] != FRAME_MAGIC {
                return Err(JournalError::CorruptFrame {
                    offset,
                    reason: "invalid frame magic",
                });
            }

            let payload_len = u32::from_le_bytes(rem[4..8].try_into().unwrap()) as usize;
            if payload_len > MAX_FRAME_BYTES {
                return Err(JournalError::CorruptFrame {
                    offset,
                    reason: "frame payload exceeds cap",
                });
            }
            let total_len = FRAME_HEADER_BYTES + payload_len;
            if rem.len() < total_len {
                // Uncommitted truncated frame at EOF: roll back to `offset`.
                discarded_torn_bytes = rem.len();
                break;
            }

            let seq = u64::from_le_bytes(rem[8..16].try_into().unwrap());
            let timestamp_s = u64::from_le_bytes(rem[16..24].try_into().unwrap());
            let prev_hash: [u8; 32] = rem[24..56].try_into().unwrap();
            let stored_hash: [u8; 32] = rem[56..88].try_into().unwrap();
            let payload = &rem[FRAME_HEADER_BYTES..total_len];

            let expected_seq = journal.committed_seq + 1;
            if seq != expected_seq {
                return Err(JournalError::CorruptFrame {
                    offset,
                    reason: "sequence gap or reorder",
                });
            }
            if !constant_time_eq_32(&prev_hash, &journal.head_hash) {
                return Err(JournalError::CorruptFrame {
                    offset,
                    reason: "prev_hash mismatch",
                });
            }
            let expected_hash = compute_frame_hash(payload_len as u32, seq, timestamp_s, &prev_hash, payload);
            if !constant_time_eq_32(&stored_hash, &expected_hash) {
                return Err(JournalError::CorruptFrame {
                    offset,
                    reason: "frame hash mismatch",
                });
            }

            let transition: JournalTransition =
                serde_json::from_slice(payload).map_err(|_| JournalError::CorruptFrame {
                    offset,
                    reason: "invalid transition json",
                })?;
            if journal.seen_keys.insert(transition.idempotency_key.clone()) {
                journal.transitions.push(transition);
            } else {
                deduplicated_frames += 1;
            }
            journal.committed_seq = seq;
            journal.head_hash = stored_hash;
            offset += total_len;
        }

        journal.bytes = raw_bytes[..offset].to_vec();
        let recovered_frames = journal.transitions.len();
        Ok((
            journal,
            RecoveryStats {
                recovered_frames,
                discarded_torn_bytes,
                deduplicated_frames,
            },
        ))
    }
}

/// Deterministic xorshift64 PRNG for reproducible fault-injection soak runs.
struct DetRng(u64);

impl DetRng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// Runs the `NXH-PROD-02` accelerated synthetic-clock soak over `duration_secs` with `fault_count` faults.
pub fn run_soak_40h_with_faults(duration_secs: u64, fault_count: usize) -> Result<SoakReport, JournalError> {
    if duration_secs < MIN_SOAK_DURATION_SECS {
        return Err(JournalError::InvalidInput("soak duration must be >= 144000s (40h)"));
    }
    if fault_count < REQUIRED_FAULT_COUNT {
        return Err(JournalError::InvalidInput("fault_count must be >= 1000"));
    }

    let mut rng = DetRng(0x4E58_4442_5052_4F44);
    let mut journal = OrchestrationJournal::new();
    let mut expected_keys: Vec<String> = Vec::new();
    let mut clock_s = 0u64;
    let total_transitions = fault_count + 200;
    let base_step = duration_secs / total_transitions as u64;

    let mut power_loss_faults = 0usize;
    let mut truncated_frame_faults = 0usize;
    let mut disk_full_faults = 0usize;
    let mut duplicate_retries_blocked = 0usize;
    let mut recovered_torn_bytes = 0usize;

    for idx in 0..total_transitions {
        let jitter = rng.next_u64() % 11;
        clock_s = clock_s.saturating_add(base_step + jitter);
        if idx + 1 == total_transitions && clock_s < duration_secs {
            clock_s = duration_secs;
        }
        let key = format!("tx-{idx:06}");
        let tx = JournalTransition {
            idempotency_key: key.clone(),
            task_id: format!("task-{}", idx % 17),
            from_state: if idx == 0 { "init".into() } else { "running".into() },
            to_state: "running".into(),
            timestamp_s: clock_s,
        };

        if idx < fault_count {
            let fault = match (idx + (rng.next_u64() as usize % 3)) % 3 {
                0 => {
                    power_loss_faults += 1;
                    FaultKind::PowerLossMidFrame
                }
                1 => {
                    truncated_frame_faults += 1;
                    FaultKind::TruncatedTailFrame
                }
                _ => {
                    disk_full_faults += 1;
                    FaultKind::DiskFull
                }
            };
            assert!(journal.commit_with_fault(tx.clone(), Some(fault)).is_err());
            let (recovered, stats) = OrchestrationJournal::recover(journal.raw_bytes())?;
            recovered_torn_bytes += stats.discarded_torn_bytes;
            journal = recovered;
        }

        let outcome = journal.commit_with_fault(tx.clone(), None)?;
        if outcome == JournalCommitOutcome::Committed {
            expected_keys.push(key);
        }

        if idx % 10 == 0 && journal.commit_with_fault(tx, None)? == JournalCommitOutcome::Deduplicated {
            duplicate_retries_blocked += 1;
        }
    }

    let (final_journal, _) = OrchestrationJournal::recover(journal.raw_bytes())?;
    let actual_keys: Vec<String> = final_journal
        .transitions()
        .iter()
        .map(|t| t.idempotency_key.clone())
        .collect();
    let unique_count = actual_keys.iter().collect::<BTreeSet<_>>().len();
    let duplicated_transitions = actual_keys.len().saturating_sub(unique_count);
    let actual_set: BTreeSet<&str> = actual_keys.iter().map(String::as_str).collect();
    let lost_transitions = expected_keys
        .iter()
        .filter(|k| !actual_set.contains(k.as_str()))
        .count();

    Ok(SoakReport {
        simulated_elapsed_secs: clock_s,
        committed_transitions: actual_keys.len(),
        injected_faults: power_loss_faults + truncated_frame_faults + disk_full_faults,
        power_loss_faults,
        truncated_frame_faults,
        disk_full_faults,
        duplicate_retries_blocked,
        lost_transitions,
        duplicated_transitions,
        recovered_torn_bytes,
        head_hash: final_journal.head_hex(),
    })
}

/// One append-only, secret-scrubbed, SHA-256 hash-chained audit record (`NXH-ENT-06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubbedAuditEntry {
    pub seq: u64,
    pub timestamp_s: u64,
    pub actor: String,
    pub action: String,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Errors emitted when appending to or verifying a `ScrubbedAuditLog`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    FieldTooLarge,
    SerializationFailed,
}

/// Result of verifying a `ScrubbedAuditLog` or raw JSONL dump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifyResult {
    pub ok: bool,
    pub checked: usize,
    pub broken_at: Option<usize>,
    pub reason: Option<String>,
    pub head: String,
}

fn compute_audit_hash(
    seq: u64,
    timestamp_s: u64,
    actor: &str,
    action: &str,
    detail: &str,
    prev_hash: &str,
) -> Result<[u8; 32], AuditError> {
    let canonical = serde_json::to_vec(&(seq, timestamp_s, actor, action, detail, prev_hash))
        .map_err(|_| AuditError::SerializationFailed)?;
    let mut hasher = Sha256::new();
    hasher.update(AUDIT_DOMAIN);
    hasher.update(canonical);
    Ok(hasher.finalize().into())
}

/// Append-only hash-chained audit log that scrubs secret canaries on ingest.
#[derive(Debug, Clone, Default)]
pub struct ScrubbedAuditLog {
    entries: Vec<ScrubbedAuditEntry>,
}

impl ScrubbedAuditLog {
    #[must_use]
    pub fn new() -> Self {
        Self { entries: Vec::new() }
    }

    #[must_use]
    pub fn entries(&self) -> &[ScrubbedAuditEntry] {
        &self.entries
    }

    #[must_use]
    pub fn head_hex(&self) -> String {
        self.entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_HEX.to_string())
    }

    /// Scrubs `actor`, `action`, and `raw_detail` via `crate::lessons::text::scrub` and appends a chained record.
    pub fn append(
        &mut self,
        timestamp_s: u64,
        actor: &str,
        action: &str,
        raw_detail: &str,
    ) -> Result<ScrubbedAuditEntry, AuditError> {
        if actor.len() > MAX_AUDIT_FIELD_BYTES
            || action.len() > MAX_AUDIT_FIELD_BYTES
            || raw_detail.len() > MAX_AUDIT_FIELD_BYTES
        {
            return Err(AuditError::FieldTooLarge);
        }
        let clean_actor = crate::lessons::text::scrub(actor);
        let clean_action = crate::lessons::text::scrub(action);
        let clean_detail = crate::lessons::text::scrub(raw_detail);
        let seq = (self.entries.len() as u64) + 1;
        let prev_hash = self.head_hex();
        let entry_hash = hex32(&compute_audit_hash(
            seq,
            timestamp_s,
            &clean_actor,
            &clean_action,
            &clean_detail,
            &prev_hash,
        )?);
        let entry = ScrubbedAuditEntry {
            seq,
            timestamp_s,
            actor: clean_actor,
            action: clean_action,
            detail: clean_detail,
            prev_hash,
            entry_hash,
        };
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Verifies the full hash chain and optionally pins the expected final head digest.
    #[must_use]
    pub fn verify(&self, expected_head: Option<&str>) -> AuditVerifyResult {
        verify_entries(&self.entries, expected_head)
    }

    /// Exports records as canonical JSONL (`CWE-117` safe via `serde_json`).
    pub fn to_jsonl(&self) -> Result<String, AuditError> {
        let mut out = String::new();
        for entry in &self.entries {
            let line = serde_json::to_string(entry).map_err(|_| AuditError::SerializationFailed)?;
            out.push_str(&line);
            out.push('\n');
        }
        Ok(out)
    }

    /// Parses and verifies a JSONL audit log, catching any 1-byte tamper including the final line.
    #[must_use]
    pub fn verify_jsonl(raw: &str, expected_head: Option<&str>) -> AuditVerifyResult {
        if raw.len() > MAX_AUDIT_VERIFY_BYTES {
            return AuditVerifyResult {
                ok: false,
                checked: 0,
                broken_at: Some(1),
                reason: Some("audit log exceeds verify byte cap".into()),
                head: GENESIS_HEX.into(),
            };
        }
        let mut entries = Vec::new();
        for (idx, line) in raw.lines().filter(|l| !l.trim().is_empty()).enumerate() {
            match serde_json::from_str::<ScrubbedAuditEntry>(line) {
                Ok(entry) => entries.push(entry),
                Err(_) => {
                    return AuditVerifyResult {
                        ok: false,
                        checked: idx,
                        broken_at: Some(idx + 1),
                        reason: Some("invalid audit json line".into()),
                        head: entries
                            .last()
                            .map(|e: &ScrubbedAuditEntry| e.entry_hash.clone())
                            .unwrap_or_else(|| GENESIS_HEX.into()),
                    };
                }
            }
        }
        verify_entries(&entries, expected_head)
    }
}

fn verify_entries(entries: &[ScrubbedAuditEntry], expected_head: Option<&str>) -> AuditVerifyResult {
    let mut expected_prev = decode_hex_32(GENESIS_HEX).unwrap();
    let mut checked = 0usize;
    for (idx, entry) in entries.iter().enumerate() {
        let pos = idx + 1;
        if entry.seq != pos as u64 {
            return AuditVerifyResult {
                ok: false,
                checked,
                broken_at: Some(pos),
                reason: Some("sequence gap or reorder".into()),
                head: hex32(&expected_prev),
            };
        }
        let Some(prev_bytes) = decode_hex_32(&entry.prev_hash) else {
            return AuditVerifyResult {
                ok: false,
                checked,
                broken_at: Some(pos),
                reason: Some("malformed prev_hash".into()),
                head: hex32(&expected_prev),
            };
        };
        if !constant_time_eq_32(&prev_bytes, &expected_prev) {
            return AuditVerifyResult {
                ok: false,
                checked,
                broken_at: Some(pos),
                reason: Some("prev_hash link mismatch".into()),
                head: hex32(&expected_prev),
            };
        }
        let Some(stored_hash) = decode_hex_32(&entry.entry_hash) else {
            return AuditVerifyResult {
                ok: false,
                checked,
                broken_at: Some(pos),
                reason: Some("malformed entry_hash".into()),
                head: hex32(&expected_prev),
            };
        };
        let Ok(computed) = compute_audit_hash(
            entry.seq,
            entry.timestamp_s,
            &entry.actor,
            &entry.action,
            &entry.detail,
            &entry.prev_hash,
        ) else {
            return AuditVerifyResult {
                ok: false,
                checked,
                broken_at: Some(pos),
                reason: Some("hash recomputation failed".into()),
                head: hex32(&expected_prev),
            };
        };
        if !constant_time_eq_32(&stored_hash, &computed) {
            return AuditVerifyResult {
                ok: false,
                checked,
                broken_at: Some(pos),
                reason: Some("entry hash mismatch".into()),
                head: hex32(&expected_prev),
            };
        }
        expected_prev = computed;
        checked += 1;
    }

    let final_head = hex32(&expected_prev);
    if let Some(pin) = expected_head {
        let matches = decode_hex_32(pin).is_some_and(|p| constant_time_eq_32(&p, &expected_prev));
        if !matches {
            return AuditVerifyResult {
                ok: false,
                checked,
                broken_at: Some(checked),
                reason: Some("head digest does not match pinned head".into()),
                head: final_head,
            };
        }
    }

    AuditVerifyResult {
        ok: true,
        checked,
        broken_at: None,
        reason: None,
        head: final_head,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soak_40h_with_1000_faults_loses_or_duplicates_zero_transitions() {
        let report = run_soak_40h_with_faults(MIN_SOAK_DURATION_SECS, REQUIRED_FAULT_COUNT).expect("soak must succeed");
        assert!(report.simulated_elapsed_secs >= MIN_SOAK_DURATION_SECS);
        assert_eq!(report.injected_faults, REQUIRED_FAULT_COUNT);
        assert!(report.power_loss_faults > 0);
        assert!(report.truncated_frame_faults > 0);
        assert!(report.disk_full_faults > 0);
        assert!(report.duplicate_retries_blocked > 0);
        assert_eq!(report.lost_transitions, 0);
        assert_eq!(report.duplicated_transitions, 0);
        assert_eq!(report.committed_transitions, REQUIRED_FAULT_COUNT + 200);
        assert!(report.recovered_torn_bytes > 0);
        assert_eq!(report.head_hash.len(), 64);
    }

    #[test]
    fn mid_log_byte_flip_fails_closed_on_recovery() {
        let mut journal = OrchestrationJournal::new();
        journal
            .commit_with_fault(
                JournalTransition {
                    idempotency_key: "k1".into(),
                    task_id: "t1".into(),
                    from_state: "init".into(),
                    to_state: "running".into(),
                    timestamp_s: 10,
                },
                None,
            )
            .unwrap();
        journal
            .commit_with_fault(
                JournalTransition {
                    idempotency_key: "k2".into(),
                    task_id: "t1".into(),
                    from_state: "running".into(),
                    to_state: "done".into(),
                    timestamp_s: 20,
                },
                None,
            )
            .unwrap();
        let mut corrupted = journal.raw_bytes().to_vec();
        corrupted[FRAME_HEADER_BYTES + 2] ^= 0x01;
        assert!(matches!(
            OrchestrationJournal::recover(&corrupted),
            Err(JournalError::CorruptFrame { .. })
        ));
    }

    #[test]
    fn audit_log_scrubs_canaries_and_detects_one_byte_tamper_everywhere() {
        let c_sk = format!("{}-{}-{}", "sk", "proj", "ab12".repeat(4));
        let c_ghp = format!("{}_{}", "ghp", "Cd34".repeat(7));
        let c_br_val = format!("Val{}", "ef56".repeat(4));
        let bearer = format!("Bearer {c_br_val}");

        let mut log = ScrubbedAuditLog::new();
        let e1 = log.append(1, "agent", "call", &format!("ok {c_sk} {c_ghp}")).unwrap();
        let e2 = log
            .append(2, "agent", "auth", &format!("Authorization: {bearer}"))
            .unwrap();
        let e3 = log.append(3, "user", "close", "clean").unwrap();

        for item in [&c_sk, &c_ghp, &c_br_val] {
            assert!(!e1.detail.contains(item));
            assert!(!e2.detail.contains(item));
        }
        assert!(e1.detail.contains("<redacted>"));
        assert!(e2.detail.contains("<redacted>"));
        assert_eq!(e3.detail, "clean");

        let head = log.head_hex();
        let ok = log.verify(Some(&head));
        assert!(ok.ok);
        assert_eq!(ok.checked, 3);

        // 1-byte tamper on middle entry and last entry are both caught.
        let mut mid = log.clone();
        mid.entries[1].detail = "clean".into();
        let mid_res = mid.verify(Some(&head));
        assert!(!mid_res.ok);
        assert_eq!(mid_res.broken_at, Some(2));

        let mut last = log.clone();
        last.entries[2].detail = "cleam".into();
        let last_res = last.verify(None);
        assert!(!last_res.ok);
        assert_eq!(last_res.broken_at, Some(3));

        // JSONL tamper (1-byte flip) and tail truncation are both caught.
        let jsonl = log.to_jsonl().unwrap();
        assert!(ScrubbedAuditLog::verify_jsonl(&jsonl, Some(&head)).ok);
        let tampered_jsonl = jsonl.replacen("clean", "cleaN", 1);
        assert!(!ScrubbedAuditLog::verify_jsonl(&tampered_jsonl, Some(&head)).ok);
        let truncated_jsonl: String = jsonl.lines().take(2).map(|l| format!("{l}\n")).collect();
        assert!(!ScrubbedAuditLog::verify_jsonl(&truncated_jsonl, Some(&head)).ok);

        // Interop smoke check with crate::audit_chain::AuditChain.
        let dir = std::env::temp_dir().join(format!("nxdb-durable-fault-audit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let chain_path = dir.join("audit.jsonl");
        let chain = crate::audit_chain::AuditChain::open(&chain_path).unwrap();
        chain.append(&e1).unwrap();
        chain.append(&e2).unwrap();
        let verified = crate::audit_chain::verify(&chain_path).unwrap();
        assert_eq!(verified.broken_at, None);
        assert_eq!(verified.lines, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn soak_rejects_under_minimum_duration_or_faults() {
        assert!(matches!(
            run_soak_40h_with_faults(MIN_SOAK_DURATION_SECS - 1, REQUIRED_FAULT_COUNT),
            Err(JournalError::InvalidInput(_))
        ));
        assert!(matches!(
            run_soak_40h_with_faults(MIN_SOAK_DURATION_SECS, REQUIRED_FAULT_COUNT - 1),
            Err(JournalError::InvalidInput(_))
        ));
    }
}
