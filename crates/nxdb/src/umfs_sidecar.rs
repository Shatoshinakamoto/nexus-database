// =============================================================================
// File: crates/nxdb/src/umfs_sidecar.rs
// Purpose: Pure NEXUS-UMFS-v1 detached model-format sidecar validator and
//          Reed-Solomon RS(k, m) storage-overhead planner (companion to NXDB-62
//          tensor-dedup storage and Black-Hole Whitepaper v2).
// Security: CWE-20 (strict bounds & SHA-256 hex), CWE-502 (blocks pickle
//           formats), CWE-345 (requires chunk Merkle root + non-zero tail).
// Dependencies: serde, serde_json (zero unsafe, zero network/FS I/O).
// =============================================================================

use serde::{Deserialize, Serialize};

/// Detached model-format safety sidecar (`<model>.umfs.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UmfsSidecar {
    pub schema: String,
    pub model_id: String,
    pub file_sha256: String,
    pub chunk_merkle_root: String,
    pub tail_4k_nonzero: bool,
    pub output_norm_check_ok: bool,
    pub serialization_safety: String,
    pub license_spdx: String,
    pub modification_kind: String,
    pub super_weights_preserved: Option<bool>,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates a `nexus.umfs.v1` sidecar, failing closed on pickle formats,
/// zeroed tails, failed norm checks, missing hashes, or broken super-weights.
pub fn validate_umfs_sidecar(doc: &UmfsSidecar) -> Result<(), &'static str> {
    if doc.schema != "nexus.umfs.v1" {
        return Err("schema must be 'nexus.umfs.v1'");
    }
    if doc.model_id.trim().is_empty() || doc.model_id.len() > 128 {
        return Err("model_id must be 1..=128 chars");
    }
    if !is_hex64(&doc.file_sha256) || !is_hex64(&doc.chunk_merkle_root) {
        return Err("file_sha256 and chunk_merkle_root must be 64 lowercase hex chars");
    }
    if !doc.tail_4k_nonzero {
        return Err("tail_4k_nonzero must be true (truncated/zero-tail file rejected)");
    }
    if !doc.output_norm_check_ok {
        return Err("output_norm_check_ok must be true (corrupt output_norm.weight rejected)");
    }
    if doc.serialization_safety != "tensors_only_no_pickle" {
        return Err("serialization_safety must be 'tensors_only_no_pickle' (CWE-502)");
    }
    if doc.license_spdx.trim().is_empty() {
        return Err("license_spdx must be non-empty");
    }
    if matches!(
        doc.modification_kind.as_str(),
        "abliterated_heretic" | "abliterated_native"
    ) && doc.super_weights_preserved != Some(true)
    {
        return Err("abliterated models must record super_weights_preserved=true");
    }
    Ok(())
}

/// Reed-Solomon `RS(k, m)` storage-overhead summary for NXDB deduplicated shards.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RsStoragePlan {
    pub logical_gb: f64,
    pub rs_network_gb: f64,
    pub repl3_network_gb: f64,
    pub overhead_factor: f64,
    pub gb_per_peer: f64,
}

/// Calculates `RS(data_shards, parity_shards)` total and per-peer storage vs. 3x replication.
pub fn plan_rs_storage(
    logical_gb: f64,
    data_shards: u32,
    parity_shards: u32,
    peer_count: u32,
) -> Result<RsStoragePlan, &'static str> {
    if !logical_gb.is_finite() || logical_gb <= 0.0 {
        return Err("logical_gb must be finite > 0");
    }
    if data_shards == 0 || data_shards > 64 || parity_shards > 64 || peer_count == 0 {
        return Err("data_shards in 1..=64, parity_shards in 0..=64, peer_count >= 1");
    }
    let overhead_factor = f64::from(data_shards + parity_shards) / f64::from(data_shards);
    let rs_network_gb = logical_gb * overhead_factor;
    Ok(RsStoragePlan {
        logical_gb,
        rs_network_gb,
        repl3_network_gb: logical_gb * 3.0,
        overhead_factor,
        gb_per_peer: rs_network_gb / f64::from(peer_count),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> UmfsSidecar {
        let h = "a".repeat(64);
        UmfsSidecar {
            schema: "nexus.umfs.v1".into(),
            model_id: "qwen2.5-7b-q4".into(),
            file_sha256: h.clone(),
            chunk_merkle_root: h,
            tail_4k_nonzero: true,
            output_norm_check_ok: true,
            serialization_safety: "tensors_only_no_pickle".into(),
            license_spdx: "Apache-2.0".into(),
            modification_kind: "none".into(),
            super_weights_preserved: None,
        }
    }

    #[test]
    fn validates_umfs_sidecar_and_refuses_pickle_or_zero_tail() {
        assert!(validate_umfs_sidecar(&good()).is_ok());

        let mut p = good();
        p.serialization_safety = "pickle".into();
        assert!(validate_umfs_sidecar(&p).is_err());

        let mut z = good();
        z.tail_4k_nonzero = false;
        assert!(validate_umfs_sidecar(&z).is_err());

        let mut a = good();
        a.modification_kind = "abliterated_native".into();
        a.super_weights_preserved = Some(false);
        assert!(validate_umfs_sidecar(&a).is_err());
        a.super_weights_preserved = Some(true);
        assert!(validate_umfs_sidecar(&a).is_ok());
    }

    #[test]
    fn computes_rs8_4_overhead_half_of_repl3() {
        let plan = plan_rs_storage(1188.0, 8, 4, 1000).unwrap();
        assert!((plan.overhead_factor - 1.5).abs() < 1e-9);
        assert!((plan.rs_network_gb - 1782.0).abs() < 1e-6);
        assert!((plan.repl3_network_gb - 3564.0).abs() < 1e-6);
        assert!((plan.gb_per_peer - 1.782).abs() < 1e-6);
        assert!(plan_rs_storage(10.0, 0, 4, 10).is_err());
    }
}
