//! Polyglot Zero-Port-Forwarding Merkle Partition Replication and TandemForge-Inspired
//! Dreaming Knowledge Checkpoint Store (isolated from human-authored commits for instant rollback).

use serde::{Deserialize, Serialize};

pub const POLYGLOT_REPLICATION_TRANSPORTS: &[&str] = &[
    "lan_mdns_dev_mesh",
    "nexus_native_quic_stun",
    "webrtc_ice_public_stun",
    "libp2p_autonat_dcutr",
    "iroh_derp_magic",
    "mainline_dht_webtorrent",
    "nostr_public_relay_signaling",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DreamCheckpoint {
    pub checkpoint_id: String,
    pub parent_commit: String,
    pub summary: String,
    pub verified_tests_passed: bool,
    pub promoted: bool,
}

#[derive(Debug, Default)]
pub struct DreamCheckpointLedger {
    pub entries: Vec<DreamCheckpoint>,
}

impl DreamCheckpointLedger {
    pub fn record_dream(
        &mut self,
        id: impl Into<String>,
        parent: impl Into<String>,
        summary: impl Into<String>,
        verified: bool,
    ) {
        self.entries.push(DreamCheckpoint {
            checkpoint_id: id.into(),
            parent_commit: parent.into(),
            summary: summary.into(),
            verified_tests_passed: verified,
            promoted: false,
        });
    }

    pub fn promote_verified(&mut self, id: &str) -> Result<(), String> {
        let e = self
            .entries
            .iter_mut()
            .find(|x| x.checkpoint_id == id)
            .ok_or_else(|| "unknown dream checkpoint".to_string())?;
        if !e.verified_tests_passed {
            return Err("refused promotion of unverified dream checkpoint".into());
        }
        e.promoted = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polyglot_replication_transports_and_dream_checkpoint_promotion_gate() {
        assert_eq!(POLYGLOT_REPLICATION_TRANSPORTS.len(), 7);
        let mut ledger = DreamCheckpointLedger::default();
        ledger.record_dream("dr-1", "abc123", "refactor parser", true);
        ledger.record_dream("dr-2", "abc123", "untested patch", false);
        assert!(ledger.promote_verified("dr-1").is_ok());
        assert!(ledger.promote_verified("dr-2").is_err());
    }
}
