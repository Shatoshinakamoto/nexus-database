//! Decentralized Merkle Partition Auto-Discovery with Centralized Fallback
//! (Mutual Opt-In) and Ecosystem Ingestion Connector Registry (`MarkItDown`,
//! `Repomix`, `Firecrawl`, `AnyDoc`, `Unlimited-OCR`, `Obsidian Skills`).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NxdbDiscoveryConsent {
    pub discoverable_on_decentralized_mesh: bool,
    pub discoverable_by_central_directory: bool,
    pub allow_central_fallback: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NxdbSyncChannel {
    DecentralizedMerkleGossip,
    LanReplicaPeer,
    CentralCatalogBridge,
}

pub fn select_nxdb_sync_channels(
    consent: NxdbDiscoveryConsent,
    mesh_online: bool,
    lan_online: bool,
    central_online: bool,
) -> Vec<NxdbSyncChannel> {
    let mut out = Vec::new();
    if consent.discoverable_on_decentralized_mesh && mesh_online {
        out.push(NxdbSyncChannel::DecentralizedMerkleGossip);
    }
    if consent.discoverable_on_decentralized_mesh && lan_online {
        out.push(NxdbSyncChannel::LanReplicaPeer);
    }
    if consent.discoverable_by_central_directory && consent.allow_central_fallback && central_online {
        out.push(NxdbSyncChannel::CentralCatalogBridge);
    }
    out
}

pub const SUPPORTED_ECOSYSTEM_INGESTORS: &[&str] = &[
    "markitdown",
    "repomix",
    "firecrawl",
    "anydoc",
    "unlimited-ocr",
    "obsidian-skills",
    "rea-binary-inspector",
    "git-forge-crawler",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nxdb_decentralized_first_sync_respects_mutual_opt_in_and_fallback() {
        let dec = NxdbDiscoveryConsent {
            discoverable_on_decentralized_mesh: true,
            discoverable_by_central_directory: false,
            allow_central_fallback: false,
        };
        let ch = select_nxdb_sync_channels(dec, true, true, true);
        assert_eq!(
            ch,
            vec![
                NxdbSyncChannel::DecentralizedMerkleGossip,
                NxdbSyncChannel::LanReplicaPeer
            ]
        );

        // Failsafe fallback to central when mesh/LAN are down and both sides opted in
        let mutual = NxdbDiscoveryConsent {
            discoverable_on_decentralized_mesh: true,
            discoverable_by_central_directory: true,
            allow_central_fallback: true,
        };
        let fallback = select_nxdb_sync_channels(mutual, false, false, true);
        assert_eq!(fallback, vec![NxdbSyncChannel::CentralCatalogBridge]);
        assert!(SUPPORTED_ECOSYSTEM_INGESTORS.len() >= 8);
    }
}
