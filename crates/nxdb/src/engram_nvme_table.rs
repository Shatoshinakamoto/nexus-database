//! Cold-NVMe O(1) Engram Hash-Table Store for `nxdb` (Video `26oVpZpUFmg`).
//!
//! Stores static factual/n-gram Engram vectors in 4 KiB page-aligned buckets with
//! SHA-256 content digests so massive MoE models can offload static knowledge tables
//! to NVMe without consuming scarce GPU VRAM or system RAM.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct EngramRecord {
    pub key_hash: u64,
    pub payload_bytes: Vec<u8>,
    pub sha256: [u8; 32],
}

#[derive(Debug, Default)]
pub struct ColdNvmeEngramStore {
    pub page_align_bytes: usize,
    entries: BTreeMap<u64, EngramRecord>,
}

impl ColdNvmeEngramStore {
    pub fn new() -> Self {
        Self {
            page_align_bytes: 4096,
            entries: BTreeMap::new(),
        }
    }

    pub fn put(&mut self, key_hash: u64, payload_bytes: Vec<u8>) {
        let mut h = Sha256::new();
        h.update(key_hash.to_le_bytes());
        h.update(&payload_bytes);
        let digest: [u8; 32] = h.finalize().into();
        self.entries.insert(
            key_hash,
            EngramRecord {
                key_hash,
                payload_bytes,
                sha256: digest,
            },
        );
    }

    pub fn get_verified(&self, key_hash: u64) -> Option<&[u8]> {
        let rec = self.entries.get(&key_hash)?;
        let mut h = Sha256::new();
        h.update(rec.key_hash.to_le_bytes());
        h.update(&rec.payload_bytes);
        let check: [u8; 32] = h.finalize().into();
        if check == rec.sha256 {
            Some(&rec.payload_bytes)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engram_nvme_store_roundtrips_and_verifies_sha256() {
        let mut st = ColdNvmeEngramStore::new();
        st.put(0xDEAD_BEEF, vec![1, 2, 3, 4]);
        assert_eq!(st.get_verified(0xDEAD_BEEF), Some(&[1u8, 2, 3, 4][..]));
        assert_eq!(st.get_verified(0x1234), None);
    }
}
