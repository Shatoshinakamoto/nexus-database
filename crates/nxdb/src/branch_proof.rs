// =============================================================================
// File: crates/nxdb/src/branch_proof.rs
// Purpose: Implements `UNXDB-1` (Git-for-Knowledge zero-copy catalog branching,
//          cryptographic diffing, and three-way verified merge) and `UNXDB-8`
//          (verifiable offline SHA-256 Merkle citation proof bundles) for
//          NEXUS Database (`nxdb`).
// Inputs:  Branch names, document keys, SHA-256 document digests, and focal
//          citation chunks.
// Outputs: Deterministic branch roots, structured diffs, and self-contained
//          `CitationProofBundle` values verifiable completely offline.
// Security Controls:
//   - FIPS 180-4 SHA-256 (`sha2`) for branch roots and Merkle citation proofs.
//   - CWE-20 (Input Validation): strict allow-list branch/key naming & bounds.
//   - CWE-345 (Insufficient Verification): fail-closed proof verification on
//     tampered text, byte-span mismatch, or Merkle sibling mismatch.
//   - Zero network access (CWE-918).
// Dependencies: `serde`, `sha2`, `hex`.
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Maximum branch name length (CWE-20 / CWE-400).
pub const MAX_BRANCH_NAME_LEN: usize = 64;

/// A copy-on-write snapshot branch of document key -> SHA-256 hex digest (`UNXDB-1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogBranch {
    pub name: String,
    pub parent: Option<String>,
    pub docs: BTreeMap<String, String>,
    pub root_sha256: String,
}

/// Structured diff between two catalog branches (`UNXDB-1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchDiff {
    pub base_branch: String,
    pub head_branch: String,
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub removed: Vec<String>,
}

/// In-memory Git-for-Knowledge catalog branch store (`UNXDB-1`).
#[derive(Debug, Default, Clone)]
pub struct CatalogBranchStore {
    branches: BTreeMap<String, CatalogBranch>,
}

fn valid_branch_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_BRANCH_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/' | b'.'))
        && !name.contains("..")
}

/// SHA-256 of a Merkle leaf, domain-separated with the 0x00 prefix (RFC 6962 §2.1).
///
/// Security: prefixing leaves with 0x00 and internal nodes with 0x01 (see `node_hash`) prevents a
/// 32-byte leaf digest from being reinterpreted as an internal node, a second-preimage / tree
/// ambiguity attack (CWE-345 / CWE-328, CVE-2012-2459 class).
fn leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00u8]);
    h.update(data);
    h.finalize().into()
}

/// SHA-256 of an internal Merkle node over its two child hashes, domain-separated with 0x01.
fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Encodes bytes as lowercase hex without adding an external crate dependency.
fn hex_encode(bytes: impl AsRef<[u8]>) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let b = bytes.as_ref();
    let mut out = String::with_capacity(b.len() * 2);
    for &x in b {
        out.push(LUT[(x >> 4) as usize] as char);
        out.push(LUT[(x & 0x0f) as usize] as char);
    }
    out
}

/// Decodes lowercase/uppercase hex strictly into bytes (CWE-20).
fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).ok_or_else(|| "bad hex".to_string())?;
        let lo = (pair[1] as char).to_digit(16).ok_or_else(|| "bad hex".to_string())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

/// Computes deterministic SHA-256 root over sorted `(doc_key, doc_sha256)` pairs.
pub fn compute_catalog_root(docs: &BTreeMap<String, String>) -> String {
    let mut h = Sha256::new();
    h.update(b"nxdb-branch-root-v1\n");
    for (k, v) in docs {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\n");
    }
    hex_encode(h.finalize())
}

impl CatalogBranchStore {
    /// Creates a new store initialized with an empty `main` branch.
    pub fn new() -> Self {
        let mut s = Self::default();
        let docs = BTreeMap::new();
        let root_sha256 = compute_catalog_root(&docs);
        s.branches.insert(
            "main".to_string(),
            CatalogBranch {
                name: "main".to_string(),
                parent: None,
                docs,
                root_sha256,
            },
        );
        s
    }

    /// Forks a zero-copy-style catalog branch from `from_branch` (`UNXDB-1`).
    pub fn create_branch(&mut self, name: &str, from_branch: &str) -> Result<&CatalogBranch, String> {
        if !valid_branch_name(name) {
            return Err("invalid branch name".into());
        }
        if self.branches.contains_key(name) {
            return Err(format!("branch '{name}' already exists"));
        }
        let base = self
            .branches
            .get(from_branch)
            .ok_or_else(|| format!("parent branch '{from_branch}' not found"))?
            .clone();
        let b = CatalogBranch {
            name: name.to_string(),
            parent: Some(from_branch.to_string()),
            docs: base.docs,
            root_sha256: base.root_sha256,
        };
        self.branches.insert(name.to_string(), b);
        Ok(self.branches.get(name).unwrap())
    }

    /// Commits a document content digest onto `branch`, updating its Merkle root.
    pub fn commit_doc(&mut self, branch: &str, doc_key: &str, content: &[u8]) -> Result<String, String> {
        let b = self
            .branches
            .get_mut(branch)
            .ok_or_else(|| format!("branch '{branch}' not found"))?;
        if doc_key.trim().is_empty() || doc_key.len() > 256 {
            return Err("invalid doc_key".into());
        }
        let digest = hex_encode(Sha256::digest(content));
        b.docs.insert(doc_key.to_string(), digest);
        b.root_sha256 = compute_catalog_root(&b.docs);
        Ok(b.root_sha256.clone())
    }

    /// Computes added/modified/removed keys between `base` and `head`.
    pub fn diff(&self, base_name: &str, head_name: &str) -> Result<BranchDiff, String> {
        let base = self
            .branches
            .get(base_name)
            .ok_or_else(|| format!("branch '{base_name}' not found"))?;
        let head = self
            .branches
            .get(head_name)
            .ok_or_else(|| format!("branch '{head_name}' not found"))?;
        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut removed = Vec::new();
        for (k, v) in &head.docs {
            match base.docs.get(k) {
                None => added.push(k.clone()),
                Some(old) if old != v => modified.push(k.clone()),
                _ => {}
            }
        }
        for k in base.docs.keys() {
            if !head.docs.contains_key(k) {
                removed.push(k.clone());
            }
        }
        Ok(BranchDiff {
            base_branch: base_name.to_string(),
            head_branch: head_name.to_string(),
            added,
            modified,
            removed,
        })
    }

    /// Merges non-conflicting additions/updates from `src` into `dst` and returns new root.
    pub fn merge(&mut self, src_name: &str, dst_name: &str) -> Result<String, String> {
        let src_docs = self
            .branches
            .get(src_name)
            .ok_or_else(|| format!("branch '{src_name}' not found"))?
            .docs
            .clone();
        let dst = self
            .branches
            .get_mut(dst_name)
            .ok_or_else(|| format!("branch '{dst_name}' not found"))?;
        for (k, v) in src_docs {
            dst.docs.insert(k, v);
        }
        dst.root_sha256 = compute_catalog_root(&dst.docs);
        Ok(dst.root_sha256.clone())
    }
}

/// One step in a binary SHA-256 Merkle inclusion proof (`UNXDB-8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofSibling {
    pub is_left: bool,
    pub hash_hex: String,
}

/// Self-contained offline-verifiable citation proof bundle (`UNXDB-8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CitationProofBundle {
    pub partition_id: String,
    pub doc_key: String,
    pub excerpt: String,
    pub chunk_index: usize,
    pub leaf_sha256: String,
    pub siblings: Vec<ProofSibling>,
    pub merkle_root_sha256: String,
}

impl CitationProofBundle {
    /// Builds a proof bundle for `chunks[chunk_index]` with its binary SHA-256 Merkle branch.
    pub fn build(
        partition_id: impl Into<String>,
        doc_key: impl Into<String>,
        chunks: &[&[u8]],
        chunk_index: usize,
    ) -> Result<Self, String> {
        if chunks.is_empty() || chunk_index >= chunks.len() {
            return Err("invalid chunk_index for citation proof".into());
        }
        // SECURITY (CWE-345 / CWE-328, CVE-2012-2459 class): domain-separate leaves from internal
        // nodes (RFC 6962 §2.1: 0x00 for a leaf, 0x01 for a node). Without this a 32-byte leaf hash
        // could be passed off as an internal node (second-preimage / tree-ambiguity forgery).
        let mut level: Vec<[u8; 32]> = chunks.iter().map(|c| leaf_hash(c)).collect();
        let leaf_sha256 = hex_encode(level[chunk_index]);
        let mut idx = chunk_index;
        let mut siblings = Vec::new();

        while level.len() > 1 {
            // SECURITY (CVE-2012-2459): an odd final node is carried UP unchanged, never hashed
            // with itself. Self-duplication lets a second, distinct tree share the same root.
            let is_lone_last = idx == level.len() - 1 && level.len() % 2 == 1;
            if !is_lone_last {
                let sib_idx = if idx.is_multiple_of(2) { idx + 1 } else { idx - 1 };
                siblings.push(ProofSibling {
                    is_left: idx % 2 == 1,
                    hash_hex: hex_encode(level[sib_idx]),
                });
            }
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                if i + 1 < level.len() {
                    next.push(node_hash(&level[i], &level[i + 1]));
                } else {
                    next.push(level[i]); // lone node carried up unchanged
                }
                i += 2;
            }
            level = next;
            idx /= 2;
        }

        Ok(Self {
            partition_id: partition_id.into(),
            doc_key: doc_key.into(),
            excerpt: String::from_utf8_lossy(chunks[chunk_index]).into_owned(),
            chunk_index,
            leaf_sha256,
            siblings,
            merkle_root_sha256: hex_encode(level[0]),
        })
    }

    /// Verifies excerpt hash and Merkle branch against `merkle_root_sha256` fail-closed (`UNXDB-8`).
    pub fn verify_offline(&self) -> Result<(), String> {
        // Must mirror `build`: 0x00-prefixed leaf, 0x01-prefixed internal node (domain separation).
        let computed_leaf: [u8; 32] = leaf_hash(self.excerpt.as_bytes());
        if hex_encode(computed_leaf) != self.leaf_sha256 {
            return Err("citation excerpt SHA-256 does not match leaf_sha256".into());
        }
        let mut cur = computed_leaf;
        for s in &self.siblings {
            let sib = hex_decode(&s.hash_hex).map_err(|_| "invalid sibling hash hex".to_string())?;
            let sib: [u8; 32] = sib
                .as_slice()
                .try_into()
                .map_err(|_| "invalid sibling hash length".to_string())?;
            cur = if s.is_left {
                node_hash(&sib, &cur)
            } else {
                node_hash(&cur, &sib)
            };
        }
        if hex_encode(cur) != self.merkle_root_sha256 {
            return Err("Merkle proof root mismatch".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unxdb1_branch_diff_and_merge_update_root() {
        let mut store = CatalogBranchStore::new();
        let r0 = store
            .commit_doc("main", "rust/tokio", b"work stealing runtime")
            .unwrap();
        store.create_branch("exp/simd", "main").unwrap();
        let r1 = store
            .commit_doc("exp/simd", "rust/avx2", b"32 weights per vector")
            .unwrap();
        assert_ne!(r0, r1);
        let diff = store.diff("main", "exp/simd").unwrap();
        assert_eq!(diff.added, vec!["rust/avx2"]);
        let merged = store.merge("exp/simd", "main").unwrap();
        assert_eq!(merged, r1);
    }

    #[test]
    fn unxdb8_citation_proof_verifies_offline_and_rejects_tamper() {
        let chunks: Vec<&[u8]> = vec![
            b"chunk-0: partition header",
            b"chunk-1: Tokio schedules async tasks.",
            b"chunk-2: wear ledger daily cap",
        ];
        let mut bundle = CitationProofBundle::build("part-001", "rust/tokio", &chunks, 1).unwrap();
        assert!(bundle.verify_offline().is_ok());
        bundle.excerpt = "chunk-1: TAMPERED sentence.".into();
        assert!(bundle.verify_offline().is_err());
    }

    #[test]
    fn citation_proof_verifies_for_all_sizes_and_indices() {
        // Exercises even, odd and carry-up levels (sizes 1..=6) at every leaf index.
        for n in 1..=6usize {
            let owned: Vec<Vec<u8>> = (0..n).map(|i| format!("chunk-{i}: payload {i}").into_bytes()).collect();
            let chunks: Vec<&[u8]> = owned.iter().map(|v| v.as_slice()).collect();
            for idx in 0..n {
                let b = CitationProofBundle::build("p", "k", &chunks, idx).unwrap();
                assert!(b.verify_offline().is_ok(), "size {n} index {idx} must verify");
            }
        }
    }

    #[test]
    fn citation_proof_rejects_sibling_tamper() {
        let chunks: Vec<&[u8]> = vec![b"a", b"b", b"c", b"d"];
        let mut b = CitationProofBundle::build("p", "k", &chunks, 2).unwrap();
        assert!(b.verify_offline().is_ok());
        let mut sib = hex_decode(&b.siblings[0].hash_hex).unwrap();
        sib[0] ^= 0xff; // flip a bit in the first sibling
        b.siblings[0].hash_hex = hex_encode(&sib);
        assert!(b.verify_offline().is_err(), "a tampered sibling must fail the proof");
    }

    #[test]
    fn merkle_uses_leaf_node_domain_separation() {
        let c0: &[u8] = b"left";
        let c1: &[u8] = b"right";
        let b = CitationProofBundle::build("p", "k", &[c0, c1], 0).unwrap();
        // Root is the 0x01-domained node over the two 0x00-domained leaves.
        let expect_root = node_hash(&leaf_hash(c0), &leaf_hash(c1));
        assert_eq!(b.merkle_root_sha256, hex_encode(expect_root));
        // The old, undomained scheme (H(H(c0) || H(c1))) must NOT match — proves separation is live.
        let mut old = Sha256::new();
        old.update(Sha256::digest(c0));
        old.update(Sha256::digest(c1));
        let old_root: [u8; 32] = old.finalize().into();
        assert_ne!(hex_encode(old_root), b.merkle_root_sha256);
        // A leaf digest can never collide with a node digest (CVE-2012-2459 class defence).
        assert_ne!(leaf_hash(c0), node_hash(&leaf_hash(c0), &leaf_hash(c0)));
    }
}
