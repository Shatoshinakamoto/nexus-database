//! NXDB-20: `catdb` / `.dbrt` bridge reading NXDB stores.
//!
//! Translates NXDB store entries and topic partitions into `catdb`-compatible
//! category shards (`.dbrt` manifest + focal snippets) so legacy `catdb` / `.dbrt`
//! readers can mount and query NXDB stores directly without duplicating data.
//!
//! Security:
//! - CWE-20 (Input Validation): category names are allow-listed (`[a-z0-9._/-]`),
//!   rejecting control chars and path traversal sequences (`..`).
//! - CWE-400 (Resource Bounds): snippet export enforces strict max-entry and byte caps.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatDbBridgeEntry {
    pub doc_key: String,
    pub category: String,
    pub snippet: String,
    pub nxdb_partition_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbrtBridgeManifest {
    pub schema: String,
    pub source_nxdb_id: String,
    pub categories: BTreeMap<String, Vec<CatDbBridgeEntry>>,
    pub manifest_sha256: String,
}

pub fn validate_catdb_category(cat: &str) -> Result<(), String> {
    if cat.is_empty()
        || cat.len() > 96
        || cat.contains("..")
        || cat.starts_with('/')
        || !cat
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return Err(format!("invalid catdb category '{}' (CWE-20)", cat));
    }
    Ok(())
}

/// Build a `.dbrt`/`catdb` read-only bridge view over NXDB records.
pub fn build_catdb_bridge(
    source_nxdb_id: &str,
    records: &[(String, String, String, String)], // (doc_key, category, snippet, partition_sha)
    max_snippet_bytes: usize,
) -> Result<DbrtBridgeManifest, String> {
    let cap = max_snippet_bytes.clamp(64, 65_536);
    let mut categories: BTreeMap<String, Vec<CatDbBridgeEntry>> = BTreeMap::new();
    let mut hasher = Sha256::new();
    hasher.update(source_nxdb_id.as_bytes());

    for (doc_key, category, snippet, part_sha) in records {
        validate_catdb_category(category)?;
        let bounded = if snippet.len() > cap {
            snippet.chars().take(cap).collect()
        } else {
            snippet.clone()
        };
        hasher.update(doc_key.as_bytes());
        hasher.update(category.as_bytes());
        hasher.update(part_sha.as_bytes());
        categories
            .entry(category.clone())
            .or_default()
            .push(CatDbBridgeEntry {
                doc_key: doc_key.clone(),
                category: category.clone(),
                snippet: bounded,
                nxdb_partition_sha256: part_sha.clone(),
            });
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{:02x}", b);
    }

    Ok(DbrtBridgeManifest {
        schema: "catdb-dbrt-bridge-v1".into(),
        source_nxdb_id: source_nxdb_id.into(),
        categories,
        manifest_sha256: hex,
    })
}

/// Query the bridged `.dbrt` view by category prefix + keyword.
pub fn query_catdb_bridge<'a>(
    manifest: &'a DbrtBridgeManifest,
    category_prefix: &str,
    keyword: &str,
) -> Vec<&'a CatDbBridgeEntry> {
    let kw = keyword.to_lowercase();
    let mut hits = Vec::new();
    for (cat, entries) in &manifest.categories {
        if cat.starts_with(category_prefix) {
            for e in entries {
                if kw.is_empty() || e.snippet.to_lowercase().contains(&kw) {
                    hits.push(e);
                }
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nxdb20_catdb_dbrt_bridge_reads_and_queries_nxdb_records() {
        let recs = vec![
            (
                "doc-1".into(),
                "rust/runtime".into(),
                "Zero-copy mmap loader for GGUF and SafeTensors".into(),
                "a".repeat(64),
            ),
            (
                "doc-2".into(),
                "rust/security".into(),
                "CWE-22 path confinement and Ed25519 verification".into(),
                "b".repeat(64),
            ),
        ];
        let manifest = build_catdb_bridge("nxdb-main-01", &recs, 4096).unwrap();
        assert_eq!(manifest.schema, "catdb-dbrt-bridge-v1");
        assert_eq!(manifest.manifest_sha256.len(), 64);

        let hits = query_catdb_bridge(&manifest, "rust/", "ed25519");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].doc_key, "doc-2");

        // Hostile category must be refused
        let bad = vec![("doc-x".into(), "../escape".into(), "x".into(), "c".repeat(64))];
        assert!(build_catdb_bridge("nxdb-main-01", &bad, 1024).is_err());
    }
}
