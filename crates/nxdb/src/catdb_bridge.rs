//! NXDB-20: `catdb` / `.dbrt` bridge reading NXDB stores on disk.
//!
//! Translates NXDB store directories (`parts/pXXXXXX.nxdbp` chunk-verified partitions)
//! into `catdb`-compatible category shards (`.dbrt` manifest + focal snippets) and
//! persists/verifies `.dbrt` bridge manifests on disk so legacy `catdb` / `.dbrt`
//! readers can mount and query NXDB stores directly without duplicating data.
//!
//! Security Controls:
//! - CWE-20 (Input Validation): category names are allow-listed (`[a-z0-9._/-]`),
//!   rejecting control chars and path traversal sequences (`..`).
//! - CWE-22 (Path Traversal): partition filenames in `parts/` are strictly matched
//!   against `p` + 6 ASCII digits + `.nxdbp`; paths with `..` are rejected.
//! - NIST SI-7 / CWE-345 (Data Authenticity): every partition is read through
//!   `PartitionReader` (Merkle root + per-chunk SHA-256 verified). A persisted
//!   `.dbrt` manifest's `manifest_sha256` is an UNKEYED digest: it catches accidental
//!   corruption only, since anyone who edits the file can recompute it (audit
//!   2026-12-19). Since schema v2 (2026-12-26) it covers every field, each with its
//!   length; that of v1 left the excerpts out. Both are read, v2 is written. Authenticity comes from `verify_against_store` (`catdb-bridge query
//!   --store DIR`): every entry must name a verified partition root of that store and
//!   carry a prefix of that partition's document text.
//! - CWE-400 (Resource Bounds): snippet export enforces strict max-entry (`100,000`)
//!   and byte caps (`64 MiB`, for the writer as for the reader).

use crate::partition::PartitionReader;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Component, Path};

pub const MAX_BRIDGE_DOCS: usize = 100_000;
pub const MAX_BRIDGE_JSON_BYTES: u64 = 64 << 20;
/// Schema that is written.
pub const BRIDGE_SCHEMA: &str = "catdb-dbrt-bridge-v2";
/// Schema of files from before 2026-12-26: still read, but its digest says nothing about the excerpts.
const BRIDGE_SCHEMA_V1: &str = "catdb-dbrt-bridge-v1";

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

fn sanitize_leaf_to_category(raw_leaf: &str) -> String {
    let mut out = String::with_capacity(raw_leaf.len().min(96));
    for ch in raw_leaf.trim().trim_matches('/').chars() {
        if out.len() >= 96 {
            break;
        }
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || matches!(lower, '.' | '_' | '-' | '/') {
            out.push(lower);
        } else if lower.is_whitespace() {
            out.push('_');
        }
    }
    while out.contains("..") {
        out = out.replace("..", "_");
    }
    if out.is_empty() || validate_catdb_category(&out).is_err() {
        "general".into()
    } else {
        out
    }
}

/// Digest of a v2 manifest: every field with its length before it, so no text can move from one field to the next.
fn compute_manifest_digest(source_nxdb_id: &str, categories: &BTreeMap<String, Vec<CatDbBridgeEntry>>) -> String {
    let mut hasher = Sha256::new();
    let mut put = |b: &[u8]| {
        hasher.update((b.len() as u64).to_le_bytes());
        hasher.update(b);
    };
    put(BRIDGE_SCHEMA.as_bytes());
    put(source_nxdb_id.as_bytes());
    for (cat, entries) in categories {
        put(cat.as_bytes());
        put(&(entries.len() as u64).to_le_bytes());
        for e in entries {
            for field in [&e.doc_key, &e.category, &e.snippet, &e.nxdb_partition_sha256] {
                put(field.as_bytes());
            }
        }
    }
    crate::partition::hex(&hasher.finalize())
}

/// Digest of a v1 manifest: without the excerpts and without lengths.
fn compute_manifest_digest_v1(source_nxdb_id: &str, categories: &BTreeMap<String, Vec<CatDbBridgeEntry>>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"catdb-dbrt-bridge-v1:");
    hasher.update(source_nxdb_id.as_bytes());
    for (cat, entries) in categories {
        hasher.update(cat.as_bytes());
        for e in entries {
            hasher.update(e.doc_key.as_bytes());
            hasher.update(e.category.as_bytes());
            hasher.update(e.nxdb_partition_sha256.as_bytes());
        }
    }
    crate::partition::hex(&hasher.finalize())
}

/// The longest start of `text` with at most `max` bytes that ends between two characters.
fn cut(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Build a `.dbrt`/`catdb` read-only bridge view over NXDB records.
///
/// # Errors
/// More than 100,000 records, excerpts that together are over 64 MiB (no reader would open the file), or a category name
/// that is not allowed.
pub fn build_catdb_bridge(
    source_nxdb_id: &str,
    records: &[(String, String, String, String)], // (doc_key, category, snippet, partition_sha)
    max_snippet_bytes: usize,
) -> Result<DbrtBridgeManifest, String> {
    if records.len() > MAX_BRIDGE_DOCS {
        return Err("catdb bridge exceeded 100,000 record cap (CWE-400)".into());
    }
    let cap = max_snippet_bytes.clamp(64, 65_536);
    let mut categories: BTreeMap<String, Vec<CatDbBridgeEntry>> = BTreeMap::new();
    let mut total = 0u64;

    for (doc_key, category, snippet, part_sha) in records {
        validate_catdb_category(category)?;
        let bounded = cut(snippet, cap).to_string();
        // SECURITY: counted before the file is put together in memory (CWE-400).
        total += bounded.len() as u64;
        if total > MAX_BRIDGE_JSON_BYTES {
            return Err(too_large());
        }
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

    let hex = compute_manifest_digest(source_nxdb_id, &categories);
    Ok(DbrtBridgeManifest {
        schema: BRIDGE_SCHEMA.into(),
        source_nxdb_id: source_nxdb_id.into(),
        categories,
        manifest_sha256: hex,
    })
}

/// The message for a manifest over the limit that every reader has.
fn too_large() -> String {
    "the excerpts are over the 64 MiB that a bridge file may have: use a smaller --max-snippet; nothing was written".into()
}

fn is_allowlisted_part_filename(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 13
        && bytes[0] == b'p'
        && bytes[1..7].iter().all(|b| b.is_ascii_digit())
        && &bytes[7..] == b".nxdbp"
}

/// Read a real on-disk NXDB store directory (`<store_dir>/parts/pXXXXXX.nxdbp`),
/// Merkle-verify every partition chunk via `PartitionReader`, and export a `DbrtBridgeManifest`.
///
/// # Errors
/// As [`store_records`]; a partition that is not in `parts/` because of its tier: an export without it would look complete.
pub fn bridge_nxdb_store_dir(
    store_dir: &Path,
    max_snippet_bytes: usize,
) -> Result<DbrtBridgeManifest, String> {
    crate::store::tiers::refuse_if_tiered(store_dir)?;
    let records = store_records(store_dir)?;
    let source_id = store_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("nxdb-store");
    build_catdb_bridge(source_id, &records, max_snippet_bytes)
}

/// Every document in `parts/` with its whole text: (key, category, text, Merkle root of its partition). A partition on the
/// warm or archive tier is not read: the caller decides what that means.
///
/// # Errors
/// A partition that does not verify.
fn store_records(store_dir: &Path) -> Result<Vec<(String, String, String, String)>, String> {
    if store_dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("refused store_dir containing '..' traversal (CWE-22)".into());
    }
    let parts_dir = store_dir.join("parts");
    if !parts_dir.is_dir() {
        return Err("store_dir has no parts/ folder".into());
    }
    let mut part_files: Vec<String> = Vec::new();
    let rd = std::fs::read_dir(&parts_dir).map_err(|_| "cannot read parts/ folder".to_string())?;
    for entry in rd {
        let entry = entry.map_err(|_| "error reading parts/ entry".to_string())?;
        if let Some(name) = entry.file_name().to_str() {
            if is_allowlisted_part_filename(name) {
                part_files.push(name.to_string());
            }
        }
    }
    part_files.sort();

    let mut records: Vec<(String, String, String, String)> = Vec::new();
    for fname in &part_files {
        let ppath = parts_dir.join(fname);
        let mut reader = PartitionReader::open(&ppath)
            .map_err(|e| format!("partition {fname} failed verification: {e}"))?;
        let root_hex = reader.manifest().root.clone();
        let category = reader
            .manifest()
            .attrs
            .get("leaf")
            .map(|s| sanitize_leaf_to_category(s))
            .unwrap_or_else(|| "general".into());

        if reader.segment("docs/jsonl").is_some() {
            let mut raw = Vec::new();
            reader
                .copy_segment("docs/jsonl", &mut raw)
                .map_err(|e| format!("partition {fname} docs/jsonl integrity error: {e}"))?;
            let text = std::str::from_utf8(&raw)
                .map_err(|_| format!("partition {fname} docs/jsonl is not UTF-8"))?;
            for (line_idx, line) in text.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                if records.len() >= MAX_BRIDGE_DOCS {
                    return Err("catdb bridge exceeded 100,000 document cap (CWE-400)".into());
                }
                let val: serde_json::Value = serde_json::from_str(line)
                    .map_err(|_| format!("partition {fname} has malformed JSONL row"))?;
                let doc_key = match val.get("id") {
                    Some(serde_json::Value::Number(n)) => format!("doc-{n}"),
                    Some(serde_json::Value::String(s)) => s.clone(),
                    _ => format!("{fname}-row-{line_idx}"),
                };
                let snippet = val
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                records.push((doc_key, category.clone(), snippet, root_hex.clone()));
            }
        }
    }

    Ok(records)
}

impl DbrtBridgeManifest {
    /// Atomically write the `.dbrt` JSON bridge manifest to disk (temp + fsync + rename, CWE-367). One that
    /// [`DbrtBridgeManifest::load_from_path`] would refuse for its size is not written.
    pub fn save_atomic(&self, out_path: &Path) -> Result<(), String> {
        if out_path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err("refused output path containing '..' (CWE-22)".into());
        }
        let parent = out_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let payload = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        if payload.len() as u64 > MAX_BRIDGE_JSON_BYTES {
            return Err(too_large());
        }
        std::fs::create_dir_all(parent).map_err(|_| "cannot create output directory".to_string())?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = parent.join(format!(".dbrt_bridge.tmp.{}.{nanos}", std::process::id()));

        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|_| "cannot create temp manifest file".to_string())?;
        if f.write_all(&payload).is_err() || f.sync_all().is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err("failed writing dbrt bridge manifest".into());
        }
        drop(f);
        if std::fs::rename(&tmp, out_path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err("failed renaming dbrt bridge manifest".into());
        }
        Ok(())
    }

    /// Load and verify a `.dbrt` JSON bridge manifest from disk (verifying `manifest_sha256`, CWE-345).
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err("refused manifest path containing '..' (CWE-22)".into());
        }
        // SECURITY (CWE-367 TOCTOU / CWE-400): cap on the read, not on a prior metadata().len().
        use std::io::Read;
        let mut raw = String::new();
        std::fs::File::open(path)
            .map_err(|_| "cannot read manifest file".to_string())?
            .take(MAX_BRIDGE_JSON_BYTES + 1)
            .read_to_string(&mut raw)
            .map_err(|_| "cannot read manifest file".to_string())?;
        if raw.len() as u64 > MAX_BRIDGE_JSON_BYTES {
            return Err("manifest exceeds 64 MiB cap (CWE-400)".into());
        }
        let parsed: Self = serde_json::from_str(&raw).map_err(|_| "invalid dbrt bridge JSON".to_string())?;
        let digest = match parsed.schema.as_str() {
            BRIDGE_SCHEMA => compute_manifest_digest,
            BRIDGE_SCHEMA_V1 => compute_manifest_digest_v1,
            _ => return Err("unsupported dbrt bridge schema".into()),
        };
        for cat in parsed.categories.keys() {
            validate_catdb_category(cat)?;
        }
        let expected = digest(&parsed.source_nxdb_id, &parsed.categories);
        if expected != parsed.manifest_sha256 {
            return Err("dbrt bridge manifest SHA-256 integrity check failed (CWE-345)".into());
        }
        Ok(parsed)
    }
}

impl DbrtBridgeManifest {
    /// Checks this manifest against the NXDB store it claims to bridge: every entry must name the Merkle root of a
    /// partition of `store_dir` (each partition chunk-verified on read), its document key must exist there, and its
    /// snippet must be a prefix of that document's text in the same category. Returns the number of entries checked.
    ///
    /// # Errors
    /// The store cannot be read or verified, or an entry has no match (the first one is named by key). An entry of a
    /// partition that is on the warm or archive tier cannot be checked: the text then says how to bring it back.
    ///
    /// # Security
    /// Replaces trust in the unkeyed `manifest_sha256` with the store's own verified bytes (NIST SI-7, CWE-345).
    pub fn verify_against_store(&self, store_dir: &Path) -> Result<usize, String> {
        let truth = store_records(store_dir)?;
        let known: BTreeMap<(&str, &str), (&str, &str)> = truth
            .iter()
            .map(|(key, category, text, root)| ((root.as_str(), key.as_str()), (category.as_str(), text.as_str())))
            .collect();
        let mut n = 0usize;
        for (cat, entries) in &self.categories {
            for e in entries {
                let ok = &e.category == cat
                    && known
                        .get(&(e.nxdb_partition_sha256.as_str(), e.doc_key.as_str()))
                        .is_some_and(|(c, text)| *c == cat && text.starts_with(e.snippet.as_str()));
                if !ok {
                    if !truth.iter().any(|(_, _, _, root)| *root == e.nxdb_partition_sha256) {
                        crate::store::tiers::refuse_if_tiered(store_dir)
                            .map_err(|why| format!("bridge entry {:?} cannot be checked: {why}", e.doc_key))?;
                    }
                    // SECURITY: the key is store-derived text; Debug-quote it so it cannot inject lines (CWE-117).
                    return Err(format!("bridge entry {:?} does not match the store (CWE-345)", e.doc_key));
                }
                n += 1;
            }
        }
        Ok(n)
    }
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
    use crate::partition::{PartitionWriter, SegmentKind};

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
        assert_eq!(manifest.schema, BRIDGE_SCHEMA);
        assert_eq!(manifest.manifest_sha256.len(), 64);

        let hits = query_catdb_bridge(&manifest, "rust/", "ed25519");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].doc_key, "doc-2");

        // Hostile category must be refused
        let bad = vec![("doc-x".into(), "../escape".into(), "x".into(), "c".repeat(64))];
        assert!(build_catdb_bridge("nxdb-main-01", &bad, 1024).is_err());
    }

    #[test]
    fn nxdb20_bridges_real_on_disk_nxdb_partition_store_and_persists_verified_manifest() {
        let base = std::env::temp_dir().join(format!("nxdb_catdb_store_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let parts = base.join("parts");
        std::fs::create_dir_all(&parts).unwrap();

        let p0 = parts.join("p000000.nxdbp");
        let mut pw = PartitionWriter::create(&p0, 64 * 1024, 4096).unwrap();
        pw.set_attr("leaf", "systems/nvme_engram");
        let jsonl = b"{\"id\":101,\"text\":\"4 KiB page-aligned NVMe Engram hash lookup\"}\n\
                      {\"id\":102,\"text\":\"NorthPole on-chip SRAM bandwidth scheduler\"}\n";
        pw.add_segment(
            "docs/jsonl",
            SegmentKind::Table,
            BTreeMap::new(),
            &mut &jsonl[..],
            jsonl.len() as u64,
        )
        .unwrap();
        pw.finish().unwrap();

        let bridged = bridge_nxdb_store_dir(&base, 2048).unwrap();
        let out_manifest = base.join("bridged.dbrt.json");
        bridged.save_atomic(&out_manifest).unwrap();

        let reloaded = DbrtBridgeManifest::load_from_path(&out_manifest).unwrap();
        // Checked against the store itself: equal manifest passes; an edited snippet with a recomputed digest (which
        // the unkeyed digest cannot catch) is refused.
        assert!(reloaded.verify_against_store(&base).unwrap() > 0);
        let mut forged = reloaded.clone();
        let first = forged.categories.values_mut().next().unwrap().first_mut().unwrap();
        first.snippet = "forged text".into();
        forged.manifest_sha256 = compute_manifest_digest(&forged.source_nxdb_id, &forged.categories);
        assert!(forged.verify_against_store(&base).unwrap_err().contains("does not match"));
        let hits = query_catdb_bridge(&reloaded, "systems/", "northpole");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].doc_key, "doc-102");
        assert_eq!(hits[0].nxdb_partition_sha256.len(), 64);

        // A changed excerpt is noticed without the store, too; a file of the older schema can still be read.
        let changed = |m: &DbrtBridgeManifest, out: &str| {
            let mut m = m.clone();
            m.categories.values_mut().next().unwrap()[0].snippet.push('!');
            m.save_atomic(&base.join(out)).unwrap();
            DbrtBridgeManifest::load_from_path(&base.join(out))
        };
        assert!(changed(&reloaded, "v2.json").unwrap_err().contains("integrity"));
        let mut old = reloaded.clone();
        old.schema = BRIDGE_SCHEMA_V1.into();
        old.manifest_sha256 = compute_manifest_digest_v1(&old.source_nxdb_id, &old.categories);
        assert!(changed(&old, "v1.json").unwrap().verify_against_store(&base).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    /// The writer keeps to the limits of the reader, and an excerpt has at most the bytes asked for.
    #[test]
    fn a_bridge_file_that_no_reader_would_open_is_not_written() {
        let rec = |i: usize, text: String| (format!("doc-{i}"), "a".to_string(), text, "a".repeat(64));
        let m = build_catdb_bridge("s", &[rec(0, "é".repeat(100))], 65).unwrap();
        assert_eq!(m.categories["a"][0].snippet, "é".repeat(32));
        let many: Vec<_> = (0..1100).map(|i| rec(i, "x".repeat(65_536))).collect();
        assert!(build_catdb_bridge("s", &many, 65_536).unwrap_err().contains("--max-snippet"));
        assert!(build_catdb_bridge("s", &many, 4096).is_ok());
        // 40 MB of quotation marks take 80 MB in the file.
        let quotes: Vec<_> = (0..640).map(|i| rec(i, "\"".repeat(65_536))).collect();
        let m = build_catdb_bridge("s", &quotes, 65_536).unwrap();
        let out = std::env::temp_dir().join(format!("nxdb_bridge_big_{}.json", std::process::id()));
        assert!(m.save_atomic(&out).unwrap_err().contains("64 MiB") && !out.exists());
    }
}
