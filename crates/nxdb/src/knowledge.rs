// =============================================================================
// File: crates/nxdb/src/knowledge.rs
// Purpose: NXDB-30 (episodic consolidation loop within wear budget),
//          NXDB-33 (versioned documentation partitions by library & version),
//          NXDB-43 (routed MCP/OpenAI tool cards & TTL-cached tool results).
// Inputs:  store root, episodes, docs (lib, version), tool schemas & results.
// Outputs: ConsolidationReport, versioned doc lookups, routed tools, cached hits.
// Security:
//   - CWE-22: all library/version/tool ids are strictly `[A-Za-z0-9._-]`.
//   - NIST SI-7: all persisted payloads live in verified `.nxdbp` partitions.
// =============================================================================

use crate::partition::{hex, PartitionReader, PartitionWriter, SegmentKind, MAX_MANIFEST_BYTES};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && id != "."
        && id != ".."
}

fn write_seg(path: &Path, seg: &str, kind: SegmentKind, attr_k: &str, attr_v: &str, data: &[u8]) -> Result<(), String> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let len = data.len() as u64;
    let cb = (1u64 << 20).max(len);
    let mut w = PartitionWriter::create_replacing(path, cb, 65_536u64.min(MAX_MANIFEST_BYTES))
        .map_err(|e| e.to_string())?;
    w.set_attr(attr_k, attr_v);
    let mut cur = Cursor::new(data);
    w.add_segment(seg, kind, BTreeMap::new(), &mut cur, len)
        .map_err(|e| e.to_string())?;
    w.finish().map_err(|e| e.to_string())?;
    Ok(())
}

fn read_seg(path: &Path, seg: &str, max_len: u64) -> Result<Vec<u8>, String> {
    let mut r = PartitionReader::open(path).map_err(|e| e.to_string())?;
    let len = r.segment(seg).ok_or("missing segment")?.length;
    r.read_range(seg, 0, len, max_len).map_err(|e| e.to_string())
}

// -----------------------------------------------------------------------------
// NXDB-30: Consolidation loop (confirmed episodes -> long-term within wear budget)
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Episode {
    pub id: String,
    pub topic: String,
    pub text: String,
    pub confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidationReport {
    pub merged: usize,
    pub skipped_unconfirmed: usize,
    pub skipped_budget: usize,
    pub bytes_written: u64,
}

pub struct EpisodicConsolidator {
    root: PathBuf,
}

impl EpisodicConsolidator {
    pub fn open(root: &Path) -> Result<Self, String> {
        fs::create_dir_all(root.join("episodes")).map_err(|e| e.to_string())?;
        Ok(Self { root: root.to_path_buf() })
    }

    pub fn stage(&self, ep: &Episode) -> Result<(), String> {
        if !valid_id(&ep.id) {
            return Err("invalid episode id".into());
        }
        let p = self.root.join("episodes").join(format!("{}.json", ep.id));
        fs::write(p, serde_json::to_vec(ep).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
    }

    pub fn consolidated(&self) -> Result<Vec<Episode>, String> {
        let p = self.root.join("consolidated.nxdbp");
        if !p.is_file() {
            return Ok(Vec::new());
        }
        let bytes = read_seg(&p, "memory/consolidated", 16 << 20)?;
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())
    }

    /// Merges confirmed episodes into `consolidated.nxdbp` within `wear_budget_bytes`,
    /// removing merged staging files. Unconfirmed episodes stay staged.
    pub fn consolidate(&self, wear_budget_bytes: u64) -> Result<ConsolidationReport, String> {
        let mut merged_list = self.consolidated()?;
        let mut entries: Vec<_> = fs::read_dir(self.root.join("episodes"))
            .map_err(|e| e.to_string())?
            .filter_map(|e| e.ok())
            .collect();
        entries.sort_by_key(|e| e.file_name());

        let mut rep = ConsolidationReport {
            merged: 0,
            skipped_unconfirmed: 0,
            skipped_budget: 0,
            bytes_written: 0,
        };
        let mut remaining = wear_budget_bytes;
        let mut to_remove = Vec::new();

        for ent in entries {
            let p = ent.path();
            if p.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            let ep: Episode = serde_json::from_slice(&fs::read(&p).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            if !ep.confirmed {
                rep.skipped_unconfirmed += 1;
                continue;
            }
            let cost = ep.text.len() as u64 + 64;
            if cost > remaining {
                rep.skipped_budget += 1;
                continue;
            }
            remaining -= cost;
            rep.bytes_written += cost;
            merged_list.push(ep);
            to_remove.push(p);
            rep.merged += 1;
        }
        if rep.merged > 0 {
            let raw = serde_json::to_vec(&merged_list).map_err(|e| e.to_string())?;
            write_seg(
                &self.root.join("consolidated.nxdbp"),
                "memory/consolidated",
                SegmentKind::Meta,
                "nxdb_kind",
                "consolidated",
                &raw,
            )?;
            for p in to_remove {
                let _ = fs::remove_file(p);
            }
        }
        Ok(rep)
    }
}

// -----------------------------------------------------------------------------
// NXDB-33: Versioned documentation partitions (library, version)
// -----------------------------------------------------------------------------

pub struct DocVersionStore {
    root: PathBuf,
}

impl DocVersionStore {
    pub fn open(root: &Path) -> Result<Self, String> {
        fs::create_dir_all(root.join("docs_v")).map_err(|e| e.to_string())?;
        Ok(Self { root: root.to_path_buf() })
    }

    pub fn put(&self, library: &str, version: &str, pages: &[(&str, &str)]) -> Result<PathBuf, String> {
        if !valid_id(library) || !valid_id(version) {
            return Err("invalid library or version".into());
        }
        let map: BTreeMap<String, String> = pages.iter().map(|&(k, v)| (k.to_string(), v.to_string())).collect();
        let bytes = serde_json::to_vec(&map).map_err(|e| e.to_string())?;
        let p = self.root.join("docs_v").join(format!("{library}@{version}.nxdbp"));
        write_seg(&p, "docs/pages", SegmentKind::Meta, "lib_ver", &format!("{library}@{version}"), &bytes)?;
        Ok(p)
    }

    pub fn query(&self, library: &str, version: &str, q: &str) -> Result<Vec<(String, String)>, String> {
        if !valid_id(library) || !valid_id(version) {
            return Err("invalid library or version".into());
        }
        let p = self.root.join("docs_v").join(format!("{library}@{version}.nxdbp"));
        let bytes = read_seg(&p, "docs/pages", 32 << 20)?;
        let map: BTreeMap<String, String> = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let low = q.to_ascii_lowercase();
        Ok(map
            .into_iter()
            .filter(|(k, v)| k.to_ascii_lowercase().contains(&low) || v.to_ascii_lowercase().contains(&low))
            .collect())
    }
}

// -----------------------------------------------------------------------------
// NXDB-43: Tool cards as `tool` partitions + TTL-cached tool results
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCard {
    pub name: String,
    pub description: String,
    pub tags: Vec<String>,
    pub schema_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedToolResult {
    expires_ms: u64,
    output: String,
}

pub struct ToolRouter {
    root: PathBuf,
}

impl ToolRouter {
    pub fn open(root: &Path) -> Result<Self, String> {
        fs::create_dir_all(root.join("tools")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("tool_cache")).map_err(|e| e.to_string())?;
        Ok(Self { root: root.to_path_buf() })
    }

    pub fn register_tool(&self, card: &ToolCard) -> Result<(), String> {
        if !valid_id(&card.name) {
            return Err("invalid tool name".into());
        }
        let p = self.root.join("tools").join(format!("{}.nxdbp", card.name));
        let bytes = serde_json::to_vec(card).map_err(|e| e.to_string())?;
        write_seg(&p, "tool/card", SegmentKind::Tool, "tool_name", &card.name, &bytes)
    }

    /// Routes only the tool cards matching `request` keywords.
    pub fn route(&self, request: &str, limit: usize) -> Result<Vec<ToolCard>, String> {
        let low = request.to_ascii_lowercase();
        let terms: Vec<&str> = low.split(|c: char| !c.is_alphanumeric() && c != '_').filter(|t| t.len() >= 2).collect();
        let mut scored: Vec<(usize, ToolCard)> = Vec::new();
        for ent in fs::read_dir(self.root.join("tools")).map_err(|e| e.to_string())? {
            let p = ent.map_err(|e| e.to_string())?.path();
            if p.extension().and_then(|x| x.to_str()) != Some("nxdbp") {
                continue;
            }
            let bytes = read_seg(&p, "tool/card", 1 << 20)?;
            let card: ToolCard = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            let hay = format!("{} {} {}", card.name, card.description, card.tags.join(" ")).to_ascii_lowercase();
            let hits = terms.iter().filter(|&&t| hay.contains(t)).count();
            if hits > 0 {
                scored.push((hits, card));
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.name.cmp(&b.1.name)));
        Ok(scored.into_iter().take(limit.clamp(1, 32)).map(|(_, c)| c).collect())
    }

    fn cache_key(tool: &str, args_json: &str) -> String {
        let mut h = Sha256::new();
        h.update(tool.as_bytes());
        h.update(b"\0");
        h.update(args_json.as_bytes());
        hex(&h.finalize())
    }

    pub fn cache_put(&self, tool: &str, args_json: &str, output: &str, expires_ms: u64) -> Result<(), String> {
        let k = Self::cache_key(tool, args_json);
        let p = self.root.join("tool_cache").join(format!("{k}.nxdbp"));
        let bytes = serde_json::to_vec(&CachedToolResult { expires_ms, output: output.to_string() })
            .map_err(|e| e.to_string())?;
        write_seg(&p, "tool/result", SegmentKind::Cache, "tool_key", &k, &bytes)
    }

    pub fn cache_get(&self, tool: &str, args_json: &str, now_ms: u64) -> Result<Option<String>, String> {
        let k = Self::cache_key(tool, args_json);
        let p = self.root.join("tool_cache").join(format!("{k}.nxdbp"));
        if !p.is_file() {
            return Ok(None);
        }
        let bytes = read_seg(&p, "tool/result", 4 << 20)?;
        let res: CachedToolResult = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if now_ms >= res.expires_ms {
            return Ok(None);
        }
        Ok(Some(res.output))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-know-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn consolidation_versioned_docs_and_tool_routing() {
        let d = tmp("all");

        // 1. NXDB-30: confirmed episodes merge within budget, unconfirmed stay staged.
        let ec = EpisodicConsolidator::open(&d).unwrap();
        ec.stage(&Episode { id: "ep1".into(), topic: "git".into(), text: "use squash merge".into(), confirmed: true }).unwrap();
        ec.stage(&Episode { id: "ep2".into(), topic: "tmp".into(), text: "unconfirmed guess".into(), confirmed: false }).unwrap();
        let rep = ec.consolidate(1024).unwrap();
        assert_eq!((rep.merged, rep.skipped_unconfirmed), (1, 1));
        assert_eq!(ec.consolidated().unwrap().len(), 1);

        // 2. NXDB-33: versioned docs
        let docs = DocVersionStore::open(&d).unwrap();
        docs.put("serde", "1.0.230", &[("derive.md", "Use #[derive(Serialize)]")]).unwrap();
        docs.put("serde", "0.9.0", &[("derive.md", "Old serde 0.9 macros")]).unwrap();
        let hits = docs.query("serde", "1.0.230", "Serialize").unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].1.contains("Serialize"));

        // 3. NXDB-43: tool routing & TTL cache
        let tr = ToolRouter::open(&d).unwrap();
        tr.register_tool(&ToolCard { name: "git_diff".into(), description: "inspect git diff".into(), tags: vec!["git".into()], schema_json: "{}".into() }).unwrap();
        tr.register_tool(&ToolCard { name: "sql_query".into(), description: "run sqlite sql".into(), tags: vec!["sql".into()], schema_json: "{}".into() }).unwrap();
        let routed = tr.route("show me the git diff", 4).unwrap();
        assert_eq!(routed.len(), 1);
        assert_eq!(routed[0].name, "git_diff");

        tr.cache_put("git_diff", "{}", "diff --git", 5000).unwrap();
        assert_eq!(tr.cache_get("git_diff", "{}", 4000).unwrap().as_deref(), Some("diff --git"));
        assert!(tr.cache_get("git_diff", "{}", 6000).unwrap().is_none());

        let _ = fs::remove_dir_all(&d);
    }
}
