// =============================================================================
// File: crates/nxdb/src/notebook_quick.rs (module nxdb::notebook::quick)
// Purpose: NXDB-54 — Notebook and specialist roles: answers drawn ONLY from
//          explicitly picked sources with verified verbatim citations, plus
//          specialist role import and selection, persisted in `.nxdbp`.
// Inputs:  store root, source documents, picked source ids, query, roles.
// Outputs: NotebookAnswer with verified Citations, SpecialistRole picks.
// Security:
//   - CWE-22: source/role ids are strictly validated (`[A-Za-z0-9._-]`, no `..`).
//   - NIST SI-7: sources & roles are stored in a verified NXDB partition
//     (`notebook.nxdbp`) and citations are verified verbatim against source text.
// =============================================================================

use crate::partition::{hex, PartitionReader, PartitionWriter, SegmentKind, MAX_MANIFEST_BYTES};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

const NOTEBOOK_PART: &str = "notebook.nxdbp";
const MAX_NOTEBOOK_JSON: u64 = 32 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotebookSource {
    pub id: String,
    pub title: String,
    pub origin: String,
    pub sha256: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecialistRole {
    pub id: String,
    pub name: String,
    pub domains: Vec<String>,
    pub instructions: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Citation {
    pub source_id: String,
    pub source_sha256: String,
    pub quote: String,
    pub byte_offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotebookAnswer {
    pub citations: Vec<Citation>,
    pub picked_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct NotebookState {
    sources: BTreeMap<String, NotebookSource>,
    roles: BTreeMap<String, SpecialistRole>,
}

pub struct NotebookStore {
    root: PathBuf,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && id != "."
        && id != ".."
}

impl NotebookStore {
    /// Opens or initializes a notebook & role store at `root`.
    pub fn open(root: &Path) -> Result<Self, String> {
        fs::create_dir_all(root).map_err(|e| format!("create notebook dir: {e}"))?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    fn part_path(&self) -> PathBuf {
        self.root.join(NOTEBOOK_PART)
    }

    fn load(&self) -> Result<NotebookState, String> {
        let p = self.part_path();
        if !p.is_file() {
            return Ok(NotebookState::default());
        }
        let mut r = PartitionReader::open(&p).map_err(|e| e.to_string())?;
        let len = r.segment("notebook/json").ok_or("missing notebook/json")?.length;
        let bytes = r
            .read_range("notebook/json", 0, len, MAX_NOTEBOOK_JSON)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| format!("parse notebook: {e}"))
    }

    fn save(&self, st: &NotebookState) -> Result<(), String> {
        let bytes = serde_json::to_vec(st).map_err(|e| format!("encode notebook: {e}"))?;
        let len = bytes.len() as u64;
        if len > MAX_NOTEBOOK_JSON {
            return Err("notebook partition exceeds size cap".into());
        }
        let cb = (1u64 << 20).max(len);
        let mut w = PartitionWriter::create_replacing(&self.part_path(), cb, 65_536u64.min(MAX_MANIFEST_BYTES))
            .map_err(|e| e.to_string())?;
        w.set_attr("nxdb_kind", "notebook");
        let mut cur = Cursor::new(bytes);
        w.add_segment("notebook/json", SegmentKind::Meta, BTreeMap::new(), &mut cur, len)
            .map_err(|e| e.to_string())?;
        w.finish().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn add_source(&self, id: &str, title: &str, origin: &str, text: &str) -> Result<NotebookSource, String> {
        if !valid_id(id) {
            return Err("invalid source id".into());
        }
        let mut st = self.load()?;
        let sha256 = hex(&Sha256::digest(text.as_bytes()));
        let src = NotebookSource {
            id: id.to_string(),
            title: title.to_string(),
            origin: origin.to_string(),
            sha256,
            text: text.to_string(),
        };
        st.sources.insert(id.to_string(), src.clone());
        self.save(&st)?;
        Ok(src)
    }

    pub fn import_role(
        &self,
        id: &str,
        name: &str,
        domains: Vec<String>,
        instructions: &str,
    ) -> Result<SpecialistRole, String> {
        if !valid_id(id) {
            return Err("invalid role id".into());
        }
        let mut st = self.load()?;
        let role = SpecialistRole {
            id: id.to_string(),
            name: name.to_string(),
            domains,
            instructions: instructions.to_string(),
        };
        st.roles.insert(id.to_string(), role.clone());
        self.save(&st)?;
        Ok(role)
    }

    /// Picks the best matching specialist role for `query`.
    pub fn pick_role(&self, query: &str) -> Result<Option<SpecialistRole>, String> {
        let st = self.load()?;
        let q = query.to_ascii_lowercase();
        let terms: Vec<&str> = q
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|t| t.len() >= 2)
            .collect();
        let mut best: Option<(usize, SpecialistRole)> = None;
        for role in st.roles.values() {
            let hay = format!("{} {} {}", role.name, role.domains.join(" "), role.instructions).to_ascii_lowercase();
            let score = terms.iter().filter(|&&t| hay.contains(t)).count();
            if score > 0 && best.as_ref().is_none_or(|(b, _)| score > *b) {
                best = Some((score, role.clone()));
            }
        }
        Ok(best.map(|(_, r)| r))
    }

    /// Answers `query` using ONLY `picked_source_ids`, returning verified verbatim citations.
    pub fn query_picked(
        &self,
        query: &str,
        picked_source_ids: &[&str],
        max_citations: usize,
    ) -> Result<NotebookAnswer, String> {
        let st = self.load()?;
        let allowed: BTreeSet<&str> = picked_source_ids.iter().copied().collect();
        if allowed.is_empty() {
            return Err("at least one source must be picked".into());
        }
        for &id in &allowed {
            if !st.sources.contains_key(id) {
                return Err(format!("unknown picked source: {id}"));
            }
        }

        let q = query.to_ascii_lowercase();
        let terms: Vec<&str> = q
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|t| t.len() >= 2)
            .collect();
        let mut scored: Vec<(usize, Citation)> = Vec::new();

        for id in &allowed {
            let src = &st.sources[*id];
            let mut offset = 0usize;
            for line in src.text.split_inclusive('\n') {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    let low = trimmed.to_ascii_lowercase();
                    let hits = terms.iter().filter(|&&t| low.contains(t)).count();
                    if hits > 0 {
                        let lead = line.len() - line.trim_start().len();
                        let cit = Citation {
                            source_id: src.id.clone(),
                            source_sha256: src.sha256.clone(),
                            quote: trimmed.to_string(),
                            byte_offset: offset + lead,
                        };
                        scored.push((hits, cit));
                    }
                }
                offset += line.len();
            }
        }

        scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.source_id.cmp(&b.1.source_id)));
        let citations: Vec<Citation> = scored
            .into_iter()
            .take(max_citations.clamp(1, 50))
            .map(|(_, c)| c)
            .collect();

        Ok(NotebookAnswer {
            citations,
            picked_sources: allowed.into_iter().map(str::to_string).collect(),
        })
    }

    /// Verifies that every citation in `answer` matches an allowed source verbatim at its recorded offset and SHA-256.
    pub fn verify_citations(&self, answer: &NotebookAnswer) -> Result<(), String> {
        let st = self.load()?;
        let allowed: BTreeSet<&str> = answer.picked_sources.iter().map(String::as_str).collect();
        for c in &answer.citations {
            if !allowed.contains(c.source_id.as_str()) {
                return Err(format!("citation references unpicked source {}", c.source_id));
            }
            let src = st.sources.get(&c.source_id).ok_or("citation source missing")?;
            if src.sha256 != c.source_sha256 {
                return Err("citation source sha256 mismatch".into());
            }
            let end = c
                .byte_offset
                .checked_add(c.quote.len())
                .ok_or("citation offset overflow")?;
            let slice = src
                .text
                .get(c.byte_offset..end)
                .ok_or("citation offset out of bounds")?;
            if slice != c.quote {
                return Err("citation quote does not match source verbatim".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-nb-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn picked_sources_only_verified_citations_and_role_pick() {
        let d = tmp("nb");
        let store = NotebookStore::open(&d).unwrap();

        store
            .add_source(
                "src-a",
                "France Facts",
                "local/a",
                "The capital of France is Paris.\nLyon is a city.\n",
            )
            .unwrap();
        store
            .add_source(
                "src-b",
                "Secret Unpicked",
                "local/b",
                "Secret capital of France note should never appear.\n",
            )
            .unwrap();

        let ans = store.query_picked("capital of France", &["src-a"], 5).unwrap();
        assert_eq!(ans.citations.len(), 1);
        assert_eq!(ans.citations[0].source_id, "src-a");
        assert!(ans.citations[0].quote.contains("Paris"));
        store.verify_citations(&ans).unwrap();

        // Fabricated citation is caught.
        let mut bad = ans.clone();
        bad.citations[0].quote = "The capital of France is Mars.".into();
        assert!(store.verify_citations(&bad).is_err());

        // Specialist role import & pick.
        store
            .import_role(
                "sec",
                "Security Auditor",
                vec!["seccomp".into(), "rlimits".into()],
                "Audit sandbox rules.",
            )
            .unwrap();
        store
            .import_role(
                "geo",
                "Geography Guide",
                vec!["capitals".into(), "france".into()],
                "Answer geography questions.",
            )
            .unwrap();
        let picked = store.pick_role("capitals in france").unwrap().unwrap();
        assert_eq!(picked.id, "geo");

        let _ = fs::remove_dir_all(&d);
    }
}
