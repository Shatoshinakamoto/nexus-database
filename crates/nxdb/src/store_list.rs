// =============================================================================
// File: crates/nxdb/src/store_list.rs   (module `store::list`)
// Purpose: NXDB-52, the two read operations the runtime's NXDB op route and the MCP server need beside teach /
//          forget (catdb parity: catdb `stats` and `passages`, crates/nexus-runtime/src/catdb_routes.rs):
//            * `Store::stats`: topics, documents, partitions, edits generation and cached links of a store;
//            * `Store::passages`: one page of the store's documents (id, topic, citation, a 200-character preview),
//              optionally inside one topic sub-tree, so a person (desktop card) or an agent can pick an id to forget.
//
// Inputs:  an opened store (its files are untrusted: every document comes through `Store::read_docs`, which opens
//          the partition with the chunk-verified reader and serves it only when its Merkle root is the committed
//          one); a topic filter, page size and offset from a caller (untrusted).
// Outputs: JSON-serialisable reports; nothing is written.
// Security controls:
//   - Read-only: neither function changes a file (NIST AC-6).
//   - NIST SI-7 / CWE-345: a partition that fails its checks is skipped and counted (`partitions_unreadable`), never
//     served.
//   - CWE-20: the topic filter must be a valid topic name (letters, digits, `_`, 1..6 non-empty levels); page size
//     1..=MAX_PAGE, offset 0..=MAX_OFFSET.
//   - CWE-400: the walk stops as soon as offset + limit documents were seen; previews are cut to 200 characters.
//   - CWE-74 / CWE-117: control characters in previews and citations are replaced by spaces, so a stored document
//     cannot forge lines in a log or a terminal that shows the list (texts stay data, OWASP LLM01).
// Dependencies: serde (pinned); crate modules store, router. No new dependency.
// =============================================================================

use super::Store;
use serde::Serialize;

/// Most documents one `passages` call returns.
pub const MAX_PAGE: usize = 200;
/// Largest `passages` offset.
pub const MAX_OFFSET: usize = 1_000_000;
/// Characters of a document shown in a preview.
const PREVIEW_CHARS: usize = 200;

/// What a store holds (`nxdb store stats`, route op `stats`, MCP `nxdb_store_stats`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StoreStats {
    /// Topics (leaves) the router knows, with or without documents.
    pub topics: usize,
    /// Topics that hold at least one document.
    pub topics_with_documents: usize,
    /// Documents in the store (the router's per-topic counts, edits included).
    pub documents: u64,
    /// Partition files.
    pub partitions: usize,
    /// Document bytes the router lists for its partitions.
    pub partition_bytes: u64,
    /// Edits generation in force (0 when never edited).
    pub generation: u64,
    /// Links in the research cache (0 without one).
    pub research_entries: usize,
}

/// One document of a `passages` page.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Passage {
    pub id: u64,
    pub topic: String,
    /// The learned link or file name, when the document has one (control characters replaced).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// First 200 characters (control characters replaced).
    pub preview: String,
    /// Length of the whole text, in characters.
    pub chars: usize,
}

/// A page of documents.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Passages {
    pub passages: Vec<Passage>,
    /// True when documents follow this page.
    pub more: bool,
    /// Partitions skipped because they failed their checks.
    pub partitions_unreadable: usize,
}

/// Replaces control characters (C0, DEL, C1) with spaces and cuts to `max` characters.
///
/// Security: stored text is shown to people and agents as data; a control character could forge lines in a log or
/// terminal (CWE-74, CWE-117).
fn clean(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

impl Store {
    /// NXDB-52: what this store holds. Read-only; `research_entries` is 0 when the cache cannot be read.
    pub fn stats(&self) -> StoreStats {
        let leaves = self.index.leaves.len();
        let docs: Vec<u64> = (0..leaves).map(|l| self.index.docs_in(l)).collect();
        StoreStats {
            topics: leaves,
            topics_with_documents: docs.iter().filter(|d| **d > 0).count(),
            documents: docs.iter().fold(0u64, |a, d| a.saturating_add(*d)),
            partitions: self.index.partitions.len(),
            partition_bytes: self
                .index
                .partitions
                .iter()
                .fold(0u64, |a, p| a.saturating_add(p.bytes)),
            generation: self.generation(),
            research_entries: self.research_entries().unwrap_or(0),
        }
    }

    /// NXDB-52: documents `offset..offset + limit` of the store (topics in name order, partitions in store order,
    /// documents in file order), only inside topic sub-tree `topic` when given (`a/b` covers `a/b` and `a/b/...`).
    ///
    /// Errors: a topic filter that is not a valid topic name, `limit` outside 1..=200, `offset` over 1,000,000.
    ///
    /// Security: see the file header (read-only, verified partitions only, bounded walk, cleaned previews).
    pub fn passages(&self, topic: Option<&str>, limit: usize, offset: usize) -> Result<Passages, String> {
        if let Some(t) = topic {
            // SECURITY: allow-listed topic syntax before it is compared with anything (CWE-20).
            if !crate::router::valid_topic(t) {
                return Err("topic must be 1 to 6 levels like Place/Stream/River (letters, digits, _)".into());
            }
        }
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(format!("limit must be in 1..={MAX_PAGE}"));
        }
        if offset > MAX_OFFSET {
            return Err(format!("offset must be at most {MAX_OFFSET}"));
        }
        let in_tree = |leaf: &str| match topic {
            None => true,
            Some(t) => leaf == t || (leaf.starts_with(t) && leaf.as_bytes().get(t.len()) == Some(&b'/')),
        };
        let mut leaves: Vec<usize> = (0..self.index.leaves.len())
            .filter(|l| in_tree(&self.index.leaves[*l]))
            .collect();
        leaves.sort_by(|a, b| self.index.leaves[*a].cmp(&self.index.leaves[*b]));
        let want = offset + limit;
        let (mut seen, mut out, mut more, mut unreadable) = (0usize, Vec::new(), false, 0usize);
        'walk: for l in leaves {
            for p in self.index.by_leaf.get(l).map(Vec::as_slice).unwrap_or(&[]) {
                // SECURITY: only partitions whose root is the committed one are read (NIST SI-7).
                let Some((docs, _, _)) = self.read_docs(*p) else {
                    unreadable += 1;
                    continue;
                };
                for (id, text, source) in docs {
                    if seen >= want {
                        more = true;
                        break 'walk;
                    }
                    if seen >= offset {
                        out.push(Passage {
                            id,
                            topic: self.index.leaves[l].clone(),
                            source: source.map(|s| clean(&s, super::MAX_SOURCE_BYTES)),
                            preview: clean(&text, PREVIEW_CHARS),
                            chars: text.chars().count(),
                        });
                    }
                    seen += 1;
                }
            }
        }
        Ok(Passages {
            passages: out,
            more,
            partitions_unreadable: unreadable,
        })
    }

    /// UNXDB-1: the store's whole catalog as `"<topic>#<id>"` -> lowercase hex SHA-256 of the document text, for
    /// `nxdb branch snapshot`.
    ///
    /// Errors: a partition that fails its check, or that is in an archive or on a warm drive that is not connected; the
    /// message then names the command that brings it back (fail closed: a snapshot with documents silently missing would
    /// read as deletes when merged). More than `max_docs` documents.
    ///
    /// Security: only partitions whose Merkle root is the committed one are read (NIST SI-7); bounded by `max_docs`
    /// (CWE-400).
    pub fn doc_digests(&self, max_docs: usize) -> Result<std::collections::BTreeMap<String, String>, String> {
        use sha2::{Digest, Sha256};
        let mut out = std::collections::BTreeMap::new();
        for (l, parts) in self.index.by_leaf.iter().enumerate() {
            for p in parts {
                let Some((docs, _, _)) = self.read_docs(*p) else {
                    return Err(self.unread(*p));
                };
                for (id, text, _) in docs {
                    if out.len() >= max_docs {
                        return Err(format!("the store holds more than {max_docs} documents"));
                    }
                    let d: String = Sha256::digest(text.as_bytes())
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    out.insert(format!("{}#{id}", self.index.leaves[l]), d);
                }
            }
        }
        Ok(out)
    }

    /// Texts of this store whose SHA-256 (lowercase hex) is in `want`, keyed by digest (branch apply: the content
    /// of a catalog entry is found by its digest, so a text can come from any store that holds it).
    ///
    /// Errors: a partition that cannot be read (as for [`Store::doc_digests`]), or more than `max_docs` documents scanned.
    ///
    /// Security: only verified partitions are read (NIST SI-7); every returned text was hashed here, so it matches
    /// its key by construction (CWE-345); bounded by `max_docs` (CWE-400).
    pub fn texts_for_digests(
        &self,
        want: &std::collections::BTreeSet<String>,
        max_docs: usize,
    ) -> Result<std::collections::BTreeMap<String, String>, String> {
        use sha2::{Digest, Sha256};
        let mut out = std::collections::BTreeMap::new();
        if want.is_empty() {
            return Ok(out);
        }
        let mut seen = 0usize;
        for p in 0..self.index.partitions.len() {
            let Some((docs, _, _)) = self.read_docs(p) else {
                return Err(self.unread(p));
            };
            for (_, text, _) in docs {
                seen += 1;
                if seen > max_docs {
                    return Err(format!("the store holds more than {max_docs} documents"));
                }
                let d: String = Sha256::digest(text.as_bytes())
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                if want.contains(&d) {
                    out.entry(d).or_insert(text);
                }
            }
            if out.len() == want.len() {
                break;
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{build, EditStore};
    use serde_json::json;
    use std::path::PathBuf;

    fn store(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-list-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut s = String::new();
        for (i, (l3, t)) in [
            ("x1", "red apple fruit sweet orchard"),
            ("x1", "green pear fruit soft orchard"),
            ("z1", "mountain river valley stream water"),
        ]
        .iter()
        .enumerate()
        {
            let leaf = format!("A/B/{l3}");
            s.push_str(
                &json!({"id": i, "l1": "A", "l2": "B", "l3": l3, "shard": format!("{leaf}/s000"), "text": t})
                    .to_string(),
            );
            s.push('\n');
        }
        std::fs::write(d.join("corpus.jsonl"), s).unwrap();
        build(&d.join("corpus.jsonl"), &d.join("store"), 4).unwrap();
        d
    }

    #[test]
    fn stats_and_pages_follow_teach_and_forget() {
        let d = store("pages");
        let s = d.join("store");
        let st = Store::open(&s, 64).unwrap();
        let a = st.stats();
        assert_eq!((a.topics, a.documents, a.generation, a.research_entries), (2, 3, 0, 0));
        let all = st.passages(None, 10, 0).unwrap();
        assert_eq!(all.passages.len(), 3);
        assert!(!all.more);
        assert_eq!(all.passages[0].topic, "A/B/x1");
        // Paging: one at a time, `more` until the end.
        let p1 = st.passages(None, 1, 1).unwrap();
        assert_eq!((p1.passages.len(), p1.more), (1, true));
        assert_eq!(p1.passages[0].id, all.passages[1].id);
        assert!(!st.passages(None, 1, 2).unwrap().more);
        // Sub-tree filter: "A/B" covers both topics, "A/B/z1" one, "A/B/z" none (no prefix match inside a level).
        assert_eq!(st.passages(Some("A/B"), 10, 0).unwrap().passages.len(), 3);
        assert_eq!(st.passages(Some("A/B/z1"), 10, 0).unwrap().passages.len(), 1);
        assert_eq!(st.passages(Some("A/B/z"), 10, 0).unwrap().passages.len(), 0);
        // Refusals (CWE-20).
        for bad in ["../x", "a//b", "", "a/b/c/d/e/f/g", "a-b"] {
            assert!(st.passages(Some(bad), 10, 0).is_err(), "{bad}");
        }
        assert!(st.passages(None, 0, 0).is_err());
        assert!(st.passages(None, MAX_PAGE + 1, 0).is_err());
        assert!(st.passages(None, 1, MAX_OFFSET + 1).is_err());
        drop(st);
        // Teach (with a control character in the text) and forget change stats and pages.
        let mut e = EditStore::open(&s).unwrap();
        let r = e
            .teach_with_source("A/C", "new topic text\u{1b}[31m here", None, Some("notes.md"))
            .unwrap();
        drop(e);
        let st = Store::open(&s, 64).unwrap();
        let b = st.stats();
        assert_eq!((b.topics, b.documents, b.generation), (3, 4, 1));
        let c = st.passages(Some("A/C"), 10, 0).unwrap();
        assert_eq!(c.passages[0].id, r.id);
        assert_eq!(c.passages[0].source.as_deref(), Some("notes.md"));
        assert!(!c.passages[0].preview.contains('\u{1b}'));
        drop(st);
        let mut e = EditStore::open(&s).unwrap();
        e.forget(r.id).unwrap();
        drop(e);
        let st = Store::open(&s, 64).unwrap();
        assert_eq!(st.stats().documents, 3);
        assert!(st.passages(Some("A/C"), 10, 0).unwrap().passages.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
