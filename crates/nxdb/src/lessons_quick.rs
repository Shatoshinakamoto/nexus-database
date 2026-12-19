// =============================================================================
// File: crates/nxdb/src/lessons_quick.rs (module nxdb::lessons::quick)
// Purpose: NXDB-55 — Experience memory: tool and test failures are staged as
//          raw errors, distilled into concise lessons in a verified `.nxdbp`
//          partition (`lessons.nxdbp`), raw error files are cleared once
//          learned, and lessons are served to chats ranked by relevance + votes.
// Inputs:  store directory, raw failure text, distilled summary/fix, query, votes.
// Outputs: Lesson, LessonStore, ranked chat lessons.
// Security:
//   - CWE-22: error/lesson ids are strictly validated (`[A-Za-z0-9._-]`, no `..`).
//   - CWE-400: raw error and lesson sizes are bounded.
//   - NIST SI-7: persisted lessons live in a verified NXDB partition (`lessons.nxdbp`).
// =============================================================================

use crate::partition::{PartitionReader, PartitionWriter, SegmentKind, MAX_MANIFEST_BYTES};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

const LESSONS_PART: &str = "lessons.nxdbp";
const MAX_RAW_ERROR_BYTES: usize = 256 * 1024;
const MAX_LESSONS_JSON: u64 = 16 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawError {
    pub id: String,
    pub tool_or_test: String,
    pub signature: String,
    pub raw_text: String,
    pub created_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lesson {
    pub id: String,
    pub topic: String,
    pub signature: String,
    pub summary: String,
    pub fix: String,
    pub source_error_id: String,
    pub upvotes: u64,
    pub downvotes: u64,
    pub created_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct LessonIndex {
    lessons: Vec<Lesson>,
}

pub struct LessonStore {
    root: PathBuf,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && id != "."
        && id != ".."
}

impl LessonStore {
    /// Opens or initializes an experience-memory store at `root`.
    pub fn open(root: &Path) -> Result<Self, String> {
        fs::create_dir_all(root.join("raw_errors")).map_err(|e| format!("create raw_errors: {e}"))?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    fn part_path(&self) -> PathBuf {
        self.root.join(LESSONS_PART)
    }

    fn raw_path(&self, id: &str) -> Result<PathBuf, String> {
        if !valid_id(id) {
            return Err("invalid error id".into());
        }
        Ok(self.root.join("raw_errors").join(format!("{id}.json")))
    }

    fn load_lessons(&self) -> Result<Vec<Lesson>, String> {
        let p = self.part_path();
        if !p.is_file() {
            return Ok(Vec::new());
        }
        let mut r = PartitionReader::open(&p).map_err(|e| e.to_string())?;
        let len = r.segment("lessons/json").ok_or("missing lessons/json")?.length;
        let bytes = r
            .read_range("lessons/json", 0, len, MAX_LESSONS_JSON)
            .map_err(|e| e.to_string())?;
        let idx: LessonIndex = serde_json::from_slice(&bytes).map_err(|e| format!("parse lessons: {e}"))?;
        Ok(idx.lessons)
    }

    fn save_lessons(&self, lessons: &[Lesson]) -> Result<(), String> {
        let bytes = serde_json::to_vec(&LessonIndex {
            lessons: lessons.to_vec(),
        })
        .map_err(|e| format!("encode lessons: {e}"))?;
        let len = bytes.len() as u64;
        if len > MAX_LESSONS_JSON {
            return Err("lessons partition exceeds size cap".into());
        }
        let cb = (1u64 << 20).max(len);
        let mut w = PartitionWriter::create_replacing(&self.part_path(), cb, 65_536u64.min(MAX_MANIFEST_BYTES))
            .map_err(|e| e.to_string())?;
        w.set_attr("nxdb_kind", "lessons");
        let mut cur = Cursor::new(bytes);
        w.add_segment("lessons/json", SegmentKind::Meta, BTreeMap::new(), &mut cur, len)
            .map_err(|e| e.to_string())?;
        w.finish().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Stages a raw tool/test failure for later distillation.
    pub fn record_raw_error(
        &self,
        id: &str,
        tool_or_test: &str,
        signature: &str,
        raw_text: &str,
        now_ms: u64,
    ) -> Result<(), String> {
        let rp = self.raw_path(id)?;
        let capped: String = raw_text.chars().take(MAX_RAW_ERROR_BYTES).collect();
        let err = RawError {
            id: id.to_string(),
            tool_or_test: tool_or_test.to_string(),
            signature: signature.to_string(),
            raw_text: capped,
            created_ms: now_ms,
        };
        let bytes = serde_json::to_vec(&err).map_err(|e| format!("encode raw error: {e}"))?;
        fs::write(&rp, bytes).map_err(|e| format!("write raw error: {e}"))
    }

    pub fn raw_error_exists(&self, id: &str) -> bool {
        self.raw_path(id).map(|p| p.is_file()).unwrap_or(false)
    }

    /// Distills a staged raw error into a lesson in `lessons.nxdbp`, then deletes the raw error file.
    pub fn distill_lesson(
        &self,
        raw_error_id: &str,
        lesson_id: &str,
        topic: &str,
        summary: &str,
        fix: &str,
        now_ms: u64,
    ) -> Result<Lesson, String> {
        if !valid_id(lesson_id) {
            return Err("invalid lesson id".into());
        }
        let rp = self.raw_path(raw_error_id)?;
        let raw_bytes = fs::read(&rp).map_err(|e| format!("read raw error: {e}"))?;
        let raw: RawError = serde_json::from_slice(&raw_bytes).map_err(|e| format!("parse raw error: {e}"))?;

        let mut lessons = self.load_lessons()?;
        if lessons.iter().any(|l| l.id == lesson_id) {
            return Err("lesson id already exists".into());
        }
        let lesson = Lesson {
            id: lesson_id.to_string(),
            topic: topic.to_string(),
            signature: raw.signature,
            summary: summary.to_string(),
            fix: fix.to_string(),
            source_error_id: raw.id,
            upvotes: 0,
            downvotes: 0,
            created_ms: now_ms,
        };
        lessons.push(lesson.clone());
        self.save_lessons(&lessons)?;
        // Clear the raw error once learned.
        let _ = fs::remove_file(&rp);
        Ok(lesson)
    }

    /// Applies an NXDB-40 feedback vote (`helpful = true` => upvote, `false` => downvote).
    pub fn vote(&self, lesson_id: &str, helpful: bool) -> Result<Lesson, String> {
        let mut lessons = self.load_lessons()?;
        let l = lessons
            .iter_mut()
            .find(|l| l.id == lesson_id)
            .ok_or("unknown lesson id")?;
        if helpful {
            l.upvotes = l.upvotes.saturating_add(1);
        } else {
            l.downvotes = l.downvotes.saturating_add(1);
        }
        let out = l.clone();
        self.save_lessons(&lessons)?;
        Ok(out)
    }

    /// Serves top lessons matching `query` for chat context, ranked by keyword hits then net feedback votes.
    pub fn query_for_chat(&self, query: &str, limit: usize) -> Result<Vec<Lesson>, String> {
        let lessons = self.load_lessons()?;
        let terms: Vec<String> = query
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|t| t.len() >= 2)
            .map(|t| t.to_ascii_lowercase())
            .collect();

        let mut scored: Vec<(usize, i64, Lesson)> = lessons
            .into_iter()
            .filter_map(|l| {
                let hay = format!("{} {} {} {}", l.topic, l.signature, l.summary, l.fix).to_ascii_lowercase();
                let hits = if terms.is_empty() {
                    1
                } else {
                    terms.iter().filter(|t| hay.contains(t.as_str())).count()
                };
                if hits == 0 {
                    return None;
                }
                let net = l.upvotes as i64 - l.downvotes as i64;
                Some((hits, net, l))
            })
            .collect();

        scored.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
        Ok(scored.into_iter().take(limit.clamp(1, 50)).map(|(_, _, l)| l).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-lessons-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn raw_error_is_cleared_once_learned_and_votes_rank_chat_lessons() {
        let d = tmp("lrn");
        let store = LessonStore::open(&d).unwrap();

        store
            .record_raw_error("err-1", "cargo test", "E0308", "mismatched types in foo", 100)
            .unwrap();
        store
            .record_raw_error("err-2", "cargo test", "E0308", "mismatched types in bar", 110)
            .unwrap();
        assert!(store.raw_error_exists("err-1"));

        store
            .distill_lesson(
                "err-1",
                "les-1",
                "rust-types",
                "Check extra_shards tuple shape",
                "Map (PathBuf, u64, Mmap) instead of Vec<Mmap>",
                200,
            )
            .unwrap();
        assert!(
            !store.raw_error_exists("err-1"),
            "raw error must be cleared once learned"
        );

        store
            .distill_lesson(
                "err-2",
                "les-2",
                "rust-types",
                "Check TensorRec field names",
                "Use t.part and t.role instead of t.partition",
                210,
            )
            .unwrap();
        assert!(!store.raw_error_exists("err-2"));

        // Upvote les-2 so it ranks above les-1 on the same query.
        store.vote("les-2", true).unwrap();
        store.vote("les-1", false).unwrap();

        let hits = store.query_for_chat("rust-types E0308", 5).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].id, "les-2");
        assert_eq!(hits[1].id, "les-1");

        let _ = fs::remove_dir_all(&d);
    }
}
