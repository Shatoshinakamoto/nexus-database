// =============================================================================
// File: crates/nxdb/src/lessons.rs
// Purpose: NXDB-55 (plan section 2.11): the experience memory of an NXDB store, catdb's LRN lessons the NXDB way.
//          Failures of tools, tests or queries are grouped by the SHAPE of their error (lessons_text.rs, same rules
//          and same signatures as catdb); a fix is recorded and verified; then the lesson is consolidated into a short
//          summary, taught to the store under topic `lessons/<tool>` (so `compose`, the chat hook and every routed
//          context bring it into prompts) and its raw error samples are DELETED from disk (owner rule: clear the
//          errors once the lesson is learned, so error storage stays small).
//
//          Lifecycle: open (failures seen, no fix) -> learned (fix recorded, not proven) -> verified (the same kind
//          of call later succeeded; samples cleared) -> regressed (failed again after a verified fix) ... and
//          unresolved (open too long: summarised, samples cleared). Every proposed fix is a candidate with a
//          success / failure record; the best by posterior mean (s+1)/(s+f+2) is shown (LRN-5). Lessons of one tool
//          sharing a fix merge into a family (LRN-6); near shapes are offered as hints (LRN-10); a HistoryTest
//          archive can be learned from (LRN-4).
//
//          Files in the store folder (format `nxdb-lessons-v1`):
//            lessons.nxdbp            the lessons partition: a checkpoint of every lesson, alias and imported run
//                                     (one `lessons/json` segment; partition format, so every chunk is SHA-256
//                                     verified and the file has a Merkle root). Written by a fold (temp + rename).
//            lessons.journal          hash-chained journal of changes since the checkpoint. Header line
//                                     `NXDBLJ1 <base seq> <checkpoint root | none>`, then one line per change:
//                                     `<seq> <h> <ops json>` with h = hex SHA-256("NXDB-LESSONS-V1\0" || previous h
//                                     (32 bytes; the first is SHA-256 of the domain and header) || "<seq> <json>").
//                                     One line = one atomic change (it may hold several ops). Folded into the
//                                     checkpoint when it passes 1 MiB.
//            lessons-samples.journal  raw (scrubbed) error samples of lessons not yet consolidated, same chained
//                                     line format, header `NXDBLS1 <epoch> <next seq>`; ops `add` / `drop`. When a
//                                     lesson is consolidated or deleted this file is REWRITTEN without its samples
//                                     (synced temp + rename), so the raw error bytes leave the store at once.
//
// Inputs and trust boundaries: tool names, error / context / fix text come from agents, tools and test output:
//          UNTRUSTED (they may hold secrets or prompt-injection text). The lesson files are untrusted when read:
//          chain-checked, chunk-verified, parsed with unknown keys refused and every value re-validated.
// Outputs: lessons, lookups, reports (JSON-serialisable); documents taught to / forgotten from the store.
// Security controls (following them does not by itself make a system compliant; that needs assessment):
//   - CWE-532 / CWE-200: text is scrubbed of secrets before storage (lessons_text.rs `scrub`).
//   - CWE-400 / CWE-770: per-lesson and global sample caps, lesson cap with lowest-value eviction, text caps
//     (error / context 2 KiB, fix 4 KiB, summary 16 KiB), at most 8 fix candidates per lesson, journal 64 MiB,
//     checkpoint 256 MiB, record line 256 KiB, imported runs 200,000.
//   - CWE-20: tool label, signature, status and fix-source allow-lists; every stored value re-checked on load.
//   - NIST SI-7 / CWE-345 / CWE-353: hash-chained journals; a checkpoint is a chunk-verified partition and the
//     journal names the root it extends; a changed, dropped or moved line is refused (fail closed); a torn last
//     line from a crash is ignored and cut by the next writer (CWE-662).
//   - CWE-362 / CWE-367: every write holds the store's edit lock and first re-reads the files if another process
//     changed them; a failed write marks the handle stale, so memory never runs ahead of disk.
//   - CWE-732: lesson files are owner-only (0600 on Unix, owner ACL on Windows).
//   - OWASP LLM01 / LLM06: fixes are reference text with a confidence, never executed; agent fixes start
//     unverified at 0.3; summaries enter prompts only through `compose`, which labels context as data.
// Dependencies: serde / serde_json, sha2 (pinned); crate::{partition, store, router}. No new crate.
// =============================================================================

#[path = "lessons_text.rs"]
pub mod text;

/// The earlier quick lesson notes (raw error -> distilled note, helpful / unhelpful votes, keyword ranking) that the
/// runtime's `/v1/nexus/nxdb/lessons/op` route uses in its own folder. Kept as is so that route and its files keep
/// working; the LRN-parity experience memory of a store is [`Lessons`] below.
#[path = "lessons_quick.rs"]
pub mod quick;
pub use quick::{LessonStore, RawError};

pub use text::{check_signature, check_tool, cut, normalize, parse_utc, scrub, signature, tool_topic, ymd};

use crate::partition::{hex, PartitionReader, PartitionWriter, SegmentKind};
use crate::store::{EditStore, Store};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Lessons checkpoint (partition) file in a store folder.
pub const LESSONS_FILE: &str = "lessons.nxdbp";
/// Lessons journal file in a store folder.
pub const LESSONS_JOURNAL: &str = "lessons.journal";
/// Raw error samples file in a store folder.
pub const SAMPLES_FILE: &str = "lessons-samples.journal";
/// Format of the lessons files written now.
pub const LESSONS_FORMAT: &str = "nxdb-lessons-v1";
/// Longest stored error text (bytes, after scrubbing).
pub const MAX_ERROR_BYTES: usize = 2048;
/// Longest stored context text.
pub const MAX_CONTEXT_BYTES: usize = 2048;
/// Longest fix text.
pub const MAX_FIX_BYTES: usize = 4096;
/// What a taught summary says about a fix that did not hold.
const FIX_FAILED: &str = ": the error came back";
/// The source under which the summary of the lesson `sig` is taught.
fn lesson_source(sig: &str) -> String {
    format!("lesson:{sig}")
}
/// Longest summary taught to the store.
pub const MAX_SUMMARY_BYTES: usize = 16 * 1024;
/// Candidate fixes kept per lesson (LRN-5); the lowest-scored is dropped beyond this (CWE-400).
pub const MAX_FIXES_PER_LESSON: usize = 8;
/// Most other shapes listed on a family head (LRN-6).
const MAX_ALSO: usize = 20;
/// Error text read for a shape (bytes).
const MAX_SHAPE_INPUT: usize = 16 * 1024;
/// Journal size at which a write folds it into the checkpoint.
const FOLD_BYTES: u64 = 256 << 10;
/// Largest journal read (CWE-400).
const MAX_JOURNAL_BYTES: u64 = 64 << 20;
/// Largest checkpoint segment read (CWE-400).
const MAX_CHECKPOINT_BYTES: u64 = 256 << 20;
/// Longest journal line (CWE-400).
const MAX_LINE_BYTES: usize = 256 * 1024;
/// Most imported HistoryTest runs remembered (CWE-770).
const MAX_IMPORTS: usize = 200_000;
/// Largest `manifest.json` read by the HistoryTest importer.
const MAX_MANIFEST_BYTES: u64 = 1 << 20;
/// Largest `RUN.md` read by the HistoryTest importer.
const MAX_RUNMD_BYTES: u64 = 256 * 1024;
/// Most run folders looked at in one import.
const MAX_IMPORT_RUNS: usize = 100_000;
/// Dead sample lines tolerated beyond the live ones before the samples file is rewritten.
const SAMPLE_SLACK: usize = 64;
/// Lesson states.
pub const STATUSES: &[&str] = &["open", "learned", "verified", "regressed", "unresolved"];

/// A fixed error code (as catdb's `CatDbError`): `bad_tool`, `bad_signature`, `bad_status`, `bad_label`,
/// `empty_text`, `not_found`, `no_fix`, `not_a_store`, `busy`, `io`, `damaged`, `store`, `store_part_away`,
/// `store_needs_two_topics`, `too_many`.
///
/// Security: codes are static strings, never paths or file contents (CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LessonError(pub &'static str);

impl std::fmt::Display for LessonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

type Res<T> = Result<T, LessonError>;

/// Limits of the experience memory (catdb's defaults).
#[derive(Debug, Clone)]
pub struct LessonLimits {
    /// Newest raw samples kept per open lesson.
    pub samples_per_lesson: i64,
    /// Raw samples kept in total (oldest dropped first).
    pub max_samples: i64,
    /// Lessons kept (lowest value evicted first).
    pub max_lessons: i64,
    /// Days after which an open lesson without a fix, or a fix never verified, is consolidated anyway.
    pub settle_after_days: i64,
}

impl Default for LessonLimits {
    fn default() -> Self {
        Self {
            samples_per_lesson: 4,
            max_samples: 5000,
            max_lessons: 10_000,
            settle_after_days: 30,
        }
    }
}

/// One lesson as shown to agents and people (catdb's fields).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Lesson {
    pub signature: String,
    pub tool: String,
    pub shape: String,
    /// `open`, `learned`, `verified`, `regressed`, `unresolved`.
    pub status: String,
    pub occurrences: i64,
    pub regressions: i64,
    pub successes: i64,
    pub first_seen: i64,
    pub last_seen: i64,
    pub fix: Option<String>,
    pub fix_source: Option<String>,
    /// 0..1: how much the fix is trusted (verified successes raise it, regressions halve it).
    pub confidence: f64,
    /// Consolidated summary (set once samples were cleared). Always for the state above, also while the store still has an
    /// older text about this lesson.
    pub summary: Option<String>,
    /// Raw samples still stored for this lesson.
    pub samples: i64,
}

/// Whether a verified fix of the lesson failed later and none was verified since.
fn has_failed_fix(r: &Rec) -> bool {
    matches!(r.status.as_str(), "regressed" | "learned") && r.reg > 0
}

/// Result of recording a failure.
#[derive(Debug, Clone, Serialize)]
pub struct FailureOutcome {
    pub signature: String,
    pub status: String,
    pub occurrences: i64,
    /// The failure came back after a verified fix (the fix did not hold).
    pub regressed: bool,
    /// What fixed it before, if anything (reference text, never executed).
    pub known_fix: Option<String>,
    pub confidence: f64,
    /// Why the lesson's text in the store could not be brought up to date (a code of [`LessonError`]); absent when nothing
    /// was to be done or it worked. The failure is recorded either way. Until the next failure or verified success of this
    /// lesson, a question to the store may get the old text, which still praises the fix.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary_not_updated: Option<&'static str>,
}

/// One candidate fix with its record (LRN-5).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FixCandidate {
    pub fix: String,
    pub source: String,
    pub successes: i64,
    pub failures: i64,
    /// Posterior mean success rate `(s+1)/(s+f+2)`; the highest is the one shown.
    pub score: f64,
}

/// A lesson that looks like the asked error without being the same shape (LRN-10).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SimilarLesson {
    pub lesson: Lesson,
    /// `one_slot`: the same words but one.
    pub how: &'static str,
    pub similarity: f64,
}

/// Result of a compaction pass.
#[derive(Debug, Clone, Serialize, Default)]
pub struct CompactReport {
    pub consolidated: usize,
    pub unresolved: usize,
    pub samples_deleted: i64,
    pub lessons_evicted: usize,
}

/// Storage figures.
#[derive(Debug, Clone, Serialize)]
pub struct LessonStats {
    pub lessons: i64,
    pub by_status: Vec<(String, i64)>,
    pub samples: i64,
    pub sample_bytes: i64,
    /// NXDB: bytes of the three lesson files on disk.
    pub file_bytes: u64,
}

/// Result of a family merge (LRN-6).
#[derive(Debug, Clone, Serialize, Default)]
pub struct MergeReport {
    pub families: usize,
    pub lessons_merged: usize,
}

/// A digest of recent experience (LRN-6).
#[derive(Debug, Clone, Serialize)]
pub struct LessonDigest {
    pub since: i64,
    pub lessons_active: i64,
    pub failures_in_active: i64,
    pub verified_since: i64,
    pub open: i64,
    pub top: Vec<Lesson>,
    pub regressed: Vec<Lesson>,
    pub samples_stored: i64,
    pub sample_bytes: i64,
}

/// Result of a HistoryTest import (LRN-4).
#[derive(Debug, Clone, Serialize, Default)]
pub struct HistoryImportReport {
    pub runs_seen: usize,
    pub failures_recorded: usize,
    pub verified_by_pass: usize,
    pub already_imported: usize,
    /// Invalid, partial or unreadable runs.
    pub skipped: usize,
}

/// A stored candidate fix.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct FixRec {
    fix: String,
    source: String,
    s: i64,
    f: i64,
    at: i64,
    /// Insertion order within the lesson (ties are broken newest first, as catdb's row ids).
    n: u64,
}

impl FixRec {
    fn score(&self) -> f64 {
        (self.s as f64 + 1.0) / ((self.s + self.f) as f64 + 2.0)
    }

    /// Exact score comparison by cross-multiplication (no float ties lost to rounding).
    fn cmp_score(&self, o: &FixRec) -> std::cmp::Ordering {
        let a = (self.s as i128 + 1) * ((o.s + o.f) as i128 + 2);
        let b = (o.s as i128 + 1) * ((self.s + self.f) as i128 + 2);
        a.cmp(&b)
    }
}

/// A stored lesson (the journal and checkpoint form).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Rec {
    sig: String,
    tool: String,
    shape: String,
    status: String,
    occ: i64,
    reg: i64,
    succ: i64,
    first: i64,
    last: i64,
    fix: Option<String>,
    fix_source: Option<String>,
    fixed_at: Option<i64>,
    verified_at: Option<i64>,
    conf: f64,
    summary: Option<String>,
    example: Option<String>,
    passage: Option<u64>,
    consolidated_at: Option<i64>,
    also: Vec<String>,
    fixes: Vec<FixRec>,
    next_fix: u64,
}

impl Rec {
    /// Re-validates a record read from disk (untrusted).
    ///
    /// Security: allow-lists and caps on every field (CWE-20, CWE-400); confidence finite in 0..=1.
    fn valid(&self) -> bool {
        let text_ok = |t: &Option<String>, max: usize| t.as_ref().is_none_or(|s| s.len() <= max + 3);
        check_signature(&self.sig)
            && check_tool(&self.tool) == Some(self.tool.as_str())
            && self.shape.len() <= text::MAX_SHAPE_CHARS * 4
            && STATUSES.contains(&self.status.as_str())
            && self.occ >= 0
            && self.reg >= 0
            && self.succ >= 0
            && self.conf.is_finite()
            && (0.0..=1.0).contains(&self.conf)
            && text_ok(&self.fix, MAX_FIX_BYTES)
            && self
                .fix_source
                .as_ref()
                .is_none_or(|s| valid_source(s) || s == "unknown")
            && text_ok(&self.summary, MAX_SUMMARY_BYTES)
            && text_ok(&self.example, 300)
            && self.also.len() <= MAX_ALSO
            && self.also.iter().all(|a| a.len() <= text::MAX_SHAPE_CHARS * 4)
            && self.fixes.len() <= 64
            && self.fixes.iter().all(|f| {
                f.fix.len() <= MAX_FIX_BYTES + 3
                    && (valid_source(&f.source) || f.source == "unknown")
                    && f.s >= 0
                    && f.f >= 0
                    && f.n < self.next_fix
            })
    }

    /// Candidates best first: score, then newest (catdb's ORDER BY).
    fn ranked(&self) -> Vec<&FixRec> {
        let mut v: Vec<&FixRec> = self.fixes.iter().collect();
        v.sort_by(|a, b| b.cmp_score(a).then(b.at.cmp(&a.at)).then(b.n.cmp(&a.n)));
        v
    }

    /// Adds a candidate unless the same text is already one (catdb's INSERT OR IGNORE).
    fn add_candidate(&mut self, fix: &str, source: &str, at: i64) {
        if !self.fixes.iter().any(|c| c.fix == fix) {
            self.fixes.push(FixRec {
                fix: fix.to_string(),
                source: source.to_string(),
                s: 0,
                f: 0,
                at,
                n: self.next_fix,
            });
            self.next_fix += 1;
        }
    }

    /// LRN-5: makes sure the shown fix is a candidate, credits it with a success or failure, and shows the
    /// best-scored candidate. Returns whether the shown fix changed.
    fn fix_outcome(&mut self, success: Option<bool>, now: i64) -> bool {
        let Some(fix) = self.fix.clone() else {
            return false;
        };
        let src = self.fix_source.clone().unwrap_or_else(|| "unknown".into());
        self.add_candidate(&fix, &src, now);
        if let Some(ok) = success {
            if let Some(c) = self.fixes.iter_mut().find(|c| c.fix == fix) {
                if ok {
                    c.s += 1;
                } else {
                    c.f += 1;
                }
            }
        }
        let best = self.ranked().first().map(|b| (b.fix.clone(), b.source.clone()));
        match best {
            Some((bf, bs)) if bf != fix => {
                self.fix = Some(bf);
                self.fix_source = Some(bs);
                self.fixed_at = Some(now);
                true
            }
            _ => false,
        }
    }
}

/// A fix source label: `[a-z]{1,16}`.
fn valid_source(s: &str) -> bool {
    !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_lowercase())
}

/// A remembered HistoryTest run (LRN-4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Import {
    verdict: String,
    sig: Option<String>,
}

/// The whole lesson state (the checkpoint segment's JSON).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    format: String,
    lessons: BTreeMap<String, Rec>,
    aliases: BTreeMap<String, String>,
    imports: BTreeMap<String, Import>,
}

/// One change in a journal line.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Op {
    /// A lesson's whole new state.
    Put { l: Box<Rec> },
    /// A lesson removed (samples were cleared first).
    Del { sig: String },
    /// A merged shape now counts for `head` (LRN-6).
    Alias { sig: String, head: String },
    /// A HistoryTest run was imported (LRN-4).
    Import {
        run: String,
        verdict: String,
        sig: Option<String>,
    },
}

impl State {
    /// Applies one op after checking it (journal replay and live writes use the same rules).
    ///
    /// Security: every value re-validated (CWE-20); an op that fails is damage, not skipped (fail closed).
    fn apply(&mut self, op: Op) -> Res<()> {
        match op {
            Op::Put { l } => {
                if !l.valid() {
                    return Err(LessonError("damaged"));
                }
                self.lessons.insert(l.sig.clone(), *l);
            }
            Op::Del { sig } => {
                if !check_signature(&sig) {
                    return Err(LessonError("damaged"));
                }
                self.lessons.remove(&sig);
                self.aliases.retain(|_, h| *h != sig);
            }
            Op::Alias { sig, head } => {
                if !check_signature(&sig) || !check_signature(&head) || sig == head {
                    return Err(LessonError("damaged"));
                }
                for h in self.aliases.values_mut() {
                    if *h == sig {
                        *h = head.clone();
                    }
                }
                self.aliases.insert(sig, head);
            }
            Op::Import { run, verdict, sig } => {
                if run.is_empty()
                    || run.len() > 200
                    || verdict.len() > 20
                    || sig.as_deref().is_some_and(|s| !check_signature(s))
                {
                    return Err(LessonError("damaged"));
                }
                if self.imports.len() >= MAX_IMPORTS && !self.imports.contains_key(&run) {
                    return Err(LessonError("too_many"));
                }
                self.imports.insert(run, Import { verdict, sig });
            }
        }
        Ok(())
    }

    fn valid(&self) -> bool {
        self.format == LESSONS_FORMAT
            && self.lessons.iter().all(|(k, l)| *k == l.sig && l.valid())
            && self
                .aliases
                .iter()
                .all(|(a, h)| check_signature(a) && check_signature(h) && a != h)
            && self.imports.len() <= MAX_IMPORTS
    }
}

/// A raw error sample (scrubbed).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum SampleOp {
    Add {
        sig: String,
        at: i64,
        error: String,
        context: String,
    },
    Drop {
        seqs: Vec<u64>,
    },
}

/// A live sample in memory.
#[derive(Debug, Clone)]
struct Sample {
    sig: String,
    at: i64,
    error: String,
    context: String,
}

// ----------------------------------------------------------------------------------------------------------------
// Hash-chained line files
// ----------------------------------------------------------------------------------------------------------------

/// A chained line file kind: file name, header tag, hash domain.
struct ChainKind {
    file: &'static str,
    tag: &'static str,
    domain: &'static [u8],
}

const MAIN: ChainKind = ChainKind {
    file: LESSONS_JOURNAL,
    tag: "NXDBLJ1",
    domain: b"NXDB-LESSONS-V1\0",
};
const SAMPLES: ChainKind = ChainKind {
    file: SAMPLES_FILE,
    tag: "NXDBLS1",
    domain: b"NXDB-LESSON-SAMPLES-V1\0",
};

/// Where the next line of a chained file goes.
#[derive(Debug, Clone)]
struct Tail {
    valid_len: u64,
    last: [u8; 32],
    last_seq: u64,
}

/// A chained file as read: header words after the tag, committed lines (seq, json), tail.
struct ChainRead {
    header: Vec<String>,
    lines: Vec<(u64, String)>,
    tail: Tail,
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Hash of line `seq` with `json`, chained from `prev`.
fn line_hash(k: &ChainKind, prev: &[u8; 32], seq: u64, json: &str) -> [u8; 32] {
    sha(&[k.domain, prev, format!("{seq} ").as_bytes(), json.as_bytes()])
}

/// The full text of one line.
fn line_text(seq: u64, h: &[u8; 32], json: &str) -> String {
    format!("{seq} {} {json}\n", hex(h))
}

/// 64 hex digits -> 32 bytes.
fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Reads a regular file (no link) of at most `cap` bytes; None when absent.
///
/// Security: the file is opened first and checked through its handle (no lstat-then-open window, CWE-367), links
/// refused on Unix (O_NOFOLLOW, CWE-59), size capped before reading (CWE-400).
fn read_file_capped(path: &Path, cap: u64) -> Res<Option<Vec<u8>>> {
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW);
    }
    let f = match o.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(LessonError("io")),
    };
    let md = f.metadata().map_err(|_| LessonError("io"))?;
    if !md.is_file() || md.len() > cap {
        return Err(LessonError("damaged"));
    }
    let mut b = Vec::with_capacity(md.len() as usize);
    f.take(cap + 1).read_to_end(&mut b).map_err(|_| LessonError("io"))?;
    if b.len() as u64 > cap {
        return Err(LessonError("damaged"));
    }
    Ok(Some(b))
}

/// Parses a chained file of kind `k`.
///
/// A last line without a newline, or a bad last line, is a torn append (not committed: ignored, cut by the next
/// writer). A bad line with committed lines after it is damage (fail closed).
///
/// Security: line length capped (CWE-400); every hash checked from the header seed (NIST SI-7, CWE-345); sequence
/// numbers strictly increase (no replayed or reordered lines).
fn chain_parse(k: &ChainKind, b: &[u8]) -> Res<ChainRead> {
    let damaged = LessonError("damaged");
    let nl = b.iter().position(|c| *c == b'\n').ok_or(damaged)?;
    let head_line = std::str::from_utf8(&b[..nl]).map_err(|_| damaged)?;
    let mut words = head_line.split(' ');
    if words.next() != Some(k.tag) {
        return Err(damaged);
    }
    let header: Vec<String> = words.map(str::to_string).collect();
    let mut prev = sha(&[k.domain, &b[..=nl]]);
    let mut pos = nl + 1;
    let mut last_seq = 0u64;
    let mut lines = Vec::new();
    while pos < b.len() {
        let Some(rel) = b[pos..].iter().position(|c| *c == b'\n') else {
            break; // torn tail (no newline)
        };
        let end = pos + rel;
        let parsed = (|| {
            if rel > MAX_LINE_BYTES {
                return None;
            }
            let s = std::str::from_utf8(&b[pos..end]).ok()?;
            let (seq, rest) = s.split_once(' ')?;
            let (h, json) = rest.split_once(' ')?;
            let seq: u64 = seq.parse().ok()?;
            let h = unhex32(h)?;
            (seq > last_seq && line_hash(k, &prev, seq, json) == h).then(|| (seq, h, json.to_string()))
        })();
        match parsed {
            Some((seq, h, json)) => {
                lines.push((seq, json));
                prev = h;
                last_seq = seq;
                pos = end + 1;
            }
            // SECURITY: a bad line with bytes after it is damage, not a torn append (NIST SI-7).
            None if end + 1 < b.len() => return Err(damaged),
            None => break,
        }
    }
    Ok(ChainRead {
        header,
        lines,
        tail: Tail {
            valid_len: pos as u64,
            last: prev,
            last_seq,
        },
    })
}

/// The bytes of a new chained file: header words, then `lines` (seq, json) chained from its seed.
fn chain_build(k: &ChainKind, header: &[String], lines: &[(u64, String)]) -> (Vec<u8>, Tail) {
    let mut b = format!("{} {}\n", k.tag, header.join(" ")).into_bytes();
    let mut prev = sha(&[k.domain, &b]);
    let mut last_seq = 0;
    for (seq, json) in lines {
        let h = line_hash(k, &prev, *seq, json);
        b.extend_from_slice(line_text(*seq, &h, json).as_bytes());
        prev = h;
        last_seq = *seq;
    }
    let tail = Tail {
        valid_len: b.len() as u64,
        last: prev,
        last_seq,
    };
    (b, tail)
}

/// Maps a store error text to a fixed lesson error code.
///
/// The store's own text can hold a file name, so only fixed codes leave this module (CWE-209). The one cause a
/// person can fix by themselves gets its own code: a store with a single topic cannot route (`EditStore::open`
/// refuses it), which PC run 2026-12-20 showed as a bare `store` after 3 lessons. So does a part of the store that is in
/// an archive or on a warm drive that is not connected (the texts of `store::tiers::unreadable_hint`): it is not damaged
/// and can be brought back.
fn store_error(e: &str) -> LessonError {
    if e.contains("at least two topics") {
        LessonError("store_needs_two_topics")
    } else if e.starts_with("partition ") && (e.contains(" is in archive ") || e.contains(" is on the warm drive")) {
        LessonError("store_part_away")
    } else {
        LessonError("store")
    }
}

/// Makes a lesson file owner-only.
///
/// Security: error text and fixes may name private paths or hosts even after scrubbing (CWE-732, CWE-200).
fn owner_only(path: &Path) -> Res<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|_| LessonError("io"))?;
    }
    #[cfg(windows)]
    crate::winacl::restrict_to_owner(path).map_err(|_| LessonError("io"))?;
    #[cfg(not(any(unix, windows)))]
    let _ = path;
    Ok(())
}

/// Syncs a folder so a rename in it survives a crash (Unix).
fn sync_dir(dir: &Path) -> Res<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| LessonError("io"))?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Writes `bytes` as `dir/file` whole: owner-only temp file (create_new), synced, renamed over, folder synced.
///
/// Security: readers see the old or the new file, never a mix (CWE-367, CWE-662); create_new never follows or
/// reuses a path (CWE-59).
fn write_whole(dir: &Path, file: &str, bytes: &[u8]) -> Res<()> {
    let dest = dir.join(file);
    let tmp = crate::partition::temp_path_for(&dest).map_err(|_| LessonError("io"))?;
    let _ = std::fs::remove_file(&tmp);
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let done = (|| {
        let mut f = o.open(&tmp).map_err(|_| LessonError("io"))?;
        f.write_all(bytes).map_err(|_| LessonError("io"))?;
        f.sync_all().map_err(|_| LessonError("io"))?;
        drop(f);
        owner_only(&tmp)?;
        std::fs::rename(&tmp, &dest).map_err(|_| LessonError("io"))?;
        sync_dir(dir)
    })();
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// Appends `lines` (seq, json) to an existing chained file whose committed end is `tail`, then syncs.
///
/// Security: a torn tail from a crashed writer is cut first so the chain stays contiguous (CWE-662); the data sync
/// is the commit point; the journal cap is enforced before writing (CWE-400).
fn chain_append(k: &ChainKind, dir: &Path, tail: &mut Tail, lines: &[(u64, String)]) -> Res<u64> {
    let mut text = String::new();
    let mut prev = tail.last;
    let mut last_seq = tail.last_seq;
    for (seq, json) in lines {
        if *seq <= last_seq || json.len() > MAX_LINE_BYTES || json.contains('\n') {
            return Err(LessonError("too_many"));
        }
        let h = line_hash(k, &prev, *seq, json);
        text.push_str(&line_text(*seq, &h, json));
        prev = h;
        last_seq = *seq;
    }
    if tail.valid_len + text.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(LessonError("too_many"));
    }
    let path = dir.join(k.file);
    let mut f = OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|_| LessonError("io"))?;
    let on_disk = f.metadata().map_err(|_| LessonError("io"))?.len();
    if on_disk < tail.valid_len {
        return Err(LessonError("busy")); // shrank under us: re-read
    }
    if on_disk > tail.valid_len {
        f.set_len(tail.valid_len).map_err(|_| LessonError("io"))?;
    }
    f.seek(SeekFrom::Start(tail.valid_len)).map_err(|_| LessonError("io"))?;
    f.write_all(text.as_bytes()).map_err(|_| LessonError("io"))?;
    // SECURITY: the commit point: durable before the call returns (CWE-662).
    f.sync_data().map_err(|_| LessonError("io"))?;
    tail.valid_len += text.len() as u64;
    tail.last = prev;
    tail.last_seq = last_seq;
    Ok(text.len() as u64)
}

// ----------------------------------------------------------------------------------------------------------------
// The lessons handle
// ----------------------------------------------------------------------------------------------------------------

/// What files looked like when this handle last read or wrote them (to see another writer's changes).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Stamp {
    journal: Option<u64>,
    checkpoint: Option<(u64, Option<std::time::SystemTime>)>,
    samples: Option<u64>,
}

impl Stamp {
    fn now(dir: &Path) -> Stamp {
        let md = |f: &str| std::fs::symlink_metadata(dir.join(f)).ok();
        Stamp {
            journal: md(LESSONS_JOURNAL).map(|m| m.len()),
            checkpoint: md(LESSONS_FILE).map(|m| (m.len(), m.modified().ok())),
            samples: md(SAMPLES_FILE).map(|m| m.len()),
        }
    }
}

/// The store handle that consolidated lessons are taught through.
enum Sink {
    None,
    Edit(Box<EditStore>),
    Full(Box<Store>),
}

/// The experience memory of one store folder.
///
/// Reads are served from memory (loaded at open and by [`Lessons::refresh`]); every write takes the store's edit
/// lock, re-reads the files if another process changed them, appends one synced journal line, and folds the
/// journal into the lessons partition when it passes 1 MiB.
pub struct Lessons {
    dir: PathBuf,
    st: State,
    /// Journal tail (None: no journal file in force; the first write creates one).
    jtail: Option<Tail>,
    base_seq: u64,
    base_root: String,
    samples: BTreeMap<u64, Sample>,
    by_sig: HashMap<String, BTreeSet<u64>>,
    sample_bytes: i64,
    /// Dead lines (dropped or stale samples) still in the samples file.
    sample_dead: usize,
    stile: Option<Tail>,
    sample_epoch: u64,
    next_sample: u64,
    stamp: Stamp,
    /// A write failed part way: memory may not match disk; the next call re-reads.
    stale: bool,
    sink: Sink,
    /// Where the text of forgotten summaries may still be readable ([`Lessons::text_may_remain_in`]).
    still_in: BTreeSet<String>,
}

impl Lessons {
    /// Opens the experience memory of store folder `dir` (a folder made by `nxdb store build`). No lesson file is
    /// needed: an empty memory is created by the first write.
    ///
    /// Errors: `not_a_store` (no router.nxdbp), `damaged` (a file fails its chain, hash or value checks), `io`.
    pub fn open(dir: &Path) -> Res<Lessons> {
        if !dir.join("router.nxdbp").is_file() {
            return Err(LessonError("not_a_store"));
        }
        let mut l = Lessons {
            dir: dir.to_path_buf(),
            st: State::default(),
            jtail: None,
            base_seq: 0,
            base_root: "none".into(),
            samples: BTreeMap::new(),
            by_sig: HashMap::new(),
            sample_bytes: 0,
            sample_dead: 0,
            stile: None,
            sample_epoch: 0,
            next_sample: 1,
            stamp: Stamp::default(),
            stale: false,
            sink: Sink::None,
            still_in: BTreeSet::new(),
        };
        l.reload()?;
        Ok(l)
    }

    /// Teaches consolidated lessons through `store` (an open handle of the same folder) and keeps it, so a caller
    /// that composes context from it sees new lessons at once. Without one, an edit-only handle is opened when the
    /// first lesson is consolidated.
    pub fn attach_store(&mut self, store: Store) {
        self.sink = Sink::Full(Box::new(store));
    }

    /// Counts what the attached store reads for its tiers ([`Store::count_uses`]); nothing without one.
    pub fn count_uses(&mut self) {
        if let Sink::Full(s) = &mut self.sink {
            s.count_uses();
        }
    }

    /// The attached full store, if any (see [`Lessons::attach_store`]).
    pub fn store(&self) -> Option<&Store> {
        match &self.sink {
            Sink::Full(s) => Some(s),
            _ => None,
        }
    }

    /// Brings the attached full store to the state its files have now ([`Store::refresh`]): another handle or program
    /// may have taught or forgotten since. Nothing to do without one.
    ///
    /// # Errors
    /// As for an open; the old state must not be used then (it could show a forgotten text, CWE-212).
    pub fn refresh_store(&mut self) -> Res<()> {
        match &mut self.sink {
            Sink::Full(s) => s.refresh().map(|_| ()).map_err(|e| store_error(&e)),
            _ => Ok(()),
        }
    }

    /// The store folder.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Re-reads the files when another process changed them (cheap: three metadata calls otherwise).
    pub fn refresh(&mut self) -> Res<()> {
        if self.stale || Stamp::now(&self.dir) != self.stamp {
            self.reload()?;
        }
        Ok(())
    }

    /// Reads checkpoint, journal and samples from disk.
    fn reload(&mut self) -> Res<()> {
        // The journal is read BEFORE the checkpoint: a fold that runs in between (new checkpoint, then new journal)
        // is then seen as "journal already folded", never as a checkpoint missing its newest lines.
        let stamp_before = Stamp::now(&self.dir);
        let jbytes = read_file_capped(&self.dir.join(LESSONS_JOURNAL), MAX_JOURNAL_BYTES)?;
        let (mut st, base_seq, base_root) = match self.read_checkpoint()? {
            Some(x) => x,
            None => (
                State {
                    format: LESSONS_FORMAT.into(),
                    ..State::default()
                },
                0,
                "none".to_string(),
            ),
        };
        let mut jtail = None;
        if let Some(b) = jbytes {
            let cr = chain_parse(&MAIN, &b)?;
            let (hs, hr) = match cr.header.as_slice() {
                [s, r] => (s.parse::<u64>().map_err(|_| LessonError("damaged"))?, r.clone()),
                _ => return Err(LessonError("damaged")),
            };
            if hs == base_seq && hr == base_root {
                for (_, json) in &cr.lines {
                    let ops: Vec<Op> = serde_json::from_str(json).map_err(|_| LessonError("damaged"))?;
                    for op in ops {
                        st.apply(op)?;
                    }
                }
                jtail = Some(cr.tail);
            } else if cr.tail.last_seq > base_seq || hs > base_seq {
                // SECURITY: a journal that extends another state with newer lines is refused (NIST SI-7).
                return Err(LessonError("damaged"));
            }
            // else: an older journal fully folded into the checkpoint; the next write replaces it.
        }
        self.st = st;
        self.jtail = jtail;
        self.base_seq = base_seq;
        self.base_root = base_root;
        self.load_samples()?;
        self.stamp = stamp_before;
        self.stale = false;
        Ok(())
    }

    /// Reads and verifies the lessons partition: (state, its sequence number, its Merkle root).
    ///
    /// Security: every chunk is verified by the partition reader (NIST SI-7); segment length capped before reading
    /// (CWE-400); JSON with unknown keys refused and every lesson re-validated (CWE-20).
    fn read_checkpoint(&self) -> Res<Option<(State, u64, String)>> {
        let path = self.dir.join(LESSONS_FILE);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(LessonError("io")),
            Ok(m) if !m.is_file() => return Err(LessonError("damaged")),
            Ok(_) => {}
        }
        let mut r = PartitionReader::open(&path).map_err(|_| LessonError("damaged"))?;
        let m = r.manifest().clone();
        if m.attrs.get("lessons_format").map(String::as_str) != Some(LESSONS_FORMAT) {
            return Err(LessonError("damaged"));
        }
        let seq: u64 = m
            .attrs
            .get("seq")
            .and_then(|s| s.parse().ok())
            .ok_or(LessonError("damaged"))?;
        let len = r.segment("lessons/json").ok_or(LessonError("damaged"))?.length;
        if len > MAX_CHECKPOINT_BYTES {
            return Err(LessonError("damaged"));
        }
        let b = r
            .read_range("lessons/json", 0, len, MAX_CHECKPOINT_BYTES)
            .map_err(|_| LessonError("damaged"))?;
        let st: State = serde_json::from_slice(&b).map_err(|_| LessonError("damaged"))?;
        if !st.valid() {
            return Err(LessonError("damaged"));
        }
        Ok(Some((st, seq, m.root)))
    }

    /// Reads the samples file: live samples are those added and not dropped, of lessons that exist.
    fn load_samples(&mut self) -> Res<()> {
        self.samples.clear();
        self.by_sig.clear();
        self.sample_bytes = 0;
        self.sample_dead = 0;
        self.stile = None;
        self.sample_epoch = 0;
        self.next_sample = 1;
        let Some(b) = read_file_capped(&self.dir.join(SAMPLES_FILE), MAX_JOURNAL_BYTES)? else {
            return Ok(());
        };
        let cr = chain_parse(&SAMPLES, &b)?;
        let (epoch, floor) = match cr.header.as_slice() {
            [e, n] => (
                e.parse::<u64>().map_err(|_| LessonError("damaged"))?,
                n.parse::<u64>().map_err(|_| LessonError("damaged"))?,
            ),
            _ => return Err(LessonError("damaged")),
        };
        let mut all: BTreeMap<u64, Sample> = BTreeMap::new();
        let mut dead = 0usize;
        for (seq, json) in &cr.lines {
            match serde_json::from_str::<SampleOp>(json).map_err(|_| LessonError("damaged"))? {
                SampleOp::Add {
                    sig,
                    at,
                    error,
                    context,
                } => {
                    if !check_signature(&sig)
                        || error.len() > MAX_ERROR_BYTES + 3
                        || context.len() > MAX_CONTEXT_BYTES + 3
                    {
                        return Err(LessonError("damaged"));
                    }
                    all.insert(
                        *seq,
                        Sample {
                            sig,
                            at,
                            error,
                            context,
                        },
                    );
                }
                SampleOp::Drop { seqs } => {
                    dead += 1;
                    for s in seqs {
                        if all.remove(&s).is_some() {
                            dead += 1;
                        }
                    }
                }
            }
        }
        for (seq, s) in all {
            if self.st.lessons.contains_key(&s.sig) {
                self.index_sample(seq, s);
            } else {
                // A sample of a lesson that is gone (a crash between two writes): dead, cleared by the next rewrite.
                dead += 1;
            }
        }
        self.sample_dead = dead;
        self.sample_epoch = epoch;
        self.next_sample = floor.max(cr.tail.last_seq + 1);
        self.stile = Some(cr.tail);
        Ok(())
    }

    fn index_sample(&mut self, seq: u64, s: Sample) {
        self.sample_bytes += (s.error.len() + s.context.len()) as i64;
        self.by_sig.entry(s.sig.clone()).or_default().insert(seq);
        self.samples.insert(seq, s);
    }

    fn unindex_sample(&mut self, seq: u64) -> Option<Sample> {
        let s = self.samples.remove(&seq)?;
        self.sample_bytes -= (s.error.len() + s.context.len()) as i64;
        if let Some(set) = self.by_sig.get_mut(&s.sig) {
            set.remove(&seq);
            if set.is_empty() {
                self.by_sig.remove(&s.sig);
            }
        }
        Some(s)
    }

    /// Runs one write: store edit lock, re-read if another process changed the files, then `f`. A failure leaves
    /// the handle marked stale (re-read at the next call), so memory never stays ahead of disk.
    ///
    /// Security: one writer at a time across processes (CWE-362); optimistic re-read before writing (CWE-367).
    fn write<T>(&mut self, f: impl FnOnce(&mut Self) -> Res<T>) -> Res<T> {
        let _lock = crate::store::edit::lock_once(&self.dir).map_err(|_| LessonError("busy"))?;
        self.refresh()?;
        self.stale = true;
        let out = f(self)?;
        if self.sample_dead > self.samples.len() + SAMPLE_SLACK {
            self.rewrite_samples()?;
        }
        self.stamp = Stamp::now(&self.dir);
        self.stale = false;
        Ok(out)
    }

    /// Commits `ops` as one journal line, then applies them in memory; folds when the journal is large.
    fn commit(&mut self, ops: Vec<Op>) -> Res<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let json = serde_json::to_string(&ops).map_err(|_| LessonError("io"))?;
        if self.jtail.is_none() {
            // A new journal for the checkpoint in force (published whole).
            let (b, tail) = chain_build(&MAIN, &[self.base_seq.to_string(), self.base_root.clone()], &[]);
            write_whole(&self.dir, LESSONS_JOURNAL, &b)?;
            self.jtail = Some(tail);
        }
        let tail = self.jtail.as_mut().expect("journal in force");
        let seq = tail.last_seq.max(self.base_seq) + 1;
        chain_append(&MAIN, &self.dir, tail, &[(seq, json)])?;
        for op in ops {
            self.st.apply(op)?;
        }
        if self.jtail.as_ref().is_some_and(|t| t.valid_len > FOLD_BYTES) {
            self.fold()?;
        }
        Ok(())
    }

    /// Writes the whole state as a new lessons partition and starts an empty journal on it.
    ///
    /// Crash safety: the checkpoint is renamed in first; an old journal whose lines are all folded is then ignored
    /// by readers (its last seq is not above the checkpoint's) until the new journal replaces it.
    fn fold(&mut self) -> Res<()> {
        let seq = self.jtail.as_ref().map(|t| t.last_seq).unwrap_or(0).max(self.base_seq);
        let json = serde_json::to_vec(&self.st).map_err(|_| LessonError("io"))?;
        let dest = self.dir.join(LESSONS_FILE);
        let chunks = json.len() as u64 / (64 * 1024) + 1;
        let reserve = 4096 + chunks * 160;
        let mut w = PartitionWriter::create_replacing(&dest, 64 * 1024, reserve).map_err(|_| LessonError("io"))?;
        w.set_attr("lessons_format", LESSONS_FORMAT);
        w.set_attr("seq", &seq.to_string());
        w.add_segment(
            "lessons/json",
            SegmentKind::Table,
            BTreeMap::new(),
            &mut &json[..],
            json.len() as u64,
        )
        .map_err(|_| LessonError("io"))?;
        let m = w.finish().map_err(|_| LessonError("io"))?;
        owner_only(&dest)?;
        let (b, tail) = chain_build(&MAIN, &[seq.to_string(), m.root.clone()], &[]);
        write_whole(&self.dir, LESSONS_JOURNAL, &b)?;
        self.base_seq = seq;
        self.base_root = m.root;
        self.jtail = Some(tail);
        Ok(())
    }

    /// Folds the journal into the lessons partition now (the CLI's `lesson fold`).
    pub fn fold_now(&mut self) -> Res<()> {
        self.write(|s| s.fold())
    }

    /// Appends one sample (and the drops the caps need) to the samples file.
    fn sample_add(&mut self, sig: &str, at: i64, error: String, context: String, lim: &LessonLimits) -> Res<()> {
        let seq = self.next_sample;
        // SECURITY: keep only the newest samples per lesson and in total (CWE-400, CWE-770).
        let mut drop = Vec::new();
        let per = lim.samples_per_lesson.max(1) as usize;
        if let Some(set) = self.by_sig.get(sig) {
            let over = (set.len() + 1).saturating_sub(per);
            drop.extend(set.iter().take(over).copied());
        }
        let total = lim.max_samples.max(1) as usize;
        let live_after = self.samples.len() + 1 - drop.len();
        if live_after > total {
            let need = live_after - total;
            let extra: Vec<u64> = self
                .samples
                .keys()
                .filter(|k| !drop.contains(k))
                .take(need)
                .copied()
                .collect();
            drop.extend(extra);
        }
        let add = SampleOp::Add {
            sig: sig.to_string(),
            at,
            error,
            context,
        };
        let mut lines = vec![(seq, serde_json::to_string(&add).map_err(|_| LessonError("io"))?)];
        if !drop.is_empty() {
            drop.sort_unstable();
            let d = SampleOp::Drop { seqs: drop.clone() };
            lines.push((seq + 1, serde_json::to_string(&d).map_err(|_| LessonError("io"))?));
        }
        if self.stile.is_none() {
            let (b, tail) = chain_build(&SAMPLES, &[(self.sample_epoch + 1).to_string(), seq.to_string()], &[]);
            write_whole(&self.dir, SAMPLES_FILE, &b)?;
            self.sample_epoch += 1;
            self.stile = Some(tail);
        }
        chain_append(&SAMPLES, &self.dir, self.stile.as_mut().expect("samples file"), &lines)?;
        self.next_sample = seq + lines.len() as u64;
        if let SampleOp::Add {
            sig,
            at,
            error,
            context,
        } = add
        {
            self.index_sample(
                seq,
                Sample {
                    sig,
                    at,
                    error,
                    context,
                },
            );
        }
        for d in &drop {
            self.unindex_sample(*d);
        }
        if !drop.is_empty() {
            self.sample_dead += drop.len() + 1;
        }
        Ok(())
    }

    /// Rewrites the samples file with only the live samples (raw error bytes of cleared lessons leave the disk).
    ///
    /// Security: the new file replaces the old one whole (synced temp + rename, CWE-662); the old bytes are
    /// unlinked with it (owner rule: errors cleared once learned).
    fn rewrite_samples(&mut self) -> Res<()> {
        let mut lines = Vec::with_capacity(self.samples.len());
        for (seq, s) in &self.samples {
            let op = SampleOp::Add {
                sig: s.sig.clone(),
                at: s.at,
                error: s.error.clone(),
                context: s.context.clone(),
            };
            lines.push((*seq, serde_json::to_string(&op).map_err(|_| LessonError("io"))?));
        }
        let epoch = self.sample_epoch + 1;
        let (b, tail) = chain_build(&SAMPLES, &[epoch.to_string(), self.next_sample.to_string()], &lines);
        write_whole(&self.dir, SAMPLES_FILE, &b)?;
        self.sample_epoch = epoch;
        self.stile = Some(tail);
        self.sample_dead = 0;
        Ok(())
    }

    /// Removes every sample of `sig` and rewrites the samples file when any existed. Returns how many.
    fn samples_clear(&mut self, sig: &str) -> Res<i64> {
        let seqs: Vec<u64> = self
            .by_sig
            .get(sig)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        for s in &seqs {
            self.unindex_sample(*s);
        }
        if !seqs.is_empty() || self.sample_dead > 0 {
            self.rewrite_samples()?;
        }
        Ok(seqs.len() as i64)
    }

    // ------------------------------------------------------------------------------------------------------------
    // Store sink (taught summaries)
    // ------------------------------------------------------------------------------------------------------------

    fn ensure_sink(&mut self, reopen: bool) -> Res<()> {
        let need = reopen || matches!(self.sink, Sink::None);
        if !need {
            return Ok(());
        }
        match &mut self.sink {
            // The attached handle keeps its options and cache size.
            Sink::Full(s) => s.reopen().map_err(|e| store_error(&e))?,
            _ => self.sink = Sink::Edit(Box::new(EditStore::open(&self.dir).map_err(|e| store_error(&e))?)),
        }
        Ok(())
    }

    /// Teaches `text` to `topic` with source `source`; returns the document id (an identical text already in the
    /// topic is reused). One retry with a fresh handle when another writer changed the store.
    fn sink_teach(&mut self, topic: &str, text: &str, source: &str) -> Res<u64> {
        for attempt in 0..2 {
            self.ensure_sink(attempt > 0)?;
            let r = match &mut self.sink {
                Sink::Edit(e) => e.teach_with_source(topic, text, None, Some(source)),
                Sink::Full(s) => s.teach_with_source(topic, text, None, Some(source)),
                Sink::None => Err("no store".into()),
            };
            match r {
                Ok(r) => return Ok(r.duplicate_of.unwrap_or(r.id)),
                Err(e) if attempt == 0 && e.starts_with("the store changed") => continue,
                Err(e) => return Err(store_error(&e)),
            }
        }
        Err(LessonError("store"))
    }

    /// Places where the text of summaries this value has forgotten may still be readable: names of sealed archives,
    /// `warm` or `parts` (as `EditReport::text_may_remain_in`). Empty when the text is gone everywhere.
    pub fn text_may_remain_in(&self) -> Vec<String> {
        self.still_in.iter().cloned().collect()
    }

    /// Forgets the taught summary of the lesson `sig`; a document that is already gone is not an error (the lesson is
    /// the truth).
    ///
    /// Security: `id` was noted at an earlier time. When the document with this number is no summary of this lesson any
    /// more, it is somebody else's and stays (CWE-367, CWE-639).
    fn sink_forget(&mut self, id: u64, sig: &str) -> Res<()> {
        let source = lesson_source(sig);
        for attempt in 0..2 {
            self.ensure_sink(attempt > 0)?;
            let r = match &mut self.sink {
                Sink::Edit(e) => e.forget_from(id, Some(&source)),
                Sink::Full(s) => s.forget_from(id, Some(&source)),
                Sink::None => Err("no store".into()),
            };
            match r {
                Ok(r) => {
                    self.still_in.extend(r.text_may_remain_in);
                    return Ok(());
                }
                Err(e) if attempt == 0 && e.starts_with("the store changed") => continue,
                Err(e) if e.starts_with("no document") => return Ok(()),
                Err(e) => return Err(store_error(&e)),
            }
        }
        Err(LessonError("store"))
    }

    // ------------------------------------------------------------------------------------------------------------
    // Reads
    // ------------------------------------------------------------------------------------------------------------

    fn to_lesson(&self, r: &Rec) -> Lesson {
        Lesson {
            signature: r.sig.clone(),
            tool: r.tool.clone(),
            shape: r.shape.clone(),
            status: r.status.clone(),
            occurrences: r.occ,
            regressions: r.reg,
            successes: r.succ,
            first_seen: r.first,
            last_seen: r.last,
            fix: r.fix.clone(),
            fix_source: r.fix_source.clone(),
            confidence: r.conf,
            // Correctness: the text in the store can be behind (it could not be changed, or a fix was recorded since).
            summary: match &r.summary {
                Some(_) if self.summary_is_old(r) => Some(cut(&self.summary(r), MAX_SUMMARY_BYTES)),
                s => s.clone(),
            },
            samples: self.by_sig.get(&r.sig).map_or(0, |s| s.len() as i64),
        }
    }

    /// The lesson a signature belongs to after family merges (itself when not merged).
    fn resolve(&self, sig: &str) -> String {
        self.st.aliases.get(sig).cloned().unwrap_or_else(|| sig.to_string())
    }

    /// One lesson by signature. Errors: `bad_signature`.
    pub fn lesson_get(&self, sig: &str) -> Res<Option<Lesson>> {
        if !check_signature(sig) {
            return Err(LessonError("bad_signature"));
        }
        Ok(self.st.lessons.get(sig).map(|r| self.to_lesson(r)))
    }

    /// Exact lookup: the lesson for this tool + error shape, without recording anything. Errors: `bad_tool`.
    pub fn lesson_lookup(&self, tool: &str, error: &str) -> Res<Option<Lesson>> {
        let tool = check_tool(tool).ok_or(LessonError("bad_tool"))?;
        let sig = self.resolve(&signature(tool, &normalize(&cut(error, MAX_SHAPE_INPUT))));
        self.lesson_get(&sig)
    }

    /// The current lesson for a signature, following family merges (LRN-6 aliases).
    pub fn lesson_lookup_signature(&self, sig: &str) -> Res<Option<Lesson>> {
        if !check_signature(sig) {
            return Err(LessonError("bad_signature"));
        }
        self.lesson_get(&self.resolve(sig))
    }

    /// Lessons, newest first; optional `tool` and `status` filters; `limit` 1..=500.
    /// Errors: `bad_tool`, `bad_status`.
    pub fn lessons_list(&self, tool: Option<&str>, status: Option<&str>, limit: usize) -> Res<Vec<Lesson>> {
        let tool = tool.map(|t| check_tool(t).ok_or(LessonError("bad_tool"))).transpose()?;
        if let Some(s) = status {
            if !STATUSES.contains(&s) {
                return Err(LessonError("bad_status"));
            }
        }
        let mut v: Vec<&Rec> = self
            .st
            .lessons
            .values()
            .filter(|r| tool.is_none_or(|t| r.tool == t) && status.is_none_or(|s| r.status == s))
            .collect();
        v.sort_by(|a, b| b.last.cmp(&a.last).then(a.sig.cmp(&b.sig)));
        Ok(v.into_iter()
            .take(limit.clamp(1, 500))
            .map(|r| self.to_lesson(r))
            .collect())
    }

    /// LRN-5: candidate fixes of a lesson, best first. Errors: `bad_signature`.
    pub fn lesson_fixes(&self, sig: &str) -> Res<Vec<FixCandidate>> {
        if !check_signature(sig) {
            return Err(LessonError("bad_signature"));
        }
        Ok(self
            .st
            .lessons
            .get(sig)
            .map(|r| {
                r.ranked()
                    .into_iter()
                    .map(|c| FixCandidate {
                        fix: c.fix.clone(),
                        source: c.source.clone(),
                        successes: c.s,
                        failures: c.f,
                        score: c.score(),
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    /// LRN-10: lessons of the same tool whose shape is one word away from this error's, best first. Hints only.
    pub fn lessons_similar(&self, tool: &str, error: &str, k: usize) -> Res<Vec<SimilarLesson>> {
        let tool = check_tool(tool).ok_or(LessonError("bad_tool"))?;
        let shape = normalize(&cut(error, MAX_SHAPE_INPUT));
        let exact = self.resolve(&signature(tool, &shape));
        let mut out = Vec::new();
        for l in self.lessons_list(Some(tool), None, 500)? {
            if l.signature == exact {
                continue;
            }
            if let Some((how, similarity)) = text::shape_similarity(&shape, &l.shape) {
                out.push(SimilarLesson {
                    lesson: l,
                    how,
                    similarity,
                });
            }
        }
        out.sort_by(|a, b| {
            b.similarity
                .partial_cmp(&a.similarity)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        out.truncate(k.clamp(1, 20));
        Ok(out)
    }

    /// Counts and stored bytes.
    pub fn lessons_stats(&self) -> LessonStats {
        let mut by: BTreeMap<String, i64> = BTreeMap::new();
        for r in self.st.lessons.values() {
            *by.entry(r.status.clone()).or_default() += 1;
        }
        let file_bytes = [LESSONS_FILE, LESSONS_JOURNAL, SAMPLES_FILE]
            .iter()
            .filter_map(|f| std::fs::metadata(self.dir.join(f)).ok())
            .map(|m| m.len())
            .sum();
        LessonStats {
            lessons: self.st.lessons.len() as i64,
            by_status: by.into_iter().collect(),
            samples: self.samples.len() as i64,
            sample_bytes: self.sample_bytes,
            file_bytes,
        }
    }

    /// LRN-6: what happened since `since`: most frequent active lessons, regressions, verifications, storage.
    pub fn lessons_digest(&self, since: i64, top: usize) -> LessonDigest {
        let top = top.clamp(1, 100);
        let active: Vec<&Rec> = self.st.lessons.values().filter(|r| r.last >= since).collect();
        let mut by_occ = active.clone();
        by_occ.sort_by(|a, b| b.occ.cmp(&a.occ).then(b.last.cmp(&a.last)).then(a.sig.cmp(&b.sig)));
        let mut reg: Vec<&Rec> = active.iter().copied().filter(|r| r.status == "regressed").collect();
        reg.sort_by(|a, b| b.last.cmp(&a.last).then(a.sig.cmp(&b.sig)));
        LessonDigest {
            since,
            lessons_active: active.len() as i64,
            failures_in_active: active.iter().map(|r| r.occ).sum(),
            verified_since: self
                .st
                .lessons
                .values()
                .filter(|r| r.verified_at.is_some_and(|v| v >= since))
                .count() as i64,
            open: self
                .st
                .lessons
                .values()
                .filter(|r| r.status == "open" || r.status == "regressed")
                .count() as i64,
            top: by_occ.into_iter().take(top).map(|r| self.to_lesson(r)).collect(),
            regressed: reg.into_iter().take(top).map(|r| self.to_lesson(r)).collect(),
            samples_stored: self.samples.len() as i64,
            sample_bytes: self.sample_bytes,
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // Writes
    // ------------------------------------------------------------------------------------------------------------

    /// Records one failure of `tool` with `error` text and a short `context` (what was being tried).
    ///
    /// * `now`: unix seconds (passed in so tests and replays are exact).
    ///
    /// Errors: `bad_tool`, `empty_text`, `busy`, `io`, `damaged`, `store`. Text over the caps is cut, not refused.
    ///
    /// Security: text is scrubbed before storage (CWE-532); samples are capped per lesson and in total, and a new
    /// lesson beyond `max_lessons` evicts the lowest-value one (CWE-400 / CWE-770).
    pub fn lesson_record_failure(
        &mut self,
        tool: &str,
        error: &str,
        context: &str,
        now: i64,
        lim: &LessonLimits,
    ) -> Res<FailureOutcome> {
        let tool = check_tool(tool).ok_or(LessonError("bad_tool"))?.to_string();
        if error.trim().is_empty() {
            return Err(LessonError("empty_text"));
        }
        let shape = normalize(&cut(error, MAX_SHAPE_INPUT));
        let err = cut(&scrub(error), MAX_ERROR_BYTES);
        let ctx = cut(&scrub(context), MAX_CONTEXT_BYTES);
        self.write(|s| {
            // LRN-6: a shape merged into a family counts for the family head.
            let sig = s.resolve(&signature(&tool, &shape));
            let mut regressed = false;
            let mut rec = match s.st.lessons.get(&sig).cloned() {
                None => {
                    s.evict_for_room(lim.max_lessons.max(1))?;
                    Rec {
                        sig: sig.clone(),
                        tool: tool.clone(),
                        shape: shape.clone(),
                        status: "open".into(),
                        occ: 1,
                        reg: 0,
                        succ: 0,
                        first: now,
                        last: now,
                        fix: None,
                        fix_source: None,
                        fixed_at: None,
                        verified_at: None,
                        conf: 0.0,
                        summary: None,
                        example: Some(cut(&err, 300)),
                        passage: None,
                        consolidated_at: None,
                        also: Vec::new(),
                        fixes: Vec::new(),
                        next_fix: 0,
                    }
                }
                Some(mut r) => {
                    // A failure after a VERIFIED fix means the fix did not hold: halve trust. A failure while the
                    // fix is only recorded (`learned`) just counts: the caller may not have applied it yet.
                    regressed = r.status == "verified";
                    // LRN-5: the shown fix did not prevent this failure: one failure on its record.
                    if matches!(r.status.as_str(), "learned" | "verified" | "regressed") {
                        r.fix_outcome(Some(false), now);
                    }
                    if regressed {
                        r.status = "regressed".into();
                        r.reg += 1;
                        r.conf *= 0.5;
                    } else if r.status == "unresolved" {
                        r.status = "open".into();
                    }
                    r.occ += 1;
                    r.last = now;
                    r
                }
            };
            let mut summary_not_updated = None;
            // The taught summary goes into prompts: it must not praise a fix that failed again, also not when a new fix
            // was recorded since then (`learned`).
            let behind = regressed || rec.passage.is_none() || s.summary_is_old(&rec);
            if has_failed_fix(&rec) && rec.summary.is_some() && behind {
                // SECURITY: a store that cannot be edited (its lessons partition is archived or damaged) must not stop
                // the failure from being counted: the fix would keep its trust (CWE-755). The record then names the
                // passage that is still in the store, or none, and the next failure tries again.
                let mut next = rec.clone();
                match s.reteach(&mut next) {
                    Ok(()) => rec = next,
                    // Correctness: whoever records the failure learns that the old text still stands.
                    Err(e) => (rec.passage, summary_not_updated) = (next.passage, Some(e.0)),
                }
            }
            let out = FailureOutcome {
                signature: sig.clone(),
                status: rec.status.clone(),
                occurrences: rec.occ,
                regressed,
                known_fix: rec.fix.clone(),
                confidence: rec.conf,
                summary_not_updated,
            };
            s.commit(vec![Op::Put { l: Box::new(rec) }])?;
            s.sample_add(&sig, now, err, ctx, lim)?;
            Ok(out)
        })
    }

    /// Evicts the lowest-value lessons (confidence, then occurrences, then oldest) until fewer than `max` remain.
    /// Returns how many went.
    ///
    /// A lesson whose taught summary cannot be forgotten now (its partition is archived or damaged) is passed over. When
    /// there is no other one, the memory goes over its cap: a new failure must be recorded in any case (CWE-755), and its
    /// lesson, which has no summary, is the next to go.
    fn evict_for_room(&mut self, max: i64) -> Res<usize> {
        let n = self.st.lessons.len() as i64;
        if n < max {
            return Ok(0);
        }
        let mut v: Vec<&Rec> = self.st.lessons.values().collect();
        v.sort_by(|a, b| {
            a.conf
                .partial_cmp(&b.conf)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.occ.cmp(&b.occ))
                .then(a.last.cmp(&b.last))
                .then(a.sig.cmp(&b.sig))
        });
        let order: Vec<(String, bool)> = v.iter().map(|r| (r.sig.clone(), r.passage.is_some())).collect();
        let (over, mut gone, mut store_ok) = ((n - max + 1) as usize, 0, true);
        for (sig, taught) in &order {
            if gone == over {
                break;
            }
            // One refusal of the store is enough: not one try for each of 10,000 lessons (CWE-400).
            if *taught && !store_ok {
                continue;
            }
            match self.delete_inner(sig) {
                Ok(()) => gone += 1,
                Err(LessonError("store" | "store_part_away")) if *taught => store_ok = false,
                Err(e) => return Err(e),
            }
        }
        Ok(gone)
    }

    /// Deletes one lesson: its taught summary, its samples (file rewritten), then the lesson.
    fn delete_inner(&mut self, sig: &str) -> Res<()> {
        if let Some(p) = self.st.lessons.get(sig).and_then(|r| r.passage) {
            self.sink_forget(p, sig)?;
        }
        self.samples_clear(sig)?;
        self.commit(vec![Op::Del { sig: sig.to_string() }])
    }

    /// Records what fixed a lesson. The lesson becomes `learned` (not yet proven); samples stay until verified.
    ///
    /// * `source`: who said so (`agent`, `person`, `test`, `peer`), `[a-z]{1,16}`.
    ///
    /// Errors: `bad_signature`, `empty_text`, `text_too_long` (over [`MAX_FIX_BYTES`] after secrets were replaced),
    /// `bad_label`, `not_found`.
    ///
    /// Security: the fix is scrubbed and stored as reference text, never executed (OWASP LLM06). Agent fixes start
    /// at confidence 0.3, a person's at 0.6, a peer's at 0.2; at most 8 candidates per lesson (CWE-400).
    pub fn lesson_record_fix(&mut self, sig: &str, fix: &str, source: &str, now: i64) -> Res<Lesson> {
        if !check_signature(sig) {
            return Err(LessonError("bad_signature"));
        }
        if fix.trim().is_empty() {
            return Err(LessonError("empty_text"));
        }
        if !valid_source(source) {
            return Err(LessonError("bad_label"));
        }
        let conf = match source {
            "person" => 0.6,
            "peer" => 0.2,
            _ => 0.3,
        };
        // Refused, not cut: the end of a fix is often the step that makes it safe, and half a fix would be shown as the
        // known one. Measured after `scrub`, which may replace a secret by a longer mark.
        let fix = scrub(fix);
        if fix.len() > MAX_FIX_BYTES {
            return Err(LessonError("text_too_long"));
        }
        self.write(|s| {
            let mut r = s.st.lessons.get(sig).cloned().ok_or(LessonError("not_found"))?;
            let had_fix = r.fix.is_some();
            r.fix_outcome(None, now); // keep the current fix as a candidate
            r.add_candidate(&fix, source, now);
            // SECURITY: bounded candidates per lesson (CWE-400): drop the lowest-scored, never the new one.
            if r.fixes.len() > MAX_FIXES_PER_LESSON {
                let mut order: Vec<(usize, &FixRec)> = r.fixes.iter().enumerate().collect();
                order.sort_by(|(_, a), (_, b)| a.cmp_score(b).then(a.at.cmp(&b.at)).then(a.n.cmp(&b.n)));
                let over = r.fixes.len() - MAX_FIXES_PER_LESSON;
                let gone: BTreeSet<usize> = order
                    .iter()
                    .take(over)
                    .filter(|(_, c)| c.fix != fix)
                    .map(|(i, _)| *i)
                    .collect();
                let mut i = 0;
                r.fixes.retain(|_| {
                    let keep = !gone.contains(&i);
                    i += 1;
                    keep
                });
            }
            if !had_fix {
                r.fix = Some(fix.clone());
                r.fix_source = Some(source.to_string());
                r.fixed_at = Some(now);
            }
            let changed = r.fix_outcome(None, now) || !had_fix;
            // A lesson without a working fix, or with a newly shown fix, is `learned` again; a verified lesson that
            // only gained an alternative stays verified.
            if changed || matches!(r.status.as_str(), "open" | "regressed" | "unresolved") {
                r.status = "learned".into();
            }
            r.conf = r.conf.max(conf);
            let out = s.to_lesson(&r);
            s.commit(vec![Op::Put { l: Box::new(r) }])?;
            Ok(out)
        })
    }

    /// Marks a lesson verified (the same kind of call succeeded after the fix), then consolidates it: summary
    /// written, taught to `lessons/<tool>`, **raw samples deleted from disk**.
    ///
    /// Errors: `bad_signature`, `not_found`, `no_fix` (nothing to verify yet), `store`.
    pub fn lesson_verify(&mut self, sig: &str, now: i64) -> Res<Lesson> {
        if !check_signature(sig) {
            return Err(LessonError("bad_signature"));
        }
        self.write(|s| {
            let mut r = s.st.lessons.get(sig).cloned().ok_or(LessonError("not_found"))?;
            if r.fix.is_none() {
                return Err(LessonError("no_fix"));
            }
            r.fix_outcome(Some(true), now); // LRN-5: credit the shown fix
                                            // Each verified success closes half of the remaining doubt: 0.3 -> 0.65 -> 0.83 ...
            r.conf += (1.0 - r.conf) * 0.5;
            r.succ += 1;
            r.verified_at = Some(now);
            r.status = "verified".into();
            s.consolidate(r, now)?;
            let l = s.st.lessons.get(sig).ok_or(LessonError("io"))?;
            Ok(s.to_lesson(l))
        })
    }

    /// The summary of a lesson. The fix comes FIRST, as one sentence: `compose` keeps the first sentence of every
    /// document, so the fix survives its extractive compression whatever the question's words are. For the same reason
    /// that sentence says when the fix did not hold.
    fn summary(&self, r: &Rec) -> String {
        let one = |t: &str| -> String {
            let t: String = t.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
            t.replace(". ", "; ")
                .replace("! ", "; ")
                .replace("? ", "; ")
                .trim_end_matches('.')
                .trim()
                .to_string()
        };
        let mut s = format!("Lesson {} for tool {}: ", &r.sig[..8], r.tool);
        match &r.fix {
            Some(f) => {
                // What THIS fix did, not the lesson: another fix may have been verified, or have failed, before it.
                let shown = r.fixes.iter().find(|c| c.fix == *f).map(|c| (c.s, c.f));
                let ok = shown.map_or(r.succ, |c| c.0);
                // `learned` after a regression too: a new fix was recorded, and none has worked since.
                let state = match (r.status.as_str(), shown) {
                    ("regressed" | "learned", _) if r.reg == 0 => String::new(),
                    ("regressed" | "learned", Some((0, 0))) => ", not tried yet: an earlier fix failed".into(),
                    ("regressed" | "learned", Some((_, 0))) => ", not tried since: an earlier fix failed".into(),
                    ("regressed", _) => format!(", status regressed{FIX_FAILED}"),
                    ("learned", _) => format!(", failed{FIX_FAILED}"),
                    _ => String::new(),
                };
                s.push_str(&format!(
                    "fix: {} (from {}, confidence {:.2}, verified {ok} time(s){state}).",
                    one(f),
                    r.fix_source.as_deref().unwrap_or("unknown"),
                    r.conf,
                ))
            }
            None => s.push_str("no fix is known yet."),
        }
        s.push_str(&format!(
            " Status {}. Error shape: {}. Seen {} time(s) from {} to {}",
            r.status,
            r.shape,
            r.occ,
            ymd(r.first),
            ymd(r.last)
        ));
        if r.reg > 0 {
            s.push_str(&format!("; came back {} time(s) after a fix", r.reg));
        }
        s.push('.');
        if !r.also.is_empty() {
            s.push_str(&format!(" Also covers: {}.", r.also.join("; ")));
        }
        if let Some(e) = &r.example {
            s.push_str(&format!(" Example: {}.", cut(e, 300)));
        }
        let ctx = self.by_sig.get(&r.sig).and_then(|set| {
            set.iter()
                .rev()
                .filter_map(|q| self.samples.get(q))
                .find(|x| !x.context.is_empty())
                .map(|x| x.context.clone())
        });
        if let Some(c) = ctx {
            s.push_str(&format!(" While: {}.", cut(&c, 200)));
        }
        s
    }

    /// Whether the first sentence of the lesson's taught summary is out of date: for a fix that nobody has tried, and
    /// otherwise only until the text says that the fix failed. An untried fix has a failure of its own after the next
    /// failure, so each is taught once, and a storm of failures does not edit the store each time (CWE-400).
    fn summary_is_old(&self, r: &Rec) -> bool {
        let lead = |t: &str| t.split(". ").next().unwrap_or("").to_string();
        let taught = lead(r.summary.as_deref().unwrap_or(""));
        let untried = r.fixes.iter().any(|c| c.f == 0 && Some(&c.fix) == r.fix.as_ref());
        let said = !untried && taught.ends_with(&format!("{FIX_FAILED})"));
        has_failed_fix(r) && !said && lead(&self.summary(r)) != taught
    }

    /// Replaces the lesson's taught summary with one for its state now and notes it in `r`; the caller commits `r`, also
    /// after an error: `r` then names the passage that is still in the store, or none.
    ///
    /// A crash before that commit leaves one summary that no lesson names. The next one finds the same text again, but
    /// when something else happened in between, its text differs and the old summary stays: `nxdb store passages
    /// <store> --topic lessons` lists it (source `lesson:<signature>`), `nxdb store forget <store> <id>` removes it.
    fn reteach(&mut self, r: &mut Rec) -> Res<()> {
        let summary = cut(&self.summary(r), MAX_SUMMARY_BYTES);
        if let Some(p) = r.passage {
            self.sink_forget(p, &r.sig)?;
            r.passage = None;
        }
        r.passage = Some(self.sink_teach(&tool_topic(&r.tool), &summary, &lesson_source(&r.sig))?);
        r.summary = Some(summary);
        Ok(())
    }

    /// Writes the summary, (re)teaches it to the store and deletes the lesson's raw samples; commits `r` with it.
    /// Returns the number of samples deleted.
    ///
    /// Order (crash safety): teach, then clear samples, then commit the lesson. A crash after the teach leaves an
    /// unrecorded summary that the next consolidation finds again (same text, reused); after the sample clear, a
    /// lesson that lost its raw errors a moment early.
    fn consolidate(&mut self, mut r: Rec, now: i64) -> Res<i64> {
        self.reteach(&mut r)?;
        let deleted = self.samples_clear(&r.sig)?;
        r.consolidated_at = Some(now);
        self.commit(vec![Op::Put { l: Box::new(r) }])?;
        Ok(deleted)
    }

    /// Settles old lessons: open ones with no failure for `settle_after_days` become `unresolved`, learned or
    /// regressed ones whose fix was never verified in that time are consolidated as they are. Both lose their raw
    /// samples. Then lessons over the cap are evicted.
    pub fn lessons_compact(&mut self, now: i64, lim: &LessonLimits) -> Res<CompactReport> {
        self.write(|s| {
            let cutoff = now - lim.settle_after_days.max(0) * 86_400;
            let mut stale: Vec<&Rec> =
                s.st.lessons
                    .values()
                    .filter(|r| {
                        matches!(r.status.as_str(), "open" | "learned" | "regressed")
                            && r.last <= cutoff
                            && r.consolidated_at.is_none_or(|c| c < r.last)
                    })
                    .collect();
            stale.sort_by(|a, b| a.last.cmp(&b.last).then(a.sig.cmp(&b.sig)));
            let stale: Vec<Rec> = stale.into_iter().take(1000).cloned().collect();
            let mut rep = CompactReport::default();
            for mut r in stale {
                if r.status == "open" {
                    r.status = "unresolved".into();
                    rep.unresolved += 1;
                } else {
                    rep.consolidated += 1;
                }
                rep.samples_deleted += s.consolidate(r, now)?;
            }
            rep.lessons_evicted = s.evict_for_room(lim.max_lessons.max(1) + 1)?;
            Ok(rep)
        })
    }

    /// Deletes a lesson, its samples and its taught summary. Errors: `bad_signature`, `not_found`.
    pub fn lesson_delete(&mut self, sig: &str) -> Res<()> {
        if !check_signature(sig) {
            return Err(LessonError("bad_signature"));
        }
        self.write(|s| {
            if !s.st.lessons.contains_key(sig) {
                return Err(LessonError("not_found"));
            }
            s.delete_inner(sig)
        })
    }

    /// LRN-6: merges lessons of one tool that share the same fix into one family. The lesson seen most often
    /// becomes the head; the others' counts are added to it, their shapes listed under "also covers", their
    /// signatures kept as aliases, their samples moved and their summaries forgotten. A head that was consolidated
    /// is taught again, and loses its samples only when its fix is verified.
    pub fn lessons_merge_families(&mut self, now: i64) -> Res<MergeReport> {
        self.write(|s| {
            let mut groups: BTreeMap<(String, String), Vec<&Rec>> = BTreeMap::new();
            for r in s.st.lessons.values() {
                if let (Some(f), true) = (&r.fix, matches!(r.status.as_str(), "learned" | "verified")) {
                    groups.entry((r.tool.clone(), f.clone())).or_default().push(r);
                }
            }
            let fams: Vec<Vec<Rec>> = groups
                .into_values()
                .filter(|g| g.len() > 1)
                .take(1000)
                .map(|mut g| {
                    g.sort_by(|a, b| b.occ.cmp(&a.occ).then(a.first.cmp(&b.first)).then(a.sig.cmp(&b.sig)));
                    g.into_iter().cloned().collect()
                })
                .collect();
            let mut rep = MergeReport::default();
            for fam in fams {
                let mut head = fam[0].clone();
                let mut ops = Vec::new();
                for m in &fam[1..] {
                    head.also.push(m.shape.clone());
                    head.also.extend(m.also.iter().cloned());
                    head.occ += m.occ;
                    head.reg += m.reg;
                    head.succ += m.succ;
                    head.first = head.first.min(m.first);
                    head.last = head.last.max(m.last);
                    // LRN-5: fold the merged lesson's fix records into the head's.
                    for c in &m.fixes {
                        match head.fixes.iter_mut().find(|h| h.fix == c.fix) {
                            Some(h) => {
                                h.s += c.s;
                                h.f += c.f;
                            }
                            None => {
                                let mut c = c.clone();
                                c.n = head.next_fix;
                                head.next_fix += 1;
                                head.fixes.push(c);
                            }
                        }
                    }
                    // Samples move to the head (new sequence numbers, written by the rewrite below).
                    let seqs: Vec<u64> = s
                        .by_sig
                        .get(&m.sig)
                        .map(|x| x.iter().copied().collect())
                        .unwrap_or_default();
                    for q in seqs {
                        if let Some(mut smp) = s.unindex_sample(q) {
                            smp.sig = head.sig.clone();
                            let nq = s.next_sample;
                            s.next_sample += 1;
                            s.index_sample(nq, smp);
                        }
                    }
                    if let Some(p) = m.passage {
                        s.sink_forget(p, &m.sig)?;
                    }
                    ops.push(Op::Alias {
                        sig: m.sig.clone(),
                        head: head.sig.clone(),
                    });
                    ops.push(Op::Del { sig: m.sig.clone() });
                    rep.lessons_merged += 1;
                }
                head.also.sort();
                head.also.dedup();
                head.also.truncate(MAX_ALSO);
                s.rewrite_samples()?;
                // Aliases first (they re-point older aliases of a member to the head), then the members' removal,
                // then the head.
                let (aliases, dels): (Vec<Op>, Vec<Op>) = ops.into_iter().partition(|o| matches!(o, Op::Alias { .. }));
                let mut all = aliases;
                all.extend(dels);
                let consolidated = head.consolidated_at.is_some();
                all.push(Op::Put {
                    l: Box::new(head.clone()),
                });
                s.commit(all)?;
                if consolidated && head.status == "verified" {
                    s.consolidate(head, now)?;
                } else if consolidated {
                    // Its fix is not proven at the moment: the samples are the evidence and stay. The record is written
                    // also after an error, because it names the passage that is still there.
                    let taught = s.reteach(&mut head);
                    s.commit(vec![Op::Put { l: Box::new(head) }])?;
                    taught?;
                }
                rep.families += 1;
            }
            Ok(rep)
        })
    }

    /// LRN-4: learns from the HistoryTest archive in `runs_dir` (`HistoryTest/runs`), oldest run first.
    ///
    /// A `fail` run becomes a failure of tool `test:<area>` with the shape "<kind> tests in <area> failed on
    /// <machine>", its title, verdict reason and failure analysis as context. A later `pass` of the same area /
    /// kind / machine records the fix "passed again in run <id>" (source `test`) and verifies the lesson. Each run
    /// is imported once.
    ///
    /// Security: only regular files inside run folders are read (links refused, CWE-59), with size caps (CWE-400);
    /// text is scrubbed like any failure; the archive is never written to.
    pub fn lessons_import_history(&mut self, runs_dir: &Path, lim: &LessonLimits) -> Res<HistoryImportReport> {
        let mut dirs: Vec<PathBuf> = std::fs::read_dir(runs_dir)
            .map_err(|_| LessonError("io"))?
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false)) // no links (CWE-59)
            .map(|e| e.path())
            .take(MAX_IMPORT_RUNS)
            .collect();
        dirs.sort(); // run ids start with the UTC time, so name order is time order
        let mut rep = HistoryImportReport::default();
        for d in dirs {
            rep.runs_seen += 1;
            let Some(m) = read_text_capped(&d.join("manifest.json"), MAX_MANIFEST_BYTES) else {
                rep.skipped += 1;
                continue;
            };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&m) else {
                rep.skipped += 1;
                continue;
            };
            let r = &v["run"];
            let field = |k: &str| r[k].as_str().unwrap_or("").to_string();
            let (id, verdict) = (field("id"), field("verdict"));
            if id.is_empty() || id.len() > 200 {
                rep.skipped += 1;
                continue;
            }
            self.refresh()?;
            if self.st.imports.contains_key(&id) {
                rep.already_imported += 1;
                continue;
            }
            let Some(at) = parse_utc(&field("date_utc")) else {
                rep.skipped += 1;
                continue;
            };
            let clean = |x: String| -> String {
                let t: String = x
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .take(40)
                    .collect();
                if t.is_empty() {
                    "unknown".into()
                } else {
                    t
                }
            };
            let (area, kind, machine) = (clean(field("area")), clean(field("kind")), clean(field("machine")));
            let tool = format!("test:{area}");
            let shape_text = format!("{kind} tests in {area} failed on {machine}");
            let mut sig_done: Option<String> = None;
            match verdict.as_str() {
                "fail" => {
                    let run_md = read_text_capped(&d.join("RUN.md"), MAX_RUNMD_BYTES).unwrap_or_default();
                    let ctx = format!(
                        "run {id}: {} | {} | {}",
                        field("title"),
                        field("verdict_reason"),
                        failures_section(&run_md)
                    );
                    let o = self.lesson_record_failure(&tool, &shape_text, &ctx, at, lim)?;
                    rep.failures_recorded += 1;
                    sig_done = Some(o.signature);
                }
                "pass" => {
                    let sig = signature(&tool, &normalize(&shape_text));
                    if let Some(l) = self.lesson_get(&sig)? {
                        if matches!(l.status.as_str(), "open" | "regressed" | "learned" | "unresolved") {
                            let commit: String = field("commit").chars().take(12).collect();
                            self.lesson_record_fix(
                                &sig,
                                &format!(
                                    "passed again in run {id} (commit {commit}): {}",
                                    cut(&field("title"), 512)
                                ),
                                "test",
                                at,
                            )?;
                            self.lesson_verify(&sig, at)?;
                            rep.verified_by_pass += 1;
                            sig_done = Some(sig);
                        }
                    }
                }
                _ => rep.skipped += 1,
            }
            let op = Op::Import {
                run: id,
                verdict: cut(&verdict, 16),
                sig: sig_done,
            };
            self.write(|s| s.commit(vec![op]))?;
        }
        Ok(rep)
    }
}

/// Reads a regular file (no links) up to `cap` bytes as text (CWE-59, CWE-400); None when unreadable.
fn read_text_capped(p: &Path, cap: u64) -> Option<String> {
    let b = read_file_capped(p, cap).ok()??;
    String::from_utf8(b).ok()
}

/// The `## Failures and analysis` section of a RUN.md, if any.
fn failures_section(run_md: &str) -> String {
    let Some(i) = run_md.find("## Failures") else {
        return String::new();
    };
    let rest = &run_md[i..];
    let body = rest.split_once('\n').map(|x| x.1).unwrap_or("");
    let end = body.find("\n## ").unwrap_or(body.len());
    body[..end].trim().to_string()
}
