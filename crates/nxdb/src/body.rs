// =============================================================================
// File: crates/nxdb/src/body.rs
// Purpose: NXDB-58.0 (plan section 2.16): the body spine. One `nxdb-embodied-v12` folder holds every embodied
//          faculty of an agent (wave 1: the screen atlas of body_atlas.rs, the task ledger of body_ledger.rs, the
//          code edit journal of body_code.rs (58.3), the skill library of body_skills.rs (58.5), the
//          competence ledger of body_competence.rs (58.10), the associative trails of body_trails.rs (58.11), the
//          learned settle waits of body_waits.rs (58.30) and the done criteria of body_done.rs (58.32)).
//          Every change is ONE hash-chained journal record; the state is folded into a chunk-verified checkpoint
//          partition now and then; opening reads the checkpoint plus the journal tail. One timeline gives crash
//          recovery, one integrity check (`verify`) and time travel (`history_at`) for the whole body, where
//          nexus-embodb keeps one SQLite file per faculty.
//
// Folder layout (format `nxdb-embodied-v12`; v1..v11 still read; see SEGMENTS; v10 = v9's segments, journal lines v2;
// v11 adds `records/kb`, the NXDB-58.0c store faculty; v12 = v11's segments, small checkpoints 64-byte aligned):
//   body.nxdbp                  latest checkpoint (partition, 64 KiB chunks; one `<faculty>/json` segment per
//                               faculty, except competence: `competence/kb` keyed blocks (body_kb.rs) since v5,
//                               `competence/json` in v4; trails: `trails/kb` keyed blocks since v6; waits:
//                               `waits/kb` keyed blocks since v7; done criteria: `done/kb` keyed blocks since v8;
//                               since v9 every keyed segment is written as KB4: a two-level block index, NXDB-58.11b)
//   body-<20 digits>.journal    the journal; the number is the base sequence (the record before its first one)
//   base-<20 digits>.nxdbp      the state at the base sequence (only after `trim`; genesis needs none)
//   body.tail                   NXDB-58.11d tail index: a cache of what the journal tail changed in the keyed
//                               faculties (trails; NXDB-58.5e: also competence, waits, done criteria) as KB4 blocks
//                               behind a hashed header bound to the checkpoint and to the last record it covers;
//                               readers that find a valid one scan only the journal after that record
//   body.lock                   advisory OS lock: one writer at a time
//   code-before/<20 digits>.before  bytes a code edit replaced (for its undo; checked against the journal)
//
// Journal line v2 (NXDB-58.0b, written since v10): `<seq> <t> <h> <op json>\n`, seq counting from base+1, t = Unix
//   ms (never decreasing), h = SHA-256("NXDB-BODY-V1\0" + "<seq> <t> <prev> <op json>") as 43 characters of
//   unpadded base64url, prev = the hex h of the record before (or the base head), carried by the reader instead of
//   written again. Line v1 (still read, also mixed with v2 in one journal): `<seq> <t> <prev> <h> <op json>\n` with
//   prev and h as 64 lowercase hex. Both hash the same text, so the chain does not depend on how a line is spelt.
//
// Inputs:  observations, outcomes, labels, tasks and results from an agent or model (UNTRUSTED), and the folder
//          (UNTRUSTED when opened: every tail record is chain- and hash-checked at open and parsed and re-validated
//          by the faculty rules when its faculty is first used; `verify` does all of it for every record).
// Outputs: faculty state, routes, tasks, leases, status and verify reports.
// Security controls:
//   - Integrity (NIST SI-7, CWE-345, CWE-353): every record is chained by SHA-256; a changed, missing, reordered
//     or inserted record breaks the chain; checkpoints are chunk-verified partitions whose state `verify` proves
//     equal to a replay of the journal.
//   - Crash safety (CWE-662): each record is written then `sync_data`-ed before the call returns (except a trails
//     session end, NXDB-58.11c: applied at once and written with the next record, a fold, close or drop, so a crash
//     can lose only ends made since the last write, which leaves those windows open; `set_durable_ends(true)`
//     writes it at once); a torn last line
//     (no newline) is ignored by readers and cut by the next writer; a checkpoint is written to a temp file and
//     renamed over (readers see the old or the new one); `trim` writes new files first and removes old ones last.
//   - One writer (CWE-362, CWE-667): OS advisory lock on body.lock, released by the OS if the writer dies.
//   - Lease tokens (CWE-522, CWE-256): only SHA-256 of a task's lease token is stored, so the files cannot be used
//     to finish someone else's step; tokens come from the OS CSPRNG (ring SystemRandom).
//   - Privacy (CWE-200, CWE-359): screen text never reaches the spine (body_atlas.rs hashes names); folder 0700 and
//     files 0600 on Unix, owner-only ACLs on Windows (winacl.rs) because task titles and results may be private.
//   - Bounds (CWE-400, CWE-770): record <= 32 KiB, journal <= 4 GiB, checkpoint segments <= 1 GiB, faculty caps in
//     body_atlas.rs / body_ledger.rs; file names checked against fixed patterns (CWE-22); links refused (CWE-59).
//   - Tail index (NXDB-58.11d; NIST SI-7, CWE-345): used only when its SHA-256 header checks, it names the
//     checkpoint just read and its record sits on the journal with that hash; otherwise the whole tail is scanned.
//     Records it lets a reader skip are chain-checked whenever anything else reads them; `verify` compares it with a
//     replay. Written only after its record is synced, by a writer that is not poisoned, owner-only (CWE-732).
//   - Fail closed: a write failure poisons the in-memory body (every later write refused until reopened), so memory
//     never runs ahead of disk; a poisoned or panicking writer never folds at close; errors are short codes or
//     messages without paths (CWE-209).
// Dependencies: serde / serde_json, sha2, ring (all pinned in Cargo.toml); partition.rs; std File::try_lock
//               (Rust >= 1.89).
// =============================================================================

use crate::body_atlas::{
    self, Action, Atlas, AtlasCheckpoint, AtlasStats, PeerEdge, PeerImport, PeerSegment, PeerState, StateInfo, UiNode,
};
use crate::body_code::{undo_name, CodeEditRec, CodeEdits, MAX_UNDO_BYTES, UNDO_DIR};
use crate::body_competence::{self, Assessment, Competence, Outcome};
use crate::body_done::{self, Done, DoneCheckReport, DoneSpec};
use crate::body_explain;
use crate::body_kb;
use crate::body_ledger::{Lease, Ledger, Progress, Task, TaskRec};
use crate::body_pack::target_irreversible;
use crate::body_records::{self, RecSet, Records};
use crate::body_skills::{self, NextStep, Run, RunStatus, Skill, SkillRec, SkillStep, Skills};
use crate::body_trails::{self, Associate, Link, NamedTrail, TrailStep, Trails};
use crate::body_waits::{self, WaitRecommendation, Waits};
use crate::partition::{LazySegment, PartitionReader, PartitionWriter, SegmentKind};
use ring::rand::{SecureRandom, SystemRandom};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Folder format name (checkpoint attribute `body_format`) written now. NXDB-58.33c: v12 holds v11's segments; a
/// small checkpoint may place them on 64-byte boundaries (partition attribute `segment_align`), which a v11 reader
/// refuses as a damaged layout, so upgrade readers first.
pub const FORMAT: &str = "nxdb-embodied-v12";
/// The format before NXDB-58.33c (segments always on 4 KiB boundaries): still read. NXDB-58.0c: v11 adds the
/// records faculty (`records/kb`, the smaller embodied stores); otherwise v10's segments and journal lines v2.
pub const FORMAT_V11: &str = "nxdb-embodied-v11";
/// The format before NXDB-58.0c (no records faculty): still read. NXDB-58.0b: v10 holds v9's segments; its writers
/// write journal lines v2 (the hash once, in base64url: about 40 % fewer bytes per record).
pub const FORMAT_V10: &str = "nxdb-embodied-v10";
/// The format before NXDB-58.3 (no code edits): still read; a writer's next checkpoint is the current format.
pub const FORMAT_V1: &str = "nxdb-embodied-v1";
/// The format before NXDB-58.5 (no skills): still read.
pub const FORMAT_V2: &str = "nxdb-embodied-v2";
/// The format before NXDB-58.10 (no competence): still read.
pub const FORMAT_V3: &str = "nxdb-embodied-v3";
/// The format before NXDB-58.5c (competence as one JSON object): still read.
pub const FORMAT_V4: &str = "nxdb-embodied-v4";
/// The format before NXDB-58.11 (no trails): still read.
pub const FORMAT_V5: &str = "nxdb-embodied-v5";
/// The format before NXDB-58.30 (no learned waits): still read.
pub const FORMAT_V6: &str = "nxdb-embodied-v6";
/// The format before NXDB-58.32 (no done criteria, no task done types): still read.
pub const FORMAT_V7: &str = "nxdb-embodied-v7";
/// The format before NXDB-58.11b (keyed segments as KB2: one block index hashed whole on a keyed read): still read;
/// a writer's next checkpoint writes them as KB4.
pub const FORMAT_V8: &str = "nxdb-embodied-v8";
/// The format before NXDB-58.0b (journal lines v1 only): still read. The same segments as v10; a writer of this code
/// writes lines v2 into its journal at once (a v9 reader reports them as damage, so upgrade readers first).
pub const FORMAT_V9: &str = "nxdb-embodied-v9";
/// Every format this code reads, oldest first: a checkpoint of version `n` (1-based) carries exactly the segments
/// of [`SEGMENTS`] whose versions include `n`; later faculties start empty.
const FORMATS: [&str; 12] = [
    FORMAT_V1, FORMAT_V2, FORMAT_V3, FORMAT_V4, FORMAT_V5, FORMAT_V6, FORMAT_V7, FORMAT_V8, FORMAT_V9, FORMAT_V10,
    FORMAT_V11, FORMAT,
];
/// Still written (last version of a segment written now).
const NOW: usize = usize::MAX;
/// Checkpoint segments: name, the format version that brought it in, the last version that holds it.
const SEGMENTS: [(&str, usize, usize); 10] = [
    ("atlas/json", 1, NOW),
    ("ledger/json", 1, NOW),
    ("code/json", 2, NOW),
    ("skills/json", 3, NOW),
    ("competence/json", 4, 4),
    ("competence/kb", 5, NOW),
    ("trails/kb", 6, NOW),
    ("waits/kb", 7, NOW),
    ("done/kb", 8, NOW),
    ("records/kb", 11, NOW),
];
/// Longest competence domain name (bytes), as `body_competence::check_domain` allows.
const MAX_DOMAIN_BYTES: usize = 128;
/// Latest checkpoint file.
pub const CHECKPOINT_FILE: &str = "body.nxdbp";
/// Writer lock file.
pub const LOCK_FILE: &str = "body.lock";
/// Largest journal line (bytes, newline included).
pub const MAX_RECORD_BYTES: usize = 32 * 1024;
/// Largest journal (bytes): `trim` starts a new one.
pub const MAX_JOURNAL_BYTES: u64 = 4 << 30;
/// Records after the last checkpoint that make a writer fold on its own (0 = never).
pub const DEFAULT_AUTO_FOLD: u64 = 20_000;
/// NXDB-58.5b: a writer also folds when the journal tail reaches this many bytes or an eighth of the checkpoint,
/// whichever is larger, so an open never replays more than a small share of the state (unless auto-fold is 0).
/// NXDB-58.5c: the tight rule (16 KiB or a 32nd) of a body whose keyed reads replay the tail. NXDB-58.0b: 10 KiB
/// or a 48th, the same number of records in lines v2 (about 0.62 of a v1 line's bytes): a keyed reader's cost is
/// per tail record, so the smaller lines must not lengthen the tail it replays (bench L's worst live reopen did).
pub const AUTO_FOLD_MIN_BYTES: u64 = 10 << 10;
/// The share of the checkpoint size the tail may reach before a writer folds (1 / this).
pub const AUTO_FOLD_CHECKPOINT_SHARE: u64 = 48;
/// NXDB-58.5d: a body without keyed data whose tail holds records only of the atlas, the ledger and code edits folds
/// at this many bytes or an eighth of the checkpoint instead (the NXDB-58.5b rule): a read of those decodes the whole
/// faculty in milliseconds, so a longer tail adds little to it, while each fold rewrites the whole checkpoint.
pub const AUTO_FOLD_WHOLE_MIN_BYTES: u64 = 64 << 10;
/// The share of the checkpoint size a tail of whole-read faculties may reach before a writer folds (1 / this).
pub const AUTO_FOLD_WHOLE_SHARE: u64 = 8;
/// NXDB-58.5d: a body without keyed data whose tail has skill records folds at this many bytes or a 16th of the
/// checkpoint: skill records replay at about 6 us per KB against a whole skills decode of about 2 ms, and with the
/// looser rule a reader opening beside a writer was only level with nexus-embodb (bench J).
pub const AUTO_FOLD_SKILLS_MIN_BYTES: u64 = 32 << 10;
/// The share of the checkpoint size a tail with skill records may reach before a writer folds (1 / this).
pub const AUTO_FOLD_SKILLS_SHARE: u64 = 16;
/// NXDB-58.5d: faculties read by key (bits of `faculty_of`: competence, trails, waits, done), read in tens of
/// microseconds: their data in the checkpoint or one of their records in the tail keeps the tighter NXDB-58.5c rule
/// ([`AUTO_FOLD_MIN_BYTES`]).
pub const KEYED_FACULTIES: Facs = (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7);
/// NXDB-58.5c: a writer that closes with at least this many tail bytes, or a 64th of the checkpoint, whichever is
/// larger, folds first, so a body is left folded (as SQLite checkpoints its write-ahead log when the last
/// connection closes) and the next open replays almost nothing. Off when auto-fold is 0.
pub const CLOSE_FOLD_MIN_BYTES: u64 = 4 << 10;
/// The share of the checkpoint size the tail must reach for a fold at close (1 / this).
const CLOSE_FOLD_CHECKPOINT_SHARE: u64 = 64;
/// Largest checkpoint segment (bytes).
const MAX_SEGMENT_BYTES: u64 = 1 << 30;
/// Checkpoint partition chunk size. NXDB-58.5c: 64 KiB (was 256 KiB; readers take the size from the manifest), so
/// a keyed read of one block hashes little.
const CHUNK: u64 = 64 << 10;
/// Domain tag of the record hash.
const DOMAIN: &[u8] = b"NXDB-BODY-V1\0";
/// Domain tag of the stored lease id.
const LEASE_DOMAIN: &[u8] = b"NXDB-BODY-LEASE-V1\0";
/// NXDB-58.11d: the tail index: a cache a writer rewrites now and then (see [`TailHead`]); readers that find a valid
/// one bound to the checkpoint they read skip the journal records it covers. Never needed: without it (or with a
/// bad one) a reader scans the whole tail, as before.
pub const TAIL_FILE: &str = "body.tail";
/// Temp name the tail index is written under before its rename (a leftover is removed by the next writer).
const TAIL_TMP: &str = ".body.tail.tmp-w";
/// Magic of a tail index file.
const TAIL_MAGIC: &[u8; 8] = b"NXDBTI1\n";
/// Domain tag of a tail index header's hash.
const TAIL_DOMAIN: &[u8] = b"NXDB-BODY-TAIL-V1\0";
/// Bytes of a tail index header (its keyed blocks follow).
const TAIL_HEAD: usize = 232;
/// A writer rewrites the tail index once this many journal bytes were written since it last did (or a 48th of the
/// last index's size, whichever is larger, so the work of writing it stays a bounded share of the work of the
/// records it covers), so a reader scans at most about this much of the journal. NXDB-58.0b: 1.25 KiB and a 48th
/// (were 2 KiB and a 32nd), the same records between two indexes in lines v2 as before in v1.
pub const TAIL_MARK_BYTES: u64 = 1280;
/// The share of the last tail index's size that must be written to the journal before the next one (1 / this).
const TAIL_MARK_SHARE: u64 = 48;
/// Largest tail index (bytes of keyed blocks): a bigger one is neither written nor read (CWE-400).
const MAX_TAIL_INDEX_BYTES: u64 = 64 << 20;
/// A set of faculties, one bit per `faculty_of` number (u16 since the records faculty, number 8, NXDB-58.0c).
type Facs = u16;
/// Faculties a body has (atlas, ledger, code, skills, competence, trails, waits, done criteria, records).
const NFAC: usize = 9;
/// Faculty number of the trails (`faculty_of`).
const TRAILS_FAC: usize = 5;
/// NXDB-58.5e: faculty numbers of competence, waits and done criteria (`faculty_of`), which the tail index also
/// answers for.
const COMPETENCE_FAC: usize = 4;
const WAITS_FAC: usize = 6;
const DONE_FAC: usize = 7;
/// NXDB-58.0c: faculty number of the records (`faculty_of`); read whole (not keyed), so it never sets the tight fold rule.
const RECORDS_FAC: usize = 8;
/// NXDB-58.5e: key prefixes of the competence, waits and done entries of a tail index (the trails' keys start with a
/// lower-case letter or `#`, so no key of one faculty can be another's).
const TAIL_COMPETENCE: &str = "C:";
const TAIL_WAITS: &str = "W:";
const TAIL_DONE: &str = "D:";
/// NXDB-58.5e: most entries (blocks) and key bytes a tail index may hold when read: the sum of the keyed faculties'
/// entry caps, and the longest key of any of them with its prefix (CWE-400).
const TAIL_MAX_ENTRIES: usize =
    body_trails::MAX_ENTRIES + body_competence::MAX_DOMAINS + body_waits::MAX_EDGES + body_done::MAX_TYPES;
const TAIL_MAX_KEY_BYTES: usize = body_trails::MAX_KEY_BYTES;
const _: () = assert!(
    TAIL_MAX_KEY_BYTES >= TAIL_WAITS.len() + body_waits::MAX_KEY_BYTES
        && TAIL_MAX_KEY_BYTES >= TAIL_COMPETENCE.len() + MAX_DOMAIN_BYTES
        && TAIL_MAX_KEY_BYTES >= TAIL_DONE.len() + body_done::MAX_TYPE_BYTES
);
/// The skills' faculty number (see `faculty_of`).
const SKILLS_FAC: usize = 3;
/// NXDB-58.11c: session ends held in memory before they are written anyway (bounds the memory and the loss).
const MAX_PENDING_ENDS: usize = 64;
/// NXDB-58.11c: an upper bound of one session-end journal line (sequence, time, two hashes, a 64-byte name).
const MAX_END_LINE: u64 = 512;
/// How long a writer waits for another writer.
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// One journal operation. Each names exactly the change a faculty makes; replaying the same operations in the
/// same order gives the same state (no clock, randomness or radius is read during a replay).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// A screen was seen: a new state or one more sighting.
    AtlasState {
        id: String,
        app: String,
        source: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dhash: Option<u64>,
        nodes: u64,
        /// NXDB-58.W7: `[controls, unlabeled, unreachable, reach_reported]` of a tree sighting, written only when
        /// the state is new or its counts changed; absent in older records (their bytes and hashes are unchanged).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        a11y: Option<[u32; 4]>,
    },
    /// The outcome of an action (`action` = `kind|target`).
    AtlasEdge {
        from: String,
        action: String,
        to: String,
        ok: bool,
    },
    /// A state got a label.
    AtlasLabel { id: String, label: String },
    /// Part of a verified peer pack's atlas (NXDB-58.14): states it adds (`seen = 0`), their labels where free,
    /// edges it adds with peer counts (capped). A large pack is written as several of these records.
    AtlasPeer {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        states: Vec<PeerState>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        edges: Vec<PeerEdge>,
    },
    /// A task was added (`id` = the ledger's next id).
    TaskAdd {
        id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent: Option<u64>,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        check: Option<String>,
        max_attempts: u32,
        /// NXDB-58.32: the done type whose rules a proof must meet before the task is done.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        done_type: Option<String>,
    },
    /// `task` needs `needs` done first.
    TaskDep { task: u64, needs: u64 },
    /// A task started; `lease` is the stored lease id (SHA-256 of the token, never the token).
    TaskStart { id: u64, lease: String, until: u64 },
    /// A task finished (or failed one attempt).
    TaskFinish {
        id: u64,
        lease: String,
        ok: bool,
        result: String,
    },
    /// Expired leases returned to pending.
    TaskRecover { ids: Vec<u64>, now: u64 },
    /// A task finished as done by a proof that met every rule of `task_type` (NXDB-58.32): the met rules' labels and
    /// the proof fields they read (canonical JSON, <= 16 KiB) are kept; `result` = `verified <labels>`.
    TaskFinishChecked {
        id: u64,
        lease: String,
        task_type: String,
        satisfied: Vec<String>,
        evidence: String,
        result: String,
    },
    /// A code graph edit (NXDB-58.3): which root (salted hash), file and symbol, the whole file's hashes before and
    /// after, and the size of the kept undo bytes (`code-before/<id>.before`).
    CodeEdit {
        id: u64,
        root: String,
        path: String,
        handle: String,
        before_sha: String,
        after_sha: String,
        before_len: u64,
    },
    /// A code graph edit was undone.
    CodeUndo { id: u64 },
    /// A skill was compiled or imported (NXDB-58.5); counts start at zero. Typed text is never part of it.
    SkillAdd {
        name: String,
        app: String,
        start_state: String,
        goal_state: String,
        steps: Vec<SkillStep>,
        params: Vec<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        peer: bool,
        /// ENW-29 intent tag; absent in older records (their bytes and hashes are unchanged).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        intent: Option<String>,
    },
    /// A whole run of a skill ended: reached its goal (`ok`) or diverged / was aborted.
    SkillCount { name: String, ok: bool },
    /// A skill was removed.
    SkillForget { name: String },
    /// One outcome in a competence domain (NXDB-58.10): weight 1..=1000, time `at` (Unix ms) as given by the
    /// caller (the record time `t` is when it was written).
    CompetenceRecord {
        domain: String,
        ok: bool,
        weight: u32,
        at: i64,
    },
    /// `item` was touched in working session `session` at `at` (Unix ms, as given by the caller; NXDB-58.11).
    TrailTouch { session: String, item: String, at: i64 },
    /// A working session ended (its window is forgotten; links stay).
    TrailEnd { session: String },
    /// A named trail was saved or replaced (its time is the record time).
    TrailSave {
        name: String,
        title: String,
        steps: Vec<TrailStep>,
    },
    /// An item was forgotten everywhere (links, trail steps, session windows).
    TrailForget { item: String },
    /// A settle time measured after an action on edge `edge` of app `app` (ms, 1..=10,000; NXDB-58.30).
    WaitObserve { app: String, edge: String, ms: u32 },
    /// The done criteria of a task type were set or replaced (NXDB-58.32; an operator action, never a model tool).
    DoneRegister { spec: DoneSpec },
    /// NXDB-58.0c: one change of the records faculty (the smaller embodied stores): every set applies, or none.
    Rec { sets: Vec<RecSet> },
}

/// Journal-tail operations one faculty may hold before it is decoded (bytes of their journal lines). Past this the
/// faculty is decoded and the operations applied, so memory stays bounded whatever the tail (CWE-400).
const MAX_DEFERRED_BYTES: u64 = 1 << 20;

/// Where a faculty not decoded yet comes from: its checkpoint segment (`None` = absent in an older format = `{}`)
/// and the journal-tail operations to apply after it, in journal order.
#[derive(Default)]
struct Src {
    seg: Option<LazySegment>,
    /// NXDB-58.5c: the waiting operations stay the JSON text of their hash-checked journal lines, back to back in
    /// `raw` and sliced by `ops`, and are parsed when the faculty is used (an open that reads one faculty no longer
    /// parses and copies every tail record).
    raw: String,
    ops: Vec<TailOp>,
    op_bytes: u64,
    /// Validated block index of a keyed-blocks segment, read on the first keyed read (NXDB-58.5c).
    kb_index: Option<body_kb::Index>,
    /// The segment's `kb_index_sha256` manifest attribute (NXDB-58.11, KB2): the index is then checked against it
    /// and each block against its index hash, instead of through 64 KiB chunks.
    kb_index_sha: Option<String>,
    /// This faculty's number (see `faculty_of`): every waiting operation must parse to one of its operations.
    fac: usize,
    /// NXDB-58.11d: journal records between the checkpoint and a tail index's record, which this reader did not
    /// scan at open; this faculty has some of them, so they are read (once for all faculties) and put before `ops`
    /// on its first use ([`Src::load_skipped`]). Only keyed reads of a faculty the index covers go without them,
    /// through `tail`.
    skipped: Option<Arc<Skip>>,
    /// NXDB-58.11d (trails; NXDB-58.5e: also competence, waits, done criteria): the tail index, which answers keyed
    /// reads as of its record without `skipped`, when it covers this faculty.
    tail: Option<Arc<TailIx>>,
}

/// One waiting journal-tail operation: its text in `Src::raw` (`start..end`), record number and time.
#[derive(Clone, Copy)]
struct TailOp {
    start: usize,
    end: usize,
    seq: u64,
    t: u64,
}

/// NXDB-58.11d: the journal records a reader skipped at open because a tail index covers them: bytes `from..to` of
/// the journal (the handle opened at open, so a later `trim` that replaces the file changes nothing here), records
/// `seq + 1 ..= end_seq`, chained from the checkpoint's `head` and ending on the indexed record's hash `end_head`.
struct Skip {
    journal: Arc<File>,
    from: u64,
    to: u64,
    seq: u64,
    head: String,
    t: u64,
    end_seq: u64,
    end_head: String,
    /// Every skipped record's text and faculty, read on the first faculty's use (a failure stays a failure).
    lines: OnceLock<Result<SkipLines, String>>,
}

/// The skipped records: their operation texts back to back in `raw`, and per record its faculty, place in `raw`,
/// record number, time and journal line bytes.
struct SkipLines {
    raw: String,
    ops: Vec<(usize, TailOp, u64)>,
}

impl Skip {
    /// The skipped records, read and checked on first call.
    ///
    /// # Security
    /// The range is scanned exactly as an open scans a tail: every record chain- and hash-checked from the
    /// checkpoint's head (NIST SI-7, CWE-345), and the scan must end on the indexed record at `to` with hash
    /// `end_head`, so a skipped record cannot be lost, added or changed. The range is at most
    /// [`MAX_DEFERRED_BYTES`] (checked when the index is read; CWE-400).
    fn lines(&self) -> Result<&SkipLines, String> {
        self.lines
            .get_or_init(|| {
                let mut out = SkipLines {
                    raw: String::new(),
                    ops: Vec::new(),
                };
                let mut prev_end = self.from;
                let mut reached = false;
                scan(
                    &self.journal,
                    self.from,
                    Some(self.to),
                    self.seq,
                    &self.head,
                    self.t,
                    |r, rec_end| {
                        let fac = match tag_faculty(r.op) {
                            Some(f) => f,
                            None => faculty_of(&parse_op(r.op, r.seq)?),
                        };
                        let start = out.raw.len();
                        out.raw.push_str(r.op);
                        let o = TailOp {
                            start,
                            end: out.raw.len(),
                            seq: r.seq,
                            t: r.t,
                        };
                        out.ops.push((fac, o, rec_end - prev_end));
                        prev_end = rec_end;
                        if r.seq == self.end_seq {
                            // SECURITY: the range must end exactly on the indexed record (NIST SI-7).
                            reached = rec_end == self.to && r.h() == self.end_head;
                            return Ok(false);
                        }
                        Ok(rec_end < self.to)
                    },
                )?;
                if !reached {
                    return Err("the body journal does not hold the records its tail index covers".into());
                }
                Ok(out)
            })
            .as_ref()
            .map_err(Clone::clone)
    }
}

/// NXDB-58.11d: an open tail index: its keyed blocks, and the hash of their block index (from the index file's
/// header, which was checked against its own SHA-256 and bound to the checkpoint). One per reader, shared by the
/// faculties it covers.
struct TailIx {
    seg: LazySegment,
    kb_sha: String,
    /// The validated block index, read on first use (`None`: it does not check, so the index is not used).
    index: OnceLock<Option<body_kb::Index>>,
}

/// NXDB-58.5e: one value of a tail index, by faculty (see [`Faculties::tail_index`]); written untagged, so a
/// trails entry is exactly the NXDB-58.11d one. A reader parses a key's value as its faculty's type.
#[derive(Serialize)]
#[serde(untagged)]
enum TailVal<'a> {
    Trails(body_trails::TailEntryRef<'a>),
    Outcomes(Vec<&'a Outcome>),
    Samples(Vec<u32>),
    Spec(&'a DoneSpec),
}

impl TailIx {
    fn new(seg: LazySegment, kb_sha: String) -> TailIx {
        TailIx {
            seg,
            kb_sha,
            index: OnceLock::new(),
        }
    }

    /// The block index, read and checked on first call; `None` when it does not check.
    ///
    /// # Security
    /// Used only when its SHA-256 equals the hash in the checked header (NIST SI-7); entry and key counts are
    /// capped while it is parsed (CWE-400).
    fn index(&self) -> Option<&body_kb::Index> {
        self.index
            .get_or_init(|| {
                body_kb::read_index(&self.seg, TAIL_MAX_ENTRIES, TAIL_MAX_KEY_BYTES, Some(&self.kb_sha)).ok()
            })
            .as_ref()
    }

    /// NXDB-58.5e: the index's value of `key` (`Some(None)` = no entry: unchanged since the checkpoint), or `None`
    /// when the index or the block that would hold the key does not check or parse.
    fn get<V: DeserializeOwned>(&self, key: &str) -> Option<Option<V>> {
        body_kb::read_one::<V>(&self.seg, self.index()?, key).ok()
    }
}

impl Src {
    /// The JSON text of a waiting operation.
    fn text(&self, o: &TailOp) -> Result<&str, String> {
        self.raw
            .get(o.start..o.end)
            .ok_or_else(|| "body_damaged: a faculty is unusable".to_string())
    }

    /// A waiting operation parsed.
    ///
    /// # Security
    /// It must be one of this faculty's operations: a record filed under the wrong faculty is refused, never
    /// applied (fail closed).
    fn parse(&self, o: &TailOp) -> Result<Op, String> {
        let op = parse_op(self.text(o)?, o.seq)?;
        if faculty_of(&op) != self.fac {
            return Err(format!("journal record {} is damaged", o.seq));
        }
        Ok(op)
    }

    /// Every waiting operation parsed, in journal order.
    fn parsed(&self) -> Result<Vec<(Op, u64)>, String> {
        self.ops.iter().map(|o| Ok((self.parse(o)?, o.t))).collect()
    }

    /// NXDB-58.11d: puts this faculty's skipped records (see [`Skip`]) before its waiting operations and drops the
    /// tail index. A failure keeps them skipped, so every later use fails the same way (fail closed).
    fn load_skipped(&mut self) -> Result<(), String> {
        let Some(sk) = self.skipped.as_ref() else {
            return Ok(());
        };
        let lines = sk.lines().map_err(|e| {
            if e.starts_with("body_damaged") {
                e
            } else {
                format!("body_damaged: {e}")
            }
        })?;
        let mut raw = String::new();
        let mut ops = Vec::new();
        let mut bytes = 0u64;
        for (f, o, b) in &lines.ops {
            if *f != self.fac {
                continue;
            }
            let text = lines
                .raw
                .get(o.start..o.end)
                .ok_or("body_damaged: a faculty is unusable")?;
            let start = raw.len();
            raw.push_str(text);
            ops.push(TailOp {
                start,
                end: raw.len(),
                ..*o
            });
            bytes += b;
        }
        let shift = raw.len();
        raw.push_str(&self.raw);
        ops.extend(self.ops.iter().map(|o| TailOp {
            start: o.start + shift,
            end: o.end + shift,
            ..*o
        }));
        self.raw = raw;
        self.ops = ops;
        self.op_bytes += bytes;
        self.skipped = None;
        self.tail = None;
        Ok(())
    }

    /// NXDB-58.5e: for a keyed read of tail-index key `key` in a faculty whose records before the tail index's
    /// record were skipped at open: the index's value of the key as of that record (`Some(None)` = no entry: the
    /// key did not change since the checkpoint), when it passes `check`. `None` when nothing was skipped (the
    /// waiting operations are the whole tail), or when the index cannot answer (it does not cover this faculty,
    /// does not check, or its value fails `check`): the skipped records are then put before the waiting operations
    /// ([`Src::load_skipped`]) and the read replays them, the plain way (same answer, more work).
    ///
    /// # Security
    /// The value comes from blocks checked against SHA-256 hashes under the header's checked hash (NIST SI-7) and is
    /// shape-checked by `check` with the faculty's checkpoint rules before use (CWE-20); `verify` proves the whole
    /// index equal to a replay of the journal.
    fn through_tail<V: DeserializeOwned>(
        &mut self,
        key: &str,
        check: impl Fn(&V) -> bool,
    ) -> Result<Option<Option<V>>, String> {
        if self.skipped.is_none() {
            return Ok(None);
        }
        if let Some(v) = self.tail.as_ref().and_then(|t| t.get::<V>(key)) {
            if v.as_ref().is_none_or(&check) {
                return Ok(Some(v));
            }
        }
        self.load_skipped()?;
        Ok(None)
    }
}

/// One faculty, decoded from its checkpoint segment on first use (NXDB-58.5b). Opening a body reads only the
/// checkpoint's manifest and the journal tail (every record hash-checked); a skill list never parses the atlas, an
/// assessment never parses the ledger, and tail records wait until their faculty is used.
///
/// # Security
/// The segment's chunks are SHA-256-checked against the verified manifest when read (NIST SI-7, CWE-345). A chunk,
/// decode or deferred-record failure is returned on every use and never becomes an empty faculty (fail closed): the
/// source is kept until it decodes. One decoder at a time per faculty (mutex; skills may then lock the atlas, never
/// the other way, so there is no lock cycle); a poisoned lock is refused.
struct Lazy<T> {
    cell: OnceLock<T>,
    /// `None`-equivalent (empty `Src`) once decoded.
    src: Mutex<Src>,
}

/// Decodes a faculty from segment bytes and applies its deferred tail operations.
type Decode<'a, T> = &'a dyn Fn(&[u8], &[(Op, u64)]) -> Result<T, String>;

impl<T> Lazy<T> {
    /// An already decoded faculty.
    fn ready(v: T) -> Self {
        Lazy {
            cell: OnceLock::from(v),
            src: Mutex::new(Src::default()),
        }
    }

    /// Faculty number `fac` (see `faculty_of`), decoded from `seg` on first use (`None` = absent segment = `{}`).
    fn pending(seg: Option<LazySegment>, fac: usize) -> Self {
        Self::pending_kb(seg, fac, None)
    }

    /// As [`Lazy::pending`], for a keyed-blocks segment with its index attribute (from the verified manifest).
    fn pending_kb(seg: Option<LazySegment>, fac: usize, kb_index_sha: Option<String>) -> Self {
        Lazy {
            cell: OnceLock::new(),
            src: Mutex::new(Src {
                seg,
                fac,
                kb_index_sha,
                ..Src::default()
            }),
        }
    }

    fn is_loaded(&self) -> bool {
        self.cell.get().is_some()
    }

    /// The faculty, decoded by `decode` from the checked segment bytes and its deferred operations on first call.
    fn get(&self, decode: Decode<'_, T>) -> Result<&T, String> {
        if let Some(v) = self.cell.get() {
            return Ok(v);
        }
        // SECURITY: one decoder at a time; a lock poisoned by a panic is refused (fail closed, CWE-362).
        let mut src = self
            .src
            .lock()
            .map_err(|_| "body_damaged: a faculty is unusable".to_string())?;
        if let Some(v) = self.cell.get() {
            return Ok(v);
        }
        src.load_skipped()?;
        let bytes = match src.seg.as_ref() {
            // SECURITY: every chunk read is checked against its manifest SHA-256 before use (NIST SI-7).
            Some(seg) => seg
                .read(0, seg.len())
                .map_err(|_| "body_damaged: the body checkpoint does not verify".to_string())?,
            None => b"{}".to_vec(),
        };
        let v = src
            .parsed()
            .and_then(|ops| decode(&bytes, &ops))
            .map_err(|e| format!("body_damaged: {e}"))?;
        // Decoded: drop the file handle, the read chunks and the applied operations.
        *src = Src::default();
        let _ = self.cell.set(v);
        self.cell
            .get()
            .ok_or_else(|| "body_damaged: a faculty is unusable".to_string())
    }

    /// As [`Lazy::get`], for a change.
    fn get_mut(&mut self, decode: Decode<'_, T>) -> Result<&mut T, String> {
        self.get(decode)?;
        self.cell
            .get_mut()
            .ok_or_else(|| "body_damaged: a faculty is unusable".to_string())
    }

    /// Keeps the text of checked tail record `line` (a journal line of `bytes`) for when the faculty is decoded.
    /// False when it already is (the caller applies it now) or when the faculty holds [`MAX_DEFERRED_BYTES`] already
    /// (the caller decodes it).
    fn defer(&mut self, line: &Line<'_>, bytes: u64) -> Result<bool, String> {
        if self.is_loaded() {
            return Ok(false);
        }
        let src = self
            .src
            .get_mut()
            .map_err(|_| "body_damaged: a faculty is unusable".to_string())?;
        if src.op_bytes + bytes > MAX_DEFERRED_BYTES {
            return Ok(false);
        }
        src.op_bytes += bytes;
        let start = src.raw.len();
        src.raw.push_str(line.op);
        src.ops.push(TailOp {
            start,
            end: src.raw.len(),
            seq: line.seq,
            t: line.t,
        });
        Ok(true)
    }

    /// The checked segment bytes of a faculty neither decoded nor holding tail operations (else `None`): what the
    /// next checkpoint must hold for it, unchanged.
    fn raw(&self) -> Result<Option<Vec<u8>>, String> {
        if self.is_loaded() {
            return Ok(None);
        }
        let src = self
            .src
            .lock()
            .map_err(|_| "body_damaged: a faculty is unusable".to_string())?;
        match src.seg.as_ref() {
            Some(seg) if src.ops.is_empty() && src.skipped.is_none() && !self.is_loaded() => seg
                .read(0, seg.len())
                .map(Some)
                .map_err(|_| "body_damaged: the body checkpoint does not verify".to_string()),
            _ => Ok(None),
        }
    }
}

impl<T> Lazy<T> {
    /// Runs `f` on the source of a faculty not decoded yet (`None` when it is decoded: use the faculty). Records a
    /// tail index let this reader skip (NXDB-58.11d) stay skipped: a keyed read goes through the index or reads them
    /// ([`Src::through_tail`], [`Src::load_skipped`]).
    fn with_src<R>(&self, f: impl FnOnce(&mut Src) -> Result<R, String>) -> Result<Option<R>, String> {
        if self.is_loaded() {
            return Ok(None);
        }
        let mut src = self
            .src
            .lock()
            .map_err(|_| "body_damaged: a faculty is unusable".to_string())?;
        if self.is_loaded() {
            return Ok(None);
        }
        f(&mut src).map(Some)
    }
}

fn bad_checkpoint<E>(_: E) -> String {
    "bad body checkpoint".to_string()
}

/// Applies `ops` in order to a decoded faculty.
fn with_ops<T>(mut v: T, ops: &[(Op, u64)], f: impl Fn(&mut T, &Op, u64) -> Result<(), String>) -> Result<T, String> {
    for (op, t) in ops {
        f(&mut v, op, *t)?;
    }
    Ok(v)
}

// One function per faculty: decode its segment, and apply one of its operations (every faculty rule checked again,
// so a journal written by anything else than this code cannot put a faculty into a state its own calls would refuse).

fn dec_atlas(b: &[u8], ops: &[(Op, u64)], radius: Option<u32>) -> Result<Atlas, String> {
    let mut a = Atlas::from_checkpoint(serde_json::from_slice::<AtlasCheckpoint>(b).map_err(bad_checkpoint)?)?;
    if let Some(r) = radius {
        a.set_radius(r);
    }
    with_ops(a, ops, atlas_op)
}

fn atlas_op(a: &mut Atlas, op: &Op, t: u64) -> Result<(), String> {
    match op {
        Op::AtlasState {
            id,
            app,
            source,
            dhash,
            nodes,
            a11y,
        } => a.apply_state(
            id,
            app,
            source,
            crate::body_atlas::Sighting {
                dhash: *dhash,
                nodes: *nodes,
                a11y: *a11y,
            },
            t,
        ),
        Op::AtlasEdge { from, action, to, ok } => a.apply_edge(from, action, to, *ok, t),
        Op::AtlasLabel { id, label } => a.apply_label(id, label),
        Op::AtlasPeer { states, edges } => a.apply_peer(states, edges, t),
        _ => Err("not an atlas operation".into()),
    }
}

fn dec_ledger(b: &[u8], ops: &[(Op, u64)]) -> Result<Ledger, String> {
    let l = Ledger::from_checkpoint(serde_json::from_slice::<BTreeMap<u64, TaskRec>>(b).map_err(bad_checkpoint)?)?;
    with_ops(l, ops, ledger_op)
}

fn ledger_op(l: &mut Ledger, op: &Op, t: u64) -> Result<(), String> {
    match op {
        Op::TaskAdd {
            id,
            parent,
            title,
            check,
            max_attempts,
            done_type,
        } => l.apply_add(
            *id,
            *parent,
            title,
            check.as_deref(),
            *max_attempts,
            done_type.as_deref(),
            t,
        ),
        Op::TaskDep { task, needs } => l.apply_dep(*task, *needs),
        Op::TaskStart { id, lease, until } => l.apply_start(*id, lease, *until, t),
        Op::TaskFinish { id, lease, ok, result } => l.apply_finish(*id, lease, *ok, result, t),
        Op::TaskRecover { ids, now } => l.apply_recover(ids, *now, t),
        Op::TaskFinishChecked {
            id,
            lease,
            task_type,
            satisfied,
            evidence,
            result,
        } => {
            body_done::check_finish_record(satisfied, evidence)?;
            l.apply_finish_checked(*id, lease, task_type, result, t)
        }
        _ => Err("not a ledger operation".into()),
    }
}

fn dec_code(b: &[u8], ops: &[(Op, u64)]) -> Result<CodeEdits, String> {
    let c =
        CodeEdits::from_checkpoint(serde_json::from_slice::<BTreeMap<u64, CodeEditRec>>(b).map_err(bad_checkpoint)?)?;
    with_ops(c, ops, code_op)
}

fn code_op(c: &mut CodeEdits, op: &Op, t: u64) -> Result<(), String> {
    match op {
        Op::CodeEdit {
            id,
            root,
            path,
            handle,
            before_sha,
            after_sha,
            before_len,
        } => c.apply_edit(
            *id,
            CodeEditRec {
                root: root.clone(),
                path: path.clone(),
                handle: handle.clone(),
                before_sha: before_sha.clone(),
                after_sha: after_sha.clone(),
                before_len: *before_len,
                at_ms: t,
                undone: false,
            },
        ),
        Op::CodeUndo { id } => c.apply_undo(*id),
        _ => Err("not a code operation".into()),
    }
}

/// Skills are checked for shape only when decoded, and so are journal-tail additions applied then: whether their
/// states are in the atlas was checked when each was written, and `verify` proves the checkpoint and the journal
/// equal to a replay in journal order that checks it. So a skill list never decodes the atlas (3.3 of 5.0 ms of a
/// reopen after a skill import on bench J did).
fn dec_skills(b: &[u8], ops: &[(Op, u64)]) -> Result<Skills, String> {
    let s = Skills::from_checkpoint(serde_json::from_slice::<BTreeMap<String, SkillRec>>(b).map_err(bad_checkpoint)?)?;
    with_ops(s, ops, |s, op, t| skills_op(s, op, t, None))
}

fn skills_op(s: &mut Skills, op: &Op, t: u64, atlas: Option<&Atlas>) -> Result<(), String> {
    match op {
        Op::SkillAdd {
            name,
            app,
            start_state,
            goal_state,
            steps,
            params,
            peer,
            intent,
        } => {
            let r = SkillRec {
                app: app.clone(),
                start_state: start_state.clone(),
                goal_state: goal_state.clone(),
                steps: steps.clone(),
                params: params.clone(),
                ok: 0,
                fail: 0,
                created_ms: t,
                updated_ms: t,
                peer: *peer,
                intent: intent.clone(),
            };
            s.apply_add(name, r, atlas, t)
        }
        Op::SkillCount { name, ok } => s.apply_count(name, *ok, t),
        Op::SkillForget { name } => s.apply_forget(name),
        _ => Err("not a skill operation".into()),
    }
}

/// Competence from a v4 `competence/json` segment.
fn dec_competence_json(b: &[u8], ops: &[(Op, u64)]) -> Result<Competence, String> {
    let c = Competence::from_checkpoint(
        serde_json::from_slice::<BTreeMap<String, VecDeque<Outcome>>>(b).map_err(bad_checkpoint)?,
    )?;
    with_ops(c, ops, competence_op)
}

/// Competence from a v5 `competence/kb` segment (keyed blocks, NXDB-58.5c).
fn dec_competence_kb(b: &[u8], ops: &[(Op, u64)]) -> Result<Competence, String> {
    let m = body_kb::decode_all::<VecDeque<Outcome>>(b, body_competence::MAX_DOMAINS, MAX_DOMAIN_BYTES)?;
    with_ops(Competence::from_checkpoint(m)?, ops, competence_op)
}

fn competence_op(c: &mut Competence, op: &Op, _t: u64) -> Result<(), String> {
    match op {
        Op::CompetenceRecord { domain, ok, weight, at } => c.apply_record(domain, *ok, *weight, *at),
        _ => Err("not a competence operation".into()),
    }
}

/// Trails from a v6 `trails/kb` segment (keyed blocks, NXDB-58.11); an older body (no segment) has none.
fn dec_trails(b: &[u8], ops: &[(Op, u64)]) -> Result<Trails, String> {
    let t = if b == b"{}" {
        Trails::default()
    } else {
        let e = body_kb::decode_all::<body_trails::Entry>(b, body_trails::MAX_ENTRIES, body_trails::MAX_KEY_BYTES)?;
        Trails::from_entries(e)?
    };
    with_ops(t, ops, trails_op)
}

fn trails_op(tr: &mut Trails, op: &Op, t: u64) -> Result<(), String> {
    match op {
        Op::TrailTouch { session, item, at } => tr.apply_touch(session, item, *at),
        Op::TrailEnd { session } => tr.apply_end(session),
        Op::TrailSave { name, title, steps } => tr.apply_save(name, title, steps, t),
        Op::TrailForget { item } => tr.apply_forget(item).map(|_| ()),
        _ => Err("not a trails operation".into()),
    }
}

/// Reads one trails checkpoint entry by key (`None` = absent).
type TrailsRead<'a> = dyn Fn(&str) -> Result<Option<body_trails::Entry>, String> + 'a;

/// A waiting trails operation as the keyed replay sees it (`Src::parse` has checked it is a trails one).
fn trail_step(op: &Op, t: u64) -> Option<body_trails::TailStep<'_>> {
    use body_trails::TailStep;
    match op {
        Op::TrailTouch { session, item, at } => Some(TailStep::Touch { session, item, at: *at }),
        Op::TrailEnd { session } => Some(TailStep::End { session }),
        Op::TrailForget { item } => Some(TailStep::Forget { item }),
        Op::TrailSave { name, title, steps } => Some(TailStep::Save { name, title, steps, t }),
        _ => None,
    }
}

fn load_atlas(l: &Lazy<Atlas>, radius: Option<u32>) -> Result<&Atlas, String> {
    l.get(&|b, ops| dec_atlas(b, ops, radius))
}

/// Learned waits from a v7 `waits/kb` segment (keyed blocks, NXDB-58.30); an older body (no segment) has none.
fn dec_waits(b: &[u8], ops: &[(Op, u64)]) -> Result<Waits, String> {
    let w = if b == b"{}" {
        Waits::default()
    } else {
        Waits::from_checkpoint(body_kb::decode_all::<VecDeque<u32>>(
            b,
            body_waits::MAX_EDGES,
            body_waits::MAX_KEY_BYTES,
        )?)?
    };
    with_ops(w, ops, waits_op)
}

fn waits_op(w: &mut Waits, op: &Op, _t: u64) -> Result<(), String> {
    match op {
        Op::WaitObserve { app, edge, ms } => w.apply_observe(app, edge, *ms),
        _ => Err("not a waits operation".into()),
    }
}

/// Done criteria from a v8 `done/kb` segment (keyed blocks `task_type -> spec`, NXDB-58.32); an older body (no
/// segment) has none.
fn dec_done(b: &[u8], ops: &[(Op, u64)]) -> Result<Done, String> {
    let d = if b == b"{}" {
        Done::default()
    } else {
        Done::from_checkpoint(body_kb::decode_all::<DoneSpec>(
            b,
            body_done::MAX_TYPES,
            body_done::MAX_TYPE_BYTES,
        )?)?
    };
    with_ops(d, ops, done_op)
}

/// NXDB-58.0c: the records faculty from a v11 `records/kb` segment; an older body (no segment) has none.
fn dec_records(b: &[u8], ops: &[(Op, u64)]) -> Result<Records, String> {
    let r = if b == b"{}" {
        Records::default()
    } else {
        Records::from_checkpoint(body_kb::decode_all::<String>(
            b,
            body_records::MAX_ENTRIES,
            body_records::MAX_MAP_KEY_BYTES,
        )?)?
    };
    with_ops(r, ops, records_op)
}

fn records_op(r: &mut Records, op: &Op, _t: u64) -> Result<(), String> {
    match op {
        Op::Rec { sets } => r.apply(sets),
        _ => Err("not a records operation".into()),
    }
}

fn done_op(d: &mut Done, op: &Op, _t: u64) -> Result<(), String> {
    match op {
        Op::DoneRegister { spec } => d.apply_register(spec),
        _ => Err("not a done-criteria operation".into()),
    }
}

/// Faculty of an operation: 0 atlas, 1 ledger, 2 code, 3 skills, 4 competence, 5 trails, 6 waits, 7 done criteria,
/// 8 records (NXDB-58.0c).
fn faculty_of(op: &Op) -> usize {
    match op {
        Op::AtlasState { .. } | Op::AtlasEdge { .. } | Op::AtlasLabel { .. } | Op::AtlasPeer { .. } => 0,
        Op::TaskAdd { .. }
        | Op::TaskDep { .. }
        | Op::TaskStart { .. }
        | Op::TaskFinish { .. }
        | Op::TaskRecover { .. }
        | Op::TaskFinishChecked { .. } => 1,
        Op::CodeEdit { .. } | Op::CodeUndo { .. } => 2,
        Op::SkillAdd { .. } | Op::SkillCount { .. } | Op::SkillForget { .. } => 3,
        Op::CompetenceRecord { .. } => 4,
        Op::TrailTouch { .. } | Op::TrailEnd { .. } | Op::TrailSave { .. } | Op::TrailForget { .. } => 5,
        Op::WaitObserve { .. } => 6,
        Op::DoneRegister { .. } => 7,
        Op::Rec { .. } => 8,
    }
}

/// The faculties a journal changes, each decoded on first use.
struct Faculties {
    atlas: Lazy<Atlas>,
    ledger: Lazy<Ledger>,
    code: Lazy<CodeEdits>,
    skills: Lazy<Skills>,
    competence: Lazy<Competence>,
    trails: Lazy<Trails>,
    waits: Lazy<Waits>,
    done: Lazy<Done>,
    /// NXDB-58.0c: the records faculty (the smaller embodied stores, see `body_records.rs`).
    records: Lazy<Records>,
    /// Picture-match radius set before the atlas was decoded (runtime setting, applied when it is).
    radius: Option<u32>,
    /// The competence segment is keyed blocks (v5) rather than one JSON object (v4).
    competence_kb: bool,
    /// NXDB-99: every label of the atlas says whether it came from a peer (the checkpoint names `peer_labels` in its
    /// `body_needs`). False for a checkpoint of an older nxdb: see [`Body::settle_label_marks`].
    labels_marked: bool,
    /// The checkpoint is in the current format, so a faculty never decoded can be written to the next checkpoint
    /// as its checked bytes (same encoding) instead of decoded and encoded again.
    current_format: bool,
    /// NXDB-58.5d: per faculty (numbers of `faculty_of`), the encoding the last fold wrote for it while it was
    /// decoded, kept until the faculty changes (`apply`), so the next fold copies it instead of encoding again: a
    /// fold encodes only what changed. Writers only (readers never fold).
    clean: [Option<Vec<u8>>; NFAC],
}

impl Faculties {
    fn empty() -> Faculties {
        Faculties {
            atlas: Lazy::ready(Atlas::new()),
            ledger: Lazy::ready(Ledger::default()),
            code: Lazy::ready(CodeEdits::default()),
            skills: Lazy::ready(Skills::default()),
            competence: Lazy::ready(Competence::default()),
            trails: Lazy::ready(Trails::default()),
            waits: Lazy::ready(Waits::default()),
            done: Lazy::ready(Done::default()),
            records: Lazy::ready(Records::default()),
            radius: None,
            competence_kb: true,
            labels_marked: true,
            current_format: true,
            clean: Default::default(),
        }
    }

    fn atlas(&self) -> Result<&Atlas, String> {
        load_atlas(&self.atlas, self.radius)
    }

    fn atlas_mut(&mut self) -> Result<&mut Atlas, String> {
        let r = self.radius;
        self.atlas.get_mut(&|b, ops| dec_atlas(b, ops, r))
    }

    fn ledger(&self) -> Result<&Ledger, String> {
        self.ledger.get(&dec_ledger)
    }

    fn ledger_mut(&mut self) -> Result<&mut Ledger, String> {
        self.ledger.get_mut(&dec_ledger)
    }

    fn code(&self) -> Result<&CodeEdits, String> {
        self.code.get(&dec_code)
    }

    fn code_mut(&mut self) -> Result<&mut CodeEdits, String> {
        self.code.get_mut(&dec_code)
    }

    fn skills(&self) -> Result<&Skills, String> {
        self.skills.get(&dec_skills)
    }

    fn competence(&self) -> Result<&Competence, String> {
        self.competence.get(if self.competence_kb {
            &dec_competence_kb
        } else {
            &dec_competence_json
        })
    }

    fn competence_mut(&mut self) -> Result<&mut Competence, String> {
        let kb = self.competence_kb;
        self.competence
            .get_mut(if kb { &dec_competence_kb } else { &dec_competence_json })
    }

    /// One domain's outcomes without decoding the competence faculty (NXDB-58.5c): the block that holds it is read
    /// and checked, and the domain's journal-tail records waiting for the faculty are applied on top (shape checks,
    /// as a checkpoint; `verify` replays with every check). `None` when the faculty is decoded or not keyed (use it).
    ///
    /// NXDB-58.5e: when this reader skipped journal records because a tail index covers them, the outcomes the
    /// domain got in them come from the index's entry (the last ones the domain holds, at most as many as it got
    /// since the checkpoint), applied on the checkpoint's as the records would be; see [`Src::through_tail`].
    fn competence_keyed(&self, domain: &str) -> Result<Option<VecDeque<Outcome>>, String> {
        if !self.competence_kb {
            return Ok(None);
        }
        let dmg = |e: String| format!("body_damaged: {e}");
        self.competence
            .with_src(|src| {
                if src.seg.is_none() {
                    return Ok(None);
                }
                // SECURITY: an index entry is shape-checked as a checkpoint domain before use (CWE-20).
                let through = src.through_tail::<VecDeque<Outcome>>(&format!("{TAIL_COMPETENCE}{domain}"), |q| {
                    body_competence::check_checkpoint_domain(domain, q).is_ok()
                })?;
                let Some(seg) = src.seg.as_ref() else {
                    return Ok(None);
                };
                if src.kb_index.is_none() {
                    src.kb_index = Some(
                        body_kb::read_index(
                            seg,
                            body_competence::MAX_DOMAINS,
                            MAX_DOMAIN_BYTES,
                            src.kb_index_sha.as_deref(),
                        )
                        .map_err(dmg)?,
                    );
                }
                let src = &*src;
                let ix = src.kb_index.as_ref().ok_or("body_damaged: a faculty is unusable")?;
                let mut q: VecDeque<Outcome> = body_kb::read_one(seg, ix, domain).map_err(dmg)?.unwrap_or_default();
                if !q.is_empty() {
                    body_competence::check_checkpoint_domain(domain, &q).map_err(dmg)?;
                }
                for o in through.into_iter().flatten().flatten() {
                    q.push_back(o);
                    if q.len() > body_competence::MAX_PER_DOMAIN {
                        q.pop_front();
                    }
                }
                for o in &src.ops {
                    // A waiting record whose text names another domain is not this read's: it is parsed and checked
                    // when the faculty is decoded (`competence_domain_of` is exact). Any other is parsed now.
                    if competence_domain_of(src.text(o)?).is_some_and(|d| d != domain) {
                        continue;
                    }
                    if let Op::CompetenceRecord {
                        domain: d,
                        ok,
                        weight,
                        at,
                    } = src.parse(o).map_err(dmg)?
                    {
                        if d == domain {
                            if !(1..=body_competence::MAX_WEIGHT).contains(&weight) {
                                return Err(dmg("bad_weight".into()));
                            }
                            q.push_back(Outcome(ok, weight, at));
                            if q.len() > body_competence::MAX_PER_DOMAIN {
                                q.pop_front();
                            }
                        }
                    }
                }
                Ok(Some(q))
            })
            .map(Option::flatten)
    }

    fn trails(&self) -> Result<&Trails, String> {
        self.trails.get(&dec_trails)
    }

    /// Runs `f` with a reader of the trails checkpoint blocks and the waiting journal-tail trail operations (touches
    /// borrowed from their text, see [`touch_text`]; any other parsed), before the faculty is decoded (NXDB-58.11).
    /// `None` when it is decoded or the body has no trails segment (an older format): use the faculty.
    ///
    /// `skip` lists the leading tags of waiting records this read does not use (they change nothing it answers).
    ///
    /// NXDB-58.11d: when this reader skipped journal records because a tail index covers them, `f` reads the
    /// entries as they stood at the index's record ([`body_trails::entry_at`]: the index's over the checkpoint's)
    /// and gets only the records after it. If the index cannot be read or an entry of it does not check, it is
    /// dropped, the skipped records are read, and `f` runs again the plain way (same answer, more work).
    ///
    /// # Security
    /// The block index is checked against its manifest attribute and each block against its SHA-256 in the index
    /// (KB2; KB1 blocks through their chunks) before use (NIST SI-7), and every value is shape-checked by the
    /// faculty's entry rules; the cross-entry checks (links stored both ways, counts) run when the faculty is decoded
    /// and in `verify`. A skipped record was chain- and hash-checked at open like every other; it is parsed and
    /// checked when the faculty is decoded and by `verify` (as a competence read skips other domains' records). The
    /// tail index is checked the same way from its header's hash, which is bound to this checkpoint's root.
    fn trails_keyed<R>(
        &self,
        skip: &[&str],
        f: impl Fn(&TrailsRead<'_>, &[body_trails::TailStep<'_>]) -> Result<Option<R>, String>,
    ) -> Result<Option<R>, String> {
        let dmg = |e: String| {
            if e.starts_with("body_damaged") {
                e
            } else {
                format!("body_damaged: {e}")
            }
        };
        self.trails
            .with_src(|src| {
                if src.seg.is_none() {
                    return Ok(None);
                }
                if let Some(seg) = src.seg.as_ref().filter(|_| src.kb_index.is_none()) {
                    let ix = body_kb::read_index(
                        seg,
                        body_trails::MAX_ENTRIES,
                        body_trails::MAX_KEY_BYTES,
                        src.kb_index_sha.as_deref(),
                    )
                    .map_err(dmg)?;
                    src.kb_index = Some(ix);
                }
                if src.skipped.is_some() {
                    if let Some(r) = trails_through_tail(src, skip, &f)? {
                        return Ok(r);
                    }
                    // The index is unusable here: read the skipped records instead.
                    src.load_skipped()?;
                }
                let src = &*src;
                let seg = src.seg.as_ref().ok_or("body_damaged: a faculty is unusable")?;
                let ix = src.kb_index.as_ref().ok_or("body_damaged: a faculty is unusable")?;
                let tails = trail_tails(src, skip)?;
                let steps: Vec<_> = tails.iter().filter_map(TrailTail::step).collect();
                let get = |k: &str| body_kb::read_one::<body_trails::Entry>(seg, ix, k).map_err(dmg);
                f(&get, &steps).map_err(dmg)
            })
            .map(Option::flatten)
    }

    /// The links of `item` read from its block, with the waiting touches, ends and forgets replayed for it
    /// (NXDB-58.11). `None` = decode the faculty (it is decoded, the body is older, or a cap could be passed).
    fn trails_keyed_links(&self, item: &str) -> Result<Option<BTreeMap<String, Link>>, String> {
        // A save changes no link.
        self.trails_keyed(&[SAVE_TAG], |get, steps| {
            // The counts matter only for a waiting touch (its cap checks); the entry sits in the first block.
            let meta = if steps.iter().any(|s| matches!(s, body_trails::TailStep::Touch { .. })) {
                body_trails::meta_entry(get(body_trails::META_KEY)?.ok_or("trails checkpoint malformed")?)?
            } else {
                body_trails::Meta { links: 0, sessions: 0 }
            };
            let links = match get(&format!("i:{item}"))? {
                Some(e) => body_trails::item_entry(item, e)?.0.unwrap_or_default(),
                None => BTreeMap::new(),
            };
            body_trails::replay_item_links(item, links, meta, steps, |n| {
                get(&format!("s:{n}"))?
                    .map(|e| body_trails::session_entry(n, e))
                    .transpose()
            })
        })
    }

    /// The named trails through `item` (name, title) read from blocks, with the waiting saves and forgets replayed
    /// for it (NXDB-58.11). `None` = decode the faculty (it is decoded or the body is older).
    fn trails_keyed_through(&self, item: &str) -> Result<Option<Vec<(String, String)>>, String> {
        // Touches and ends change no named trail.
        self.trails_keyed(&[TOUCH_TAG, END_TAG], |get, steps| {
            let names = match get(&format!("i:{item}"))? {
                Some(e) => body_trails::item_entry(item, e)?.1.unwrap_or_default(),
                None => Vec::new(),
            };
            body_trails::replay_item_through(item, names, steps, |n| {
                body_trails::trail_entry(n, get(&format!("t:{n}"))?.ok_or("trails checkpoint malformed")?)
            })
            .map(Some)
        })
    }

    /// Named trail `name` read from its block, with the waiting saves and forgets replayed (NXDB-58.11):
    /// `Some(None)` = no such trail; `None` = decode the faculty (it is decoded or the body is older).
    fn trails_keyed_trail(&self, name: &str) -> Result<Option<Option<NamedTrail>>, String> {
        self.trails_keyed(&[TOUCH_TAG, END_TAG], |get, steps| {
            let ckpt = match get(&format!("t:{name}"))? {
                Some(e) => Some(body_trails::trail_entry(name, e)?),
                None => None,
            };
            body_trails::replay_trail(name, ckpt, steps).map(Some)
        })
    }

    fn waits(&self) -> Result<&Waits, String> {
        self.waits.get(&dec_waits)
    }

    fn done(&self) -> Result<&Done, String> {
        self.done.get(&dec_done)
    }

    fn records(&self) -> Result<&Records, String> {
        self.records.get(&dec_records)
    }

    /// One edge's settle samples without decoding the waits faculty (NXDB-58.30): the block that holds the edge is
    /// read and checked, and the edge's journal-tail records waiting for the faculty are applied on top (the checks
    /// a checkpoint gets; `verify` replays with every check). `None` when the faculty is decoded or the body has no
    /// waits segment (an older format): use the faculty.
    ///
    /// # Security
    /// The block index is checked against its manifest attribute and the block against its SHA-256 before use
    /// (NIST SI-7); the edge's samples are shape-checked (`check_checkpoint_edge`) and each waiting sample range-
    /// checked. A record naming another edge (`wait_key_of`, exact) was chain- and hash-checked at open; it is parsed
    /// and checked when the faculty is decoded and by `verify`. NXDB-58.5e: the samples the edge got in records a
    /// tail index let this reader skip come from the index's entry (shape-checked as a checkpoint edge), as in
    /// [`Faculties::competence_keyed`].
    fn waits_keyed(&self, app: &str, edge: &str) -> Result<Option<VecDeque<u32>>, String> {
        let dmg = |e: String| format!("body_damaged: {e}");
        let k = body_waits::key(app, edge);
        self.waits
            .with_src(|src| {
                if src.seg.is_none() {
                    return Ok(None);
                }
                // SECURITY: an index entry is shape-checked as a checkpoint edge before use (CWE-20).
                let through = src.through_tail::<VecDeque<u32>>(&format!("{TAIL_WAITS}{k}"), |q| {
                    body_waits::check_checkpoint_edge(&k, q).is_ok()
                })?;
                let Some(seg) = src.seg.as_ref() else {
                    return Ok(None);
                };
                if src.kb_index.is_none() {
                    src.kb_index = Some(
                        body_kb::read_index(
                            seg,
                            body_waits::MAX_EDGES,
                            body_waits::MAX_KEY_BYTES,
                            src.kb_index_sha.as_deref(),
                        )
                        .map_err(dmg)?,
                    );
                }
                let src = &*src;
                let ix = src.kb_index.as_ref().ok_or("body_damaged: a faculty is unusable")?;
                let mut q = match body_kb::read_one::<VecDeque<u32>>(seg, ix, &k).map_err(dmg)? {
                    Some(q) => {
                        // SECURITY: a stored edge is checked as a full checkpoint would check it (CWE-20).
                        body_waits::check_checkpoint_edge(&k, &q).map_err(dmg)?;
                        q
                    }
                    None => VecDeque::new(),
                };
                for ms in through.into_iter().flatten().flatten() {
                    q.push_back(ms);
                    if q.len() > body_waits::MAX_SAMPLES_PER_EDGE {
                        q.pop_front();
                    }
                }
                for o in &src.ops {
                    // A waiting record whose text names another edge is not this read's (exact, see `wait_key_of`).
                    if wait_key_of(src.text(o)?).is_some_and(|ae| ae != (app, edge)) {
                        continue;
                    }
                    if let Op::WaitObserve { app: a, edge: e, ms } = src.parse(o).map_err(dmg)? {
                        if a == app && e == edge {
                            if !(1..=body_waits::MAX_WAIT_MS).contains(&ms) {
                                return Err(dmg("bad_settle_ms".into()));
                            }
                            q.push_back(ms);
                            if q.len() > body_waits::MAX_SAMPLES_PER_EDGE {
                                q.pop_front();
                            }
                        }
                    }
                }
                Ok(Some(q))
            })
            .map(Option::flatten)
    }

    /// One task type's rules without decoding the done faculty (NXDB-58.32): the block that holds the type is read
    /// and checked, and the type's waiting `done_register` records are applied on top (the last one wins, as in the
    /// faculty). `None` when the faculty is decoded or the body has no done segment (an older format): use the
    /// faculty. `Some(None)`: the type has no rules.
    ///
    /// # Security
    /// As [`Faculties::waits_keyed`]: index and block hash-checked (NIST SI-7), the stored spec re-checked as a
    /// checkpoint is (`check_checkpoint_spec`), each waiting spec checked (`check_spec`). A record naming another
    /// type (`done_type_of`, exact) was chain- and hash-checked at open and is parsed when the faculty is decoded and
    /// by `verify`. NXDB-58.5e: rules set in records a tail index let this reader skip come from the index's entry
    /// (checked as a checkpoint spec), which replaces the checkpoint's, as in [`Faculties::competence_keyed`].
    fn done_keyed(&self, task_type: &str) -> Result<Option<Option<DoneSpec>>, String> {
        let dmg = |e: String| format!("body_damaged: {e}");
        self.done
            .with_src(|src| {
                if src.seg.is_none() {
                    return Ok(None);
                }
                // SECURITY: an index entry is checked as a checkpoint spec before use (CWE-20).
                let through = src.through_tail::<DoneSpec>(&format!("{TAIL_DONE}{task_type}"), |s| {
                    body_done::check_checkpoint_spec(task_type, s).is_ok()
                })?;
                let Some(seg) = src.seg.as_ref() else {
                    return Ok(None);
                };
                if src.kb_index.is_none() {
                    src.kb_index = Some(
                        body_kb::read_index(
                            seg,
                            body_done::MAX_TYPES,
                            body_done::MAX_TYPE_BYTES,
                            src.kb_index_sha.as_deref(),
                        )
                        .map_err(dmg)?,
                    );
                }
                let src = &*src;
                let ix = src.kb_index.as_ref().ok_or("body_damaged: a faculty is unusable")?;
                let mut spec = match through {
                    // The index's rules replace the checkpoint's: its block is not read.
                    Some(Some(s)) => Some(s),
                    _ => body_kb::read_one::<DoneSpec>(seg, ix, task_type).map_err(dmg)?,
                };
                if let Some(s) = &spec {
                    // SECURITY: a stored spec is checked as a full checkpoint would check it (CWE-20).
                    body_done::check_checkpoint_spec(task_type, s).map_err(dmg)?;
                }
                for o in &src.ops {
                    // A waiting record whose text names another type is not this read's (exact, see `done_type_of`).
                    if done_type_of(src.text(o)?).is_some_and(|t| t != task_type) {
                        continue;
                    }
                    if let Op::DoneRegister { spec: s } = src.parse(o).map_err(dmg)? {
                        if s.task_type == task_type {
                            body_done::check_spec(&s).map_err(dmg)?;
                            spec = Some(s);
                        }
                    }
                }
                Ok(Some(spec))
            })
            .map(Option::flatten)
    }

    /// The rules of `task_type`: one keyed block before the faculty is decoded, the faculty after.
    fn done_spec(&self, task_type: &str) -> Result<Option<DoneSpec>, String> {
        match self.done_keyed(task_type)? {
            Some(s) => Ok(s),
            None => Ok(self.done()?.get(task_type).cloned()),
        }
    }

    fn set_radius(&mut self, radius: u32) {
        self.radius = Some(radius);
        if let Some(a) = self.atlas.cell.get_mut() {
            a.set_radius(radius);
        }
    }

    /// Which faculties are decoded (atlas, ledger, code, skills, competence, trails, waits, done criteria).
    fn loaded(&self) -> [bool; NFAC] {
        [
            self.atlas.is_loaded(),
            self.ledger.is_loaded(),
            self.code.is_loaded(),
            self.skills.is_loaded(),
            self.competence.is_loaded(),
            self.trails.is_loaded(),
            self.waits.is_loaded(),
            self.done.is_loaded(),
            self.records.is_loaded(),
        ]
    }

    /// Applies one operation at time `t`, decoding its faculty first (all rules checked).
    fn apply(&mut self, op: &Op, t: u64) -> Result<(), String> {
        // NXDB-58.5d: the faculty changes, so its last encoding no longer holds.
        self.clean[faculty_of(op)] = None;
        match faculty_of(op) {
            0 => atlas_op(self.atlas_mut()?, op, t),
            1 => ledger_op(self.ledger_mut()?, op, t),
            2 => code_op(self.code_mut()?, op, t),
            3 => {
                // Disjoint fields: the atlas is read while the skills change (a write is checked against it).
                let atlas = load_atlas(&self.atlas, self.radius)?;
                let s = self.skills.get_mut(&dec_skills)?;
                skills_op(s, op, t, Some(atlas))
            }
            4 => competence_op(self.competence_mut()?, op, t),
            5 => trails_op(self.trails.get_mut(&dec_trails)?, op, t),
            6 => waits_op(self.waits.get_mut(&dec_waits)?, op, t),
            7 => done_op(self.done.get_mut(&dec_done)?, op, t),
            _ => records_op(self.records.get_mut(&dec_records)?, op, t),
        }
    }

    /// A checked journal-tail record read at open (journal line of `bytes`): kept as text for its faculty's first
    /// use when that faculty is not decoded yet, else parsed and applied now. Deferred skill additions get the shape
    /// checks of a checkpoint (see `dec_skills`); `verify` replays in journal order with every check.
    ///
    /// NXDB-58.5c: the faculty comes from the record's leading tag without parsing when the text starts the way
    /// this code writes it ([`tag_faculty`]); any other text is parsed now to know it. Returns the record's
    /// faculty number (see `faculty_of`).
    fn defer(&mut self, line: &Line<'_>, bytes: u64) -> Result<usize, String> {
        let (fac, mut parsed) = match tag_faculty(line.op) {
            Some(f) => (f, None),
            None => {
                let op = parse_op(line.op, line.seq)?;
                (faculty_of(&op), Some(op))
            }
        };
        let kept = match fac {
            0 => self.atlas.defer(line, bytes)?,
            1 => self.ledger.defer(line, bytes)?,
            2 => self.code.defer(line, bytes)?,
            3 => self.skills.defer(line, bytes)?,
            4 => self.competence.defer(line, bytes)?,
            5 => self.trails.defer(line, bytes)?,
            6 => self.waits.defer(line, bytes)?,
            7 => self.done.defer(line, bytes)?,
            _ => self.records.defer(line, bytes)?,
        };
        if kept {
            return Ok(fac);
        }
        let op = match parsed.take() {
            Some(op) => op,
            None => parse_op(line.op, line.seq)?,
        };
        self.apply(&op, line.t)?;
        Ok(fac)
    }

    /// NXDB-58.11d: marks the records `skip` covers as skipped for every faculty in `facs` (bit = faculty number),
    /// and gives the faculties in `covered` (NXDB-58.5e: any keyed one) the tail index that answers for them. Only
    /// right before the tail after the index's record is scanned (no faculty decoded yet).
    fn attach_skip(&mut self, facs: Facs, covered: Facs, skip: &Arc<Skip>, tail: Arc<TailIx>) -> Result<(), String> {
        let bit = |f: usize| facs & (1 << f) != 0;
        let srcs: [(usize, &mut Mutex<Src>); NFAC] = [
            (0, &mut self.atlas.src),
            (1, &mut self.ledger.src),
            (2, &mut self.code.src),
            (3, &mut self.skills.src),
            (COMPETENCE_FAC, &mut self.competence.src),
            (TRAILS_FAC, &mut self.trails.src),
            (WAITS_FAC, &mut self.waits.src),
            (DONE_FAC, &mut self.done.src),
            (RECORDS_FAC, &mut self.records.src),
        ];
        for (f, m) in srcs {
            if !bit(f) {
                continue;
            }
            let src = m
                .get_mut()
                .map_err(|_| "body_damaged: a faculty is unusable".to_string())?;
            src.skipped = Some(Arc::clone(skip));
            if covered & (1 << f) != 0 {
                src.tail = Some(Arc::clone(&tail));
            }
        }
        Ok(())
    }

    /// NXDB-58.11d: the decoded keyed faculties' changes since the checkpoint are now in it (after a fold; NXDB-58.5e:
    /// competence, waits and done criteria as well as the trails).
    fn tracking_reset(&mut self) {
        if let Some(t) = self.trails.cell.get_mut() {
            t.dirty.reset();
        }
        if let Some(c) = self.competence.cell.get_mut() {
            c.changed.reset();
        }
        if let Some(w) = self.waits.cell.get_mut() {
            w.changed.reset();
        }
        if let Some(d) = self.done.cell.get_mut() {
            d.changed.reset();
        }
    }

    /// NXDB-58.5e: the keyed faculties (bit = faculty number) a tail index can answer for now: decoded, with every
    /// change since the checkpoint tracked (not past the tracking caps). A faculty decoded from the checkpoint tracks
    /// its deferred tail records too, as they are applied at its decode.
    fn tracked(&self) -> Facs {
        let mut b: Facs = 0;
        if self.trails.cell.get().is_some_and(Trails::tracks_changes) {
            b |= 1 << TRAILS_FAC;
        }
        if self.competence.cell.get().is_some_and(|c| c.changed.keys().is_some()) {
            b |= 1 << COMPETENCE_FAC;
        }
        if self.waits.cell.get().is_some_and(|w| w.changed.keys().is_some()) {
            b |= 1 << WAITS_FAC;
        }
        if self.done.cell.get().is_some_and(|d| d.changed.keys().is_some()) {
            b |= 1 << DONE_FAC;
        }
        b
    }

    /// NXDB-58.5e: the tail index of the keyed faculties in `want` that are [`Faculties::tracked`]: which of them it
    /// covers, and its keyed blocks. Per covered faculty, every key changed since the checkpoint as it stands now:
    /// the trails' entries (see `Trails::tail_entries`); `C:<domain>` the domain's last outcomes, as many as it got
    /// since the checkpoint (all it holds when it got more); `W:<app>\n<edge>` the same for an edge's settle
    /// samples; `D:<task type>` the type's rules. A reader applies those on the checkpoint's value as the records
    /// would be (append and cap, or replace). Sorted maps, so equal states and changes give equal bytes (`verify`
    /// compares them). The entries grow with the tail (at most one key per record), never with the state.
    ///
    /// # Errors
    /// A changed key the faculty does not hold (cannot happen: nothing is ever removed from these faculties), or
    /// sizes past the keyed-block index fields.
    fn tail_index(&self, want: Facs) -> Result<(Facs, Vec<u8>), String> {
        let want = want & self.tracked();
        let mut m: BTreeMap<String, TailVal<'_>> = BTreeMap::new();
        if want & (1 << TRAILS_FAC) != 0 {
            if let Some(e) = self.trails.cell.get().and_then(Trails::tail_entries) {
                m.extend(e.into_iter().map(|(k, v)| (k, TailVal::Trails(v))));
            }
        }
        let missing = || "a changed key is missing".to_string();
        if let Some((c, keys)) = self.competence.cell.get().and_then(|c| Some((c, c.changed.keys()?))) {
            if want & (1 << COMPETENCE_FAC) != 0 {
                for (d, n) in keys {
                    let q = c.domains.get(d).ok_or_else(missing)?;
                    let last = q.range(q.len().saturating_sub(*n)..).collect();
                    m.insert(format!("{TAIL_COMPETENCE}{d}"), TailVal::Outcomes(last));
                }
            }
        }
        if let Some((w, keys)) = self.waits.cell.get().and_then(|w| Some((w, w.changed.keys()?))) {
            if want & (1 << WAITS_FAC) != 0 {
                for (k, n) in keys {
                    let q = w.edges.get(k).ok_or_else(missing)?;
                    let last = q.range(q.len().saturating_sub(*n)..).copied().collect();
                    m.insert(format!("{TAIL_WAITS}{k}"), TailVal::Samples(last));
                }
            }
        }
        if let Some((d, keys)) = self.done.cell.get().and_then(|d| Some((d, d.changed.keys()?))) {
            if want & (1 << DONE_FAC) != 0 {
                for t in keys.keys() {
                    let spec = d.specs.get(t).ok_or_else(missing)?;
                    m.insert(format!("{TAIL_DONE}{t}"), TailVal::Spec(spec));
                }
            }
        }
        // The trails' counts sit in a block of their own, as in their checkpoint (a recall after a waiting touch
        // reads them).
        let kb = body_kb::encode_paged(&m, &|k| k == body_trails::META_KEY)?;
        Ok((want, kb))
    }

    /// NXDB-58.5d: the keyed faculties (bit = faculty number) whose checkpoint segment holds data (another length
    /// than an empty body's). An older format counts as holding all of them until its next fold writes the current
    /// one. At open only.
    fn checkpoint_keyed(&mut self) -> Facs {
        fn seg_len<T>(l: &mut Lazy<T>) -> u64 {
            l.src
                .get_mut()
                .ok()
                .and_then(|s| s.seg.as_ref().map(LazySegment::len))
                .unwrap_or(u64::MAX)
        }
        if !self.current_format {
            return KEYED_FACULTIES;
        }
        let lens = [
            seg_len(&mut self.competence),
            seg_len(&mut self.trails),
            seg_len(&mut self.waits),
            seg_len(&mut self.done),
        ];
        keyed_bits(lens)
    }

    /// NXDB-58.5d: after a fold wrote `segs` (in `segments` order, which is `faculty_of` order), keeps the encoding
    /// of every decoded faculty for the next fold. A faculty not decoded is copied from its checkpoint bytes anyway.
    fn keep_clean(&mut self, segs: Vec<(&'static str, Vec<u8>)>) {
        let loaded = self.loaded();
        for (i, (_, bytes)) in segs.into_iter().enumerate().take(NFAC) {
            self.clean[i] = loaded[i].then_some(bytes);
        }
    }

    /// Serialised checkpoint segments (sorted maps, so equal states give equal bytes). With `pass_through`, a
    /// faculty never decoded from a current-format checkpoint and holding no tail operations is copied as its
    /// checked bytes (a fold of a body that only recorded outcomes does not decode the atlas); without it every
    /// faculty is decoded (`verify`).
    fn segments(&self, pass_through: bool) -> Result<Vec<(&'static str, Vec<u8>)>, String> {
        let enc = |r: serde_json::Result<Vec<u8>>| r.map_err(|_| "cannot encode the body checkpoint".to_string());
        let pass = pass_through && self.current_format;
        // NXDB-58.5d: a fold copies a decoded faculty's last encoding while it has not changed since.
        let kept = |i: usize| if pass_through { self.clean[i].clone() } else { None };
        let atlas = match if pass { self.atlas.raw()? } else { None }.or_else(|| kept(0)) {
            Some(b) => b,
            None => enc(serde_json::to_vec(&self.atlas()?.checkpoint()))?,
        };
        let ledger = match if pass { self.ledger.raw()? } else { None }.or_else(|| kept(1)) {
            Some(b) => b,
            None => enc(serde_json::to_vec(&self.ledger()?.tasks))?,
        };
        let code = match if pass { self.code.raw()? } else { None }.or_else(|| kept(2)) {
            Some(b) => b,
            None => enc(serde_json::to_vec(&self.code()?.edits))?,
        };
        let skills = match if pass { self.skills.raw()? } else { None }.or_else(|| kept(3)) {
            Some(b) => b,
            None => enc(serde_json::to_vec(&self.skills()?.skills))?,
        };
        let competence = match if pass { self.competence.raw()? } else { None }.or_else(|| kept(4)) {
            Some(b) => b,
            None => body_kb::encode_paged(&self.competence()?.domains, &|_| false)?,
        };
        let trails = match if pass { self.trails.raw()? } else { None }.or_else(|| kept(5)) {
            Some(b) => b,
            None => self.trails()?.encode()?,
        };
        let waits = match if pass { self.waits.raw()? } else { None }.or_else(|| kept(6)) {
            Some(b) => b,
            None => body_kb::encode_paged(&self.waits()?.edges, &|_| false)?,
        };
        let done = match if pass { self.done.raw()? } else { None }.or_else(|| kept(7)) {
            Some(b) => b,
            None => body_kb::encode_paged(&self.done()?.specs, &|_| false)?,
        };
        let records = match if pass { self.records.raw()? } else { None }.or_else(|| kept(8)) {
            Some(b) => b,
            None => body_kb::encode_paged(&self.records()?.map, &|_| false)?,
        };
        let v = vec![
            ("atlas/json", atlas),
            ("ledger/json", ledger),
            ("code/json", code),
            ("skills/json", skills),
            ("competence/kb", competence),
            ("trails/kb", trails),
            ("waits/kb", waits),
            ("done/kb", done),
            ("records/kb", records),
        ];
        debug_assert!(v
            .iter()
            .map(|x| x.0)
            .eq(SEGMENTS.iter().filter(|x| x.2 == NOW).map(|x| x.0)));
        Ok(v)
    }
}

/// Checkpoint attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ckpt {
    seq: u64,
    head: String,
    t: u64,
    journal_len: u64,
    base_seq: u64,
    base_head: String,
    base_t: u64,
    /// NXDB-58.11d: the checkpoint partition's root (hex; it binds every attribute and byte of the file), set when
    /// the file is read or written; a tail index names the checkpoint it extends by it.
    root: String,
}

impl Ckpt {
    fn journal_name(&self) -> String {
        journal_name(self.base_seq)
    }
}

fn journal_name(base_seq: u64) -> String {
    format!("body-{base_seq:020}.journal")
}

/// NXDB-58.5d: the tail bytes a writer lets wait before it folds, as (minimum bytes, share of the checkpoint as
/// 1 / this): the cheapest read the body can serve sets it, so a reader never pays much more for the tail than that
/// read costs. Every read pays the tail's scan at open (about 0.5 us a record), which matters against a keyed read
/// (tens of us): 16 KiB / 1/32 whenever the body holds keyed data (`keyed_data`) or the tail a keyed record. Else a
/// skills read (milliseconds) also replays the tail's skill records (about 6 us per KB): 32 KiB / 1/16 when the tail
/// (`tail_facs`, bit = `faculty_of`) holds one. Else atlas, ledger and code-edit reads, which decode their whole
/// faculty in milliseconds: 64 KiB / 1/8.
///
/// NXDB-58.5e: the third value caps the bytes. A tail index lets a reader skip the tail at open and answer keyed
/// reads of the faculties it covers from its entries (`indexed`: the keyed faculties this writer's index can cover,
/// see [`Faculties::tracked`]; `None` when it writes none). So a body whose keyed data (`ckpt_keyed`: keyed
/// faculties with data in the checkpoint; bit = `faculty_of`) are competence, waits or done criteria folds by the
/// whole-read rules when its index covers every keyed faculty with tail records, capped at [`MAX_DEFERRED_BYTES`]
/// (the most tail an index covers). With trails data the 16 KiB / 1/32 rule stays (the rule the trails' index was
/// measured with in NXDB-58.11d; a trails entry is a touch's link lists, far more than an outcome).
fn fold_rule(tail_facs: Facs, ckpt_keyed: Facs, indexed: Option<Facs>) -> (u64, u64, u64) {
    let keyed_tail = tail_facs & KEYED_FACULTIES;
    let keyed = (ckpt_keyed & KEYED_FACULTIES) | keyed_tail;
    let (min, share) = if tail_facs & (1 << SKILLS_FAC) != 0 {
        (AUTO_FOLD_SKILLS_MIN_BYTES, AUTO_FOLD_SKILLS_SHARE)
    } else {
        (AUTO_FOLD_WHOLE_MIN_BYTES, AUTO_FOLD_WHOLE_SHARE)
    };
    match indexed {
        _ if keyed == 0 => (min, share, u64::MAX),
        Some(ix) if keyed & (1 << TRAILS_FAC) == 0 && keyed_tail & !ix == 0 => (min, share, MAX_DEFERRED_BYTES),
        _ => (AUTO_FOLD_MIN_BYTES, AUTO_FOLD_CHECKPOINT_SHARE, u64::MAX),
    }
}

/// NXDB-58.5e: the keyed faculties (bit = faculty number) whose segment lengths `lens` (competence, trails, waits,
/// done) differ from an empty body's, i.e. that hold data.
fn keyed_bits(lens: [u64; 4]) -> Facs {
    let empty = empty_keyed_lens();
    let mut b: Facs = 0;
    for (i, f) in [COMPETENCE_FAC, TRAILS_FAC, WAITS_FAC, DONE_FAC]
        .into_iter()
        .enumerate()
    {
        if lens[i] != empty[i] {
            b |= 1 << f;
        }
    }
    b
}

/// NXDB-58.5d: segment lengths of the keyed faculties (competence, trails, waits, done) in an empty body's checkpoint
/// (all zero if they cannot be encoded, so every body then counts as holding keyed data: the tighter rule).
fn empty_keyed_lens() -> [u64; 4] {
    static LENS: OnceLock<[u64; 4]> = OnceLock::new();
    *LENS.get_or_init(|| keyed_lens(&Faculties::empty().segments(false).unwrap_or_default()))
}

/// The keyed faculties' segment lengths in `segs` (`segments` order; 0 where missing).
fn keyed_lens(segs: &[(&'static str, Vec<u8>)]) -> [u64; 4] {
    let mut l = [0u64; 4];
    for (i, x) in l.iter_mut().enumerate() {
        *x = segs.get(4 + i).map_or(0, |s| s.1.len() as u64);
    }
    l
}

fn base_name(base_seq: u64) -> String {
    format!("base-{base_seq:020}.nxdbp")
}

/// Head of the empty body (sequence 0).
fn genesis_head() -> String {
    hex(&Sha256::digest([DOMAIN, b"genesis"].concat()))
}

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// NXDB-58.0b: characters of a record hash in a journal line v2 (32 bytes as unpadded base64url).
const HASH_B64_LEN: usize = 43;
/// The base64url alphabet (RFC 4648 section 5): no `+`, `/` or `=`, nothing a line splits on.
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Value of each byte in [`B64URL`] (0..64), 0xff for every other byte.
const B64URL_VALUE: [u8; 256] = {
    let mut t = [0xffu8; 256];
    let mut i = 0;
    while i < 64 {
        t[B64URL[i] as usize] = i as u8;
        i += 1;
    }
    t
};

/// A record digest as written in a journal line v2: 43 characters of unpadded base64url (NXDB-58.0b; 64 as hex).
/// Encoding only, no cryptography: the digest is the domain-tagged SHA-256 of [`record_digest`].
fn hash_b64(d: &[u8; 32]) -> String {
    let mut out = String::with_capacity(HASH_B64_LEN);
    let mut push = |v: u32| out.push(B64URL[(v & 63) as usize] as char);
    // Ten groups of three bytes give 40 characters; the last two bytes give three (the last two bits zero).
    for c in d.chunks(3) {
        let v = c.iter().fold(0u32, |a, &b| (a << 8) | u32::from(b)) << (8 * (3 - c.len()));
        push(v >> 18);
        push(v >> 12);
        if c.len() > 1 {
            push(v >> 6);
        }
        if c.len() > 2 {
            push(v);
        }
    }
    out
}

/// Decodes a journal line v2 hash: exactly 43 base64url characters whose unused last two bits are zero, so every
/// digest has one spelling (strict, like `is_hex64` for v1).
///
/// # Security
/// Any other length, character or a non-zero spare bit is refused (no padding, no whitespace, no `+` or `/`):
/// the line is then not a v2 record (CWE-20).
fn hash_from_b64(s: &[u8]) -> Option<[u8; 32]> {
    if s.len() != HASH_B64_LEN {
        return None;
    }
    // One table look-up per character (every record a reader opens decodes one hash).
    let val = |c: u8| -> Option<u32> {
        let v = B64URL_VALUE[usize::from(c)];
        (v < 64).then_some(u32::from(v))
    };
    let mut out = [0u8; 32];
    let mut at = 0usize;
    for c in s.chunks(4) {
        let mut v = 0u32;
        for &x in c {
            v = (v << 6) | val(x)?;
        }
        // A short last group (three characters = 18 bits) holds two bytes and two spare bits.
        let bytes = c.len() - 1;
        v <<= 6 * (4 - c.len());
        if c.len() < 4 && v & ((1 << (8 * (3 - bytes))) - 1) != 0 {
            return None;
        }
        for k in 0..bytes {
            out[at] = (v >> (16 - 8 * k)) as u8;
            at += 1;
        }
    }
    (at == 32).then_some(out)
}

/// A digest as 64 lowercase hex characters in a fixed array (no allocation; how hashes are carried and reported).
fn hex_array(d: &[u8; 32]) -> [u8; 64] {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, &x) in d.iter().enumerate() {
        out[2 * i] = H[(x >> 4) as usize];
        out[2 * i + 1] = H[(x & 15) as usize];
    }
    out
}

/// Decimal digits of `v`, written into `buf` (no allocation).
fn dec_digits(v: u64, buf: &mut [u8; 20]) -> &[u8] {
    let (mut v, mut i) = (v, buf.len());
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            return &buf[i..];
        }
    }
}

/// Record digest: domain-tagged SHA-256 over `<seq> <t> <prev> <op json>`. NXDB-58.5c: built without
/// allocating, so checking a journal tail at open costs little more than the hashes.
fn record_digest(seq: u64, t: u64, prev: &str, op: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut b = [0u8; 20];
    h.update(DOMAIN);
    h.update(dec_digits(seq, &mut b));
    h.update(b" ");
    h.update(dec_digits(t, &mut b));
    h.update(b" ");
    h.update(prev.as_bytes());
    h.update(b" ");
    h.update(op.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

/// Record hash as a journal line v1 spells it (64 lowercase hex; tests write v1 lines with it).
#[cfg(test)]
fn record_hash(seq: u64, t: u64, prev: &str, op: &str) -> String {
    hex(&record_digest(seq, t, prev, op))
}

/// `h` spells digest `d` in lowercase hex (compared in place, no allocation).
fn hex_is(h: &str, d: &[u8; 32]) -> bool {
    const H: &[u8; 16] = b"0123456789abcdef";
    let h = h.as_bytes();
    h.len() == 64
        && d.iter()
            .zip(h.chunks_exact(2))
            .all(|(&x, p)| p[0] == H[(x >> 4) as usize] && p[1] == H[(x & 15) as usize])
}

/// Faculty of a journal operation from its leading tag, read without parsing, when the text starts the way this
/// code writes it (`{"k":"<tag>"`, the tag without escapes); `None` = parse it to know (NXDB-58.5c).
///
/// # Security
/// Exact: serde refuses a second `k`, so a text that parses at all is an operation with this tag, and the
/// faculty is checked again when it is parsed (`Src::parse`; test `every_operation_tag_names_its_faculty`).
fn tag_faculty(op: &str) -> Option<usize> {
    let rest = op.strip_prefix(r#"{"k":""#)?;
    let tag = &rest[..rest.find('"')?];
    if tag.contains('\\') {
        return None;
    }
    [
        ("atlas_", 0),
        ("task_", 1),
        ("code_", 2),
        ("skill_", 3),
        ("competence_", 4),
        ("trail_", 5),
        ("wait_", 6),
        ("done_", 7),
        ("rec", 8),
    ]
    .iter()
    .find(|(p, _)| tag.starts_with(p))
    .map(|&(_, f)| f)
}

/// The domain a competence record's text names, read without parsing, when the text starts the way this code
/// writes it (`{"k":"competence_record","domain":"<domain>"`, no escapes); `None` = parse it to know (NXDB-58.5c).
/// Exact: serde refuses a second `domain` (and a second `k`), so a text that parses names this domain.
fn competence_domain_of(op: &str) -> Option<&str> {
    let rest = op.strip_prefix(r#"{"k":"competence_record","domain":""#)?;
    let d = &rest[..rest.find('"')?];
    (!d.contains('\\')).then_some(d)
}

/// The (app, edge) a `wait_observe` record's text names, read without parsing, when the text starts the way this
/// code writes it (`{"k":"wait_observe","app":"<app>","edge":"<edge>",...`, no escapes); `None` = parse it to know
/// (NXDB-58.30). Exact: serde refuses a second `app`, `edge` or `k`, so a text that parses names this edge.
fn wait_key_of(op: &str) -> Option<(&str, &str)> {
    let rest = op.strip_prefix(r#"{"k":"wait_observe","app":""#)?;
    let (app, rest) = rest.split_once('"')?;
    let (edge, _) = rest.strip_prefix(r#","edge":""#)?.split_once('"')?;
    (!app.contains('\\') && !edge.contains('\\')).then_some((app, edge))
}

/// The task type a `done_register` record's text names, read without parsing, when the text starts the way this
/// code writes it (`{"k":"done_register","spec":{"task_type":"<type>",...`, no escapes); `None` = parse it to know
/// (NXDB-58.32). Exact: serde refuses a second `k`, `spec` or `task_type`, so a text that parses names this type.
fn done_type_of(op: &str) -> Option<&str> {
    let rest = op.strip_prefix(r#"{"k":"done_register","spec":{"task_type":""#)?;
    let t = &rest[..rest.find('"')?];
    (!t.contains('\\')).then_some(t)
}

/// Leading text of the trails operations as this code writes them (exact: serde refuses a second `k`, so a text that
/// starts so and parses at all is that operation).
const TOUCH_TAG: &str = r#"{"k":"trail_touch","#;
const END_TAG: &str = r#"{"k":"trail_end","#;
const SAVE_TAG: &str = r#"{"k":"trail_save","#;

/// A trail touch read straight from its text (session, item, time) when the text is exactly the form this code
/// writes (`{"k":"trail_touch","session":"<s>","item":"<i>","at":<n>}`, no escapes, no control characters, a
/// canonical integer); `None` = parse it (NXDB-58.11: a keyed recall replays every waiting touch, and this is what
/// keeps that replay from parsing and copying each one).
///
/// # Security
/// Exact: such a text is valid JSON whose strings are their bytes, so serde gives the same operation (test
/// `touch_text_equals_the_parse`); any other text takes the full parse, which refuses what it must. Names and
/// refs are checked again by the replay (`check_name`, `check_ref`).
fn touch_text(op: &str) -> Option<(&str, &str, i64)> {
    let rest = op.strip_prefix(r#"{"k":"trail_touch","session":""#)?;
    let (session, rest) = rest.split_once('"')?;
    let (item, rest) = rest.strip_prefix(r#","item":""#)?.split_once('"')?;
    let at = rest.strip_prefix(r#","at":"#)?.strip_suffix('}')?;
    let plain = |v: &str| v.bytes().all(|b| b >= 0x20 && b != b'\\');
    let digits = at.strip_prefix('-').unwrap_or(at);
    let canonical_int = !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
        && at != "-0";
    if !plain(session) || !plain(item) || !canonical_int {
        return None;
    }
    Some((session, item, at.parse().ok()?))
}

/// One waiting trail operation for a keyed read: a touch borrowed from its text ([`touch_text`]) or any operation
/// parsed, with its record time.
enum TrailTail<'a> {
    Touch { session: &'a str, item: &'a str, at: i64 },
    Op(Op, u64),
}

impl TrailTail<'_> {
    fn step(&self) -> Option<body_trails::TailStep<'_>> {
        match self {
            TrailTail::Touch { session, item, at } => Some(body_trails::TailStep::Touch { session, item, at: *at }),
            TrailTail::Op(op, t) => trail_step(op, *t),
        }
    }
}

/// The waiting trails records of `src` as a keyed read sees them: touches read from their text (no parse); records
/// of a kind the read does not use (`skip`: exact leading tags, so such a text is that operation if it parses at
/// all) wait for the faculty's decode, which parses and checks them; any other operation is parsed and checked now.
fn trail_tails<'a>(src: &'a Src, skip: &[&str]) -> Result<Vec<TrailTail<'a>>, String> {
    let dmg = |e: String| format!("body_damaged: {e}");
    let mut tails = Vec::with_capacity(src.ops.len());
    for o in &src.ops {
        let text = src.text(o).map_err(dmg)?;
        if skip.iter().any(|p| text.starts_with(p)) {
            continue;
        }
        tails.push(match touch_text(text) {
            Some((session, item, at)) => TrailTail::Touch { session, item, at },
            None => TrailTail::Op(src.parse(o).map_err(dmg)?, o.t),
        });
    }
    Ok(tails)
}

/// NXDB-58.11d: runs a trails keyed read `f` through the tail index of `src`: entries as they stood at the index's
/// record, records after it as the waiting operations. `Ok(None)` = the index cannot serve (absent, unreadable, or
/// an entry that does not check): the caller drops it and reads the skipped records. A checkpoint block that fails
/// is an error as on the plain path.
fn trails_through_tail<R, F>(src: &mut Src, skip: &[&str], f: &F) -> Result<Option<Option<R>>, String>
where
    F: Fn(&TrailsRead<'_>, &[body_trails::TailStep<'_>]) -> Result<Option<R>, String>,
{
    let Some(tail) = src.tail.clone() else {
        return Ok(None);
    };
    // SECURITY: the block index is used only when its SHA-256 equals the hash in the checked header (NIST SI-7).
    let Some(tix) = tail.index() else {
        return Ok(None);
    };
    let src = &*src;
    let (Some(seg), Some(ix)) = (src.seg.as_ref(), src.kb_index.as_ref()) else {
        return Ok(None);
    };
    let tails = trail_tails(src, skip)?;
    let steps: Vec<_> = tails.iter().filter_map(TrailTail::step).collect();
    // Set when the index (not the checkpoint) failed: the read then falls back instead of failing.
    let failed = std::cell::Cell::new(false);
    let get = |k: &str| -> Result<Option<body_trails::Entry>, String> {
        let te = body_kb::read_one::<body_trails::TailEntry>(&tail.seg, tix, k).inspect_err(|_| failed.set(true))?;
        let r = body_trails::entry_at(k, te, || {
            body_kb::read_one::<body_trails::Entry>(seg, ix, k).map_err(|e| format!("body_damaged: {e}"))
        });
        if r.as_ref().is_err_and(|e| e == body_trails::TAIL_MALFORMED) {
            failed.set(true);
        }
        r
    };
    match f(&get, &steps) {
        Ok(r) => Ok(Some(r)),
        Err(_) if failed.get() => Ok(None),
        Err(e) if e.starts_with("body_damaged") => Err(e),
        Err(e) => Err(format!("body_damaged: {e}")),
    }
}

/// Stored lease id of a token: 32 hex characters of SHA-256 (CWE-256: the token itself is never stored).
fn lease_id(token: &str) -> Result<String, String> {
    if token.len() != 32 || !token.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("bad_lease".into());
    }
    let mut h = Sha256::new();
    h.update(LEASE_DOMAIN);
    h.update(token.as_bytes());
    Ok(hex(&h.finalize())[..32].to_string())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A canonical decimal (no sign, no leading zero).
fn parse_dec(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|c| c.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse().ok()
}

/// The edit id of an undo file name (`<20 digits>.before`), or None for any other name.
fn undo_file_id(name: &str) -> Option<u64> {
    let d = name.strip_suffix(".before")?;
    (d.len() == 20 && d.bytes().all(|c| c.is_ascii_digit()))
        .then(|| d.parse().ok())
        .flatten()
}

/// One parsed journal record.
#[derive(Debug, Clone)]
pub struct Record {
    pub seq: u64,
    pub t: u64,
    pub h: String,
    pub op: Op,
}

/// One journal line whose chain link and hash are checked; its operation is still JSON text, parsed when used
/// (NXDB-58.5c: opening a body hashes its whole tail but parses only what a read needs).
struct Line<'a> {
    seq: u64,
    t: u64,
    /// The record hash as 64 lowercase hex characters, however the line spelt it (v1 hex, v2 base64url).
    h: [u8; 64],
    op: &'a str,
}

impl Line<'_> {
    /// The record hash as hex (the form the chain carries and reports use).
    fn h(&self) -> &str {
        // Always ASCII hex (`hex_array`), so this never falls back.
        std::str::from_utf8(&self.h).unwrap_or_default()
    }

    /// The record with its operation parsed.
    fn record(&self) -> Result<Record, String> {
        Ok(Record {
            seq: self.seq,
            t: self.t,
            h: self.h().to_string(),
            op: parse_op(self.op, self.seq)?,
        })
    }
}

/// Parses the operation text of record `seq`.
fn parse_op(op: &str, seq: u64) -> Result<Op, String> {
    serde_json::from_str(op).map_err(|_| format!("journal record {seq} is damaged"))
}

/// Parses one line (newline removed) and checks it continues the chain at (`seq`, `prev`, `min_t`) and matches
/// its hash. The operation is not parsed here ([`Line::record`], [`parse_op`]).
///
/// NXDB-58.0b: a line is v2 (`<seq> <t> <h> <op>`, `h` 43 base64url characters, `prev` the chain the reader
/// carries) when its third field has that length, else v1 (`<seq> <t> <prev> <h> <op>`, both 64 hex). The two
/// cannot be confused: a v1 third field is 64 characters, and an operation starts with `{`.
///
/// # Security
/// Either way the hash is recomputed over the same text (`<seq> <t> <prev hex> <op>`, domain-tagged) and compared,
/// so a v2 line is chained exactly as a v1 line (NIST SI-7, CWE-345); a hash with another spelling (padding, other
/// alphabet, spare bits set, upper-case hex) is refused (CWE-20).
fn parse_line<'a>(line: &'a [u8], seq: u64, prev: &str, min_t: u64) -> Result<Line<'a>, String> {
    let bad = || format!("journal record {seq} is damaged");
    let broken = || format!("journal record {seq} does not continue the chain");
    let unhashed = || format!("journal record {seq} does not match its hash");
    let s = std::str::from_utf8(line).map_err(|_| bad())?;
    let mut it = s.splitn(4, ' ');
    let (Some(sq), Some(ts), Some(third), Some(rest)) = (it.next(), it.next(), it.next(), it.next()) else {
        return Err(bad());
    };
    let (Some(sq), Some(t)) = (parse_dec(sq), parse_dec(ts)) else {
        return Err(bad());
    };
    if third.len() == HASH_B64_LEN {
        // Line v2: the hash once; the previous hash is the chain itself.
        let d = hash_from_b64(third.as_bytes()).ok_or_else(bad)?;
        if sq != seq || t < min_t {
            return Err(broken());
        }
        // SECURITY: the record's hash is recomputed over its exact text and the carried link, and compared.
        if record_digest(sq, t, prev, rest) != d {
            return Err(unhashed());
        }
        return Ok(Line {
            seq,
            t,
            h: hex_array(&d),
            op: rest,
        });
    }
    let Some((h, op)) = rest.split_once(' ') else {
        return Err(bad());
    };
    if sq != seq || third != prev || !is_hex64(h) || t < min_t {
        return Err(broken());
    }
    // SECURITY: every record's hash is recomputed over its exact bytes and compared (NIST SI-7, CWE-345).
    if !hex_is(h, &record_digest(sq, t, third, op)) {
        return Err(unhashed());
    }
    let mut hx = [0u8; 64];
    hx.copy_from_slice(h.as_bytes());
    Ok(Line { seq, t, h: hx, op })
}

/// Where a pass over the journal starts (NXDB-58.34b): byte offset of the next record, the last record's number,
/// hash (hex) and time.
struct Anchor {
    end: u64,
    seq: u64,
    head: String,
    t: u64,
}

/// Where a journal scan ended.
#[derive(Debug, Clone)]
struct ScanEnd {
    /// Bytes of whole records (where the next record goes).
    end: u64,
    seq: u64,
    head: String,
    last_t: u64,
    /// A partial last line was found (and ignored).
    torn: bool,
}

/// Reads records from byte `from` of `f`, continuing the chain at (`seq + 1`, `head`), calling `each` for every
/// record until it returns `Ok(false)` or the journal ends. A last line without a newline is a torn write: it is
/// not a record. Any other bad line is an error.
///
/// NXDB-58.11b: the journal is read with positional reads of up to [`SCAN_READ`] bytes (a short tail takes one
/// read: no seek, no buffer of 256 KiB, no extra read to find the end); a read that returns fewer bytes than asked
/// is the end of the file at that moment (records a writer appends later are simply not seen yet, as before).
///
/// # Security
/// A line longer than [`MAX_RECORD_BYTES`] is refused before more is read (memory bounded by `SCAN_READ` plus one
/// record, CWE-400); every record is chain- and hash-checked by `parse_line` (NIST SI-7, CWE-345); a partial last
/// line is never a record (CWE-662).
fn scan(
    f: &File,
    from: u64,
    len_hint: Option<u64>,
    seq: u64,
    head: &str,
    last_t: u64,
    mut each: impl FnMut(&Line<'_>, u64) -> Result<bool, String>,
) -> Result<ScanEnd, String> {
    let mut end = ScanEnd {
        end: from,
        seq,
        head: head.to_string(),
        last_t,
        torn: false,
    };
    // The file length now (`len_hint`, from the caller's `fstat`): each read asks for what is left plus one byte
    // (capped), so a short tail takes one read, and nothing past it is zero-filled.
    let flen = match len_hint {
        Some(l) => l,
        None => f.metadata().map_or(u64::MAX, |m| m.len()),
    };
    // `buf[start..]` holds the unread bytes from file offset `end.end` on.
    let mut buf: Vec<u8> = Vec::new();
    let mut start = 0usize;
    let mut eof = false;
    loop {
        if let Some(i) = find_newline(&buf[start..]) {
            let n = i + 1;
            if n > MAX_RECORD_BYTES {
                return Err(format!("journal record {} is too long", end.seq + 1));
            }
            let rec = parse_line(&buf[start..start + i], end.seq + 1, &end.head, end.last_t)?;
            let next_end = end.end + n as u64;
            if !each(&rec, next_end)? {
                return Ok(end);
            }
            end.end = next_end;
            end.seq = rec.seq;
            end.last_t = rec.t;
            end.head.clear();
            end.head.push_str(rec.h());
            start += n;
            continue;
        }
        let pending = buf.len() - start;
        if pending >= MAX_RECORD_BYTES {
            return Err(format!("journal record {} is too long", end.seq + 1));
        }
        if eof {
            // SECURITY: a partial last line is an unfinished write, never a record (CWE-662).
            end.torn = pending > 0;
            return Ok(end);
        }
        buf.drain(..start);
        start = 0;
        let have = buf.len();
        let at = end.end + have as u64;
        let want = usize::try_from(flen.saturating_sub(at).saturating_add(1)).map_or(SCAN_READ, |w| w.min(SCAN_READ));
        buf.resize(have + want, 0);
        let got = read_up_to_at(f, &mut buf[have..], at).map_err(|_| "cannot read the body journal".to_string())?;
        buf.truncate(have + got);
        eof = got < want;
    }
}

/// Position of the first `\n` in `b`, eight bytes at a time (NXDB-58.11b: the byte-at-a-time search was about a
/// third of the per-record scan cost). Safe Rust: each 8-byte word is read with `from_le_bytes`, and a word holds a
/// newline when `(v - 0x01..) & !v & 0x80..` is non-zero for `v = word ^ 0x0a0a..` (the lowest set bit marks the
/// first match; borrows only run upward, so lower bytes are exact).
fn find_newline(b: &[u8]) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const NL: u64 = LO * b'\n' as u64;
    let mut chunks = b.chunks_exact(8);
    let mut at = 0usize;
    for c in &mut chunks {
        let mut w = [0u8; 8];
        w.copy_from_slice(c);
        let v = u64::from_le_bytes(w) ^ NL;
        let z = v.wrapping_sub(LO) & !v & HI;
        if z != 0 {
            return Some(at + (z.trailing_zeros() / 8) as usize);
        }
        at += 8;
    }
    chunks.remainder().iter().position(|&x| x == b'\n').map(|i| at + i)
}

/// Bytes a journal scan reads at once (NXDB-58.11b).
const SCAN_READ: usize = 256 << 10;

/// Reads into `buf` from file offset `pos` until `buf` is full or the file ends; returns the bytes read. Positional
/// on Unix and Windows (the file offset a writer seeks before each append is not relied on).
fn read_up_to_at(f: &File, buf: &mut [u8], pos: u64) -> std::io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        #[cfg(unix)]
        let r = std::os::unix::fs::FileExt::read_at(f, &mut buf[done..], pos + done as u64);
        #[cfg(windows)]
        let r = std::os::windows::fs::FileExt::seek_read(f, &mut buf[done..], pos + done as u64);
        #[cfg(not(any(unix, windows)))]
        let r = {
            use std::io::Read;
            let mut g = f;
            g.seek(SeekFrom::Start(pos + done as u64))
                .and_then(|_| g.read(&mut buf[done..]))
        };
        match r {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Refuses a path that is a link or not a regular file / folder (CWE-59).
fn check_plain(p: &Path, dir: bool) -> Result<(), String> {
    let md = std::fs::symlink_metadata(p).map_err(|_| "the body folder is missing a file".to_string())?;
    if md.file_type().is_symlink() || (dir && !md.is_dir()) || (!dir && !md.is_file()) {
        return Err("the body folder holds a link or special file; refused".into());
    }
    Ok(())
}

/// Opens body file `p` (read, plus write when `write`), which must be a regular file, and returns it with its
/// length (NXDB-58.11b: one open and one `fstat` instead of `lstat` + open + `fstat`).
///
/// # Errors
/// A missing file, a link at the path, or anything but a regular file.
///
/// # Security
/// Unix: `O_NOFOLLOW` refuses a link at the path itself and the type is checked on the open handle, so nothing
/// can be swapped in between a check and the open (CWE-59, CWE-367); `O_NONBLOCK` keeps a FIFO planted at the path
/// from blocking the open (it is then refused as not a regular file; no effect on regular files). Elsewhere the
/// path is checked with `symlink_metadata` first, then the handle again.
fn open_plain(p: &Path, write: bool) -> Result<(File, u64), String> {
    let refused = || "the body folder holds a link or special file; refused".to_string();
    let mut o = OpenOptions::new();
    o.read(true).write(write);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: no link followed at the last path component (CWE-59); a FIFO cannot block the open.
        o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    check_plain(p, false)?;
    let f = o.open(p).map_err(|e| {
        if std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_file()) {
            refused()
        } else if e.kind() == std::io::ErrorKind::NotFound {
            "the body folder is missing a file".to_string()
        } else {
            format!("cannot open a body file ({})", e.kind())
        }
    })?;
    // SECURITY: the type is checked on the handle actually opened (CWE-367).
    let md = f.metadata().map_err(|_| "cannot read a body file".to_string())?;
    if !md.is_file() {
        return Err(refused());
    }
    Ok((f, md.len()))
}

/// NXDB-99: the need that says "labels carry a mark when they came from a peer". A program that does not know it would
/// write the body without the marks, and names of other people would leave this machine as its own.
const NEED_PEER_LABELS: &str = "peer_labels";

/// NXDB-93: the features this reader understands in a body's `body_needs` manifest attribute. Every checkpoint this nxdb
/// writes names all of them ([`write_checkpoint`]), so an nxdb that has the list but lacks one says which one. An nxdb from
/// before the list (2026-12-24) cannot say it: it reports a body with such a mark as damaged.
pub const SUPPORTED_NEEDS: &[&str] = &[NEED_PEER_LABELS];

/// Checks a comma-separated `body_needs` attribute; returns an error naming the first missing feature.
pub fn check_needs(raw: Option<&str>) -> Result<Vec<String>, String> {
    let Some(s) = raw else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in s.split(',').map(str::trim).filter(|x| !x.is_empty()) {
        if !SUPPORTED_NEEDS.contains(&item) {
            return Err(format!(
                "body_needs_missing: this body requires feature '{item}' which this reader lacks"
            ));
        }
        out.push(item.to_string());
    }
    Ok(out)
}

/// The ids of the screens whose label was given on this machine, as the journal of the body in `dir` tells it up to
/// record `upto`: the own labels of the journal's base, and every screen that a label record names. A label from a peer
/// never replaces another one, so a screen with a label record holds its own label.
///
/// # Errors
/// A damaged base or journal; a body whose history was cut after `upto` (another program wrote meanwhile).
fn own_labels(dir: &Path, upto: u64) -> Result<std::collections::BTreeSet<String>, String> {
    let (c, base, _) = base_state(dir)?;
    if c.base_seq > upto {
        return Err("the body changed meanwhile; try again".into());
    }
    let mut own = base.atlas()?.own_labels();
    let jf = open_journal(dir, &c)?;
    scan(&jf, 0, None, c.base_seq, &c.base_head, c.base_t, |r, _| {
        if r.seq > upto {
            return Ok(false);
        }
        // Only the few records that name the operation are parsed (its name can also stand inside a text).
        if r.op.contains("atlas_label") {
            if let Op::AtlasLabel { id, .. } = parse_op(r.op, r.seq)? {
                own.insert(id);
            }
        }
        Ok(true)
    })?;
    Ok(own)
}

/// Reads a checkpoint partition: its attributes now, each faculty on first use (every chunk checked when read).
fn read_checkpoint(path: &Path) -> Result<(Ckpt, Faculties, u64), String> {
    let (f, _) = open_plain(path, false)?;
    let r = PartitionReader::from_file(f).map_err(|_| "the body checkpoint does not open".to_string())?;
    let a = &r.manifest().attrs;
    let get = |k: &str| a.get(k).map(String::as_str);
    let needs = check_needs(get("body_needs"))?;
    // Format version, 1-based (FORMATS lists every format this code reads).
    let version = get("body_format")
        .and_then(|f| FORMATS.iter().position(|x| *x == f))
        .map(|i| i + 1)
        .ok_or_else(|| "not an nxdb body checkpoint (or a newer format)".to_string())?;
    let num = |k: &str| {
        get(k)
            .and_then(parse_dec)
            .ok_or_else(|| "bad body checkpoint".to_string())
    };
    let hx = |k: &str| {
        get(k)
            .filter(|v| is_hex64(v))
            .map(str::to_string)
            .ok_or_else(|| "bad body checkpoint".to_string())
    };
    let c = Ckpt {
        seq: num("seq")?,
        head: hx("head")?,
        t: num("t")?,
        journal_len: num("journal_len")?,
        base_seq: num("base_seq")?,
        base_head: hx("base_head")?,
        base_t: num("base_t")?,
        root: r.manifest().root.clone(),
    };
    if c.base_seq > c.seq || (c.base_seq == 0 && c.base_head != genesis_head()) || c.journal_len > MAX_JOURNAL_BYTES {
        return Err("bad body checkpoint".into());
    }
    // A checkpoint carries exactly the segments of its version: a missing one, or one from a later version, is
    // refused (a later faculty starts empty when an older body is read).
    for (name, since, until) in SEGMENTS {
        if r.segment(name).is_some() != (since..=until).contains(&version) {
            return Err("bad body checkpoint".into());
        }
    }
    // NXDB-58.5b: nothing is decoded here. Each present segment is size-capped now and becomes a lazy source whose
    // chunks are read and SHA-checked when its faculty is first used (absent ones decode as `{}`).
    let lazy = |name: &str| -> Result<Option<LazySegment>, String> {
        let Some(len) = r.segment(name).map(|s| s.length) else {
            return Ok(None);
        };
        if len > MAX_SEGMENT_BYTES {
            return Err("body checkpoint segment above the 1 GiB cap".into());
        }
        r.lazy_segment(name)
            .map(Some)
            .map_err(|_| "the body checkpoint does not open".to_string())
    };
    // NXDB-58.11: a keyed-blocks segment's index hash, from the verified manifest (covered by the partition root).
    let kb_sha = |name: &str| {
        r.segment(name)
            .and_then(|s| s.attrs.get(body_kb::KB_INDEX_ATTR))
            .cloned()
    };
    let f = Faculties {
        atlas: Lazy::pending(lazy("atlas/json")?, 0),
        ledger: Lazy::pending(lazy("ledger/json")?, 1),
        code: Lazy::pending(lazy("code/json")?, 2),
        skills: Lazy::pending(lazy("skills/json")?, 3),
        competence: if version >= 5 {
            Lazy::pending_kb(lazy("competence/kb")?, 4, kb_sha("competence/kb"))
        } else {
            Lazy::pending(lazy("competence/json")?, 4)
        },
        trails: Lazy::pending_kb(lazy("trails/kb")?, 5, kb_sha("trails/kb")),
        waits: Lazy::pending_kb(lazy("waits/kb")?, 6, kb_sha("waits/kb")),
        done: Lazy::pending_kb(lazy("done/kb")?, 7, kb_sha("done/kb")),
        records: Lazy::pending_kb(lazy("records/kb")?, 8, kb_sha("records/kb")),
        radius: None,
        competence_kb: version >= 5,
        labels_marked: needs.iter().any(|n| n == NEED_PEER_LABELS),
        current_format: version == FORMATS.len(),
        clean: Default::default(),
    };
    Ok((c, f, r.file_len()))
}

/// Writes a checkpoint partition at `dest` (temp file + atomic rename; replaces an existing one) holding `segs`
/// (from [`Faculties::segments`]). Returns the partition's root (hex). The labels in `segs` must carry their marks
/// ([`Body::settle_label_marks`]): the checkpoint says so (`body_needs`).
fn write_checkpoint(dest: &Path, c: &Ckpt, segs: &[(&'static str, Vec<u8>)]) -> Result<String, String> {
    if segs.iter().any(|(_, v)| v.len() as u64 > MAX_SEGMENT_BYTES) {
        return Err("body checkpoint segment above the 1 GiB cap".into());
    }
    // Manifest space: one 64-hex chunk hash (plus JSON punctuation) per chunk, plus attributes.
    let chunks: u64 = segs.iter().map(|(_, v)| (v.len() as u64).div_ceil(CHUNK)).sum::<u64>() + 4;
    let data: u64 = segs.iter().map(|(_, v)| v.len() as u64).sum();
    // NXDB-58.33c: a small body (under COMPACT_BODY_BYTES of segment data) gets a tight manifest reserve and
    // 64-byte segment alignment (a few KB of padding instead of a 20 KiB header + 4 KiB per segment). Should the
    // tight reserve not hold the manifest after all, the checkpoint is written again in the roomy 4 KiB layout.
    if data < COMPACT_BODY_BYTES {
        let tight = 1024 + segs.len() as u64 * 400 + chunks * 72;
        if let Ok(root) = write_checkpoint_with(dest, c, segs, tight, Some(COMPACT_SEGMENT_ALIGN)) {
            return Ok(root);
        }
    }
    write_checkpoint_with(dest, c, segs, 16 * 1024 + chunks * 72, None)
}

/// Segment data below which a checkpoint is written compactly (NXDB-58.33c); larger bodies keep 4 KiB alignment.
const COMPACT_BODY_BYTES: u64 = 1 << 20;
/// Segment alignment of a compact checkpoint (the partition format's smallest).
const COMPACT_SEGMENT_ALIGN: u64 = 64;

/// One checkpoint write with `reserve` bytes of manifest space and `align` (None = the partition default 4 KiB).
fn write_checkpoint_with(
    dest: &Path,
    c: &Ckpt,
    segs: &[(&'static str, Vec<u8>)],
    reserve: u64,
    align: Option<u64>,
) -> Result<String, String> {
    let err = |_| "cannot write the body checkpoint".to_string();
    let mut w = PartitionWriter::create_replacing(dest, CHUNK, reserve).map_err(err)?;
    if let Some(a) = align {
        w.set_segment_align(a).map_err(err)?;
    }
    w.set_attr("body_format", FORMAT);
    // NXDB-93: an older program that knows the list and lacks a feature refuses the body by that feature's name.
    w.set_attr("body_needs", &SUPPORTED_NEEDS.join(","));
    for (k, v) in [
        ("seq", c.seq.to_string()),
        ("head", c.head.clone()),
        ("t", c.t.to_string()),
        ("journal_len", c.journal_len.to_string()),
        ("base_seq", c.base_seq.to_string()),
        ("base_head", c.base_head.clone()),
        ("base_t", c.base_t.to_string()),
    ] {
        w.set_attr(k, &v);
    }
    for (name, v) in segs {
        // NXDB-58.11: a keyed-blocks segment carries its index hash as an attribute (covered by the partition root),
        // so a keyed read checks the index and one block instead of whole chunks.
        let attrs: BTreeMap<String, String> = body_kb::index_digest(v)
            .map(|d| (body_kb::KB_INDEX_ATTR.to_string(), d))
            .into_iter()
            .collect();
        w.add_segment(name, SegmentKind::Table, attrs, &mut &v[..], v.len() as u64)
            .map_err(err)?;
    }
    let m = w.finish().map_err(err)?;
    restrict_file(dest)?;
    Ok(m.root)
}

/// Creates the folder `d` for the owner alone.
///
/// # Errors
/// It exists already, its parent does not, or the write failed.
///
/// # Security
/// Owner-only from the start on Unix (0700), owner-only ACL on Windows (CWE-732).
fn new_owner_dir(d: &Path) -> Result<(), String> {
    #[cfg(unix)]
    let b = {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = std::fs::DirBuilder::new();
        b.mode(0o700);
        b
    };
    #[cfg(not(unix))]
    let b = std::fs::DirBuilder::new();
    b.create(d).map_err(|_| "cannot create the body folder".to_string())?;
    #[cfg(windows)]
    crate::winacl::restrict_dir_to_owner(d).map_err(|_| "cannot restrict the body folder".to_string())?;
    Ok(())
}

/// The undo folder of the body in `body_dir`, created owner-only on first use.
fn undo_dir_in(body_dir: &Path) -> Result<PathBuf, String> {
    let d = body_dir.join(UNDO_DIR);
    match std::fs::symlink_metadata(&d) {
        Ok(_) => check_plain(&d, true)?,
        Err(_) => {
            new_owner_dir(&d)?;
            sync_dir(body_dir)?;
        }
    }
    Ok(d)
}

/// Keeps `before` as the undo bytes of code edit `id` in the undo folder `d` (temp file, synced, renamed, owner-only).
fn write_undo(d: &Path, id: u64, before: &[u8]) -> Result<(), String> {
    let dest = d.join(undo_name(id));
    // `.<name>.tmp-<pid>`: the catalog treats it as an unfinished write, the next writer removes it.
    let tmp = d.join(format!(".{}.tmp-{}", undo_name(id), std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let wrote = (|| -> std::io::Result<()> {
        // SECURITY: create_new refuses a link planted at the temp name (CWE-59); the rename replaces an orphan from a
        // crashed edit with the same id.
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(before)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &dest)
    })();
    if wrote.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err("cannot keep the undo bytes".into());
    }
    restrict_file(&dest)?;
    sync_dir(d)
}

/// Owner-only permissions for a body file (0600 / owner-only ACL).
fn restrict_file(p: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| "cannot restrict a body file".to_string())?;
    }
    #[cfg(windows)]
    crate::winacl::restrict_to_owner(p).map_err(|_| "cannot restrict a body file".to_string())?;
    Ok(())
}

/// Syncs the folder so renames and new files survive a crash (Unix; Windows has no folder handle sync).
fn sync_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| "cannot sync the body folder".to_string())?;
    let _ = dir;
    Ok(())
}

/// The held writer lock and journal handle.
#[derive(Debug)]
struct Writer {
    _lock: File,
    journal: File,
}

/// The error of [`lock`] when another program keeps the lock for the whole wait.
pub(crate) const BODY_BUSY: &str = "another process is writing this body; wait for it and try again (reading commands \
    such as `nxdb body status` work meanwhile)";

/// Takes the body's writer lock, waiting up to 5 s (also used by the catalog to capture a body consistently).
pub(crate) fn lock(dir: &Path) -> Result<File, String> {
    let p = dir.join(LOCK_FILE);
    if std::fs::symlink_metadata(&p).is_ok_and(|m| !m.is_file()) {
        return Err("the body lock is a link or special file; refused".into());
    }
    let mut o = OpenOptions::new();
    o.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let f = o.open(&p).map_err(|_| "cannot open the body lock".to_string())?;
    let t0 = Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(TryLockError::WouldBlock) if t0.elapsed() < LOCK_WAIT => std::thread::sleep(Duration::from_millis(2)),
            Err(TryLockError::WouldBlock) => return Err(BODY_BUSY.into()),
            Err(TryLockError::Error(_)) => return Err("cannot lock the body".into()),
        }
    }
}

/// What `verify` found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    pub format: String,
    /// Records checked (from the base to the end).
    pub records: u64,
    pub base_seq: u64,
    pub seq: u64,
    pub head: String,
    /// The latest checkpoint equals a replay of the journal up to its sequence.
    pub checkpoint_matches: bool,
    /// A partial last line was found (an unfinished write; the next writer cuts it).
    pub torn_tail: bool,
    pub journal_bytes: u64,
    pub checkpoint_bytes: u64,
    /// Kept undo files of code edits whose size and SHA-256 match the journal.
    pub undo_files_checked: u64,
    /// Code edits whose undo bytes were dropped under the budget (they can no longer be undone).
    pub undo_files_expired: u64,
    /// Stored values whose fractions differ from the journal in the last bits only: an nxdb before 2026-12-26 read them
    /// so and wrote them into the checkpoint. The body is sound.
    #[serde(skip_serializing_if = "none_rounded")]
    pub values_rounded: u64,
    /// NXDB-58.11d: the tail index (`body.tail`): `none`; `ok` (it equals a replay of the journal to its record);
    /// `unused` (it names another checkpoint, its header does not check, or its record is not on the journal:
    /// readers ignore it); `damaged` (a block fails its hash: readers drop it when they reach that block). An index
    /// that checks but disagrees with the journal is an error, not a status.
    pub tail_index: String,
    /// Whether the journal holds the record with the head that was asked for ([`Body::verify_with`]). None: no head
    /// given; then nothing vouches for the records after the latest checkpoint being all there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_found: Option<bool>,
}

/// Whether [`VerifyReport::values_rounded`] has nothing to say.
fn none_rounded(n: &u64) -> bool {
    *n == 0
}

/// What [`Body::fork_at`] took over beside the records.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ForkReport {
    /// Kept bytes of code edits (their undo works in the new body too).
    pub undo_files_copied: usize,
    /// Code edits whose kept bytes the old body no longer had: they cannot be undone in either body.
    pub undo_files_missing: usize,
    /// Kept files of saga steps, rehearsals and document edits.
    pub saga_files_copied: usize,
    /// Kept files the old body no longer had (removed as unused after that moment): using one answers
    /// `saga_file_missing`.
    pub saga_files_missing: usize,
    /// Approvals that were given and not yet used at that moment: the new body asks for them again.
    pub approvals_withdrawn: usize,
}

/// Counts for a status display.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BodyStatus {
    pub format: String,
    pub seq: u64,
    pub head: String,
    /// The last record of the latest checkpoint. In a view of an earlier moment it can be larger than `seq`.
    pub folded_seq: u64,
    pub base_seq: u64,
    /// Records after the latest checkpoint (replayed on every open); 0 in a view of a moment before that checkpoint.
    pub tail_records: u64,
    pub journal_bytes: u64,
    pub checkpoint_bytes: u64,
    pub last_t: u64,
    pub atlas: AtlasStats,
    pub tasks: Progress,
    /// Code edits journaled (NXDB-58.3).
    pub code_edits: usize,
    /// Skills in the library (NXDB-58.5).
    pub skills: usize,
    /// Competence domains with outcomes (NXDB-58.10).
    pub competence_domains: usize,
    /// Learned trail links, each direction counted (NXDB-58.11).
    pub trail_links: usize,
    /// Open working sessions of the trails.
    pub trail_sessions: usize,
    /// Named trails.
    pub trails: usize,
    /// NXDB-58.11d: the record a tail index answers to: for a reader, the one it used at open (it scanned only the
    /// records after it); for a writer, the last one it wrote. 0 = none.
    pub tail_index_seq: u64,
    /// (app, edge) pairs with learned settle waits (NXDB-58.30).
    pub wait_edges: usize,
    /// Task types with done criteria (NXDB-58.32).
    pub done_types: usize,
    /// Entries of the records faculty per kind (NXDB-58.0c: the smaller embodied stores).
    pub stores: BTreeMap<String, usize>,
}

/// A writer left without [`Body::close`] folds as `close` does, best effort (NXDB-58.5c).
///
/// # Security
/// Never while a thread panics (memory may then hold a change the journal lacks, which a checkpoint must never
/// carry: fail closed) and never for a poisoned or read-only body.
impl Drop for Body {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        // NXDB-58.11c: session ends not written yet are written before the writer lets go.
        let _ = self.flush_ends();
        if self.close_fold_due() {
            let _ = self.fold();
        } else {
            // NXDB-58.11d: a tail left unfolded gets a tail index up to its last record.
            self.mark_tail(true);
        }
    }
}

/// An embodied body: faculties in memory, the journal on disk.
#[derive(Debug)]
pub struct Body {
    dir: PathBuf,
    fac: FacultiesBox,
    ckpt: Ckpt,
    checkpoint_bytes: u64,
    seq: u64,
    head: String,
    last_t: u64,
    journal_len: u64,
    writer: Option<Writer>,
    poisoned: bool,
    /// Open skill runs (NXDB-58.5): memory only, never journaled (they hold the text an agent types).
    runs: Runs,
    auto_fold: u64,
    rng: SystemRandom,
    /// Undo bytes kept for code edits (runtime setting, never journaled).
    undo_budget: u64,
    /// Half-life of a competence outcome in ms (runtime setting, never journaled; NXDB-58.10).
    half_life_ms: f64,
    /// NXDB-58.11d: this writer writes the tail index (runtime setting, never journaled; default on).
    tail_on: bool,
    /// Journal length when the tail index was last written, or the writer opened or folded.
    tail_mark_len: u64,
    /// Faculties with records after the checkpoint (bit = `faculty_of` number; kept by a writer).
    tail_facs: Facs,
    /// NXDB-58.5d: the keyed faculties whose data the last checkpoint holds (bit = `faculty_of` number; NXDB-58.5e:
    /// was one flag), which set the fold rule (see [`fold_rule`]) and whether the tail index is written.
    keyed_data: Facs,
    /// Bytes of keyed blocks in the last tail index written (spaces the next one, see [`TAIL_MARK_SHARE`]).
    tail_ix_bytes: u64,
    /// The record the tail index answers to: the last one this writer wrote, or the one this reader used at open
    /// (0 = none).
    tail_seq: u64,
    /// Where the last record this writer wrote starts in the journal, and the head before it (a tail index names
    /// both; set by `commit`).
    last_start: u64,
    last_prev: String,
    /// NXDB-58.11c: session ends applied in memory and not yet written (oldest first, with their times); written
    /// with the next record, or by a fold, `close`, drop or [`Body::flush_ends`]. At most [`MAX_PENDING_ENDS`].
    pending_ends: Vec<(Op, u64)>,
    /// NXDB-58.11c: session ends are synced like every other record (runtime setting, never journaled; default off).
    durable_ends: bool,
    /// NXDB-58.33b: journal history bytes a writer keeps (0 = all; runtime setting, never journaled). A fold that
    /// leaves more than twice this cuts the history down to about this much ([`Body::trim_keep`]).
    history_keep: u64,
}

/// Open skill runs. Debug prints the count only, never the typed text a run holds (CWE-532).
#[derive(Default)]
struct Runs(BTreeMap<String, Run>);

impl std::fmt::Debug for Runs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Runs({})", self.0.len())
    }
}

/// Debug-printable holder (faculties can be large; Debug prints counts only).
struct FacultiesBox(Faculties);

impl std::fmt::Debug for FacultiesBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Which faculties are decoded (atlas, ledger, code, skills, competence, trails); never their content.
        write!(f, "Faculties(decoded {:?})", self.0.loaded())
    }
}

impl Body {
    /// Creates an empty body in folder `dir` (absent or empty) and opens it for writing.
    ///
    /// # Errors
    /// A link, a non-empty folder, or a write failure.
    ///
    /// # Security
    /// Never adopts files it did not write (CWE-59); the folder is created owner-only (0700 / owner ACL).
    pub fn create(dir: &Path) -> Result<Body, String> {
        match std::fs::symlink_metadata(dir) {
            Ok(md) if md.file_type().is_symlink() || !md.is_dir() => {
                return Err("the body path is a link or a file".into());
            }
            Ok(_) => {
                if std::fs::read_dir(dir)
                    .map_err(|_| "cannot list the body folder")?
                    .next()
                    .is_some()
                {
                    return Err("the body folder is not empty".into());
                }
            }
            Err(_) => new_owner_dir(dir)?,
        }
        #[cfg(windows)]
        crate::winacl::restrict_dir_to_owner(dir).map_err(|_| "cannot restrict the body folder".to_string())?;
        let _l = lock(dir)?;
        let c = Ckpt {
            seq: 0,
            head: genesis_head(),
            t: 0,
            journal_len: 0,
            base_seq: 0,
            base_head: genesis_head(),
            base_t: 0,
            root: String::new(),
        };
        new_journal(dir, 0)?;
        write_checkpoint(&dir.join(CHECKPOINT_FILE), &c, &Faculties::empty().segments(false)?)?;
        sync_dir(dir)?;
        drop(_l);
        Body::open_rw(dir)
    }

    /// NXDB-87: writes the body in `src` as it stood at `at` (Unix ms) into the new folder `new_dir` (absent or empty) and
    /// opens it for writing: the journal's base when `src` was trimmed, the records up to that moment byte for byte (so
    /// the hash chain is the same), and the kept files that those records name (undo bytes of code edits, saga files).
    /// `src` is only read. Values of the vault open in both bodies with the same key file.
    ///
    /// The fork is built in a new folder beside `new_dir` and gets its name last, so a fork that fails, or a crash, never
    /// leaves half a body under `new_dir`.
    ///
    /// # Errors
    /// `history_trimmed` for a moment before the journal's start; a folder that is not empty or lies inside `src`; a
    /// damaged body or kept file; a write failure.
    ///
    /// # Security
    /// Every kept file is checked against its record before it is copied (NIST SI-7). An approval of the person that was
    /// given and not yet used at that moment is asked for again in the fork: else one approval would let two bodies do
    /// the same irreversible step (OWASP LLM06, CWE-862).
    pub fn fork_at(src: &Path, new_dir: &Path, at: u64) -> Result<(Body, ForkReport), String> {
        let snap = Body::history_at(src, at)?;
        let (sc, mut base, _) = base_state(src)?;
        if sc.base_seq != snap.ckpt.base_seq || sc.base_head != snap.ckpt.base_head {
            return Err("the body changed meanwhile; try again".into());
        }
        // The target must be absent or an empty folder, and not inside the body itself.
        match std::fs::symlink_metadata(new_dir) {
            Ok(md) if md.file_type().is_symlink() || !md.is_dir() => {
                return Err("the body path is a link or a file".into());
            }
            Ok(_) => {
                let mut entries = std::fs::read_dir(new_dir).map_err(|_| "cannot list the body folder")?;
                if entries.next().is_some() {
                    return Err("the body folder is not empty".into());
                }
            }
            Err(_) => {}
        }
        let name = new_dir.file_name().ok_or("the new body needs a folder name")?;
        let parent = match new_dir.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let real = |p: &Path| std::fs::canonicalize(p).map_err(|_| "cannot create the body folder".to_string());
        if real(parent)?.starts_with(real(src)?) {
            return Err("the new body must not lie inside the old one".into());
        }
        let tmp = parent.join(format!(".{}.fork-{}", name.to_string_lossy(), std::process::id()));
        // SECURITY: a new owner-only folder; one that is already there is refused, never reused or removed (CWE-59).
        new_owner_dir(&tmp)?;
        let made = Body::fill_fork(&snap, &mut base, &tmp).and_then(|report| {
            if new_dir.is_dir() {
                // Only an empty folder can be removed this way.
                std::fs::remove_dir(new_dir).map_err(|_| "the body folder is not empty".to_string())?;
            }
            std::fs::rename(&tmp, new_dir).map_err(|_| "cannot name the new body folder".to_string())?;
            sync_dir(parent)?;
            Ok(report)
        });
        match made {
            Ok(report) => Ok((Body::open_rw(new_dir)?, report)),
            Err(e) => {
                // This call made the folder, so all of it is this call's.
                let _ = std::fs::remove_dir_all(&tmp);
                Err(e)
            }
        }
    }

    /// Writes everything of a fork into the empty folder `dir`: see [`Body::fork_at`].
    fn fill_fork(snap: &Body, base: &mut Faculties, dir: &Path) -> Result<ForkReport, String> {
        let mut report = ForkReport::default();
        let c = &snap.ckpt;
        if c.base_seq > 0 {
            let b = Ckpt {
                seq: c.base_seq,
                head: c.base_head.clone(),
                t: c.base_t,
                journal_len: 0,
                root: String::new(),
                ..c.clone()
            };
            write_checkpoint(&dir.join(base_name(c.base_seq)), &b, &base.segments(false)?)?;
        }
        // The records, byte for byte and in pieces (a journal can be large).
        let from = open_journal(&snap.dir, c)?;
        let mut to = new_journal(dir, c.base_seq)?;
        let (mut at, mut buf) = (0u64, vec![0u8; SCAN_READ]);
        while at < snap.journal_len {
            let n = usize::try_from(snap.journal_len - at).map_or(buf.len(), |n| n.min(buf.len()));
            crate::partition::read_exact_at(&from, &mut buf[..n], at).map_err(|_| "cannot read the body journal")?;
            to.write_all(&buf[..n]).map_err(|_| "cannot write the body journal")?;
            at += n as u64;
        }
        to.sync_data().map_err(|_| "cannot write the body journal")?;
        drop(to);
        // Undo bytes of the code edits up to that moment; `code_before` checks them against the journal.
        for id in snap.fac.0.code()?.edits.keys() {
            match snap.code_before(*id) {
                Ok(bytes) => {
                    write_undo(&undo_dir_in(dir)?, *id, &bytes)?;
                    report.undo_files_copied += 1;
                }
                // Dropped under the size budget earlier: the edit cannot be undone in the old body either.
                Err(e) if e == "undo_expired" => report.undo_files_missing += 1,
                Err(_) => return Err(format!("the undo bytes of code edit {id} do not match the journal")),
            }
        }
        let (copied, missing) = crate::body_saga::copy_files(snap, dir)?;
        report.saga_files_copied = copied;
        report.saga_files_missing = missing;
        // The checkpoint comes last: without it the folder is no body.
        let n = Ckpt {
            seq: snap.seq,
            head: snap.head.clone(),
            t: snap.last_t,
            journal_len: snap.journal_len,
            root: String::new(),
            ..c.clone()
        };
        write_checkpoint(&dir.join(CHECKPOINT_FILE), &n, &snap.fac.0.segments(false)?)?;
        sync_dir(dir)?;
        let mut b = Body::open_rw(dir)?;
        report.approvals_withdrawn =
            crate::body_saga_fs::withdraw_approvals(&mut b)? + crate::body_rehearsal::withdraw_approvals(&mut b)?;
        b.close()?;
        Ok(report)
    }

    /// Opens a body read-only (no lock; sees every record whole at the moment it is read).
    ///
    /// # Errors
    /// A missing or damaged checkpoint or journal.
    pub fn open(dir: &Path) -> Result<Body, String> {
        Body::open_inner(dir, None, true)
    }

    /// Opens a body for writing: takes the writer lock, cuts a torn last line, removes files a crashed `trim` or
    /// fold left behind, and folds when the tail is above the auto-fold count.
    ///
    /// # Errors
    /// Another writer for 5 s, or a missing / damaged checkpoint or journal.
    pub fn open_rw(dir: &Path) -> Result<Body, String> {
        check_plain(dir, true)?;
        let l = lock(dir)?;
        let mut b = Body::open_inner(dir, Some(l), false)?;
        b.cleanup()?;
        if b.fold_due() {
            b.fold()?;
        }
        Ok(b)
    }

    /// Lets go of the writer lock and keeps the state in memory, so that other programs can write this body until
    /// [`Body::wake`]. Until then every write answers `read_only`. For a server that waits for its next request
    /// (`nxdb mcp --allow-write`): the person approves an irreversible step with `nxdb body journal approve` while the
    /// agent that asked is still running.
    ///
    /// Security: session ends that were kept back are written first. A failed write (a full disk) poisons the body, as
    /// always: its memory may be ahead of the disk. The lock is given back then too, else every other program would be
    /// kept out until this one ends (CWE-667); [`Body::wake`] reads a poisoned body again from the disk, and without the
    /// lock nothing can be written before that.
    pub(crate) fn rest(&mut self) {
        if self.writer.is_none() {
            return;
        }
        if !self.poisoned {
            // The only errors are those of a write, which poisons the body.
            let _ = self.flush_ends();
        }
        // Closing the file releases the lock of the operating system.
        self.writer = None;
    }

    /// Takes the writer lock back after [`Body::rest`]. When another program wrote meanwhile, the body is read again.
    /// The settings stay, and so do the open runs of skills whose steps are still the same.
    ///
    /// # Errors
    /// [`BODY_BUSY`] when another writer keeps the lock for 5 s, and the errors of [`Body::open_rw`]. The body stays
    /// without the lock then, so it cannot write.
    ///
    /// Security: the lock is taken before the files are compared, so nothing can change in between (CWE-367). The
    /// checkpoint's root covers every byte of it. The journal must have the same length and end with the same record,
    /// whose hash covers every record before it: a folder that was put back from a copy may have a journal of the same
    /// length and other records (CWE-345). A poisoned body is always read again.
    pub(crate) fn wake(&mut self) -> Result<(), String> {
        if self.writer.is_some() {
            return Ok(());
        }
        check_plain(&self.dir, true)?;
        let l = lock(&self.dir)?;
        let (c, _, _) = read_checkpoint(&self.dir.join(CHECKPOINT_FILE))?;
        if c == self.ckpt && !self.poisoned {
            let (journal, len) = open_plain(&self.dir.join(c.journal_name()), true)?;
            if len == self.journal_len && self.ends_with_my_record(&journal) {
                self.writer = Some(Writer { _lock: l, journal });
                return Ok(());
            }
        }
        let mut b = Body::open_inner(&self.dir, Some(l), false)?;
        b.cleanup()?;
        b.auto_fold = self.auto_fold;
        b.undo_budget = self.undo_budget;
        b.half_life_ms = self.half_life_ms;
        b.tail_on = self.tail_on;
        b.durable_ends = self.durable_ends;
        b.history_keep = self.history_keep;
        if !self.runs.0.is_empty() {
            // SECURITY: a skill that the person removed or replaced meanwhile is not replayed any further (OWASP LLM06).
            let (old, new) = (self.fac.0.skills()?, b.fac.0.skills()?);
            let same = |n: &str| match (old.skills.get(n), new.skills.get(n)) {
                (Some(x), Some(y)) => {
                    (&x.start_state, &x.goal_state, &x.steps, &x.params)
                        == (&y.start_state, &y.goal_state, &y.steps, &y.params)
                }
                _ => false,
            };
            b.runs.0 = std::mem::take(&mut self.runs.0);
            b.runs.0.retain(|_, r| same(&r.name));
        }
        if b.fold_due() {
            b.fold()?;
        }
        *self = b;
        Ok(())
    }

    /// True when `journal`, a file of [`Body::journal_len`] bytes, ends with the last record this body knows: same number
    /// and same hash, as the line states them. (Every later open computes the hashes again, so a line that states a false
    /// one is found there.) At most [`MAX_RECORD_BYTES`] are read; a read error or a line that is no record counts as "no".
    fn ends_with_my_record(&self, journal: &File) -> bool {
        if self.seq == self.ckpt.seq {
            // No record after the checkpoint, and the caller has compared the checkpoints.
            return true;
        }
        let len = self.journal_len.min(MAX_RECORD_BYTES as u64) as usize;
        let mut end = vec![0u8; len];
        match read_up_to_at(journal, &mut end, self.journal_len - len as u64) {
            Ok(n) if n == len && end.pop() == Some(b'\n') => {}
            _ => return false,
        }
        let line = &end[end.iter().rposition(|&c| c == b'\n').map_or(0, |i| i + 1)..];
        let mut part = line.split(|&c| c == b' ');
        let (seq, third) = (part.next().unwrap_or_default(), part.nth(1).unwrap_or_default());
        // A v2 line holds the hash once in base64url, a v1 line the previous hash and then its own in hex (`parse_line`).
        let same = if third.len() == HASH_B64_LEN {
            hash_from_b64(third).is_some_and(|d| hex_is(&self.head, &d))
        } else {
            part.next() == Some(self.head.as_bytes())
        };
        same && seq == self.seq.to_string().as_bytes()
    }

    /// Opens a body: a writer with `lock`, else a reader, which uses a valid tail index when `use_tail`
    /// (NXDB-58.11d) and otherwise scans the whole tail.
    fn open_inner(dir: &Path, lock: Option<File>, use_tail: bool) -> Result<Body, String> {
        check_plain(dir, true)?;
        // A reader racing a writer's `trim` may find the journal its checkpoint names already replaced: read again.
        let mut tries = 0;
        let (c, mut fac, cbytes, jf) = loop {
            let (c, fac, cbytes) = read_checkpoint(&dir.join(CHECKPOINT_FILE))?;
            let jp = dir.join(c.journal_name());
            match open_plain(&jp, lock.is_some()) {
                Ok(f) => break (c, fac, cbytes, f),
                Err(e) if tries >= 2 || lock.is_some() => return Err(e),
                Err(_) => tries += 1,
            }
        };
        let (jf, flen) = jf;
        let jf = Arc::new(jf);
        // NXDB-58.5d: read before the tail is scanned (nothing decoded yet).
        let keyed_data = fac.checkpoint_keyed();
        if flen < c.journal_len {
            return Err("the body journal is shorter than its checkpoint says (damaged)".into());
        }
        // NXDB-58.11d: a reader with a tail index that extends this checkpoint starts at the index's record; the
        // records before it are read only when a faculty other than the trails' keyed reads needs them.
        let tail = if lock.is_none() && use_tail {
            read_tail(dir, &c, flen)?
        } else {
            None
        };
        let mut facs: Facs = 0;
        let (end, tail_seq) = match tail {
            Some((th, seg)) => {
                let skip = Arc::new(Skip {
                    journal: Arc::clone(&jf),
                    from: c.journal_len,
                    to: th.end,
                    seq: c.seq,
                    head: c.head.clone(),
                    t: c.t,
                    end_seq: th.seq,
                    end_head: hex(&th.head),
                    lines: OnceLock::new(),
                });
                let ti = Arc::new(TailIx::new(seg, hex(&th.kb_sha)));
                fac.attach_skip(th.facs, th.covered, &skip, ti)?;
                let mut prev_end = th.end;
                let mut seen = false;
                let r = scan(
                    &jf,
                    th.start,
                    Some(flen),
                    th.seq - 1,
                    &hex(&th.prev),
                    c.t,
                    |r, rec_end| {
                        if r.seq == th.seq {
                            // SECURITY: the indexed record must sit where the index says, with its hash and time, and
                            // chain from the head it names (NIST SI-7, CWE-345).
                            if rec_end != th.end || r.t != th.t || !hex_is(r.h(), &th.head) {
                                return Err("the body tail index does not sit on the journal".into());
                            }
                            seen = true;
                            return Ok(true);
                        }
                        fac.defer(r, rec_end - prev_end)?;
                        prev_end = rec_end;
                        Ok(true)
                    },
                );
                match r {
                    Ok(end) if seen => (end, th.seq),
                    // The index does not fit the journal, or the rest of the tail fails: open again the plain way
                    // (which reports real damage itself).
                    _ => return Body::open_inner(dir, None, false),
                }
            }
            None => {
                // NXDB-58.5b: tail records are chain-checked now and applied when their faculty is first used.
                let mut prev_end = c.journal_len;
                let end = scan(&jf, c.journal_len, Some(flen), c.seq, &c.head, c.t, |r, rec_end| {
                    facs |= 1 << fac.defer(r, rec_end - prev_end)?;
                    prev_end = rec_end;
                    Ok(true)
                })?;
                (end, 0)
            }
        };
        let writer = match lock {
            Some(l) => {
                let jf = Arc::try_unwrap(jf).map_err(|_| "cannot open the body journal".to_string())?;
                if end.end < flen {
                    // SECURITY: a torn append from a crashed writer is cut so the chain stays contiguous (CWE-662).
                    jf.set_len(end.end)
                        .map_err(|_| "cannot repair the body journal".to_string())?;
                    jf.sync_data()
                        .map_err(|_| "cannot repair the body journal".to_string())?;
                }
                Some(Writer { _lock: l, journal: jf })
            }
            None => None,
        };
        Ok(Body {
            dir: dir.to_path_buf(),
            fac: FacultiesBox(fac),
            checkpoint_bytes: cbytes,
            seq: end.seq,
            tail_mark_len: end.end,
            last_start: end.end,
            last_prev: String::new(),
            head: end.head,
            last_t: end.last_t,
            journal_len: end.end,
            ckpt: c,
            writer,
            poisoned: false,
            runs: Runs::default(),
            half_life_ms: body_competence::DEFAULT_HALF_LIFE_MS,
            auto_fold: DEFAULT_AUTO_FOLD,
            rng: SystemRandom::new(),
            undo_budget: MAX_UNDO_BYTES,
            tail_on: true,
            pending_ends: Vec::new(),
            durable_ends: false,
            history_keep: 0,
            tail_facs: facs,
            keyed_data,
            tail_ix_bytes: 0,
            tail_seq,
        })
    }

    /// Removes journals, bases and temp files the checkpoint does not name (left by a crash during `trim` or a
    /// fold). Only exact body file patterns are touched (CWE-22).
    fn cleanup(&self) -> Result<(), String> {
        let keep_j = self.ckpt.journal_name();
        let keep_b = (self.ckpt.base_seq > 0).then(|| base_name(self.ckpt.base_seq));
        let rd = std::fs::read_dir(&self.dir).map_err(|_| "cannot list the body folder".to_string())?;
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            let numbered = |pre: &str, suf: &str| {
                n.strip_prefix(pre)
                    .and_then(|r| r.strip_suffix(suf))
                    .is_some_and(|d| d.len() == 20 && d.bytes().all(|c| c.is_ascii_digit()))
            };
            let stale = (numbered("body-", ".journal") && n != keep_j)
                || (numbered("base-", ".nxdbp") && Some(&n) != keep_b.as_ref())
                || n.starts_with(".body.nxdbp.tmp-")
                || n.starts_with(".base-")
                || n == TAIL_TMP;
            if stale && e.file_type().is_ok_and(|t| t.is_file()) {
                std::fs::remove_file(e.path()).map_err(|_| "cannot remove a stale body file".to_string())?;
            }
        }
        // Undo bytes kept by an edit that never reached the journal (crash or refused record), and temp files.
        let ud = self.dir.join(UNDO_DIR);
        if std::fs::symlink_metadata(&ud).is_ok() {
            check_plain(&ud, true)?;
            let next = self.fac.0.code()?.next_id();
            for e in std::fs::read_dir(&ud)
                .map_err(|_| "cannot list the undo folder".to_string())?
                .flatten()
            {
                let n = e.file_name().to_string_lossy().into_owned();
                let orphan = undo_file_id(&n).is_some_and(|k| k >= next);
                let tmp = n.starts_with('.') && n.contains(".before.tmp-");
                if (orphan || tmp) && e.file_type().is_ok_and(|t| t.is_file()) {
                    std::fs::remove_file(e.path()).map_err(|_| "cannot remove a stale undo file".to_string())?;
                }
            }
        }
        Ok(())
    }

    /// Sets how many records after the last checkpoint make a writer fold on its own (0 = only `fold`; this also
    /// turns off the fold by tail bytes).
    pub fn set_auto_fold(&mut self, records: u64) {
        self.auto_fold = records;
    }

    /// The tail after the checkpoint is long enough to fold: `auto_fold` records, or in bytes the larger of a
    /// minimum and a share of the checkpoint, both set by [`fold_rule`] from the faculties the tail holds and whether
    /// the body holds keyed data (NXDB-58.5d; NXDB-58.5b: a tail of big records otherwise grew to many times the state
    /// before 20,000 records and every open replayed it).
    fn fold_due(&self) -> bool {
        let records = self.seq.saturating_sub(self.ckpt.seq);
        if self.auto_fold == 0 || records == 0 {
            return false;
        }
        let bytes = self.journal_len.saturating_sub(self.ckpt.journal_len);
        records >= self.auto_fold || bytes >= self.fold_limit()
    }

    /// NXDB-58.5e: the tail bytes at which this writer folds on its own now (the `auto_fold` record count aside): the
    /// larger of a minimum and a share of the checkpoint, at most a cap, all set by [`fold_rule`] from the faculties
    /// the tail holds, the keyed data the checkpoint holds, and the faculties this writer's tail index can cover.
    pub fn fold_limit(&self) -> u64 {
        let indexed = self.tail_on.then(|| self.fac.0.tracked());
        let (min, share, cap) = fold_rule(self.tail_facs, self.keyed_data, indexed);
        min.max(self.checkpoint_bytes / share).min(cap)
    }

    /// Sets how many bytes of code-edit undo data the body keeps (default 64 MiB; oldest dropped first). A
    /// runtime setting: never journaled.
    pub fn set_undo_budget(&mut self, bytes: u64) {
        self.undo_budget = bytes;
    }

    /// The tail is worth folding before the writer closes: [`CLOSE_FOLD_MIN_BYTES`] or a 64th of the checkpoint,
    /// whichever is larger (never when auto-fold is 0 or the writer is poisoned).
    fn close_fold_due(&self) -> bool {
        // A body read at a past moment (`history_at`) sits before its checkpoint: never a writer, never folded.
        if self.writer.is_none() || self.poisoned || self.auto_fold == 0 || self.seq <= self.ckpt.seq {
            return false;
        }
        let bytes = self.journal_len.saturating_sub(self.ckpt.journal_len);
        bytes >= CLOSE_FOLD_MIN_BYTES.max(self.checkpoint_bytes / CLOSE_FOLD_CHECKPOINT_SHARE)
    }

    /// Closes a body: a writer folds first when its tail is worth it (see [`CLOSE_FOLD_MIN_BYTES`]), then lets go
    /// of its lock. Dropping a writer does the same but cannot report a failed fold (the journal still holds every
    /// record, so nothing is lost either way).
    ///
    /// # Errors
    /// The fold failed (disk full, damaged faculty), or writing the waiting session ends failed; the body opens as
    /// before (a session end not written only leaves that session's window open).
    pub fn close(mut self) -> Result<(), String> {
        self.flush_ends()?;
        if self.close_fold_due() {
            self.fold()?;
        } else {
            self.mark_tail(true);
        }
        Ok(())
    }

    /// Sets the picture-match radius (bits, default 6). A runtime setting: never journaled, never read by a replay.
    pub fn set_radius(&mut self, radius: u32) {
        self.fac.0.set_radius(radius);
    }

    /// The screen atlas (read-only: plan, labels, affordances, counts), decoded on first use (NXDB-58.5b).
    ///
    /// # Errors
    /// A checkpoint chunk that does not match its hash, or a segment that does not decode (on every call).
    pub fn atlas(&self) -> Result<&Atlas, String> {
        self.fac.0.atlas()
    }

    /// The task ledger (read-only: get, list, next_ready, progress, checklist), decoded on first use.
    ///
    /// # Errors
    /// As [`Body::atlas`].
    pub fn ledger(&self) -> Result<&Ledger, String> {
        self.fac.0.ledger()
    }

    /// Time for the next record: now, but never before the last record.
    fn next_t(&self) -> u64 {
        now_ms().max(self.last_t)
    }

    /// Commits one operation at time `t`: applied in memory (every faculty rule checked), then written as one
    /// chained line and synced. Nothing is written when the rules refuse it.
    ///
    /// # Security
    /// A write or sync failure poisons the body: memory may hold a change the disk lacks, so every later write is
    /// refused until it is opened again (fail closed).
    fn commit(&mut self, op: &Op, t: u64) -> Result<(), String> {
        self.write_records(Some((op, t)))
    }

    /// Writes the waiting session ends (NXDB-58.11c, oldest first) and then `new` (applied first under the faculty
    /// rules, nothing written when they refuse it) as chained lines in one write, then syncs.
    ///
    /// # Security
    /// Every line is chained and hashed as before; the ends keep the times they were made at, and are written
    /// before any later record, so the journal order is the order the state changed in. A write or sync failure
    /// poisons the body (memory may hold changes the disk lacks; fail closed).
    fn write_records(&mut self, new: Option<(&Op, u64)>) -> Result<(), String> {
        if self.writer.is_none() {
            return Err("read_only".into());
        }
        if self.poisoned {
            return Err("body_poisoned: open it again".into());
        }
        if new.is_none() && self.pending_ends.is_empty() {
            return Ok(());
        }
        let enc = |op: &Op| serde_json::to_string(op).map_err(|_| "cannot encode a body record".to_string());
        let mut ops = Vec::with_capacity(self.pending_ends.len() + 1);
        for (op, t) in &self.pending_ends {
            ops.push((enc(op)?, *t));
        }
        if let Some((op, t)) = new {
            ops.push((enc(op)?, t));
        }
        let (mut seq, mut head, mut len) = (self.seq, self.head.clone(), self.journal_len);
        let (mut last_start, mut last_prev) = (self.last_start, self.last_prev.clone());
        let mut buf = String::new();
        for (opj, t) in &ops {
            seq += 1;
            // NXDB-58.0b: line v2, the hash once in base64url (the previous one is the chain: not written again).
            let d = record_digest(seq, *t, &head, opj);
            let line = format!("{seq} {t} {} {opj}\n", hash_b64(&d));
            let h = hex(&d);
            if line.len() > MAX_RECORD_BYTES {
                return Err("record_too_large".into());
            }
            last_start = len;
            last_prev = std::mem::replace(&mut head, h);
            len += line.len() as u64;
            buf.push_str(&line);
        }
        if len > MAX_JOURNAL_BYTES {
            return Err("journal_full: run `nxdb body trim`".into());
        }
        if let Some((op, t)) = new {
            self.fac.0.apply(op, t)?;
        }
        let w = self.writer.as_mut().ok_or("read_only")?;
        let wrote = w
            .journal
            .seek(SeekFrom::Start(self.journal_len))
            .and_then(|_| w.journal.write_all(buf.as_bytes()))
            .and_then(|()| w.journal.sync_data());
        if wrote.is_err() {
            self.poisoned = true;
            return Err("cannot write the body journal".into());
        }
        self.seq = seq;
        self.head = head;
        self.last_prev = last_prev;
        self.last_start = last_start;
        self.journal_len = len;
        if !self.pending_ends.is_empty() {
            self.tail_facs |= 1 << TRAILS_FAC;
            self.pending_ends.clear();
        }
        if let Some((op, t)) = new {
            self.last_t = t;
            self.tail_facs |= 1 << faculty_of(op);
            if self.fold_due() {
                self.fold()?;
            } else {
                self.mark_tail(false);
            }
        }
        Ok(())
    }

    /// NXDB-58.11d: writes the tail index when [`TAIL_MARK_BYTES`] (or a 48th of the last index; NXDB-58.0b) were written to
    /// the journal since the last one, or at close (`closing`) when anything was. Only a writer of a body with keyed
    /// data (in the checkpoint or the tail), with records after the checkpoint, and whose tail is within
    /// [`MAX_DEFERRED_BYTES`]; the index covers the keyed faculties with tail records that are decoded and tracked
    /// every change since the checkpoint (NXDB-58.5e; was: the trails only, and only then). Best effort: a failure
    /// leaves the old index (still valid for its record) or none, and is retried after the next interval.
    ///
    /// # Security
    /// Called only after the record it names is written and synced (`commit`), so an index never covers a record a
    /// crash could lose; never for a poisoned writer (memory may then be ahead of the journal; fail closed).
    fn mark_tail(&mut self, closing: bool) {
        if !self.tail_on
            || self.writer.is_none()
            || self.poisoned
            || !self.pending_ends.is_empty()
            || self.seq <= self.ckpt.seq
            || (self.keyed_data | self.tail_facs) & KEYED_FACULTIES == 0
            || self.journal_len <= self.tail_mark_len
            || self.last_start < self.ckpt.journal_len
            || self.last_prev.is_empty()
            || self.journal_len - self.ckpt.journal_len > MAX_DEFERRED_BYTES
        {
            return;
        }
        let since = self.journal_len - self.tail_mark_len;
        if !closing && since < TAIL_MARK_BYTES.max(self.tail_ix_bytes / TAIL_MARK_SHARE) {
            return;
        }
        self.tail_mark_len = self.journal_len;
        // NXDB-58.5e: every keyed faculty with tail records that the writer tracks; none (a tail of other records)
        // still lets a reader of a keyed faculty skip the tail.
        let Ok((covered, kb)) = self.fac.0.tail_index(self.tail_facs & KEYED_FACULTIES) else {
            return;
        };
        let (Some(root), Some(prev), Some(head)) = (
            crate::partition::unhex32(&self.ckpt.root),
            crate::partition::unhex32(&self.last_prev),
            crate::partition::unhex32(&self.head),
        ) else {
            return;
        };
        let Some(kb_sha) = body_kb::index_digest(&kb).and_then(|h| crate::partition::unhex32(&h)) else {
            return;
        };
        if kb.len() as u64 > MAX_TAIL_INDEX_BYTES {
            return;
        }
        let th = TailHead {
            root,
            ckpt_seq: self.ckpt.seq,
            ckpt_len: self.ckpt.journal_len,
            seq: self.seq,
            start: self.last_start,
            end: self.journal_len,
            t: self.last_t,
            prev,
            head,
            facs: self.tail_facs,
            covered,
            kb_len: kb.len() as u64,
            kb_sha,
        };
        let mut bytes = Vec::with_capacity(TAIL_HEAD + kb.len());
        bytes.extend_from_slice(&th.encode());
        bytes.extend_from_slice(&kb);
        if write_tail(&self.dir, &bytes).is_ok() {
            self.tail_ix_bytes = kb.len() as u64;
            self.tail_seq = self.seq;
        }
    }

    /// NXDB-58.11d: turns the tail index on (default) or off for this writer. Off removes the index file, so readers
    /// scan the whole tail (as before NXDB-58.11d). A runtime setting: never journaled.
    pub fn set_tail_index(&mut self, on: bool) {
        self.tail_on = on;
        if !on && self.writer.is_some() {
            remove_tail(&self.dir);
            self.tail_seq = 0;
        }
    }

    /// NXDB-58.11c: when on, `trail_end` writes and syncs its record at once like every other write (about 100 us
    /// per end); default off: an end is applied at once and written with the next record, a fold, `close`, drop
    /// or [`Body::flush_ends`]. A runtime setting: never journaled.
    pub fn set_durable_ends(&mut self, on: bool) {
        self.durable_ends = on;
    }

    /// NXDB-58.11c: writes (and syncs) the session ends not written yet, if any.
    ///
    /// # Errors
    /// `read_only`, `body_poisoned`; a failed write poisons the body (memory is ahead of the disk), as for any
    /// write.
    pub fn flush_ends(&mut self) -> Result<(), String> {
        self.write_records(None)
    }

    // ----------------------------------------------------------------------------------------------- atlas

    /// Records that the agent sees the screen described by `tree` in `app` (EMB-1 `observe_tree`).
    ///
    /// # Errors
    /// `bad_app`, tree bounds (depth, nodes, name length), `read_only`, write failures.
    pub fn observe_tree(&mut self, app: &str, tree: &UiNode) -> Result<StateInfo, String> {
        let (id, nodes) = Atlas::tree_id(app, tree)?;
        // NXDB-58.W7: structure-only accessibility counts ride with the sighting (the tree was size-checked above);
        // a sighting that reports no reachability keeps what an earlier one measured.
        let counts = body_atlas::a11y_of(tree).keep_reach(self.fac.0.atlas()?.a11y_stored(&id));
        self.observe(id, app, "tree", None, nodes as u64, Some(counts.stored()))
    }

    /// Records that the agent sees a grayscale frame in `app`; near-identical frames map to one state
    /// (EMB-1 `observe_pixels`). The frame is reduced to a 64-bit hash and not kept.
    pub fn observe_pixels(&mut self, app: &str, gray: &[u8], width: usize, height: usize) -> Result<StateInfo, String> {
        let h = body_atlas::dhash(gray, width, height)?;
        let id = self.fac.0.atlas()?.pixel_id(app, h)?;
        self.observe(id, app, "pixels", Some(h), 0, None)
    }

    fn observe(
        &mut self,
        id: String,
        app: &str,
        source: &str,
        dhash: Option<u64>,
        nodes: u64,
        a11y: Option<[u32; 4]>,
    ) -> Result<StateInfo, String> {
        let new = self.fac.0.atlas()?.app_of(&id).is_none();
        // NXDB-58.W7: counts go into the journal only when they say something new, so a repeated sighting writes
        // the same bytes as before this format (journal size and fold timing unchanged for known screens).
        let a11y = a11y.filter(|c| self.fac.0.atlas().is_ok_and(|a| a.a11y_stored(&id) != Some(*c)));
        let op = Op::AtlasState {
            id: id.clone(),
            app: app.to_string(),
            source: source.to_string(),
            dhash,
            nodes,
            a11y,
        };
        self.commit(&op, self.next_t())?;
        self.fac.0.atlas()?.info(&id, new).ok_or_else(|| "unknown_state".into())
    }

    /// Records the outcome of doing `action` in state `from` (EMB-1 `record`).
    ///
    /// # Errors
    /// `bad_action`, `unknown_state`, `cross_app`.
    pub fn record(&mut self, from: &str, action: &Action, to: &str, ok: bool) -> Result<(), String> {
        let key = action.key()?;
        self.fac.0.atlas()?.check_edge(from, &key, to)?;
        let op = Op::AtlasEdge {
            from: from.to_string(),
            action: key,
            to: to.to_string(),
            ok,
        };
        self.commit(&op, self.next_t())
    }

    /// Names a state (labels are unique per app).
    ///
    /// # Errors
    /// `bad_label`, `unknown_state`, `label_taken`.
    pub fn label(&mut self, id: &str, label: &str) -> Result<(), String> {
        self.fac.0.atlas()?.check_label(id, label)?;
        let op = Op::AtlasLabel {
            id: id.to_string(),
            label: label.to_string(),
        };
        self.commit(&op, self.next_t())
    }

    /// Merges a verified peer pack's atlas segment (NXDB-58.14, nexus-embodb `Atlas::import_peer`). The whole
    /// segment is checked first; then it is written as `atlas_peer` records of at most ~28 KiB each (states first,
    /// then edges), each counted right before it is written.
    ///
    /// Trust rules: a peer's counts are capped at [`body_atlas::PEER_COUNT_CAP`], an edge this body already knows
    /// keeps its local counts, a label is added only where the state has none and the name is free in its app,
    /// peer-only states have `seen = 0` and are never re-exported. Edges whose action names an irreversible step
    /// (send, pay, delete, ...) are left out and counted in `edges_refused`.
    ///
    /// The caller must have verified the pack's signature, publisher and segment digest (`body_pack`).
    ///
    /// # Errors
    /// `bad_pack`, `too_large`, write errors.
    pub fn atlas_import_peer(&mut self, seg: &PeerSegment, apps: &[String]) -> Result<PeerImport, String> {
        self.fac.0.atlas()?.check_peer(seg, apps)?;
        // A record line also holds the sequence number, time, hash and tag: keep the payload well under the cap.
        const CHUNK: usize = MAX_RECORD_BYTES - 4096;
        let mut out = PeerImport::default();
        let mut chunks: Vec<(Vec<PeerState>, Vec<PeerEdge>)> = Vec::new();
        let (mut cur, mut size) = (Vec::new(), 0usize);
        for st in &seg.states {
            let n = serde_json::to_string(st).map_err(|_| "bad_pack".to_string())?.len() + 1;
            if size + n > CHUNK && !cur.is_empty() {
                chunks.push((std::mem::take(&mut cur), Vec::new()));
                size = 0;
            }
            cur.push(st.clone());
            size += n;
        }
        if !cur.is_empty() {
            chunks.push((cur, Vec::new()));
        }
        let (mut cur, mut size) = (Vec::new(), 0usize);
        for e in &seg.edges {
            // SECURITY: ENW-12 for the screen map: a peer's edge whose action names a step that sends, pays, publishes,
            // deletes or touches credentials is left out, the rule its skills already follow (OWASP LLM06). The map
            // itself stays useful, so only the edge is left out, not the pack. English labels only: icon-only buttons,
            // other languages and key shortcuts such as ctrl+enter pass, so executors still judge every step.
            if body_atlas::action_irreversible(&e.action) {
                out.edges_refused += 1;
                continue;
            }
            let n = serde_json::to_string(e).map_err(|_| "bad_pack".to_string())?.len() + 1;
            if size + n > CHUNK && !cur.is_empty() {
                chunks.push((Vec::new(), std::mem::take(&mut cur)));
                size = 0;
            }
            cur.push(e.clone());
            size += n;
        }
        if !cur.is_empty() {
            chunks.push((Vec::new(), cur));
        }
        for (states, edges) in chunks {
            out.add(self.fac.0.atlas()?.peer_counts(&states, &edges));
            self.commit(&Op::AtlasPeer { states, edges }, self.next_t())?;
        }
        Ok(out)
    }

    /// The atlas segment of a pack for `apps` (NXDB-58.14): see [`Atlas::export_peer`].
    ///
    /// # Errors
    /// `bad_app`, `too_large`, load errors.
    ///
    /// # Security
    /// With `include_labels`, only labels given on this machine are shared (NXDB-99, CWE-359). A body that an nxdb
    /// without the marks wrote is asked through its journal first; a label from before the journal's start is of
    /// unknown origin and stays here.
    pub fn atlas_export_peer(&self, apps: &[String], include_labels: bool) -> Result<PeerSegment, String> {
        let own = if include_labels { self.unmarked_own()? } else { None };
        self.atlas()?.export_peer_with(apps, include_labels, own.as_ref())
    }

    /// How many labels [`Body::atlas_export_peer`] leaves out for `apps` although labels are shared, because they came
    /// from other machines or it is not known who gave them.
    ///
    /// # Errors
    /// Load errors.
    pub fn labels_left_out(&self, apps: &[String]) -> Result<usize, String> {
        let own = self.unmarked_own()?;
        Ok(self.atlas()?.labels_not_own(apps, own.as_ref()))
    }

    /// The screens with an own label, from the journal, when the checkpoint of an older nxdb does not mark them.
    fn unmarked_own(&self) -> Result<Option<std::collections::BTreeSet<String>>, String> {
        if self.fac.0.labels_marked {
            return Ok(None);
        }
        own_labels(&self.dir, self.seq).map(Some)
    }

    /// NXDB-99: gives the labels of a body that an older nxdb wrote their marks, before this writer writes a checkpoint.
    /// Once per body: the checkpoint then names the need `peer_labels`. The journal still says who gave which label; one
    /// from before the journal's start counts as another machine's ([`Atlas::mark_labels`]).
    ///
    /// # Errors
    /// A damaged base or journal: nothing is written then.
    fn settle_label_marks(&mut self) -> Result<(), String> {
        if self.fac.0.labels_marked {
            return Ok(());
        }
        let own = own_labels(&self.dir, self.seq)?;
        self.fac.0.atlas_mut()?.mark_labels(&own);
        self.fac.0.clean[0] = None;
        self.fac.0.labels_marked = true;
        Ok(())
    }

    // ---------------------------------------------------------------------------------------------- ledger

    /// Adds a task (EMB-2 `add`); returns its id.
    ///
    /// # Errors
    /// `bad_text`, `bad_attempts`, `unknown_task`, `parent_not_open`, `too_many_tasks`.
    pub fn task_add(
        &mut self,
        parent: Option<u64>,
        title: &str,
        check: Option<&str>,
        max_attempts: u32,
    ) -> Result<u64, String> {
        self.task_add_typed(parent, title, check, max_attempts, None)
    }

    /// As [`Body::task_add`], with a done type (NXDB-58.32): the task is then finished as done only by
    /// [`Body::task_finish_checked`] with a proof that meets every rule of that type; a plain finish with `ok` is
    /// refused (`proof_required`), here and on every replay. The type must have rules ([`Body::done_register`]).
    ///
    /// # Errors
    /// As [`Body::task_add`]; `bad_task_type`, `unknown_task_type`.
    pub fn task_add_typed(
        &mut self,
        parent: Option<u64>,
        title: &str,
        check: Option<&str>,
        max_attempts: u32,
        done_type: Option<&str>,
    ) -> Result<u64, String> {
        self.fac.0.ledger()?.check_add(parent, title, check, max_attempts)?;
        if let Some(d) = done_type {
            // SECURITY: a task can only be tied to rules the operator registered (CWE-20).
            body_done::check_type(d)?;
            if self.fac.0.done_spec(d)?.is_none() {
                return Err("unknown_task_type".into());
            }
        }
        let id = self.fac.0.ledger()?.next_id();
        let op = Op::TaskAdd {
            id,
            parent,
            title: title.to_string(),
            check: check.map(str::to_string),
            max_attempts,
            done_type: done_type.map(str::to_string),
        };
        self.commit(&op, self.next_t())?;
        Ok(id)
    }

    /// `task` needs `needs` done first (EMB-2 `add_dep`; cycles refused).
    ///
    /// # Errors
    /// `unknown_task`, `self_dependency`, `ancestor_dependency`, `cycle`.
    pub fn task_dep(&mut self, task: u64, needs: u64) -> Result<(), String> {
        self.fac.0.ledger()?.check_dep(task, needs)?;
        self.commit(&Op::TaskDep { task, needs }, self.next_t())
    }

    /// Starts a ready leaf and returns its lease (`lease_ms` 1 s..=24 h). Only the token's hash is stored.
    ///
    /// # Errors
    /// `not_ready`, `bad_lease`, `unknown_task`.
    pub fn task_start(&mut self, id: u64, lease_ms: u64) -> Result<Lease, String> {
        self.fac.0.ledger()?.check_start(id, lease_ms)?;
        let mut raw = [0u8; 16];
        // SECURITY: 128-bit token from the OS CSPRNG (NIST SP 800-90A via the OS; CWE-330).
        self.rng.fill(&mut raw).map_err(|_| "no randomness".to_string())?;
        let token = hex(&raw);
        let t = self.next_t();
        let until = t.saturating_add(lease_ms);
        let op = Op::TaskStart {
            id,
            lease: lease_id(&token)?,
            until,
        };
        self.commit(&op, t)?;
        Ok(Lease {
            task: id,
            token,
            until_ms: until,
        })
    }

    /// Finishes a running task with its lease token (`ok=false` retries until `max_attempts`, then fails).
    ///
    /// # Errors
    /// `not_running`, `bad_lease` (wrong token: CWE-639), `bad_text`, `unknown_task`; `proof_required` for `ok` on a
    /// task with a done type (use [`Body::task_finish_checked`]).
    pub fn task_finish(&mut self, id: u64, token: &str, ok: bool, result: &str) -> Result<Task, String> {
        let lease = lease_id(token)?;
        self.fac.0.ledger()?.check_finish(id, &lease, result)?;
        // SECURITY: a typed task is done only with a passing proof (NXDB-58.32), whoever calls.
        self.fac.0.ledger()?.check_plain_finish(id, ok)?;
        let op = Op::TaskFinish {
            id,
            lease,
            ok,
            result: result.to_string(),
        };
        self.commit(&op, self.next_t())?;
        self.fac.0.ledger()?.get(id)
    }

    /// Finishes running task `id` as done only when `proof` meets every rule of its done type (EMB-32
    /// `finish_checked`); nothing is written otherwise and the task keeps running. A task added with a done type is
    /// checked against that type (`task_type` may be omitted or must equal it); for a task without one,
    /// `task_type` names the rules (as in embodb). The record keeps the met rules and the proof fields they read
    /// (not the rest of the proof); the result is `verified <labels>` as in embodb.
    ///
    /// # Errors
    /// `criteria_unmet`, `unknown_task_type`, `bad_task_type`, `task_type_mismatch`, `unknown_task`, `not_running`,
    /// `bad_lease`, `bad_proof`, `record_too_large`, `read_only`, journal errors.
    ///
    /// # Security
    /// The proof is data: only fixed keys are read (body_done.rs); the lease check is the plain finish's (CWE-639).
    pub fn task_finish_checked(
        &mut self,
        id: u64,
        token: &str,
        task_type: Option<&str>,
        proof: &serde_json::Value,
    ) -> Result<DoneCheckReport, String> {
        let lease = lease_id(token)?;
        let own = self.fac.0.ledger()?.get(id)?.done_type;
        let ty = match (own, task_type) {
            (Some(o), Some(t)) if o != t => return Err("task_type_mismatch".into()),
            (Some(o), _) => o,
            (None, Some(t)) => t.to_string(),
            (None, None) => return Err("bad_task_type".into()),
        };
        // As embodb: the proof is checked first; an unmet rule leaves the task running.
        body_done::check_type(&ty)?;
        let spec = self.fac.0.done_spec(&ty)?.ok_or("unknown_task_type")?;
        // SECURITY: NXDB-58.W5 - witness verdicts come from this body's own checked records, never from the caller.
        let supplied = if spec.needs_witness() {
            crate::body_witness::supply(self.fac.0.records()?, id, &spec, proof)?
        } else {
            None
        };
        let proof = supplied.as_ref().unwrap_or(proof);
        let rep = body_done::evaluate_spec(&spec, proof);
        if !rep.passed {
            return Err("criteria_unmet".into());
        }
        let evidence = body_done::evidence(&spec, proof)?;
        let result = format!("verified {}", rep.satisfied.join(", "));
        self.fac.0.ledger()?.check_finish(id, &lease, &result)?;
        let op = Op::TaskFinishChecked {
            id,
            lease,
            task_type: ty,
            satisfied: rep.satisfied.clone(),
            evidence,
            result,
        };
        self.commit(&op, self.next_t())?;
        Ok(rep)
    }

    // ------------------------------------------------------------------------------------------------- done

    /// The done criteria (read-only), decoded on first use (NXDB-58.32).
    ///
    /// # Errors
    /// As [`Body::atlas`].
    pub fn done(&self) -> Result<&Done, String> {
        self.fac.0.done()
    }

    /// Sets (or replaces) the rules of a task type (EMB-32 `register`). An operator action: the MCP server offers
    /// no tool for it, so a model cannot define what "done" means for its own tasks.
    ///
    /// # Errors
    /// `bad_task_type`, `bad_criteria`, `too_many_criteria` (1,000 types), `record_too_large`, `read_only`, journal
    /// errors.
    pub fn done_register(&mut self, spec: &DoneSpec) -> Result<(), String> {
        self.fac.0.done()?.check_register(spec)?;
        self.commit(&Op::DoneRegister { spec: spec.clone() }, self.next_t())
    }

    /// Checks `proof` against the rules of `task_type` without finishing anything (EMB-32 `evaluate`, MCP
    /// `done_check`).
    ///
    /// # Errors
    /// `bad_task_type`, `unknown_task_type`, damage.
    pub fn done_check(&self, task_type: &str, proof: &serde_json::Value) -> Result<DoneCheckReport, String> {
        body_done::check_type(task_type)?;
        let spec = self.fac.0.done_spec(task_type)?.ok_or("unknown_task_type")?;
        Ok(body_done::evaluate_spec(&spec, proof))
    }

    /// The rules of `task_type` (NXDB-58.32), reading only that type's block before the faculty is decoded.
    ///
    /// # Errors
    /// `bad_task_type`, damage.
    pub fn done_rules(&self, task_type: &str) -> Result<Option<DoneSpec>, String> {
        body_done::check_type(task_type)?;
        self.fac.0.done_spec(task_type)
    }

    // ---------------------------------------------------------------------------------------------- explain

    /// The journal records about task `id`, oldest first: its add, its dependencies (either side), every start,
    /// finish, checked finish and recovery, up to this body's last record (a [`Body::history_at`] body stops at its
    /// moment). At most `limit`; the flag says whether more were left out (NXDB-58.34).
    ///
    /// # Errors
    /// `unknown_task`, journal damage.
    ///
    /// # Security
    /// Every line the answer depends on is chain- and SHA-256-checked as at open (NIST SI-7); lines before the task
    /// was added are only checked, never parsed; lease ids are left out of the answer. NXDB-58.34b: in a journal of
    /// 256 KiB or more the pass starts at the last record older than the task (see [`Body::anchor_before`]) and is
    /// accepted only if it chains to this body's own head and saw the task's add record; damage before that record
    /// is left to `verify` and `history`, which read the whole journal.
    pub fn task_events(&self, id: u64, limit: usize) -> Result<(Vec<body_explain::TaskEvent>, bool), String> {
        let created = self.fac.0.ledger()?.created_ms(id).ok_or("unknown_task")?;
        let jf = open_journal(&self.dir, &self.ckpt)?;
        let c = &self.ckpt;
        // NXDB-58.34b: in a long journal start next to the task's creation instead of at the journal's base. The
        // anchored pass is used only when every check below holds; otherwise the full pass answers (and reports
        // any damage), so the two always give the same events or the same refusal.
        if let Some(a) = self.anchor_before(&jf, created) {
            if let Ok((out, more, saw_add, end)) = self.events_pass(&jf, &a, id, created, limit) {
                if saw_add && end.seq == self.seq && end.head == self.head {
                    return Ok((out, more));
                }
            }
        }
        let base = Anchor {
            end: 0,
            seq: c.base_seq,
            head: c.base_head.clone(),
            t: c.base_t,
        };
        let (out, more, _, _) = self.events_pass(&jf, &base, id, created, limit)?;
        Ok((out, more))
    }

    /// NXDB-58.34b: the last record of the journal that is older than `created` (found by bisecting byte offsets
    /// on line starts), as the place a checked pass can start from; `None` for a short journal, or when nothing
    /// qualifies (then the pass starts at the base).
    ///
    /// # Security
    /// The anchor is only a hint, read without any check. A pass started from it chain-checks every later record
    /// (the anchor's own hash seeds the next record's, so a wrong anchor fails that record) and the caller uses
    /// the answer only if the pass saw the task's add record and ended on this body's own head: the head is the
    /// checkpoint-attested one, so records after the anchor cannot be lost, added or changed. Anything else falls
    /// back to the full pass. The anchor is before the add record unless a damaged time misled the search, in which
    /// case the add record is not seen and the full pass runs (CWE-345, NIST SI-7).
    fn anchor_before(&self, jf: &File, created: u64) -> Option<Anchor> {
        const MIN_JOURNAL: u64 = 256 << 10;
        const PROBE: usize = 4096;
        let flen = jf.metadata().ok()?.len();
        if flen < MIN_JOURNAL {
            return None;
        }
        // The line starting at or after byte `x`: (start, seq, t, hash hex, end), or None past the last line.
        let line_at = |x: u64| -> Option<(u64, u64, u64, String, u64)> {
            let mut buf = vec![0u8; PROBE + MAX_RECORD_BYTES.min(8192)];
            let got = read_up_to_at(jf, &mut buf, x).ok()?;
            buf.truncate(got);
            let mut start = 0usize;
            if x > 0 {
                start = find_newline(&buf)? + 1;
            }
            let i = find_newline(&buf[start..])?;
            let s = std::str::from_utf8(&buf[start..start + i]).ok()?;
            let mut it = s.splitn(4, ' ');
            let (sq, ts, third, rest) = (it.next()?, it.next()?, it.next()?, it.next()?);
            let (sq, t) = (parse_dec(sq)?, parse_dec(ts)?);
            let h = if third.len() == HASH_B64_LEN {
                String::from_utf8(hex_array(&hash_from_b64(third.as_bytes())?).to_vec()).ok()?
            } else {
                let h = rest.split_once(' ')?.0;
                if !is_hex64(h) {
                    return None;
                }
                h.to_string()
            };
            Some((x + start as u64, sq, t, h, x + (start + i + 1) as u64))
        };
        let (mut lo, mut hi) = (0u64, flen);
        let mut best: Option<(u64, u64, u64, String, u64)> = None;
        while hi - lo > PROBE as u64 {
            let mid = lo + (hi - lo) / 2;
            match line_at(mid) {
                Some(l) if l.2 < created => {
                    lo = l.4.max(mid);
                    best = Some(l);
                }
                _ => hi = mid,
            }
        }
        let (_, seq, t, head, end) = best?;
        // Never start past this body's last record (a history body stops at its moment).
        (seq < self.seq).then_some(Anchor { end, seq, head, t })
    }

    /// One pass over the journal from `a` (the record before `a.end` has already been read, `a.head` is its hash)
    /// to this body's last record: the events about task `id`. Also returns whether the task's add record was seen
    /// and where the pass ended.
    fn events_pass(
        &self,
        jf: &File,
        a: &Anchor,
        id: u64,
        created: u64,
        limit: usize,
    ) -> Result<(Vec<body_explain::TaskEvent>, bool, bool, ScanEnd), String> {
        let (mut out, mut more, mut saw_add) = (Vec::new(), false, false);
        let last = self.seq;
        let end = scan(jf, a.end, None, a.seq, &a.head, a.t, |r, _| {
            if r.seq > last {
                return Ok(false);
            }
            // Records are in time order and the add record carries the task's creation time.
            if r.t < created || !(r.op.starts_with(r#"{"k":"task_"#) || !r.op.starts_with(r#"{"k":""#)) {
                return Ok(true);
            }
            let op = parse_op(r.op, r.seq)?;
            let about = match &op {
                Op::TaskAdd { id: i, .. } => {
                    saw_add |= *i == id;
                    *i == id
                }
                Op::TaskStart { id: i, .. } | Op::TaskFinish { id: i, .. } | Op::TaskFinishChecked { id: i, .. } => {
                    *i == id
                }
                Op::TaskDep { task, needs } => *task == id || *needs == id,
                Op::TaskRecover { ids, .. } => ids.contains(&id),
                _ => false,
            };
            if about {
                if out.len() >= limit {
                    more = true;
                    return Ok(false);
                }
                let v = serde_json::to_value(&op).map_err(|_| "cannot encode a journal record".to_string())?;
                out.push(body_explain::TaskEvent {
                    seq: r.seq,
                    t: r.t,
                    op: body_explain::event_value(v),
                });
            }
            Ok(true)
        })?;
        Ok((out, more, saw_add, end))
    }

    /// "Why did you do that?" for task `id` in one call (EMB-34 `explain_task`): the task, its parent's title, its
    /// children, the `app:<app>` competence advice and the app's skills when `app` is given, and NXDB's additions:
    /// the task's journal events and its done criteria with the proof that closed it.
    ///
    /// # Errors
    /// `unknown_task`, `bad_app`, damage.
    pub fn explain_task(&self, id: u64, app: Option<&str>) -> Result<body_explain::ExplainReport, String> {
        self.explain_inner(id, app, None)
    }

    /// As [`Body::explain_task`], as of moment `at` (Unix ms): call it on [`Body::history_at`]`(dir, at)` so the
    /// task, its events and its rules are those of that moment; competence is assessed as of `at`.
    ///
    /// # Errors
    /// As [`Body::explain_task`].
    pub fn explain_task_at(&self, id: u64, app: Option<&str>, at: u64) -> Result<body_explain::ExplainReport, String> {
        self.explain_inner(id, app, Some(at))
    }

    fn explain_inner(
        &self,
        id: u64,
        app: Option<&str>,
        at: Option<u64>,
    ) -> Result<body_explain::ExplainReport, String> {
        if let Some(a) = app {
            // SECURITY: the app is allow-listed before it forms a competence domain or filters skills (CWE-20).
            body_atlas::check_app(a)?;
        }
        let l = self.fac.0.ledger()?;
        let task = l.get(id)?;
        let parent_title = task.parent.and_then(|p| l.get(p).ok()).map(|p| p.title);
        let children = l.children_summary(id);
        let competence_advice = match app {
            Some(a) => {
                let d = body_explain::app_domain(a);
                Some(match at {
                    None => self.competence_assess(&d)?,
                    Some(t) => self.competence_assess_at(&d, i64::try_from(t).unwrap_or(i64::MAX))?,
                })
            }
            None => None,
        };
        let matching_skills = self.fac.0.skills()?.list(app);
        let (events, events_truncated) = self.task_events(id, body_explain::MAX_EVENTS)?;
        let closed = events.iter().rev().find(|e| e.op["k"] == "task_finish_checked");
        let done = match (task.done_type.clone(), closed) {
            (None, None) => None,
            (ty, c) => {
                let task_type = ty
                    .or_else(|| c.and_then(|e| e.op["task_type"].as_str().map(str::to_string)))
                    .unwrap_or_default();
                Some(body_explain::DoneTrace {
                    rules: self.fac.0.done_spec(&task_type)?,
                    satisfied: c.and_then(|e| serde_json::from_value(e.op["satisfied"].clone()).ok()),
                    evidence: c.and_then(|e| e.op["evidence"].as_str().and_then(|t| serde_json::from_str(t).ok())),
                    task_type,
                })
            }
        };
        let summary = body_explain::summary(&task, children.len(), events.len());
        Ok(body_explain::ExplainReport {
            task,
            parent_title,
            children,
            competence_advice,
            matching_skills,
            relevant_preferences: Vec::new(),
            affordances: Vec::new(),
            saga_steps: Vec::new(),
            receipts: Vec::new(),
            summary,
            events,
            events_truncated,
            done,
            at,
            not_on_body: body_explain::NOT_ON_BODY.to_vec(),
        })
    }

    /// Returns running tasks whose lease expired before `now` (Unix ms) to pending; how many.
    pub fn task_recover(&mut self, now: u64) -> Result<usize, String> {
        let ids = self.fac.0.ledger()?.expired(now);
        if ids.is_empty() {
            return Ok(0);
        }
        let n = ids.len();
        self.commit(&Op::TaskRecover { ids, now }, self.next_t())?;
        Ok(n)
    }

    // ------------------------------------------------------------------------------------------------- code
    // ------------------------------------------------------------------------------------------------- skills

    /// The skill library (NXDB-58.5), decoded on first use (a list never decodes the atlas).
    ///
    /// # Errors
    /// As [`Body::atlas`].
    pub fn skills(&self) -> Result<&Skills, String> {
        self.fac.0.skills()
    }

    /// Compiles the most reliable proven route `from` -> `goal` into skill `name` (EMB-5 `compile`): every edge
    /// at least `min_successes` (1..=1000) successes and reliability >= 0.5; `type` steps get `text_1`, ...
    ///
    /// # Errors
    /// `bad_name`, `bad_min`, `skill_exists`, `too_many_skills`, `no_route`, `already_there`, `too_long`,
    /// `not_proven`, `unknown_state`, `read_only`, journal errors.
    pub fn skill_compile(&mut self, name: &str, from: &str, goal: &str, min_successes: u64) -> Result<Skill, String> {
        self.skill_compile_tagged(name, from, goal, min_successes, None)
    }

    /// [`Body::skill_compile`] with an ENW-29 intent tag (one of `body_skills::SKILL_INTENTS`) saying what the
    /// skill does; exports and packs carry it inside the signed content.
    ///
    /// # Errors
    /// As [`Body::skill_compile`], and `bad_intent`.
    pub fn skill_compile_tagged(
        &mut self,
        name: &str,
        from: &str,
        goal: &str,
        min_successes: u64,
        intent: Option<&str>,
    ) -> Result<Skill, String> {
        // SECURITY: allow-listed intent words only (CWE-20); checked again on every replay (check_shape).
        crate::body_skills::check_intent(intent)?;
        let mut r = self
            .fac
            .0
            .skills()?
            .compile(self.fac.0.atlas()?, name, from, goal, min_successes)?;
        r.intent = intent.map(str::to_string);
        self.skill_add(name, r, false)?;
        self.fac.0.skills()?.get(name).ok_or_else(|| "unknown_skill".into())
    }

    fn skill_add(&mut self, name: &str, r: SkillRec, peer: bool) -> Result<(), String> {
        self.fac.0.skills()?.check_add(name, &r, Some(self.fac.0.atlas()?))?;
        let op = Op::SkillAdd {
            name: name.to_string(),
            app: r.app,
            start_state: r.start_state,
            goal_state: r.goal_state,
            steps: r.steps,
            params: r.params,
            peer,
            intent: r.intent,
        };
        self.commit(&op, self.next_t())
    }

    /// Imports an exported skill (from nexus-embodb or NXDB, same format): digest checked, every state must be
    /// known to this atlas, counts start at zero. `peer` marks a skill from a peer pack (never re-shared, EMB-15).
    ///
    /// Security: a peer's skill with a step whose name says that it sends, pays, publishes, deletes or touches
    /// credentials is refused (ENW-12, OWASP LLM06), whichever way it arrives: in a signed pack or as a file named
    /// with `--peer`. The limits of that check are those of `body_pack::target_irreversible`.
    ///
    /// # Errors
    /// `irreversible_step`, `bad_export`, `digest_mismatch`, `bad_name`, `too_long`, `unknown_state`, `skill_exists`,
    /// `too_many_skills`, `read_only`, journal errors (`record_too_large` for a skill above 32 KiB of JSON).
    pub fn skill_import(&mut self, v: &serde_json::Value, peer: bool) -> Result<String, String> {
        let (name, r) = Skills::parse_import(v)?;
        if peer && r.steps.iter().any(|s| target_irreversible(&s.action.target)) {
            return Err("irreversible_step".into());
        }
        self.skill_add(&name, r, peer)?;
        Ok(name)
    }

    /// Removes a skill; its open runs end uncounted.
    ///
    /// # Errors
    /// `unknown_skill`, `read_only`, journal errors.
    pub fn skill_forget(&mut self, name: &str) -> Result<(), String> {
        self.fac.0.skills()?.check_known(name)?;
        self.commit(&Op::SkillForget { name: name.to_string() }, self.next_t())?;
        self.runs.0.retain(|_, r| r.name != name);
        Ok(())
    }

    /// Proven multi-step routes between labelled states of `app` that could become skills (nothing stored).
    pub fn skill_suggest(&self, app: &str, min_successes: u64) -> Result<Vec<(String, String, usize)>, String> {
        self.fac.0.skills()?.suggest(self.fac.0.atlas()?, app, min_successes)
    }

    /// Starts a run of skill `name` from screen `current` with values for its parameters; returns the first step.
    /// The values live only in this in-memory run (never journaled, CWE-359).
    ///
    /// # Errors
    /// `read_only` (a run's outcome must be journaled), `unknown_skill`, `irreversible_step` (a step that sends, pays
    /// or deletes and that this machine knows only from a peer), `wrong_start`, `bad_argument` (unknown name, above
    /// 4 KiB, or a NUL byte), `missing_argument`, `too_many_runs`.
    pub fn skill_begin(
        &mut self,
        name: &str,
        current: &str,
        args: BTreeMap<String, String>,
    ) -> Result<NextStep, String> {
        if self.writer.is_none() {
            return Err("read_only".into());
        }
        let skills = self.fac.0.skills()?;
        let skill = skills.get(name).ok_or("unknown_skill")?;
        // SECURITY: ENW-12 also for what was stored before imports refused it (OWASP LLM06): a peer's skill with such a
        // step, and a skill compiled here over a step that only a peer has shown. Both stay in the body and can be read
        // or forgotten, but are never handed out step by step. The atlas is read only when a step's name asks for it.
        for s in skill.steps.iter().filter(|s| target_irreversible(&s.action.target)) {
            if skills.is_peer(name)
                || self
                    .fac
                    .0
                    .atlas()?
                    .step_blocked(&s.expect_from, &s.action, &s.expect_to)
            {
                return Err("irreversible_step".into());
            }
        }
        if current != skill.start_state {
            return Err("wrong_start".into());
        }
        for (k, v) in &args {
            if !skill.params.contains(k) || v.len() > body_skills::MAX_ARGUMENT_BYTES || v.contains('\0') {
                return Err("bad_argument".into());
            }
        }
        if skill.params.iter().any(|p| !args.contains_key(p)) {
            return Err("missing_argument".into());
        }
        if self.runs.0.len() >= body_skills::MAX_RUNS {
            return Err("too_many_runs".into());
        }
        let mut raw = [0u8; 16];
        // SECURITY: run ids from the OS CSPRNG, so a model cannot guess another agent's run (CWE-330).
        self.rng.fill(&mut raw).map_err(|_| "no randomness".to_string())?;
        let id = hex(&raw);
        let run = Run {
            name: name.to_string(),
            skill,
            index: 0,
            args,
        };
        let next = body_skills::step_of(&id, &run);
        self.runs.0.insert(id, run);
        Ok(next)
    }

    /// Reports the screen seen after the current step: the next step, done (counted ok), or diverged (counted as a
    /// failure, with a fresh route from `observed` to the goal when the atlas knows one).
    ///
    /// # Errors
    /// `unknown_run`, journal errors.
    pub fn skill_observe(&mut self, run: &str, observed: &str) -> Result<RunStatus, String> {
        let r = self.runs.0.get_mut(run).ok_or("unknown_run")?;
        let expected = r.skill.steps[r.index].expect_to.clone();
        if observed != expected {
            let r = self.runs.0.remove(run).ok_or("unknown_run")?;
            self.skill_counted(&r.name, false)?;
            let replan = if self.fac.0.atlas()?.app_of(observed).is_some() {
                self.fac.0.atlas()?.plan(observed, &r.skill.goal_state, 0.2)?
            } else {
                None
            };
            return Ok(RunStatus::Diverged {
                run: run.to_string(),
                expected,
                observed: observed.to_string(),
                replan,
            });
        }
        r.index += 1;
        if r.index == r.skill.steps.len() {
            let r = self.runs.0.remove(run).ok_or("unknown_run")?;
            self.skill_counted(&r.name, true)?;
            return Ok(RunStatus::Done {
                run: run.to_string(),
                skill: r.name,
            });
        }
        Ok(RunStatus::Next(body_skills::step_of(run, r)))
    }

    /// ENW-34: the current step's control is not on the screen. Tries the visible control with the most similar
    /// name (same role, `body_resolve::MIN_RATIO`, clear lead `MIN_LEAD`) before the executor asks a model. On a
    /// match the run's current step uses the new target (in memory only; the stored skill is unchanged) and the
    /// updated step is returned with it. Irreversible steps or candidates answer `Stop` (a person decides).
    ///
    /// # Errors
    /// `unknown_run`, `bad_control`, `too_many_controls`.
    pub fn skill_resolve(
        &mut self,
        run: &str,
        visible: &[String],
    ) -> Result<(crate::body_resolve::Resolution, Option<NextStep>), String> {
        let r = self.runs.0.get_mut(run).ok_or("unknown_run")?;
        let action = r.skill.steps[r.index].action.clone();
        let res = crate::body_resolve::resolve(&action.kind, &action.target, visible)?;
        if let crate::body_resolve::Resolution::Matched { target, .. } = &res {
            // SECURITY: only this in-memory run changes; the journaled skill and its digest stay as recorded.
            r.skill.steps[r.index].action.target = target.clone();
            return Ok((res, Some(body_skills::step_of(run, r))));
        }
        Ok((res, None))
    }

    /// Abandons a run (counted as a failure).
    ///
    /// # Errors
    /// `unknown_run`, journal errors.
    pub fn skill_abort(&mut self, run: &str) -> Result<(), String> {
        let r = self.runs.0.remove(run).ok_or("unknown_run")?;
        self.skill_counted(&r.name, false)
    }

    fn skill_counted(&mut self, name: &str, ok: bool) -> Result<(), String> {
        self.fac.0.skills()?.check_known(name)?;
        self.commit(
            &Op::SkillCount {
                name: name.to_string(),
                ok,
            },
            self.next_t(),
        )
    }

    /// The competence ledger (read-only; assess with [`Body::competence_assess`]).
    ///
    /// # Errors
    /// As [`Body::atlas`].
    pub fn competence(&self) -> Result<&Competence, String> {
        self.fac.0.competence()
    }

    /// Sets the half-life of competence outcomes (ms, finite and > 0; default 30 days). A runtime setting: never
    /// journaled, read only when assessing.
    ///
    /// # Errors
    /// `bad_half_life`.
    pub fn set_competence_half_life(&mut self, ms: f64) -> Result<(), String> {
        if !(ms.is_finite() && ms > 0.0) {
            return Err("bad_half_life".into());
        }
        self.half_life_ms = ms;
        Ok(())
    }

    /// Records one outcome in `domain` now (EMB-10 `record`).
    ///
    /// # Errors
    /// `bad_domain`, `too_many_domains`, `too_many_outcomes`, `read_only`, journal errors.
    pub fn competence_record(&mut self, domain: &str, ok: bool) -> Result<(), String> {
        self.competence_record_weighted(domain, ok, 1)
    }

    /// Records one outcome now with weight 1..=1000.
    ///
    /// # Errors
    /// As [`Body::competence_record_at`].
    pub fn competence_record_weighted(&mut self, domain: &str, ok: bool, weight: u32) -> Result<(), String> {
        let t = self.next_t();
        self.competence_record_at(domain, ok, weight, i64::try_from(t).unwrap_or(i64::MAX))
    }

    /// Records one outcome with weight 1..=1000 (a seeded count carries its multiplicity) at time `at` (Unix ms).
    /// The weight is a whole number so a replay rebuilds exactly the same sums (embodb takes any real 1..=1000).
    ///
    /// # Errors
    /// `bad_domain`, `bad_weight`, `too_many_domains`, `too_many_outcomes`, `read_only`, journal errors.
    pub fn competence_record_at(&mut self, domain: &str, ok: bool, weight: u32, at: i64) -> Result<(), String> {
        self.fac.0.competence()?.check_record(domain, weight)?;
        let op = Op::CompetenceRecord {
            domain: domain.to_string(),
            ok,
            weight,
            at,
        };
        self.commit(&op, self.next_t())
    }

    /// Assesses `domain` now (conservative: Wilson 95 % lower bound of the decayed success rate, with advice).
    ///
    /// # Errors
    /// `bad_domain`.
    pub fn competence_assess(&self, domain: &str) -> Result<Assessment, String> {
        self.competence_assess_at(domain, i64::try_from(now_ms()).unwrap_or(i64::MAX))
    }

    /// Assesses `domain` as of `now` (Unix ms).
    ///
    /// # Errors
    /// `bad_domain`.
    pub fn competence_assess_at(&self, domain: &str, now: i64) -> Result<Assessment, String> {
        body_competence::check_domain(domain)?;
        // NXDB-58.5c: before the faculty is decoded, read only the block holding this domain.
        if let Some(q) = self.fac.0.competence_keyed(domain)? {
            return Ok(body_competence::assess_outcomes(
                domain,
                q.iter(),
                now,
                self.half_life_ms,
            ));
        }
        self.fac.0.competence()?.assess_at(domain, now, self.half_life_ms)
    }

    /// Every domain assessed now, weakest first.
    ///
    /// # Errors
    /// As [`Body::atlas`].
    pub fn competence_report(&self) -> Result<Vec<Assessment>, String> {
        Ok(self
            .fac
            .0
            .competence()?
            .report_at(i64::try_from(now_ms()).unwrap_or(i64::MAX), self.half_life_ms))
    }

    /// Seeds `app:<app>` from the atlas: for each of `states` in that app, each outgoing edge's ok / fail counts
    /// become one weighted outcome each (weight capped at 1,000), in the atlas's affordance order. Adds; does not
    /// replace. Returns the number of edges read. Only outcomes this machine measured count: an edge known only
    /// from a peer pack is read and adds nothing (EMB-15).
    ///
    /// # Errors
    /// As [`Body::competence_record_at`].
    pub fn competence_seed_from_atlas(&mut self, app: &str, states: &[String]) -> Result<usize, String> {
        let domain = format!("app:{app}");
        let mut todo = Vec::new();
        for s in states {
            if self.fac.0.atlas()?.app_of(s) != Some(app) {
                continue;
            }
            for step in self.fac.0.atlas()?.affordances(s) {
                // SECURITY: competence is what THIS machine did: an edge whose counts are still a peer pack's adds
                // nothing (EMB-15, CWE-345). It is still read, so the returned count of edges does not change.
                let (ok, fail) = self
                    .fac
                    .0
                    .atlas()?
                    .local_edge_counts(&step.from, &step.action, &step.to)?;
                todo.push((ok, fail));
            }
        }
        for &(ok, fail) in &todo {
            let at = i64::try_from(self.next_t()).unwrap_or(i64::MAX);
            if ok > 0 {
                self.competence_record_at(&domain, true, ok.min(1000) as u32, at)?;
            }
            if fail > 0 {
                self.competence_record_at(&domain, false, fail.min(1000) as u32, at)?;
            }
        }
        Ok(todo.len())
    }

    /// Seeds `skill:<name>` for every skill from its whole-run counts. Returns the number of skills.
    ///
    /// # Errors
    /// As [`Body::competence_record_at`].
    pub fn competence_seed_from_skills(&mut self) -> Result<usize, String> {
        let all: Vec<(String, u64, u64)> = self
            .fac
            .0
            .skills()?
            .list(None)
            .into_iter()
            .map(|k| (k.name, k.ok, k.fail))
            .collect();
        for (name, ok, fail) in &all {
            let d = format!("skill:{name}");
            let at = i64::try_from(self.next_t()).unwrap_or(i64::MAX);
            if *ok > 0 {
                self.competence_record_at(&d, true, (*ok).min(1000) as u32, at)?;
            }
            if *fail > 0 {
                self.competence_record_at(&d, false, (*fail).min(1000) as u32, at)?;
            }
        }
        Ok(all.len())
    }

    // ----------------------------------------------------------------------------------------------- trails

    /// The associative trails (read-only), decoded on first use (NXDB-58.11).
    ///
    /// # Errors
    /// As [`Body::atlas`].
    pub fn trails(&self) -> Result<&Trails, String> {
        self.fac.0.trails()
    }

    /// Records that `item` (a typed reference such as `symbol:src/a.rs:Foo::bar`) was touched in working session
    /// `session` now, linking it to the session's last 16 distinct items (EMB-11 `touch`).
    ///
    /// # Errors
    /// `bad_name`, `bad_ref`, `link_secret` (a `url:` item with a secret in it), `read_only`, journal errors.
    pub fn trail_touch(&mut self, session: &str, item: &str) -> Result<(), String> {
        let t = self.next_t();
        self.trail_touch_at(session, item, i64::try_from(t).unwrap_or(i64::MAX))
    }

    /// As [`Body::trail_touch`], at time `at` (Unix ms).
    ///
    /// # Errors
    /// As [`Body::trail_touch`].
    pub fn trail_touch_at(&mut self, session: &str, item: &str, at: i64) -> Result<(), String> {
        // SECURITY: names and references are checked before anything is written (CWE-20).
        body_trails::check_name(session)?;
        body_trails::check_new_ref(item)?;
        let op = Op::TrailTouch {
            session: session.to_string(),
            item: item.to_string(),
            at,
        };
        self.commit(&op, self.next_t())
    }

    /// Ends working session `session` (its window is forgotten; links stay). False, and nothing written, when no
    /// such session is open.
    ///
    /// # Errors
    /// `bad_name`, `read_only`, journal errors.
    pub fn trail_end(&mut self, session: &str) -> Result<bool, String> {
        body_trails::check_name(session)?;
        if !self.fac.0.trails()?.has_session(session) {
            return Ok(false);
        }
        let op = Op::TrailEnd {
            session: session.to_string(),
        };
        let t = self.next_t();
        if self.durable_ends {
            self.commit(&op, t)?;
            return Ok(true);
        }
        // NXDB-58.11c: the end is applied now and written with the next record (see `write_records`): an end lost
        // in a crash only leaves the session's window open, and the next touch extends it, where embodb forgets
        // every window at restart.
        if self.writer.is_none() {
            return Err("read_only".into());
        }
        if self.poisoned {
            return Err("body_poisoned: open it again".into());
        }
        // SECURITY: bounded (CWE-400); room for every waiting end is kept under the journal cap, so writing them
        // later cannot fail on size with the state already ahead of the journal.
        if self.pending_ends.len() >= MAX_PENDING_ENDS {
            self.flush_ends()?;
        }
        let room = (self.pending_ends.len() as u64 + 1) * MAX_END_LINE;
        if self.journal_len + room > MAX_JOURNAL_BYTES {
            return Err("journal_full: run `nxdb body trim`".into());
        }
        self.fac.0.apply(&op, t)?;
        self.last_t = t;
        self.pending_ends.push((op, t));
        Ok(true)
    }

    /// Saves (or replaces) named trail `name`: a title (<= 256 bytes) and 1..=200 steps, each a reference with an
    /// optional note (<= 1 KiB). The whole record must fit the 32 KiB journal record.
    ///
    /// # Errors
    /// `bad_name`, `bad_ref`, `bad_trail`, `too_many_trails`, `record_too_large`, `read_only`, journal errors.
    pub fn trail_save(&mut self, name: &str, title: &str, steps: &[TrailStep]) -> Result<(), String> {
        self.fac.0.trails()?.check_save(name, title, steps)?;
        // SECURITY: no link that lets its holder in is written to the journal (CWE-522).
        steps.iter().try_for_each(|s| body_trails::check_new_ref(&s.item))?;
        let op = Op::TrailSave {
            name: name.to_string(),
            title: title.to_string(),
            steps: steps.to_vec(),
        };
        self.commit(&op, self.next_t())
    }

    /// Forgets `item` everywhere: its links, its steps in named trails (a trail left empty goes) and its place in
    /// every session window. Returns the links removed (each direction counts). Nothing is written when the item is
    /// nowhere.
    ///
    /// # Errors
    /// `bad_ref`, `read_only`, journal errors.
    pub fn trail_forget(&mut self, item: &str) -> Result<usize, String> {
        body_trails::check_ref(item)?;
        let tr = self.fac.0.trails()?;
        if !tr.holds(item) {
            return Ok(0);
        }
        let n = tr.links_of(item);
        self.commit(&Op::TrailForget { item: item.to_string() }, self.next_t())?;
        Ok(n)
    }

    /// The strongest associates of `item` now, optionally of one kind, at most `limit` (<= 100).
    ///
    /// # Errors
    /// `bad_ref`, damage.
    pub fn trail_recall(&self, item: &str, kind: Option<&str>, limit: usize) -> Result<Vec<Associate>, String> {
        self.trail_recall_at(item, kind, limit, i64::try_from(now_ms()).unwrap_or(i64::MAX))
    }

    /// As [`Body::trail_recall`], as of `now` (Unix ms). Before the trails faculty is decoded, only the item's
    /// block (and the windows of sessions the journal tail touches) is read (NXDB-58.11).
    ///
    /// # Errors
    /// `bad_ref`, damage.
    pub fn trail_recall_at(
        &self,
        item: &str,
        kind: Option<&str>,
        limit: usize,
        now: i64,
    ) -> Result<Vec<Associate>, String> {
        body_trails::check_ref(item)?;
        if let Some(links) = self.fac.0.trails_keyed_links(item)? {
            return body_trails::rank(&links, kind, limit, now);
        }
        self.fac.0.trails()?.recall_at(item, kind, limit, now)
    }

    /// Named trail `name`.
    ///
    /// # Errors
    /// `bad_name`, `unknown_trail`, damage.
    pub fn trail_get(&self, name: &str) -> Result<NamedTrail, String> {
        body_trails::check_name(name)?;
        if let Some(t) = self.fac.0.trails_keyed_trail(name)? {
            return t.ok_or_else(|| "unknown_trail".to_string());
        }
        self.fac.0.trails()?.trail(name).cloned()
    }

    /// Named trails through `item`: (name, title), by name.
    ///
    /// # Errors
    /// `bad_ref`, damage.
    pub fn trails_through(&self, item: &str) -> Result<Vec<(String, String)>, String> {
        body_trails::check_ref(item)?;
        if let Some(v) = self.fac.0.trails_keyed_through(item)? {
            return Ok(v);
        }
        self.fac.0.trails()?.trails_through(item)
    }

    /// The code edit journal (read-only: get, list), decoded on first use.
    ///
    /// # Errors
    /// As [`Body::atlas`].
    pub fn code_edits(&self) -> Result<&CodeEdits, String> {
        self.fac.0.code()
    }

    /// Keeps the bytes the next code edit replaces (`code-before/<id>.before`, synced, owner-only) and returns
    /// the id that edit must use. Drops the oldest kept bytes beyond the 64 MiB budget (their edits can no longer
    /// be undone). Called by `CodeGraph::replace` before it writes the file.
    ///
    /// # Errors
    /// `read_only`, `body_poisoned`, write failures.
    pub fn code_keep_before(&mut self, before: &[u8]) -> Result<u64, String> {
        if self.writer.is_none() {
            return Err("read_only".into());
        }
        if self.poisoned {
            return Err("body_poisoned: open it again".into());
        }
        let id = self.fac.0.code()?.next_id();
        let d = undo_dir_in(&self.dir)?;
        write_undo(&d, id, before)?;
        // Budget (CWE-400): newest first, keep while the total fits; the new file always stays.
        let mut kept: Vec<(u64, u64, PathBuf)> = Vec::new();
        for e in std::fs::read_dir(&d)
            .map_err(|_| "cannot list the undo folder".to_string())?
            .flatten()
        {
            let n = e.file_name().to_string_lossy().into_owned();
            let Some(k) = undo_file_id(&n) else { continue };
            if e.file_type().is_ok_and(|t| t.is_file()) {
                kept.push((k, e.metadata().map(|m| m.len()).unwrap_or(0), e.path()));
            }
        }
        kept.sort_by_key(|k| std::cmp::Reverse(k.0));
        let mut total = 0u64;
        for (k, len, path) in kept {
            total = total.saturating_add(len);
            if k != id && total > self.undo_budget {
                std::fs::remove_file(&path).map_err(|_| "cannot trim the undo folder".to_string())?;
            }
        }
        Ok(id)
    }

    /// Journals a code edit whose undo bytes [`Body::code_keep_before`] kept under `id`.
    ///
    /// # Errors
    /// `code_edit: ...` rule failures (id out of sequence, bad hashes or path), `read_only`, write failures.
    pub fn code_edit(&mut self, id: u64, r: CodeEditRec) -> Result<(), String> {
        let t = self.next_t();
        self.commit(
            &Op::CodeEdit {
                id,
                root: r.root,
                path: r.path,
                handle: r.handle,
                before_sha: r.before_sha,
                after_sha: r.after_sha,
                before_len: r.before_len,
            },
            t,
        )
    }

    /// Journals that code edit `id` was undone.
    ///
    /// # Errors
    /// `unknown_edit`, `already_undone`, `read_only`, write failures.
    pub fn code_undo(&mut self, id: u64) -> Result<(), String> {
        self.fac.0.code()?.check_undo(id)?;
        let t = self.next_t();
        self.commit(&Op::CodeUndo { id }, t)
    }

    /// The bytes code edit `id` replaced, checked against the journal.
    ///
    /// # Errors
    /// `unknown_edit`; `undo_expired` when they were dropped under the budget; `undo_damaged` when their size or
    /// SHA-256 differs from the journal (never written back, NIST SI-7).
    pub fn code_before(&self, id: u64) -> Result<Vec<u8>, String> {
        let r = self.fac.0.code()?.get(id).ok_or("unknown_edit")?;
        let p = self.dir.join(UNDO_DIR).join(undo_name(id));
        match std::fs::symlink_metadata(&p) {
            Err(_) => return Err("undo_expired".into()),
            Ok(m) if !m.file_type().is_file() || m.len() != r.before_len => return Err("undo_damaged".into()),
            Ok(_) => {}
        }
        let b = std::fs::read(&p).map_err(|_| "undo_expired".to_string())?;
        if body_atlas::sha256_hex(&b) != r.before_sha {
            return Err("undo_damaged".into());
        }
        Ok(b)
    }

    // ------------------------------------------------------------------------------------------------ waits

    /// The learned settle waits (read-only), decoded on first use (NXDB-58.30).
    ///
    /// # Errors
    /// As [`Body::atlas`].
    pub fn waits(&self) -> Result<&Waits, String> {
        self.fac.0.waits()
    }

    // ---------------------------------------------------------------------------------------------- records

    /// The records faculty (read-only), decoded on first use (NXDB-58.0c). Store modules (`body_<kind>.rs`) read
    /// their entries through it as a [`body_records::RecordsView`].
    ///
    /// # Errors
    /// As [`Body::atlas`].
    pub fn stores(&self) -> Result<&Records, String> {
        self.fac.0.records()
    }

    /// Writes one change of the records faculty as one journal record: every set applies, or none (NXDB-58.0c).
    ///
    /// # Errors
    /// `bad_kind`, `bad_key`, `value_too_large`, `empty_change`, `too_many_sets`, `too_many_records`, `read_only`,
    /// `record_too_large` (the journal line cap), journal errors.
    ///
    /// # Security
    /// The change is checked against the faculty's rules before anything is written (CWE-20, CWE-400); the record
    /// is chained and hashed like every other (NIST SI-7).
    pub fn stores_write(&mut self, sets: Vec<RecSet>) -> Result<(), String> {
        self.fac.0.records()?.check(&sets)?;
        let op = Op::Rec { sets };
        self.commit(&op, self.next_t())
    }

    /// Runs a store module's change: `f` reads the records as they stand and answers with its result and the sets
    /// to write; the sets (when any) are written as one record. Nothing is written when `f` fails.
    ///
    /// # Errors
    /// `f`'s error, or as [`Body::stores_write`].
    pub fn stores_change<R>(
        &mut self,
        f: impl FnOnce(&Records) -> Result<(R, Vec<RecSet>), String>,
    ) -> Result<R, String> {
        let (out, sets) = f(self.fac.0.records()?)?;
        if !sets.is_empty() {
            self.stores_write(sets)?;
        }
        Ok(out)
    }

    /// NXDB-58.18: the body folder, for a store module that keeps large bytes as files in its own subfolder
    /// (`saga-files/`, content-addressed and checked on read). Never a path a model chose.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// NXDB-58.18: true when this body was opened for writing and is not poisoned, so a store module can refuse a
    /// change before it writes side files (no file without its journal record).
    pub fn writable(&self) -> bool {
        self.writer.is_some() && !self.poisoned
    }

    /// Records that the screen of `app` settled `settle_ms` after an action on edge `edge_key` (EMB-30
    /// `wait_observe`). The time is clamped to 1..=10,000 ms as embodb clamps it; the last 64 per edge are kept.
    ///
    /// # Errors
    /// `bad_app`, `bad_edge`, `too_many_waits` (100,000 edges), `read_only`, journal errors.
    pub fn wait_observe(&mut self, app: &str, edge_key: &str, settle_ms: u32) -> Result<(), String> {
        let ms = body_waits::clamp_ms(settle_ms);
        // SECURITY: names and the edge cap are checked before anything is written (CWE-20, CWE-400).
        self.fac.0.waits()?.check_observe(app, edge_key, ms)?;
        let op = Op::WaitObserve {
            app: app.to_string(),
            edge: edge_key.to_string(),
            ms,
        };
        self.commit(&op, self.next_t())
    }

    /// The wait to use after an action on edge `edge_key` of `app`: p95 of the kept settle times + 15 ms, clamped
    /// to 40..=10,000 ms; 250 ms with no samples (EMB-30 `wait_recommend`). Before the faculty is decoded only the
    /// edge's block is read.
    ///
    /// # Errors
    /// `bad_app`, `bad_edge`, damage.
    pub fn wait_recommend(&self, app: &str, edge_key: &str) -> Result<WaitRecommendation, String> {
        body_waits::check_app(app)?;
        body_waits::check_edge(edge_key)?;
        if let Some(q) = self.fac.0.waits_keyed(app, edge_key)? {
            return Ok(body_waits::recommend_samples(app, edge_key, q.into_iter()));
        }
        self.fac.0.waits()?.recommend(app, edge_key)
    }

    // ----------------------------------------------------------------------------------------------- spine

    /// Folds the journal into a new checkpoint (no-op when nothing changed since the last one). The journal is
    /// kept whole, so history before the fold stays available.
    ///
    /// # Errors
    /// `read_only`, a poisoned body, or a write failure (the old checkpoint stays valid).
    pub fn fold(&mut self) -> Result<(), String> {
        if self.writer.is_none() {
            return Err("read_only".into());
        }
        if self.poisoned {
            return Err("body_poisoned: open it again".into());
        }
        // NXDB-58.11c: the checkpoint holds the state, so the session ends in it must be on the journal first.
        self.flush_ends()?;
        if self.seq == self.ckpt.seq {
            return Ok(());
        }
        let c = Ckpt {
            seq: self.seq,
            head: self.head.clone(),
            t: self.last_t,
            journal_len: self.journal_len,
            ..self.ckpt.clone()
        };
        let p = self.dir.join(CHECKPOINT_FILE);
        let mut c = c;
        self.settle_label_marks()?;
        let segs = self.fac.0.segments(true)?;
        c.root = write_checkpoint(&p, &c, &segs)?;
        sync_dir(&self.dir)?;
        self.checkpoint_bytes = std::fs::metadata(&p).map_or(0, |m| m.len());
        self.ckpt = c;
        self.folded();
        self.keyed_data = keyed_bits(keyed_lens(&segs));
        self.fac.0.keep_clean(segs);
        // NXDB-58.33b: bounded history, cut only when it reached twice the setting (the copy is amortised).
        if self.history_keep > 0 && self.journal_len > self.history_keep.saturating_mul(2) {
            self.cut_history(self.history_keep)?;
        }
        Ok(())
    }

    /// NXDB-58.33b: sets how many bytes of journal history a writer keeps (0 = all, the default). From then on a
    /// fold that leaves more than twice this much history moves the base forward so about this much stays; older
    /// moments then answer `history_trimmed`. A runtime setting: never journaled.
    pub fn set_history_keep(&mut self, bytes: u64) {
        self.history_keep = bytes;
    }

    /// NXDB-58.11d: after a new checkpoint: no record after it, no change since it, no tail index for it (the old
    /// one names the old checkpoint, so readers would ignore it; it is removed).
    fn folded(&mut self) {
        self.fac.0.tracking_reset();
        self.tail_facs = 0;
        self.tail_mark_len = self.journal_len;
        self.tail_ix_bytes = 0;
        self.tail_seq = 0;
        remove_tail(&self.dir);
    }

    /// Starts a new journal at the current state and drops the history before it: folds, writes the state as the
    /// new base, points the checkpoint at an empty journal, then removes the old journal and base. A crash at any
    /// step leaves a body that opens (the checkpoint names only files that exist; leftovers are removed later).
    ///
    /// # Errors
    /// As [`Body::fold`].
    pub fn trim(&mut self) -> Result<(), String> {
        self.fold()?;
        if self.ckpt.base_seq == self.seq {
            return Ok(());
        }
        // The journal that tells who gave a label goes away below.
        self.settle_label_marks()?;
        let old_j = self.dir.join(self.ckpt.journal_name());
        let old_b = (self.ckpt.base_seq > 0).then(|| self.dir.join(base_name(self.ckpt.base_seq)));
        let c = Ckpt {
            seq: self.seq,
            head: self.head.clone(),
            t: self.last_t,
            journal_len: 0,
            base_seq: self.seq,
            base_head: self.head.clone(),
            base_t: self.last_t,
            root: String::new(),
        };
        let segs = self.fac.0.segments(true)?;
        write_checkpoint(&self.dir.join(base_name(c.base_seq)), &c, &segs)?;
        let jf = new_journal(&self.dir, c.base_seq)?;
        sync_dir(&self.dir)?;
        let mut c = c;
        c.root = write_checkpoint(&self.dir.join(CHECKPOINT_FILE), &c, &segs)?;
        sync_dir(&self.dir)?;
        if let Some(w) = self.writer.as_mut() {
            w.journal = jf;
        }
        self.ckpt = c;
        self.journal_len = 0;
        self.checkpoint_bytes = std::fs::metadata(self.dir.join(CHECKPOINT_FILE)).map_or(0, |m| m.len());
        self.folded();
        let _ = std::fs::remove_file(old_j);
        if let Some(b) = old_b {
            let _ = std::fs::remove_file(b);
        }
        sync_dir(&self.dir)
    }

    /// NXDB-58.33b: drops the oldest journal history and keeps about the last `keep_bytes` of it (whole records): folds,
    /// replays the base up to the first kept record, writes that state as the new base, copies the kept records into
    /// a new journal (unchanged bytes: the chain continues from the new base's head), points the checkpoint at both,
    /// then removes the old journal and base. `keep_bytes == 0` is [`Body::trim`]. A crash at any step leaves a body
    /// that opens (the checkpoint names only files that exist; leftovers are removed later).
    ///
    /// # Errors
    /// As [`Body::fold`]; a journal that does not replay (damage) stops the cut before anything changes.
    pub fn trim_keep(&mut self, keep_bytes: u64) -> Result<(), String> {
        if keep_bytes == 0 {
            return self.trim();
        }
        self.fold()?;
        self.cut_history(keep_bytes)
    }

    /// The cut of [`Body::trim_keep`] on a folded writer.
    fn cut_history(&mut self, keep_bytes: u64) -> Result<(), String> {
        if self.writer.is_none() || self.seq != self.ckpt.seq || self.journal_len <= keep_bytes {
            return Ok(());
        }
        // The records that tell who gave a label may go away below.
        self.settle_label_marks()?;
        let cut_min = self.journal_len - keep_bytes;
        let (c, mut fac, _) = base_state(&self.dir)?;
        if c.seq != self.ckpt.seq || c.journal_len != self.journal_len {
            return Err("the body checkpoint changed under the writer".into());
        }
        let jf = open_journal(&self.dir, &c)?;
        // (end offset, seq, head, t) of the last record folded into the new base.
        let mut last = (0u64, c.base_seq, c.base_head.clone(), c.base_t);
        scan(
            &jf,
            0,
            Some(self.journal_len),
            c.base_seq,
            &c.base_head,
            c.base_t,
            |r, end| {
                // The record starting at `last.0` is the first one kept once it starts at or after the cut.
                if last.0 >= cut_min {
                    return Ok(false);
                }
                fac.apply(&parse_op(r.op, r.seq)?, r.t)?;
                last = (end, r.seq, r.h().to_string(), r.t);
                Ok(true)
            },
        )?;
        let (off, bseq, bhead, bt) = last;
        if bseq == c.base_seq {
            return Ok(());
        }
        if off >= self.journal_len {
            return self.trim();
        }
        // SECURITY: the kept records are copied byte for byte and re-read by every open from the new base's head
        // (hash chain, NIST SI-7); nothing in them is rewritten.
        let mut kept = vec![0u8; usize::try_from(self.journal_len - off).map_err(|_| "journal too large".to_string())?];
        crate::partition::read_exact_at(&jf, &mut kept, off).map_err(|_| "cannot read the body journal".to_string())?;
        drop(jf);
        let old_j = self.dir.join(self.ckpt.journal_name());
        let old_b = (self.ckpt.base_seq > 0).then(|| self.dir.join(base_name(self.ckpt.base_seq)));
        let b = Ckpt {
            seq: bseq,
            head: bhead.clone(),
            t: bt,
            journal_len: 0,
            base_seq: bseq,
            base_head: bhead.clone(),
            base_t: bt,
            root: String::new(),
        };
        write_checkpoint(&self.dir.join(base_name(bseq)), &b, &fac.segments(true)?)?;
        let mut jf = new_journal(&self.dir, bseq)?;
        jf.write_all(&kept)
            .and_then(|()| jf.sync_data())
            .map_err(|_| "cannot write the body journal".to_string())?;
        sync_dir(&self.dir)?;
        let mut nc = Ckpt {
            journal_len: kept.len() as u64,
            base_seq: bseq,
            base_head: bhead,
            base_t: bt,
            ..self.ckpt.clone()
        };
        let segs = self.fac.0.segments(true)?;
        nc.root = write_checkpoint(&self.dir.join(CHECKPOINT_FILE), &nc, &segs)?;
        sync_dir(&self.dir)?;
        if let Some(w) = self.writer.as_mut() {
            w.journal = jf;
        }
        self.ckpt = nc;
        self.journal_len = kept.len() as u64;
        self.last_start = self.last_start.saturating_sub(off);
        self.checkpoint_bytes = std::fs::metadata(self.dir.join(CHECKPOINT_FILE)).map_or(0, |m| m.len());
        self.folded();
        let _ = std::fs::remove_file(old_j);
        if let Some(b) = old_b {
            let _ = std::fs::remove_file(b);
        }
        sync_dir(&self.dir)
    }

    /// Counts for a status display (decodes every faculty).
    ///
    /// # Errors
    /// As [`Body::atlas`].
    pub fn status(&self) -> Result<BodyStatus, String> {
        Ok(BodyStatus {
            format: FORMAT.into(),
            seq: self.seq,
            head: self.head.clone(),
            folded_seq: self.ckpt.seq,
            base_seq: self.ckpt.base_seq,
            // A body read at a past moment (`history_at`) can sit before the latest checkpoint: then no record it holds
            // comes after that checkpoint. SECURITY: saturating, so a past moment never aborts (CWE-191).
            tail_records: self.seq.saturating_sub(self.ckpt.seq),
            journal_bytes: self.journal_len,
            checkpoint_bytes: self.checkpoint_bytes,
            last_t: self.last_t,
            atlas: self.fac.0.atlas()?.stats(),
            tasks: self.fac.0.ledger()?.progress(),
            code_edits: self.fac.0.code()?.len(),
            skills: self.fac.0.skills()?.len(),
            competence_domains: self.fac.0.competence()?.domains(),
            trail_links: self.fac.0.trails()?.links(),
            trail_sessions: self.fac.0.trails()?.sessions(),
            trails: self.fac.0.trails()?.trails(),
            tail_index_seq: self.tail_seq,
            wait_edges: self.fac.0.waits()?.edges(),
            done_types: self.fac.0.done()?.types(),
            stores: self.fac.0.records()?.kinds(),
        })
    }

    /// The body as it was at time `at` (Unix ms): the base state plus every record up to and including `at`.
    /// Read-only.
    ///
    /// # Errors
    /// `history_trimmed` when `at` is before the oldest kept state; damage as in [`Body::open`].
    pub fn history_at(dir: &Path, at: u64) -> Result<Body, String> {
        let (c, start, cbytes) = base_state(dir)?;
        if at < c.base_t {
            return Err("history_trimmed: the body keeps history from its last trim on".into());
        }
        let mut fac = start;
        let jf = open_journal(dir, &c)?;
        let end = scan(&jf, 0, None, c.base_seq, &c.base_head, c.base_t, |r, _| {
            if r.t > at {
                return Ok(false);
            }
            fac.apply(&parse_op(r.op, r.seq)?, r.t)?;
            Ok(true)
        })?;
        Ok(Body {
            dir: dir.to_path_buf(),
            fac: FacultiesBox(fac),
            checkpoint_bytes: cbytes,
            seq: end.seq,
            head: end.head,
            last_t: end.last_t,
            journal_len: end.end,
            ckpt: c,
            writer: None,
            poisoned: false,
            runs: Runs::default(),
            half_life_ms: body_competence::DEFAULT_HALF_LIFE_MS,
            auto_fold: 0,
            rng: SystemRandom::new(),
            undo_budget: MAX_UNDO_BYTES,
            tail_on: false,
            pending_ends: Vec::new(),
            durable_ends: false,
            history_keep: 0,
            tail_mark_len: end.end,
            tail_facs: 0,
            keyed_data: KEYED_FACULTIES,
            tail_ix_bytes: 0,
            tail_seq: 0,
            last_start: end.end,
            last_prev: String::new(),
        })
    }

    /// Lists the journal records (oldest first) with `t` in `from..=to`, at most `limit`.
    pub fn records(dir: &Path, from: u64, to: u64, limit: usize) -> Result<Vec<Record>, String> {
        let (c, _, _) = read_checkpoint(&dir.join(CHECKPOINT_FILE))?;
        let jf = open_journal(dir, &c)?;
        let mut out = Vec::new();
        scan(&jf, 0, None, c.base_seq, &c.base_head, c.base_t, |r, _| {
            if r.t > to || out.len() >= limit {
                return Ok(false);
            }
            if r.t >= from {
                out.push(r.record()?);
            }
            Ok(true)
        })?;
        Ok(out)
    }

    /// Checks the whole body: every partition chunk, the full journal chain from the base, every record against the
    /// faculty rules, and that the latest checkpoint equals a replay up to its sequence (NIST SI-7).
    ///
    /// # Errors
    /// The first problem found.
    pub fn verify(dir: &Path) -> Result<VerifyReport, String> {
        Self::verify_with(dir, None)
    }

    /// [`Body::verify`], and whether the journal still holds the record whose hash is `head` (`head_found`): a head that
    /// `status` or `verify` printed earlier and that was kept elsewhere. A head from before the last `trim` is not kept.
    ///
    /// Security: records cut off the end after the latest checkpoint leave a journal that checks; only a head kept
    /// elsewhere shows them (NIST AU-9, AU-10, CWE-345).
    ///
    /// # Errors
    /// As [`Body::verify`]. A head that is not there is no error: it is reported.
    pub fn verify_with(dir: &Path, head: Option<&str>) -> Result<VerifyReport, String> {
        check_plain(dir, true)?;
        let cp = dir.join(CHECKPOINT_FILE);
        let mut r = PartitionReader::open(&cp).map_err(|_| "the body checkpoint does not open".to_string())?;
        r.verify_all()
            .map_err(|_| "the body checkpoint does not verify".to_string())?;
        // NXDB-58.11: a keyed-blocks index attribute must be the hash of that segment's index (a keyed read would
        // otherwise refuse a body whose full decode works).
        let kb: Vec<(String, String)> = r
            .manifest()
            .segments
            .iter()
            .filter_map(|s| s.attrs.get(body_kb::KB_INDEX_ATTR).map(|a| (s.name.clone(), a.clone())))
            .collect();
        for (name, attr) in kb {
            let len = r.segment(&name).map_or(0, |s| s.length);
            let bytes = r
                .read_range(&name, 0, len, MAX_SEGMENT_BYTES)
                .map_err(|_| "the body checkpoint does not verify".to_string())?;
            if body_kb::index_digest(&bytes).as_deref() != Some(attr.as_str()) {
                return Err("a keyed-blocks index attribute does not match its segment".into());
            }
        }
        let (c, mut latest, cbytes) = read_checkpoint(&cp)?;
        if !latest.labels_marked {
            // NXDB-99: a checkpoint of an older nxdb does not say which labels came from a peer. The replay below does, so
            // the checkpoint gets the marks the journal gives; everything else must be equal as it stands.
            let own = own_labels(dir, c.seq)?;
            latest.atlas_mut()?.mark_labels(&own);
        }
        let (_, mut fac, _) = base_state(dir)?;
        let jf = open_journal(dir, &c)?;
        let flen = jf.metadata().map_err(|_| "cannot read the body journal")?.len();
        // NXDB-58.11d: the tail index, when its header checks and it extends this checkpoint, is compared with a
        // replay below; any other is reported and left alone (readers ignore it).
        let mut tail_state = "none";
        let mut tail = None;
        if let Some((tf, tlen)) = open_tail(dir)? {
            tail_state = "unused";
            let mut b = [0u8; TAIL_HEAD];
            if tlen >= TAIL_HEAD as u64 && crate::partition::read_exact_at(&tf, &mut b, 0).is_ok() {
                if let Some(th) = TailHead::decode(&b).filter(|th| th.fits(&c, flen)) {
                    if th.kb_len == tlen - TAIL_HEAD as u64 {
                        let mut kb = vec![0u8; usize::try_from(th.kb_len).map_err(|_| "cannot read the tail index")?];
                        crate::partition::read_exact_at(&tf, &mut kb, TAIL_HEAD as u64)
                            .map_err(|_| "cannot read the body tail index".to_string())?;
                        tail = Some((th, kb));
                    }
                }
            }
        }
        // Every faculty decoded on both sides (no pass-through): a malformed segment fails here.
        let want = latest.segments(false)?;
        let mut values_rounded = 0;
        // Equal byte for byte, or equal but for the last bits of fractions in the records (see `values_rounded`).
        let mut same = |fac: &Faculties| -> Result<bool, String> {
            let got = fac.segments(false)?;
            if got == want {
                return Ok(true);
            }
            let others_equal = got.len() == want.len()
                && got.iter().zip(&want).all(|(a, b)| a == b || (a.0 == b.0 && a.0 == "records/kb"));
            let rounded = if others_equal {
                fac.records()?.differ_by_rounding(latest.records()?)
            } else {
                None
            };
            values_rounded = rounded.unwrap_or(0);
            Ok(rounded.is_some())
        };
        let mut matched = c.seq == c.base_seq && same(&fac)?;
        let mut at_ckpt = None;
        if c.seq == c.base_seq {
            fac.tracking_reset();
        }
        let (mut facs, mut prev_end, mut prev_head) = (0 as Facs, 0u64, c.base_head.clone());
        let mut tail_checked: Option<Result<&str, String>> = None;
        let mut head_found = head.map(|h| c.base_head == h);
        let end = scan(&jf, 0, None, c.base_seq, &c.base_head, c.base_t, |rec, end| {
            let op = parse_op(rec.op, rec.seq)?;
            fac.apply(&op, rec.t)
                .map_err(|e| format!("journal record {} breaks a faculty rule: {e}", rec.seq))?;
            if rec.seq == c.seq {
                at_ckpt = Some((rec.h().to_string(), end));
                matched = same(&fac)?;
                // The keyed faculties' changes are tracked from the checkpoint on, as a writer's are.
                fac.tracking_reset();
            }
            if rec.seq > c.seq {
                facs |= 1 << faculty_of(&op);
            }
            if let Some((th, kb)) = tail.as_ref().filter(|(th, _)| th.seq == rec.seq) {
                let on_chain = th.start == prev_end
                    && th.end == end
                    && th.t == rec.t
                    && hex_is(&prev_head, &th.prev)
                    && hex_is(rec.h(), &th.head);
                tail_checked = Some(if !on_chain {
                    Ok("unused")
                } else {
                    // NXDB-58.5e: the index of the faculties the header says it covers, as a writer builds it.
                    let expect = fac.tail_index(th.covered)?;
                    let whole = body_kb::index_digest(kb).and_then(|h| crate::partition::unhex32(&h))
                        == Some(th.kb_sha)
                        && body_kb::decode_all::<serde::de::IgnoredAny>(kb, TAIL_MAX_ENTRIES, TAIL_MAX_KEY_BYTES)
                            .is_ok();
                    if expect.0 == th.covered && expect.1 == kb[..] && th.facs == facs {
                        Ok("ok")
                    } else if !whole {
                        Ok("damaged")
                    } else {
                        // SECURITY: an index whose hashes check but whose content does not equal the journal would
                        // give wrong answers: refused (NIST SI-7).
                        Err("the body tail index does not equal a replay of the journal".to_string())
                    }
                });
            }
            if head == Some(rec.h()) {
                head_found = Some(true);
            }
            prev_end = end;
            prev_head.clear();
            prev_head.push_str(rec.h());
            Ok(true)
        })?;
        if c.seq > c.base_seq && at_ckpt != Some((c.head.clone(), c.journal_len)) {
            return Err("the body checkpoint does not sit on the journal chain".into());
        }
        if !matched {
            return Err("the body checkpoint does not equal a replay of the journal".into());
        }
        match tail_checked {
            Some(r) => tail_state = r?,
            // The index names a record the journal does not reach (readers ignore it).
            None if tail.is_some() => tail_state = "unused",
            None => {}
        }
        // Undo bytes: present ones must match the journal exactly; missing ones were dropped under the budget.
        let (mut checked, mut expired) = (0u64, 0u64);
        let ud = dir.join(UNDO_DIR);
        for (id, r) in &fac.code()?.edits {
            let p = ud.join(undo_name(*id));
            match std::fs::symlink_metadata(&p) {
                Err(_) => expired += 1,
                Ok(m) => {
                    let ok = m.file_type().is_file()
                        && m.len() == r.before_len
                        && std::fs::read(&p).is_ok_and(|b| body_atlas::sha256_hex(&b) == r.before_sha);
                    if !ok {
                        return Err(format!("the undo bytes of code edit {id} do not match the journal"));
                    }
                    checked += 1;
                }
            }
        }
        Ok(VerifyReport {
            format: FORMAT.into(),
            records: end.seq - c.base_seq,
            base_seq: c.base_seq,
            seq: end.seq,
            head: end.head,
            checkpoint_matches: matched,
            torn_tail: end.torn || end.end < flen,
            journal_bytes: end.end,
            checkpoint_bytes: cbytes,
            undo_files_checked: checked,
            undo_files_expired: expired,
            values_rounded,
            tail_index: tail_state.to_string(),
            head_found,
        })
    }
}

/// The state at the journal's base: genesis (empty) or the `base-<seq>.nxdbp` written by `trim`.
fn base_state(dir: &Path) -> Result<(Ckpt, Faculties, u64), String> {
    check_plain(dir, true)?;
    let (c, _, cbytes) = read_checkpoint(&dir.join(CHECKPOINT_FILE))?;
    if c.base_seq == 0 {
        return Ok((c, Faculties::empty(), cbytes));
    }
    let (b, mut fac, _) = read_checkpoint(&dir.join(base_name(c.base_seq)))?;
    if b.seq != c.base_seq || b.head != c.base_head || b.t != c.base_t {
        return Err("the body base does not match its checkpoint".into());
    }
    if !fac.labels_marked {
        // SECURITY: nothing is left that says who gave the labels of a base from an older nxdb, so they count as other
        // machines' and are never shared (CWE-359).
        fac.atlas_mut()?.mark_labels(&Default::default());
        fac.labels_marked = true;
    }
    Ok((c, fac, cbytes))
}

fn open_journal(dir: &Path, c: &Ckpt) -> Result<File, String> {
    open_plain(&dir.join(c.journal_name()), false).map(|(f, _)| f)
}

/// Creates an empty journal `body-<base>.journal` (no-clobber, owner-only, synced).
fn new_journal(dir: &Path, base_seq: u64) -> Result<File, String> {
    let p = dir.join(journal_name(base_seq));
    let mut o = OpenOptions::new();
    // SECURITY: create_new never follows or reuses an existing path (CWE-59, CWE-367).
    o.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let f = o.open(&p).map_err(|_| "cannot create the body journal".to_string())?;
    #[cfg(windows)]
    crate::winacl::restrict_to_owner(&p).map_err(|_| "cannot restrict the body journal".to_string())?;
    f.sync_all().map_err(|_| "cannot create the body journal".to_string())?;
    Ok(f)
}

/// NXDB-58.11d: a tail index file's header. All integers little-endian:
/// `magic[8] | checkpoint root[32] | checkpoint seq u64 | checkpoint journal_len u64 | seq u64 | start u64 | end u64 |
/// t u64 | prev[32] | head[32] | facs u8 | covered u8 | 6 zero bytes | kb_len u64 | kb index SHA-256[32] |
/// header SHA-256[32]`, then `kb_len` bytes of keyed blocks (KB4). It says: "the entries of the `covered` faculties
/// that changed since the checkpoint with this root, as they stood after record `seq` (bytes `start..end` of the
/// journal, hash `head`, chained from `prev`, time `t`); faculties `facs` (bit = `faculty_of` number) have records
/// in between". `covered` was the trails only (bit 5) in NXDB-58.11d; NXDB-58.5e adds competence (4), waits (6) and
/// done criteria (7), each a keyed faculty with records in between, and may be none (the index then only lets a
/// reader skip the records; see [`Faculties::tail_index`] for the entries).
///
/// # Security
/// The header hash is SHA-256 over a domain tag and every header byte before it; the keyed blocks' index hash is in
/// the header and every page and block hash is under it, so one hash check covers the whole file (NIST SI-7). A
/// reader uses an index only when it is bound to the checkpoint it read (root, sequence, journal length) and the
/// record it names is on the journal there with that hash; `verify` proves the blocks equal to a replay.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TailHead {
    root: [u8; 32],
    ckpt_seq: u64,
    ckpt_len: u64,
    seq: u64,
    start: u64,
    end: u64,
    t: u64,
    prev: [u8; 32],
    head: [u8; 32],
    facs: Facs,
    covered: Facs,
    kb_len: u64,
    kb_sha: [u8; 32],
}

impl TailHead {
    /// The header bytes, its hash last.
    fn encode(&self) -> [u8; TAIL_HEAD] {
        let mut b = [0u8; TAIL_HEAD];
        b[..8].copy_from_slice(TAIL_MAGIC);
        b[8..40].copy_from_slice(&self.root);
        for (at, v) in [
            (40, self.ckpt_seq),
            (48, self.ckpt_len),
            (56, self.seq),
            (64, self.start),
            (72, self.end),
            (80, self.t),
        ] {
            b[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        b[88..120].copy_from_slice(&self.prev);
        b[120..152].copy_from_slice(&self.head);
        // NXDB-58.0c: faculty bits 8.. sit in byte 154 (zero for bodies without the records faculty, so an older
        // reader, which requires it zero, simply does not use an index that names them).
        b[152] = (self.facs & 0xff) as u8;
        b[153] = (self.covered & 0xff) as u8;
        b[154] = (self.facs >> 8) as u8;
        b[160..168].copy_from_slice(&self.kb_len.to_le_bytes());
        b[168..200].copy_from_slice(&self.kb_sha);
        let h = tail_head_digest(&b[..200]);
        b[200..232].copy_from_slice(&h);
        b
    }

    /// Parses a header: `None` unless the magic, the zero bytes and the header hash are right.
    fn decode(b: &[u8]) -> Option<TailHead> {
        let b: &[u8; TAIL_HEAD] = b.get(..TAIL_HEAD)?.try_into().ok()?;
        // SECURITY: nothing of the header is used unless its SHA-256 matches (NIST SI-7, CWE-345).
        if &b[..8] != TAIL_MAGIC || b[155..160] != [0u8; 5] || tail_head_digest(&b[..200])[..] != b[200..232] {
            return None;
        }
        let u = |at: usize| {
            let mut x = [0u8; 8];
            x.copy_from_slice(&b[at..at + 8]);
            u64::from_le_bytes(x)
        };
        let h32 = |at: usize| {
            let mut x = [0u8; 32];
            x.copy_from_slice(&b[at..at + 32]);
            x
        };
        Some(TailHead {
            root: h32(8),
            ckpt_seq: u(40),
            ckpt_len: u(48),
            seq: u(56),
            start: u(64),
            end: u(72),
            t: u(80),
            prev: h32(88),
            head: h32(120),
            facs: Facs::from(b[152]) | (Facs::from(b[154]) << 8),
            covered: Facs::from(b[153]),
            kb_len: u(160),
            kb_sha: h32(168),
        })
    }

    /// Whether this index extends checkpoint `c` and fits a journal of `jlen` bytes: bound to its root, sequence
    /// and journal length, a record after it inside the journal, a skipped range within [`MAX_DEFERRED_BYTES`],
    /// faculties with records in it, covered faculties only keyed ones with records in it (NXDB-58.5e; was: the
    /// trails, and only they, so an older reader ignores any other index), and keyed blocks within
    /// [`MAX_TAIL_INDEX_BYTES`].
    fn fits(&self, c: &Ckpt, jlen: u64) -> bool {
        crate::partition::unhex32(&c.root) == Some(self.root)
            && self.ckpt_seq == c.seq
            && self.ckpt_len == c.journal_len
            && self.seq > c.seq
            && self.start >= c.journal_len
            && self.end > self.start
            && self.end - self.start <= MAX_RECORD_BYTES as u64
            && self.end <= jlen
            && self.end - c.journal_len <= MAX_DEFERRED_BYTES
            && self.t >= c.t
            && self.facs != 0
            && self.covered & !(self.facs & KEYED_FACULTIES) == 0
            && self.kb_len <= MAX_TAIL_INDEX_BYTES
    }
}

/// SHA-256 of a tail index header's first 200 bytes, domain-separated.
fn tail_head_digest(b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TAIL_DOMAIN);
    h.update(b);
    h.finalize().into()
}

/// Opens the tail index file of `dir` for reading: `Ok(None)` when it is missing or cannot be opened (a reader
/// then scans the whole tail).
///
/// # Errors
/// A link or special file at its path is refused, as at every other body path (CWE-59).
fn open_tail(dir: &Path) -> Result<Option<(File, u64)>, String> {
    let p = dir.join(TAIL_FILE);
    match open_plain(&p, false) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.contains("link or special file") => Err(e),
        Err(_) => Ok(None),
    }
}

/// The tail index of `dir` if it is whole and extends checkpoint `c` (journal of `jlen` bytes): its header and its
/// keyed blocks as a segment. `Ok(None)` when it is missing, damaged, stale or of another body.
///
/// # Errors
/// A link or special file at its path.
fn read_tail(dir: &Path, c: &Ckpt, jlen: u64) -> Result<Option<(TailHead, LazySegment)>, String> {
    let Some((f, flen)) = open_tail(dir)? else {
        return Ok(None);
    };
    let mut b = [0u8; TAIL_HEAD];
    if flen < TAIL_HEAD as u64 || crate::partition::read_exact_at(&f, &mut b, 0).is_err() {
        return Ok(None);
    }
    let Some(th) = TailHead::decode(&b) else {
        return Ok(None);
    };
    if !th.fits(c, jlen) || th.kb_len != flen - TAIL_HEAD as u64 {
        return Ok(None);
    }
    let seg = LazySegment::unchunked(Arc::new(f), TAIL_HEAD as u64, th.kb_len);
    Ok(Some((th, seg)))
}

/// Writes tail index `bytes` (header + keyed blocks) as `dir`'s `body.tail`: a fresh owner-only temp file renamed
/// over the old index, so readers see the old file or the new one whole. Not synced: it is a cache, and a file
/// lost or torn by a crash fails its hash checks and is not used.
///
/// # Security
/// The temp file is created new (`create_new`: never follows or reuses a path, CWE-59, CWE-367) and owner-only
/// (0600 / owner ACL, CWE-732), as every body file.
fn write_tail(dir: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = dir.join(TAIL_TMP);
    let err = |_| "cannot write the body tail index".to_string();
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(err(e)),
        _ => {}
    }
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).map_err(err)?;
    #[cfg(windows)]
    crate::winacl::restrict_to_owner(&tmp).map_err(|_| "cannot restrict the body tail index".to_string())?;
    f.write_all(bytes).map_err(err)?;
    drop(f);
    // Unix: the old index is removed first. A rename over an existing file makes ext4 start writing the new one
    // out at once (its `auto_da_alloc` guard for files replaced without an fsync), about 10 times the cost of the
    // whole write here; a reader that looks in between finds no index and scans the tail (always correct).
    #[cfg(unix)]
    remove_tail(dir);
    std::fs::rename(&tmp, dir.join(TAIL_FILE)).map_err(err)
}

/// Removes `dir`'s tail index (after a fold or trim it no longer extends the checkpoint; readers would ignore it).
fn remove_tail(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(TAIL_FILE));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body_atlas::DEFAULT_MIN_RELIABILITY;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-body-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn node(role: &str, name: &str, children: Vec<UiNode>) -> UiNode {
        UiNode {
            role: role.into(),
            name: (!name.is_empty()).then(|| name.into()),
            children,
            focusable: None,
        }
    }

    fn screen(title: &str, buttons: &[&str]) -> UiNode {
        node(
            "window",
            title,
            buttons.iter().map(|b| node("button", b, vec![])).collect(),
        )
    }

    fn act(kind: &str, target: &str) -> Action {
        Action {
            kind: kind.into(),
            target: target.into(),
        }
    }

    #[test]
    fn ops_refuse_unknown_fields_and_kinds() {
        assert!(serde_json::from_str::<Op>(r#"{"k":"task_dep","task":1,"needs":2}"#).is_ok());
        assert!(serde_json::from_str::<Op>(r#"{"k":"task_dep","task":1,"needs":2,"x":1}"#).is_err());
        assert!(serde_json::from_str::<Op>(r#"{"k":"drop_all"}"#).is_err());
    }

    /// A writer that rests gives its lock back even after a failed write, and what the disk never got is gone when it
    /// goes on: else no other program could write this body until the server ends.
    #[test]
    fn a_poisoned_writer_rests_and_reads_the_disk_again() {
        let d = tmp("restpoison");
        let mut b = Body::create(&d).unwrap();
        b.task_add(None, "one", None, 3).unwrap();
        // What a failed write leaves: the change in memory, the body poisoned, half a line in the journal.
        b.task_add(None, "never written", None, 3).unwrap();
        let half = b.ckpt.journal_len + (b.journal_len - b.ckpt.journal_len) / 2 + 40;
        b.poisoned = true;
        let j = d.join(b.ckpt.journal_name());
        std::fs::OpenOptions::new().write(true).open(&j).unwrap().set_len(half).unwrap();
        b.rest();
        assert_eq!(b.task_add(None, "two", None, 3).unwrap_err(), "read_only");
        let mut other = Body::open_rw(&d).unwrap();
        other.task_add(None, "by hand", None, 3).unwrap();
        drop(other);
        b.wake().unwrap();
        b.task_add(None, "three", None, 3).unwrap();
        assert_eq!(b.status().unwrap().seq, 3);
        drop(b);
        assert_eq!(Body::verify(&d).unwrap().records, 3);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The same checkpoint and a journal of the same length do not mean the same records: a folder put back from a copy.
    #[test]
    fn a_body_put_back_from_a_copy_is_read_again() {
        for reopened in [false, true] {
            let (d, copy) = (tmp("restcopy"), tmp("restcopy2"));
            let mut b = Body::create(&d).unwrap();
            b.task_add(None, "base", None, 3).unwrap();
            std::fs::create_dir_all(&copy).unwrap();
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                std::fs::copy(e.path(), copy.join(e.file_name())).unwrap();
            }
            b.task_add(None, "wrong", None, 3).unwrap();
            if reopened {
                b.set_auto_fold(0);
                drop(b);
                b = Body::open_rw(&d).unwrap();
            }
            b.rest();
            let len = b.journal_len;
            std::fs::remove_dir_all(&d).unwrap();
            std::fs::rename(&copy, &d).unwrap();
            let mut other = Body::open_rw(&d).unwrap();
            other.task_add(None, "right", None, 3).unwrap();
            assert_eq!(other.journal_len, len, "the case needs journals of one length");
            drop(other);
            b.wake().unwrap();
            b.task_add(None, "next", None, 3).unwrap();
            drop(b);
            assert_eq!(Body::verify(&d).unwrap().records, 3);
            let list = Body::open(&d).unwrap().ledger().unwrap().render_checklist();
            assert!(list.contains("right") && !list.contains("wrong"), "{list}");
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    #[test]
    fn writes_survive_reopen_and_verify() {
        let d = tmp("reopen");
        let mut b = Body::create(&d).unwrap();
        let s1 = b.observe_tree("mail", &screen("Inbox (12)", &["Compose"])).unwrap();
        let s2 = b.observe_tree("mail", &screen("Inbox (13)", &["Compose"])).unwrap();
        assert_eq!(s1.id, s2.id, "counters must not create new states");
        assert!(s1.new && !s2.new);
        assert_eq!(s2.seen, 2);
        let s3 = b.observe_tree("mail", &screen("Compose", &["Send"])).unwrap();
        b.record(&s1.id, &act("click", "button:Compose"), &s3.id, true).unwrap();
        b.label(&s3.id, "compose").unwrap();
        let t = b.task_add(None, "send the mail", None, 3).unwrap();
        let lease = b.task_start(t, 60_000).unwrap();
        drop(b);
        let mut b = Body::open_rw(&d).unwrap();
        assert_eq!(
            b.atlas().unwrap().find_label("mail", "compose").as_deref(),
            Some(s3.id.as_str())
        );
        let r = b
            .atlas()
            .unwrap()
            .plan(&s1.id, &s3.id, DEFAULT_MIN_RELIABILITY)
            .unwrap()
            .unwrap();
        assert_eq!(r.steps.len(), 1);
        assert_eq!(b.task_finish(t, &lease.token, true, "sent").unwrap().status, "done");
        assert_eq!(b.status().unwrap().seq, 8);
        let v = Body::verify(&d).unwrap();
        assert!(v.checkpoint_matches && !v.torn_tail && v.records == 8);
        // Reads need no lock and see every committed record.
        let ro = Body::open(&d).unwrap();
        assert_eq!(ro.status().unwrap().seq, 8);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn small_checkpoints_are_compact_and_still_verify() {
        // NXDB-58.33c: a small body's checkpoint packs its segments on 64-byte boundaries after a tight manifest.
        let d = tmp("compact");
        let mut b = Body::create(&d).unwrap();
        let s1 = b.observe_tree("mail", &screen("Inbox (12)", &["Compose"])).unwrap();
        let s3 = b.observe_tree("mail", &screen("Compose", &["Send"])).unwrap();
        b.record(&s1.id, &act("click", "button:Compose"), &s3.id, true).unwrap();
        b.fold().unwrap();
        drop(b);
        let cp = d.join(CHECKPOINT_FILE);
        let r = PartitionReader::open(&cp).unwrap();
        assert_eq!(r.manifest().attrs.get("segment_align").map(String::as_str), Some("64"));
        assert_eq!(r.manifest().attrs.get("body_format").map(String::as_str), Some(FORMAT));
        let len = std::fs::metadata(&cp).unwrap().len();
        assert!(len < 12 * 1024, "compact checkpoint is {len} bytes");
        let v = Body::verify(&d).unwrap();
        assert!(v.checkpoint_matches && v.records == 3);
        let b = Body::open(&d).unwrap();
        assert!(b
            .atlas()
            .unwrap()
            .plan(&s1.id, &s3.id, DEFAULT_MIN_RELIABILITY)
            .unwrap()
            .is_some());
        // A manifest that does not fit the tight reserve is refused (the writer then falls back to 4 KiB layout).
        let segs = vec![("atlas/json", vec![b'x'; 64])];
        let c = Ckpt {
            seq: 0,
            head: String::new(),
            t: 0,
            journal_len: 0,
            base_seq: 0,
            base_head: String::new(),
            base_t: 0,
            root: String::new(),
        };
        let other = d.join("tight.nxdbp");
        assert!(write_checkpoint_with(&other, &c, &segs, 16, Some(64)).is_err());
        assert!(!other.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn torn_tail_is_ignored_then_cut_and_tamper_is_refused() {
        let d = tmp("torn");
        let mut b = Body::create(&d).unwrap();
        for i in 0..5 {
            b.task_add(None, &format!("step {i}"), None, 1).unwrap();
        }
        drop(b);
        let jp = d.join(journal_name(0));
        let whole = std::fs::read(&jp).unwrap();
        // A crashed writer left half a line.
        let mut f = OpenOptions::new().append(true).open(&jp).unwrap();
        f.write_all(b"6 99999999999999 abc").unwrap();
        drop(f);
        assert_eq!(Body::open(&d).unwrap().status().unwrap().seq, 5);
        assert!(Body::verify(&d).unwrap().torn_tail);
        let mut b = Body::open_rw(&d).unwrap();
        assert_eq!(std::fs::read(&jp).unwrap(), whole, "the writer cuts the torn line");
        b.task_add(None, "step 5", None, 1).unwrap();
        drop(b);
        assert_eq!(Body::verify(&d).unwrap().records, 6);
        // A changed byte inside a whole record is refused, never cut.
        let mut bytes = std::fs::read(&jp).unwrap();
        let i = bytes.windows(6).position(|w| w == b"step 2").unwrap();
        bytes[i + 5] = b'9';
        std::fs::write(&jp, &bytes).unwrap();
        assert!(Body::open(&d).unwrap_err().contains("hash"));
        assert!(Body::verify(&d).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn fold_trim_and_history_at_a_moment_equal_a_replay() {
        let d = tmp("history");
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        let a = b.observe_tree("app", &screen("A", &["Next"])).unwrap();
        let c = b.observe_tree("app", &screen("B", &["Back"])).unwrap();
        b.record(&a.id, &act("click", "button:Next"), &c.id, true).unwrap();
        let mid = b.status().unwrap().last_t;
        // Later records get a later time.
        std::thread::sleep(Duration::from_millis(3));
        b.record(&a.id, &act("click", "button:Next"), &c.id, false).unwrap();
        b.record(&a.id, &act("click", "button:Next"), &c.id, false).unwrap();
        b.fold().unwrap();
        assert_eq!(b.status().unwrap().tail_records, 0);
        b.task_add(None, "after fold", None, 1).unwrap();
        let then = Body::history_at(&d, mid).unwrap();
        assert_eq!(
            then.atlas()
                .unwrap()
                .edge_counts(&a.id, &act("click", "button:Next"), &c.id)
                .unwrap(),
            (1, 0)
        );
        assert_eq!(then.ledger().unwrap().list().len(), 0);
        // C4 of the findings of 2026-12-22: the counts of a moment before the last fold ended in a panic.
        let st = then.status().unwrap();
        assert_eq!((st.seq, st.folded_seq, st.tail_records), (3, 5, 0));
        let now = Body::open(&d).unwrap();
        assert_eq!(
            now.atlas()
                .unwrap()
                .edge_counts(&a.id, &act("click", "button:Next"), &c.id)
                .unwrap(),
            (1, 2)
        );
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        // Trim: new base, empty journal, old files gone, state unchanged, older history refused.
        b.trim().unwrap();
        drop(b);
        let names: Vec<String> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!names.contains(&journal_name(0)));
        let b = Body::open_rw(&d).unwrap();
        assert_eq!(b.status().unwrap().base_seq, 6);
        assert_eq!(b.ledger().unwrap().list().len(), 1);
        assert!(Body::history_at(&d, mid).unwrap_err().starts_with("history_trimmed"));
        let v = Body::verify(&d).unwrap();
        assert!(v.checkpoint_matches && v.records == 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn checkpoint_that_disagrees_with_the_journal_is_refused_by_verify() {
        let d = tmp("ckpt");
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        b.task_add(None, "one", None, 1).unwrap();
        b.fold().unwrap();
        // Forge a checkpoint with the same chain position but other content.
        let mut f = Faculties::empty();
        f.ledger_mut()
            .unwrap()
            .apply_add(1, None, "forged", None, 1, None, 0)
            .unwrap();
        write_checkpoint(&d.join(CHECKPOINT_FILE), &b.ckpt, &f.segments(false).unwrap()).unwrap();
        drop(b);
        assert!(Body::verify(&d).unwrap_err().contains("replay"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn leases_store_only_a_hash_and_one_writer_at_a_time() {
        let d = tmp("lease");
        let mut b = Body::create(&d).unwrap();
        let t = b.task_add(None, "x", None, 2).unwrap();
        let l = b.task_start(t, 5_000).unwrap();
        let all = std::fs::read(d.join(journal_name(0))).unwrap();
        assert!(
            !all.windows(32).any(|w| w == l.token.as_bytes()),
            "the token is never stored"
        );
        assert_eq!(b.task_finish(t, &"0".repeat(32), true, "").unwrap_err(), "bad_lease");
        assert_eq!(b.task_finish(t, "nope", true, "").unwrap_err(), "bad_lease");
        assert!(Body::open_rw(&d).unwrap_err().contains("another process"));
        // Recovery after the lease expired returns the step to pending.
        assert_eq!(b.task_recover(l.until_ms + 1).unwrap(), 1);
        assert_eq!(b.ledger().unwrap().get(t).unwrap().status, "pending");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for n in [CHECKPOINT_FILE.to_string(), journal_name(0)] {
                assert_eq!(
                    std::fs::metadata(d.join(n)).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn no_screen_text_reaches_the_files() {
        let d = tmp("privacy");
        let mut b = Body::create(&d).unwrap();
        let tree = node(
            "window",
            "Secret Project Falcon",
            vec![
                node("passwordtext", "hunter2hunter2", vec![]),
                node("button", "Wire funds", vec![]),
            ],
        );
        let s = b.observe_tree("bank", &tree).unwrap();
        b.record(&s.id, &act("type", "edit:amount"), &s.id, true).unwrap();
        b.fold().unwrap();
        drop(b);
        for e in std::fs::read_dir(&d).unwrap() {
            let bytes = std::fs::read(e.unwrap().path()).unwrap();
            for needle in ["Falcon", "falcon", "hunter2", "Wire funds"] {
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                    "{needle} leaked"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Rewrites the checkpoint at `cp` with `format` and only the named segments (as an older writer did).
    fn rewrite_checkpoint(cp: &Path, format: &str, names: &[&str], good: &(Ckpt, Vec<(&str, Vec<u8>)>)) {
        let (c, segs) = good;
        let mut w = PartitionWriter::create_replacing(cp, CHUNK, 64 * 1024).unwrap();
        w.set_attr("body_format", format);
        for (k, v) in [
            ("seq", c.seq.to_string()),
            ("head", c.head.clone()),
            ("t", c.t.to_string()),
            ("journal_len", c.journal_len.to_string()),
            ("base_seq", c.base_seq.to_string()),
            ("base_head", c.base_head.clone()),
            ("base_t", c.base_t.to_string()),
        ] {
            w.set_attr(k, &v);
        }
        for (name, bytes) in segs.iter().filter(|(n, _)| names.contains(n)) {
            w.add_segment(
                name,
                SegmentKind::Table,
                BTreeMap::new(),
                &mut &bytes[..],
                bytes.len() as u64,
            )
            .unwrap();
        }
        w.finish().unwrap();
    }

    #[test]
    fn older_checkpoints_still_open_and_the_next_fold_writes_the_current_format() {
        let dir = tmp("v1");
        let mut b = Body::create(&dir).unwrap();
        b.task_add(None, "one", None, 3).unwrap();
        b.fold().unwrap();
        drop(b);
        let cp = dir.join(CHECKPOINT_FILE);
        let good = {
            let (c, f, _) = read_checkpoint(&cp).unwrap();
            let mut segs = f.segments(false).unwrap();
            // v4 held competence as one JSON object (v5: keyed blocks).
            segs.push((
                "competence/json",
                serde_json::to_vec(&f.competence().unwrap().domains).unwrap(),
            ));
            (c, segs)
        };
        // Every older format (v1 atlas + ledger, v2 + code, v3 + skills, v4 + competence as JSON) opens and
        // verifies with exactly its segments; the faculties it lacks start empty.
        let upto = |v: usize| -> Vec<&str> {
            SEGMENTS
                .iter()
                .filter(|(_, since, until)| (*since..=*until).contains(&v))
                .map(|x| x.0)
                .collect()
        };
        for (i, format) in FORMATS[..FORMATS.len() - 1].iter().enumerate() {
            rewrite_checkpoint(&cp, format, &upto(i + 1), &good);
            let b = Body::open(&dir).unwrap();
            assert_eq!(b.ledger().unwrap().progress().pending, 1, "{format}");
            assert!(
                b.code_edits().unwrap().is_empty()
                    && b.skills().unwrap().is_empty()
                    && b.competence().unwrap().domains() == 0
                    && b.waits().unwrap().edges() == 0
                    && b.done().unwrap().types() == 0
            );
            assert!(Body::verify(&dir).is_ok(), "{format}");
        }
        let mut b = Body::open_rw(&dir).unwrap();
        b.task_add(None, "two", None, 3).unwrap();
        b.fold().unwrap();
        drop(b);
        let r = PartitionReader::open(&cp).unwrap();
        assert_eq!(r.manifest().attrs.get("body_format").map(String::as_str), Some(FORMAT));
        for (name, _, until) in SEGMENTS {
            assert_eq!(r.segment(name).is_some(), until == NOW, "{name}");
        }
        drop(r);
        // A checkpoint missing a segment of its version, or holding one of a later version, is refused (no silent
        // loss of a faculty, no data an older reader would drop).
        let good = {
            let (c, f, _) = read_checkpoint(&cp).unwrap();
            (c, f.segments(false).unwrap())
        };
        let all = upto(FORMATS.len());
        // The last format with fewer segments (NXDB-58.11b: v8 holds the same segments as v9, only written as KB2).
        let newest = SEGMENTS.iter().map(|x| x.1).max().unwrap();
        let previous = FORMATS[newest - 2];
        rewrite_checkpoint(&cp, FORMAT, &all[..all.len() - 1], &good);
        assert!(Body::open(&dir).is_err());
        rewrite_checkpoint(&cp, previous, &all, &good);
        assert!(Body::open(&dir).is_err());
        rewrite_checkpoint(&cp, "nxdb-embodied-v99", &all, &good);
        assert!(Body::open(&dir).is_err());
        rewrite_checkpoint(&cp, FORMAT, &all, &good);
        assert!(
            Body::open(&dir).is_ok(),
            "the same segments under the right format open again"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NXDB-58.11b: a v8 body (keyed faculties as KB2 blocks with a flat index) opens, answers keyed reads before
    /// any decode exactly as the v9 (KB4) body it was made from, verifies, and its next fold writes v9 with KB4.
    #[test]
    fn a_v8_body_with_flat_keyed_blocks_still_reads_and_folds_to_paged_blocks() {
        let d = tmp("v8-kb2");
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        let now = 1_800_000_000_000i64;
        for i in 0..600 {
            b.trail_touch_at(&format!("s{}", i % 7), &format!("file:f/{}", i % 97), now + i)
                .unwrap();
            b.wait_observe("mail", &format!("click:{}", i % 41), 10 + (i % 300) as u32)
                .unwrap();
            b.competence_record_at(&format!("app:d{}", i % 33), i % 3 != 0, 1, now + i)
                .unwrap();
        }
        for i in 0..50 {
            b.done_register(&exit_zero(&format!("t-{i}"))).unwrap();
        }
        b.fold().unwrap();
        drop(b);
        let answers = |b: &Body| {
            let mut out = Vec::new();
            for i in [0, 5, 96, 200] {
                out.push(format!(
                    "{:?}",
                    b.trail_recall_at(&format!("file:f/{i}"), None, 20, now + 700).unwrap()
                ));
            }
            for i in [0, 40, 99] {
                out.push(format!(
                    "{:?}",
                    b.wait_recommend("mail", &format!("click:{i}")).unwrap()
                ));
            }
            for i in [0, 32, 50] {
                out.push(format!(
                    "{:?}",
                    b.competence_assess_at(&format!("app:d{i}"), now + 700).unwrap()
                ));
            }
            for i in [0, 49, 77] {
                out.push(format!("{:?}", b.done_rules(&format!("t-{i}")).unwrap()));
            }
            out
        };
        let want = answers(&Body::open(&d).unwrap());
        let cp = d.join(CHECKPOINT_FILE);
        let (c, f, _) = read_checkpoint(&cp).unwrap();
        // The v8 encodings: KB2 for competence, waits and done; KB2 with the trails counts entry alone.
        let segs: Vec<(&'static str, Vec<u8>)> = f
            .segments(false)
            .unwrap()
            .into_iter()
            // A v8 checkpoint has no records segment (NXDB-58.0c).
            .filter(|(name, _)| *name != "records/kb")
            .map(|(name, bytes)| {
                if !name.ends_with("/kb") {
                    return (name, bytes);
                }
                assert_eq!(&bytes[..8], body_kb::KB_MAGIC_V4, "{name} is written paged");
                let m: BTreeMap<String, serde_json::Value> = body_kb::decode_all(&bytes, 1 << 20, 4096).unwrap();
                let flat = if name == "trails/kb" {
                    body_kb::encode_split(&m, &|k| k == body_trails::META_KEY).unwrap()
                } else {
                    body_kb::encode(&m).unwrap()
                };
                assert_eq!(&flat[..8], body_kb::KB_MAGIC);
                (name, flat)
            })
            .collect();
        drop(f);
        let mut w = PartitionWriter::create_replacing(&cp, CHUNK, 64 * 1024).unwrap();
        w.set_attr("body_format", FORMAT_V8);
        for (k, v) in [
            ("seq", c.seq.to_string()),
            ("head", c.head.clone()),
            ("t", c.t.to_string()),
            ("journal_len", c.journal_len.to_string()),
            ("base_seq", c.base_seq.to_string()),
            ("base_head", c.base_head.clone()),
            ("base_t", c.base_t.to_string()),
        ] {
            w.set_attr(k, &v);
        }
        for (name, bytes) in &segs {
            let attrs: BTreeMap<String, String> = body_kb::index_digest(bytes)
                .map(|x| (body_kb::KB_INDEX_ATTR.to_string(), x))
                .into_iter()
                .collect();
            w.add_segment(name, SegmentKind::Table, attrs, &mut &bytes[..], bytes.len() as u64)
                .unwrap();
        }
        w.finish().unwrap();
        let old = Body::open(&d).unwrap();
        assert_eq!(answers(&old), want, "keyed reads of flat blocks");
        assert_eq!(
            old.fac.0.loaded(),
            [false; NFAC],
            "answered from blocks, nothing decoded"
        );
        drop(old);
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        let mut w = Body::open_rw(&d).unwrap();
        w.trail_touch_at("s0", "file:f/1", now + 800).unwrap();
        w.fold().unwrap();
        drop(w);
        let r = PartitionReader::open(&cp).unwrap();
        assert_eq!(r.manifest().attrs.get("body_format").map(String::as_str), Some(FORMAT));
        for name in ["competence/kb", "trails/kb", "waits/kb", "done/kb"] {
            let seg = r.lazy_segment(name).unwrap();
            assert_eq!(
                &seg.read_unverified(0, 8).unwrap()[..],
                &body_kb::KB_MAGIC_V4[..],
                "{name}"
            );
        }
        drop(r);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn refused_writes_leave_no_record_and_read_only_refuses_writes() {
        let d = tmp("refuse");
        let mut b = Body::create(&d).unwrap();
        let a = b.observe_tree("one", &screen("A", &[])).unwrap();
        let c = b.observe_tree("two", &screen("B", &[])).unwrap();
        assert_eq!(
            b.record(&a.id, &act("click", "x"), &c.id, true).unwrap_err(),
            "cross_app"
        );
        assert_eq!(b.record(&a.id, &act("rm", "x"), &a.id, true).unwrap_err(), "bad_action");
        let t1 = b.task_add(None, "a", None, 1).unwrap();
        let t2 = b.task_add(None, "b", None, 1).unwrap();
        b.task_dep(t2, t1).unwrap();
        assert_eq!(b.task_dep(t1, t2).unwrap_err(), "cycle");
        assert_eq!(b.status().unwrap().seq, 5);
        drop(b);
        let mut ro = Body::open(&d).unwrap();
        assert_eq!(ro.task_add(None, "c", None, 1).unwrap_err(), "read_only");
        assert!(Body::verify(&d).unwrap().records == 5);
        let _ = std::fs::remove_dir_all(&d);
    }

    fn step(item: &str, note: Option<&str>) -> TrailStep {
        TrailStep {
            item: item.into(),
            note: note.map(str::to_string),
        }
    }

    /// A body with every faculty filled: two atlas states and an edge proven 3 times, a skill over it, two tasks,
    /// competence outcomes, two linked items, a named trail, two settle times and a done type (task two has it).
    /// Folded; returns (dir, skill start state).
    fn full_body(name: &str) -> (PathBuf, String) {
        let d = tmp(name);
        let mut b = Body::create(&d).unwrap();
        let s1 = b.observe_tree("mail", &screen("Inbox", &["Compose"])).unwrap();
        let s2 = b.observe_tree("mail", &screen("Compose", &["Send"])).unwrap();
        for _ in 0..6 {
            b.record(&s1.id, &act("click", "button:Compose"), &s2.id, true).unwrap();
        }
        b.skill_compile("open_compose", &s1.id, &s2.id, 3).unwrap();
        b.done_register(&exit_zero("patch-file")).unwrap();
        b.task_add(None, "one", None, 3).unwrap();
        b.task_add_typed(None, "two", None, 3, Some("patch-file")).unwrap();
        b.competence_record("app:mail", true).unwrap();
        b.competence_record("tool:send", false).unwrap();
        b.trail_touch_at("w", "symbol:src/a.rs:f", 1_700_000_000_000).unwrap();
        b.trail_touch_at("w", "file:docs/a.md", 1_700_000_000_001).unwrap();
        b.trail_save("t1", "how", &[step("file:docs/a.md", Some("why"))])
            .unwrap();
        b.wait_observe("mail", "click:button:Compose", 120).unwrap();
        b.wait_observe("mail", "click:button:Compose", 180).unwrap();
        b.fold().unwrap();
        (d, s1.id)
    }

    #[test]
    fn open_decodes_a_faculty_only_when_it_is_used() {
        let (d, _) = full_body("lazy");
        let eager = Body::open(&d).unwrap().status().unwrap();
        let b = Body::open(&d).unwrap();
        assert_eq!(b.fac.0.loaded(), [false; NFAC], "open decodes nothing");
        assert_eq!(b.skills().unwrap().len(), 1);
        assert_eq!(
            b.fac.0.loaded(),
            [false, false, false, true, false, false, false, false, false],
            "a skill list never decodes the atlas"
        );
        assert!(b.competence_assess("app:mail").unwrap().total > 0.0);
        assert_eq!(
            b.fac.0.loaded(),
            [false, false, false, true, false, false, false, false, false],
            "one domain is read from its block"
        );
        assert_eq!(b.status().unwrap(), eager, "lazy answers equal eager ones");
        assert_eq!(b.fac.0.loaded(), [true; NFAC]);
        // Debug names what is decoded, never the content.
        assert!(format!("{b:?}").contains("Faculties(decoded [true, true, true, true, true, true, true, true, true])"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_damaged_segment_fails_only_where_it_is_used_and_every_time() {
        let (d, _) = full_body("lazy-damage");
        let cp = d.join(CHECKPOINT_FILE);
        let off = PartitionReader::open(&cp)
            .unwrap()
            .segment("atlas/json")
            .unwrap()
            .offset;
        let mut bytes = std::fs::read(&cp).unwrap();
        bytes[off as usize + 1] ^= 0x20;
        std::fs::write(&cp, &bytes).unwrap();
        let b = Body::open(&d).unwrap();
        assert_eq!(
            b.ledger().unwrap().progress().pending,
            2,
            "the ledger does not need the atlas"
        );
        assert_eq!(b.skills().unwrap().len(), 1);
        for _ in 0..2 {
            assert!(
                b.atlas().unwrap_err().starts_with("body_damaged"),
                "fails on every use, never empty"
            );
        }
        assert!(b.status().is_err());
        assert!(b.skill_suggest("mail", 1).is_err());
        drop(b);
        // A writer may still add tasks, but a fold refuses to carry the damaged bytes on (fail closed).
        let mut w = Body::open_rw(&d).unwrap();
        w.task_add(None, "three", None, 1).unwrap();
        assert!(w.fold().unwrap_err().starts_with("body_damaged"));
        drop(w);
        assert!(Body::verify(&d).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_fold_that_copies_unused_faculties_equals_a_decoded_fold() {
        let (d, _) = full_body("lazy-fold");
        let mut w = Body::open_rw(&d).unwrap();
        w.competence_record("app:mail", true).unwrap();
        w.fold().unwrap();
        assert_eq!(
            w.fac.0.loaded(),
            [false, false, false, false, true, false, false, false, false],
            "only the changed faculty decoded"
        );
        drop(w);
        let copied = read_checkpoint(&d.join(CHECKPOINT_FILE)).unwrap();
        let decoded = copied.1.segments(false).unwrap();
        assert_eq!(
            copied.1.segments(true).unwrap(),
            decoded,
            "copied bytes equal a decode and encode"
        );
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tail_records_wait_for_their_faculty_and_equal_an_eager_replay() {
        let (d, s1) = full_body("lazy-tail");
        {
            let mut w = Body::open_rw(&d).unwrap();
            w.set_auto_fold(0);
            let s3 = w.observe_tree("mail", &screen("Sent", &["Back"])).unwrap();
            w.record(&s1, &act("click", "button:Send"), &s3.id, true).unwrap();
            w.task_add(None, "three", None, 1).unwrap();
            w.competence_record("app:mail", true).unwrap();
            w.skill_forget("open_compose").unwrap();
        }
        let b = Body::open(&d).unwrap();
        assert_eq!(b.fac.0.loaded(), [false; NFAC], "tail records are not applied at open");
        assert_eq!(b.seq - b.ckpt.seq, 5);
        assert!(
            b.skills().unwrap().is_empty(),
            "a deferred forget is applied on first use"
        );
        assert_eq!(
            b.fac.0.loaded(),
            [false, false, false, true, false, false, false, false, false]
        );
        assert_eq!(b.ledger().unwrap().progress().pending, 3);
        let lazy = b.status().unwrap();
        // The same body replayed record by record (history at the end of time) gives the same state.
        let eager = Body::history_at(&d, u64::MAX).unwrap().status().unwrap();
        assert_eq!(
            (lazy.atlas, lazy.tasks, lazy.skills, lazy.competence_domains),
            (eager.atlas, eager.tasks, eager.skills, eager.competence_domains)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_tail_record_that_breaks_a_rule_fails_where_it_is_used() {
        let (d, _) = full_body("lazy-badtail");
        let b = Body::open(&d).unwrap();
        // A well-chained record whose operation the ledger refuses (unknown tasks): only a forger writes this.
        let op = serde_json::to_string(&Op::TaskDep { task: 98, needs: 99 }).unwrap();
        let (seq, t) = (b.seq + 1, b.last_t + 1);
        let h = record_hash(seq, t, &b.head, &op);
        let line = format!("{seq} {t} {} {h} {op}\n", b.head);
        drop(b);
        let jp = d.join(journal_name(0));
        let mut f = OpenOptions::new().append(true).open(&jp).unwrap();
        f.write_all(line.as_bytes()).unwrap();
        drop(f);
        let b = Body::open(&d).unwrap();
        assert_eq!(b.skills().unwrap().len(), 1, "other faculties still answer");
        for _ in 0..2 {
            assert!(b.ledger().unwrap_err().starts_with("body_damaged"));
        }
        assert!(Body::verify(&d).unwrap_err().contains("breaks a faculty rule"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A folded body with 300 competence domains of 30 outcomes each (about 70 small blocks).
    fn competence_body(name: &str) -> PathBuf {
        let d = tmp(name);
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        for i in 0..9_000i64 {
            let dom = format!("app:d{:03}", i % 300);
            b.competence_record_at(&dom, i % 3 != 0, 1 + (i % 4) as u32, 1_700_000_000_000 + i * 60_000)
                .unwrap();
        }
        b.fold().unwrap();
        d
    }

    #[test]
    fn one_domain_is_read_from_its_block_and_equals_a_full_decode() {
        let d = competence_body("kb-read");
        let now = 1_700_000_000_000 + 9_000 * 60_000;
        let eager = Body::open(&d).unwrap();
        let all: Vec<Assessment> = (0..300)
            .map(|i| {
                eager
                    .fac
                    .0
                    .competence()
                    .unwrap()
                    .assess_at(&format!("app:d{i:03}"), now, eager.half_life_ms)
                    .unwrap()
            })
            .collect();
        let b = Body::open(&d).unwrap();
        for (i, want) in all.iter().enumerate() {
            let got = b.competence_assess_at(&format!("app:d{i:03}"), now).unwrap();
            assert_eq!(
                (got.successes.to_bits(), got.total.to_bits(), got.advice),
                (want.successes.to_bits(), want.total.to_bits(), want.advice)
            );
        }
        assert_eq!(
            b.competence_assess_at("app:none", now).unwrap().total,
            0.0,
            "an unknown domain is no evidence"
        );
        assert_eq!(b.competence_assess_at("no-colon", now).unwrap_err(), "bad_domain");
        assert_eq!(b.fac.0.loaded(), [false; NFAC], "no faculty decoded for keyed reads");
        // Tail records for a domain count in a keyed read, as in a replay.
        {
            let mut w = Body::open_rw(&d).unwrap();
            w.set_auto_fold(0);
            w.competence_record_at("app:d007", false, 1000, now).unwrap();
            w.competence_record_at("app:new", true, 5, now).unwrap();
        }
        let b = Body::open(&d).unwrap();
        let replay = Body::history_at(&d, u64::MAX).unwrap();
        for dom in ["app:d007", "app:new", "app:d008"] {
            let (k, r) = (
                b.competence_assess_at(dom, now).unwrap(),
                replay.competence_assess_at(dom, now).unwrap(),
            );
            assert_eq!(
                (k.successes.to_bits(), k.total.to_bits()),
                (r.successes.to_bits(), r.total.to_bits()),
                "{dom}"
            );
        }
        assert!(!b.fac.0.competence.is_loaded());
        // After a full decode the faculty answers, with the same numbers.
        let r1 = b.competence_report().unwrap();
        assert!(b.fac.0.competence.is_loaded());
        assert_eq!(r1.len(), 301);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_damaged_block_fails_only_the_domains_it_holds() {
        let d = competence_body("kb-damage");
        let cp = d.join(CHECKPOINT_FILE);
        let seg = PartitionReader::open(&cp)
            .unwrap()
            .segment("competence/kb")
            .unwrap()
            .clone();
        // Damage the last block: its chunk no longer matches its hash.
        let mut bytes = std::fs::read(&cp).unwrap();
        let at = (seg.offset + seg.length - 3) as usize;
        bytes[at] ^= 0x01;
        std::fs::write(&cp, &bytes).unwrap();
        let b = Body::open(&d).unwrap();
        assert!(
            b.competence_assess("app:d000").is_ok(),
            "a block in an intact chunk still answers"
        );
        assert!(b.competence_assess("app:d299").unwrap_err().starts_with("body_damaged"));
        assert!(b.competence_report().unwrap_err().starts_with("body_damaged"));
        assert!(Body::verify(&d).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_v4_competence_checkpoint_opens_and_folds_into_keyed_blocks() {
        let d = competence_body("kb-v4");
        let cp = d.join(CHECKPOINT_FILE);
        let now = 1_700_000_000_000 + 9_000 * 60_000;
        let want = Body::open(&d).unwrap().competence_assess_at("app:d042", now).unwrap();
        let (c, f, _) = read_checkpoint(&cp).unwrap();
        let mut segs = f.segments(false).unwrap();
        segs.push((
            "competence/json",
            serde_json::to_vec(&f.competence().unwrap().domains).unwrap(),
        ));
        drop(f);
        rewrite_checkpoint(
            &cp,
            FORMAT_V4,
            &[
                "atlas/json",
                "ledger/json",
                "code/json",
                "skills/json",
                "competence/json",
            ],
            &(c, segs),
        );
        let b = Body::open(&d).unwrap();
        assert_eq!(
            b.competence_assess_at("app:d042", now).unwrap().total.to_bits(),
            want.total.to_bits()
        );
        assert!(b.fac.0.competence.is_loaded(), "a v4 segment is decoded whole");
        assert!(Body::verify(&d).is_ok());
        drop(b);
        let mut w = Body::open_rw(&d).unwrap();
        w.competence_record_at("app:d001", true, 1, now).unwrap();
        w.fold().unwrap();
        drop(w);
        let r = PartitionReader::open(&cp).unwrap();
        assert_eq!(r.manifest().attrs.get("body_format").map(String::as_str), Some(FORMAT));
        assert!(r.segment("competence/kb").is_some() && r.segment("competence/json").is_none());
        drop(r);
        let b = Body::open(&d).unwrap();
        assert_eq!(
            b.competence_assess_at("app:d042", now).unwrap().total.to_bits(),
            want.total.to_bits()
        );
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_tail_of_big_records_folds_before_the_record_count() {
        let d = tmp("fold-bytes");
        let mut b = Body::create(&d).unwrap();
        let title = "t".repeat(400);
        let mut folded_at = None;
        for i in 0..1_000u64 {
            b.task_add(None, &title, None, 1).unwrap();
            let st = b.status().unwrap();
            if st.tail_records == 0 {
                folded_at = Some((i + 1, st.journal_bytes));
                break;
            }
        }
        let (records, bytes) = folded_at.expect("folded by bytes");
        assert!(
            records < DEFAULT_AUTO_FOLD && bytes >= AUTO_FOLD_MIN_BYTES,
            "{records} records, {bytes} bytes"
        );
        // Off means off: auto-fold 0 never folds, by records or by bytes.
        b.set_auto_fold(0);
        for _ in 0..200 {
            b.task_add(None, &title, None, 1).unwrap();
        }
        assert_eq!(b.status().unwrap().tail_records, 200);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-58.5d: the cheapest read the body can serve sets the fold rule (every tail mix, with and without keyed
    /// data in the checkpoint). NXDB-58.5e: a tail index that covers every keyed faculty with tail records lifts
    /// competence, waits and done bodies to the whole-read rules, capped at what an index covers; without an index
    /// every mix keeps the NXDB-58.5d rule.
    #[test]
    fn the_cheapest_read_sets_the_fold_rule() {
        let whole = (AUTO_FOLD_WHOLE_MIN_BYTES, AUTO_FOLD_WHOLE_SHARE, u64::MAX);
        let skills = (AUTO_FOLD_SKILLS_MIN_BYTES, AUTO_FOLD_SKILLS_SHARE, u64::MAX);
        let keyed = (AUTO_FOLD_MIN_BYTES, AUTO_FOLD_CHECKPOINT_SHARE, u64::MAX);
        let capped = |r: (u64, u64, u64)| (r.0, r.1, MAX_DEFERRED_BYTES);
        let (comp, trails, waits, done) = (
            (1 as Facs) << COMPETENCE_FAC,
            (1 as Facs) << TRAILS_FAC,
            (1 as Facs) << WAITS_FAC,
            (1 as Facs) << DONE_FAC,
        );
        let (ledger, skill) = ((1 as Facs) << 1, (1 as Facs) << SKILLS_FAC);
        // Without a tail index: the NXDB-58.5d rule for every tail mix.
        for facs in 0..(1 as Facs) << NFAC {
            let want = if facs & 0xf0 != 0 {
                keyed
            } else if facs & skill != 0 {
                skills
            } else {
                whole
            };
            assert_eq!(fold_rule(facs, 0, None), want, "{facs:08b}");
            assert_eq!(fold_rule(facs, comp, None), keyed, "{facs:08b}");
            // Trails data or records: the NXDB-58.11d rule whatever the index covers.
            assert_eq!(fold_rule(facs, trails, Some(KEYED_FACULTIES)), keyed, "{facs:08b}");
            assert_eq!(fold_rule(facs | trails, 0, Some(KEYED_FACULTIES)), keyed, "{facs:08b}");
        }
        // No keyed data anywhere: the index changes nothing.
        assert_eq!(fold_rule(ledger, 0, Some(0)), whole);
        assert_eq!(fold_rule(ledger | skill, 0, Some(KEYED_FACULTIES)), skills);
        // Keyed data only in the checkpoint: an index (covering nothing) lets readers skip a ledger tail.
        assert_eq!(fold_rule(ledger, done, Some(0)), capped(whole));
        assert_eq!(fold_rule(ledger | skill, comp | waits, Some(0)), capped(skills));
        // Keyed records in the tail: loose only when the index covers each keyed faculty with records.
        assert_eq!(fold_rule(comp, comp, Some(comp)), capped(whole));
        assert_eq!(
            fold_rule(comp | waits | done | ledger, 0, Some(comp | waits | done)),
            capped(whole)
        );
        assert_eq!(fold_rule(comp | waits, 0, Some(comp)), keyed);
        assert_eq!(fold_rule(comp, done, Some(0)), keyed);
        // The faculty numbers behind the bits.
        assert_eq!(KEYED_FACULTIES, 0xf0);
        assert_eq!(faculty_of(&Op::SkillForget { name: "s".into() }), SKILLS_FAC);
        assert_eq!(
            [
                faculty_of(&Op::CompetenceRecord {
                    domain: "a:b".into(),
                    ok: true,
                    weight: 1,
                    at: 0
                }),
                faculty_of(&Op::TrailEnd { session: "s".into() }),
                faculty_of(&Op::WaitObserve {
                    app: "a".into(),
                    edge: "e".into(),
                    ms: 1
                }),
            ],
            [COMPETENCE_FAC, TRAILS_FAC, WAITS_FAC]
        );
        assert!(keyed.0 < skills.0 && skills.0 < whole.0 && keyed.1 > skills.1 && skills.1 > whole.1);
    }

    /// NXDB-58.5d: a tail of whole-read records (ledger here) in a body without keyed data waits for the looser
    /// rule; once the body holds a competence outcome the tighter 58.5c rule holds, in the tail, after the fold
    /// that carries it into the checkpoint, and after the writer opens again (tail index off, as NXDB-58.5d ran).
    /// NXDB-58.5e: with the tail index on (the default) the competence body keeps the looser rule throughout; a writer
    /// that cannot index the competence record in its tail (it came before this writer opened and the faculty was
    /// never decoded) keeps the tight rule until a fold.
    #[test]
    fn a_tail_of_whole_read_records_folds_later_than_one_with_a_keyed_record() {
        let title = "t".repeat(400);
        // Adds tasks until the writer folds on its own; returns the tail bytes it folded at (no faculty decoded).
        let until_fold = |b: &mut Body| {
            let from = b.journal_len;
            for _ in 0..1_000 {
                b.task_add(None, &title, None, 1).unwrap();
                if b.seq == b.ckpt.seq {
                    return b.journal_len - from;
                }
            }
            panic!("no fold");
        };
        let comp = (1 as Facs) << COMPETENCE_FAC;
        // A fold lands on the first record past the limit (a task record is about 500 bytes).
        let tight = AUTO_FOLD_MIN_BYTES..AUTO_FOLD_MIN_BYTES + 1024;
        let loose = AUTO_FOLD_WHOLE_MIN_BYTES..AUTO_FOLD_WHOLE_MIN_BYTES + 1024;
        for index in [false, true] {
            let d = tmp(&format!("fold-rule-{index}"));
            let mut b = Body::create(&d).unwrap();
            b.set_tail_index(index);
            assert_eq!(b.keyed_data, 0);
            let whole = until_fold(&mut b);
            assert!(loose.contains(&whole), "{whole} bytes");
            assert_eq!(b.keyed_data, 0);
            // The checkpoint now holds ~70 KB of tasks: the tight rule is 16 KiB, the loose one 64 KiB.
            let want = if index { &loose } else { &tight };
            let j = b.journal_len;
            b.competence_record("app:mail", true).unwrap();
            // The tail the fold took holds the outcome record too.
            let keyed = b.journal_len - j + until_fold(&mut b);
            assert!(want.contains(&keyed), "index {index}: {keyed} bytes");
            assert_eq!(b.keyed_data, comp);
            // Ledger records only from here, but the checkpoint holds the outcome.
            let again = until_fold(&mut b);
            assert!(want.contains(&again), "index {index}: {again} bytes");
            drop(b);
            let mut b = Body::open_rw(&d).unwrap();
            b.set_tail_index(index);
            assert_eq!(b.keyed_data, comp);
            let reopened = until_fold(&mut b);
            assert!(want.contains(&reopened), "index {index}: {reopened} bytes");
            drop(b);
            assert!(Body::verify(&d).unwrap().checkpoint_matches);
            let _ = std::fs::remove_dir_all(&d);
        }
        let d = tmp("fold-rule-untracked");
        let mut b = Body::create(&d).unwrap();
        b.competence_record("app:mail", true).unwrap();
        drop(b);
        let mut b = Body::open_rw(&d).unwrap();
        assert!(!b.fac.0.competence.is_loaded());
        assert_eq!(b.fold_limit(), AUTO_FOLD_MIN_BYTES);
        // The outcome record is in the tail already.
        let first = b.journal_len - b.ckpt.journal_len + until_fold(&mut b);
        assert!(tight.contains(&first), "{first} bytes");
        // The fold decoded the faculty: from here its changes are tracked.
        assert!(b.fac.0.competence.is_loaded());
        assert_eq!(b.fold_limit(), AUTO_FOLD_WHOLE_MIN_BYTES);
        assert!(loose.contains(&until_fold(&mut b)));
        drop(b);
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-58.5d: a fold keeps the bytes it wrote for every decoded faculty and copies them at the next fold
    /// while that faculty has not changed; a change drops only its own copy, and the checkpoint still equals a
    /// replay of the journal.
    #[test]
    fn a_fold_copies_the_encoding_of_a_faculty_that_did_not_change() {
        let d = tmp("fold-clean");
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        b.observe_tree("mail", &screen("Inbox (12)", &["Compose"])).unwrap();
        b.task_add(None, "write", None, 1).unwrap();
        b.fold().unwrap();
        let clean = |b: &Body| b.fac.0.clean.iter().map(Option::is_some).collect::<Vec<_>>();
        // Atlas and ledger were decoded by the writes; nothing else was, so nothing else is kept.
        assert_eq!(clean(&b), [true, true, false, false, false, false, false, false, false]);
        let atlas = b.fac.0.clean[0].clone();
        b.task_add(None, "read", None, 1).unwrap();
        assert_eq!(clean(&b)[..2], [true, false]);
        b.fold().unwrap();
        // The atlas bytes were copied, and they equal a fresh encoding of every faculty.
        assert_eq!(b.fac.0.clean[0], atlas);
        assert!(b.fac.0.segments(true).unwrap() == b.fac.0.segments(false).unwrap());
        b.observe_tree("mail", &screen("Compose", &["Send"])).unwrap();
        assert_eq!(clean(&b)[..2], [false, true]);
        b.fold().unwrap();
        assert!(b.fac.0.segments(true).unwrap() == b.fac.0.segments(false).unwrap());
        drop(b);
        let v = Body::verify(&d).unwrap();
        assert!(v.checkpoint_matches);
        let b = Body::open(&d).unwrap();
        assert_eq!(b.ledger().unwrap().tasks.len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Appends one well-chained journal line carrying operation text `op` exactly as given (any valid JSON a
    /// forger or another writer might write).
    fn append_line(d: &Path, op: &str) {
        let b = Body::open(d).unwrap();
        let (seq, t) = (b.seq + 1, b.last_t + 1);
        let h = record_hash(seq, t, &b.head, op);
        let line = format!("{seq} {t} {} {h} {op}\n", b.head);
        drop(b);
        let mut f = OpenOptions::new().append(true).open(d.join(journal_name(0))).unwrap();
        f.write_all(line.as_bytes()).unwrap();
    }

    /// NXDB-58.0b: a record hash spelt in base64url decodes to the same digest, has exactly one spelling, and
    /// nothing else decodes.
    #[test]
    fn a_line_v2_hash_has_one_spelling() {
        let mut x: u64 = 0x5eed_0b0b_cafe_f00d;
        for _ in 0..500 {
            let mut d = [0u8; 32];
            for b in &mut d {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = x as u8;
            }
            let s = hash_b64(&d);
            assert_eq!(s.len(), HASH_B64_LEN);
            assert!(s.bytes().all(|c| B64URL.contains(&c)));
            assert_eq!(hash_from_b64(s.as_bytes()), Some(d));
            assert_eq!(hex_array(&d), hex(&d).as_bytes());
            // The last character carries two spare bits: any other value of them is refused.
            let last = B64URL.iter().position(|&c| c == s.as_bytes()[42]).unwrap();
            for spare in 1..4 {
                let mut t = s.clone().into_bytes();
                t[42] = B64URL[(last & !3) | spare];
                assert_eq!(hash_from_b64(&t), None);
            }
        }
        let good = hash_b64(&[7u8; 32]);
        for bad in [
            format!("{good}="),
            good[..42].to_string(),
            good.replacen(&good[..1], "+", 1),
            good.replacen(&good[..1], "/", 1),
            good.replacen(&good[..1], " ", 1),
            good.replacen(&good[..1], "=", 1),
        ] {
            assert_eq!(hash_from_b64(bad.as_bytes()), None, "{bad}");
        }
    }

    /// NXDB-58.0b: a writer writes journal lines v2 (`<seq> <t> <h> <op>`, about 40 % smaller); v1 lines in the
    /// same journal (an older writer's, or any appended one) still chain and read; every way of breaking a v2 line
    /// is caught as for v1.
    #[test]
    fn journal_lines_v2_chain_as_v1_and_both_read() {
        let d = tmp("lines-v2");
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        for i in 0..20u32 {
            b.wait_observe("mail", &format!("e{}", i % 3), 100 + i).unwrap();
        }
        drop(b);
        // A v1 line in the middle, then v2 lines again.
        append_line(
            &d,
            &serde_json::to_string(&Op::WaitObserve {
                app: "mail".into(),
                edge: "e9".into(),
                ms: 77,
            })
            .unwrap(),
        );
        let mut b = Body::open_rw(&d).unwrap();
        b.set_auto_fold(0);
        b.wait_observe("mail", "e9", 88).unwrap();
        b.task_add(None, "one", None, 2).unwrap();
        drop(b);
        let jp = d.join(journal_name(0));
        let text = std::fs::read_to_string(&jp).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 23);
        for (i, l) in lines.iter().enumerate() {
            let f: Vec<&str> = l.splitn(4, ' ').collect();
            if i == 20 {
                assert!(is_hex64(f[2]), "the appended v1 line");
            } else {
                assert_eq!(f[2].len(), HASH_B64_LEN, "line {i} is v2");
                assert!(f[3].starts_with('{'));
            }
        }
        let v = Body::verify(&d).unwrap();
        assert_eq!(v.records, 23);
        let b = Body::open(&d).unwrap();
        assert_eq!(b.waits().unwrap().edges.get("mail\ne9").map(|q| q.len()), Some(2));
        assert_eq!(b.ledger().unwrap().tasks.len(), 1);
        // The heads the chain carries are hex, whatever the lines spelt.
        assert!(is_hex64(&b.head));
        let full = Body::history_at(&d, u64::MAX).unwrap();
        assert_eq!((full.seq, &full.head), (b.seq, &b.head));
        drop(b);
        // Breaking the last (v2) line: each change is caught at open and by verify.
        let last = *lines.last().unwrap();
        let f: Vec<&str> = last.splitn(4, ' ').collect();
        let (sq, t, h, op) = (f[0], f[1], f[2], f[3]);
        let flip = |c: char| if c == 'A' { 'B' } else { 'A' };
        let first: String = flip(h.chars().next().unwrap()).to_string() + &h[1..];
        let spare = {
            let k = B64URL.iter().position(|&c| c == h.as_bytes()[42]).unwrap();
            format!("{}{}", &h[..42], B64URL[k ^ 1] as char)
        };
        let next_t = (t.parse::<u64>().unwrap() + 1).to_string();
        let cases = [
            (format!("{sq} {t} {first} {op}"), "does not match its hash"),
            (
                format!("{sq} {t} {h} {}", op.replacen("one", "two", 1)),
                "does not match its hash",
            ),
            (format!("{sq} {next_t} {h} {op}"), "does not match its hash"),
            (format!("{sq} {t} {spare} {op}"), "is damaged"),
            (format!("{sq} {t} {h}= {op}"), "is damaged"),
            // Upper case: another digest, or spare bits set (either way refused).
            (
                format!("{sq} {t} {} {op}", h.to_uppercase()),
                "does not match its hash|is damaged",
            ),
            (
                format!("{} {t} {h} {op}", lines.len() + 5),
                "does not continue the chain",
            ),
            (format!("{sq} {t} {h}"), "is damaged"),
        ];
        let head: String = lines[..lines.len() - 1].iter().map(|l| format!("{l}\n")).collect();
        for (line, why) in cases {
            std::fs::write(&jp, format!("{head}{line}\n")).unwrap();
            let e = Body::open(&d).err().unwrap_or_default();
            assert!(why.split('|').any(|w| e.contains(w)), "{line}: {e}");
            assert!(Body::verify(&d).is_err(), "{line}");
        }
        std::fs::write(&jp, &text).unwrap();
        assert_eq!(Body::verify(&d).unwrap().records, 23);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn every_operation_tag_names_its_faculty() {
        // One of each operation; the match below has no catch-all, so a new operation must be added here.
        let ops = vec![
            Op::AtlasState {
                id: "s".into(),
                app: "a".into(),
                source: "tree".into(),
                dhash: Some(1),
                nodes: 1,
                a11y: None,
            },
            Op::AtlasEdge {
                from: "a".into(),
                action: "click|b".into(),
                to: "c".into(),
                ok: true,
            },
            Op::AtlasLabel {
                id: "s".into(),
                label: "l".into(),
            },
            Op::TaskAdd {
                id: 1,
                parent: Some(2),
                title: "t".into(),
                check: None,
                max_attempts: 1,
                done_type: Some("patch-file".into()),
            },
            Op::TaskDep { task: 1, needs: 2 },
            Op::TaskStart {
                id: 1,
                lease: "l".into(),
                until: 2,
            },
            Op::TaskFinish {
                id: 1,
                lease: "l".into(),
                ok: true,
                result: "r".into(),
            },
            Op::TaskRecover { ids: vec![1], now: 2 },
            Op::CodeEdit {
                id: 1,
                root: "r".into(),
                path: "p".into(),
                handle: "h".into(),
                before_sha: "b".into(),
                after_sha: "a".into(),
                before_len: 1,
            },
            Op::CodeUndo { id: 1 },
            Op::SkillAdd {
                name: "n".into(),
                app: "a".into(),
                start_state: "s".into(),
                goal_state: "g".into(),
                steps: vec![],
                params: vec![],
                peer: true,
                intent: None,
            },
            Op::SkillCount {
                name: "n".into(),
                ok: true,
            },
            Op::SkillForget { name: "n".into() },
            Op::CompetenceRecord {
                domain: "app:x".into(),
                ok: true,
                weight: 1,
                at: 1,
            },
            Op::TrailTouch {
                session: "w".into(),
                item: "file:a".into(),
                at: 1,
            },
            Op::TrailEnd { session: "w".into() },
            Op::TrailSave {
                name: "n".into(),
                title: "t".into(),
                steps: vec![TrailStep {
                    item: "file:a".into(),
                    note: Some("why".into()),
                }],
            },
            Op::TrailForget { item: "file:a".into() },
            Op::WaitObserve {
                app: "app".into(),
                edge: "a->b".into(),
                ms: 120,
            },
            Op::TaskFinishChecked {
                id: 1,
                lease: "l".into(),
                task_type: "patch-file".into(),
                satisfied: vec!["command_exit_zero".into()],
                evidence: r#"{"exit_code":0}"#.into(),
                result: "verified command_exit_zero".into(),
            },
            Op::DoneRegister {
                spec: DoneSpec {
                    task_type: "patch-file".into(),
                    rules: vec![body_done::CriterionRule::CommandExitZero],
                },
            },
            Op::Rec {
                sets: vec![RecSet::put("pref", "k", serde_json::json!({"a": 1}))],
            },
            Op::AtlasPeer {
                states: vec![PeerState {
                    id: "s".into(),
                    app: "a".into(),
                    source: "pixels".into(),
                    dhash: Some(-1),
                    nodes: 1,
                    label: None,
                }],
                edges: vec![PeerEdge {
                    from: "s".into(),
                    action: "click|b".into(),
                    to: "s".into(),
                    ok: 3,
                    fail: 0,
                }],
            },
        ];
        let mut seen = [false; 23];
        for op in &ops {
            seen[match op {
                Op::AtlasState { .. } => 0,
                Op::AtlasEdge { .. } => 1,
                Op::AtlasLabel { .. } => 2,
                Op::TaskAdd { .. } => 3,
                Op::TaskDep { .. } => 4,
                Op::TaskStart { .. } => 5,
                Op::TaskFinish { .. } => 6,
                Op::TaskRecover { .. } => 7,
                Op::CodeEdit { .. } => 8,
                Op::CodeUndo { .. } => 9,
                Op::SkillAdd { .. } => 10,
                Op::SkillCount { .. } => 11,
                Op::SkillForget { .. } => 12,
                Op::CompetenceRecord { .. } => 13,
                Op::TrailTouch { .. } => 14,
                Op::TrailEnd { .. } => 15,
                Op::TrailSave { .. } => 16,
                Op::TrailForget { .. } => 17,
                Op::WaitObserve { .. } => 18,
                Op::TaskFinishChecked { .. } => 19,
                Op::DoneRegister { .. } => 20,
                Op::Rec { .. } => 21,
                Op::AtlasPeer { .. } => 22,
            }] = true;
            let text = serde_json::to_string(op).unwrap();
            assert_eq!(tag_faculty(&text), Some(faculty_of(op)), "{text}");
            assert_eq!(parse_op(&text, 1).unwrap(), *op);
        }
        assert!(seen.iter().all(|s| *s), "one of each operation");
        // Text in another form is parsed to know its faculty.
        for text in [
            r#"{"domain":"app:x","k":"competence_record","ok":true,"weight":1,"at":1}"#,
            r#"{"k":"competence\u005frecord","domain":"app:x"}"#,
            r#" {"k":"task_dep","task":1,"needs":2}"#,
            r#"{"k":"unknown_x"}"#,
        ] {
            assert_eq!(tag_faculty(text), None, "{text}");
        }
        let rec = serde_json::to_string(&ops[13]).unwrap();
        assert_eq!(competence_domain_of(&rec), Some("app:x"));
        assert_eq!(
            competence_domain_of(r#"{"k":"competence_record","domain":"app:\u0078","ok":true}"#),
            None
        );
        assert_eq!(
            competence_domain_of(r#"{"k":"competence_record","ok":true,"domain":"app:x"}"#),
            None
        );
        // The edge of a wait record is read from the text serde writes (exact), else parsed (NXDB-58.30).
        let rec = serde_json::to_string(&ops[18]).unwrap();
        assert_eq!(wait_key_of(&rec), Some(("app", "a->b")));
        let quoted = Op::WaitObserve {
            app: "say \"hi\"".into(),
            edge: "e".into(),
            ms: 1,
        };
        assert_eq!(
            wait_key_of(&serde_json::to_string(&quoted).unwrap()),
            None,
            "escapes are parsed"
        );
        for text in [
            r#"{"k":"wait_observe","edge":"e","app":"app","ms":1}"#,
            r#"{"k":"wait_observe","app":"ap\u0070","edge":"e","ms":1}"#,
            r#"{"k":"wait_observe","app":"app","ms":1,"edge":"e"}"#,
        ] {
            assert_eq!(wait_key_of(text), None, "{text}");
        }
        // The type of a done registration is read from the text serde writes (exact), else parsed (NXDB-58.32).
        let done = ops.iter().find(|o| matches!(o, Op::DoneRegister { .. })).unwrap();
        let rec = serde_json::to_string(done).unwrap();
        assert_eq!(done_type_of(&rec), Some("patch-file"));
        for text in [
            r#"{"k":"done_register","spec":{"rules":[],"task_type":"patch-file"}}"#,
            r#"{"k":"done_register","spec":{"task_type":"patch\u002dfile","rules":[]}}"#,
            r#"{"spec":{"task_type":"patch-file","rules":[]},"k":"done_register"}"#,
        ] {
            assert_eq!(done_type_of(text), None, "{text}");
        }
        // A waiting record filed under the wrong faculty is refused, never applied.
        let mut src = Src {
            fac: 4,
            raw: serde_json::to_string(&ops[2]).unwrap(),
            ..Src::default()
        };
        src.ops.push(TailOp {
            start: 0,
            end: src.raw.len(),
            seq: 9,
            t: 1,
        });
        assert_eq!(src.parsed().unwrap_err(), "journal record 9 is damaged");
    }

    #[test]
    fn tail_records_written_another_way_read_the_same() {
        let d = competence_body("kb-forms");
        let now = 1_700_000_000_000 + 9_000 * 60_000;
        let before = Body::open(&d).unwrap().competence_assess_at("app:d007", now).unwrap();
        // Valid records in forms this code never writes: fields reordered, an escaped domain, an escaped tag.
        append_line(
            &d,
            r#"{"ok":false,"domain":"app:d007","k":"competence_record","weight":1000,"at":1700000000000}"#,
        );
        append_line(
            &d,
            r#"{"k":"competence_record","domain":"app:d\u0030\u0030\u0037","ok":false,"weight":900,"at":1700000000001}"#,
        );
        append_line(
            &d,
            r#"{"k":"competence\u005frecord","domain":"app:d007","ok":true,"weight":7,"at":1700000000002}"#,
        );
        let b = Body::open(&d).unwrap();
        let replay = Body::history_at(&d, u64::MAX).unwrap();
        for dom in ["app:d007", "app:d008"] {
            let (k, r) = (
                b.competence_assess_at(dom, now).unwrap(),
                replay.competence_assess_at(dom, now).unwrap(),
            );
            assert_eq!(
                (k.successes.to_bits(), k.total.to_bits()),
                (r.successes.to_bits(), r.total.to_bits()),
                "{dom}"
            );
        }
        assert!(b.competence_assess_at("app:d007", now).unwrap().total > before.total + 1000.0);
        assert!(!b.fac.0.competence.is_loaded());
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_writer_folds_when_it_closes() {
        let tail = |d: &Path| Body::open(d).unwrap().status().unwrap().tail_records;
        let d = tmp("close-fold");
        let mut b = Body::create(&d).unwrap();
        for i in 0..2i64 {
            b.competence_record_at("app:x", true, 1, i).unwrap();
        }
        drop(b);
        assert_eq!(tail(&d), 2, "a small tail stays: a fold would cost more than it saves");
        let mut b = Body::open_rw(&d).unwrap();
        for i in 0..30i64 {
            b.competence_record_at("app:x", i % 2 == 0, 1, i).unwrap();
        }
        assert!(b.journal_len - b.ckpt.journal_len >= CLOSE_FOLD_MIN_BYTES);
        assert_eq!(b.seq - b.ckpt.seq, 32, "below the in-session fold point");
        b.close().unwrap();
        assert_eq!(tail(&d), 0);
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        // Auto-fold 0 keeps the tail at close; a later writer that closes normally folds it.
        let mut b = Body::open_rw(&d).unwrap();
        b.set_auto_fold(0);
        for i in 0..30i64 {
            b.competence_record_at("app:x", true, 1, i).unwrap();
        }
        drop(b);
        assert_eq!(tail(&d), 30);
        let mut b = Body::open_rw(&d).unwrap();
        b.competence_record_at("app:x", true, 1, 99).unwrap();
        drop(b);
        assert_eq!(tail(&d), 0);
        // A read-only body and a body read at a past moment never fold.
        drop(Body::open(&d).unwrap());
        drop(Body::history_at(&d, 0).unwrap());
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-58.11: the nexus-embodb trails test (`associative_recall_and_trails`) on a body, across a reopen.
    #[test]
    fn trails_recall_as_embodb_and_survive_a_reopen() {
        let d = tmp("trails");
        let now = 1_000_000_000_000i64;
        let mut b = Body::create(&d).unwrap();
        for k in 0..2 {
            for item in [
                "symbol:src/parse.rs:parse_header",
                "symbol:tests/parse.rs:header_ok",
                "file:docs/format.md",
                "state:0123456789abcdef0123456789abcdef",
            ] {
                b.trail_touch_at("work", item, now + k).unwrap();
            }
        }
        b.trail_touch_at("other", "symbol:src/net.rs:connect", now).unwrap();
        b.trail_touch_at("other", "url:https://example.org/rfc", now).unwrap();
        let parse = "symbol:src/parse.rs:parse_header";
        let r = b.trail_recall_at(parse, None, 10, now).unwrap();
        let items: Vec<&str> = r.iter().map(|x| x.item.as_str()).collect();
        assert_eq!(items.len(), 3);
        assert!(!items.contains(&"symbol:src/net.rs:connect"));
        let syms = b.trail_recall_at(parse, Some("symbol"), 10, now).unwrap();
        assert_eq!(syms[0].item, "symbol:tests/parse.rs:header_ok");
        let later = b.trail_recall_at(parse, None, 10, now + 30 * 86_400_000).unwrap();
        assert!(later[0].strength < r[0].strength / 3.0);
        for k in 0..40 {
            b.trail_touch_at("big", &format!("file:f{k}"), now).unwrap();
        }
        assert!(b
            .trail_recall_at("file:f39", None, 100, now)
            .unwrap()
            .iter()
            .all(|x| x.item != "file:f0"));
        b.trail_save(
            "login-bug",
            "How the login bug was tracked down",
            &[
                step("state:0123456789abcdef0123456789abcdef", Some("error shown here")),
                step(parse, Some("header length off by one")),
            ],
        )
        .unwrap();
        assert_eq!(b.trail_get("login-bug").unwrap().steps.len(), 2);
        assert_eq!(b.trails_through(parse).unwrap()[0].0, "login-bug");
        // The same answers after a fold and a reopen (keyed reads), and the windows survive: a touch in "work"
        // after the reopen links to the items touched before it.
        b.fold().unwrap();
        drop(b);
        let b = Body::open(&d).unwrap();
        assert_eq!(b.trail_recall_at(parse, None, 10, now).unwrap(), r);
        assert_eq!(
            b.trail_get("login-bug").unwrap().title,
            "How the login bug was tracked down"
        );
        assert_eq!(b.trails_through(parse).unwrap()[0].0, "login-bug");
        assert_eq!(b.fac.0.loaded(), [false; NFAC], "keyed reads decode nothing");
        drop(b);
        let mut w = Body::open_rw(&d).unwrap();
        w.trail_touch_at("work", "file:docs/new.md", now + 5).unwrap();
        assert!(w
            .trail_recall_at("file:docs/new.md", None, 10, now + 5)
            .unwrap()
            .iter()
            .any(|x| x.item == parse));
        assert!(w.trail_end("work").unwrap());
        assert!(
            !w.trail_end("work").unwrap(),
            "ending an unknown session writes nothing"
        );
        // Forget removes it everywhere.
        assert!(w.trail_forget(parse).unwrap() > 0);
        assert_eq!(w.trail_forget(parse).unwrap(), 0);
        assert!(w
            .trail_recall_at("symbol:tests/parse.rs:header_ok", Some("symbol"), 10, now)
            .unwrap()
            .is_empty());
        assert_eq!(w.trail_get("login-bug").unwrap().steps.len(), 1);
        for bad in ["nokind", "exe:rm -rf", "url:", "file:a\nb"] {
            assert_eq!(w.trail_touch_at("work", bad, now).unwrap_err(), "bad_ref", "{bad}");
            assert_eq!(w.trail_recall_at(bad, None, 10, now).unwrap_err(), "bad_ref");
        }
        assert_eq!(w.trail_recall_at(parse, Some("exe"), 10, now).unwrap_err(), "bad_ref");
        assert_eq!(w.trail_touch_at("a b", "file:x", now).unwrap_err(), "bad_name");
        assert_eq!(w.trail_get("nope").unwrap_err(), "unknown_trail");
        assert_eq!(w.trail_save("n", "t", &[]).unwrap_err(), "bad_trail");
        // A trail whose record passes the 32 KiB journal record is refused before anything is written.
        let long: Vec<TrailStep> = (0..40)
            .map(|i| step(&format!("file:{i}{}", "x".repeat(900)), None))
            .collect();
        assert_eq!(w.trail_save("long", "t", &long).unwrap_err(), "record_too_large");
        let st = w.status().unwrap();
        assert_eq!((st.trails, st.trail_sessions), (1, 2));
        drop(w);
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-58.11: keyed trail reads (one block plus the journal tail replayed for one item) equal the decoded
    /// faculty, for random touches, session ends, forgets and saves, folded and unfolded.
    #[test]
    fn keyed_trail_reads_equal_the_decoded_faculty() {
        let items: Vec<String> = (0..24)
            .map(|i| format!("{}:{i}", ["file", "symbol", "task"][i % 3]))
            .collect();
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rnd = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        for seed in 0..4u64 {
            let d = tmp(&format!("trails-keyed-{seed}"));
            let mut b = Body::create(&d).unwrap();
            b.set_auto_fold(0);
            let mut at = 1_700_000_000_000i64;
            for phase in 0..2 {
                for _ in 0..[300, 80][phase] {
                    at += rnd(3_600_000) as i64;
                    let it = &items[rnd(items.len() as u64) as usize];
                    let sess = format!("s{}", rnd(5));
                    match rnd(100) {
                        0..=79 => b.trail_touch_at(&sess, it, at).unwrap(),
                        80..=89 => drop(b.trail_end(&sess).unwrap()),
                        // Seeds 0 and 1 keep forgets and saves out of the unfolded tail.
                        90..=94 if phase == 0 || seed > 1 => drop(b.trail_forget(it).unwrap()),
                        95..=99 if phase == 0 || seed > 1 => {
                            let n = 1 + rnd(4) as usize;
                            let steps: Vec<TrailStep> = (0..n)
                                .map(|_| step(&items[rnd(items.len() as u64) as usize], None))
                                .collect();
                            b.trail_save(&format!("t{}", rnd(3)), "title", &steps).unwrap();
                        }
                        _ => {}
                    }
                }
                if phase == 0 {
                    b.fold().unwrap();
                }
            }
            drop(b);
            let keyed = Body::open(&d).unwrap();
            assert!(keyed.seq > keyed.ckpt.seq, "a live tail");
            let full = Body::open(&d).unwrap();
            full.trails().unwrap();
            for now in [at, at + 20 * 86_400_000] {
                for it in &items {
                    for kind in [None, Some("file"), Some("task")] {
                        for limit in [3, 100] {
                            assert_eq!(
                                keyed.trail_recall_at(it, kind, limit, now).unwrap(),
                                full.trail_recall_at(it, kind, limit, now).unwrap(),
                                "seed {seed} {it} {kind:?} {limit}"
                            );
                        }
                    }
                }
            }
            assert!(
                !keyed.fac.0.trails.is_loaded(),
                "seed {seed}: recall replays the tail for one item"
            );
            for it in &items {
                assert_eq!(keyed.trails_through(it).unwrap(), full.trails_through(it).unwrap());
            }
            for n in ["t0", "t1", "t2"] {
                assert_eq!(keyed.trail_get(n), full.trail_get(n), "seed {seed} {n}");
            }
            assert!(!keyed.fac.0.trails.is_loaded(), "seed {seed}: every read was keyed");
            assert!(Body::verify(&d).unwrap().checkpoint_matches);
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// NXDB-58.11: keyed-blocks v2 reads check the index against its manifest attribute and each block against its
    /// index hash, without hashing whole chunks: a changed block, or a wrong attribute, is `body_damaged` on the
    /// keyed read, and verify fails.
    /// NXDB-58.11d test workload: touches, ends, forgets and saves of trails mixed with competence outcomes and
    /// settle waits (so other faculties have records in the range a tail index covers).
    fn tail_workload(b: &mut Body, items: &[String], rnd: &mut dyn FnMut(u64) -> u64, at: &mut i64, n: usize) {
        for _ in 0..n {
            *at += rnd(3_600_000) as i64;
            let it = &items[rnd(items.len() as u64) as usize];
            let sess = format!("s{}", rnd(6));
            match rnd(100) {
                0..=69 => b.trail_touch_at(&sess, it, *at).unwrap(),
                70..=76 => drop(b.trail_end(&sess).unwrap()),
                77..=80 => drop(b.trail_forget(it).unwrap()),
                81..=85 => {
                    let n = 1 + rnd(4) as usize;
                    let steps: Vec<TrailStep> = (0..n)
                        .map(|_| step(&items[rnd(items.len() as u64) as usize], None))
                        .collect();
                    b.trail_save(&format!("t{}", rnd(3)), "title", &steps).unwrap();
                }
                86..=93 => b
                    .competence_record_at(&format!("app:d{}", rnd(4)), rnd(3) > 0, 1000, *at)
                    .unwrap(),
                _ => b
                    .wait_observe("app", &format!("e{}", rnd(3)), 1 + rnd(900) as u32)
                    .unwrap(),
            }
        }
    }

    /// NXDB-58.11d: what a fresh reader of `d` answers equals a replay of the whole journal (`history_at`), for the
    /// trails' keyed reads first (before the faculty is decoded), then the other faculties' reads, then the decoded
    /// trails. Returns the record the reader's tail index answered to (0 = none used).
    fn tail_answers_equal_a_replay(d: &Path, items: &[String], now: i64) -> u64 {
        let r = Body::open(d).unwrap();
        let h = Body::history_at(d, u64::MAX).unwrap();
        let ht = h.trails().unwrap();
        for it in items {
            for kind in [None, Some("file")] {
                assert_eq!(
                    r.trail_recall_at(it, kind, 100, now).unwrap(),
                    ht.recall_at(it, kind, 100, now).unwrap(),
                    "{it} {kind:?}"
                );
            }
            assert_eq!(r.trails_through(it).unwrap(), ht.trails_through(it).unwrap(), "{it}");
        }
        for n in ["t0", "t1", "t2"] {
            assert_eq!(r.trail_get(n), h.trail_get(n), "{n}");
        }
        let used = r.tail_seq;
        assert!(
            used == 0 || !r.fac.0.trails.is_loaded(),
            "the trails' keyed reads went through the tail index"
        );
        for k in 0..4 {
            let dm = format!("app:d{k}");
            assert_eq!(
                r.competence_assess_at(&dm, now).unwrap(),
                h.competence_assess_at(&dm, now).unwrap()
            );
        }
        for k in 0..3 {
            let e = format!("e{k}");
            assert_eq!(
                r.wait_recommend("app", &e).unwrap(),
                h.wait_recommend("app", &e).unwrap()
            );
        }
        assert_eq!(
            r.trails().unwrap(),
            ht,
            "the decoded trails, with the skipped records read"
        );
        assert_eq!(r.seq, h.seq);
        assert_eq!(r.head, h.head);
        used
    }

    /// NXDB-58.11d: a writer writes the tail index as it goes (and when it closes without folding); a reader that
    /// starts at the index's record answers every read as a replay of the whole journal, across folds, writers and
    /// the faculties the index does not cover.
    #[test]
    fn a_tail_index_answers_as_a_replay_of_the_whole_tail() {
        let items: Vec<String> = (0..30)
            .map(|i| format!("{}:{i}", ["file", "symbol", "task"][i % 3]))
            .collect();
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut rnd = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        for seed in 0..2u64 {
            let d = tmp(&format!("tail-ix-{seed}"));
            let mut b = Body::create(&d).unwrap();
            b.set_auto_fold(0);
            let mut at = 1_700_000_000_000i64;
            let mut used = 0;
            tail_workload(&mut b, &items, &mut rnd, &mut at, 200);
            b.fold().unwrap();
            assert!(!d.join(TAIL_FILE).exists(), "a fold removes the index");
            for round in 0..3 {
                tail_workload(&mut b, &items, &mut rnd, &mut at, 18 + seed as usize * 2);
                if d.join(TAIL_FILE).exists() {
                    assert_eq!(Body::verify(&d).unwrap().tail_index, "ok", "seed {seed} round {round}");
                }
                if tail_answers_equal_a_replay(&d, &items, at) > 0 {
                    used += 1;
                }
            }
            assert!(used >= 2, "seed {seed}: readers used the index ({used})");
            // A writer that closes without folding leaves an index up to its last record.
            drop(b);
            let r = Body::open(&d).unwrap();
            assert_eq!(r.tail_seq, r.seq, "seed {seed}: the index answers to the last record");
            drop(r);
            assert!(tail_answers_equal_a_replay(&d, &items, at) > 0);
            // The next writer goes on from it (its trails decode with the tail's changes tracked); its marks replace
            // the index.
            let mut b = Body::open_rw(&d).unwrap();
            assert!(b.seq > b.ckpt.seq, "seed {seed}: the writer goes on from the tail");
            b.set_auto_fold(0);
            tail_workload(&mut b, &items, &mut rnd, &mut at, 40);
            drop(b);
            assert!(tail_answers_equal_a_replay(&d, &items, at) > 0);
            let v = Body::verify(&d).unwrap();
            assert!(v.checkpoint_matches);
            assert_eq!(v.tail_index, "ok");
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// NXDB-58.11d: a tail index that is torn, damaged, stale, off the journal or of another body never changes an
    /// answer (the reader ignores it, or drops it at the block that fails), and `verify` says so; one forged with
    /// good hashes is a `verify` error; a link at its path is refused.
    #[test]
    fn a_bad_tail_index_never_changes_an_answer() {
        let items: Vec<String> = (0..30)
            .map(|i| format!("{}:{i}", ["file", "symbol", "task"][i % 3]))
            .collect();
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rnd = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let d = tmp("tail-bad");
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        let mut at = 1_700_000_000_000i64;
        tail_workload(&mut b, &items, &mut rnd, &mut at, 150);
        b.fold().unwrap();
        tail_workload(&mut b, &items, &mut rnd, &mut at, 90);
        drop(b);
        let tp = d.join(TAIL_FILE);
        let good = std::fs::read(&tp).unwrap();
        let th = TailHead::decode(&good).unwrap();
        assert_eq!(th.kb_len as usize, good.len() - TAIL_HEAD);
        assert!(tail_answers_equal_a_replay(&d, &items, at) > 0);
        assert_eq!(Body::verify(&d).unwrap().tail_index, "ok");
        let put = |b: &[u8]| std::fs::write(&tp, b).unwrap();
        let status = || Body::verify(&d).unwrap().tail_index;
        // Torn, or a header byte changed: not used.
        for cut in [0, 100, TAIL_HEAD, good.len() / 2, good.len() - 1] {
            put(&good[..cut]);
            assert_eq!(tail_answers_equal_a_replay(&d, &items, at), 0, "cut {cut}");
            assert_eq!(status(), "unused", "cut {cut}");
        }
        for i in [0, 9, 45, 60, 100, 130, 152, 153, 156, 165, 180, 210] {
            let mut bad = good.clone();
            bad[i] ^= 1;
            put(&bad);
            assert_eq!(tail_answers_equal_a_replay(&d, &items, at), 0, "header byte {i}");
            assert_eq!(status(), "unused", "header byte {i}");
        }
        // A block byte changed: the reader drops the index when it reaches that block; same answers.
        for i in (TAIL_HEAD..good.len()).step_by(997) {
            let mut bad = good.clone();
            bad[i] ^= 0x20;
            put(&bad);
            tail_answers_equal_a_replay(&d, &items, at);
            assert_eq!(status(), "damaged", "block byte {i}");
        }
        // Re-hashed headers. Off the journal (the record it names is not there): the reader opens the plain way.
        let rehash = |th: &TailHead, kb: &[u8]| {
            let mut v = th.encode().to_vec();
            v.extend_from_slice(kb);
            v
        };
        let kb = &good[TAIL_HEAD..];
        let edits: [fn(&mut TailHead); 9] = [
            |t: &mut TailHead| t.start += 1,
            |t: &mut TailHead| t.end -= 1,
            |t: &mut TailHead| t.t += 1,
            |t: &mut TailHead| t.head[0] ^= 1,
            |t: &mut TailHead| t.prev[0] ^= 1,
            |t: &mut TailHead| t.ckpt_seq -= 1,
            |t: &mut TailHead| t.root[5] ^= 1,
            |t: &mut TailHead| t.covered = 0x7f,
            |t: &mut TailHead| t.facs = 0,
        ];
        for f in edits {
            let mut t = th.clone();
            f(&mut t);
            put(&rehash(&t, kb));
            assert_eq!(tail_answers_equal_a_replay(&d, &items, at), 0, "{t:?}");
            assert_eq!(status(), "unused");
        }
        // NXDB-58.5e: the index covers every keyed faculty with records in the range here.
        let keyed = ((1 as Facs) << COMPETENCE_FAC) | (1 << TRAILS_FAC) | (1 << WAITS_FAC);
        assert_eq!((th.facs, th.covered), (keyed, keyed));
        // A covered faculty hidden from `facs`: not used.
        let mut t = th.clone();
        t.facs &= !(1 << COMPETENCE_FAC);
        put(&rehash(&t, kb));
        assert_eq!(tail_answers_equal_a_replay(&d, &items, at), 0);
        assert_eq!(status(), "unused");
        // Forged with good hashes: a faculty without records claimed, a covered faculty dropped (its entries then
        // claim nothing), or other trails entries. A reader would trust them (whoever can write the folder can write
        // the journal too); `verify` refuses them.
        let mut t = th.clone();
        t.facs |= 1 << 0;
        put(&rehash(&t, kb));
        assert!(Body::verify(&d).unwrap_err().contains("tail index does not equal"));
        let mut t = th.clone();
        t.covered &= !(1 << WAITS_FAC);
        put(&rehash(&t, kb));
        assert!(Body::verify(&d).unwrap_err().contains("tail index does not equal"));
        let mut other = Trails::default();
        other.apply_touch("s", "file:x", 1).unwrap();
        other.apply_touch("s", "file:y", 2).unwrap();
        let kb2 = other.tail_index().unwrap().unwrap();
        let mut t = th.clone();
        t.kb_len = kb2.len() as u64;
        t.kb_sha = crate::partition::unhex32(&body_kb::index_digest(&kb2).unwrap()).unwrap();
        put(&rehash(&t, &kb2));
        assert!(Body::verify(&d).unwrap_err().contains("tail index does not equal"));
        // Stale: an index of the checkpoint before the last fold.
        put(&good);
        let mut w = Body::open_rw(&d).unwrap();
        w.fold().unwrap();
        drop(w);
        assert!(!tp.exists());
        put(&good);
        assert_eq!(tail_answers_equal_a_replay(&d, &items, at), 0, "stale");
        assert_eq!(status(), "unused");
        // A link at its path is refused, as at every body path; a leftover temp file goes at the next writer.
        std::fs::remove_file(&tp).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(d.join(CHECKPOINT_FILE), &tp).unwrap();
            assert!(Body::open(&d).unwrap_err().contains("link or special file"));
            assert!(Body::verify(&d).unwrap_err().contains("link or special file"));
            std::fs::remove_file(&tp).unwrap();
        }
        std::fs::write(d.join(TAIL_TMP), b"x").unwrap();
        drop(Body::open_rw(&d).unwrap());
        assert!(!d.join(TAIL_TMP).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-58.5e test workload: competence outcomes, settle waits, done-criteria changes and task records (only
    /// task records with `tasks_only`).
    fn keyed_workload(b: &mut Body, rnd: &mut dyn FnMut(u64) -> u64, at: &mut i64, n: usize, tasks_only: bool) {
        for _ in 0..n {
            *at += 1 + rnd(600_000) as i64;
            match if tasks_only { 99 } else { rnd(100) } {
                0..=44 => b
                    .competence_record_at(&format!("app:d{}", rnd(5)), rnd(3) > 0, 1 + rnd(1000) as u32, *at)
                    .unwrap(),
                45..=79 => b
                    .wait_observe("app", &format!("e{}", rnd(4)), 1 + rnd(2000) as u32)
                    .unwrap(),
                80..=89 => b
                    .done_register(&DoneSpec {
                        task_type: format!("type-{}", rnd(3)),
                        rules: (0..1 + rnd(3))
                            .map(|_| body_done::CriterionRule::CustomBool {
                                field: format!("f{}", rnd(9)),
                            })
                            .collect(),
                    })
                    .unwrap(),
                _ => drop(b.task_add(None, &format!("step {}", rnd(1000)), None, 1).unwrap()),
            }
        }
    }

    /// NXDB-58.5e: a fresh reader of `d` answers every competence, waits and done-criteria read as a replay of the
    /// whole journal, before anything is decoded; each faculty the tail index covers answered from the index (its
    /// skipped records never read), except those in `bad` (a forged entry), which read the skipped records instead.
    /// Returns the record the reader's index answered to (0 = none used).
    fn keyed_answers_equal_a_replay(d: &Path, bad: u8) -> u64 {
        let covered = std::fs::read(d.join(TAIL_FILE))
            .ok()
            .and_then(|b| TailHead::decode(&b))
            .map_or(0, |t| t.covered);
        let r = Body::open(d).unwrap();
        let h = Body::history_at(d, u64::MAX).unwrap();
        for k in 0..5 {
            let dm = format!("app:d{k}");
            assert_eq!(
                r.fac.0.competence_keyed(&dm).unwrap().unwrap(),
                h.competence().unwrap().domains.get(&dm).cloned().unwrap_or_default(),
                "{dm}"
            );
        }
        for k in 0..4 {
            let e = format!("e{k}");
            assert_eq!(
                r.fac.0.waits_keyed("app", &e).unwrap().unwrap(),
                h.waits()
                    .unwrap()
                    .edges
                    .get(&body_waits::key("app", &e))
                    .cloned()
                    .unwrap_or_default(),
                "{e}"
            );
        }
        for k in 0..3 {
            let t = format!("type-{k}");
            assert_eq!(r.done_rules(&t).unwrap(), h.done_rules(&t).unwrap(), "{t}");
        }
        let used = r.tail_seq;
        let skipped = |m: &Mutex<Src>| m.lock().unwrap().skipped.is_some();
        for (f, m) in [
            (COMPETENCE_FAC, &r.fac.0.competence.src),
            (WAITS_FAC, &r.fac.0.waits.src),
            (DONE_FAC, &r.fac.0.done.src),
        ] {
            if used > 0 && covered & (1 << f) != 0 {
                assert_eq!(skipped(m), bad & (1 << f) == 0, "faculty {f} answered from the index");
            }
        }
        assert_eq!(r.fac.0.loaded(), [false; NFAC], "keyed reads decode nothing");
        // The whole faculties, with the skipped records read.
        assert_eq!(r.competence().unwrap(), h.competence().unwrap());
        assert_eq!(r.waits().unwrap().edges, h.waits().unwrap().edges);
        assert_eq!(r.done().unwrap().specs, h.done().unwrap().specs);
        assert_eq!(r.ledger().unwrap().tasks, h.ledger().unwrap().tasks);
        assert_eq!((r.seq, &r.head), (h.seq, &h.head));
        used
    }

    /// NXDB-58.5e: competence, waits and done-criteria reads of a reader that starts at the tail index's record equal
    /// a replay of the whole journal: with the index covering the keyed faculties that have records in the tail, or
    /// none (a tail of task records in a body with keyed data), across folds, a writer that opens on a tail (its
    /// faculties decode with the tail's changes tracked) and outcomes past what the index holds of a domain.
    #[test]
    fn keyed_reads_through_the_tail_index_equal_a_replay() {
        let mut x: u64 = 0x1234_5678_9abc_def1;
        let mut rnd = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let d = tmp("tail-keyed");
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        let mut at = 1_700_000_000_000i64;
        keyed_workload(&mut b, &mut rnd, &mut at, 300, false);
        b.fold().unwrap();
        let mut used = 0;
        for round in 0..4 {
            // Short rounds after the second, so the next writer opens on a tail under the tight fold rule (each
            // still past the 2 KiB that makes a writer index: about 95 bytes a record since NXDB-58.0b).
            keyed_workload(&mut b, &mut rnd, &mut at, if round < 2 { 40 } else { 25 }, round == 1);
            let v = Body::verify(&d).unwrap();
            assert!(v.checkpoint_matches);
            assert_eq!(v.tail_index, "ok", "round {round}");
            let th = TailHead::decode(&std::fs::read(d.join(TAIL_FILE)).unwrap()).unwrap();
            assert_eq!(
                th.covered,
                th.facs & KEYED_FACULTIES,
                "round {round}: every keyed faculty covered"
            );
            if keyed_answers_equal_a_replay(&d, 0) > 0 {
                used += 1;
            }
            if round == 1 {
                assert_eq!(th.covered, 0, "a tail of task records: an index that covers nothing");
            }
            if round <= 1 {
                b.fold().unwrap();
            }
        }
        assert!(used >= 3, "readers used the index ({used})");
        // A writer closing without a fold leaves an index up to its last record; the next writer goes on from the
        // tail (it decodes each faculty from the checkpoint with the tail's records, so their changes are tracked).
        drop(b);
        assert!(keyed_answers_equal_a_replay(&d, 0) > 0);
        let mut b = Body::open_rw(&d).unwrap();
        assert!(b.seq > b.ckpt.seq);
        assert_eq!(b.fac.0.tracked(), 0, "nothing decoded yet");
        b.set_auto_fold(0);
        keyed_workload(&mut b, &mut rnd, &mut at, 60, false);
        assert_eq!(
            b.fac.0.tracked() & !(1 << TRAILS_FAC),
            (1 << COMPETENCE_FAC) | (1 << WAITS_FAC) | (1 << DONE_FAC)
        );
        // More outcomes for one domain than it keeps from the checkpoint on: the index then holds all it keeps.
        for i in 0..40 {
            b.competence_record_at("app:d1", i % 2 == 0, 7, at + i).unwrap();
        }
        drop(b);
        assert!(keyed_answers_equal_a_replay(&d, 0) > 0);
        assert_eq!(Body::verify(&d).unwrap().tail_index, "ok");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-58.5e: a tail-index entry that breaks its faculty's checkpoint rules (with good hashes) is not used: the
    /// reader reads the skipped records instead and answers as a replay; `verify` refuses the index.
    #[test]
    fn a_keyed_tail_entry_that_breaks_its_rules_is_not_used() {
        let mut x: u64 = 0x0ddc_0ffe_e15e_a5e5;
        let mut rnd = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let d = tmp("tail-keyed-bad");
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        let mut at = 1_700_000_000_000i64;
        keyed_workload(&mut b, &mut rnd, &mut at, 100, false);
        b.fold().unwrap();
        keyed_workload(&mut b, &mut rnd, &mut at, 60, false);
        drop(b);
        let tp = d.join(TAIL_FILE);
        let good = std::fs::read(&tp).unwrap();
        let th = TailHead::decode(&good).unwrap();
        let all = ((1 as Facs) << COMPETENCE_FAC) | (1 << WAITS_FAC) | (1 << DONE_FAC);
        assert_eq!(th.covered, all);
        let entries: BTreeMap<String, serde_json::Value> =
            body_kb::decode_all(&good[TAIL_HEAD..], TAIL_MAX_ENTRIES, TAIL_MAX_KEY_BYTES).unwrap();
        let forge = |key: &str, f: &dyn Fn(&mut serde_json::Value)| {
            let mut m = entries.clone();
            f(m.get_mut(key).unwrap_or_else(|| panic!("{key} in the index")));
            let kb = body_kb::encode_paged(&m, &|k| k == body_trails::META_KEY).unwrap();
            let mut t = th.clone();
            t.kb_len = kb.len() as u64;
            t.kb_sha = crate::partition::unhex32(&body_kb::index_digest(&kb).unwrap()).unwrap();
            let mut v = t.encode().to_vec();
            v.extend_from_slice(&kb);
            std::fs::write(&tp, v).unwrap();
        };
        type Forge<'a> = &'a dyn Fn(&mut serde_json::Value);
        let cases: [(&str, u8, Forge<'_>); 5] = [
            ("C:app:d0", 1 << COMPETENCE_FAC, &|v| v[0][1] = 0.into()),
            ("C:app:d1", 1 << COMPETENCE_FAC, &|v| *v = serde_json::json!([])),
            ("W:app\ne0", 1 << WAITS_FAC, &|v| v[0] = 0.into()),
            ("W:app\ne1", 1 << WAITS_FAC, &|v| {
                *v = serde_json::json!(vec![5; body_waits::MAX_SAMPLES_PER_EDGE + 1])
            }),
            ("D:type-0", 1 << DONE_FAC, &|v| v["task_type"] = "type-1".into()),
        ];
        for (key, fac, f) in cases {
            forge(key, f);
            assert_eq!(
                keyed_answers_equal_a_replay(&d, fac),
                th.seq,
                "{key}: the index is still used for the rest"
            );
            assert!(
                Body::verify(&d).unwrap_err().contains("tail index does not equal"),
                "{key}"
            );
        }
        // A well-formed entry with other values would be trusted by a reader (whoever can write the folder can write
        // the journal too): `verify` refuses it.
        forge("C:app:d2", &|v| v[0][0] = (!v[0][0].as_bool().unwrap()).into());
        assert!(Body::verify(&d).unwrap_err().contains("tail index does not equal"));
        std::fs::write(&tp, &good).unwrap();
        assert_eq!(Body::verify(&d).unwrap().tail_index, "ok");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-58.11d: the index is written every few KiB of journal and at close, removed by a fold or `trim`, and
    /// turned off per writer; a reader reports the record it used.
    /// NXDB-58.11c: a session end is applied at once and written with the next record (or by a fold, close, drop
    /// or `flush_ends`), in its place in the chain with its own time; a tail index or checkpoint never holds an end
    /// the journal lacks; an end lost in a crash (cut off the journal here) only leaves the window open, and the
    /// next touch extends it.
    #[test]
    fn a_session_end_is_written_with_the_next_record() {
        let d = tmp("end-later");
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        let t0 = 1_700_000_000_000i64;
        b.trail_touch_at("s", "file:a", t0).unwrap();
        b.trail_touch_at("s", "file:b", t0 + 1).unwrap();
        let (seq, len) = (b.seq, b.journal_len);
        assert!(b.trail_end("s").unwrap());
        assert!(!b.trail_end("s").unwrap(), "ended at once for this writer");
        assert_eq!(
            (b.seq, b.journal_len, b.pending_ends.len()),
            (seq, len, 1),
            "nothing written yet"
        );
        assert!(!b.fac.0.trails().unwrap().has_session("s"));
        assert!(
            Body::open(&d).unwrap().fac.0.trails().unwrap().has_session("s"),
            "readers see it once written"
        );
        let end_t = b.last_t;
        b.trail_touch_at("s2", "file:c", t0 + 2).unwrap();
        assert!(b.pending_ends.is_empty());
        assert_eq!(b.seq, seq + 2, "the end, then the touch");
        let r = Body::open(&d).unwrap();
        assert!(!r.fac.0.trails().unwrap().has_session("s"));
        assert!(r.fac.0.trails().unwrap().has_session("s2"));
        drop(r);
        let log = Body::records(&d, 0, u64::MAX, 100).unwrap();
        let end = log.iter().find(|e| e.seq == seq + 1).unwrap();
        assert!(matches!(&end.op, Op::TrailEnd { session } if session == "s"));
        assert_eq!(end.t, end_t, "the end keeps the time it was made at");
        // A tail index is never written with an end waiting; one written later holds it.
        let tp = d.join(TAIL_FILE);
        let mut k = 0i64;
        while !tp.exists() {
            b.trail_touch_at("s3", &format!("file:x{}", k % 30), t0 + 10 + k)
                .unwrap();
            k += 1;
            assert!(k < 200);
        }
        let ix = b.tail_seq;
        assert!(b.trail_end("s3").unwrap());
        assert_eq!(b.tail_seq, ix);
        b.trail_touch_at("s4", "file:y", t0 + 500).unwrap();
        // A fold writes waiting ends first.
        assert!(b.trail_end("s4").unwrap());
        b.fold().unwrap();
        assert!(b.pending_ends.is_empty());
        assert!(!Body::open(&d).unwrap().fac.0.trails().unwrap().has_session("s4"));
        // Close writes them; so does drop; the body verifies and equals a replay.
        b.trail_touch_at("s5", "file:a", t0 + 2000).unwrap();
        assert!(b.trail_end("s5").unwrap());
        b.close().unwrap();
        assert!(!Body::open(&d).unwrap().fac.0.trails().unwrap().has_session("s5"));
        let mut b = Body::open_rw(&d).unwrap();
        b.set_auto_fold(0);
        b.trail_touch_at("s6", "file:a", t0 + 2500).unwrap();
        assert!(b.trail_end("s6").unwrap());
        drop(b);
        assert!(!Body::open(&d).unwrap().fac.0.trails().unwrap().has_session("s6"));
        assert_eq!(Body::verify(&d).unwrap().tail_index, "ok");
        // Many ends in a row: at most MAX_PENDING_ENDS wait.
        let mut b = Body::open_rw(&d).unwrap();
        b.set_auto_fold(0);
        for i in 0..(MAX_PENDING_ENDS + 5) {
            b.trail_touch_at(&format!("m{i}"), "file:a", t0 + 3000 + i as i64)
                .unwrap();
        }
        for i in 0..(MAX_PENDING_ENDS + 5) {
            assert!(b.trail_end(&format!("m{i}")).unwrap());
            assert!(b.pending_ends.len() <= MAX_PENDING_ENDS);
        }
        b.flush_ends().unwrap();
        assert!(b.pending_ends.is_empty());
        // Durable ends: written at once.
        b.set_durable_ends(true);
        b.trail_touch_at("s7", "file:a", t0 + 4000).unwrap();
        let seq = b.seq;
        assert!(b.trail_end("s7").unwrap());
        assert_eq!(b.seq, seq + 1);
        // An end lost in a crash: cut it off the journal as a crash before the write would have.
        b.set_durable_ends(false);
        b.trail_touch_at("s8", "file:a", t0 + 5000).unwrap();
        b.trail_touch_at("s8", "file:b", t0 + 5001).unwrap();
        let len_before_end = b.journal_len;
        let jp = d.join(b.ckpt.journal_name());
        assert!(b.trail_end("s8").unwrap());
        drop(b);
        let f = OpenOptions::new().write(true).open(&jp).unwrap();
        f.set_len(len_before_end).unwrap();
        drop(f);
        assert_eq!(
            Body::verify(&d).unwrap().tail_index,
            "unused",
            "the index past the cut is not used"
        );
        let mut b = Body::open_rw(&d).unwrap();
        assert!(
            b.fac.0.trails().unwrap().has_session("s8"),
            "the lost end leaves the window open"
        );
        b.trail_touch_at("s8", "file:c", t0 + 6000).unwrap();
        assert_eq!(
            b.trail_recall_at("file:c", None, 10, t0 + 6000).unwrap().len(),
            2,
            "the next touch extends it"
        );
        drop(b);
        assert!(Body::verify(&d).is_ok());
    }

    #[test]
    fn the_tail_index_follows_the_writer() {
        let d = tmp("tail-follow");
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        let tp = d.join(TAIL_FILE);
        let mut k = 0;
        while !tp.exists() {
            b.trail_touch_at("s", &format!("file:{}", k % 40), 1_700_000_000_000 + k)
                .unwrap();
            k += 1;
            assert!(k < 200, "an index within a few KiB");
        }
        assert!(b.journal_len - b.ckpt.journal_len >= TAIL_MARK_BYTES);
        assert_eq!(b.status().unwrap().tail_index_seq, b.seq);
        assert_eq!(Body::open(&d).unwrap().status().unwrap().tail_index_seq, b.seq);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&tp).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Only outcomes since: a fold removes the index; NXDB-58.5e: the outcomes get one (it covers them).
        b.fold().unwrap();
        assert!(!tp.exists());
        for i in 0..100 {
            b.competence_record_at("app:x", i % 2 == 0, 1000, 1_700_000_000_000 + i)
                .unwrap();
        }
        let th = TailHead::decode(&std::fs::read(&tp).unwrap()).unwrap();
        let comp = (1 as Facs) << COMPETENCE_FAC;
        assert_eq!((th.facs, th.covered), (comp, comp));
        b.trail_touch_at("s", "file:1", 1_700_000_100_000).unwrap();
        drop(b);
        let th = TailHead::decode(&std::fs::read(&tp).unwrap()).unwrap();
        assert_eq!(th.covered, comp | (1 << TRAILS_FAC), "written at close");
        let r = Body::open(&d).unwrap();
        assert_eq!(r.tail_seq, r.seq);
        let now = 1_700_000_200_000;
        assert_eq!(
            r.competence_assess_at("app:x", now).unwrap(),
            Body::history_at(&d, u64::MAX)
                .unwrap()
                .competence_assess_at("app:x", now)
                .unwrap()
        );
        assert!(!r.fac.0.competence.is_loaded(), "answered from the index");
        drop(r);
        // Turned off: the file goes and none is written.
        let mut b = Body::open_rw(&d).unwrap();
        b.set_auto_fold(0);
        b.set_tail_index(false);
        assert!(!tp.exists());
        for i in 0..80 {
            b.trail_touch_at("s", &format!("file:{}", i % 40), 1_700_000_200_000 + i)
                .unwrap();
        }
        drop(b);
        assert!(!tp.exists());
        assert_eq!(Body::open(&d).unwrap().status().unwrap().tail_index_seq, 0);
        assert_eq!(Body::verify(&d).unwrap().tail_index, "none");
        // `trim` starts a new journal: no index for it until new trails records come.
        let mut b = Body::open_rw(&d).unwrap();
        b.set_auto_fold(0);
        b.trail_touch_at("s", "file:2", 1_700_000_300_000).unwrap();
        b.trim().unwrap();
        assert!(!tp.exists());
        drop(b);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn touch_text_equals_the_parse() {
        // Every touch this code writes is read from its text, and gives what the parse gives.
        for (session, item, at) in [
            ("s1", "file:a.rs", 0i64),
            ("worker-7", "symbol:a::b", 1_765_000_000_000),
            ("x", "url:https://example.com/a b", -5),
            ("é", "file:ünï", i64::MAX),
            ("m", "file:z", i64::MIN),
        ] {
            let op = Op::TrailTouch {
                session: session.into(),
                item: item.into(),
                at,
            };
            let text = serde_json::to_string(&op).unwrap();
            assert_eq!(touch_text(&text), Some((session, item, at)), "{text}");
            assert_eq!(parse_op(&text, 1).unwrap(), op);
        }
        // The tags a keyed read skips are exactly how this code writes those operations, and no other.
        let text = |op: Op| serde_json::to_string(&op).unwrap();
        let tags = [TOUCH_TAG, END_TAG, SAVE_TAG];
        let starts = |t: &str| tags.iter().filter(|p| t.starts_with(**p)).copied().collect::<Vec<_>>();
        let touch = text(Op::TrailTouch {
            session: "s".into(),
            item: "file:a".into(),
            at: 1,
        });
        let end = text(Op::TrailEnd { session: "s".into() });
        let save = text(Op::TrailSave {
            name: "n".into(),
            title: "t".into(),
            steps: vec![step("file:a", None)],
        });
        let forget = text(Op::TrailForget { item: "file:a".into() });
        assert_eq!(starts(&touch), [TOUCH_TAG]);
        assert_eq!(starts(&end), [END_TAG]);
        assert_eq!(starts(&save), [SAVE_TAG]);
        assert!(starts(&forget).is_empty());
        // Any other form takes the parse: escapes, spaces, field order, extra fields, non-canonical numbers.
        for text in [
            r#"{"k":"trail_touch","session":"a\"b","item":"file:x","at":1}"#,
            r#"{"k":"trail_touch","session":"a\u0041","item":"file:x","at":1}"#,
            r#"{"k":"trail_touch","session":"a","item":"file:x","at":01}"#,
            r#"{"k":"trail_touch","session":"a","item":"file:x","at":-0}"#,
            r#"{"k":"trail_touch","session":"a","item":"file:x","at":1.0}"#,
            r#"{"k":"trail_touch","session":"a","item":"file:x","at":1e3}"#,
            r#"{"k":"trail_touch","session":"a","item":"file:x","at":99999999999999999999}"#,
            r#"{"k":"trail_touch","session":"a","item":"file:x","at":}"#,
            r#"{"k":"trail_touch","session":"a","item":"file:x","at":1 }"#,
            r#"{"k":"trail_touch","item":"file:x","session":"a","at":1}"#,
            r#"{"k":"trail_touch","session":"a","item":"file:x","at":1,"x":2}"#,
            "{\"k\":\"trail_touch\",\"session\":\"a\tb\",\"item\":\"file:x\",\"at\":1}",
            r#"{"k":"trail_touch","session":"a","item":"file:x","at":1}}"#,
        ] {
            assert_eq!(touch_text(text), None, "{text}");
        }
    }

    #[test]
    fn keyed_block_hashes_catch_changed_bytes() {
        let d = tmp("kb2");
        let now = 1_700_000_000_100;
        let mut b = Body::create(&d).unwrap();
        for k in 0..40 {
            b.trail_touch_at("w", &format!("file:f{k:02}"), 1_700_000_000_000 + k)
                .unwrap();
        }
        b.fold().unwrap();
        drop(b);
        let cp = d.join(CHECKPOINT_FILE);
        let (c, f, _) = read_checkpoint(&cp).unwrap();
        let segs = f.segments(false).unwrap();
        drop(f);
        let r = PartitionReader::open(&cp).unwrap();
        let attr = r.segment("trails/kb").unwrap().attrs[body_kb::KB_INDEX_ATTR].clone();
        drop(r);
        assert!(Body::open(&d)
            .unwrap()
            .trail_recall_at("file:f00", None, 100, now)
            .is_ok());
        // One digit inside the block holding `i:file:f00` changed (KB4: its key in the block's key table, the last
        // place the key is written; NXDB-58.11b); the checkpoint rewritten with fresh chunk hashes (the index, and so
        // its attribute, unchanged): the block no longer matches its index hash.
        let mut bad = segs.clone();
        let tb = &mut bad.iter_mut().find(|x| x.0 == "trails/kb").unwrap().1;
        let key = tb.windows(10).rposition(|w| w == b"i:file:f00").unwrap();
        let digit = key + tb[key..].iter().position(u8::is_ascii_digit).unwrap();
        tb[digit] = if tb[digit] == b'9' { b'8' } else { tb[digit] + 1 };
        write_checkpoint(&cp, &c, &bad).unwrap();
        let r = PartitionReader::open(&cp).unwrap();
        assert_eq!(r.segment("trails/kb").unwrap().attrs[body_kb::KB_INDEX_ATTR], attr);
        drop(r);
        let e = Body::open(&d)
            .unwrap()
            .trail_recall_at("file:f00", None, 100, now)
            .unwrap_err();
        assert!(e.starts_with("body_damaged"), "{e}");
        assert!(
            Body::open(&d).unwrap().status().is_err(),
            "a full decode checks every block hash too"
        );
        assert!(Body::verify(&d).is_err());
        // The right bytes under a wrong attribute: the keyed read refuses the index, verify names the attribute.
        let mut w = PartitionWriter::create_replacing(&cp, CHUNK, 64 * 1024).unwrap();
        w.set_attr("body_format", FORMAT);
        for (k, v) in [
            ("seq", c.seq.to_string()),
            ("head", c.head.clone()),
            ("t", c.t.to_string()),
            ("journal_len", c.journal_len.to_string()),
            ("base_seq", c.base_seq.to_string()),
            ("base_head", c.base_head.clone()),
            ("base_t", c.base_t.to_string()),
        ] {
            w.set_attr(k, &v);
        }
        for (name, bytes) in &segs {
            let attrs = if *name == "trails/kb" {
                BTreeMap::from([(body_kb::KB_INDEX_ATTR.to_string(), "0".repeat(64))])
            } else {
                BTreeMap::new()
            };
            w.add_segment(name, SegmentKind::Table, attrs, &mut &bytes[..], bytes.len() as u64)
                .unwrap();
        }
        w.finish().unwrap();
        let e = Body::open(&d)
            .unwrap()
            .trail_recall_at("file:f00", None, 100, now)
            .unwrap_err();
        assert!(e.starts_with("body_damaged"), "{e}");
        assert_eq!(
            Body::verify(&d).unwrap_err(),
            "a keyed-blocks index attribute does not match its segment"
        );
        // Restored, it reads again.
        write_checkpoint(&cp, &c, &segs).unwrap();
        assert!(Body::open(&d)
            .unwrap()
            .trail_recall_at("file:f00", None, 100, now)
            .is_ok());
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// nexus-embodb tests/part2.rs EMB-30 (WaitBook p95 recommendation) on a journaled body, plus the NXDB parts:
    /// clamps and refusals before a record, the 64-sample window, history and verify.
    #[test]
    fn learned_waits_answer_as_embodb_on_the_body() {
        let d = tmp("waits");
        let mut b = Body::create(&d).unwrap();
        assert_eq!(
            b.wait_recommend("browser", "open-dialog").unwrap().wait_ms,
            250,
            "no samples: embodb's default"
        );
        for ms in [40u32, 50, 420] {
            b.wait_observe("browser", "open-dialog", ms).unwrap();
        }
        let w = b.wait_recommend("browser", "open-dialog").unwrap();
        assert_eq!(
            w.wait_ms,
            50 + 15,
            "((3-1)*95)/100 == idx 1 == 50 ms when sorted [40,50,420]"
        );
        let t3 = b.status().unwrap().last_t;
        // Records share a millisecond when written within one: step past it so `t3` ends at the third.
        std::thread::sleep(std::time::Duration::from_millis(3));
        b.wait_observe("browser", "open-dialog", 430).unwrap();
        assert!(b.wait_recommend("browser", "open-dialog").unwrap().p95_ms >= 420);
        // Clamped as embodb clamps on write.
        b.wait_observe("browser", "slow", 999_999).unwrap();
        b.wait_observe("browser", "instant", 0).unwrap();
        assert_eq!(b.wait_recommend("browser", "slow").unwrap().p95_ms, 10_000);
        assert_eq!(b.wait_recommend("browser", "instant").unwrap().wait_ms, 40);
        // SECURITY: bad names are refused before anything is written (CWE-20).
        let seq = b.status().unwrap().seq;
        assert_eq!(b.wait_observe("", "e", 5).unwrap_err(), "bad_app");
        assert_eq!(b.wait_observe("a", "x\ny", 5).unwrap_err(), "bad_edge");
        assert_eq!(b.wait_observe("a", &"e".repeat(257), 5).unwrap_err(), "bad_edge");
        assert_eq!(b.wait_recommend("a\u{7}", "e").unwrap_err(), "bad_app");
        assert_eq!(b.status().unwrap().seq, seq, "a refused write leaves no record");
        // The last 64 settle times per edge are kept.
        for i in 0..100 {
            b.wait_observe("browser", "many", 100 + i).unwrap();
        }
        let r = b.wait_recommend("browser", "many").unwrap();
        assert_eq!((r.sample_count, r.p50_ms, r.p95_ms, r.wait_ms), (64, 167, 195, 210));
        assert_eq!(b.status().unwrap().wait_edges, 4);
        drop(b);
        // What the body would have recommended then.
        let then = Body::history_at(&d, t3).unwrap();
        assert_eq!(then.wait_recommend("browser", "open-dialog").unwrap().wait_ms, 65);
        assert_eq!(then.wait_recommend("browser", "many").unwrap().sample_count, 0);
        let v = Body::verify(&d).unwrap();
        assert!(v.checkpoint_matches);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A keyed wait read (one edge's block plus the waiting tail records for it) equals the decoded faculty and a
    /// full replay, with tail records written by this code and in other valid forms (NXDB-58.30).
    #[test]
    fn keyed_wait_reads_equal_the_decoded_faculty() {
        let d = tmp("waits-keyed");
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut rnd = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let edges: Vec<String> = (0..40).map(|i| format!("click:button:{i}")).collect();
        for _ in 0..3_000 {
            let e = &edges[rnd(edges.len() as u64) as usize];
            b.wait_observe(["mail", "calc"][rnd(2) as usize], e, 1 + rnd(900) as u32)
                .unwrap();
        }
        b.fold().unwrap();
        for _ in 0..90 {
            let e = &edges[rnd(8) as usize];
            b.wait_observe("mail", e, 1 + rnd(900) as u32).unwrap();
        }
        b.wait_observe("mail", "say \"hi\"", 77).unwrap();
        drop(b);
        // Valid records in forms this code never writes: fields reordered, an escaped edge.
        append_line(
            &d,
            r#"{"ms":901,"edge":"click:button:3","app":"mail","k":"wait_observe"}"#,
        );
        append_line(
            &d,
            r#"{"k":"wait_observe","app":"mail","edge":"click:button:\u0034","ms":902}"#,
        );
        let keyed = Body::open(&d).unwrap();
        assert!(keyed.seq > keyed.ckpt.seq, "a live tail");
        let full = Body::open(&d).unwrap();
        full.waits().unwrap();
        let replay = Body::history_at(&d, u64::MAX).unwrap();
        for app in ["mail", "calc", "none"] {
            for e in edges.iter().map(String::as_str).chain(["say \"hi\"", "unknown"]) {
                let k = keyed.wait_recommend(app, e).unwrap();
                assert_eq!(k, full.wait_recommend(app, e).unwrap(), "{app} {e}");
                assert_eq!(k, replay.wait_recommend(app, e).unwrap(), "{app} {e}");
            }
        }
        assert!(!keyed.fac.0.waits.is_loaded(), "recommend reads one edge's block");
        assert_eq!(keyed.fac.0.loaded(), [false; NFAC]);
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-58.32: a done check after a reopen reads one type's block plus that type's waiting registrations and
    /// answers as the decoded faculty and a full replay do, including records in forms this code never writes.
    #[test]
    fn keyed_done_reads_equal_the_decoded_faculty() {
        use body_done::CriterionRule as R;
        let d = tmp("done-keyed");
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        let spec = |i: usize| DoneSpec {
            task_type: format!("t-{i}"),
            rules: match i % 3 {
                0 => vec![R::CommandExitZero],
                1 => vec![R::ReceiptPresent, R::CustomBool { field: format!("f{i}") }],
                _ => vec![R::SettingReadback {
                    key: format!("k{i}"),
                    expected_value: Some("on".into()),
                }],
            },
        };
        for i in 0..300 {
            b.done_register(&spec(i)).unwrap();
        }
        b.fold().unwrap();
        // Waiting registrations: new types and replaced rules.
        for i in [1, 7, 300, 301] {
            b.done_register(&exit_zero(&format!("t-{i}"))).unwrap();
        }
        drop(b);
        // Valid records in forms this code never writes: fields reordered, an escaped type.
        append_line(
            &d,
            r#"{"spec":{"rules":[{"kind":"receipt_present"}],"task_type":"t-3"},"k":"done_register"}"#,
        );
        append_line(
            &d,
            r#"{"k":"done_register","spec":{"task_type":"t-\u0034","rules":[{"kind":"custom_bool","field":"x"}]}}"#,
        );
        let keyed = Body::open(&d).unwrap();
        assert!(keyed.seq > keyed.ckpt.seq, "a live tail");
        let full = Body::open(&d).unwrap();
        full.done().unwrap();
        let replay = Body::history_at(&d, u64::MAX).unwrap();
        let proofs = [
            serde_json::json!({"exit_code": 0}),
            serde_json::json!({"receipt_seq": 3, "checks": {"f4": true, "x": true}}),
            serde_json::json!({"readback_key": "k5", "readback_value": "on"}),
        ];
        for i in 0..305 {
            let t = format!("t-{i}");
            for p in &proofs {
                let k = keyed.done_check(&t, p);
                assert_eq!(k, full.done_check(&t, p), "{t}");
                assert_eq!(k, replay.done_check(&t, p), "{t}");
            }
        }
        assert_eq!(
            keyed.done_check("t-3", &proofs[1]).unwrap().satisfied,
            ["receipt_present"]
        );
        assert_eq!(keyed.done_check("t-4", &proofs[1]).unwrap().satisfied, ["custom:x"]);
        assert!(keyed.done_check("t-300", &proofs[0]).unwrap().passed);
        assert_eq!(keyed.done_check("t-302", &proofs[0]), Err("unknown_task_type".into()));
        assert!(!keyed.fac.0.done.is_loaded(), "a check reads one type's block");
        assert_eq!(keyed.fac.0.loaded(), [false; NFAC]);
        assert_eq!(full.done().unwrap().types(), 302);
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-58.34: nexus-embodb tests/part2.rs EMB-34 (`explain_task` summary names the task) on a body, plus what
    /// NXDB adds: the task's journal events (no lease ids), its done rules with the proof fields that closed it,
    /// competence for `app:<app>`, and the same trace as of a past moment.
    /// NXDB-58.0c: the records faculty (smaller embodied stores) is one record per change, survives reopen, fold
    /// and verify, reads as of a past moment, and refuses bad changes before writing anything.
    #[test]
    fn store_records_are_journaled_folded_and_read_back_in_time() {
        use body_records::RecordsView;
        let d = tmp("stores");
        let mut b = Body::create(&d).unwrap();
        b.stores_write(vec![
            RecSet::put("pref", "mail/sig", serde_json::json!({"v": "short"})),
            RecSet::put("aff", "save", serde_json::json!(1)),
        ])
        .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(3));
        let moment = now_ms();
        std::thread::sleep(std::time::Duration::from_millis(3));
        let n = b
            .stores_change(|r| {
                let old = r.get("pref", "mail/sig").unwrap();
                Ok((
                    old,
                    vec![
                        RecSet::put("pref", "mail/sig", serde_json::json!({"v": "long"})),
                        RecSet::del("aff", "save"),
                    ],
                ))
            })
            .unwrap();
        assert_eq!(n, serde_json::json!({"v": "short"}));
        let before = b.status().unwrap().seq;
        assert_eq!(
            b.stores_write(vec![RecSet::put("Bad", "k", serde_json::json!(1))]),
            Err("bad_kind".into())
        );
        assert_eq!(b.stores_write(vec![]), Err("empty_change".into()));
        assert_eq!(b.status().unwrap().seq, before, "a refused change writes nothing");
        drop(b);
        let r = Body::open(&d).unwrap();
        assert_eq!(
            r.stores().unwrap().get("pref", "mail/sig"),
            Some(serde_json::json!({"v": "long"}))
        );
        assert_eq!(r.stores().unwrap().count("aff"), 0);
        assert_eq!(r.status().unwrap().stores.get("pref"), Some(&1));
        let past = Body::history_at(&d, moment).unwrap();
        assert_eq!(past.stores().unwrap().get("aff", "save"), Some(serde_json::json!(1)));
        let mut w = Body::open_rw(&d).unwrap();
        w.fold().unwrap();
        drop(w);
        let r = Body::open(&d).unwrap();
        assert_eq!(
            r.stores().unwrap().get("pref", "mail/sig"),
            Some(serde_json::json!({"v": "long"}))
        );
        assert!(Body::verify(&d).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-58.34b: in a long journal the events pass starts next to the task's creation; it gives the events of the
    /// full pass, and any damage after the anchor is still refused.
    #[test]
    fn events_start_near_the_task_in_a_long_journal_and_equal_the_full_pass() {
        let d = tmp("events-anchor");
        let mut b = Body::create(&d).unwrap();
        b.set_auto_fold(0);
        for i in 0..2_500 {
            b.competence_record("app:fill", i % 3 != 0).unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
        let tid = b.task_add(None, "Anchored task", None, 2).unwrap();
        let l = b.task_start(tid, 60_000).unwrap();
        b.task_finish(tid, &l.token, true, "ok").unwrap();
        for i in 0..1_500 {
            b.competence_record("app:fill", i % 2 == 0).unwrap();
        }
        drop(b);
        let b = Body::open(&d).unwrap();
        let created = b.fac.0.ledger().unwrap().created_ms(tid).unwrap();
        let jf = open_journal(&b.dir, &b.ckpt).unwrap();
        assert!(jf.metadata().unwrap().len() > 256 << 10, "a long journal");
        let a = b.anchor_before(&jf, created).expect("an anchor in a long journal");
        assert!(a.seq > 1_000, "starts near the task, not at the base ({})", a.seq);
        let base = Anchor {
            end: 0,
            seq: b.ckpt.base_seq,
            head: b.ckpt.base_head.clone(),
            t: b.ckpt.base_t,
        };
        let (full, _, _, _) = b.events_pass(&jf, &base, tid, created, 100).unwrap();
        let (near, _, saw, end) = b.events_pass(&jf, &a, tid, created, 100).unwrap();
        assert!(saw && end.seq == b.seq && end.head == b.head);
        assert_eq!(full.len(), 3);
        assert_eq!(
            serde_json::to_string(&near).unwrap(),
            serde_json::to_string(&full).unwrap()
        );
        assert_eq!(b.task_events(tid, 100).unwrap().0.len(), 3);
        drop(jf);
        // A changed byte in a record after the anchor: refused (the anchored pass fails, the full pass says so).
        let jp = d.join(b.ckpt.journal_name());
        let mut bytes = std::fs::read(&jp).unwrap();
        let at = bytes.len() - 300;
        bytes[at] = if bytes[at] == b'x' { b'y' } else { b'x' };
        std::fs::write(&jp, &bytes).unwrap();
        assert!(b.task_events(tid, 100).is_err());
    }

    #[test]
    fn explain_traces_a_task_to_its_evidence_and_back_in_time() {
        let d = tmp("explain");
        let mut b = Body::create(&d).unwrap();
        b.done_register(&exit_zero("patch-file")).unwrap();
        let parent = b.task_add(None, "Ship release", None, 2).unwrap();
        let other = b.task_add(Some(parent), "Write notes", None, 2).unwrap();
        let tid = b
            .task_add_typed(Some(parent), "Update config", Some("exit 0"), 3, Some("patch-file"))
            .unwrap();
        b.task_dep(tid, other).unwrap();
        let l = b.task_start(other, 60_000).unwrap();
        b.task_finish(other, &l.token, true, "written").unwrap();
        for ok in [true, true, false, true] {
            b.competence_record("app:mail", ok).unwrap();
        }
        let l1 = b.task_start(tid, 60_000).unwrap();
        b.task_finish(tid, &l1.token, false, "exit 1").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(3));
        let moment = now_ms();
        std::thread::sleep(std::time::Duration::from_millis(3));
        let l2 = b.task_start(tid, 60_000).unwrap();
        b.task_finish_checked(
            tid,
            &l2.token,
            None,
            &serde_json::json!({"exit_code": 0, "log": "long log"}),
        )
        .unwrap();
        drop(b);

        let b = Body::open(&d).unwrap();
        let r = b.explain_task(tid, Some("mail")).unwrap();
        // embodb's assertion, and its fields.
        assert!(r.summary.contains("Update config"), "{}", r.summary);
        assert_eq!(r.task.status, "done");
        assert_eq!(r.parent_title.as_deref(), Some("Ship release"));
        assert!(r.children.is_empty());
        assert_eq!(
            b.explain_task(parent, None).unwrap().children,
            [
                (other, "Write notes".to_string(), "done".to_string()),
                (tid, "Update config".to_string(), "done".to_string())
            ]
        );
        let adv = r.competence_advice.as_ref().unwrap();
        assert_eq!((adv.domain.as_str(), adv.total.round() as u32), ("app:mail", 4));
        assert!(r.matching_skills.is_empty() && r.receipts.is_empty() && r.saga_steps.is_empty());
        assert_eq!(r.not_on_body.len(), 4);
        // NXDB: the journal events of the task, oldest first, without lease ids.
        let kinds: Vec<&str> = r.events.iter().map(|e| e.op["k"].as_str().unwrap()).collect();
        assert_eq!(
            kinds,
            [
                "task_add",
                "task_dep",
                "task_start",
                "task_finish",
                "task_start",
                "task_finish_checked"
            ]
        );
        assert!(r.events.iter().all(|e| e.op.get("lease").is_none()));
        assert!(r.events.windows(2).all(|w| w[0].seq < w[1].seq && w[0].t <= w[1].t));
        assert!(!r.events_truncated);
        assert!(r.summary.ends_with("; 6 journal event(s)"), "{}", r.summary);
        // NXDB: the done rules and the proof that closed the task (the log was never kept).
        let done = r.done.as_ref().unwrap();
        assert_eq!(done.task_type, "patch-file");
        assert_eq!(done.rules, Some(exit_zero("patch-file")));
        assert_eq!(done.satisfied.as_deref(), Some(&["command_exit_zero".to_string()][..]));
        assert_eq!(done.evidence, Some(serde_json::json!({"exit_code": 0})));
        // The other side of the dependency sees it too; an untyped task has no done trace.
        let o = b.explain_task(other, None).unwrap();
        assert!(o.events.iter().any(|e| e.op["k"] == "task_dep"));
        assert!(o.done.is_none() && o.competence_advice.is_none());
        // Refusals: unknown task, an app outside the allow-list.
        assert_eq!(b.explain_task(99, None), Err("unknown_task".into()));
        assert!(b.explain_task(tid, Some("bad app")).is_err());

        // The same trace as of the moment between the failed and the checked attempt.
        let h = Body::history_at(&d, moment).unwrap();
        let p = h.explain_task_at(tid, Some("mail"), moment).unwrap();
        assert_eq!((p.task.status.as_str(), p.task.attempts), ("pending", 1));
        assert_eq!(p.at, Some(moment));
        assert_eq!(p.events.len(), 4, "add, dep, start, failed finish");
        let pd = p.done.as_ref().unwrap();
        assert!(pd.evidence.is_none() && pd.satisfied.is_none());
        assert_eq!(p.competence_advice.unwrap().total.round() as u32, 4);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// ENW-12 for what older versions stored: a peer's skill that sends something, and a skill compiled here over a
    /// step only a peer has shown, stay in the body but are never handed out step by step. Once this machine has done
    /// the step itself, its own skill runs.
    #[test]
    fn a_stored_skill_with_a_peers_irreversible_step_is_not_run() {
        let d = tmp("irrstored");
        let mut b = Body::create(&d).unwrap();
        let mut see = |name: &str| b.observe_tree("ed", &node("window", name, vec![])).unwrap().id;
        let (from, to) = (see("Compose"), see("Sent"));
        let send = Action {
            kind: "click".into(),
            target: "window:Mail/button:Send/Receive".into(),
        };
        // Written straight to the journal, as a version without the checks did.
        let edge = crate::body_atlas::PeerEdge {
            from: from.clone(),
            action: send.key().unwrap(),
            to: to.clone(),
            ok: 3,
            fail: 0,
        };
        let t = b.next_t();
        b.commit(
            &Op::AtlasPeer {
                states: vec![],
                edges: vec![edge],
            },
            t,
        )
        .unwrap();
        let step = SkillStep {
            expect_from: from.clone(),
            action: send.clone(),
            expect_to: to.clone(),
            param: None,
        };
        for (name, peer) in [("theirs", true), ("mine", false)] {
            let op = Op::SkillAdd {
                name: name.into(),
                app: "ed".into(),
                start_state: from.clone(),
                goal_state: to.clone(),
                steps: vec![step.clone()],
                params: vec![],
                peer,
                intent: None,
            };
            let t = b.next_t();
            b.commit(&op, t).unwrap();
            assert_eq!(
                b.skill_begin(name, &from, BTreeMap::new()).unwrap_err(),
                "irreversible_step",
                "{name}"
            );
            assert!(b.skills().unwrap().get(name).is_some(), "nothing is deleted");
        }
        b.record(&from, &send, &to, true).unwrap();
        assert!(b.skill_begin("mine", &from, BTreeMap::new()).is_ok());
        assert_eq!(
            b.skill_begin("theirs", &from, BTreeMap::new()).unwrap_err(),
            "irreversible_step"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    fn exit_zero(t: &str) -> DoneSpec {
        DoneSpec {
            task_type: t.into(),
            rules: vec![body_done::CriterionRule::CommandExitZero],
        }
    }

    /// nexus-embodb tests/part2.rs EMB-32 (`finish_checked` blocks an unmet proof) on a journaled body.
    #[test]
    fn done_criteria_block_an_unmet_proof_as_embodb() {
        let d = tmp("done");
        let mut b = Body::create(&d).unwrap();
        b.done_register(&exit_zero("patch-file")).unwrap();
        let tid = b.task_add(None, "Update config", Some("exit 0"), 2).unwrap();
        let lease = b.task_start(tid, 60_000).unwrap();
        assert_eq!(
            b.task_finish_checked(
                tid,
                &lease.token,
                Some("patch-file"),
                &serde_json::json!({"exit_code": 1})
            )
            .unwrap_err(),
            "criteria_unmet"
        );
        assert_eq!(b.ledger().unwrap().get(tid).unwrap().status, "running");
        let done = b
            .task_finish_checked(
                tid,
                &lease.token,
                Some("patch-file"),
                &serde_json::json!({"exit_code": 0}),
            )
            .unwrap();
        assert!(done.passed);
        let t = b.ledger().unwrap().get(tid).unwrap();
        assert_eq!(
            (t.status.as_str(), t.result.as_deref()),
            ("done", Some("verified command_exit_zero"))
        );
        assert_eq!(
            b.done_check("patch-file", &serde_json::json!({})).unwrap().missing,
            ["command_exit_zero"]
        );
        drop(b);
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-58.32: a task with a done type is done only through a passing proof, at write and on replay; the proof
    /// fields the rules read are kept in the journal.
    #[test]
    fn a_typed_task_needs_its_proof() {
        let d = tmp("done-typed");
        let mut b = Body::create(&d).unwrap();
        b.done_register(&exit_zero("patch-file")).unwrap();
        b.done_register(&DoneSpec {
            task_type: "setting".into(),
            rules: vec![body_done::CriterionRule::SettingReadback {
                key: "theme".into(),
                expected_value: Some("dark".into()),
            }],
        })
        .unwrap();
        assert_eq!(
            b.task_add_typed(None, "x", None, 2, Some("nope")).unwrap_err(),
            "unknown_task_type"
        );
        assert_eq!(
            b.task_add_typed(None, "x", None, 2, Some("a b")).unwrap_err(),
            "bad_task_type"
        );
        let tid = b.task_add_typed(None, "Patch", None, 2, Some("patch-file")).unwrap();
        assert_eq!(
            b.ledger().unwrap().get(tid).unwrap().done_type.as_deref(),
            Some("patch-file")
        );
        let lease = b.task_start(tid, 60_000).unwrap();
        let seq = b.status().unwrap().seq;
        // SECURITY: no plain finish closes a typed task as done, whoever calls (NIST AC-3).
        assert_eq!(
            b.task_finish(tid, &lease.token, true, "trust me").unwrap_err(),
            "proof_required"
        );
        assert_eq!(
            b.task_finish_checked(tid, &lease.token, Some("setting"), &serde_json::json!({"exit_code": 0}))
                .unwrap_err(),
            "task_type_mismatch"
        );
        assert_eq!(
            b.task_finish_checked(tid, "0".repeat(32).as_str(), None, &serde_json::json!({"exit_code": 0}))
                .unwrap_err(),
            "bad_lease"
        );
        assert_eq!(b.status().unwrap().seq, seq, "refusals leave no record");
        // A failed attempt is still a plain finish.
        b.task_finish(tid, &lease.token, false, "build broke").unwrap();
        let lease = b.task_start(tid, 60_000).unwrap();
        let proof = serde_json::json!({"exit_code": 0, "stdout": "a long log the journal does not keep"});
        b.task_finish_checked(tid, &lease.token, None, &proof).unwrap();
        assert_eq!(b.ledger().unwrap().get(tid).unwrap().status, "done");
        // An untyped task with no type named: nothing to check against.
        let t2 = b.task_add(None, "Free", None, 1).unwrap();
        let l2 = b.task_start(t2, 60_000).unwrap();
        assert_eq!(
            b.task_finish_checked(t2, &l2.token, None, &proof).unwrap_err(),
            "bad_task_type"
        );
        b.set_auto_fold(0);
        drop(b);
        // The journal keeps the met rules and only the proof fields they read.
        let journal = std::fs::read_to_string(d.join(journal_name(0))).unwrap();
        let line = journal.lines().find(|l| l.contains("task_finish_checked")).unwrap();
        assert!(line.contains(r#""evidence":"{\"exit_code\":0}""#), "{line}");
        assert!(!line.contains("long log"));
        // A forged plain finish of a typed task is refused on replay (the record is chained like any other).
        let mut w = Body::open_rw(&d).unwrap();
        let t3 = w.task_add_typed(None, "Typed", None, 1, Some("patch-file")).unwrap();
        let l3 = w.task_start(t3, 60_000).unwrap();
        w.set_auto_fold(0);
        drop(w);
        let forged = serde_json::to_string(&Op::TaskFinish {
            id: t3,
            lease: lease_id(&l3.token).unwrap(),
            ok: true,
            result: "forged".into(),
        })
        .unwrap();
        append_line(&d, &forged);
        let b = Body::open(&d).unwrap();
        assert!(
            b.status().unwrap_err().starts_with("body_damaged"),
            "decoding the ledger refuses it"
        );
        assert!(Body::verify(&d).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn word_newline_search_equals_the_byte_search() {
        // NXDB-58.11b: every length 0..48 and every newline position, with bytes next to 0x0a (0x09, 0x0b, 0x8a,
        // 0x0a ^ 0x80) and 0xff around it, against the plain byte search.
        let fill = [0x09u8, 0x0b, 0x8a, 0x8b, 0xff, 0x00, b'a'];
        for len in 0..48usize {
            for f in fill {
                let mut b = vec![f; len];
                assert_eq!(find_newline(&b), None, "len {len} fill {f:#x}");
                for at in 0..len {
                    b[at] = b'\n';
                    assert_eq!(
                        find_newline(&b),
                        b.iter().position(|&x| x == b'\n'),
                        "len {len} at {at}"
                    );
                    // A second, later newline never moves the answer.
                    if at + 3 < len {
                        b[at + 3] = b'\n';
                        assert_eq!(find_newline(&b), Some(at));
                        b[at + 3] = f;
                    }
                    b[at] = f;
                }
            }
        }
    }

    #[test]
    fn nxdb87_body_fork_at_moment() {
        let src = tmp("nxdb87-src");
        let dst = tmp("nxdb87-dst");
        let mut b = Body::create(&src).unwrap();
        let _t1 = b.task_add(None, "First", None, 1).unwrap();
        let moment_after_first = b.last_t;
        std::thread::sleep(std::time::Duration::from_millis(2));
        let _t2 = b.task_add(None, "Second", None, 2).unwrap();
        drop(b);

        let (forked, report) = Body::fork_at(&src, &dst, moment_after_first).expect("fork_at");
        assert_eq!(report, ForkReport::default());
        let st = forked.status().expect("status");
        assert_eq!(st.tasks.pending, 1);
        let ledger = forked.ledger().expect("ledger");
        assert!(ledger.render_checklist().contains("First"));
        assert!(!ledger.render_checklist().contains("Second"));
        drop(forked);
        Body::verify(&dst).expect("forked body hash chain verifies");
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dst);
    }

    /// A body whose history was cut can be forked too, and the fork holds the kept files its records name.
    #[test]
    fn a_fork_of_a_trimmed_body_holds_its_base_and_its_kept_files() {
        use crate::body_saga::{CompensatingAction, Reversibility, SagaJournal};
        use crate::body_saga_fs::{Class, FileSaga};
        let (src, dst, root) = (tmp("fork-trim"), tmp("fork-trim-new"), tmp("fork-trim-root"));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"one two").unwrap();
        std::fs::write(root.join("gone.txt"), b"bye").unwrap();
        let mut b = Body::create(&src).unwrap();
        b.task_add(None, "before the cut", None, 1).unwrap();
        b.trim().unwrap();
        assert!(b.status().unwrap().base_seq > 0);
        // A code edit with undo bytes, a saga step with a kept file, and an approval that was not used yet.
        let old = b"one two";
        let id = b.code_keep_before(old).unwrap();
        b.code_edit(
            id,
            CodeEditRec {
                root: "ab".repeat(8),
                path: "a.txt".into(),
                handle: "a.txt#one".into(),
                before_sha: body_atlas::sha256_hex(old),
                after_sha: body_atlas::sha256_hex(b"one three"),
                before_len: old.len() as u64,
                at_ms: 0,
                undone: false,
            },
        )
        .unwrap();
        let undo = CompensatingAction {
            kind: "k".into(),
            target: "t".into(),
            payload_json: "x".repeat(2000),
        };
        let saga = SagaJournal::new();
        saga.record(&mut b, "s", "a", "t", Reversibility::Compensable, Some(&undo), false)
            .unwrap();
        let files = FileSaga::open(&b, &root).unwrap();
        let sid = files.begin(&mut b, "clean up").unwrap();
        assert_eq!(files.external(&mut b, sid, Class::Irreversible, "send the mail", None, None).unwrap_err(), "needs_approval");
        let step = files.pending(&b).unwrap()[0].id;
        files.approve(&mut b, step).unwrap();
        let moment = b.last_t;
        std::thread::sleep(std::time::Duration::from_millis(3));
        b.task_add(None, "after the moment", None, 1).unwrap();
        let before = Body::verify(&src);
        drop(b);
        before.unwrap();

        let (f, report) = Body::fork_at(&src, &dst, moment).unwrap();
        assert_eq!(
            (report.undo_files_copied, report.saga_files_copied, report.approvals_withdrawn),
            (1, 1, 1),
            "{report:?}"
        );
        assert_eq!((report.undo_files_missing, report.saga_files_missing), (0, 0));
        assert_eq!(f.code_before(id).unwrap(), old);
        assert_eq!(saga.list(&f, None, 5).unwrap()[0].compensating.as_ref().unwrap(), &undo);
        let list = f.ledger().unwrap().render_checklist();
        assert!(list.contains("before the cut") && !list.contains("after the moment"), "{list}");
        // SECURITY: the approval belongs to the old body; the fork asks again (OWASP LLM06).
        let mut f = f;
        assert_eq!(files.pending(&f).unwrap().len(), 1);
        assert_eq!(
            files.external(&mut f, sid, Class::Irreversible, "send the mail", None, Some(step)).unwrap_err(),
            "approval_mismatch"
        );
        drop(f);
        let v = Body::verify(&dst).unwrap();
        assert!(v.checkpoint_matches && v.undo_files_checked == 1);
        let mut old_body = Body::open_rw(&src).unwrap();
        files
            .external(&mut old_body, sid, Class::Irreversible, "send the mail", None, Some(step))
            .unwrap();
        drop(old_body);

        // Nothing is written over, into the old body, or left behind.
        assert!(Body::fork_at(&src, &dst, moment).unwrap_err().contains("not empty"));
        assert!(Body::fork_at(&src, &src.join("inside"), moment)
            .unwrap_err()
            .contains("inside the old one"));
        assert!(Body::fork_at(&src, &tmp("fork-early"), 1).unwrap_err().starts_with("history_trimmed"));
        // A damaged kept file stops the fork, and no half body stays.
        std::fs::write(src.join(UNDO_DIR).join(undo_name(id)), b"changed").unwrap();
        let bad = tmp("fork-bad");
        assert!(Body::fork_at(&src, &bad, moment).unwrap_err().contains("undo bytes"));
        assert!(!bad.exists());
        let parent = bad.parent().unwrap();
        let mark = format!(".{}.fork-", bad.file_name().unwrap().to_string_lossy());
        assert!(!std::fs::read_dir(parent)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(&mark)));
        for d in [&src, &dst, &root] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// The checkpoint `name` in `d` as an nxdb without the label marks wrote it: no `peer_label`, no `body_needs`.
    fn as_older_nxdb(d: &Path, name: &str) {
        let cp = d.join(name);
        let (c, f, _) = read_checkpoint(&cp).unwrap();
        let mut segs = f.segments(false).unwrap();
        drop(f);
        let atlas = String::from_utf8(segs[0].1.clone()).unwrap();
        segs[0].1 = atlas.replace(",\"peer_label\":true", "").into_bytes();
        let names: Vec<&str> = segs.iter().map(|s| s.0).collect();
        rewrite_checkpoint(&cp, FORMAT, &names, &(c, segs.clone()));
    }

    /// Fractions in stored records: a folded body opens and verifies, also when an older nxdb read one of them a last bit
    /// off before it wrote the checkpoint. Any other difference still fails.
    #[test]
    fn stored_fractions_do_not_damage_a_body() {
        let d = tmp("fractions");
        let mut b = Body::create(&d).unwrap();
        let mut x = 0.123_456_789_f64;
        for i in 0..200 {
            x = 3.7 * x * (1.0 - x);
            b.stores_write(vec![RecSet::put("aff", &format!("k{i}"), serde_json::json!({ "p": x }))])
                .unwrap();
        }
        b.fold().unwrap();
        drop(b);
        let v = Body::verify(&d).unwrap();
        assert!(v.checkpoint_matches && v.values_rounded == 0, "{v:?}");
        assert!(!serde_json::to_string(&v).unwrap().contains("values_rounded"));
        use crate::body_records::RecordsView;
        let last = |b: &Body| b.stores().unwrap().get("aff", "k199").unwrap()["p"].as_f64().unwrap();
        assert_eq!(last(&Body::open(&d).unwrap()).to_bits(), x.to_bits());

        let refold = |steps: u64| {
            let mut b = Body::open_rw(&d).unwrap();
            let y = f64::from_bits(x.to_bits() + steps);
            b.task_add(None, "one", None, 1).unwrap();
            let p = [RecSet::put("aff", "k199", serde_json::json!({ "p": y }))];
            b.fac.0.records.get_mut(&dec_records).unwrap().apply(&p).unwrap();
            b.fold().unwrap();
        };
        refold(1);
        let v = Body::verify(&d).unwrap();
        assert!(v.checkpoint_matches && v.values_rounded == 1, "{v:?}");
        refold(100);
        assert!(Body::verify(&d).unwrap_err().contains("does not equal a replay"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// NXDB-99 for bodies that an older nxdb folded: the names other machines gave are found again in the journal, so
    /// they never leave under this machine's key, and the body verifies.
    #[test]
    fn names_from_other_machines_are_told_apart_in_a_body_of_an_older_nxdb() {
        let d = tmp("peer-label-old");
        let mut b = Body::create(&d).unwrap();
        let apps = ["mail".to_string()];
        let see = |b: &mut Body, name: &str| b.observe_tree("mail", &node("window", name, vec![])).unwrap().id;
        let (theirs, mine, both) = (see(&mut b, "Inbox"), see(&mut b, "Sent"), see(&mut b, "Drafts"));
        let peer = |id: &str, label: &str| body_atlas::PeerState {
            id: id.into(),
            app: "mail".into(),
            source: "tree".into(),
            dhash: None,
            nodes: 1,
            label: Some(label.into()),
        };
        let seg = PeerSegment {
            states: vec![peer(&theirs, "their inbox"), peer(&both, "their drafts")],
            edges: vec![],
        };
        b.atlas_import_peer(&seg, &apps).unwrap();
        b.label(&mine, "my sent").unwrap();
        b.label(&both, "my drafts").unwrap();
        b.fold().unwrap();
        drop(b);
        let shared = |b: &Body| {
            let s = b.atlas_export_peer(&apps, true).unwrap();
            let mut v: Vec<String> = s.states.into_iter().filter_map(|x| x.label).collect();
            v.sort();
            (v, b.labels_left_out(&apps).unwrap())
        };
        let want = (vec!["my drafts".to_string(), "my sent".to_string()], 1);
        assert_eq!(shared(&Body::open(&d).unwrap()), want);
        // Every checkpoint of this nxdb names what a reader must know.
        let needs = |d: &Path| {
            let r = PartitionReader::open(&d.join(CHECKPOINT_FILE)).unwrap();
            r.manifest().attrs.get("body_needs").cloned()
        };
        assert_eq!(needs(&d).as_deref(), Some("peer_labels"));

        as_older_nxdb(&d, CHECKPOINT_FILE);
        assert_eq!(needs(&d), None);
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        assert_eq!(shared(&Body::open(&d).unwrap()), want, "asked from the journal, nothing written");
        assert_eq!(needs(&d), None);
        // The next fold writes the marks.
        let mut b = Body::open_rw(&d).unwrap();
        b.task_add(None, "one", None, 1).unwrap();
        b.fold().unwrap();
        drop(b);
        assert_eq!(needs(&d).as_deref(), Some("peer_labels"));
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        assert_eq!(shared(&Body::open(&d).unwrap()), want);

        // Cut by the older nxdb: nothing says any more who gave a name from before the cut, so all of them stay here
        // until the person names the screen again.
        let mut b = Body::open_rw(&d).unwrap();
        b.trim().unwrap();
        let base = base_name(b.status().unwrap().base_seq);
        drop(b);
        assert_eq!(shared(&Body::open(&d).unwrap()), want, "cut by this nxdb the marks stay");
        as_older_nxdb(&d, CHECKPOINT_FILE);
        as_older_nxdb(&d, &base);
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        assert_eq!(shared(&Body::open(&d).unwrap()), (vec![], 3));
        let mut b = Body::open_rw(&d).unwrap();
        b.label(&mine, "my sent").unwrap();
        assert_eq!(shared(&b), (vec!["my sent".to_string()], 2));
        b.fold().unwrap();
        drop(b);
        assert!(Body::verify(&d).unwrap().checkpoint_matches);
        assert_eq!(shared(&Body::open(&d).unwrap()), (vec!["my sent".to_string()], 2));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn nxdb93_needs_list_reports_missing_feature_by_name() {
        assert!(check_needs(None).unwrap().is_empty());
        assert_eq!(check_needs(Some("peer_labels")).unwrap(), vec!["peer_labels"]);
        let err = check_needs(Some("peer_labels, future_quantum_sync")).unwrap_err();
        assert!(err.contains("future_quantum_sync"), "{err}");
    }
}
