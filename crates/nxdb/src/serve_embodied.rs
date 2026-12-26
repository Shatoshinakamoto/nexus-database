// =============================================================================
// File: crates/nxdb/src/serve_embodied.rs
// Purpose: NXDB-58.W2 / W13: the body directory (body_directory.rs) and the reputation book (body_reputation.rs) of
//          `nxdb serve --embodied`, each on a body of its own under `<store>/embodied/`. Off by default. serve.rs owns
//          HTTP, auth, rate limits and audit; this file turns a checked request into an answer.
//            GET  /v1/bodies?capability=&app=&os=&sandbox=&device=&after=&limit=   who can do this? (any token)
//            POST /v1/bodies                a machine's own signed advert or withdrawal (any token, hourly budget)
//            GET  /v1/reputation/{node key} a machine's counts and score (any token)
//            POST /v1/reputation            one [`Event`] from the reporter (admin token)
// Inputs:  request parts (UNTRUSTED), the witnessed receipt-log heads and revocation list of this store.
// Outputs: (status, JSON).
// Security controls:
//   - NIST AC-3 / AC-6, CM-7: opt-in; only an admin reports outcomes; an advert needs its machine's own signature.
//   - CWE-345: `logged` is accepted only against a tree head this server witnessed itself (`--receipt-log-key`).
//   - EMB-47: a machine whose key is on the held master-signed revocation list cannot be listed or advertise; a list that
//     cannot be read stops the directory (CWE-636, fail closed).
//   - CWE-20 / CWE-400: strict event and advert shapes; directory answers of at most 200 entries.
//   - CWE-209: fixed short codes; body and file errors are `io`.
// Dependencies: serde, serde_json (pinned); body_directory.rs, body_reputation.rs, serve_witness.rs.
// =============================================================================

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use crate::body::Body;
use crate::body_directory::{open_or_create, Directory, Listed, Query, SignedAdvert, MAX_PAGE};
use crate::body_reputation as rep;
use crate::body_witness::Witnessed;
use crate::serve_witness as heads;

/// One reputation event (`op` names it).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Event {
    /// A task ended: done with a receipt digest, or failed (no `receipt`).
    Outcome {
        node: String,
        task: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        receipt: Option<String>,
        at_ms: i64,
    },
    /// The task's receipt is leaf `index` of the receipt log at `size` leaves.
    Logged {
        node: String,
        task: String,
        index: u64,
        size: u64,
        proof: Vec<String>,
    },
    /// The requester disputes the result.
    Dispute { node: String, task: String, reason: String },
    /// A second machine's signed verdict (its statement names the task).
    Witness { node: String, verdict: Witnessed },
}

/// What `serve_witness::revocations_stamp` answers: the list file's length and time, and the lists stored so far.
type Stamp = (u64, Option<std::time::SystemTime>, u64);

/// The two open books, the gap board book, and the revoked keys last read.
pub struct Embodied {
    directory: Mutex<Directory>,
    book: Mutex<Body>,
    gaps: Mutex<Body>,
    revoked: Mutex<Option<(Stamp, BTreeSet<String>)>>,
}

/// Minimum distinct reporters before a gap row is listed (NXDB-68).
pub const MIN_GAP_REPORTERS: usize = 3;
/// Daily cap on gap reports per reporter key (NXDB-68, CWE-400).
pub const MAX_DAILY_GAP_REPORTS: u64 = 50;
const KIND_GAP_BOARD: &str = "embodied_gap";
const KIND_GAP_DAILY: &str = "embodied_gap_daily";

/// Inbound gap report payload for `POST /v1/embodied/gaps` (NXDB-68).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GapReportInput {
    pub kind: String,         // "cannot_do" | "a11y"
    pub app: String,          // atlas allow-listed app id
    pub intent: String,       // intent menu word (or "a11y" for accessibility)
    pub reporter_key: String, // distinct reporter key
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredGapBoardRow {
    kind: String,
    app: String,
    intent: String,
    entries: BTreeMap<String, u64>, // one entry per reporter_key per row
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListedGapRow {
    pub kind: String,
    pub app: String,
    pub intent: String,
    pub reporters: usize,
    pub median_count: u64,
}

/// Fixed code of a module error: known short codes pass, anything else (paths, damage texts) is `io` (CWE-209).
fn code(e: String) -> String {
    let word = e.len() <= 40
        && e.bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit());
    if word && e != "store" && e != "read_only" {
        e
    } else {
        "io".into()
    }
}

fn status(code: &str) -> u16 {
    match code {
        "io" | "bad_head" | "wrong_key" | "bad_list" => 500,
        "unknown_task" => 404,
        "revoked" => 403,
        "directory_full" | "too_many_records" => 503,
        c if c.starts_with("bad_") || c == "not_independent" || c == "receipt_mismatch" => 400,
        _ => 409,
    }
}

type Answer = Result<Value, String>;

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while holding the lock leaves the body as journaled (each change is one record), so go on.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Embodied {
    /// Opens (or creates) both books under `<root>/embodied/`.
    ///
    /// # Errors
    /// Body errors: a damaged or locked book stops the server instead of starting empty (CWE-636).
    pub fn open(root: &Path) -> Result<Embodied, String> {
        let d = root.join("embodied");
        std::fs::create_dir_all(&d).map_err(|_| "cannot create the embodied folder")?;
        Ok(Embodied {
            directory: Mutex::new(Directory::open(&d.join("directory"))?),
            book: Mutex::new(open_or_create(&d.join("reputation"))?),
            gaps: Mutex::new(open_or_create(&d.join("gaps"))?),
            revoked: Mutex::new(None),
        })
    }

    /// Runs `f` with the revoked machine keys (empty when no revocation key is pinned or no list is held).
    fn with_revoked<R>(
        &self,
        root: &Path,
        key: Option<&str>,
        f: impl FnOnce(&BTreeSet<String>) -> R,
    ) -> Result<R, String> {
        let Some(key) = key else {
            return Ok(f(&BTreeSet::new()));
        };
        let mut g = locked(&self.revoked);
        let stamp = heads::revocations_stamp(root);
        if g.as_ref().is_none_or(|(s, _)| *s != stamp) {
            *g = Some((stamp, heads::revoked_keys(root, key)?));
        }
        Ok(f(g.as_ref().map(|x| &x.1).unwrap_or(&BTreeSet::new())))
    }

    /// `POST /v1/bodies`.
    pub fn advertise(&self, root: &Path, revocations_key: Option<&str>, body: &[u8], now: i64) -> (u16, Value) {
        answer((|| {
            let s: SignedAdvert = serde_json::from_slice(body).map_err(|_| "bad_advert")?;
            let a = crate::body_directory::verify(&s)?;
            if self.with_revoked(root, revocations_key, |r| r.contains(&a.node_key))? {
                return Err("revoked".into());
            }
            locked(&self.directory).put(&s, now)?;
            Ok(json!({"node_key": a.node_key, "expires_at": a.expires_at}))
        })())
    }

    /// `GET /v1/bodies`: the signed adverts of matching live machines, each with its reputation, and the cursor of
    /// the next page. The server is not a trust anchor: a reader verifies every advert itself.
    pub fn find(
        &self,
        root: &Path,
        revocations_key: Option<&str>,
        q: &Query<'_>,
        after: Option<&str>,
        limit: usize,
        now: i64,
    ) -> (u16, Value) {
        answer((|| {
            let limit = limit.clamp(1, MAX_PAGE);
            let mut page: Vec<Listed> = Vec::new();
            let mut next = None;
            self.with_revoked(root, revocations_key, |revoked| {
                let dir = locked(&self.directory);
                let mut from = after.map(str::to_string);
                // Hidden (revoked) machines do not use up the page.
                loop {
                    let got = dir.find(q, from.as_deref(), MAX_PAGE, now)?;
                    let full = got.len() == MAX_PAGE;
                    from = got.last().map(|l| l.advert.node_key.clone());
                    for a in got.into_iter().filter(|l| !revoked.contains(&l.advert.node_key)) {
                        if page.len() == limit {
                            next = page.last().map(|p| p.advert.node_key.clone());
                            return Ok::<_, String>(());
                        }
                        page.push(a.clone());
                    }
                    if !full {
                        return Ok(());
                    }
                }
            })??;
            let book = locked(&self.book);
            let rows = page
                .iter()
                .map(|l| {
                    Ok(json!({"advert": l.signed.advert, "sig": l.signed.sig,
                        "reputation": rep::reputation(&book, &l.advert.node_key)?}))
                })
                .collect::<Result<Vec<Value>, String>>()?;
            Ok(json!({"bodies": rows, "next": next}))
        })())
    }

    /// `GET /v1/reputation/{node}`.
    pub fn reputation(&self, node: &str) -> (u16, Value) {
        answer(rep::reputation(&locked(&self.book), node).map(|r| json!({"node_key": node, "reputation": r})))
    }

    /// `POST /v1/reputation`; `log_key` is the pinned receipt-log key.
    pub fn event(&self, root: &Path, log_key: Option<&str>, body: &[u8], now: i64) -> (u16, Value) {
        answer((|| {
            let e: Event = serde_json::from_slice(body).map_err(|_| "bad_event")?;
            // Read the witnessed head before taking the book's lock.
            let proven = match &e {
                Event::Logged { size, proof, .. } => {
                    let key = log_key.ok_or("log_not_configured")?;
                    let proof = heads::proof_hashes(proof).ok_or("bad_proof")?;
                    // SECURITY: only a head this server witnessed itself counts (CWE-345).
                    let root = heads::root_at(root, *size, key)?.ok_or("head_not_witnessed")?;
                    Some((root, proof))
                }
                _ => None,
            };
            let mut b = locked(&self.book);
            let node = match &e {
                Event::Outcome {
                    node,
                    task,
                    receipt,
                    at_ms,
                } => {
                    rep::record(&mut b, node, task, receipt.as_deref(), *at_ms, now)?;
                    node
                }
                Event::Logged {
                    node,
                    task,
                    index,
                    size,
                    ..
                } => {
                    let (root, proof) = proven.ok_or("bad_event")?;
                    rep::prove_logged(&mut b, node, task, *index, *size, &root, &proof)?;
                    node
                }
                Event::Dispute { node, task, reason } => {
                    rep::dispute(&mut b, node, task, reason, now)?;
                    node
                }
                Event::Witness { node, verdict } => {
                    rep::witness(&mut b, node, verdict)?;
                    node
                }
            };
            Ok(json!({"node_key": node, "reputation": rep::reputation(&b, node)?}))
        })())
    }

    /// `POST /v1/embodied/gaps` (NXDB-68): one entry per reporter key per row, daily cap per key.
    pub fn report_gap(&self, body: &[u8], now: i64) -> (u16, Value) {
        answer((|| {
            let input: GapReportInput = serde_json::from_slice(body).map_err(|_| "bad_gap")?;
            if input.kind != "cannot_do" && input.kind != "a11y" {
                return Err("bad_gap_kind".into());
            }
            crate::body_atlas::check_app(&input.app).map_err(|_| "bad_app".to_string())?;
            if input.kind == "cannot_do" {
                crate::body_skills::check_intent(Some(&input.intent)).map_err(|_| "bad_intent".to_string())?;
            } else if input.intent != "a11y" {
                return Err("bad_intent".into());
            }
            if !crate::serve_witness::valid_key(&input.reporter_key) {
                return Err("bad_reporter".into());
            }
            if input.count == 0 || input.count > crate::body_gaps::MAX_REPORT_CONTROLS {
                return Err("bad_count".into());
            }
            let day = now.div_euclid(86_400_000);
            let daily_key = format!("{}|{day}", input.reporter_key);
            let row_key = format!("{}|{}|{}", input.kind, input.app, input.intent);
            let mut g = locked(&self.gaps);
            let daily_used = crate::body_records::get_as::<u64>(g.stores()?, KIND_GAP_DAILY, &daily_key)?.unwrap_or(0);
            if daily_used >= MAX_DAILY_GAP_REPORTS {
                return Err("daily_cap_exceeded".into());
            }
            let mut row = crate::body_records::get_as::<StoredGapBoardRow>(g.stores()?, KIND_GAP_BOARD, &row_key)?
                .unwrap_or(StoredGapBoardRow {
                    kind: input.kind.clone(),
                    app: input.app.clone(),
                    intent: input.intent.clone(),
                    entries: BTreeMap::new(),
                });
            row.entries.insert(input.reporter_key.clone(), input.count);
            let row_val = crate::body_records::to_value(&row).map_err(|e| e.to_string())?;
            let daily_val = serde_json::json!(daily_used + 1);
            g.stores_change(|_| {
                Ok((
                    (),
                    vec![
                        crate::body_records::RecSet::put(KIND_GAP_BOARD, &row_key, row_val),
                        crate::body_records::RecSet::put(KIND_GAP_DAILY, &daily_key, daily_val),
                    ],
                ))
            })?;
            Ok(json!({"accepted": true, "reporters": row.entries.len()}))
        })())
    }

    /// `GET /v1/embodied/gaps` (NXDB-68): listed only at `k` distinct reporters, using medians.
    pub fn list_gaps(&self, min_reporters: usize) -> (u16, Value) {
        answer((|| {
            let k = min_reporters.max(1);
            let g = locked(&self.gaps);
            let view = g.stores()?;
            let mut rows = Vec::new();
            for (_key, text) in view.scan_text(KIND_GAP_BOARD, "") {
                let row: StoredGapBoardRow = serde_json::from_str(text).map_err(|_| "bad_gap_row")?;
                if row.entries.len() < k {
                    continue;
                }
                let mut counts: Vec<u64> = row.entries.values().copied().collect();
                counts.sort_unstable();
                let median_count = counts[counts.len() / 2];
                rows.push(ListedGapRow {
                    kind: row.kind,
                    app: row.app,
                    intent: row.intent,
                    reporters: row.entries.len(),
                    median_count,
                });
            }
            Ok(json!({"gaps": rows}))
        })())
    }
}

fn answer(r: Answer) -> (u16, Value) {
    match r {
        Ok(v) => (200, v),
        Err(e) => {
            let c = code(e);
            (status(&c), json!({ "error": c }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nxdb68_gap_rows_require_k_reporters_use_median_and_enforce_daily_cap() {
        let dir = std::env::temp_dir().join(format!("nxdb68_gaps_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let emb = Embodied::open(&dir).expect("open");
        let now = 1_796_000_000_000i64;

        let post = |reporter: &str, count: u64| {
            let payload = serde_json::to_vec(&GapReportInput {
                kind: "cannot_do".into(),
                app: "notepad".into(),
                intent: "print".into(),
                reporter_key: reporter.into(),
                count,
            })
            .unwrap();
            emb.report_gap(&payload, now)
        };

        // 2 distinct reporters < k=3: not listed yet; duplicate from same reporter overwrites its 1 entry.
        let r1 = "aa".repeat(32);
        let r2 = "bb".repeat(32);
        let r3 = "cc".repeat(32);
        let r4 = "dd".repeat(32);
        assert_eq!(post(&r1, 10).0, 200);
        assert_eq!(post(&r1, 12).0, 200);
        assert_eq!(post(&r2, 100).0, 200);
        let (_, listed_before) = emb.list_gaps(MIN_GAP_REPORTERS);
        assert_eq!(listed_before["gaps"].as_array().unwrap().len(), 0);

        // 3rd distinct reporter crosses k=3; sorted [12, 20, 100] -> median 20.
        assert_eq!(post(&r3, 20).0, 200);
        let (st, listed) = emb.list_gaps(MIN_GAP_REPORTERS);
        assert_eq!(st, 200);
        let gaps = listed["gaps"].as_array().unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0]["reporters"], 3);
        assert_eq!(gaps[0]["median_count"], 20);

        // Daily cap enforced per reporter key (MAX_DAILY_GAP_REPORTS = 50).
        for _ in 0..50 {
            let _ = post(&r4, 1);
        }
        let (cap_status, cap_body) = post(&r4, 1);
        assert_ne!(cap_status, 200);
        assert_eq!(cap_body["error"], "daily_cap_exceeded");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
