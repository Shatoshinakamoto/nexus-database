// =============================================================================
// File: crates/nxdb/src/serve_embodied.rs
// Purpose: NXDB-58.W2 / W13 and NXDB-68: the body directory (body_directory.rs), the reputation book
//          (body_reputation.rs) and the gap board (serve_gaps.rs) of `nxdb serve --embodied`, each on a body of its own
//          under `<store>/embodied/`. Off by default. serve.rs owns HTTP, auth, rate limits and audit; this file turns a
//          checked request into an answer.
//            GET  /v1/bodies?capability=&app=&os=&sandbox=&device=&after=&limit=   who can do this? (any token)
//            POST /v1/bodies                a machine's own signed advert or withdrawal (any token, hourly budget)
//            GET  /v1/reputation/{node key} a machine's counts and score (any token)
//            POST /v1/reputation            one [`Event`] from the reporter (admin token)
//            GET  /v1/embodied/gaps?kind=&app=   what agents cannot do yet, from k machines on (any token)
//            POST /v1/embodied/gaps         a machine's own signed report (any token, hourly budget)
// Inputs:  request parts (UNTRUSTED), the witnessed receipt-log heads and revocation list of this store.
// Outputs: (status, JSON).
// Security controls:
//   - NIST AC-3 / AC-6, CM-7: opt-in; only an admin reports outcomes; an advert and a gap report need their machine's
//     own signature.
//   - CWE-345: `logged` is accepted only against a tree head this server witnessed itself (`--receipt-log-key`).
//   - EMB-47: a machine whose key is on the held master-signed revocation list cannot be listed, advertise or report; a
//     list that cannot be read stops the directory and the reports (CWE-636, fail closed).
//   - CWE-20 / CWE-400: strict event and advert shapes; directory answers of at most 200 entries.
//   - CWE-209: fixed short codes; body and file errors are `io`.
// Dependencies: serde, serde_json (pinned); body_directory.rs, body_reputation.rs, serve_gaps.rs, serve_witness.rs.
// =============================================================================

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use crate::body::Body;
use crate::body_directory::{open_or_create, Directory, Listed, Query, SignedAdvert, MAX_PAGE};
use crate::body_reputation as rep;
use crate::body_witness::Witnessed;
use crate::named_json;
use crate::serve_gaps::{Board, SignedGap};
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

/// The structs inside an [`Event`]; every other field passes unread.
#[derive(Deserialize)]
struct EventStructs {
    #[serde(rename = "verdict")]
    _verdict: Option<Witnessed>,
}

/// What `serve_witness::revocations_stamp` answers: the list file's length and time, and the lists stored so far.
type Stamp = (u64, Option<std::time::SystemTime>, u64);

/// The open directory, reputation book and gap board, and the revoked keys last read.
pub struct Embodied {
    directory: Mutex<Directory>,
    book: Mutex<Body>,
    gaps: Mutex<Board>,
    revoked: Mutex<Option<(Stamp, BTreeSet<String>)>>,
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
        "daily_limit" => 429,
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
    /// Opens (or creates) the three books under `<root>/embodied/`.
    ///
    /// # Errors
    /// Body errors: a damaged or locked book stops the server instead of starting empty (CWE-636).
    pub fn open(root: &Path) -> Result<Embodied, String> {
        let d = root.join("embodied");
        std::fs::create_dir_all(&d).map_err(|_| "cannot create the embodied folder")?;
        Ok(Embodied {
            directory: Mutex::new(Directory::open(&d.join("directory"))?),
            book: Mutex::new(open_or_create(&d.join("reputation"))?),
            gaps: Mutex::new(Board::open(&d.join("gaps"), crate::body_receipts::now_ms())?),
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
            let s: SignedAdvert = named_json::read(body).map_err(|_| "bad_advert")?;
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
            // SECURITY: serde reads a tagged enum through a buffer that also takes lists, so the structs in it are read
            // once more from named fields only (NXDB-100, CWE-436).
            named_json::read::<EventStructs>(body).map_err(|_| "bad_event")?;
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

    /// `POST /v1/embodied/gaps` (NXDB-68): a machine's own signed report. The answer is the gateway's: how many machines
    /// a row needs, never how many it has (CWE-359).
    pub fn report_gap(
        &self,
        root: &Path,
        revocations_key: Option<&str>,
        body: &[u8],
        k: usize,
        now: i64,
    ) -> (u16, Value) {
        answer((|| {
            let s: SignedGap = named_json::read(body).map_err(|_| "bad_gap")?;
            if self.with_revoked(root, revocations_key, |r| r.contains(&s.node_key))? {
                return Err("revoked".into());
            }
            locked(&self.gaps).put(&s, now)?;
            Ok(json!({"recorded": true, "reporters_needed": k}))
        })())
    }

    /// `GET /v1/embodied/gaps` (NXDB-68): the rows that at least `k` machines reported.
    pub fn gaps(&self, kind: Option<&str>, app: Option<&str>, k: usize, now: i64) -> (u16, Value) {
        answer(locked(&self.gaps).list(kind, app, k, now))
    }

    /// `GET /v1/embodied/gaps/board` (NXDB-104): the asked "cannot do yet" rows with the packs that answered them.
    /// Counts and pack ids only; a row is here only when the gap board itself lists it, so its k-anonymity holds
    /// (CWE-359).
    pub fn gap_board(
        &self,
        root: &Path,
        app: Option<&str>,
        intent: Option<&str>,
        status: Option<&str>,
        k: usize,
        now: i64,
    ) -> (u16, Value) {
        answer(crate::serve_intents::board(
            root,
            &locked(&self.gaps),
            app,
            intent,
            status,
            k,
            now,
        ))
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
