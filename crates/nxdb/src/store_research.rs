// =============================================================================
// File: crates/nxdb/src/store_research.rs   (module `store::research`)
// Purpose: NXDB-38, the research cache (catdb parity, plan row NXDB-38): a link that was already read and learned is
//          not fetched again. `research_remember` learns a page's text into a topic of the store (as documents whose
//          `source` is the normalised link, so `compose` cites it) and records the link; `research_lookup` answers
//          Fresh (do not fetch: here is what was learned), Stale (past its time-to-live) or Missing.
//          Two improvements over catdb's `research` table:
//            * a changed page forgets only the documents this cache taught for that link and that no other cached
//              link still uses (catdb forgets the shared passage, so a second link that held the same text loses
//              it; and it can forget a passage a person taught by hand with the same text);
//            * a page over 64 KiB is learned as heading-aware parts (`link#part-N`) instead of one huge passage.
//
//          Files (NXDB-38g, formats in store_research_view.rs): `research.nxdbp`, a checkpoint (one partition file:
//          chunk SHA-256 + Merkle root) with a sorted binary index and one JSON entry per line; `research.journal`,
//          one hash-chained record per remember since the checkpoint; `research-hits.bin`, counted lookups. A fold
//          writes a new checkpoint (synced temp file renamed into place) under the store's edit lock. v1 / v2 files
//          (one JSON segment) are still read and folded into v3 by the first write.
//
// Inputs:  links, titles, page text and topics from agents or tools (untrusted); research.nxdbp (untrusted: chunk-
//          verified, schema-checked with unknown keys refused, every value re-validated).
// Outputs: lookups and reports (JSON-serialisable); documents taught to / forgotten from the store.
// Security controls:
//   - CWE-918: nothing here fetches a URL; links are only normalised text.
//   - CWE-522 / CWE-598 / CWE-200: links that carry a secret (`user:pass@host`, or a parameter such as `token`,
//     `sig` or `api_key`) are refused before anything is stored (`link_secret`); teach and import use the same check
//     for a document's source. Entries that an older version stored stay readable.
//   - CWE-20: scheme allow-list (http, https), 2,048-byte link cap, host characters allow-listed, no control
//     characters or spaces; titles without control characters (cut to 300 characters); time-to-live 0..=3650 days;
//     page text 1 byte..=256 KiB without NUL; at most 100,000 links; research.nxdbp at most 64 MiB (CWE-400).
//   - CWE-362 / CWE-367: remember holds the store's edit lock across its forgets, teaches and the journal append, so
//     two writers never interleave; a lookup that counts a hit re-reads the cache under the lock.
//   - NIST SI-7 / CWE-345: a cached document is only returned when its partition passes its Merkle root check and
//     its text still has the SHA-256 recorded when it was learned; a damaged partition is an error (fail closed).
//   - Crash safety: an interrupted remember leaves either the old entry (the next remember repairs it) or extra
//     documents of this link (the next remember finds them by their text and source); a torn journal append is
//     never read, a checkpoint appears whole or not at all.
// Dependencies: sha2 (pinned, FIPS 180-4 SHA-256), serde / serde_json (pinned), store_edit.rs, store_import.rs.
//          `normalize_url` is ported from nexus-engine crates/nexus-catdb/src/research.rs (same owner, same licence
//          MIT OR Apache-2.0) so both databases give one link the same key.
// =============================================================================

use super::edit::{lock_once, roll_forward, Edits, NewDoc, MAX_TEXT_BYTES};
use super::import::{chunk_markdown, DEFAULT_CHUNK_CHARS, MAX_DOC_CHUNKS};
use super::{
    is_part_file, read_leaves_and_parts, read_segment, DocLine, SlicedUse, Store, MAX_DOCS_BYTES, ROUTER_FORMAT,
    STORE_FORMAT,
};
use crate::lessons::text::{looks_secret, SECRET_KEYS};
use crate::partition::{hex, PartitionReader};
use crate::router::valid_topic;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[path = "store_research_view.rs"]
mod view;
use view::{fold, StateRec, View};

/// The research cache file in a store folder.
pub const RESEARCH_FILE: &str = "research.nxdbp";
/// Format tag of research.nxdbp written now (NXDB-38g: v3 = sorted binary index + one entry per line, with
/// research.journal beside it; layout in store_research_view.rs).
pub const RESEARCH_FORMAT: &str = "nxdb-research-v3";
/// Format tag of research.nxdbp from NXDB-38b to NXDB-38e (still read: one JSON segment with the store-state stamp
/// and the hit-log epoch; the first write folds it into v3).
const RESEARCH_FORMAT_V2: &str = "nxdb-research-v2";
/// Format tag of research.nxdbp before NXDB-38b (still read: no stamp, epoch 0).
const RESEARCH_FORMAT_V1: &str = "nxdb-research-v1";
/// NXDB-38b: hit log beside research.nxdbp: 40-byte records (32-byte link key, 8-byte epoch LE), appended and synced
/// by a counted lookup instead of rewriting research.nxdbp.
pub const HITS_FILE: &str = "research-hits.bin";
const HIT_RECORD: usize = 40;
/// Hit log size at which a counted lookup folds the hits into research.nxdbp (26,214 hits).
const MAX_HITS_BYTES: u64 = 1 << 20;
/// Longest accepted link (catdb's cap).
pub const MAX_URL_LEN: usize = 2048;
/// Longest kept title, in characters (catdb's cap).
pub const MAX_TITLE_CHARS: usize = 300;
/// Longest time-to-live, in days (catdb's cap).
pub const MAX_TTL_DAYS: u32 = 3650;
/// Largest page text remembered at once (catdb's cap).
pub const MAX_PAGE_BYTES: usize = 256 * 1024;
/// Most links in one cache (CWE-400).
pub const MAX_ENTRIES: usize = 100_000;
/// Largest research.nxdbp segment read (CWE-400).
const MAX_FILE_BYTES: u64 = 64 << 20;

/// Query parameters that only track clicks and never change the page.
fn is_tracking_param(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("utm_") || matches!(n.as_str(), "fbclid" | "gclid" | "mc_cid" | "mc_eid" | "msclkid")
}

/// Normalises a link for the research cache (same rules as catdb, so both give one page one key).
///
/// * `raw`: the link as given (untrusted).
/// * Returns the normalised link: lowercase scheme and host, default port removed, fragment removed, tracking
///   parameters removed, empty path written as `/`.
/// * Errors: a plain message for anything that is not an `http`/`https` link, or one that carries a user name or
///   password.
///
/// Security: CWE-20 (scheme and host allow-lists, length cap, no control characters or spaces), CWE-522 (links
/// with credentials are refused, never stored). A secret in a parameter is NOT refused here but where a link is
/// stored ([`refuse_link_secret`]): this function also checks entries that are already in a cache, and those must
/// stay readable.
pub fn normalize_url(raw: &str) -> Result<String, String> {
    let bad = || "link must be a plain http or https URL (at most 2,048 bytes)".to_string();
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_URL_LEN || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(bad());
    }
    let (scheme, rest) = s.split_once("://").ok_or_else(bad)?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(bad());
    }
    // The fragment never reaches the server.
    let rest = rest.split('#').next().unwrap_or("");
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(auth_end);
    if authority.contains('@') {
        // SECURITY: credentials in links are refused, never stored (CWE-522).
        return Err("links with a user name or password are refused".into());
    }
    let mut host = authority.to_ascii_lowercase();
    let default_port = if scheme == "http" { ":80" } else { ":443" };
    if host.ends_with(default_port) && !host.ends_with(']') {
        host.truncate(host.len() - default_port.len());
    }
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']' | '_'))
    {
        return Err(bad());
    }
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (tail, None),
    };
    let path = if path.is_empty() { "/" } else { path };
    let mut out = format!("{scheme}://{host}{path}");
    if let Some(q) = query {
        let kept: Vec<&str> = q
            .split('&')
            .filter(|kv| !kv.is_empty())
            .filter(|kv| !is_tracking_param(kv.split('=').next().unwrap_or("")))
            .collect();
        if !kept.is_empty() {
            out.push('?');
            out.push_str(&kept.join("&"));
        }
    }
    Ok(out)
}

/// Endings of parameter names whose value opens something for whoever holds it, whatever the value looks like. All
/// lists here are compared with [`plain_name`], so `accessToken`, `access-token` and `ACCESS_TOKEN` are one name.
const SECRET_ENDINGS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "bearer",
    "jwt",
    "jsessionid",
    "phpsessid",
    "xamzsignature",
    "xamzcredential",
    "xgoogsignature",
    "xgoogcredential",
    "awsaccesskeyid",
];

/// Names that end like the ones above and hold a place in a list instead: they open nothing.
const PLACE_ENDINGS: &[&str] = &["pagetoken", "nexttoken", "continuationtoken", "synctoken"];

/// Endings of names that count when the value is long and mixed, as every real one is ([`is_long_mixed`]).
const LONG_ENDINGS: &[&str] = &["signature", "sessionid", "accesskey"];

/// Parameters that are often a plain page number or name, and sometimes a login: only a value that looks like a
/// secret counts. The endings of [`SECRET_KEYS`] (`key`, `auth`, ...) are treated the same way.
const MAYBE_SECRET_PARAMS: &[&str] = &["sid", "session", "ticket", "code", "pass"];

/// A parameter name in lower case without separators.
fn plain_name(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '-' | '_' | '.'))
        .collect::<String>()
        .to_ascii_lowercase()
}

/// `text` with every `%XX` decoded (a malformed one stays as it is).
fn unescape(text: &str) -> String {
    let b = text.as_bytes();
    let hex = |i: usize| b.get(i).and_then(|c| char::from(*c).to_digit(16));
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match (b[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(hi), Some(lo)) => {
                out.push((hi * 16 + lo) as u8);
                i += 3;
            }
            (c, _, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// True for 16 or more characters without spaces that hold letters and digits (signatures, UUIDs, session ids).
fn is_long_mixed(value: &str) -> bool {
    value.len() >= 16
        && !value.contains(char::is_whitespace)
        && value.bytes().any(|b| b.is_ascii_digit())
        && value.bytes().any(|b| b.is_ascii_alphabetic())
}

/// True for the values of a secret's name that are none: a plain switch (`?reset_password=true`) and, for the bare
/// name `token`, a currency symbol or the public address of one (`?token=USDC`).
fn opens_nothing(name: &str, value: &str) -> bool {
    let symbol = (2..=6).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_uppercase());
    let address = value
        .strip_prefix("0x")
        .is_some_and(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    ["", "0", "1", "true", "false", "yes", "no", "on", "off"].contains(&value.to_ascii_lowercase().as_str())
        || (name == "token" && (symbol || address))
}

/// The name of the part of `link` that carries a secret, or None for a plain link, file name or label.
///
/// Reads the user part before a host, and the parameters after `?`, `&`, `;` and `#` (also in a link without its
/// scheme). A user part counts with a password (`user:password@`) or when it looks like a token itself; a plain name
/// as in `ssh://git@host` does not. Names on [`SECRET_ENDINGS`] count with any value but those of [`opens_nothing`];
/// unclear names count when the value looks like a secret, so `key=PROJ-12` stays a page id.
///
/// Security: CWE-522, CWE-598. Returns the NAME, never the value, so the answer can be shown and logged (CWE-532).
/// Best effort: a secret in the path, under an ordinary name, or inside another link that is itself a value is not
/// seen.
///
/// Public so that a program which notes links outside a store (nexus-engine's site learner) refuses the same ones.
pub fn link_secret(link: &str) -> Option<&str> {
    // The host part follows `scheme://`, or `//` alone at the start of the link.
    for (at, _) in link.match_indices("//") {
        if at != 0 && !link[..at].ends_with(':') {
            continue; // an empty folder name in a path
        }
        let rest = &link[at + 2..];
        let end = rest.find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace());
        if let Some((user, _)) = rest[..end.unwrap_or(rest.len())].rsplit_once('@') {
            if user.contains(':') || looks_secret(user) {
                return Some("user name or password");
            }
        }
    }
    // The first piece is the path: it holds no parameter. A label may be a sentence: names and values end at a space.
    link.split(['?', '&', ';', '#']).skip(1).find_map(|kv| {
        let (name, value) = kv.split_once('=')?;
        let name = name.rsplit(char::is_whitespace).next().unwrap_or("");
        let value = unescape(value.split(char::is_whitespace).next().unwrap_or(""));
        let n = plain_name(&unescape(name));
        let ends = |list: &[&str]| list.iter().any(|e| n.ends_with(e));
        let secret = if ends(PLACE_ENDINGS) {
            false
        } else if n == "sig" || ends(SECRET_ENDINGS) {
            !opens_nothing(&n, &value)
        } else {
            (ends(LONG_ENDINGS) && is_long_mixed(&value))
                || ((MAYBE_SECRET_PARAMS.contains(&n.as_str()) || ends(SECRET_KEYS)) && looks_secret(&value))
        };
        secret.then_some(name)
    })
}

/// Refuses `text` before it is stored when it carries a secret. `what` (`link` or `source`) starts the message, which
/// gives it its fixed code for tools (`bad_url` / `bad_source`, `op::code_of`).
///
/// Security: a stored link is shown to models and people and copied with the store; the check stands before the
/// first write, and nothing is cut out silently, because a shortened link would be another page's key (CWE-522).
pub(super) fn refuse_link_secret(what: &str, text: &str) -> Result<(), String> {
    match link_secret(text) {
        None => Ok(()),
        Some(name) => Err(format!(
            "{what} carries a secret ({}): nothing was stored; give it without that part, and change the secret if \
             others could see it",
            // SECURITY: the name is untrusted text: printable and short (CWE-117).
            name.chars().filter(|c| !c.is_control()).take(40).collect::<String>()
        )),
    }
}

/// SHA-256 (hex) of a normalised link: the cache key (same as catdb's).
pub fn url_key(normalized: &str) -> String {
    hex(&Sha256::digest(normalized.as_bytes()))
}

fn sha_hex(s: &str) -> String {
    hex(&Sha256::digest(s.as_bytes()))
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// One document a cached link learned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DocRef {
    id: u64,
    /// Partition file holding it (documents never move between partition files; compaction keeps them).
    partition: String,
    /// SHA-256 of its text when it was learned (a different document under a reused id is never returned).
    sha256: String,
    /// True when this cache taught it (it carries this link as its source); only such documents are forgotten when
    /// the page changes. False: the same text was already in the topic (taught by hand or from another link).
    owned: bool,
    /// NXDB-38b: byte offset of its line in the partition's `docs/jsonl` when it was taught (a lookup reads that
    /// one chunk first; a line that moved since, after a forget in the same partition, is found by a full read).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    offset: Option<u64>,
}

/// One cached link.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    key: String,
    url: String,
    title: String,
    content_sha256: String,
    topic: String,
    docs: Vec<DocRef>,
    fetched_at: i64,
    expires_at: Option<i64>,
    hits: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EntriesFile {
    entries: Vec<Entry>,
    /// NXDB-38b: the store state the file was written at, with the roots of the partitions its entries name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state: Option<Stamp>,
    /// NXDB-38b: hits in the hit log with this epoch are not yet in the entries' `hits`.
    #[serde(default)]
    epoch: u64,
}

/// NXDB-38b: "when the store's router root is `router_root` and its edits generation is `generation`, partition
/// file F has root `roots[F]`". Every edit raises the generation and a compaction changes the router root, so while
/// both still match, these roots are the committed ones and a lookup needs neither the router's partition list nor
/// the edits file (1.5 + 0.5 ms of a 241k-store lookup).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stamp {
    router_root: String,
    generation: u64,
    roots: BTreeMap<String, String>,
}

/// research.nxdbp in memory.
#[derive(Debug, Default)]
struct Cache {
    entries: BTreeMap<String, Entry>,
    state: Option<Stamp>,
    epoch: u64,
}

/// What a lookup found (`status`: `fresh`, `stale` or `missing`).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ResearchLookup {
    /// Cached and within its time-to-live: do not fetch it again.
    Fresh {
        url: String,
        title: String,
        /// Topic the page was learned into (`None` if its documents were forgotten since).
        topic: Option<String>,
        /// The learned text, parts joined by a blank line (`None` if its documents were forgotten since).
        text: Option<String>,
        content_sha256: String,
        /// Document ids the page was learned as.
        docs: Vec<u64>,
        /// Unix seconds.
        fetched_at: i64,
        /// Unix seconds, `None` = never stale.
        expires_at: Option<i64>,
        /// Times this entry answered a counted lookup.
        hits: u64,
    },
    /// Cached but past its time-to-live: fetch it again and call `research_remember`.
    Stale { url: String, fetched_at: i64 },
    /// Never read.
    Missing { url: String },
}

/// What one `research_remember` did.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResearchReport {
    pub url: String,
    pub key: String,
    pub topic: String,
    /// Document ids of the page (one, or one per part for a page over 64 KiB).
    pub docs: Vec<u64>,
    /// Documents written (0 when the topic already held the text).
    pub new: usize,
    /// Old documents of this link forgotten because the page changed.
    pub forgotten: usize,
    /// Where their text may still be readable (as `EditReport::text_may_remain_in`; left out when nowhere).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub text_may_remain_in: Vec<String>,
    /// True when the page had more parts than the cap (the rest was dropped).
    pub truncated: bool,
    pub fetched_at: i64,
    pub expires_at: Option<i64>,
    /// Hits kept from the earlier entry of this link.
    pub hits: u64,
    /// Document bytes of the partitions rewritten (forgets and new documents) plus the bytes written to the research
    /// cache. A wear ledger is settled with [`Store::disk_bytes_written`], which counts whole files.
    pub bytes_written: u64,
    pub ms: f64,
}

/// Reads a v1 / v2 research.nxdbp (before NXDB-38g) whole. Duplicate links and the stamp are checked here; every
/// entry is checked by `check_entry` when it is used ([`View::get`], [`View::all`]).
///
/// Security: chunk-verified read, size cap, unknown keys refused (CWE-20, CWE-502 n/a: JSON into fixed types only,
/// NIST SI-7).
fn load_legacy(r: &mut PartitionReader, v1: bool) -> Result<Cache, String> {
    let f: EntriesFile = serde_json::from_slice(&read_segment(r, "research/entries", MAX_FILE_BYTES)?)
        .map_err(|_| format!("{RESEARCH_FILE} is not valid JSON of the expected shape"))?;
    if f.entries.len() > MAX_ENTRIES {
        return Err(format!("{RESEARCH_FILE} holds too many links"));
    }
    let bad = |what: &str| Err(format!("{RESEARCH_FILE} has an invalid {what}"));
    // SECURITY: the stamp is untrusted input like the rest of the file: 64-hex roots, allow-listed partition names,
    // bounded (CWE-20, CWE-22, CWE-400). A v1 file has none.
    if let Some(st) = &f.state {
        if v1
            || !is_hex64(&st.router_root)
            || st.roots.len() > super::MAX_PARTITIONS
            || st.roots.iter().any(|(n, r)| !is_part_file(n) || !is_hex64(r))
        {
            return bad("store stamp");
        }
    }
    let mut out = BTreeMap::new();
    for e in f.entries {
        if out.insert(e.key.clone(), e).is_some() {
            return bad("duplicate link");
        }
    }
    Ok(Cache {
        entries: out,
        state: f.state,
        epoch: f.epoch,
    })
}

/// Checks one cache entry read from a file (untrusted): normalised link whose key is the entry's key, title, content
/// hash, topic, document list and time-to-live.
///
/// Security: every value is re-validated before it is used or shown (CWE-20, CWE-22: partition names allow-listed).
fn check_entry(e: &Entry) -> Result<(), String> {
    let bad = |what: &str| Err(format!("{RESEARCH_FILE} has an invalid {what}"));
    if normalize_url(&e.url).ok().as_deref() != Some(e.url.as_str()) || url_key(&e.url) != e.key {
        return bad("link");
    }
    if e.title.chars().any(char::is_control) || e.title.chars().count() > MAX_TITLE_CHARS + 1 {
        return bad("title");
    }
    if !is_hex64(&e.content_sha256) || !valid_topic(&e.topic) {
        return bad("entry");
    }
    if e.docs.is_empty()
        || e.docs.len() > MAX_DOC_CHUNKS
        || e.docs
            .iter()
            .any(|d| !is_part_file(&d.partition) || !is_hex64(&d.sha256))
    {
        return bad("document list");
    }
    if e.expires_at.is_some_and(|x| x < e.fetched_at) {
        return bad("time-to-live");
    }
    Ok(())
}

/// NXDB-38b: hits recorded in the hit log under `epoch`, per link key (records of other epochs were folded into
/// research.nxdbp already, or belong to a file that a crash replaced: ignored).
///
/// Security: fixed 40-byte records, a torn last record ignored, at most 2 MiB read (CWE-20, CWE-400); a record
/// only ever adds to a counter (it can never change which text a lookup returns).
fn read_hits(dir: &Path, epoch: u64) -> Result<HashMap<String, u64>, String> {
    let mut f = match File::open(dir.join(HITS_FILE)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(_) => return Err("cannot read the research hit log".into()),
    };
    let mut b = Vec::new();
    Read::by_ref(&mut f)
        .take(2 * MAX_HITS_BYTES)
        .read_to_end(&mut b)
        .map_err(|_| "cannot read the research hit log".to_string())?;
    let mut out = HashMap::new();
    for r in b.as_chunks::<HIT_RECORD>().0 {
        if u64::from_le_bytes(r[32..].try_into().expect("8 bytes")) == epoch {
            *out.entry(hex(&r[..32])).or_insert(0u64) += 1;
        }
    }
    Ok(out)
}

/// NXDB-38b: appends one hit for link `key` (64 hex) under `epoch` and syncs it (as durable as catdb's
/// `UPDATE ... hits = hits + 1`, at a 40-byte append instead of a research.nxdbp rewrite). Returns the log size.
/// Caller holds the edit lock.
fn append_hit(dir: &Path, key: &str, epoch: u64) -> Result<u64, String> {
    let err = |_| "cannot write the research hit log".to_string();
    let mut rec = Vec::with_capacity(HIT_RECORD);
    for i in 0..32 {
        let byte = key
            .get(2 * i..2 * i + 2)
            .and_then(|h| u8::from_str_radix(h, 16).ok())
            .ok_or("bad link key")?;
        rec.push(byte);
    }
    rec.extend_from_slice(&epoch.to_le_bytes());
    use std::io::Seek;
    // Records are written in place at their offset: never truncate the hits file.
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(HITS_FILE))
        .map_err(err)?;
    let len = f.metadata().map_err(err)?.len();
    // A crash can leave a torn record: cut it so every record stays aligned.
    let aligned_len = len - len % HIT_RECORD as u64;
    if len != aligned_len {
        f.set_len(aligned_len).map_err(err)?;
    }
    f.seek(std::io::SeekFrom::Start(aligned_len)).map_err(err)?;
    f.write_all(&rec).and_then(|_| f.sync_data()).map_err(err)?;
    f.metadata().map(|m| m.len()).map_err(err)
}

/// Removes the hit log after its hits were folded and saved (best effort: stale records are ignored anyway).
fn drop_hits(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(HITS_FILE));
}

/// NXDB-38b: the store's committed state (router root, edits generation in force), read from the router's and the
/// edits checkpoint's manifests and the journal's record headers only (NXDB-38e). None when the edits files do not
/// belong to this router state (the slow path then reports the inconsistency).
fn store_state(dir: &Path) -> Result<Option<(String, u64)>, String> {
    let rr = super::open_router(dir)?;
    let a = &rr.manifest().attrs;
    if a.get("store_format").map(String::as_str) != Some(STORE_FORMAT) {
        return Err("not an nxdb store".into());
    }
    let root = rr.manifest().root.clone();
    let folded = a
        .get("edits_generation")
        .and_then(|g| g.parse::<u64>().ok())
        .unwrap_or(0);
    // NXDB-38e: the generation in force is the last journal record's (or the checkpoint's): read light, no JSON.
    let generation = match super::edit::edits_state(dir, &root, Some(folded)) {
        Ok((_, g)) => g,
        Err(_) => return Ok(None),
    };
    Ok(Some((root, generation)))
}

/// NXDB-38b fast path: a page's texts read with the roots the cache's stamp recorded, when the store is still in the
/// stamped state. None (use the slow path) when there is no stamp, the store changed, a partition is not stamped,
/// or a partition's root differs (an edit to finish, or damage: the slow path decides which).
///
/// Security: same checks as the slow path: the partition must have the committed root and every chunk is verified
/// (NIST SI-7, CWE-345); each text must still have the SHA-256 recorded when it was learned.
fn fast_texts(dir: &Path, state: Option<&Stamp>, docs: &[DocRef]) -> Result<Option<Option<Vec<String>>>, String> {
    let Some(st) = state else {
        return Ok(None);
    };
    match store_state(dir)? {
        Some((root, generation)) if root == st.router_root && generation == st.generation => {}
        _ => return Ok(None),
    }
    let wanted = ids_by_part(docs);
    let mut readers: HashMap<&str, PartitionReader> = HashMap::new();
    let mut full: HashMap<&str, HashMap<u64, String>> = HashMap::new();
    let mut out = Vec::with_capacity(docs.len());
    for d in docs {
        let p = d.partition.as_str();
        if !readers.contains_key(p) {
            let Some(want) = st.roots.get(p) else {
                return Ok(None);
            };
            // In `parts/`, or on the warm tier. Its root is compared below either way (NIST SI-7).
            let hot = PartitionReader::open(&dir.join("parts").join(p)).ok();
            let Some(r) = hot.or_else(|| PartitionReader::open(&super::tiers::relocate(dir, p)?).ok()) else {
                return Ok(None);
            };
            if r.manifest().root != *want {
                return Ok(None);
            }
            readers.insert(p, r);
        }
        let r = readers.get_mut(p).expect("opened above");
        // NXDB-38b: the document's own line first (one verified chunk), when its offset is known and still holds it.
        let quick = d
            .offset
            .and_then(|off| line_at(r, off))
            .and_then(|l| serde_json::from_slice::<DocLine>(&l).ok())
            .filter(|x| x.id == d.id && sha_hex(&x.text) == d.sha256);
        if let Some(x) = quick {
            out.push(x.text);
            continue;
        }
        if !full.contains_key(p) {
            let Ok(data) = read_segment(r, "docs/jsonl", MAX_DOCS_BYTES) else {
                return Ok(None);
            };
            full.insert(p, doc_texts(&data, &wanted[p]));
        }
        match full[p].get(&d.id) {
            Some(text) if sha_hex(text) == d.sha256 => out.push(text.clone()),
            _ => return Ok(Some(None)),
        }
    }
    Ok(Some(Some(out)))
}

/// Longest document line read by offset (64 KiB of text JSON-escaped, plus its source): 1 MiB (CWE-400).
const MAX_LINE_BYTES: u64 = 1 << 20;

/// NXDB-38b: the `docs/jsonl` line starting at byte `off` (without its newline), reading whole verified chunks from
/// `off` until a newline; None when `off` is out of range, no newline comes within 1 MiB, or a chunk fails its check.
fn line_at(r: &mut PartitionReader, off: u64) -> Option<Vec<u8>> {
    let len = r.segment("docs/jsonl")?.length;
    let cb = r.manifest().chunk_bytes;
    if off >= len {
        return None;
    }
    let mut end = (off / cb + 1) * cb;
    loop {
        let to = end.min(len);
        let b = r.read_range("docs/jsonl", off, to - off, MAX_LINE_BYTES).ok()?;
        if let Some(n) = b.iter().position(|c| *c == b'\n') {
            return Some(b[..n].to_vec());
        }
        if to == len || to - off >= MAX_LINE_BYTES {
            return None;
        }
        end += cb;
    }
}

/// The texts of documents `want` in a partition's verified `docs/jsonl` bytes (first line per id; other lines
/// skipped). NXDB-38b: a line that starts `{"id":N,` (how nxdb writes every line: keys in sorted order) with N not
/// wanted is skipped without parsing (a 0.5 MB partition: 1.2 -> 0.4 ms); any other line is parsed in full, so a
/// line in another shape is never missed.
fn doc_texts(data: &[u8], want: &std::collections::HashSet<u64>) -> HashMap<u64, String> {
    let mut out = HashMap::new();
    for l in data.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let quick = l.strip_prefix(b"{\"id\":").and_then(|r| {
            let n = r.iter().take_while(|c| c.is_ascii_digit()).count();
            if n == 0 || n > 20 || r.get(n) != Some(&b',') {
                return None;
            }
            std::str::from_utf8(&r[..n]).ok()?.parse::<u64>().ok()
        });
        if quick.is_some_and(|i| !want.contains(&i)) {
            continue;
        }
        if let Ok(d) = serde_json::from_slice::<DocLine>(l) {
            if want.contains(&d.id) {
                out.entry(d.id).or_insert(d.text);
            }
        }
    }
    out
}

/// Ids wanted per partition file.
fn ids_by_part(docs: &[DocRef]) -> HashMap<&str, std::collections::HashSet<u64>> {
    let mut m: HashMap<&str, std::collections::HashSet<u64>> = HashMap::new();
    for d in docs {
        m.entry(d.partition.as_str()).or_default().insert(d.id);
    }
    m
}

/// The lookup shared by the open-store path and the light path. `slow` returns a page's document texts (None when
/// one was forgotten) and a fresh stamp of the store for partition files `names`. Counting appends to the hit log
/// under the edit lock; a cache whose stamp is missing or stale gets one journal record with a fresh stamp
/// (NXDB-38g: no rewrite of research.nxdbp), so the next lookups take the fast path.
fn lookup_with(
    dir: &Path,
    url: &str,
    count_hit: bool,
    now: i64,
    slow: impl FnOnce(&[DocRef], &BTreeSet<String>) -> Result<(Option<Vec<String>>, Option<Stamp>), String>,
    try_fast: bool,
) -> Result<ResearchLookup, String> {
    let norm = normalize_url(url)?;
    let key = url_key(&norm);
    let _lock = if count_hit { lock_once(dir)? } else { None };
    let mut v = View::open(dir)?;
    let Some(e) = v.get(&key)? else {
        return Ok(ResearchLookup::Missing { url: norm });
    };
    if e.expires_at.is_some_and(|x| x <= now) {
        return Ok(ResearchLookup::Stale {
            url: norm,
            fetched_at: e.fetched_at,
        });
    }
    let fast = if try_fast {
        fast_texts(dir, v.stamp.as_ref(), &e.docs)?
    } else {
        None
    };
    let (texts, restamp) = match fast {
        Some(t) => (t, None),
        None => {
            // The stamp names every cited partition (and this page's, in case it is not listed yet).
            let mut names = v.cited.clone();
            names.extend(e.docs.iter().map(|d| d.partition.clone()));
            slow(&e.docs, &names)?
        }
    };
    let logged = read_hits(dir, v.epoch)?.get(&key).copied().unwrap_or(0);
    let mut hits = e.hits.saturating_add(logged);
    if count_hit {
        hits = hits.saturating_add(1);
        if let Some(st) = restamp.filter(|st| v.stamp.as_ref() != Some(st)) {
            if v.is_legacy() {
                fold(dir)?;
                v = View::open(dir)?;
            }
            let count = v.len();
            v.append(dir, &[], &StateRec::Full(st), count)?;
        }
        if append_hit(dir, &key, v.epoch)? > MAX_HITS_BYTES || v.fold_due() {
            fold(dir)?;
        }
    }
    Ok(ResearchLookup::Fresh {
        url: norm,
        title: e.title.clone(),
        topic: texts.as_ref().map(|_| e.topic.clone()),
        text: texts.map(|t| t.join("\n\n")),
        content_sha256: e.content_sha256.clone(),
        docs: e.docs.iter().map(|d| d.id).collect(),
        fetched_at: e.fetched_at,
        expires_at: e.expires_at,
        hits,
    })
}

/// The stamp for partition files `names` given the root of each (`root_of`); None when one is unknown.
fn stamp_with<'a>(
    router_root: &str,
    generation: u64,
    names: impl IntoIterator<Item = &'a String>,
    root_of: impl Fn(&str) -> Option<String>,
) -> Option<Stamp> {
    let mut roots = BTreeMap::new();
    for n in names {
        roots.insert(n.clone(), root_of(n)?);
    }
    Some(Stamp {
        router_root: router_root.to_string(),
        generation,
        roots,
    })
}

/// NXDB-38 light path: the roots a v2 store's partitions must have, read without the topic models (the router's
/// leaves and partition list, and the committed edits); None for a v1 router.
struct LightRoots {
    dir: PathBuf,
    listed: HashMap<String, String>,
    edits: Option<Edits>,
    /// NXDB-38b: router root and edits generation in force (for a fresh stamp).
    router_root: String,
    generation: u64,
}

impl LightRoots {
    fn load(dir: &Path) -> Result<Option<LightRoots>, String> {
        let mut rr = super::open_router(dir)?;
        let a = &rr.manifest().attrs;
        if a.get("store_format").map(String::as_str) != Some(STORE_FORMAT) {
            return Err("not an nxdb store".into());
        }
        if a.get("router_format").map(String::as_str) != Some(ROUTER_FORMAT) {
            return Ok(None);
        }
        let folded = a.get("edits_generation").and_then(|g| g.parse::<u64>().ok());
        let router_root = rr.manifest().root.clone();
        let (_, parts) = read_leaves_and_parts(&mut rr)?;
        let edits = Edits::load_for(dir, &router_root, folded)?;
        let generation = edits.as_ref().map_or(folded.unwrap_or(0), |e| e.generation);
        Ok(Some(LightRoots {
            dir: dir.to_path_buf(),
            listed: parts.into_iter().map(|p| (p.file, p.root)).collect(),
            edits,
            router_root,
            generation,
        }))
    }

    /// The committed root of partition file `name`, if it is in the store.
    fn root(&self, name: &str) -> Option<String> {
        let edited = self
            .edits
            .as_ref()
            .and_then(|e| e.parts.get(name))
            .map(|p| p.root.clone());
        edited.or_else(|| self.listed.get(name).cloned())
    }

    /// Same answer as `Store::page_texts`, reading each named partition once.
    ///
    /// Security: a partition must have the root the router or the committed edits name (an interrupted edit is
    /// finished from its `.next` file, as `open` does); every chunk is verified while reading (NIST SI-7, CWE-345).
    fn texts(&self, docs: &[DocRef]) -> Result<Option<Vec<String>>, String> {
        let wanted = ids_by_part(docs);
        let mut cache: HashMap<&str, HashMap<u64, String>> = HashMap::new();
        let mut out = Vec::with_capacity(docs.len());
        for d in docs {
            if !cache.contains_key(d.partition.as_str()) {
                let p = d.partition.as_str();
                cache.insert(p, self.read_part(p, &wanted[p])?);
            }
            match cache[d.partition.as_str()].get(&d.id) {
                Some(text) if sha_hex(text) == d.sha256 => out.push(text.clone()),
                _ => return Ok(None),
            }
        }
        Ok(Some(out))
    }

    fn read_part(&self, name: &str, ids: &std::collections::HashSet<u64>) -> Result<HashMap<u64, String>, String> {
        let edited = self
            .edits
            .as_ref()
            .and_then(|e| e.parts.get(name))
            .map(|p| p.root.as_str());
        let Some(want) = edited.or_else(|| self.listed.get(name).map(String::as_str)) else {
            return Err("the research cache names a partition that is not in the store".into());
        };
        // Where `Store::open` reads it: the file in `parts/` when there is one, else the copy on the warm tier. Asked again
        // after `roll_forward`, which puts a file into `parts/`.
        let at = || super::tiers::relocate(&self.dir, name).unwrap_or_else(|| self.dir.join("parts").join(name));
        let failed = || {
            super::tiers::unreadable_hint(&self.dir, name)
                .unwrap_or_else(|| format!("partition {name} failed its check"))
        };
        let mut r = PartitionReader::open(&at()).map_err(|_| failed())?;
        if r.manifest().root != want {
            if edited.is_none() {
                return Err(failed());
            }
            roll_forward(&self.dir, name, want)?;
            r = PartitionReader::open(&at()).map_err(|_| failed())?;
            if r.manifest().root != want {
                return Err(failed());
            }
        }
        let data = read_segment(&mut r, "docs/jsonl", MAX_DOCS_BYTES).map_err(|_| failed())?;
        Ok(doc_texts(&data, ids))
    }
}

/// NXDB-38: looks a link up without opening the whole store. NXDB-38b: when the store is still in the state the
/// cache was stamped at, only research.nxdbp, the router's and edits file's manifests and the page's partitions are
/// read; otherwise the router's partition list and the edits too (and a counted lookup re-stamps the cache). A store
/// with a v1 router falls back to a full open. Same answers and errors as [`Store::research_lookup`].
pub fn research_lookup_dir(dir: &Path, url: &str, count_hit: bool) -> Result<ResearchLookup, String> {
    lookup_with(
        dir,
        url,
        count_hit,
        now_secs(),
        |docs, names| match LightRoots::load(dir)? {
            Some(l) => {
                let stamp = stamp_with(&l.router_root, l.generation, names, |n| l.root(n));
                Ok((l.texts(docs)?, stamp))
            }
            None => {
                let st = Store::open_with(dir, 0, SlicedUse::OneShot)?;
                Ok((st.page_texts(docs)?, st.stamp_names(names)))
            }
        },
        true,
    )
}

impl Store {
    /// NXDB-38: looks a link up in the research cache. Fresh means: do not fetch it again.
    ///
    /// * `count_hit`: add one to the entry's hit count (rewrites research.nxdbp under the edit lock); read-only
    ///   callers (the MCP server) pass false.
    ///
    /// Errors: a refused link, a damaged research.nxdbp, a partition of the page that fails its check, or a page
    /// in a partition this handle does not know (the store changed since it was opened: open it again).
    pub fn research_lookup(&self, url: &str, count_hit: bool) -> Result<ResearchLookup, String> {
        self.research_lookup_at(url, count_hit, now_secs())
    }

    pub(crate) fn research_lookup_at(&self, url: &str, count_hit: bool, now: i64) -> Result<ResearchLookup, String> {
        lookup_with(
            &self.dir,
            url,
            count_hit,
            now,
            |docs, names| Ok((self.page_texts(docs)?, self.stamp_names(names))),
            false,
        )
    }

    /// NXDB-38b: the research cache stamp for partition files `names` as this handle sees the store (None when one
    /// is a partition this handle does not know).
    fn stamp_names<'a>(&self, names: impl IntoIterator<Item = &'a String>) -> Option<Stamp> {
        let by_name: HashMap<&str, usize> = self
            .files
            .iter()
            .enumerate()
            .filter_map(|(i, f)| Some((f.file_name()?.to_str()?, i)))
            .collect();
        stamp_with(&self.router_root, self.generation(), names, |n| {
            by_name.get(n).map(|&i| self.metas[i].root.clone())
        })
    }

    /// The texts of a page's documents, or None when any of them was forgotten (or replaced under its id).
    fn page_texts(&self, docs: &[DocRef]) -> Result<Option<Vec<String>>, String> {
        let mut out = Vec::with_capacity(docs.len());
        for d in docs {
            let p = self.file_index(&d.partition).ok_or(
                "the research cache names a partition this handle does not know (the store changed since it was \
                 opened; open it again)",
            )?;
            // SECURITY: verified read; a damaged partition is an error, not "forgotten" (fail closed, NIST SI-7).
            let (part, _, _) = self.read_docs(p).ok_or_else(|| {
                super::tiers::unreadable_hint(&self.dir, &d.partition).unwrap_or_else(|| {
                    format!(
                        "partition {} failed its check (damaged, or changed by another writer: open the store again)",
                        d.partition
                    )
                })
            })?;
            match part.into_iter().find(|(id, _, _)| *id == d.id) {
                Some((_, text, _)) if sha_hex(&text) == d.sha256 => out.push(text),
                _ => return Ok(None),
            }
        }
        Ok(Some(out))
    }

    /// NXDB-38: learns what was read from a link into topic `topic` and caches the link.
    ///
    /// * `title`: page title (control characters refused; cut to 300 characters).
    /// * `content`: page text, 1 byte..=256 KiB; up to 64 KiB it is one document (its text exactly), above that
    ///   heading-aware parts of about 4,000 characters.
    /// * `ttl_days`: `None` or 0 = never stale, else 1..=3650.
    ///
    /// A changed page first forgets the documents this cache taught for the link that no other cached link uses;
    /// the same page again changes no document (teach's duplicate rule) and keeps the hit count.
    ///
    /// Errors: a refused link, title, text, topic or time-to-live; a full cache; any teach / forget error.
    pub fn research_remember(
        &mut self,
        url: &str,
        title: &str,
        content: &str,
        topic: &str,
        ttl_days: Option<u32>,
    ) -> Result<ResearchReport, String> {
        self.research_remember_at(url, title, content, topic, ttl_days, now_secs())
    }

    pub(crate) fn research_remember_at(
        &mut self,
        url: &str,
        title: &str,
        content: &str,
        topic: &str,
        ttl_days: Option<u32>,
        now: i64,
    ) -> Result<ResearchReport, String> {
        let t0 = Instant::now();
        let norm = normalize_url(url)?;
        // SECURITY: a link that lets its holder in is never stored (CWE-522, CWE-598).
        refuse_link_secret("link", &norm)?;
        let key = url_key(&norm);
        let title = title.trim();
        // SECURITY: titles are shown to people and models: no control characters, bounded (CWE-20, CWE-117).
        if title.len() > MAX_TITLE_CHARS * 4 || title.chars().any(char::is_control) {
            return Err("title must be at most 1,200 bytes without control characters".into());
        }
        let title = match title.char_indices().nth(MAX_TITLE_CHARS) {
            Some((i, _)) => format!("{}…", &title[..i]),
            None => title.to_string(),
        };
        if ttl_days.is_some_and(|d| d > MAX_TTL_DAYS) {
            return Err(format!("time-to-live must be 0 to {MAX_TTL_DAYS} days"));
        }
        if content.is_empty() || content.len() > MAX_PAGE_BYTES || content.contains('\0') {
            return Err("page text must be 1 byte to 256 KiB without NUL".into());
        }
        if !valid_topic(topic) {
            return Err("topic must be 1 to 6 levels like Place/Stream/River (letters, digits, _)".into());
        }
        let sha = sha_hex(content);
        // SECURITY: one writer for the whole remember: forgets, teaches and the cache file (CWE-362).
        let _lock = lock_once(&self.dir)?;
        // `written` is the report's number (document bytes and cache); `count_bytes` is for the wear ledger, which already
        // has the partition files.
        let mut written = 0u64;
        // NXDB-38g: one entry is read (index + journal), not the whole cache; a v1 / v2 file is folded into v3 once.
        let mut v = View::open(&self.dir)?;
        if v.is_legacy() {
            let folded = fold(&self.dir)?;
            written += folded;
            self.count_bytes(folded);
            v = View::open(&self.dir)?;
        }
        // Counted hits since the last fold stay in the hit log (same epoch); the report adds them.
        let logged = read_hits(&self.dir, v.epoch)?.get(&key).copied().unwrap_or(0);
        let old = v.get(&key)?;
        if old.is_none() && v.len() >= MAX_ENTRIES {
            return Err("the research cache is full".into());
        }
        let gen0 = self.generation();
        let root0 = self.router_root.clone();
        // Partition files this remember changes (their roots go into the stamp change).
        let mut touched: BTreeSet<String> = BTreeSet::new();
        // Other links whose entries change (they take over ownership of a shared document).
        let mut others: BTreeMap<String, Entry> = BTreeMap::new();
        let mut forgotten = 0;
        let mut still_in: BTreeSet<String> = BTreeSet::new();
        if let Some(o) = old.as_ref().filter(|o| o.content_sha256 != sha) {
            // A changed page (rare): every link is read to find documents another link still uses.
            let mut all = v.all()?;
            for d in &o.docs {
                // A document another cached link still uses stays; that link takes over ownership if this one
                // taught it, so it is forgotten when the last link using it changes.
                let mut shared = false;
                for (k, other) in all.iter_mut() {
                    if *k == key {
                        continue;
                    }
                    let mut changed = false;
                    for r in other.docs.iter_mut().filter(|r| r.id == d.id) {
                        changed |= d.owned && !r.owned;
                        r.owned |= d.owned;
                        shared = true;
                    }
                    if changed {
                        others.insert(k.clone(), other.clone());
                    }
                }
                if shared || !d.owned {
                    continue;
                }
                match self.forget(d.id) {
                    Ok(r) => {
                        forgotten += 1;
                        written += r.partition_doc_bytes;
                        touched.insert(r.partition);
                        still_in.extend(r.text_may_remain_in);
                    }
                    // Forgotten in between (by hand, or a crash after an earlier forget): nothing left to do.
                    Err(e) if e.starts_with("no document with id") => {}
                    Err(e) => return Err(e),
                }
            }
        }
        // The pieces to teach: the page itself, or its parts.
        let (pieces, truncated): (Vec<(String, String)>, bool) = if content.len() <= MAX_TEXT_BYTES {
            (vec![(content.to_string(), norm.clone())], false)
        } else {
            let parts = chunk_markdown(&title, &norm, content, DEFAULT_CHUNK_CHARS, MAX_DOC_CHUNKS);
            let truncated = parts.len() >= MAX_DOC_CHUNKS;
            let pieces = parts
                .into_iter()
                .enumerate()
                .map(|(i, t)| {
                    let src = if i == 0 {
                        norm.clone()
                    } else {
                        format!("{norm}#part-{}", i + 1)
                    };
                    (t, src)
                })
                .collect();
            (pieces, truncated)
        };
        // A part without words (a rule line) is skipped, as catdb does; a one-piece page without words is refused.
        let pieces: Vec<&(String, String)> = pieces
            .iter()
            .filter(|(t, _)| pieces.len() == 1 || !crate::router::tokens(t).is_empty())
            .collect();
        // NXDB-38b: every piece in ONE edit (one partition write per partition, one log sync, one commit).
        let batch: Vec<NewDoc<'_>> = pieces
            .iter()
            .map(|(t, src)| NewDoc {
                text: t,
                source: Some(src),
                id: None,
            })
            .collect();
        let reports = self.teach_many(topic, &batch)?;
        let mut docs = Vec::with_capacity(reports.len());
        let mut new = 0;
        let mut rewritten: HashMap<&str, u64> = HashMap::new();
        for (r, (text, src)) in reports.iter().zip(&pieces) {
            let owned = match r.duplicate_of {
                None => {
                    new += 1;
                    let b = rewritten.entry(r.partition.as_str()).or_insert(0);
                    *b = (*b).max(r.partition_doc_bytes);
                    touched.insert(r.partition.clone());
                    true
                }
                // The topic already held this text: owned only if it carries this link (taught by this cache
                // before, for example by a remember that a crash interrupted before its cache write).
                Some(_) => r.duplicate_source.as_deref() == Some(src.as_str()),
            };
            docs.push(DocRef {
                id: r.id,
                partition: r.partition.clone(),
                sha256: sha_hex(text),
                owned,
                offset: r.offset,
            });
        }
        written += rewritten.values().sum::<u64>();
        if docs.is_empty() {
            return Err("text has no words".into());
        }
        let expires_at = match ttl_days {
            Some(d) if d > 0 => Some(now + i64::from(d) * 86_400),
            _ => None,
        };
        let stored_hits = old.as_ref().map_or(0, |o| o.hits);
        let hits = stored_hits.saturating_add(logged);
        let ids = docs.iter().map(|d| d.id).collect();
        let mut write: Vec<Entry> = others.into_values().collect();
        write.push(Entry {
            key: key.clone(),
            url: norm.clone(),
            title,
            content_sha256: sha,
            topic: topic.to_string(),
            docs,
            fetched_at: now,
            expires_at,
            hits: stored_hits,
        });
        // NXDB-38g: the stamp change. When the stamp in force was taken right before this remember, only the
        // partitions it changed or cites need new roots (a few, not every cited partition: flat at any size).
        let cites: BTreeSet<String> = write
            .iter()
            .flat_map(|e| &e.docs)
            .map(|d| d.partition.clone())
            .collect();
        let continues = root0 == self.router_root
            && v.stamp
                .as_ref()
                .is_some_and(|st| st.router_root == root0 && st.generation == gen0);
        let state = if continues {
            match self.stamp_names(touched.union(&cites)) {
                Some(st) => StateRec::Delta { from: gen0, stamp: st },
                None => StateRec::Clear,
            }
        } else {
            match self.stamp_names(v.cited.union(&cites)) {
                Some(st) => StateRec::Full(st),
                None => StateRec::Clear,
            }
        };
        let count = v.len() + usize::from(old.is_none());
        let appended = v.append(&self.dir, &write, &state, count)?;
        written += appended;
        self.count_bytes(appended);
        if v.fold_due() {
            let folded = fold(&self.dir)?;
            written += folded;
            self.count_bytes(folded);
        }
        Ok(ResearchReport {
            url: norm,
            key,
            topic: topic.to_string(),
            docs: ids,
            new,
            forgotten,
            text_may_remain_in: still_in.into_iter().collect(),
            truncated,
            fetched_at: now,
            expires_at,
            hits,
            bytes_written: written,
            ms: t0.elapsed().as_secs_f64() * 1e3,
        })
    }

    /// Number of cached links (0 without a research cache).
    pub fn research_entries(&self) -> Result<usize, String> {
        View::open(&self.dir).map(|v| v.len())
    }

    /// Test helper: true when a document with `id` is in any partition this handle knows.
    #[cfg(test)]
    fn read_docs_by_id_for_test(&self, id: u64) -> bool {
        (0..self.files.len()).any(|p| self.read_docs(p).is_some_and(|(d, _, _)| d.iter().any(|x| x.0 == id)))
    }

    /// Test helper: the partition file of a cached link's first document.
    #[cfg(test)]
    fn research_part_for_test(&self, url: &str) -> String {
        let mut v = View::open(&self.dir).unwrap();
        v.get(&url_key(&normalize_url(url).unwrap())).unwrap().unwrap().docs[0]
            .partition
            .clone()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::compose::{compose, render, ComposeCfg};
    use crate::store::build;
    use std::path::PathBuf;

    /// A small store (5 documents, 3 topics) in a fresh temporary folder.
    pub(crate) fn small_store(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-research-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let docs = [
            ("science", "space", "orbit", "rocket engines burn fuel to reach orbit"),
            ("science", "space", "orbit", "moon phases follow the lunar orbit"),
            ("science", "life", "cells", "cells divide by mitosis"),
            ("docs", "finance", "misc", "invoices are paid within thirty days"),
            ("docs", "finance", "misc", "the office closes on public holidays"),
        ];
        let mut s = String::new();
        for (i, (a, b, c, t)) in docs.iter().enumerate() {
            let shard = format!("{a}/{b}/{c}/s000");
            s.push_str(&serde_json::json!({"id": i, "l1": a, "l2": b, "l3": c, "shard": shard, "text": t}).to_string());
            s.push('\n');
        }
        std::fs::write(d.join("corpus.jsonl"), s).unwrap();
        build(&d.join("corpus.jsonl"), &d.join("store"), 4).unwrap();
        d.join("store")
    }

    fn fresh(l: ResearchLookup) -> (Option<String>, Option<String>, u64, Vec<u64>) {
        match l {
            ResearchLookup::Fresh {
                topic,
                text,
                hits,
                docs,
                ..
            } => (topic, text, hits, docs),
            other => panic!("expected fresh, got {other:?}"),
        }
    }

    /// Mirrors catdb's contract test `research_cache_answers_without_a_second_fetch` (nexus-engine
    /// crates/nexus-catdb/tests/catdb_contracts.rs), plus stale, uncounted and survive-reopen checks.
    #[test]
    fn research_cache_answers_without_a_second_fetch() {
        let dir = small_store("contract");
        let mut st = Store::open(&dir, 64).unwrap();
        let url = "https://Example.org/launch?utm_source=feed#top";
        assert!(matches!(
            st.research_lookup(url, true).unwrap(),
            ResearchLookup::Missing { .. }
        ));
        let r = st
            .research_remember(
                url,
                "Launch news",
                "The heavy rocket launch reached orbit with three satellites.",
                "science/space",
                Some(30),
            )
            .unwrap();
        assert_eq!((r.new, r.forgotten, r.docs.len()), (1, 0, 1));
        assert_eq!(r.url, "https://example.org/launch");
        let (topic, text, hits, _) = fresh(st.research_lookup("https://example.org/launch", true).unwrap());
        assert_eq!(topic.as_deref(), Some("science/space"));
        assert!(text.unwrap().contains("heavy rocket"));
        assert_eq!(hits, 1);
        // An uncounted lookup (read-only callers) leaves the count alone.
        assert_eq!(fresh(st.research_lookup(url, false).unwrap()).2, 1);
        // The light path (no topic models) gives the same answer, and counts the same way.
        assert_eq!(
            research_lookup_dir(&dir, url, false).unwrap(),
            st.research_lookup(url, false).unwrap()
        );
        assert_eq!(fresh(research_lookup_dir(&dir, url, true).unwrap()).2, 2);
        assert_eq!(fresh(st.research_lookup(url, false).unwrap()).2, 2);
        // Learned while researching: the page now feeds context, cited by its link.
        let c = compose(&st, "heavy rocket satellites", &ComposeCfg::default()).unwrap();
        assert!(
            c.chunks
                .iter()
                .any(|ch| ch.cite.as_deref() == Some("https://example.org/launch")),
            "{c:?}"
        );
        assert!(render(&c).contains("https://example.org/launch ("));
        // A changed page replaces the old copy (one copy per link).
        let n = st.index.total_docs();
        let r2 = st
            .research_remember(
                url,
                "Launch news",
                "Updated: the heavy rocket launch was scrubbed.",
                "science/space",
                None,
            )
            .unwrap();
        assert_eq!((r2.new, r2.forgotten, r2.hits), (1, 1, 2));
        assert_eq!(st.index.total_docs(), n);
        assert_eq!(st.research_entries().unwrap(), 1);
        // The same page again writes nothing and keeps the count.
        let r3 = st
            .research_remember(
                url,
                "Launch news",
                "Updated: the heavy rocket launch was scrubbed.",
                "science/space",
                None,
            )
            .unwrap();
        assert_eq!((r3.new, r3.forgotten, r3.docs.clone()), (0, 0, r2.docs.clone()));
        // Links with credentials are refused.
        assert!(st
            .research_remember(
                "https://user:pw@example.org/x",
                "t",
                "some text here",
                "science/space",
                None
            )
            .is_err());
        // Time-to-live: stale after it, never stale without one; survives reopening.
        st.research_remember_at(
            "https://e.org/ttl",
            "T",
            "comet tails point away",
            "science/space",
            Some(1),
            1_000,
        )
        .unwrap();
        drop(st);
        let st = Store::open(&dir, 64).unwrap();
        assert!(matches!(
            st.research_lookup_at("https://e.org/ttl", false, 1_000 + 86_399)
                .unwrap(),
            ResearchLookup::Fresh { .. }
        ));
        assert!(matches!(
            st.research_lookup_at("https://e.org/ttl", false, 1_000 + 86_400)
                .unwrap(),
            ResearchLookup::Stale { fetched_at: 1_000, .. }
        ));
        assert!(matches!(
            st.research_lookup_at(url, false, i64::MAX).unwrap(),
            ResearchLookup::Fresh { .. }
        ));
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    /// NXDB-38 improvement over catdb: a page change never forgets text a person taught or another cached link
    /// still uses; ownership passes to the last link using a document.
    #[test]
    fn shared_and_hand_taught_text_survives_a_page_change() {
        let dir = small_store("shared");
        let mut st = Store::open(&dir, 64).unwrap();
        let hand = st.teach("science/space", "comets carry ice and dust", None).unwrap();
        let a = st
            .research_remember(
                "https://a.org/",
                "A",
                "comets carry ice and dust",
                "science/space",
                None,
            )
            .unwrap();
        assert_eq!((a.new, a.docs.clone()), (0, vec![hand.id]));
        st.research_remember("https://a.org/", "A", "asteroids are rocky", "science/space", None)
            .unwrap();
        assert!(st.read_docs_by_id_for_test(hand.id), "hand-taught text was forgotten");
        // Two links with the same text share one document; it stays until the last of them changes.
        let b = st
            .research_remember(
                "https://b.org/",
                "B",
                "auroras glow near the poles",
                "science/space",
                None,
            )
            .unwrap();
        let c = st
            .research_remember(
                "https://c.org/",
                "C",
                "auroras glow near the poles",
                "science/space",
                None,
            )
            .unwrap();
        assert_eq!((b.new, c.new, b.docs.clone()), (1, 0, c.docs.clone()));
        let n = st.index.total_docs();
        let b2 = st
            .research_remember(
                "https://b.org/",
                "B",
                "meteor showers peak in august",
                "science/space",
                None,
            )
            .unwrap();
        assert_eq!(b2.forgotten, 0);
        assert_eq!(
            fresh(st.research_lookup("https://c.org/", false).unwrap()).1.as_deref(),
            Some("auroras glow near the poles")
        );
        let c2 = st
            .research_remember(
                "https://c.org/",
                "C",
                "solar wind shapes comet tails",
                "science/space",
                None,
            )
            .unwrap();
        assert_eq!(c2.forgotten, 1);
        assert!(!st.read_docs_by_id_for_test(b.docs[0]));
        assert_eq!(st.index.total_docs(), n + 1);
        // Forgotten by hand: still cached (no second fetch), but its text and topic are gone (catdb's rule).
        st.forget(c2.docs[0]).unwrap();
        let (topic, text, _, _) = fresh(st.research_lookup("https://c.org/", false).unwrap());
        assert_eq!((topic, text), (None, None));
        let (topic, text, _, _) = fresh(research_lookup_dir(&dir, "https://c.org/", false).unwrap());
        assert_eq!((topic, text), (None, None));
        // After a compaction (edits folded into the router list) the light path still finds and checks the pages.
        drop(st);
        crate::store::compact(&dir, false).unwrap();
        let (_, text, _, _) = fresh(research_lookup_dir(&dir, "https://b.org/", false).unwrap());
        assert_eq!(text.as_deref(), Some("meteor showers peak in august"));
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    /// A page over 64 KiB is learned in cited parts; a damaged partition or cache file is refused, never served.
    #[test]
    fn big_page_in_parts_and_damage_is_refused() {
        let dir = small_store("big");
        let mut st = Store::open(&dir, 64).unwrap();
        let mut page = String::new();
        for i in 0..40 {
            page.push_str(&format!("# Section {i}\n"));
            page.push_str(&format!("nebula{i} gas cloud stars form slowly. ").repeat(50));
            page.push('\n');
        }
        assert!(page.len() > MAX_TEXT_BYTES);
        let r = st
            .research_remember("https://big.org/p", "Big", &page, "science/space", None)
            .unwrap();
        assert!(r.docs.len() > 10 && r.new == r.docs.len() && !r.truncated, "{r:?}");
        let (_, text, _, _) = fresh(st.research_lookup("https://big.org/p", false).unwrap());
        assert!(text.unwrap().contains("nebula39 gas"));
        let c = compose(&st, "nebula17 gas cloud", &ComposeCfg::default()).unwrap();
        assert!(
            c.chunks.iter().any(|ch| ch
                .cite
                .as_deref()
                .is_some_and(|s| s.starts_with("https://big.org/p#part-"))),
            "{c:?}"
        );
        // Flip one byte inside the partition holding the first part: the lookup refuses (fail closed).
        let part = dir.join("parts").join(st.research_part_for_test("https://big.org/p"));
        drop(st);
        let mut b = std::fs::read(&part).unwrap();
        let at = b.windows(8).position(|w| w == b"nebula0 ").unwrap();
        b[at] ^= 0x20;
        std::fs::write(&part, b).unwrap();
        let st = Store::open(&dir, 64).unwrap();
        assert!(st
            .research_lookup("https://big.org/p", false)
            .unwrap_err()
            .contains("failed its check"));
        assert!(research_lookup_dir(&dir, "https://big.org/p", false)
            .unwrap_err()
            .contains("failed its check"));
        // A damaged cache file is refused too.
        let f = dir.join(RESEARCH_FILE);
        let mut b = std::fs::read(&f).unwrap();
        let at = b.windows(9).position(|w| w == b"https://b").unwrap();
        b[at + 8] = b'x';
        std::fs::write(&f, b).unwrap();
        assert!(st.research_lookup("https://big.org/p", false).is_err());
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn spellings_of_one_page_share_a_key_like_catdb() {
        let a = normalize_url("HTTPS://Example.ORG:443/a/b?utm_source=x&id=7#top").unwrap();
        let b = normalize_url("https://example.org/a/b?id=7").unwrap();
        assert_eq!(a, "https://example.org/a/b?id=7");
        assert_eq!(url_key(&a), url_key(&b));
        assert_eq!(normalize_url("http://example.org").unwrap(), "http://example.org/");
        // catdb's key for the same link (sha256 hex of the normalised text): both databases agree.
        assert_eq!(url_key("http://example.org/"), sha_hex("http://example.org/"));
    }

    #[test]
    fn hostile_links_are_refused() {
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://x.org/",
            "https://exa mple.org/",
            "https://example.org/\nx",
            "https:///nohost",
            "https://ex<am>ple.org/",
        ] {
            assert!(normalize_url(bad).is_err(), "{bad}");
        }
        assert!(normalize_url("https://user:pw@example.org/")
            .unwrap_err()
            .contains("user name or password"));
        assert!(normalize_url(&format!("https://e.org/{}", "a".repeat(MAX_URL_LEN))).is_err());
    }

    #[test]
    fn a_secret_in_a_link_is_found_by_name_or_by_its_look() {
        // Built from pieces so that no secret scanner takes a test text for a real key.
        let uuid = ["0b9f2c1e", "7a55", "4c1e", "9d2a", "3f1c5b7a9e10"].join("-");
        let long = format!("{}9{}", "aB3dE5gH7jK", "mN2pQ4rS6tU8");
        let google = format!("{}{long}", "AIza");
        for (link, name) in [
            ("https://e.org/d?token=x&id=7", "token"),
            ("https://e.org/d?id=7&X-Amz-Signature=00ff", "X-Amz-Signature"),
            ("https://e.org/blob?sv=1&sig=abc%3D", "sig"),
            ("https://e.org/d?API_KEY=x", "API_KEY"),
            ("https://e.org/d;jsessionid=1A2B?x=1", "jsessionid"),
            ("https://e.org/#access_token=x", "access_token"),
            (&format!("https://e.org/d?key={google}"), "key"),
            (&format!("https://e.org/cb?code={long}"), "code"),
            ("https://u:p@e.org/d", "user name or password"),
            ("//u:p@e.org/d", "user name or password"),
            (&format!("https://{google}@e.org/repo.git"), "user name or password"),
            ("see https://a.org and https://u:p@e.org", "user name or password"),
            ("e.org/d?token=x", "token"),
            ("page.html?password=x", "password"),
            // The same name in other spellings, and other names that end like it.
            ("https://e.org/d?accessToken=x", "accessToken"),
            ("https://e.org/d?access-token=x", "access-token"),
            ("https://e.org/d?access%5Ftoken=x", "access%5Ftoken"),
            ("https://e.org/d?x-api-key=x", "x-api-key"),
            ("https://e.org/d?clientSecret=x", "clientSecret"),
            ("https://e.org/d?db_password=x", "db_password"),
            ("https://e.org/d?reset_password_token=abcdef", "reset_password_token"),
            ("https://e.org/d?bearer=x", "bearer"),
            ("https://e.org/d&amp;token=x", "token"),
            // The look of the value counts without its percent signs, and a UUID is a key where the name says so.
            (&format!("https://e.org/api/f?code={long}%3D%3D"), "code"),
            (&format!("https://e.org/d?access_key={uuid}"), "access_key"),
            ("https://e.org/d?Signature=0123456789abcdef", "Signature"),
        ] {
            assert_eq!(link_secret(link), Some(name), "{link}");
        }
        for plain in [
            "https://e.org/d?id=7",
            "https://e.org/browse?key=PROJ-12",
            "https://e.org/story?sid=24&code=404",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&list=PLrAXtmErZgOeiKm4sgNOknGvNjby9efdf",
            "https://e.org/search?q=token",
            "https://e.org/list?page_token=CAUQAA",
            &format!("https://e.org/list?pageToken={long}"),
            "https://e.org/d?token=",
            "https://e.org/swap?token=USDC",
            &format!("https://e.org/swap?token=0x{}", "0aF".repeat(14).split_at(40).0),
            "https://e.org/login?reset_password=true",
            "https://e.org/trip?pass=1",
            "https://e.org/trip?pass=weekend",
            "https://e.org/api?signature=foo(int)",
            "https://e.org/conf?sessionid=1234",
            &format!("https://e.org/d?key={uuid}"),
            // A user name alone is how such links are written; without it they do not work.
            "ssh://git@github.com/org/repo.git",
            "git+ssh://git@e.org/org/repo.git",
            "https://alice@e.org/team/repo.git",
            "ftp://u@e.org",
            "https://e.org/a//b:c@d",
            "how to use ?token= in links.md",
            "https://e.org/a@b/c",
            "report.pdf#part-2",
            "roster:a/b.md",
            "What does token=x mean",
        ] {
            assert_eq!(link_secret(plain), None, "{plain}");
        }
        assert_eq!(unescape("a%3D%3d%zz%4"), "a==%zz%4");
    }

    /// A link with a secret is refused before anything is written, also as the source of a taught or imported
    /// document; what an older version stored stays readable.
    #[test]
    fn links_with_a_secret_are_refused_and_old_entries_stay_readable() {
        let dir = small_store("secret");
        let mut st = super::super::EditStore::open(&dir).unwrap();
        let text = "a page about orbit rockets and moons";
        for link in [
            "https://e.org/p?id=1&token=HUSH-41",
            "https://e.org/p;jsessionid=HUSH-41",
        ] {
            let e = st
                .research_remember(link, "T", text, "science/space", None)
                .unwrap_err();
            assert!(e.starts_with("link carries a secret") && !e.contains("HUSH"), "{e}");
            let e = st
                .teach_with_source("science/space", text, None, Some(link))
                .unwrap_err();
            assert!(e.starts_with("source carries a secret") && !e.contains("HUSH"), "{e}");
            let e = st.import_document("science/space", link, text, 1000).unwrap_err();
            assert!(e.starts_with("source carries a secret") && !e.contains("HUSH"), "{e}");
        }
        // Nothing of it is on disk, in any file of the store.
        let mut todo = vec![dir.clone()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(d).unwrap().flatten() {
                if e.file_type().unwrap().is_dir() {
                    todo.push(e.path());
                } else {
                    let b = std::fs::read(e.path()).unwrap();
                    assert!(!b.windows(7).any(|w| w == b"HUSH-41"), "{:?}", e.path());
                }
            }
        }
        // Harmless parameters are stored as before.
        for ok in ["https://e.org/p?id=7", "https://e.org/browse?key=PROJ-12"] {
            st.research_remember(ok, "T", &format!("{text} {ok}"), "science/space", None)
                .unwrap();
        }
        // An entry with a secret from an older version: put one in the cache by hand, as it stood there.
        let old = "https://e.org/old?token=HUSH-42";
        let mut v = View::open(&dir).unwrap();
        let mut entries: Vec<Entry> = v.all().unwrap().values().cloned().collect();
        drop(v);
        entries[0].url = normalize_url(old).unwrap();
        entries[0].key = url_key(&entries[0].url);
        let _ = std::fs::remove_file(dir.join(super::super::journal::RESEARCH_JOURNAL_FILE));
        let _ = std::fs::remove_file(dir.join(RESEARCH_FILE));
        let json = serde_json::to_vec(&EntriesFile {
            entries,
            state: None,
            epoch: 3,
        })
        .unwrap();
        let mut w =
            crate::partition::PartitionWriter::create_replacing(&dir.join(RESEARCH_FILE), 1 << 20, 16 * 1024).unwrap();
        w.set_attr("store_format", STORE_FORMAT);
        w.set_attr("research_format", RESEARCH_FORMAT_V2);
        w.set_attr("entries", "2");
        w.add_segment(
            "research/entries",
            crate::partition::SegmentKind::Meta,
            BTreeMap::new(),
            &mut &json[..],
            json.len() as u64,
        )
        .unwrap();
        w.finish().unwrap();
        fresh(research_lookup_dir(&dir, old, false).unwrap());
        // The cache still takes new links, which rewrites it with the old entry in it.
        st.research_remember(
            "https://e.org/new",
            "T",
            "a new page about comets",
            "science/space",
            None,
        )
        .unwrap();
        fresh(research_lookup_dir(&dir, old, false).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hit_log_stamp_and_offsets_keep_lookups_exact() {
        // NXDB-38b: counted lookups append to the hit log (no file rewrite), a remember folds it, a stamp lets a
        // lookup skip the store's lists, and a stale stamp or a moved line falls back to the exact slow path.
        let dir = small_store("v2");
        let mut st = super::super::EditStore::open(&dir).unwrap();
        let (u1, u2) = ("https://e.org/one", "https://e.org/two");
        let r1 = st
            .research_remember(u1, "One", "alpha beta gamma page one text", "science/space", None)
            .unwrap();
        st.research_remember(u2, "Two", "delta epsilon zeta page two text", "science/space", None)
            .unwrap();
        drop(st);
        // Counted lookups through the light path: the hit log grows by whole records, neither the checkpoint nor the
        // journal is written (the remembers left a stamp that matches the store).
        let files =
            || [RESEARCH_FILE, super::super::journal::RESEARCH_JOURNAL_FILE].map(|f| std::fs::read(dir.join(f)).ok());
        let before = files();
        for _ in 0..3 {
            research_lookup_dir(&dir, u2, true).unwrap();
        }
        assert_eq!(files(), before);
        assert_eq!(
            std::fs::metadata(dir.join(HITS_FILE)).unwrap().len(),
            3 * HIT_RECORD as u64
        );
        let (_, text, hits, _) = fresh(research_lookup_dir(&dir, u2, false).unwrap());
        assert_eq!((text.as_deref(), hits), (Some("delta epsilon zeta page two text"), 3));
        let st = Store::open(&dir, 64).unwrap();
        assert_eq!(fresh(st.research_lookup(u2, false).unwrap()).2, 3);
        drop(st);
        // A torn record (crash mid-append) is cut off by the next append, never counted.
        let mut f = OpenOptions::new().append(true).open(dir.join(HITS_FILE)).unwrap();
        f.write_all(&[7u8; 11]).unwrap();
        drop(f);
        assert_eq!(fresh(research_lookup_dir(&dir, u2, true).unwrap()).2, 4);
        assert_eq!(
            std::fs::metadata(dir.join(HITS_FILE)).unwrap().len(),
            4 * HIT_RECORD as u64
        );
        // NXDB-38g: a remember appends one journal record and keeps the log (counts kept); a fold moves the log's
        // hits into a new checkpoint (counts kept, log and journal gone).
        let mut st = super::super::EditStore::open(&dir).unwrap();
        st.research_remember(
            "https://e.org/three",
            "Three",
            "eta theta iota page three",
            "science/space",
            None,
        )
        .unwrap();
        drop(st);
        assert_eq!(fresh(research_lookup_dir(&dir, u2, false).unwrap()).2, 4);
        fold(&dir).unwrap();
        assert!(!dir.join(HITS_FILE).exists());
        assert!(!dir.join(super::super::journal::RESEARCH_JOURNAL_FILE).exists());
        assert_eq!(fresh(research_lookup_dir(&dir, u2, false).unwrap()).2, 4);
        // An edit the cache did not make (page one's text forgotten by hand) moves page two's line and changes the
        // store state: the stamp no longer matches, answers stay exact, a counted lookup restamps, and the moved line
        // is found by the full read when its offset no longer holds it.
        let mut st = Store::open(&dir, 64).unwrap();
        st.forget(r1.docs[0]).unwrap();
        drop(st);
        let (topic, text, _, _) = fresh(research_lookup_dir(&dir, u1, false).unwrap());
        assert_eq!((topic, text), (None, None));
        let (_, text, hits, _) = fresh(research_lookup_dir(&dir, u2, true).unwrap());
        assert_eq!((text.as_deref(), hits), (Some("delta epsilon zeta page two text"), 5));
        let state = View::open(&dir).unwrap().stamp.clone().unwrap();
        assert_eq!(
            store_state(&dir).unwrap(),
            Some((state.router_root.clone(), state.generation))
        );
        let (_, text, hits, _) = fresh(research_lookup_dir(&dir, u2, false).unwrap());
        assert_eq!((text.as_deref(), hits), (Some("delta epsilon zeta page two text"), 5));
        let full = Store::open(&dir, 64).unwrap();
        assert_eq!(
            research_lookup_dir(&dir, u2, false).unwrap(),
            full.research_lookup(u2, false).unwrap()
        );
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    /// A cached page whose partition is on the warm tier is answered like any other page, by the short way (the stamp fits)
    /// and by the long one (another edit came between). Its copy is checked against the root the store names.
    #[test]
    fn a_page_on_the_warm_tier_is_still_answered() {
        use super::super::tiers;
        let dir = small_store("warm");
        let base = dir.parent().unwrap().to_path_buf();
        let url = "https://e.org/one";
        let mut st = Store::open(&dir, 64).unwrap();
        let text = "alpha beta gamma page one text";
        st.research_remember(url, "One", text, "science/space", None).unwrap();
        let part = st.research_part_for_test(url);
        drop(st);
        tiers::init(&dir, &base.join("warm"), &base.join("arch"), tiers::Policy::default()).unwrap();
        let opts = tiers::MoveOptions::default();
        let r = tiers::move_parts(&dir, std::slice::from_ref(&part), false, tiers::Tier::Warm, &opts).unwrap();
        assert!(r.refused == 0 && !dir.join("parts").join(&part).exists(), "{r:?}");
        let found = || fresh(research_lookup_dir(&dir, url, false).unwrap()).1;
        assert_eq!(found().as_deref(), Some(text));
        let mut st = Store::open(&dir, 64).unwrap();
        assert_eq!(fresh(st.research_lookup(url, false).unwrap()).1.as_deref(), Some(text));
        st.forget(3).unwrap();
        drop(st);
        assert_eq!(found().as_deref(), Some(text));
        // A changed copy is refused. When the drive is away, the text says so.
        let copy = tiers::relocate(&dir, &part).unwrap();
        let bytes = std::fs::read(&copy).unwrap();
        std::fs::write(&copy, &bytes[..bytes.len() / 2]).unwrap();
        assert!(research_lookup_dir(&dir, url, false).is_err());
        std::fs::rename(base.join("warm"), base.join("away")).unwrap();
        let e = research_lookup_dir(&dir, url, false).unwrap_err();
        assert!(e.contains("warm") && e.contains("connect"), "{e}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// NXDB-38g: many remembers (the test fold size is 2 KiB, so several folds run) keep every link, its hits and
    /// the fast path; a v2 file from before 38g is read and folded into v3 by the first write; a changed journal
    /// record is refused, a torn last record ignored.
    #[test]
    fn keyed_cache_folds_converts_v2_and_refuses_damage() {
        use super::super::journal::RESEARCH_JOURNAL_FILE;
        let dir = small_store("keyed");
        let url = |i: usize| format!("https://k{i}.org/page");
        let page = |i: usize| format!("kappa page number {i} about orbit rockets");
        // A v2 file (as NXDB-38b..38e wrote it) with two links and an epoch whose hit-log records still count.
        let mut st = Store::open(&dir, 64).unwrap();
        for i in 0..2 {
            st.research_remember(&url(i), "K", &page(i), "science/space", None)
                .unwrap();
        }
        let mut v = View::open(&dir).unwrap();
        let mut entries = v.all().unwrap();
        entries.get_mut(&url_key(&url(0))).unwrap().hits = 5;
        drop(v);
        let _ = std::fs::remove_file(dir.join(RESEARCH_JOURNAL_FILE));
        let _ = std::fs::remove_file(dir.join(RESEARCH_FILE));
        let json = serde_json::to_vec(&EntriesFile {
            entries: entries.values().cloned().collect(),
            state: None,
            epoch: 3,
        })
        .unwrap();
        let mut w =
            crate::partition::PartitionWriter::create_replacing(&dir.join(RESEARCH_FILE), 1 << 20, 16 * 1024).unwrap();
        w.set_attr("store_format", STORE_FORMAT);
        w.set_attr("research_format", RESEARCH_FORMAT_V2);
        w.set_attr("entries", "2");
        w.add_segment(
            "research/entries",
            crate::partition::SegmentKind::Meta,
            BTreeMap::new(),
            &mut &json[..],
            json.len() as u64,
        )
        .unwrap();
        w.finish().unwrap();
        append_hit(&dir, &url_key(&url(0)), 3).unwrap();
        // Read as v2: same answers, hits from the file plus the log.
        assert_eq!(fresh(research_lookup_dir(&dir, &url(0), false).unwrap()).2, 6);
        assert_eq!(st.research_entries().unwrap(), 2);
        // Many remembers: the first folds the v2 file into v3, later ones fold the journal several times.
        for i in 2..40 {
            st.research_remember(&url(i), "K", &page(i), "science/space", None)
                .unwrap();
        }
        let mut v = View::open(&dir).unwrap();
        assert!(!v.is_legacy());
        assert_eq!((v.len(), v.all().unwrap().len()), (40, 40));
        drop(v);
        for i in 0..40 {
            let (_, text, _, _) = fresh(research_lookup_dir(&dir, &url(i), false).unwrap());
            assert_eq!(text.as_deref(), Some(page(i).as_str()), "link {i}");
        }
        assert_eq!(fresh(research_lookup_dir(&dir, &url(0), false).unwrap()).2, 6);
        // The stamp kept up with every remember: lookups take the fast path (a counted one writes no record).
        let jlen = |d: &Path| std::fs::metadata(d.join(RESEARCH_JOURNAL_FILE)).map_or(0, |m| m.len());
        let before = jlen(&dir);
        assert_eq!(fresh(research_lookup_dir(&dir, &url(39), true).unwrap()).2, 1);
        assert_eq!(jlen(&dir), before);
        // A changed page whose old text another link also holds: ownership moves in one record, answers exact.
        st.research_remember(&url(40), "K", &page(39), "science/space", None)
            .unwrap();
        let r = st
            .research_remember(&url(39), "K", "a new text for page thirty nine", "science/space", None)
            .unwrap();
        assert_eq!(r.forgotten, 0);
        let (_, text, _, _) = fresh(research_lookup_dir(&dir, &url(40), false).unwrap());
        assert_eq!(text.as_deref(), Some(page(39).as_str()));
        let mut v = View::open(&dir).unwrap();
        assert!(v.get(&url_key(&url(40))).unwrap().unwrap().docs[0].owned);
        drop(v);
        // Damage: one changed byte in a journal record's entries is refused (record heads are hashed before use).
        // After an explicit fold the journal holds exactly the next remember's record.
        fold(&dir).unwrap();
        st.research_remember(&url(41), "K", &page(41), "science/space", None)
            .unwrap();
        let jp = dir.join(RESEARCH_JOURNAL_FILE);
        let good = std::fs::read(&jp).unwrap();
        let at = good.windows(7).rposition(|w| w == b"k41.org").unwrap();
        let mut bad = good.clone();
        bad[at] ^= 1;
        std::fs::write(&jp, &bad).unwrap();
        assert!(research_lookup_dir(&dir, &url(41), false)
            .unwrap_err()
            .contains("damaged"));
        // A torn last record (a crash mid-append) is not committed: the link is simply not there yet.
        std::fs::write(&jp, &good[..good.len() - 3]).unwrap();
        assert!(matches!(
            research_lookup_dir(&dir, &url(41), false).unwrap(),
            ResearchLookup::Missing { .. }
        ));
        std::fs::write(&jp, &good).unwrap();
        assert!(fresh(research_lookup_dir(&dir, &url(41), false).unwrap()).1.is_some());
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }
}
