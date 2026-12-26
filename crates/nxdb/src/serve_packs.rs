// =============================================================================
// File: crates/nxdb/src/serve_packs.rs
// Purpose: NXDB-58.40 (EMB-40 server side) - the pack commons of `nxdb serve`: signed embodied body packs
//          (nexus-embodb pack v1/v2 wire format, see body_pack.rs) that an admin publishes and readers list and
//          fetch. The server keeps each pack under `<store>/packs/<sha256>.pack` with a small summary
//          `<sha256>.json` beside it. serve.rs owns HTTP, auth, rate limits and audit; this file owns the files.
// Inputs:  pack bytes from an authenticated admin request (UNTRUSTED content even from an admin token: a token can
//          leak), list cursors and pack ids from reader requests (UNTRUSTED), the store folder (operator).
// Outputs: pack files + summaries in `<store>/packs/`, summaries and raw pack bytes for responses.
// Trust boundary: everything in a request. The server does NOT decide whom to trust: it only refuses packs whose
//          signatures, head or segments do not verify (a commons of well-formed signed packs). Each reader still
//          verifies every pack against ITS OWN trusted publisher list (`NxdbClient::fetch_pack`).
// Security controls:
//   - NIST SI-7 / CWE-345 / CWE-347: a pack is stored only after its signatures (v2 = Ed25519 AND ML-DSA-65), head,
//     Merkle root and every segment present verify; `pq_required` policy honoured (NEXUS_REQUIRE_PQ).
//   - NIST SI-7: the file name IS the SHA-256 of the stored bytes; every fetch re-hashes the file and refuses a
//     changed one (`pack_damaged`), so disk tampering cannot reach a reader unseen.
//   - CWE-22: ids are exactly 64 lowercase hex characters; no client text ever becomes a path any other way.
//   - CWE-59: only regular files are read (symlink_metadata), links are refused.
//   - CWE-400: upload cap 4 MiB, summary cap 64 KiB, at most 10,000 packs, list pages of at most 200.
//   - CWE-367 / CWE-732: new files are created with create_new, owner-only (0600 Unix, owner ACL Windows), written
//     to a temporary name, synced, then renamed, so a reader never sees half a pack.
//   - CWE-209: errors are short fixed codes.
// Dependencies: sha2 (SHA-256), ring (CSPRNG for temporary names), serde / serde_json; body_pack.rs (verification), winacl.rs (Windows ACL).
// =============================================================================

use crate::body_pack::{self, Pack, Policy};
use crate::named_json;
use crate::partition::hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Largest pack the commons accepts (also the largest request body `nxdb serve` reads for this route).
pub const MAX_UPLOAD_BYTES: usize = 4 * 1024 * 1024;
/// Most packs one commons holds (quota, CWE-400).
pub const MAX_PACKS: usize = 10_000;
/// Largest list page.
pub const MAX_PAGE: usize = 200;
/// Largest summary file read back.
const MAX_SUMMARY_BYTES: u64 = 64 * 1024;

/// What the list shows for one pack. Built from the VERIFIED head at publish time.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PackSummary {
    /// SHA-256 of the stored pack bytes (lowercase hex) = the pack id.
    pub sha256: String,
    pub bytes: u64,
    /// Ed25519 publisher key (lowercase hex). Readers decide whether they trust it.
    pub publisher: String,
    /// `v1` (Ed25519) or `v2` (hybrid Ed25519 + ML-DSA-65).
    pub envelope: String,
    pub format: String,
    pub created_at: i64,
    pub apps: Vec<String>,
    /// Segment names present in the file.
    pub segments: Vec<String>,
    /// NXDB-104: the `<app>|<intent>` pairs the pack's signed skills answer, sorted, at most
    /// [`body_pack::MAX_PAIRS`]. The gap board reads this instead of opening every pack. Older summaries, written
    /// before 2026-12-26, have no such field and are read as "no pairs known"; the next publish of the same pack
    /// writes the summary again (the repair path below), so nothing has to be migrated.
    #[serde(default)]
    pub pairs: Vec<String>,
}

/// The commons folder of a store.
pub fn dir(root: &Path) -> PathBuf {
    root.join("packs")
}

/// True for a pack id: exactly 64 lowercase hex characters.
pub fn valid_id(id: &str) -> bool {
    // SECURITY: strict allow-list keeps ids inside the commons folder (CWE-22).
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Writes `bytes` to `dest` through a temporary file: owner-only, synced, renamed into place.
pub(crate) fn write_new(dir: &Path, dest: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    let mut rnd = [0u8; 8];
    // CSPRNG name so two uploads never share a temporary file.
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut rnd).map_err(|_| "io")?;
    let tmp = dir.join(format!(".tmp-{}", hex(&rnd)));
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: owner-only from creation (CWE-732); create_new never follows or reuses a planted file (CWE-367).
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).map_err(|_| "io")?;
    #[cfg(windows)]
    if crate::winacl::restrict_to_owner(&tmp).is_err() {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err("io");
    }
    let done = f.write_all(bytes).and_then(|_| f.sync_all());
    drop(f);
    if done.is_err() || fs::rename(&tmp, dest).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err("io");
    }
    Ok(())
}

/// Ids of the stored packs, sorted.
pub(crate) fn ids(root: &Path) -> Vec<String> {
    let Ok(rd) = fs::read_dir(dir(root)) else {
        return Vec::new();
    };
    let mut out: Vec<String> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            e.file_name()
                .to_str()
                .and_then(|n| n.strip_suffix(".pack"))
                .map(str::to_string)
        })
        .filter(|id| valid_id(id))
        .collect();
    out.sort();
    out
}

/// Verifies `body` as a signed pack and stores it. Returns its summary and whether it was already stored.
///
/// The server checks that the pack is well formed and signed by the key it names; it does not decide trust
/// (`verify_head` is given the pack's own key as the trusted list). Readers apply their own list.
///
/// # Security
/// The commons hands every stored pack to strangers, so it stores only what a reader that trusts the publisher
/// would accept in full: the signed head (with allow-listed app ids, CWE-20), every segment text against that
/// head (NIST SI-7), no step of a skill or of the screen map that targets an irreversible action (ENW-12), a screen map
/// that an import takes, and the content rules of the v2
/// segments: a recipe without a person's values, and a signed, unexpired consent to share for every item made
/// from a voice (CWE-359, NIST AC-3). The consent is checked at upload time; a consent that expires later is
/// refused by each reader at its own clock.
///
/// # Errors
/// `too_large`, `bad_pack`, `pq_required`, `irreversible_step`, `recipe_has_values_or_bad_step`, `needs_consent`,
/// `consent_not_share`, `consent_expired`, `bad_consent`, `commons_full`, `io`.
pub fn publish(root: &Path, body: &[u8], policy: Policy) -> Result<(PackSummary, bool), &'static str> {
    if body.len() > MAX_UPLOAD_BYTES {
        return Err("too_large");
    }
    // SECURITY: strict parse (named fields only, no unknown ones) of a size-capped body (CWE-20, CWE-400, CWE-436).
    let p: Pack = named_json::read(body).map_err(|_| "bad_pack")?;
    // SECURITY: signatures over the exact head bytes first (CWE-347), honouring the pq policy (fail closed).
    let (publisher, v2) = body_pack::verify_signatures(&p, policy).map_err(|e| code(&e))?;
    let head = body_pack::verify_head(&p, std::slice::from_ref(&publisher), None, policy).map_err(|e| code(&e))?;
    // SECURITY: every segment text present must match the signed head (no unsigned bytes ride along, SI-7).
    for (name, text) in &p.segments {
        body_pack::verify_segment(&head, name, text).map_err(|e| code(&e))?;
    }
    if p.segments.is_empty() {
        return Err("bad_pack");
    }
    // SECURITY: content of the v2 segments, as a reader checks it (see the function's Security note). Before the
    // NXDB-92 fuzz tests this check was missing here: a recipe with a phone number, or a voice item without
    // consent, was stored and served to every reader although each reader's own check refused it.
    body_pack::check_v2(&p, &head).map_err(|e| content_code(&e))?;
    // SECURITY: ENW-12 (NXDB-58.W12) - the commons serves packs that others replay automatically: a skill step that
    // targets an irreversible action refuses the whole pack, as the P2P-AI gateway does (OWASP LLM06, fail closed).
    if let Some(seg) = p.segments.get("skills") {
        match body_pack::irreversible_skills(seg) {
            Ok(bad) if bad.is_empty() => {}
            Ok(_) => return Err("irreversible_step"),
            Err(_) => return Err("bad_pack"),
        }
    }
    // SECURITY: the same rule for the screen map, which plans are made from. An nxdb reader leaves such a step out; other
    // programs may not, so the commons does not hand it on (OWASP LLM06, fail closed). `body pack export` leaves these
    // steps out, so a pack made by a current nxdb always passes.
    if let Some(seg) = p.segments.get("atlas") {
        match body_pack::irreversible_map_steps(seg, &head.apps) {
            Ok(0) => {}
            Ok(_) => return Err("irreversible_step"),
            Err(e) => return Err(code(&e)),
        }
    }
    let sha = hex(&Sha256::digest(body));
    let summary = PackSummary {
        sha256: sha.clone(),
        bytes: body.len() as u64,
        publisher: publisher.to_ascii_lowercase(),
        envelope: if v2 { "v2" } else { "v1" }.into(),
        format: head.format.clone(),
        created_at: head.created_at,
        apps: head.apps.clone(),
        segments: p.segments.keys().cloned().collect(),
        // SECURITY: read from the VERIFIED segment only, and only for apps the signed head lists, so a pack cannot
        // claim a gap it has no signed skill for (CWE-345). A segment that cannot be read leaves the list empty
        // (fail closed): the pack is still served, it simply answers no gap on the board.
        pairs: match p.segments.get("skills") {
            Some(seg) => body_pack::skill_pairs(seg, &head.apps)
                .unwrap_or_default()
                .into_iter()
                .map(|(a, i)| format!("{a}|{i}"))
                .collect(),
            None => Vec::new(),
        },
    };
    let d = dir(root);
    fs::create_dir_all(&d).map_err(|_| "io")?;
    let dest = d.join(format!("{sha}.pack"));
    // The stored file counts only while its bytes still match its name; a damaged one is replaced by these bytes, which
    // do match it (NIST SI-7, CWE-354). A pack without its summary is not listed, so it counts as damaged too.
    let whole = get(root, &sha).is_ok();
    let listed = self::summary(root, &sha).as_ref() == Some(&summary);
    if whole && listed {
        return Ok((summary, true));
    }
    let repair = fs::symlink_metadata(&dest).is_ok();
    if !repair && ids(root).len() >= MAX_PACKS {
        return Err("commons_full");
    }
    let text = serde_json::to_vec(&summary).map_err(|_| "io")?;
    // Summary first: a listed pack always has its summary (list skips ids whose summary is missing). It is made from the
    // verified head, so a damaged one is simply written again.
    write_new(&d, &d.join(format!("{sha}.json")), &text)?;
    if !whole {
        write_new(&d, &dest, body)?;
    }
    Ok((summary, false))
}

/// Maps body_pack error text to a fixed code (never echoes anything else, CWE-209).
fn code(e: &str) -> &'static str {
    match e {
        "pq_required" => "pq_required",
        "too_large" => "too_large",
        _ => "bad_pack",
    }
}

/// Maps a v2 content error to a fixed code (CWE-209): the uploader learns which rule refused the pack, nothing
/// more. A consent with bad fields and a consent whose signature does not verify are both `bad_consent`.
fn content_code(e: &str) -> &'static str {
    match e {
        "too_large" => "too_large",
        "recipe_has_values_or_bad_step" => "recipe_has_values_or_bad_step",
        "needs_consent" => "needs_consent",
        "consent_not_share" => "consent_not_share",
        "consent_expired" => "consent_expired",
        "bad_consent" | "bad_signature" => "bad_consent",
        _ => "bad_pack",
    }
}

/// Reads a regular file with a cap (links refused, CWE-59 / CWE-400).
fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, &'static str> {
    let m = fs::symlink_metadata(path).map_err(|_| "not_found")?;
    if !m.file_type().is_file() {
        return Err("not_found");
    }
    if m.len() > cap {
        return Err("pack_damaged");
    }
    let mut out = Vec::with_capacity(m.len() as usize);
    fs::File::open(path)
        .map_err(|_| "io")?
        .take(cap + 1)
        .read_to_end(&mut out)
        .map_err(|_| "io")?;
    if out.len() as u64 > cap {
        return Err("pack_damaged");
    }
    Ok(out)
}

/// One page of summaries, sorted by id, starting after `after` (exclusive). Returns the page and the next cursor.
pub fn list(root: &Path, after: Option<&str>, limit: usize) -> (Vec<PackSummary>, Option<String>) {
    let limit = limit.clamp(1, MAX_PAGE);
    let d = dir(root);
    let mut out = Vec::new();
    let mut next = None;
    for id in ids(root).into_iter().filter(|id| after.is_none_or(|a| id.as_str() > a)) {
        if out.len() == limit {
            next = out.last().map(|s: &PackSummary| s.sha256.clone());
            break;
        }
        let Ok(raw) = read_capped(&d.join(format!("{id}.json")), MAX_SUMMARY_BYTES) else {
            continue;
        };
        // A summary that does not parse or names another id is skipped, never served (SI-7).
        if let Ok(s) = serde_json::from_slice::<PackSummary>(&raw) {
            if s.sha256 == id {
                out.push(s);
            }
        }
    }
    (out, next)
}

/// The stored summary of pack `id` (None when the pack or its summary is missing or does not match).
pub fn summary(root: &Path, id: &str) -> Option<PackSummary> {
    if !valid_id(id) {
        return None;
    }
    let d = dir(root);
    let m = fs::symlink_metadata(d.join(format!("{id}.pack"))).ok()?;
    if !m.file_type().is_file() {
        return None;
    }
    let raw = read_capped(&d.join(format!("{id}.json")), MAX_SUMMARY_BYTES).ok()?;
    serde_json::from_slice::<PackSummary>(&raw)
        .ok()
        .filter(|s| s.sha256 == id)
}

/// Replaces `<store>/packs/<name>` whole (owner-only temp file, synced, renamed over the old one).
/// `name` is a fixed name chosen by NXDB code, never client text.
pub(crate) fn replace_file(root: &Path, name: &str, bytes: &[u8]) -> Result<(), &'static str> {
    let d = dir(root);
    fs::create_dir_all(&d).map_err(|_| "io")?;
    write_new(&d, &d.join(name), bytes)
}

/// The stored bytes of pack `id`, re-hashed before they leave the server.
///
/// # Errors
/// `bad_id`, `not_found`, `pack_damaged` (bytes no longer match the id), `io`.
pub fn get(root: &Path, id: &str) -> Result<Vec<u8>, &'static str> {
    if !valid_id(id) {
        return Err("bad_id");
    }
    let bytes = read_capped(&dir(root).join(format!("{id}.pack")), MAX_UPLOAD_BYTES as u64)?;
    // SECURITY: content addressing re-checked on every read (NIST SI-7).
    if hex(&Sha256::digest(&bytes)) != id {
        return Err("pack_damaged");
    }
    Ok(bytes)
}

/// What a replica pull did (NXDB-65 for the pack commons).
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct PullReport {
    pub listed: usize,
    /// Packs stored by this pull: new ones, and damaged ones that were replaced.
    pub added: usize,
    pub already: usize,
    /// Packs the primary listed but that failed the id check or verification here (never stored).
    pub refused: usize,
    /// NXDB-105: signed votes the primary handed over that this store verified and kept.
    pub votes_kept: usize,
    /// Votes the primary handed over that this store did not keep: a bad or unsigned vote, a vote on a pack this
    /// store does not hold, one the publisher cast on its own pack, an older vote than the one already here, or a
    /// voter at its limit. The reason is not counted separately on purpose: a replica applies the same rules as a
    /// primary, so a refusal here is normal and says nothing about the primary.
    pub votes_skipped: usize,
}

/// Copies every pack the primary lists into this store's commons. Each pack is re-hashed against its id and then
/// fully verified by [`publish`] (signatures, head, Merkle root, segments, their content rules, `policy`), exactly
/// as if an admin had posted it here: the primary is not trusted. A pack that an older primary accepted and that
/// fails a newer rule is counted in `refused` and not copied.
///
/// # Errors
/// A transport or list error stops the pull (packs already stored stay).
/// NXDB-105: pages of signed votes one pull mirrors at most (500 votes a page), so a pull ends (CWE-400).
const MAX_VOTE_PAGES: usize = 64;

pub fn pull(cli: &crate::serve::NxdbClient, root: &Path, policy: Policy) -> Result<PullReport, String> {
    let mut rep = PullReport::default();
    let mut after: Option<String> = None;
    // SECURITY: bounded walk: at most MAX_PACKS ids, strictly increasing cursor (CWE-400, CWE-835).
    while rep.listed < MAX_PACKS {
        let page = cli.list_packs(after.as_deref(), MAX_PAGE)?;
        let ids: Vec<String> = page["packs"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|p| p["sha256"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if ids.is_empty() {
            break;
        }
        for id in &ids {
            if !valid_id(id) || after.as_deref().is_some_and(|a| id.as_str() <= a) {
                return Err("primary sent a bad page".into());
            }
            rep.listed += 1;
            after = Some(id.clone());
            // Read and hashed, not only looked up: a damaged copy, or one whose summary cannot be read, is fetched again.
            if get(root, id).is_ok() && summary(root, id).is_some() {
                rep.already += 1;
                continue;
            }
            match cli.fetch_pack_bytes(id).ok().map(|b| publish(root, &b, policy)) {
                Some(Ok((_, false))) => rep.added += 1,
                Some(Ok((_, true))) => rep.already += 1,
                Some(Err("commons_full")) => return Err("commons_full".into()),
                _ => rep.refused += 1,
            }
        }
        if page["next"].is_null() {
            break;
        }
    }
    pull_votes(cli, root, &mut rep)?;
    Ok(rep)
}

/// NXDB-105: mirrors the primary's signed votes into this store, verifying each one here.
///
/// * `cli` — the client for the primary.
/// * `root` — this store's folder.
/// * `rep` — the report whose `votes_kept` and `votes_skipped` are filled in.
///
/// # Errors
/// A transport or answer error stops the mirroring; votes already stored stay.
///
/// Security: every vote goes through [`crate::serve_votes::record`], the same path a vote from a node takes, so the
/// signature, the counts, the time window, the "a publisher cannot vote on its own pack" rule and every cap are
/// checked here and not taken from the primary (CWE-345, CWE-347, CWE-294). The walk is bounded by the cursor the
/// primary returns and by `MAX_VOTE_PAGES`, so a primary that keeps answering cannot hold this replica for ever
/// (CWE-400, CWE-835).
fn pull_votes(cli: &crate::serve::NxdbClient, root: &Path, rep: &mut PullReport) -> Result<(), String> {
    let now = crate::body_receipts::now_ms();
    let mut after: Option<String> = None;
    for _ in 0..MAX_VOTE_PAGES {
        let (votes, next) = cli.export_votes(after.as_deref(), crate::serve_votes::MAX_EXPORT)?;
        if votes.is_empty() {
            break;
        }
        for v in &votes {
            let Ok(body) = serde_json::to_vec(v) else {
                rep.votes_skipped += 1;
                continue;
            };
            match crate::serve_votes::record(root, &v.pack, &body, now) {
                Ok(_) => rep.votes_kept += 1,
                Err(_) => rep.votes_skipped += 1,
            }
        }
        match next {
            // SECURITY: the cursor must move forward, or a primary could loop this replica for ever (CWE-835).
            Some(n) if after.as_deref().is_none_or(|a| n.as_str() > a) => after = Some(n),
            _ => break,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-packs-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/data/nxdb-pack-vectors.json")).unwrap()
    }

    #[test]
    fn publish_list_get_and_refusals() {
        let d = tmp("plg");
        let v = vectors();
        let ed = serde_json::to_vec(&v["ed25519"]).unwrap();
        let hy = serde_json::to_vec(&v["hybrid"]).unwrap();
        let (s1, dup) = publish(&d, &ed, Policy::default()).unwrap();
        assert!(!dup);
        assert_eq!(s1.envelope, "v1");
        assert_eq!(s1.publisher, v["publisher"].as_str().unwrap());
        assert!(publish(&d, &ed, Policy::default()).unwrap().1, "same bytes = duplicate");
        // pq policy: v1 refused, v2 accepted.
        let d2 = tmp("pq");
        assert_eq!(publish(&d2, &ed, Policy { require_pq: true }), Err("pq_required"));
        let (s2, _) = publish(&d, &hy, Policy { require_pq: true }).unwrap();
        assert_eq!(s2.envelope, "v2");
        // List pages.
        let (all, next) = list(&d, None, 10);
        assert_eq!(all.len(), 2);
        assert!(next.is_none());
        let (p1, n1) = list(&d, None, 1);
        assert_eq!(p1.len(), 1);
        let (p2, _) = list(&d, n1.as_deref(), 1);
        assert_ne!(p1[0].sha256, p2[0].sha256);
        // Get returns the exact bytes.
        assert_eq!(get(&d, &s1.sha256).unwrap(), ed);
        // Tampered segment: refused at publish.
        let mut bad = v["ed25519"].clone();
        let seg = bad["segments"].as_object_mut().unwrap();
        let k = seg.keys().next().unwrap().clone();
        let t = seg[&k].as_str().unwrap().replacen('1', "2", 1);
        seg.insert(k, serde_json::Value::String(t));
        assert_eq!(
            publish(&d, &serde_json::to_vec(&bad).unwrap(), Policy::default()),
            Err("bad_pack")
        );
        // Unknown field, junk, oversize.
        let mut extra = v["ed25519"].clone();
        extra["x"] = serde_json::json!(1);
        assert_eq!(
            publish(&d, &serde_json::to_vec(&extra).unwrap(), Policy::default()),
            Err("bad_pack")
        );
        assert_eq!(publish(&d, b"not json", Policy::default()), Err("bad_pack"));
        assert_eq!(
            publish(&d, &vec![b' '; MAX_UPLOAD_BYTES + 1], Policy::default()),
            Err("too_large")
        );
        // Ids: traversal and case refused.
        assert_eq!(get(&d, "../x"), Err("bad_id"));
        assert_eq!(get(&d, &s1.sha256.to_ascii_uppercase()), Err("bad_id"));
        assert_eq!(get(&d, &"0".repeat(64)), Err("not_found"));
        // Disk tampering is caught on read.
        let path = dir(&d).join(format!("{}.pack", s1.sha256));
        let mut b = fs::read(&path).unwrap();
        b[0] = b' ';
        fs::write(&path, b).unwrap();
        assert_eq!(get(&d, &s1.sha256), Err("pack_damaged"));
        // Published again, the same bytes repair it, and so they do for a summary that is damaged or gone: without it the
        // pack is in no list.
        assert!(!publish(&d, &ed, Policy::default()).unwrap().1);
        assert_eq!(get(&d, &s1.sha256).unwrap(), ed);
        let sum = dir(&d).join(format!("{}.json", s1.sha256));
        for gone in [false, true] {
            fs::write(&sum, "{").unwrap();
            if gone {
                fs::remove_file(&sum).unwrap();
            }
            assert_eq!(summary(&d, &s1.sha256), None);
            assert!(!publish(&d, &ed, Policy::default()).unwrap().1);
            assert_eq!(summary(&d, &s1.sha256).as_ref(), Some(&s1));
            assert!(publish(&d, &ed, Policy::default()).unwrap().1);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = fs::metadata(dir(&d).join(format!("{}.pack", s2.sha256))).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
        }
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&d2);
    }
}
