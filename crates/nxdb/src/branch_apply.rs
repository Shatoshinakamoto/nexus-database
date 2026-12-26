// =============================================================================
// File: crates/nxdb/src/branch_apply.rs
// Purpose: Applies a knowledge-branch catalog (src/knowledge_branch.rs, UNXDB-1) to a routed NXDB store, so a
//          branch merge changes real documents and not only catalog files (audit 2026-12-19 follow-up: "branch merge
//          does not apply to a store"). A catalog names each document as "<topic>#<id>" -> SHA-256 of its text (the
//          shape `Store::doc_digests` / `nxdb branch snapshot` writes). Applying makes the store hold exactly that
//          catalog: documents not in the catalog are forgotten, changed or new ones are taught with their id.
// Inputs:  a commit's catalog (already hash-checked by `Repo::commit`), the target store folder, and source stores
//          that hold the texts of documents the target lacks (usually the store the other branch was snapshotted
//          from). Every text used is found by its digest and re-hashed (content addressing).
// Outputs: an `ApplyReport` (planned or done changes, and whether the store now matches the catalog).
// Trust boundaries: catalog keys and digests come from commit files (untrusted contents, checked by the repo);
//          source stores are read only through verified partitions; the target is changed only through the
//          store's own edit path (lock, journal, Merkle roots).
// Security controls:
//   - Preflight before any write: every key must parse, every needed text must be found and hash to its digest,
//     no topic may receive the same text twice (the store keeps one copy per topic): otherwise nothing is
//     written (fail closed, NIST SI-7, CWE-345).
//   - Source and target reads use only partitions whose Merkle root is the committed one; a failed partition
//     stops the apply (a silently missing document would read as a delete).
//   - Bounded: catalogs are capped by `knowledge_branch::MAX_DOCS`, edits by `MAX_APPLY_EDITS` (CWE-400).
//   - After writing, the store's catalog is recomputed and compared with the target (`matches`), so a partial
//     apply (a crash or an edit error midway) is visible; re-running finishes it (the plan is recomputed).
// Dependencies: sha2 (already used), the store module. No new crate.
// =============================================================================

use crate::store::{EditStore, Store, DEFAULT_SKETCH_RAM_MB};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Most teach + forget edits one apply may make.
pub const MAX_APPLY_EDITS: usize = 100_000;

/// What an apply planned and did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ApplyReport {
    /// Keys taught that the store did not hold.
    pub added: Vec<String>,
    /// Keys whose text changed (forgotten, then taught again with the same id).
    pub modified: Vec<String>,
    /// Keys forgotten (not in the catalog).
    pub removed: Vec<String>,
    /// True when nothing was written (`dry_run`).
    pub dry_run: bool,
    /// Where the text of removed and changed documents may still be readable (as `EditReport::text_may_remain_in`; left
    /// out when nowhere).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub text_may_remain_in: Vec<String>,
    /// After the apply: the store's catalog equals the target catalog (always false for a dry run with changes).
    pub matches: bool,
}

/// Splits a catalog key "<topic>#<id>" into its topic and id.
///
/// Errors: no `#`, an empty topic or an id that is not a decimal u64.
pub fn parse_key(k: &str) -> Result<(&str, u64), String> {
    let (leaf, id) = k
        .rsplit_once('#')
        .ok_or_else(|| format!("key {k:?} is not <topic>#<id>"))?;
    // SECURITY: digits only (no sign, no spaces), so a key cannot name an id other than the one it shows (CWE-20).
    if leaf.is_empty() || id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("key {k:?} is not <topic>#<id>"));
    }
    let id: u64 = id.parse().map_err(|_| format!("key {k:?} has an id out of range"))?;
    Ok((leaf, id))
}

/// Makes the store in `store_dir` hold exactly `target` (key -> text digest). Texts the store lacks are taken from
/// `sources` (other store folders), matched by digest. With `dry_run`, only the plan is returned.
///
/// Errors (nothing written): a bad key, a key whose text is in no source, two keys of one topic with the same
/// text, two keys with the same id, more than `MAX_APPLY_EDITS` edits, a partition that fails its check. Errors
/// while writing (then `matches` cannot be reported): the store's own edit errors; run the apply again to finish.
///
/// Security: see the module header (preflight, verified reads, bounds, post-check).
pub fn apply_catalog(
    store_dir: &Path,
    target: &BTreeMap<String, String>,
    sources: &[&Path],
    dry_run: bool,
) -> Result<ApplyReport, String> {
    let max = crate::knowledge_branch::MAX_DOCS;
    if target.len() > max {
        return Err(format!("the catalog holds more than {max} documents"));
    }
    // Preflight 1: keys parse; ids unique; one copy of a text per topic.
    let mut ids = BTreeMap::new();
    let mut per_topic = BTreeSet::new();
    for (k, d) in target {
        let (leaf, id) = parse_key(k)?;
        // `branch merge` reports both as conflicts since 2026-12-22; a catalog merged before that, or written by hand,
        // can still hold them, so each text says how to go on.
        if let Some(other) = ids.insert(id, k) {
            return Err(format!(
                "two catalog keys use id {id}: {other} and {k}. A store needs one number per document: remove one of the \
                 keys with `nxdb branch commit <repo> <branch> --delete KEY`"
            ));
        }
        if !per_topic.insert((leaf, d.as_str())) {
            return Err(format!(
                "topic {leaf:?} would hold the same text twice ({k}): remove one of the two keys with \
                 `nxdb branch commit <repo> <branch> --delete KEY`"
            ));
        }
    }
    // Plan against the store's verified catalog.
    let st = Store::open(store_dir, DEFAULT_SKETCH_RAM_MB)?;
    let now = st.doc_digests(max)?;
    let mut rep = ApplyReport {
        dry_run,
        ..Default::default()
    };
    for (k, d) in target {
        match now.get(k) {
            None => rep.added.push(k.clone()),
            Some(n) if n != d => rep.modified.push(k.clone()),
            Some(_) => {}
        }
    }
    rep.removed = now.keys().filter(|k| !target.contains_key(*k)).cloned().collect();
    // A key already in the store under another topic with the same id must go first: it is in `removed`.
    let edits = rep.added.len() + 2 * rep.modified.len() + rep.removed.len();
    if edits > MAX_APPLY_EDITS {
        return Err(format!("{edits} edits is over the limit of {MAX_APPLY_EDITS}"));
    }
    // Preflight 2: every text to teach, found by digest in the store itself or a source, re-hashed.
    let want: BTreeSet<String> = rep
        .added
        .iter()
        .chain(&rep.modified)
        .map(|k| target[k].clone())
        .collect();
    let mut texts = st.texts_for_digests(&want, max)?;
    drop(st);
    for s in sources {
        if texts.len() == want.len() {
            break;
        }
        let rest: BTreeSet<String> = want.iter().filter(|d| !texts.contains_key(*d)).cloned().collect();
        let src = Store::open(s, DEFAULT_SKETCH_RAM_MB)?;
        texts.extend(src.texts_for_digests(&rest, max)?);
    }
    if let Some(k) = rep
        .added
        .iter()
        .chain(&rep.modified)
        .find(|k| !texts.contains_key(&target[*k]))
    {
        return Err(format!(
            "no source store holds the text of {k} (digest {}): add `--from STORE` with the store that branch was \
             snapshotted from",
            target[k]
        ));
    }
    if dry_run {
        rep.matches = edits == 0;
        return Ok(rep);
    }
    if edits > 0 {
        let mut ed = EditStore::open(store_dir)?;
        let mut still_in = BTreeSet::new();
        // Forgets first, so ids and texts they free can be taught again.
        for k in rep.removed.iter().chain(&rep.modified) {
            let (_, id) = parse_key(k)?;
            still_in.extend(ed.forget(id)?.text_may_remain_in);
        }
        rep.text_may_remain_in = still_in.into_iter().collect();
        for k in rep.added.iter().chain(&rep.modified) {
            let (leaf, id) = parse_key(k)?;
            let r = ed.teach(leaf, &texts[&target[k]], Some(id))?;
            // SECURITY: a teach that resolved to an existing document would leave the key missing: refuse.
            if r.duplicate_of.is_some() {
                return Err(format!(
                    "{k}: the topic already holds this text; apply stopped, store is partial"
                ));
            }
        }
    }
    // Post-check from a fresh, verified open.
    let after = Store::open(store_dir, DEFAULT_SKETCH_RAM_MB)?.doc_digests(max)?;
    rep.matches = &after == target;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge_branch::{Repo, Strategy};
    use crate::store::build;
    use serde_json::json;
    use std::path::PathBuf;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-bapply-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn store(d: &Path, name: &str) -> PathBuf {
        let mut s = String::new();
        for (i, (l3, t)) in [
            ("x1", "red apple fruit sweet orchard"),
            ("x1", "green pear fruit soft orchard"),
            ("z1", "mountain river valley stream water"),
            ("z1", "desert dune sand wind heat"),
        ]
        .iter()
        .enumerate()
        {
            let shard = format!("A/B/{l3}/s000");
            s.push_str(&json!({"id": i, "l1": "A", "l2": "B", "l3": l3, "shard": shard, "text": t}).to_string());
            s.push('\n');
        }
        let c = d.join(format!("{name}.jsonl"));
        std::fs::write(&c, s).unwrap();
        let out = d.join(name);
        build(&c, &out, 2).unwrap();
        out
    }

    #[test]
    fn parse_key_allows_only_topic_hash_digits() {
        assert_eq!(parse_key("A/B/x1#12").unwrap(), ("A/B/x1", 12));
        for bad in [
            "A/B/x1",
            "#3",
            "A#",
            "A#-1",
            "A#+1",
            "A# 1",
            "A#99999999999999999999999",
        ] {
            assert!(parse_key(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn merged_branch_is_applied_to_the_store() {
        let d = tmp("merge");
        let main_store = store(&d, "main");
        let side_store = store(&d, "side");
        let repo = Repo::init(&d.join("repo")).unwrap();
        let snap = |dir: &Path| Store::open(dir, 64).unwrap().doc_digests(1000).unwrap();
        repo.commit_catalog("main", snap(&main_store), "base").unwrap();
        repo.create_branch("side", "main").unwrap();
        // The side store changes: one new document, one forgotten.
        {
            let mut ed = EditStore::open(&side_store).unwrap();
            ed.teach("A/B/x1", "yellow banana fruit tropical bunch", Some(50))
                .unwrap();
            ed.forget(3).unwrap();
        }
        repo.commit_catalog("side", snap(&side_store), "side edits").unwrap();
        let m = repo.merge("side", "main", Strategy::Fail, "merge side").unwrap();
        assert_eq!(m.outcome, "fast_forward");
        let target = repo.commit(&repo.head("main").unwrap()).unwrap().docs;

        // Without the side store, the new text is nowhere: refused, nothing written.
        let before = snap(&main_store);
        let e = apply_catalog(&main_store, &target, &[], false).unwrap_err();
        assert!(e.contains("no source store holds"), "{e}");
        assert_eq!(snap(&main_store), before);

        let plan = apply_catalog(&main_store, &target, &[&side_store], true).unwrap();
        assert_eq!(plan.added, vec!["A/B/x1#50".to_string()]);
        assert_eq!(plan.removed.len(), 1);
        assert!(!plan.matches);
        assert_eq!(snap(&main_store), before);

        let done = apply_catalog(&main_store, &target, &[&side_store], false).unwrap();
        assert!(done.matches, "{done:?}");
        assert_eq!(snap(&main_store), target);
        // The applied document is findable by a query.
        let r = Store::open(&main_store, 64)
            .unwrap()
            .query("banana fruit tropical", 64, 8, 50, true);
        assert!(r.matches.iter().any(|x| x.id == 50), "{r:?}");
        // Applying again changes nothing.
        let again = apply_catalog(&main_store, &target, &[], false).unwrap();
        assert!(again.added.is_empty() && again.removed.is_empty() && again.modified.is_empty() && again.matches);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn modified_text_and_bad_catalogs() {
        let d = tmp("modify");
        let s = store(&d, "s");
        let other = store(&d, "o");
        let mut target = Store::open(&s, 64).unwrap().doc_digests(1000).unwrap();
        {
            let mut ed = EditStore::open(&other).unwrap();
            ed.forget(0).unwrap();
            ed.teach("A/B/x1", "crimson apple fruit tart orchard", Some(0)).unwrap();
        }
        let new = Store::open(&other, 64).unwrap().doc_digests(1000).unwrap();
        let key = target.keys().find(|k| k.ends_with("#0")).unwrap().clone();
        target.insert(key.clone(), new[&key].clone());
        let r = apply_catalog(&s, &target, &[&other], false).unwrap();
        assert_eq!(r.modified, vec![key.clone()]);
        assert!(r.matches);

        // SECURITY: duplicate ids, duplicate texts in one topic and bad keys are refused before any write.
        let mut dup = target.clone();
        let (k1, v1) = dup.iter().next().map(|(k, v)| (k.clone(), v.clone())).unwrap();
        let (leaf, _) = parse_key(&k1).unwrap();
        dup.insert(format!("{leaf}#999"), v1);
        assert!(apply_catalog(&s, &dup, &[], false)
            .unwrap_err()
            .contains("same text twice"));
        let mut bad = target.clone();
        bad.insert("no-hash".into(), "00".repeat(32));
        assert!(apply_catalog(&s, &bad, &[], false).is_err());
        let mut twice = target.clone();
        twice.insert(format!("Other/T/x#{}", 0), "11".repeat(32));
        assert!(apply_catalog(&s, &twice, &[], false).unwrap_err().contains("id 0"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
