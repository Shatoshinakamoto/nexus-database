// =============================================================================
// File: crates/nxdb/src/distil.rs
// Purpose: NXDB-49 (Distil, store side). A teacher model's CHECKED answer becomes a store page through the existing
//          teach path (store_edit `teach_with_source`), so the next question like it is answered by the router
//          finding that page instead of asking the teacher again. This is Distil in the "put knowledge in the
//          database" sense; it trains no weights. What stays engine-side: asking the teacher, the CHECK itself (the
//          verifier closure the engine supplies: checked against a fact, a test, a second source), and the content
//          classifier scores. The store adds: the guard registry (child safety locked, fails closed), size and
//          duplicate rules, the storage cap and wear budget before the write, and a provenance source tag.
// Inputs:  question and answer text (UNTRUSTED), a verifier and classifier closure, caps, wear context.
// Outputs: the `EditReport` of the teach (id, partition, root) or a refusal string with numbers only.
// Security controls:
//   - Checked before stored (NIST SI-10, CWE-20): the verifier must accept (question, answer); a teacher answer that
//     is not verified is never written.
//   - Guards (owner D10): child-safety guard must be ON; any firing guard refuses the page (guards.rs).
//   - Caps and wear first (NIST SC-5, CWE-400): the page's bytes count against `max_storage_bytes` together with
//     the store's size on disk (`existing_bytes`), the free-disk floor and the wear ledger; a refusal writes nothing.
//   - Provenance: the page's source tag is `distil:<teacher label>` (label allow-listed), so a page can be found and
//     forgotten by source; the question is kept in the page text only as the first line the router can match.
//   - No text in errors or logs (CWE-532, CWE-209).
// Dependencies: store.rs (teach path), guards.rs, growth_caps.rs, wear.rs. No new dependency.
// =============================================================================

use crate::growth_caps::{free_disk_bytes, GrowthCaps, Planned};
use crate::guards::{GuardInput, Registry, CHILD_SAFETY_ID};
use crate::selftrain::WearCtx;
use crate::store::edit::EditReport;
use crate::store::Store;
use crate::wear::{with_ledger, WriteKind};
use std::collections::BTreeMap;
use std::path::Path;

const MAX_QUESTION: usize = 2048;
const MAX_ANSWER: usize = 32 * 1024;

/// What the engine supplies for one teacher answer.
pub struct Teacher<'a> {
    /// Short label of the teacher (letters, digits, `._-`, up to 48): becomes the page's source tag.
    pub label: &'a str,
    /// The check: true only when the answer is verified (fact, test, second source). Engine-side.
    pub verify: &'a dyn Fn(&str, &str) -> bool,
    /// Content-classifier scores for the page text, by guard `model_ref`. Missing scores fail closed.
    pub scores: &'a dyn Fn(&str) -> BTreeMap<String, f64>,
}

/// Size of a folder tree in bytes (regular files only; links are not followed).
fn tree_bytes(d: &Path) -> u64 {
    let mut n = 0;
    let mut stack = vec![d.to_path_buf()];
    while let Some(p) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&p) {
            for e in rd.flatten() {
                match std::fs::symlink_metadata(e.path()) {
                    Ok(m) if m.is_dir() => stack.push(e.path()),
                    Ok(m) if m.is_file() => n += m.len(),
                    _ => {}
                }
            }
        }
    }
    n
}

/// Stores a checked teacher answer as a page of topic `leaf` (1 to 6 levels, `a/b/c`).
///
/// # Errors
/// A bad label or oversized text, a verifier that refuses, a guard that fires (or a locked guard that is off), a cap,
/// the free-disk floor or the wear budget crossed, or a teach failure. A refusal writes nothing.
///
/// # Security
/// See the file header: verify, guard, caps, wear, then the existing teach path (which validates the topic).
// The nine inputs are distinct trust-boundary items (store, topic, text pair, teacher, guards, caps, wear, volume).
#[allow(clippy::too_many_arguments)]
pub fn distil_answer(
    store_dir: &Path,
    leaf: &str,
    question: &str,
    answer: &str,
    teacher: &Teacher,
    guards: &Registry,
    caps: &GrowthCaps,
    wear: &WearCtx,
    free_override: Option<u64>,
) -> Result<EditReport, String> {
    let label_ok = !teacher.label.is_empty()
        && teacher.label.len() <= 48
        && teacher
            .label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !label_ok
        || question.is_empty()
        || question.len() > MAX_QUESTION
        || answer.is_empty()
        || answer.len() > MAX_ANSWER
    {
        return Err("teacher label, question or answer is out of bounds".into());
    }
    if !(teacher.verify)(question, answer) {
        return Err("the answer was not verified: not stored".into());
    }
    if guards.is_on(CHILD_SAFETY_ID) != Some(true) {
        return Err("the child-safety guard is not on: nothing is stored".into());
    }
    let page = format!("{question}\n{answer}");
    let fired = guards
        .evaluate(&GuardInput {
            text: page.clone(),
            routed_categories: vec![leaf.to_string()],
            classifier_scores: (teacher.scores)(&page),
        })
        .iter()
        .any(|d| d.fired);
    if fired {
        return Err("a guard fired on the page: not stored".into());
    }
    let new_bytes = page.len() as u64 + 4096;
    let planned = Planned {
        parameters: 0,
        new_bytes,
        existing_bytes: tree_bytes(store_dir),
    };
    caps.check(&planned, free_override.or_else(|| free_disk_bytes(store_dir)))?;
    let dec = with_ledger(wear.ledger, |l| {
        l.charge(&wear.drive, WriteKind::Background, new_bytes, wear.now_ms, true)
    })
    .map_err(|e| format!("wear ledger: {}", e.0))?;
    if !dec.allowed {
        return Err("not stored: the daily write-wear budget of this drive is used up".into());
    }
    let src = format!("distil:{}", teacher.label);
    let res = Store::open(store_dir, 64).and_then(|mut st| st.teach_with_source(leaf, &page, None, Some(&src)));
    if res.is_err() {
        let _ = with_ledger(wear.ledger, |l| l.settle(&dec, 0));
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::DeviceClass;
    use crate::store::build;
    use crate::wear::DriveRef;
    use std::path::PathBuf;
    use std::time::Instant;

    fn setup(tag: &str) -> (PathBuf, PathBuf) {
        let d = std::env::temp_dir().join(format!("nxdb-distil-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut s = String::new();
        for (i, t) in ["red apple fruit sweet orchard", "river flows into the sea delta"]
            .iter()
            .enumerate()
        {
            let (a, b, c) = if i == 0 { ("A", "X", "x1") } else { ("B", "Z", "z1") };
            s.push_str(&serde_json::json!({"id": 100 + i, "l1": a, "l2": b, "l3": c, "shard": format!("{a}/{b}/{c}/s000"), "text": t}).to_string());
            s.push('\n');
        }
        std::fs::write(d.join("c.jsonl"), s).unwrap();
        build(&d.join("c.jsonl"), &d.join("store"), 4).unwrap();
        (d.clone(), d.join("store"))
    }

    fn scores(_: &str) -> BTreeMap<String, f64> {
        [
            "nexus-content-safety/child-safety",
            "nexus-content-safety/mass-casualty-weapons",
        ]
        .iter()
        .map(|k| (k.to_string(), 0.0))
        .collect()
    }

    #[test]
    fn a_checked_teacher_answer_becomes_a_page_the_router_finds_and_the_caps_count() {
        let (d, sd) = setup("ok");
        let ledger = d.join("w.json");
        let wear = WearCtx {
            ledger: &ledger,
            drive: DriveRef {
                key: "d".into(),
                class: DeviceClass::Ram,
                capacity_bytes: None,
            },
            now_ms: 1_797_088_336_223,
        };
        let yes = |_: &str, _: &str| true;
        let no = |_: &str, _: &str| false;
        let t = Teacher {
            label: "teacher-a",
            verify: &yes,
            scores: &scores,
        };
        let caps = GrowthCaps {
            min_free_disk_bytes: 0,
            ..GrowthCaps::default()
        };
        let g = Registry::new();
        let q = "Which fruit blossoms in spring on a quince tree?";
        let a = "The quince tree carries pale pink blossom in spring and yellow fruit in autumn.";
        // Not verified: nothing is written.
        let tn = Teacher {
            label: "teacher-a",
            verify: &no,
            scores: &scores,
        };
        assert!(
            distil_answer(&sd, "A/X/x1", q, a, &tn, &g, &caps, &wear, Some(u64::MAX))
                .unwrap_err()
                .contains("not verified")
        );
        let t0 = Instant::now();
        let r = distil_answer(&sd, "A/X/x1", q, a, &t, &g, &caps, &wear, Some(u64::MAX)).unwrap();
        let ms_distil = t0.elapsed().as_secs_f64() * 1e3;
        // The router retrieves the page for the same question.
        let st = Store::open(&sd, 64).unwrap();
        let q0 = Instant::now();
        let hit = st.query("quince tree", 64, 3, 64, true);
        let ms_query = q0.elapsed().as_secs_f64() * 1e3;
        assert!(
            hit.matches.iter().any(|m| m.id == r.id),
            "the distilled page is retrieved"
        );
        println!("distil teach {ms_distil:.2} ms, retrieval {ms_query:.3} ms");
        // A duplicate answer is not written twice.
        let r2 = distil_answer(&sd, "A/X/x1", q, a, &t, &g, &caps, &wear, Some(u64::MAX)).unwrap();
        assert_eq!(r2.duplicate_of, Some(r.id));
        // The page counts against the storage cap: a cap at the store's current size refuses the next page.
        let cap = GrowthCaps {
            max_storage_bytes: Some(tree_bytes(&sd)),
            min_free_disk_bytes: 0,
            ..GrowthCaps::default()
        };
        let e = distil_answer(
            &sd,
            "A/X/x1",
            "Another question here?",
            "Another distinct answer text.",
            &t,
            &g,
            &cap,
            &wear,
            Some(u64::MAX),
        )
        .unwrap_err();
        assert!(e.contains("storage cap"), "{e}");
        // A classifier that flags the page, and bounds.
        let flag = |_: &str| -> BTreeMap<String, f64> { BTreeMap::new() };
        let tf = Teacher {
            label: "teacher-a",
            verify: &yes,
            scores: &flag,
        };
        assert!(
            distil_answer(&sd, "A/X/x1", "q2?", "a2", &tf, &g, &caps, &wear, Some(u64::MAX))
                .unwrap_err()
                .contains("guard")
        );
        let tb = Teacher {
            label: "../x",
            verify: &yes,
            scores: &scores,
        };
        assert!(distil_answer(&sd, "A/X/x1", "q", "a", &tb, &g, &caps, &wear, Some(u64::MAX)).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
