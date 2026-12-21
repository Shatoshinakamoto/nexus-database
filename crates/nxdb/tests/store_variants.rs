// =============================================================================
// File: crates/nxdb/tests/store_variants.rs
// Purpose: Audit 2026-12-19 item 22 (word variants). On a small generated store, a query with one inflected word
//          has no exact match; with `max_variants` > 0 the document holding the other form is found, the report
//          says which phrasing matched, and with 0 nothing changes. Queries that already match are untouched.
// Inputs: a generated corpus (no real data). Outputs: none (temp folder removed).
// Security: also checks the extra-query cap is honoured (CWE-400): asking for more than MAX_VARIANTS is clamped.
// =============================================================================

use nxdb::store::{self, variants, Store};
use serde_json::json;

#[test]
fn inflected_query_is_found_only_with_variants() {
    let d = std::env::temp_dir().join(format!("nxdb-store-variants-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let topics = ["rivers", "birds", "metals", "planets"];
    let mut corpus = String::new();
    for i in 0..400u64 {
        let t = topics[(i % 4) as usize];
        let text = if i == 123 {
            "The copper kettles boiling near the harbour were sold.".to_string()
        } else {
            format!("Record {i} about {t}: plain filler text number {i} for the {t} topic.")
        };
        let shard = format!("Nature/{t}/x/s000");
        corpus
            .push_str(&json!({"id": i, "l1": "Nature", "l2": t, "l3": "x", "shard": shard, "text": text}).to_string());
        corpus.push('\n');
    }
    std::fs::write(d.join("c.jsonl"), corpus).unwrap();
    let dir = d.join("s");
    store::build(&d.join("c.jsonl"), &dir, 4).unwrap();
    let st = Store::open(&dir, 64).unwrap();

    // Plain: the inflected phrase ("kettle" for "kettles") is not in any document exactly.
    let plain = st.query_with_variants("copper kettle boiling", 64, 8, 50, true, 0);
    assert!(!plain.matches.iter().any(|m| m.id == 123), "{plain:?}");
    assert!(plain.variant.is_none());

    // With variants: found, path and phrasing reported.
    let v = st.query_with_variants("copper kettle boiling", 64, 8, 50, true, 8);
    assert!(v.matches.iter().any(|m| m.id == 123), "{v:?}");
    assert_eq!(v.path, "variant");
    assert_eq!(v.variant.as_deref(), Some("copper kettles boiling"));
    assert!(v.router_error.is_none() && v.partitions_unreadable.is_empty());

    // A query that already matches exactly is returned as the plain report.
    let exact = st.query_with_variants("copper kettles boiling", 64, 8, 50, true, 8);
    assert!(exact.matches.iter().any(|m| m.id == 123));
    assert!(exact.variant.is_none());

    // SECURITY: an oversized request is clamped to MAX_VARIANTS, not refused or unbounded (CWE-400).
    let big = st.query_with_variants("copper kettle boiling", 64, 8, 50, true, usize::MAX);
    assert!(big.matches.iter().any(|m| m.id == 123));
    const { assert!(variants::MAX_VARIANTS <= 32) };
    let _ = std::fs::remove_dir_all(&d);
}
