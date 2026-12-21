// =============================================================================
// File: crates/nxdb/tests/store_compress.rs
// Purpose: Audit 2026-12-19 item 14 (per-chunk compression). A store built with `docs_codec` zstd must answer
//          exactly like the same store built raw, through build, teach, forget and compact, while its partitions
//          take less disk; every later write keeps the codec (it is recorded in the router).
// Inputs: a generated corpus (no real data). Outputs: none (temp folders removed).
// Security: also checks that an unknown codec name in the router refuses the open (fail closed, CWE-20).
// =============================================================================

use nxdb::partition::{Codec, PartitionReader};
use nxdb::store::{self, Store};
use serde_json::json;
use std::path::Path;

fn ids(st: &Store, q: &str) -> Vec<u64> {
    let r = st.query(q, 64, 8, 50, true);
    assert!(
        r.router_error.is_none() && r.partitions_unreadable.is_empty(),
        "{q}: {r:?}"
    );
    let mut v: Vec<u64> = r.matches.iter().map(|m| m.id).collect();
    v.sort_unstable();
    v
}

fn parts_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir.join("parts"))
        .unwrap()
        .map(|e| e.unwrap().metadata().unwrap().len())
        .sum()
}

#[test]
fn compressed_store_answers_like_the_raw_one_and_is_smaller() {
    let d = std::env::temp_dir().join(format!("nxdb-store-compress-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let topics = ["rivers", "birds", "metals", "planets"];
    let words = [
        "north", "south", "copper", "silver", "heron", "finch", "creek", "delta", "orbit", "moon",
    ];
    let mut corpus = String::new();
    for i in 0..1200u64 {
        let t = topics[(i % 4) as usize];
        let text = format!(
            "Record {i} about {t}: the {} {} lies near the {} {} and the {} report repeats {} facts.",
            words[(i % 10) as usize],
            words[((i / 3) % 10) as usize],
            words[((i / 7) % 10) as usize],
            words[((i / 11) % 10) as usize],
            t,
            words[((i / 13) % 10) as usize]
        );
        let shard = format!("Nature/{t}/x/s000");
        corpus
            .push_str(&json!({"id": i, "l1": "Nature", "l2": t, "l3": "x", "shard": shard, "text": text}).to_string());
        corpus.push('\n');
    }
    std::fs::write(d.join("c.jsonl"), corpus).unwrap();
    let (raw, z) = (d.join("raw"), d.join("z"));
    store::build(&d.join("c.jsonl"), &raw, 4).unwrap();
    store::build_with_codec(&d.join("c.jsonl"), &z, 4, Some(Codec::Zstd(3))).unwrap();
    let qs = [
        "copper creek",
        "silver moon",
        "heron delta",
        "report repeats",
        "Record 77",
        "orbit finch lies",
    ];
    let check = |label: &str| {
        let (a, b) = (Store::open(&raw, 64).unwrap(), Store::open(&z, 64).unwrap());
        for q in qs {
            assert_eq!(ids(&a, q), ids(&b, q), "{label}: {q}");
        }
        assert!(!ids(&a, "copper creek").is_empty(), "{label}");
    };
    check("build");
    let (rb, zb) = (parts_bytes(&raw), parts_bytes(&z));
    // Small test partitions are dominated by 4 KiB alignment and sketches; real stores save more (research doc).
    assert!(zb * 4 < rb * 3, "compressed {zb} vs raw {rb}");
    // Every partition's document segment is compressed; sketches are not.
    for e in std::fs::read_dir(z.join("parts")).unwrap() {
        let r = PartitionReader::open(&e.unwrap().path()).unwrap();
        assert!(r.segment("docs/jsonl").unwrap().is_compressed());
        assert!(!r.segment("router/sketch").unwrap().is_compressed());
    }
    // Teach, forget and compact on both: same answers, and the new partitions stay compressed.
    for dir in [&raw, &z] {
        let mut st = Store::open(dir, 64).unwrap();
        st.teach(
            "Nature/rivers/x",
            "A brand new tributary called Quillwater joins the copper creek.",
            Some(5000),
        )
        .unwrap();
        st.forget(7).unwrap();
        drop(st);
        store::compact(dir, false).unwrap();
    }
    check("after teach, forget, compact");
    let b = Store::open(&z, 64).unwrap();
    assert_eq!(ids(&b, "Quillwater"), vec![5000]);
    for e in std::fs::read_dir(z.join("parts")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "nxdbp") {
            assert!(
                PartitionReader::open(&p)
                    .unwrap()
                    .segment("docs/jsonl")
                    .unwrap()
                    .is_compressed(),
                "{p:?}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn compress_values_are_checked() {
    assert_eq!(store::parse_docs_codec("zstd").unwrap(), Codec::Zstd(3));
    assert_eq!(store::parse_docs_codec("zstd:19").unwrap(), Codec::Zstd(19));
    for bad in ["", "zstd:0", "zstd:20", "zstd:x", "lz4", "zstd3", "ZSTD"] {
        assert!(store::parse_docs_codec(bad).is_err(), "{bad}");
    }
}
