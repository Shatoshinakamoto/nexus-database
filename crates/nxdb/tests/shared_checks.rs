//! File: crates/nxdb/tests/shared_checks.rs
//!
//! Purpose: the two checks that other programs call from outside this crate (nexus-engine's category database and site
//! learner) keep their name, their answers and their rules:
//! - `store::link_secret`: does a link let its holder in? Then it is not written down;
//! - `EditStore::forget_from` / `Store::forget_from`: a document goes only when it came from the named source.
//!
//! Inputs: made-up links and texts; a store in a temporary folder. Outputs: test results only.
//!
//! Security tests: CWE-522 / CWE-598 (secrets in links), CWE-532 (the answer names the part, never its value),
//! CWE-639 / CWE-367 (a noted number that belongs to another document since then). Test-only code (NIST SP 800-218 PW.8).
//!
//! Dependencies: nxdb only.

use nxdb::store::{link_secret, EditStore, Store};

#[test]
fn a_link_that_lets_its_holder_in_is_named_without_its_secret() {
    let token = format!("{}7", "t".repeat(31));
    for (link, part) in [
        (format!("https://docs.example/a?access_token={token}"), "access_token"),
        (format!("https://docs.example/a?page=2&sig={token}"), "sig"),
        (format!("https://docs.example/a#token={token}"), "token"),
    ] {
        assert_eq!(link_secret(&link), Some(part), "{part}");
    }
    let named = format!("https://someone:{token}@docs.example/a");
    assert!(link_secret(&named).is_some_and(|n| !n.contains(&token)));
    for plain in [
        "https://docs.example/a?page=2",
        "https://docs.example/token/",
        "chat",
        "lesson:12",
    ] {
        assert_eq!(link_secret(plain), None, "{plain}");
    }
}

#[test]
fn a_document_is_forgotten_only_for_the_source_it_came_from() {
    let dir = std::env::temp_dir().join(format!("nxdb-shared-checks-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let corpus = dir.join("corpus.jsonl");
    // A store needs at least two topics, so there are two documents of other people before the page is taught.
    let line = |id: u32, topic: &str, text: &str| {
        format!(
            r#"{{"id":{id},"l1":"Base","l2":"Things","l3":"{topic}","shard":"Base/Things/{topic}/s000","text":"{text}"}}"#
        )
    };
    let lines = [line(1, "fruit", "red apple"), line(2, "river", "mountain water")];
    std::fs::write(&corpus, lines.join("\n")).unwrap();
    let store = dir.join("store");
    nxdb::store::build(&corpus, &store, 4).unwrap();
    let page = "https://docs.example/plums";
    let mut st = EditStore::open(&store).unwrap();
    let id = st
        .teach_with_source("Base/Things/fruit", "the blue plum is ripe in autumn", None, Some(page))
        .unwrap()
        .id;
    let part = st
        .teach_with_source(
            "Base/Things/fruit",
            "plum jam needs little sugar",
            None,
            Some(&format!("{page}#part-2")),
        )
        .unwrap()
        .id;
    // Another page, a prefix of the right one, a part of it, and a note without a link: none of them owns this document.
    let second = format!("{page}#part-2");
    for other in [
        "https://docs.example/pears",
        "https://docs.example/plum",
        &second,
        "chat",
        "",
    ] {
        let e = st.forget_from(id, Some(other)).unwrap_err();
        assert!(e.starts_with(&format!("no document with id {id}")), "{other:?}: {e}");
    }
    drop(st);
    let kept = || {
        let s = Store::open(&store, 64).unwrap();
        s.passages(None, 10, 0).unwrap().passages.len()
    };
    assert_eq!(kept(), 4, "every document stayed");
    let mut st = EditStore::open(&store).unwrap();
    // The page's link covers its further parts, as `store research-remember` and `store import` name them.
    st.forget_from(part, Some(page)).unwrap();
    st.forget_from(id, Some(page)).unwrap();
    // A second time there is nothing left to forget, which a caller must be able to tell from a real error.
    assert!(st
        .forget_from(id, Some(page))
        .unwrap_err()
        .starts_with("no document with id"));
    drop(st);
    assert_eq!(kept(), 2, "only the page's documents are gone");
    std::fs::remove_dir_all(&dir).unwrap();
}
