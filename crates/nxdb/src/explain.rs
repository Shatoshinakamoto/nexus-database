// =============================================================================
// File: crates/nxdb/src/explain.rs
// Purpose: NXDB-40a, "explain a routing decision" (the catdb LRN-11 `explain` equivalent, plan section 2.11):
//          why a question got the context it got. It runs the normal composer (so the outcome is exactly what a chat
//          or `nxdb compose` gets) and puts the router's own facts beside it:
//            * the question's words, and the ones no topic holds (they cannot steer anything);
//            * the whole question's word-pair sketch pass (how many partitions may hold every pair, and whether the
//              composer took the sketch path);
//            * the rare runs of words the composer tries when no document holds the whole question (NXDB-38c), in
//              the order it tries them, with their share of the question and how many partitions may hold them;
//            * the top topics with their posterior, and for the first two the score gap split into the topics' sizes
//              and each word's push (router::Index::topic_gap);
//            * the passages that went into the context: number, source, citation, score, exact or not, tokens.
//          It explains; it changes nothing (no store file is opened for writing).
// Inputs:  an opened store (its files are checked by the store reader) and the question (untrusted text, at most
//          64 KiB, the composer's caps).
// Outputs: a JSON-serialisable `Explained`. No passage text: sources and numbers only, so the answer is safe to log
//          next to a chat (CWE-532); the question's own words are the only text echoed.
// Security controls: read-only (NIST AC-6); every list is capped (words 32, runs 16, topics 5, passages as composed,
//          at most 256; CWE-400); the composer's question checks apply (64 KiB, no NUL; CWE-20).
// Dependencies: compose.rs, router.rs; serde (pinned).
// =============================================================================

use crate::compose::{self, ComposeCfg};
use crate::router::{self, TopicGap};
use crate::store::Store;
use serde::Serialize;

/// Most question words listed (unknown words are listed from these).
const MAX_WORDS: usize = 32;
/// Most topics listed.
const MAX_TOPICS: usize = 5;
/// Most runs listed (the composer tries at most 16).
const MAX_RUNS: usize = 16;

/// The whole question's word-pair sketch pass.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SketchFacts {
    /// Word pairs in the question (consecutive words).
    pub pairs: usize,
    /// The composer took the sketch path: 1..=`max_sketch` partitions may hold every pair.
    pub used: bool,
    /// Partitions selected on that path (0 when not used).
    pub partitions: usize,
}

/// One run of the question's words the composer may look for as written (NXDB-38c), in its try order.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RunFacts {
    /// The run's words, as tokenised (lower case).
    pub words: String,
    /// How much of what the question is about the run names (0..1; runs under 0.7 are not tried).
    pub share: f64,
    /// Partitions that may hold the run as written.
    pub partitions: usize,
}

/// One topic the flat model ranks high.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TopicFacts {
    pub topic: String,
    /// Posterior probability (naive Bayes over every topic).
    pub p: f64,
}

/// Why the first topic beat the second.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GapFacts {
    pub chosen: String,
    pub runner_up: String,
    #[serde(flatten)]
    pub gap: TopicGap,
}

/// One passage of the composed context (no text).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PassageFacts {
    /// The `[n]` number a chat sees.
    pub n: usize,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cite: Option<String>,
    pub score: f64,
    /// The document holds the question (or the run found) as written.
    pub exact: bool,
    pub tokens: usize,
}

/// A routing decision with its reasons.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Explained {
    /// The composer's path: `sketch`, `sketch+topics`, `span`, `span+topics` or `topics`.
    pub path: String,
    /// Words in the run that was found as written (0: the whole question, or none).
    pub span_words: usize,
    /// The question's words (at most 32 listed) and those no topic holds.
    pub words: Vec<String>,
    pub unknown_words: Vec<String>,
    pub sketch: SketchFacts,
    /// Runs of the whole question in the composer's try order (empty when the sketch path found the phrase, or
    /// the question has no rare run). A chat message's sentences are searched too (NXDB-39); `path` and
    /// `span_words` say what was found.
    pub runs: Vec<RunFacts>,
    pub topics: Vec<TopicFacts>,
    /// Gap between the first two topics (None with fewer than two topics).
    pub topic_gap: Option<GapFacts>,
    pub passages: Vec<PassageFacts>,
    pub tokens: usize,
    pub partitions_read: usize,
    pub partitions_unreadable: usize,
    pub compose_ms: f64,
}

/// Explains what `compose(store, q, cfg)` gives for `q`, and why.
///
/// # Errors
/// The composer's errors (question over 64 KiB or with NUL, invalid `cfg`, unreadable store files).
///
/// # Security
/// Read-only; capped lists; no passage text in the answer (see the file header).
pub fn explain(store: &Store, q: &str, cfg: &ComposeCfg) -> Result<Explained, String> {
    // The outcome comes from the composer itself, so the explanation can never disagree with what a chat gets.
    let c = compose::compose(store, q, cfg)?;
    let ix = &store.index;
    let all = router::tokens(q);
    let words: Vec<String> = all.iter().take(MAX_WORDS).cloned().collect();
    let post = ix.leaf_posterior(q);
    let mut unknown: Vec<String> = Vec::new();
    for w in &words {
        // A word no topic holds has no effect on any topic score (the model skips it).
        if !ix.knows(w) && !unknown.contains(w) {
            unknown.push(w.clone());
        }
    }
    let used = c.path == "sketch" || c.path == "sketch+topics";
    let sketch = SketchFacts {
        pairs: all.len().saturating_sub(1),
        used,
        partitions: if used {
            router::select_hybrid(ix, q, cfg.max_sketch, cfg.k).0.len()
        } else {
            0
        },
    };
    let runs: Vec<RunFacts> = if c.path == "sketch" || cfg.span_reads == 0 {
        Vec::new()
    } else {
        ix.spans(q, cfg.max_sketch, MAX_RUNS, compose::MIN_SPAN_SHARE)
            .into_iter()
            .take(MAX_RUNS)
            .map(|sp| RunFacts {
                words: all.get(sp.start..sp.end).map(|r| r.join(" ")).unwrap_or_default(),
                share: sp.share,
                partitions: sp.parts.len(),
            })
            .collect()
    };
    let mut order: Vec<(usize, f64)> = post.iter().copied().enumerate().collect();
    order.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    order.truncate(MAX_TOPICS);
    let topics: Vec<TopicFacts> = order
        .iter()
        .map(|&(l, p)| TopicFacts {
            topic: ix.leaves[l].clone(),
            p,
        })
        .collect();
    let topic_gap = match order.as_slice() {
        [(a, _), (b, _), ..] => ix.topic_gap(q, *a, *b).map(|gap| GapFacts {
            chosen: ix.leaves[*a].clone(),
            runner_up: ix.leaves[*b].clone(),
            gap,
        }),
        _ => None,
    };
    let passages = c
        .chunks
        .iter()
        .enumerate()
        .map(|(i, ch)| PassageFacts {
            n: i + 1,
            source: ch.source.clone(),
            cite: ch.cite.clone(),
            score: ch.score,
            exact: ch.exact,
            tokens: ch.tokens,
        })
        .collect();
    Ok(Explained {
        path: c.path,
        span_words: c.span_words,
        words,
        unknown_words: unknown,
        sketch,
        runs,
        topics,
        topic_gap,
        passages,
        tokens: c.tokens,
        partitions_read: c.partitions_read,
        partitions_unreadable: c.partitions_unreadable,
        compose_ms: c.compose_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::build;
    use std::path::PathBuf;

    /// A small store: 7 documents in 5 topics.
    fn store(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-explain-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let docs = [
            ("A", "X", "x1", "red apple fruit sweet orchard"),
            ("A", "X", "x1", "green apple fruit sour orchard"),
            ("A", "X", "x2", "banana yellow fruit tropical"),
            ("A", "Y", "y1", "carrot root vegetable orange"),
            ("B", "Z", "z1", "river flows into the sea delta"),
            ("B", "Z", "z1", "mountain river valley stream water"),
            ("B", "Z", "z2", "desert sand dune dry heat"),
        ];
        let mut s = String::new();
        for (i, (a, b, c, t)) in docs.iter().enumerate() {
            let shard = format!("{a}/{b}/{c}/s000");
            s.push_str(
                &serde_json::json!({"id": 100 + i, "l1": a, "l2": b, "l3": c, "shard": shard, "text": t}).to_string(),
            );
            s.push('\n');
        }
        std::fs::write(d.join("corpus.jsonl"), s).unwrap();
        build(&d.join("corpus.jsonl"), &d.join("store"), 4).unwrap();
        d.join("store")
    }

    #[test]
    fn the_explanation_matches_the_composed_context_and_holds_no_text() {
        let dir = store("match");
        let st = Store::open(&dir, 64).unwrap();
        let cfg = ComposeCfg::default();
        for q in [
            "mountain river valley",
            "Which fruit grows in an orchard, zorblax?",
            "sand heat",
            "zzz qqq",
        ] {
            let e = explain(&st, q, &cfg).unwrap();
            let c = compose::compose(&st, q, &cfg).unwrap();
            // Same outcome as the composer: path, run, passages in order.
            assert_eq!((e.path.as_str(), e.span_words), (c.path.as_str(), c.span_words), "{q}");
            let srcs: Vec<&str> = e.passages.iter().map(|p| p.source.as_str()).collect();
            let want: Vec<&str> = c.chunks.iter().map(|ch| ch.source.as_str()).collect();
            assert_eq!(srcs, want, "{q}");
            assert!(e.passages.iter().enumerate().all(|(i, p)| p.n == i + 1));
            // The first two topics are the ones the gap explains, and the gap favours the first.
            if let Some(g) = &e.topic_gap {
                assert_eq!(
                    (g.chosen.as_str(), g.runner_up.as_str()),
                    (e.topics[0].topic.as_str(), e.topics[1].topic.as_str())
                );
                assert!(g.gap.gap >= 0.0, "{q}: {}", g.gap.gap);
            }
            assert!(e.topics.len() <= MAX_TOPICS && e.words.len() <= MAX_WORDS && e.runs.len() <= MAX_RUNS);
            // No document text in the answer (only the question's own words).
            let json = serde_json::to_string(&e).unwrap();
            for doc_word in ["sweet", "tropical", "flows", "dune"] {
                assert!(!json.contains(doc_word) || q.contains(doc_word), "{q}: {doc_word}");
            }
        }
        let e = explain(&st, "Which fruit grows in an orchard, zorblax?", &cfg).unwrap();
        assert_eq!(e.unknown_words, vec!["which", "grows", "in", "an", "zorblax"]);
        assert_eq!(e.topics[0].topic, "A/X/x1");
        assert!(e
            .topic_gap
            .as_ref()
            .unwrap()
            .gap
            .top_words
            .iter()
            .any(|w| w.word == "orchard" && w.push > 0.0));
        let e = explain(&st, "mountain river valley", &cfg).unwrap();
        assert!(
            e.sketch.used && e.sketch.partitions >= 1 && e.sketch.pairs == 2,
            "{e:?}"
        );
        // The composer's question checks apply.
        assert!(explain(&st, "a\0b", &cfg).is_err());
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }
}
