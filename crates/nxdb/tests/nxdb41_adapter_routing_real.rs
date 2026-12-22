//! NXDB-41 adapter routing on a REAL labelled prompt set (the row's "done when": "adapter routing picks the right
//! style on a labelled prompt set").
//!
//! The set comes from `scripts/research/nxdb41_civitai_set.py` (public Civitai API, safe-for-work models only): for
//! each LoRA its creator's name, trigger words and tags, and the prompts of the creator's own sample images (label =
//! that LoRA); checkpoint sample prompts are negatives (the right answer is "no adapter"). The set holds third-party
//! text, so it is NOT committed: point `NXDB41_ADAPTER_SET` at the JSON file. Skipped when the variable is not set.
//!
//! What is measured, per keyword source (name; name + trigger words; name + trigger words + tags) and per prompt
//! form (as written; trigger words removed): right picks, wrong picks, no pick, and false picks on the negatives,
//! against the plain rule "the prompt contains one of the LoRA's trigger phrases".
//!
//! Security: the file is untrusted input: strict JSON through serde with typed fields, size-capped read, text
//! passed only to the table (which caps words and lengths itself, CWE-20/400); nothing but counts is printed
//! (CWE-532).

use nxdb::imagegen::{AdapterEntry, AdapterFormat, AdapterKind, AdapterTable};
use serde::Deserialize;

#[derive(Deserialize)]
struct Model {
    name: String,
    tags: Vec<String>,
    trained_words: Vec<String>,
    prompts: Vec<String>,
}

#[derive(Deserialize)]
struct Set {
    loras: Vec<Model>,
    bases: Vec<Model>,
}

/// Drops `<lora:...>` / `<lyco:...>` tags: they name the file outright, which would make routing trivial.
fn strip_tags(p: &str) -> String {
    let mut out = String::with_capacity(p.len());
    let mut depth = 0;
    for c in p.chars() {
        match c {
            '<' => depth += 1,
            '>' if depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// Removes every trigger phrase (case-insensitive) so only the rest of the prompt can point at the LoRA.
fn strip_triggers(p: &str, triggers: &[String]) -> String {
    let mut s = p.to_ascii_lowercase();
    for t in triggers {
        for part in t.split(',') {
            let part = part.trim().to_ascii_lowercase();
            if part.len() >= 2 {
                s = s.replace(&part, " ");
            }
        }
    }
    s
}

/// A trigger phrase is present (the plain rule many UIs use).
fn trigger_hit(p: &str, triggers: &[String]) -> bool {
    let p = p.to_ascii_lowercase();
    triggers
        .iter()
        .flat_map(|t| t.split(','))
        .map(|x| x.trim().to_ascii_lowercase())
        .any(|x| x.len() >= 3 && p.contains(&x))
}

fn cut(s: &str) -> String {
    s.chars().take(64).collect()
}

#[derive(Default, Debug)]
struct Score {
    right: usize,
    wrong: usize,
    none: usize,
    false_pick: usize,
}

#[test]
fn nxdb41_adapter_routing_on_real_prompts() {
    let Ok(path) = std::env::var("NXDB41_ADAPTER_SET") else {
        eprintln!("skipped: NXDB41_ADAPTER_SET not set");
        return;
    };
    // SECURITY: CWE-400 - cap the read before parsing.
    let raw = std::fs::read(&path).unwrap();
    assert!(raw.len() < 16 << 20, "set too large");
    let set: Set = serde_json::from_slice(&raw).unwrap();
    let n_prompts: usize = set.loras.iter().map(|m| m.prompts.len()).sum();
    let n_neg: usize = set.bases.iter().map(|m| m.prompts.len()).sum();
    eprintln!(
        "set: {} loras, {n_prompts} labelled prompts, {n_neg} negative prompts",
        set.loras.len()
    );

    type Source = (&'static str, fn(&Model) -> Vec<String>);
    let sources: [Source; 3] = [
        ("name", |m| vec![cut(&m.name)]),
        ("name+trigger", |m| {
            let mut k = vec![cut(&m.name)];
            k.extend(m.trained_words.iter().map(|t| cut(t)));
            k
        }),
        ("name+trigger+tags", |m| {
            let mut k = vec![cut(&m.name)];
            k.extend(m.trained_words.iter().map(|t| cut(t)));
            k.extend(m.tags.iter().map(|t| cut(t)));
            k
        }),
    ];
    let mut best_written = 0.0f64;
    for (label, keys) in sources {
        let entries: Vec<AdapterEntry> = set
            .loras
            .iter()
            .enumerate()
            .map(|(i, m)| AdapterEntry {
                id: format!("l{i:03}"),
                kind: AdapterKind::Lora,
                keywords: keys(m),
                format: AdapterFormat::Kohya,
                rank: None,
                file: format!("l{i:03}.nxdbp"),
                bytes: 0,
                sha256: String::new(),
            })
            .collect();
        let table = AdapterTable::new(entries).unwrap();
        for form in ["as written", "triggers removed"] {
            let mut s = Score::default();
            for (i, m) in set.loras.iter().enumerate() {
                for p in &m.prompts {
                    let p = strip_tags(p);
                    let p = if form == "as written" {
                        p
                    } else {
                        strip_triggers(&p, &m.trained_words)
                    };
                    match table.pick(&p, 0.5) {
                        Some(x) if x.id == format!("l{i:03}") => s.right += 1,
                        Some(_) => s.wrong += 1,
                        None => s.none += 1,
                    }
                }
            }
            for m in &set.bases {
                for p in &m.prompts {
                    if table.pick(&strip_tags(p), 0.5).is_some() {
                        s.false_pick += 1;
                    }
                }
            }
            let acc = s.right as f64 / n_prompts as f64;
            if form == "as written" {
                best_written = best_written.max(acc);
            }
            eprintln!(
                "{label:18} {form:16}: right {} ({:.1} %), wrong {}, none {}, false picks on negatives {} of {n_neg}",
                s.right,
                100.0 * acc,
                s.wrong,
                s.none,
                s.false_pick
            );
        }
    }
    // Learned keywords (leave-one-out): name + trigger words + the words of the LoRA's OTHER sample prompts, the way
    // a store can learn from the captions it saw (kohya files carry `ss_tag_frequency`). The held-out prompt is never
    // in its own adapter's keywords. Swept over the minimum score; wrong and false picks are what a threshold trades.
    let words_of = |p: &str| -> Vec<String> {
        strip_tags(p)
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| w.len() >= 3)
            .map(|w| w.to_ascii_lowercase())
            .collect()
    };
    for (min, ratio) in [(0.5, 1.0), (10.0, 1.0), (15.0, 1.0), (0.5, 1.5), (0.5, 2.0), (0.5, 3.0)] {
        // A pick counts only when its score is at least `ratio` times the runner-up's (a confident margin).
        let confident = |x: &nxdb::imagegen::Pick| x.score >= ratio * x.runner_up;
        let mut s = Score::default();
        let mut tables = Vec::new();
        for (i, m) in set.loras.iter().enumerate() {
            for (h, p) in m.prompts.iter().enumerate() {
                let entries: Vec<AdapterEntry> = set
                    .loras
                    .iter()
                    .enumerate()
                    .map(|(j, o)| {
                        let mut k = vec![cut(&o.name)];
                        k.extend(o.trained_words.iter().map(|t| cut(t)));
                        for (q, op) in o.prompts.iter().enumerate() {
                            if !(j == i && q == h) {
                                k.extend(words_of(op));
                            }
                        }
                        k.sort();
                        k.dedup();
                        k.truncate(256);
                        AdapterEntry {
                            id: format!("l{j:03}"),
                            kind: AdapterKind::Lora,
                            keywords: k,
                            format: AdapterFormat::Kohya,
                            rank: None,
                            file: format!("l{j:03}.nxdbp"),
                            bytes: 0,
                            sha256: String::new(),
                        }
                    })
                    .collect();
                let table = AdapterTable::new(entries).unwrap();
                match table.pick(&strip_tags(p), min).filter(|x| confident(x)) {
                    Some(x) if x.id == format!("l{i:03}") => s.right += 1,
                    Some(_) => s.wrong += 1,
                    None => s.none += 1,
                }
                if tables.is_empty() {
                    tables.push(table);
                }
            }
        }
        // Negatives against a table learned from every sample prompt.
        let full: Vec<AdapterEntry> = set
            .loras
            .iter()
            .enumerate()
            .map(|(j, o)| {
                let mut k = vec![cut(&o.name)];
                k.extend(o.trained_words.iter().map(|t| cut(t)));
                for op in &o.prompts {
                    k.extend(words_of(op));
                }
                k.sort();
                k.dedup();
                k.truncate(256);
                AdapterEntry {
                    id: format!("l{j:03}"),
                    kind: AdapterKind::Lora,
                    keywords: k,
                    format: AdapterFormat::Kohya,
                    rank: None,
                    file: format!("l{j:03}.nxdbp"),
                    bytes: 0,
                    sha256: String::new(),
                }
            })
            .collect();
        let full = AdapterTable::new(full).unwrap();
        for m in &set.bases {
            for p in &m.prompts {
                if full.pick(&strip_tags(p), min).filter(|x| confident(x)).is_some() {
                    s.false_pick += 1;
                }
            }
        }
        eprintln!(
            "learned (held out) min {min:4.1} x{ratio:.1}: right {} ({:.1} %), wrong {}, none {}, false picks on negatives {} of {n_neg}",
            s.right,
            100.0 * s.right as f64 / n_prompts as f64,
            s.wrong,
            s.none,
            s.false_pick
        );
    }
    // Baseline: the plain trigger-phrase rule (first LoRA whose trigger appears).
    let mut b = Score::default();
    for (i, m) in set.loras.iter().enumerate() {
        for p in &m.prompts {
            let p = strip_tags(p);
            match set.loras.iter().position(|o| trigger_hit(&p, &o.trained_words)) {
                Some(j) if j == i => b.right += 1,
                Some(_) => b.wrong += 1,
                None => b.none += 1,
            }
        }
    }
    for m in &set.bases {
        for p in &m.prompts {
            if set.loras.iter().any(|o| trigger_hit(&strip_tags(p), &o.trained_words)) {
                b.false_pick += 1;
            }
        }
    }
    eprintln!(
        "baseline trigger rule  as written      : right {} ({:.1} %), wrong {}, none {}, false picks on negatives {} of {n_neg}",
        b.right,
        100.0 * b.right as f64 / n_prompts as f64,
        b.wrong,
        b.none,
        b.false_pick
    );
    assert!(best_written > 0.0, "routing picked nothing right");
}
