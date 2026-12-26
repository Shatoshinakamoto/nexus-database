// =============================================================================
// File: crates/nxdb/src/store_variants.rs   (module `store::variants`)
// Purpose: Audit 2026-12-19 item 22 (word folding / stemming), built as an opt-in QUERY-TIME fallback, so no store
//          format changes: when a query has no exact match, each word is tried in its common English inflections
//          (plural / singular, -ing, -ed, -er) that the store's router actually knows, and documents holding one of
//          those phrasings exactly are returned. Measured in docs/research/nxdb-word-variants.md. The notebook ranks
//          its passages with the same forms (NXDB-97).
// Inputs:  the query text (untrusted, already capped by the caller at 64 KiB); the open store's router.
// Outputs: a `QueryReport`, path `variant` when a variant answered (its text in `variant`), else the plain report.
// Security controls:
//   - CWE-400 / CWE-770: at most `MAX_QUERY_WORDS` words are folded, at most `MAX_FORMS` forms per word, and at
//     most the caller's `max_variants` (capped at `MAX_VARIANTS`) extra queries run; each is a normal bounded query.
//   - Fail closed (NIST SI-7): a variant query with a router error or unreadable partitions is never used; the plain
//     report (with its own error fields) is returned instead.
//   - No new dependencies; ASCII rules only (other scripts are left as they are).
// =============================================================================

use super::{QueryReport, Store};
use crate::router::tokens;

/// Largest number of extra queries one call may run.
pub const MAX_VARIANTS: usize = 32;
/// Words of a query that get variants (longer queries are left alone: exact phrasing matters more there).
const MAX_QUERY_WORDS: usize = 8;
/// Most forms given per word (the word itself excluded). Forms that are no words (`loade`) cost one lookup each:
/// callers use only the forms that the store (`query_with_variants`) or the passages (`notebook`) really hold.
const MAX_FORMS: usize = 24;

/// True for a, e, i, o and u.
fn vowel(b: u8) -> bool {
    b"aeiou".contains(&b)
}

/// The words `w` may be the plural (or the -s form) of, most likely first; empty when it has no such ending.
fn singulars(w: &str) -> Vec<String> {
    if let Some(stem) = w.strip_suffix("ies") {
        return vec![format!("{stem}y"), format!("{stem}ie")];
    }
    match w.strip_suffix('s') {
        Some(stem) if !stem.ends_with('s') => match stem.strip_suffix('e') {
            // `modules` / `module`, `boxes` / `box`.
            Some(short) => vec![stem.to_string(), short.to_string()],
            None => vec![stem.to_string()],
        },
        _ => Vec::new(),
    }
}

/// The words that `w` may be the -ing, -ed or -er form of, most likely first; empty when it has no such ending.
///
/// The stem of -ing and -ed must hold a vowel (`string` and `thing` are no forms of `str` and `th`), and -er comes off
/// only when 4 letters stay, or 3 before a doubled letter (`runner`), so `user`, `other` and `over` stay whole.
fn verb_stems(w: &str) -> Vec<String> {
    let (stem, least) = if let Some(s) = w.strip_suffix("ing").or_else(|| w.strip_suffix("ed")) {
        (s, 2)
    } else if let Some(s) = w.strip_suffix("er") {
        (s, 4)
    } else {
        return Vec::new();
    };
    if !stem.bytes().any(|b| vowel(b) || b == b'y') {
        return Vec::new();
    }
    let mut out = Vec::new();
    // `copied` / `copy`, `copier` / `copy`.
    if let Some(s) = stem.strip_suffix('i') {
        out.push(format!("{s}y"));
    }
    if stem.len() >= least {
        out.push(stem.to_string());
    }
    if stem.len() + 1 >= least {
        out.push(format!("{stem}e"));
    }
    // `mapping` / `map`: the doubled last letter goes.
    if let [.., x, y] = stem.as_bytes() {
        if x == y && !vowel(*y) && stem.len() >= 4 {
            out.push(stem[..stem.len() - 1].to_string());
        }
    }
    out
}

/// The -s, -ing, -ed, -er and -ers forms of the base word `b`, in this order.
fn derived(b: &str) -> [Vec<String>; 5] {
    let bytes = b.as_bytes();
    let (last, before) = (
        bytes[bytes.len() - 1],
        bytes.get(bytes.len().wrapping_sub(2)).copied().unwrap_or(b'a'),
    );
    // `copy` / `copies`, but `key` / `keys`.
    if last == b'y' && !vowel(before) {
        let s = &b[..b.len() - 1];
        return [
            vec![format!("{s}ies")],
            vec![format!("{b}ing")],
            vec![format!("{s}ied")],
            vec![format!("{s}ier")],
            vec![format!("{s}iers")],
        ];
    }
    let hiss = ["ss", "sh", "ch", "x", "z"].iter().any(|e| b.ends_with(e));
    let plural = vec![if hiss { format!("{b}es") } else { format!("{b}s") }];
    if last == b'e' {
        let s = &b[..b.len() - 1];
        let er = b.len() >= 4;
        return [
            plural,
            vec![format!("{s}ing")],
            vec![format!("{b}d")],
            if er { vec![format!("{b}r")] } else { Vec::new() },
            if er { vec![format!("{b}rs")] } else { Vec::new() },
        ];
    }
    // `map` / `mapping`: one vowel between two consonants doubles the last letter (some longer words do, some do not).
    let doubles =
        bytes.len() >= 3 && !vowel(last) && !b"wxy".contains(&last) && vowel(before) && !vowel(bytes[bytes.len() - 3]);
    let with = |end: &str, plain: bool| {
        let mut v = Vec::new();
        if doubles {
            v.push(format!("{b}{}{end}", last as char));
        }
        if plain {
            v.push(format!("{b}{end}"));
        }
        v
    };
    let er = b.len() >= 4;
    [
        plural,
        with("ing", true),
        with("ed", true),
        with("er", er),
        with("ers", er),
    ]
}

/// The other forms of the English word `w` (lower-case ASCII letters, 3+ letters), most likely first: singular and
/// plural, -ing, -ed, -er and -ers of the same stem, with the usual spellings (`y` / `ies`, silent `e`, doubled last
/// letter). Not a full stemmer: no irregular forms and no other endings (`configure` / `configuration`).
///
/// The rule works both ways (`loader` gives `loading`, and `loading` gives `loader`), so it does not matter which of
/// the two the question has and which the text has. Some of the forms are no words: see `MAX_FORMS`.
pub fn inflections(w: &str) -> Vec<String> {
    if w.len() < 3 || !w.bytes().all(|b| b.is_ascii_lowercase()) {
        return Vec::new();
    }
    // The words `w` can come from, closest first; `whole` marks those that can take -ing, -ed and -er themselves.
    let mut bases: Vec<(String, bool)> = Vec::new();
    for s in std::iter::once(w.to_string())
        .chain(singulars(w))
        .filter(|s| s.len() >= 2)
    {
        let stems = verb_stems(&s);
        bases.push((s, stems.is_empty()));
        bases.extend(stems.into_iter().filter(|x| x.len() >= 2).map(|x| (x, true)));
    }
    let mut out: Vec<String> = Vec::new();
    let mut add = |s: &String| {
        if out.len() < MAX_FORMS && s.len() >= 2 && s != w && !out.contains(s) {
            out.push(s.clone());
        }
    };
    let forms: Vec<[Vec<String>; 5]> = bases.iter().map(|(b, _)| derived(b)).collect();
    // Singular or plural first: the mismatch people type most. Then the words it can come from.
    let singular = singulars(w);
    if singular.is_empty() {
        forms[0][0].iter().for_each(&mut add);
    }
    singular.iter().chain(bases.iter().map(|(b, _)| b)).for_each(&mut add);
    // One kind of form after the other, over all of these words: `loads` is a likelier mismatch than `loaders`.
    for kind in 0..5 {
        for ((b, whole), f) in bases.iter().zip(&forms) {
            // A plural has no plural of its own, and `loading` has no `loadinging`.
            let again = kind == 0 && b.ends_with('s') && !b.ends_with("ss");
            if !again && (*whole || kind == 0) {
                f[kind].iter().for_each(&mut add);
            }
        }
    }
    out
}

impl Store {
    /// [`Store::query`], then, when it found no exact match, up to `max_variants` re-phrasings with one or two words
    /// swapped for an inflection the store knows (one swap first). The first variants with exact matches answer:
    /// path `variant`, the phrasing used in `variant`, matches from those variants (deduplicated, at most `limit`).
    /// Otherwise the plain report is returned unchanged.
    ///
    /// All of it is one question, so the tiers count one use (NXDB-56): of the partitions that the first query and the
    /// answering variants selected. Variants that found nothing are guesses and make no partition look used.
    pub fn query_with_variants(
        &self,
        q: &str,
        max_sketch: usize,
        k: usize,
        limit: usize,
        read_topics: bool,
        max_variants: usize,
    ) -> QueryReport {
        let (rep, used) = self.query_variants_uncounted(q, max_sketch, k, limit, read_topics, max_variants);
        self.note_use(used);
        rep
    }

    /// [`Store::query_with_variants`] with the partitions of the one use to note.
    fn query_variants_uncounted(
        &self,
        q: &str,
        max_sketch: usize,
        k: usize,
        limit: usize,
        read_topics: bool,
        max_variants: usize,
    ) -> (QueryReport, std::collections::BTreeSet<usize>) {
        let (plain, used) = self.query_uncounted(q, max_sketch, k, limit, read_topics);
        let mut used: std::collections::BTreeSet<usize> = used.into_iter().collect();
        let has_exact = plain.path == "sketch" && !plain.matches.is_empty();
        if has_exact || plain.router_error.is_some() || max_variants == 0 {
            return (plain, used);
        }
        let words = tokens(q);
        if words.is_empty() || words.len() > MAX_QUERY_WORDS {
            return (plain, used);
        }
        // Known forms per word (the router knows a word when some topic holds it).
        let forms: Vec<Vec<String>> = words
            .iter()
            .map(|w| inflections(w).into_iter().filter(|f| self.index.knows(f)).collect())
            .collect();
        let mut cands: Vec<Vec<String>> = Vec::new();
        // The likeliest form of every word first, then the second form of every word: a small `max_variants` then
        // reaches the last word of the question too.
        for rank in 0..forms.iter().map(Vec::len).max().unwrap_or(0) {
            for (i, fi) in forms.iter().enumerate() {
                if let Some(f) = fi.get(rank) {
                    let mut v = words.clone();
                    v[i] = f.clone();
                    cands.push(v);
                }
            }
        }
        for (i, fi) in forms.iter().enumerate() {
            for (j, fj) in forms.iter().enumerate().skip(i + 1) {
                for a in fi {
                    for b in fj {
                        let mut v = words.clone();
                        v[i] = a.clone();
                        v[j] = b.clone();
                        cands.push(v);
                    }
                }
            }
        }
        cands.truncate(max_variants.min(MAX_VARIANTS));
        let mut best: Option<QueryReport> = None;
        let mut seen = std::collections::BTreeSet::new();
        for v in cands {
            let text = v.join(" ");
            let (r, read) = self.query_uncounted(&text, max_sketch, k, limit, read_topics);
            // SECURITY: only clean exact answers from a variant are used (fail closed).
            if r.path != "sketch"
                || r.matches.is_empty()
                || r.router_error.is_some()
                || !r.partitions_unreadable.is_empty()
            {
                continue;
            }
            used.extend(read);
            match &mut best {
                None => {
                    seen.extend(r.matches.iter().map(|m| m.id));
                    let mut r = r;
                    r.path = "variant".into();
                    r.variant = Some(text);
                    best = Some(r);
                }
                Some(b) => {
                    for m in r.matches {
                        if b.matches.len() < limit && seen.insert(m.id) {
                            b.matches.push(m);
                        }
                    }
                }
            }
            if best.as_ref().is_some_and(|b| b.matches.len() >= limit) {
                break;
            }
        }
        (best.unwrap_or(plain), used)
    }
}

#[cfg(test)]
mod tests {
    use super::inflections;

    #[test]
    fn inflections_cover_the_common_forms() {
        let has = |w: &str, f: &str| inflections(w).iter().any(|x| x == f);
        assert!(has("rivers", "river") && has("river", "rivers"));
        assert!(has("cities", "city") && has("city", "cities") && has("key", "keys") && !has("key", "kies"));
        assert!(has("boxes", "box") && has("box", "boxes") && has("glass", "glasses") && !has("glass", "glas"));
        // Endings that only look like one are left alone.
        assert!(!has("user", "us") && !has("user", "use") && !has("her", "h") && !has("other", "oth"));
        assert!(!has("string", "str") && !has("thing", "the") && !has("over", "ov") && !has("over", "ove"));
        // The likeliest forms come first: callers may try only some of them.
        assert_eq!(inflections("river")[0], "rivers");
        assert_eq!(inflections("rivers")[0], "river");
        assert_eq!(inflections("loading")[..2], ["loadings", "load"]);
        // Non-ASCII, short, mixed case and digits are left alone.
        assert!(inflections("über").is_empty() && inflections("ab").is_empty() && inflections("X1").is_empty());
    }

    /// NXDB-97: whichever form the question has and whichever the text has, the one leads to the other.
    #[test]
    fn nxdb97_every_form_leads_to_every_other_form() {
        let families: [&[&str]; 8] = [
            &["load", "loads", "loading", "loaded", "loader", "loaders"],
            &["import", "imports", "importing", "imported", "importer", "importers"],
            &["resolve", "resolves", "resolving", "resolved", "resolver", "resolvers"],
            &["map", "maps", "mapping", "mapped", "mapper", "mappers"],
            &[
                "commit",
                "commits",
                "committing",
                "committed",
                "committer",
                "committers",
            ],
            &["copy", "copies", "copying", "copied", "copier", "copiers"],
            &["watch", "watches", "watching", "watched", "watcher", "watchers"],
            &["use", "uses", "using", "used"],
        ];
        for family in families {
            for (a, b) in family
                .iter()
                .flat_map(|a| family.iter().map(move |b| (*a, *b)))
                .filter(|(a, b)| a != b)
            {
                assert!(
                    inflections(a).iter().any(|x| x == b),
                    "{a} does not give {b}: {:?}",
                    inflections(a)
                );
            }
        }
        // SECURITY: bounded for any word, also one made of endings only (CWE-400), and never the word itself.
        for w in [
            "ingedererses",
            "sssssss",
            "eeeeeee",
            "yyyyy",
            "ings",
            "eds",
            "ers",
            "ies",
            "xes",
            "caches",
        ] {
            let forms = inflections(w);
            assert!(
                forms.len() <= super::MAX_FORMS && forms.iter().all(|f| f != w && f.len() >= 2),
                "{w}: {forms:?}"
            );
        }
        assert!(inflections(&"ab".repeat(30_000)).len() <= super::MAX_FORMS);
    }
}
