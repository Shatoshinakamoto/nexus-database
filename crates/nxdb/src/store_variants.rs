// =============================================================================
// File: crates/nxdb/src/store_variants.rs   (module `store::variants`)
// Purpose: Audit 2026-12-19 item 22 (word folding / stemming), built as an opt-in QUERY-TIME fallback, so no store
//          format changes: when a query has no exact match, each word is tried in its common English inflections
//          (plural / singular, -ing / -ed) that the store's router actually knows, and documents holding one of
//          those phrasings exactly are returned. Measured (docs/research/nxdb-word-variants.md): with one inflected
//          word, the source document was found for 50 -> 185 of 200 queries (seed 61) and 46 -> 179 (seed 62).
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
/// Forms tried per word (the word itself excluded).
const MAX_FORMS: usize = 6;

/// Common English inflections of `w` (lower-case ASCII letters, 3+ letters), most likely first. Not a full
/// stemmer: plural / singular, -ing and -ed, with the usual `y`/`ies` and silent-`e` spellings.
pub fn inflections(w: &str) -> Vec<String> {
    if w.len() < 3 || !w.bytes().all(|b| b.is_ascii_lowercase()) {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    let mut add = |s: String| {
        if s.len() >= 2 && s != w && !out.contains(&s) {
            out.push(s);
        }
    };
    if let Some(stem) = w.strip_suffix("ies") {
        add(format!("{stem}y"));
    } else if let Some(stem) = w.strip_suffix("es") {
        add(stem.to_string());
        add(format!("{stem}e"));
    } else if let Some(stem) = w.strip_suffix('s').filter(|_| !w.ends_with("ss")) {
        add(stem.to_string());
    }
    if let Some(stem) = w.strip_suffix("ing") {
        add(stem.to_string());
        add(format!("{stem}e"));
        add(format!("{stem}s"));
    } else if let Some(stem) = w.strip_suffix("ed") {
        add(stem.to_string());
        add(format!("{stem}e"));
        add(format!("{stem}s"));
    } else if let Some(stem) = w.strip_suffix("ers").filter(|s| s.len() >= 4) {
        add(stem.to_string());
        add(format!("{stem}e"));
        add(format!("{stem}s"));
    } else if let Some(stem) = w.strip_suffix("er").filter(|s| s.len() >= 4) {
        // Require stem length >= 4 so short words like "user", "her", "other", "over" are not over-stripped.
        add(stem.to_string());
        add(format!("{stem}e"));
        add(format!("{stem}s"));
        add(format!("{stem}ed"));
        add(format!("{stem}ing"));
    }
    if !w.ends_with('s') || w.ends_with("ss") {
        if let Some(stem) = w.strip_suffix('y') {
            add(format!("{stem}ies"));
        } else if w.ends_with("ss") || w.ends_with("sh") || w.ends_with("ch") || w.ends_with('x') {
            add(format!("{w}es"));
        } else {
            add(format!("{w}s"));
        }
        if !w.ends_with("er") {
            if w.ends_with('e') {
                if w.len() >= 4 {
                    add(format!("{w}r"));
                }
                if let Some(stem) = w.strip_suffix('e') {
                    add(format!("{stem}ing"));
                    add(format!("{w}d"));
                }
            } else {
                if w.len() >= 4 {
                    add(format!("{w}er"));
                }
                if !w.ends_with("ing") && !w.ends_with("ed") {
                    add(format!("{w}ing"));
                    add(format!("{w}ed"));
                }
            }
        }
    }
    out.truncate(MAX_FORMS);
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
        for (i, fi) in forms.iter().enumerate() {
            for f in fi {
                let mut v = words.clone();
                v[i] = f.clone();
                cands.push(v);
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
        assert!(has("cities", "city") && has("city", "cities"));
        assert!(has("boxes", "box") && has("box", "boxes"));
        assert!(has("joining", "join") && has("join", "joining") && has("joined", "join"));
        assert!(has("making", "make") && has("make", "making") && has("make", "makes"));
        assert!(has("importer", "import") && has("importers", "import") && has("import", "importer"));
        assert!(has("resolver", "resolve") && has("resolve", "resolver"));
        assert!(!has("user", "us") && !has("her", "h") && !has("other", "oth"));
        assert!(has("glass", "glasses") && !has("glass", "glas"));
        // Non-ASCII, short, mixed case and digits are left alone; never more than MAX_FORMS.
        assert!(inflections("über").is_empty() && inflections("ab").is_empty() && inflections("X1").is_empty());
        assert!(
            ["running", "cities", "joined", "make", "importer", "import", "resolver"]
                .iter()
                .all(|w| inflections(w).len() <= super::MAX_FORMS)
        );
    }
}
