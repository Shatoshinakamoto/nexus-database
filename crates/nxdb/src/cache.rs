// =============================================================================
// File: crates/nxdb/src/cache.rs
// Purpose: Shared partition cache for concurrent and swarm requests (plan row NXDB-18). Many agents asking a store
//          at once tend to want the same hot partitions. Without a cache, every query opens the partition file,
//          re-hashes every chunk and re-parses every document line. This cache keeps partitions that were already
//          verified and parsed, shared by all threads, under a byte cap with least-recently-used eviction. When
//          several threads want the same partition at the same moment, only one reads it and the others wait for
//          that read ("single flight").
//
// Inputs:  partition ids from the store; a loader closure that reads a partition through the chunk-verified
//          PartitionReader (so nothing unverified ever enters the cache).
// Outputs: shared read-only `Arc<ParsedPart>` values; counters (hits, misses, waits, evictions).
// Security controls:
//   - Only verified data is cached (the loader reads through PartitionReader: Merkle root + per-chunk SHA-256), and
//     cached values are immutable (Arc, no interior mutability), so one agent cannot change what another reads
//     (NIST SI-7).
//   - Hard byte cap with LRU eviction; an entry larger than the cap is used once and not kept (CWE-400, CWE-770).
//   - A panicking loader cannot leave other threads waiting forever: an in-flight guard clears its mark and wakes
//     the waiters on drop (CWE-833 deadlock).
//   - A poisoned lock is recovered (the state is plain counters and maps that stay valid), not unwrapped into a panic.
//   - Admission (TinyLFU style): once the cache is full, a partition is only parsed and kept when it has been asked
//     for more often than the entry it would push out; otherwise the caller streams it as if there were no cache.
//     This stops a scan larger than the cache from churning it (measured: a 64 MiB cache under topical scans was
//     slower than no cache before this rule). Per-key use counts are one byte each, halved periodically (aging).
// Dependencies: serde_json (pinned) for document lines; router::tokens for the same word rules as the router.
// =============================================================================

use crate::router::tokens;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

/// Characters of a document shown as its snippet.
pub const SNIPPET_CHARS: usize = 200;
/// Characters shown before the match in a snippet that does not begin with the document; more when the document ends
/// soon after the match.
const SNIPPET_LEAD: usize = 60;
/// Put before a snippet that does not begin with the document.
const SNIPPET_CUT: &str = "... ";

/// Byte range of the first place where `words` stand one after another in `text` (the word rule of `tokens`).
fn find_words(text: &str, words: &[String]) -> Option<(usize, usize)> {
    if words.is_empty() {
        return None;
    }
    let mut at: Vec<(usize, usize)> = Vec::new();
    let mut from = None;
    for (i, c) in text.char_indices().chain([(text.len(), ' ')]) {
        match (c.is_alphanumeric(), from) {
            (true, None) => from = Some(i),
            (false, Some(f)) => {
                at.push((f, i));
                from = None;
            }
            _ => {}
        }
    }
    // One lower-case copy per word, as `tokens` compares them.
    let low: Vec<String> = at.iter().map(|&(a, b)| text[a..b].to_lowercase()).collect();
    let i = low.windows(words.len()).position(|w| w == words)?;
    Some((at[i].0, at[i + words.len() - 1].1))
}

/// The part of `text` to show for a document in which `words` were found: its first `SNIPPET_CHARS` characters when the
/// match lies in them, else as many characters around the match, with `... ` in front, beginning with a whole word.
/// A text without the words gives its beginning.
pub fn snippet_for(text: &str, words: &[String]) -> String {
    let head = head_of(text);
    if head.len() == text.len() {
        return head.to_string();
    }
    match find_words(text, words) {
        Some((start, end)) if end > head.len() => {
            // Near the end of the document the room behind the match is given to the text before it.
            let after = text[start..].chars().take(SNIPPET_CHARS).count();
            let lead = text[..start]
                .char_indices()
                .rev()
                .take(SNIPPET_LEAD.max(SNIPPET_CHARS - after))
                .last()
                .map_or(start, |(i, _)| i);
            if lead == 0 {
                return head.to_string(); // a match longer than the snippet that starts with the document
            }
            // Begin with a whole word: skip what is left of the word the cut went through.
            let inside = text[..lead].chars().next_back().is_some_and(char::is_alphanumeric);
            let skip = match inside {
                true => text[lead..start]
                    .find(|c: char| !c.is_alphanumeric())
                    .unwrap_or(start - lead),
                false => 0,
            };
            let from = &text[lead + skip..];
            format!("{SNIPPET_CUT}{}", head_of(from.trim_start()))
        }
        _ => head.to_string(),
    }
}

/// The first `SNIPPET_CHARS` characters of `text`.
fn head_of(text: &str) -> &str {
    text.char_indices().nth(SNIPPET_CHARS).map_or(text, |(i, _)| &text[..i])
}

/// One document, ready for phrase matching.
#[derive(Debug, Clone, PartialEq)]
pub struct CachedDoc {
    pub id: u64,
    /// The document's words (router::tokens) joined by single spaces, with a space at each end, so a phrase match
    /// is a substring search for " w1 w2 ... ".
    norm: String,
    /// First `SNIPPET_CHARS` characters of the original text.
    pub snippet: String,
    /// Place of the document's line in the segment (byte offset and length without the line end). The whole text is
    /// not kept, so a match behind the snippet is shown from the file.
    pub line: (u64, u64),
}

impl CachedDoc {
    /// The snippet for `words`, when the kept beginning of the text is enough to say so; None when the match lies
    /// (or may lie) behind it, and the document's line has to be read for [`snippet_for`].
    pub fn snippet_of(&self, words: &[String]) -> Option<&str> {
        let whole = self.snippet.chars().count() < SNIPPET_CHARS;
        // A match that ends exactly where the kept text ends may be a word cut in two: the line decides.
        let inside = || find_words(&self.snippet, words).is_some_and(|(_, end)| end < self.snippet.len());
        (whole || inside()).then_some(&self.snippet[..])
    }
}

/// A verified, parsed partition (its `docs/jsonl` segment).
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedPart {
    pub docs: Vec<CachedDoc>,
    /// Size of the raw segment it was parsed from.
    pub raw_bytes: u64,
    /// Approximate heap bytes this value holds (what the cache cap counts).
    pub mem_bytes: usize,
}

#[derive(Deserialize)]
struct DocLine {
    id: u64,
    text: String,
}

/// The search string for a phrase: " w1 w2 ... " (None for an empty phrase, which matches nothing).
pub fn needle(words: &[String]) -> Option<String> {
    (!words.is_empty()).then(|| format!(" {} ", words.join(" ")))
}

impl ParsedPart {
    /// Parses verified `docs/jsonl` bytes; lines that are not `{id, text}` JSON are skipped (as before NXDB-18).
    pub fn parse(data: &[u8]) -> ParsedPart {
        let mut docs = Vec::new();
        let mut mem = 0usize;
        let mut next = 0u64;
        for line in data.split(|b| *b == b'\n') {
            let at = (next, line.len() as u64);
            next += at.1 + 1;
            // An empty line is not JSON either.
            let Ok(d) = serde_json::from_slice::<DocLine>(line) else {
                continue;
            };
            let mut norm = String::with_capacity(d.text.len() + 2);
            norm.push(' ');
            for t in tokens(&d.text) {
                norm.push_str(&t);
                norm.push(' ');
            }
            let snippet = head_of(&d.text).to_string();
            mem += norm.capacity() + snippet.capacity() + std::mem::size_of::<CachedDoc>();
            docs.push(CachedDoc {
                id: d.id,
                norm,
                snippet,
                line: at,
            });
        }
        ParsedPart {
            docs,
            raw_bytes: data.len() as u64,
            mem_bytes: mem + std::mem::size_of::<ParsedPart>(),
        }
    }

    /// Documents that contain `needle` (from `needle()`), in file order, until `out` holds `limit` items.
    pub fn find<'a>(&'a self, needle: &str, limit: usize, out: &mut Vec<&'a CachedDoc>) {
        for d in &self.docs {
            if out.len() >= limit {
                return;
            }
            if d.norm.contains(needle) {
                out.push(d);
            }
        }
    }
}

/// Cache counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct CacheStats {
    /// Requests served from the cache.
    pub hits: u64,
    /// Requests that read the partition (loads).
    pub misses: u64,
    /// Requests that waited for another thread's read of the same partition (then usually a hit).
    pub waits: u64,
    pub evictions: u64,
    /// Entries too large for the cap: used once, not kept.
    pub too_large: u64,
    /// Misses the admission rule sent around the cache (the caller streamed the partition itself).
    pub bypassed: u64,
    pub entries: usize,
    pub resident_bytes: usize,
    pub cap_bytes: usize,
}

struct State {
    map: HashMap<usize, (Arc<ParsedPart>, u64)>,
    /// Recent use count per key (saturating, halved every `aging_period` uses); keys past the end count as 0.
    freq: Vec<u8>,
    uses_since_aging: u64,
    /// Use tick -> key, oldest first.
    order: BTreeMap<u64, usize>,
    tick: u64,
    used: usize,
    inflight: HashSet<usize>,
    stats: CacheStats,
}

/// What `get_or_load` found.
#[derive(Debug)]
pub enum Lookup {
    /// Already parsed (possibly by another thread a moment ago).
    Hit(Arc<ParsedPart>),
    /// Read and parsed by this call (kept unless larger than the cap).
    Loaded(Arc<ParsedPart>),
    /// The cache is full and this partition is used less than the entry it would replace: read it without the
    /// cache (nothing was loaded).
    Bypass,
    /// The loader returned None (unreadable partition); nothing is cached.
    Unreadable,
}

/// Highest per-key use count (counts saturate here).
const FREQ_MAX: u8 = 15;

impl State {
    /// Counts one use of `key`; every `period` uses all counts are halved so popularity follows recent traffic.
    fn touch(&mut self, key: usize, period: u64) {
        if let Some(f) = self.freq.get_mut(key) {
            *f = (*f + 1).min(FREQ_MAX);
        }
        self.uses_since_aging += 1;
        if self.uses_since_aging >= period {
            self.uses_since_aging = 0;
            for f in &mut self.freq {
                *f /= 2;
            }
        }
    }

    fn freq_of(&self, key: usize) -> u8 {
        self.freq.get(key).copied().unwrap_or(0)
    }
}

/// A shared, byte-capped, least-recently-used cache of parsed partitions with single-flight loading and
/// frequency-based admission once full.
pub struct PartCache {
    cap: usize,
    /// Uses between halvings of all counts: 10 per key, so old popularity fades.
    aging_period: u64,
    state: Mutex<State>,
    ready: Condvar,
}

/// Clears an in-flight mark and wakes waiters when dropped (also when the loader panics).
struct Inflight<'a> {
    cache: &'a PartCache,
    key: usize,
}

impl Drop for Inflight<'_> {
    fn drop(&mut self) {
        self.cache.lock().inflight.remove(&self.key);
        self.cache.ready.notify_all();
    }
}

impl PartCache {
    /// A cache holding at most `cap_bytes` of parsed partitions with keys `0..keys` (the store's partition count;
    /// it sizes the one-byte use counters, capped at 2^24 keys = 16 MiB).
    pub fn new(cap_bytes: usize, keys: usize) -> PartCache {
        let keys = keys.min(1 << 24);
        PartCache {
            cap: cap_bytes,
            aging_period: 10 * keys.max(1) as u64,
            state: Mutex::new(State {
                map: HashMap::new(),
                freq: vec![0; keys],
                uses_since_aging: 0,
                order: BTreeMap::new(),
                tick: 0,
                used: 0,
                inflight: HashSet::new(),
                stats: CacheStats {
                    cap_bytes,
                    ..CacheStats::default()
                },
            }),
            ready: Condvar::new(),
        }
    }

    /// Locks the state, recovering from a poisoned lock (the maps and counters stay consistent between statements).
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Returns partition `key`, from the cache or by running `load` (outside the lock). While one thread loads a
    /// key, other threads asking for it wait and then take the loaded value. Once the cache is full, a key used no
    /// more often than the least recently used entry is not loaded at all (`Lookup::Bypass`), so the caller reads
    /// it the cheaper uncached way. `load` returning None gives `Lookup::Unreadable` and nothing is cached.
    pub fn get_or_load(&self, key: usize, load: impl FnOnce() -> Option<ParsedPart>) -> Lookup {
        let mut st = self.lock();
        st.touch(key, self.aging_period);
        let mut waited = false;
        loop {
            if let Some((v, t)) = st.map.get(&key).map(|(v, t)| (v.clone(), *t)) {
                // Hit: move to the most recently used end.
                st.tick += 1;
                let now = st.tick;
                st.order.remove(&t);
                st.order.insert(now, key);
                if let Some(e) = st.map.get_mut(&key) {
                    e.1 = now;
                }
                st.stats.hits += 1;
                return Lookup::Hit(v);
            }
            if st.inflight.contains(&key) {
                if !waited {
                    st.stats.waits += 1;
                    waited = true;
                }
                st = self.ready.wait(st).unwrap_or_else(|e| e.into_inner());
                continue;
            }
            break;
        }
        // Admission: when one more average-sized entry would not fit, only load a key that is used more often than
        // the entry eviction would remove first (ties lose, so a one-off scan never displaces anything).
        if !st.map.is_empty() && st.used + st.used / st.map.len() > self.cap {
            if let Some((_, &victim)) = st.order.iter().next() {
                if st.freq_of(key) <= st.freq_of(victim) {
                    st.stats.bypassed += 1;
                    return Lookup::Bypass;
                }
            }
        }
        st.inflight.insert(key);
        st.stats.misses += 1;
        drop(st);
        let guard = Inflight { cache: self, key };
        let loaded = load().map(Arc::new);
        // Evicted values are dropped after the lock is released: freeing a large parsed partition takes thousands
        // of deallocations, and doing that under the lock would stall every other agent.
        let mut evicted = Vec::new();
        if let Some(v) = &loaded {
            let mut st = self.lock();
            if v.mem_bytes > self.cap {
                st.stats.too_large += 1;
            } else {
                st.tick += 1;
                let now = st.tick;
                st.order.insert(now, key);
                st.map.insert(key, (v.clone(), now));
                st.used += v.mem_bytes;
                // SECURITY: enforce the byte cap by evicting least recently used entries (CWE-400).
                while st.used > self.cap {
                    let Some((&t, &k)) = st.order.iter().next() else {
                        break;
                    };
                    st.order.remove(&t);
                    if let Some((old, _)) = st.map.remove(&k) {
                        st.used -= old.mem_bytes;
                        st.stats.evictions += 1;
                        evicted.push(old);
                    }
                }
            }
        }
        drop(guard);
        drop(evicted);
        loaded.map_or(Lookup::Unreadable, Lookup::Loaded)
    }

    /// Drops partition `key` from the cache (NXDB-35: its file was replaced by teach / forget). Edits take
    /// `&mut Store`, so no query, and so no load of this key, runs at the same time.
    pub fn invalidate(&self, key: usize) {
        let removed = {
            let mut st = self.lock();
            let old = st.map.remove(&key);
            if let Some((v, t)) = &old {
                st.order.remove(t);
                st.used -= v.mem_bytes;
            }
            old
        };
        drop(removed);
    }

    /// Current counters.
    pub fn stats(&self) -> CacheStats {
        let st = self.lock();
        CacheStats {
            entries: st.map.len(),
            resident_bytes: st.used,
            ..st.stats
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn loaded(l: Lookup) -> bool {
        matches!(l, Lookup::Loaded(_))
    }

    fn part(n: usize) -> ParsedPart {
        let lines: String = (0..n)
            .map(|i| format!("{{\"id\":{i},\"text\":\"Doc {i}: the Red-Apple orchard\"}}\n"))
            .collect();
        ParsedPart::parse(lines.as_bytes())
    }

    #[test]
    fn snippets_show_the_match() {
        let w = |s: &str| tokens(s);
        // A short text is shown whole, a match in the first 200 characters shows the beginning.
        assert_eq!(snippet_for("Red apple.", &w("apple")), "Red apple.");
        let long = format!(
            "Red apple. {} The Zebra, crossing slowly. {}",
            "Fill words. ".repeat(30),
            "End. ".repeat(80)
        );
        let head: String = long.chars().take(SNIPPET_CHARS).collect();
        assert_eq!(snippet_for(&long, &w("red apple")), head);
        assert_eq!(snippet_for(&long, &w("not there")), head);
        assert_eq!(snippet_for(&long, &[]), head);
        // A match behind it: cut in front, beginning with a whole word, with the match and its spelling in it.
        let s = snippet_for(&long, &w("zebra crossing"));
        assert!(s.starts_with("... Fill") || s.starts_with("... words"), "{s}");
        assert!(s.contains("The Zebra, crossing slowly."), "{s}");
        assert_eq!(s.chars().count(), SNIPPET_CHARS + SNIPPET_CUT.len());
        // A match in the last sentence: the room behind it is used for the sentences before it.
        let last = format!("{}The valve opens at 3 bar.", "Some earlier sentence. ".repeat(40));
        let s = snippet_for(&last, &w("3 bar"));
        assert!(s.ends_with("sentence. The valve opens at 3 bar."), "{s}");
        assert!(
            (SNIPPET_CHARS - 10..=SNIPPET_CHARS + 4).contains(&s.chars().count()),
            "{s}"
        );
        // Characters of several bytes, a match at the very end, one word longer than the snippet.
        let ru = format!(
            "{} \u{442}\u{438}\u{445}\u{438}\u{439} \u{41c}\u{418}\u{420}",
            "\u{436}\u{43e}\u{43a} ".repeat(90)
        );
        assert!(snippet_for(&ru, &w("\u{43c}\u{438}\u{440}")).ends_with("\u{41c}\u{418}\u{420}"));
        let one = format!("{} tail", "x".repeat(500));
        assert_eq!(snippet_for(&one, &w("tail")), "... tail");
        assert_eq!(snippet_for(&one, &w(&"x".repeat(500))), "x".repeat(SNIPPET_CHARS));

        // The cached document says when its kept beginning is not enough; a word cut in two never counts.
        let cut = format!("{}whales sing", "a ".repeat(97)); // the kept text ends exactly after "whales"
        let part = ParsedPart::parse(serde_json::json!({"id": 1, "text": cut}).to_string().as_bytes());
        assert_eq!(part.docs[0].snippet.chars().count(), SNIPPET_CHARS);
        assert!(part.docs[0].snippet_of(&w("a a")).is_some());
        assert!(part.docs[0].snippet_of(&w("whales")).is_none());
        assert!(part.docs[0].snippet_of(&w("sing")).is_none());
    }

    #[test]
    fn cached_documents_know_their_line() {
        let lines = [
            serde_json::json!({"id": 1, "text": "one"}).to_string(),
            String::new(),
            "not json".to_string(),
            serde_json::json!({"id": 2, "text": "zwei \u{fc}"}).to_string(),
        ];
        let data = lines.join("\n") + "\n";
        let part = ParsedPart::parse(data.as_bytes());
        assert_eq!(part.docs.len(), 2);
        for d in &part.docs {
            let l = &data.as_bytes()[d.line.0 as usize..(d.line.0 + d.line.1) as usize];
            assert_eq!(serde_json::from_slice::<DocLine>(l).unwrap().id, d.id);
        }
    }

    #[test]
    fn parse_and_find_match_token_rules() {
        let p = ParsedPart::parse(
            b"{\"id\":1,\"text\":\"The red-apple Orchard grows\"}\nnot json\n{\"id\":2,\"text\":\"red applesauce\"}\n",
        );
        assert_eq!(p.docs.len(), 2);
        let mut out = Vec::new();
        p.find(&needle(&tokens("Red Apple")).unwrap(), 10, &mut out);
        // Whole words only: "applesauce" is not "apple".
        assert_eq!(out.iter().map(|d| d.id).collect::<Vec<_>>(), vec![1]);
        out.clear();
        p.find(&needle(&tokens("apple orchard grows")).unwrap(), 10, &mut out);
        assert_eq!(out.len(), 1);
        assert!(needle(&[]).is_none());
        // Limit respected.
        let many = part(20);
        let mut out = Vec::new();
        many.find(&needle(&tokens("apple orchard")).unwrap(), 5, &mut out);
        assert_eq!(out.len(), 5);
    }

    #[test]
    fn lru_cap_and_too_large() {
        let one = part(10).mem_bytes;
        // Room for three.
        let c = PartCache::new(one * 3 + one / 2, 16);
        for k in 0..3 {
            assert!(loaded(c.get_or_load(k, || Some(part(10)))));
        }
        // Full: a key asked for once is sent around the cache; asked again, it is used more often than the least
        // recently used key 0, so it is loaded and key 0 is evicted.
        assert!(matches!(c.get_or_load(3, || panic!("must not load")), Lookup::Bypass));
        assert!(loaded(c.get_or_load(3, || Some(part(10)))));
        let s = c.stats();
        assert_eq!((s.entries, s.evictions, s.misses, s.bypassed), (3, 1, 4, 1));
        assert!(s.resident_bytes <= s.cap_bytes);
        assert!(matches!(c.get_or_load(2, || panic!("must be cached")), Lookup::Hit(_)));
        // Key 0 has now been asked for twice, more than the least recently used key 1, so it comes back.
        assert!(loaded(c.get_or_load(0, || Some(part(10)))));
        assert_eq!(c.stats().entries, 3);
        // A failed load is not cached; an entry over the cap is returned but not kept.
        assert!(matches!(
            PartCache::new(1 << 20, 16).get_or_load(9, || None),
            Lookup::Unreadable
        ));
        let tiny = PartCache::new(10, 16);
        assert!(loaded(tiny.get_or_load(1, || Some(part(10)))));
        assert_eq!((tiny.stats().entries, tiny.stats().too_large), (0, 1));
    }

    #[test]
    fn single_flight_and_panic_safety() {
        let c = PartCache::new(1 << 30, 16);
        let loads = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    let got = c.get_or_load(7, || {
                        loads.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        Some(part(5))
                    });
                    let (Lookup::Hit(v) | Lookup::Loaded(v)) = got else {
                        panic!("expected a value");
                    };
                    assert_eq!(v.docs.len(), 5);
                });
            }
        });
        // Eight threads, one read.
        assert_eq!(loads.load(Ordering::SeqCst), 1);
        let s = c.stats();
        assert_eq!(s.misses, 1);
        assert_eq!(s.hits, 7);
        // A loader that panics releases the key: the next caller loads it instead of waiting forever.
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            c.get_or_load(8, || panic!("loader failed"));
        }));
        assert!(r.is_err());
        assert!(loaded(c.get_or_load(8, || Some(part(1)))));
    }

    #[test]
    fn admission_keeps_hot_entries_under_a_scan() {
        let one = part(10).mem_bytes;
        let c = PartCache::new(one * 2 + one / 2, 64);
        // Two hot keys, asked for several times.
        for _ in 0..3 {
            for k in [0, 1] {
                let _ = c.get_or_load(k, || Some(part(10)));
            }
        }
        // A one-off scan over many other keys is sent around the cache and loads nothing.
        for k in 10..40 {
            assert!(matches!(c.get_or_load(k, || panic!("must not load")), Lookup::Bypass));
        }
        let s = c.stats();
        assert_eq!((s.entries, s.evictions, s.bypassed), (2, 0, 30));
        assert!(matches!(c.get_or_load(0, || panic!("still cached")), Lookup::Hit(_)));
        // A key that keeps being asked for overtakes the colder hot entry and is admitted.
        let mut admitted = false;
        for _ in 0..8 {
            admitted |= loaded(c.get_or_load(20, || Some(part(10))));
        }
        assert!(admitted);
        assert!(matches!(c.get_or_load(20, || panic!("now cached")), Lookup::Hit(_)));
        // Keys past the counter table count as never used: bypassed while full, never a panic.
        assert!(matches!(
            c.get_or_load(1_000, || panic!("must not load")),
            Lookup::Bypass
        ));
    }

    #[test]
    fn counts_age() {
        let c = PartCache::new(1 << 20, 2);
        for _ in 0..19 {
            c.lock().touch(0, c.aging_period);
        }
        // Period is 10 per key = 20 uses; 19 uses saturate at FREQ_MAX, the 20th halves.
        assert_eq!(c.lock().freq_of(0), FREQ_MAX);
        c.lock().touch(1, c.aging_period);
        assert_eq!(c.lock().freq_of(0), FREQ_MAX / 2);
        assert_eq!(c.lock().freq_of(1), 0);
    }
}
