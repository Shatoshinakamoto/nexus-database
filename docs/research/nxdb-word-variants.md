# Query-time word variants (stemming) for NXDB stores (audit 2026-12-19 item 22, 2026-12-21)

Owner rule: judge on speed, accuracy and usage (disk, memory, tokens); a gain on one side is enough to keep a
feature, as a switch if it costs on another.

## 1. What was built

`Store::query_with_variants` (`crates/nxdb/src/store_variants.rs`) and `nxdb store query --variants N` (0..32,
default 0 = off). No format change: the store and router are untouched.

1. The plain query runs first. If it has an exact match (or a router error), its report is returned as is.
2. Otherwise each of the first 8 words gets up to 6 common English inflections (plural / singular, `ies`/`y`,
   `es`, `-ing` / `-ed`, silent `e`) that the store's router word table actually knows.
3. Candidate phrasings are tried, one swapped word first, then two, up to `N` extra queries.
4. Exact matches from variant queries without errors or unreadable partitions are merged; the report path becomes
   `variant` and the `variant` field names the phrasing that matched.

This is not a full stemmer (no Porter / Snowball): the forms are only tried when the router knows them, so a
rule that produces a non-word costs nothing.

## 2. Study (`scripts/bench/nxdb_word_variants.py`)

Store: 13,188 paragraphs of nexus-engine docs (the corpus of `nxdb-chunk-compression.md`), release build, cloud
container. 200 samples per seed: a 3-word phrase from a random document with one word swapped for an inflected form
that is not in that document. A hit = the source document is among the first 50 matches. Time = whole CLI call
(open + query), p50.

| Seed | Queries | `--variants 0` | `--variants 8` | `--variants 16` |
|---|---|---:|---:|---:|
| 61 | original phrase | 186 hits, 11.6 ms | 186 | 186 |
| 61 | one word inflected | 50 hits, 11.6 ms | 185 hits, 53.9 ms | 185 hits, 59.6 ms |
| 62 | original phrase | 185 hits, 12.5 ms | 185 | 185 |
| 62 | one word inflected | 46 hits, 12.5 ms | 179 hits, ~53 ms | 179 hits, ~53 ms |

## 3. Verdict

Large accuracy gain (about 3.7x more inflected queries answered), no change for queries that already match, and a
cost only when the plain query found nothing exact (about 4.5x the call time, still ~50 ms). Kept as an opt-in
switch per the owner rule; 8 variants is enough (16 found nothing more).

## 4. Limits

- English ASCII rules only; other scripts and irregular forms (`mice`, `ran`) are not folded.
- Variants can return a document for a nearby phrasing the person did not mean (the `variant` field says which
  phrasing matched, so callers can show it).
- Long queries (more than 8 words) only fold their first 8 words.
