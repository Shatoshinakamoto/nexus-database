# Query-time word variants (stemming) for NXDB stores (audit 2026-12-19 item 22, 2026-12-21)

Owner rule: judge on speed, accuracy and usage (disk, memory, tokens); a gain on one side is enough to keep a
feature, as a switch if it costs on another.

## 1. What was built

`Store::query_with_variants` (`crates/nxdb/src/store_variants.rs`) and `nxdb store query --variants N` (0..32,
default 0 = off). No format change: the store and router are untouched.

1. The plain query runs first. If it has an exact match (or a router error), its report is returned as is.
2. Otherwise, for a question of at most 8 words, each word gets its other common English forms (singular and plural,
   `-ing`, `-ed`, `-er`, `-ers`, with `ies`/`y`, silent `e` and a doubled last letter: `map` / `mapping`) that the
   store's router word table actually knows.
3. Candidate phrasings are tried, one swapped word first, then two, up to `N` extra queries. The likeliest form of every
   word comes before the second form of any word.
4. Exact matches from variant queries without errors or unreadable partitions are merged; the report path becomes
   `variant` and the `variant` field names the phrasing that matched.

This is not a full stemmer (no Porter / Snowball): the forms are only tried when the router knows them, so a
rule that produces a non-word costs one lookup.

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

### Forms in both directions (2026-12-26, NXDB-97)

On 2026-12-24 `-er` and `-ers` were added for the notebook, one way only (`loader` led to `loading`, `loading` did not
lead to `loader`), and nobody measured what that did here. The rules were then rewritten so that every form of a word
leads to every other one, and measured with three kinds of swap on 13,188 paragraphs of today's nexus-engine docs (200
questions per seed, seeds 61 and 62; hits for `--variants 8` / `--variants 16`):

| Swapped word | Rules of 2026-12-21 | Rules of 2026-12-24 | Rules now | Phrase without a swap |
|---|---:|---:|---:|---:|
| plural, `-ies`, `-ing` (as above) | 179 / 179 and 175 / 175 | 179 / 179 and 174 / 175 | 179 / 179 and 175 / 175 | 186 and 184 |
| `loader` for `loading` or the other way round (`--swap agent`) | 2 / 2 and 3 / 3 | 71 / 73 and 73 / 75 | 136 / 192 and 150 / 189 | 193 and 190 |
| another word of the same family (`--swap family`) | 140 / 140 and 127 / 127 | not measured | 160 / 160 and 152 / 153 | 186 and 187 |

The families of the last row come from the Snowball English stemmer (`snowballstemmer` 3.2.1), so the rules are not
tested with themselves; the rest of its pairs are other endings (`configure` / `configuration`). A plain phrase finds
the same documents with all three.

## 3. Verdict

Large accuracy gain, no change for queries that already match, and a cost only when the plain query found nothing exact
(median call: 14 ms plain, 29 ms with 8 variants, 34 ms with 16; 23 and 29 ms with the rules of 2026-12-21). Kept as an opt-in switch per the owner rule. 8 variants are enough for plurals; `--variants 16` also reaches the
rarer forms (`loader` / `loading`: 192 instead of 136 of 200).

## 4. Limits

- English ASCII rules only; other scripts and irregular forms (`mice`, `ran`) are not folded.
- Variants can return a document for a nearby phrasing the person did not mean (the `variant` field says which
  phrasing matched, so callers can show it).
- Queries of more than 8 words get no variants.
- Forms that only look related are tried too when the store knows them (`letter` / `let`); the exact phrase must still
  stand in the text with them.
