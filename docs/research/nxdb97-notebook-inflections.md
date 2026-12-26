# NXDB-97: Word-form inflections in notebook ranking (`store_variants` fallback, 2026-12-24)

**Question.** Plan row `NXDB-97` asks whether notebook BM25 ranking (`crates/nxdb/src/notebook.rs`) and long-passage windowing should fold common English word forms (`store_variants::inflections`, extended for `-er`/`-ers` like `"importer"` -> `"import"` and plurals like `"polls"` -> `"poll"`), measured first on a newly written held-out set and checked so wrong passages do not outrank exact matches.

**Verdict.** Kept, with the rules of 2026-12-26 (section 3). A passage without a question word gets part of the credit
when it holds another form of the word. On 900 made questions with two of four words in another form the right passage
came first 697 times instead of 389; on questions without such words nothing much moved (839 instead of 845 of 900). On
the 88 questions written by people it came first 58 times instead of 55, and no answerable question was lost.
Citations (`attribute`) still need the exact words.

## 1. First version (2026-12-24)

1. **Held-out set written before the ranking edit:** [data/nxdb97/heldout.json](data/nxdb97/heldout.json) (14 questions: 8 inflection questions, 4 exact-preference guard questions, 2 out-of-scope questions across `docs/features/body-{pack,skills,done,gaps}.md` with 4 distractor pages). Runner: `scripts/bench/nxdb97_notebook_inflections.py`.
2. **Weight of a form:** 0.3 of the BM25 credit the form's own count would give, only when the passage does not hold the
   word itself. The first version of this note said that no number of forms could then outrank an exact match. That was
   too strong: it held for passages up to about 2.2 times the average length and for forms that are not rarer than the
   word. Section 3 has a rule for which it is true. `-er` and `-ers` come off only when at least 4 letters stay, so
   short words (`user`, `other`, `over`, `her`) are left alone.
3. **Strict attribution unchanged:** `notebook::attribute` keeps exact token matching (`OWASP LLM09`) so inflections never widen citation checks.

## 2. Results of the first version (release builds, Windows host)

Comparison artifacts: [data/nxdb97/dev-retrieval.json](data/nxdb97/dev-retrieval.json) and [data/nxdb97/heldout-retrieval.json](data/nxdb97/heldout-retrieval.json).

### 1. Development sets (`scripts/bench/nxdb91_notebook_retrieval.py`, 88 in-scope questions)

| Set | Answerable | Readable before | Readable after | First passage before | First passage after | MRR before | MRR after | p50 ms before / after |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 65 (20) | 20 | 19 | 19 | 8 | 9 | 0.6158 | **0.6467** | 23.8 / 23.9 ms |
| 114 (20) | 20 | 19 | 19 | 11 | 12 | 0.7100 | **0.7417** | 21.0 / 20.5 ms |
| 146 (24) | 24 | 24 | 24 | 17 | 17 | 0.8083 | **0.8153** | 18.0 / 18.1 ms |
| 148 (24) | 23 | 23 | 23 | 19 | 19 | 0.8625 | 0.8625 | 17.7 / 17.5 ms |
| **Total (88)** | **87** | **85** | **85** | **55** | **57** | — | — | — |

Rank changes (`before -> after`): Set 114 `"How often does the Activity view poll for held tool calls?"` (`3 -> 1`), Set 65 `"What converter id is recorded..."` (`2 -> 1`), Set 65 `"What is the size cap per transcript file?"` (`3 -> 2`), Set 146 `"How many records per section..."` (`3 -> 2`), and two minor within-top-6 shifts (`4 -> 5` and `5 -> 6`), zero dropped readable questions. Set 114 `"roster importer"` remains outside top 6 because four competing `agent-roster.md` chunks hold exact `"importer"`/`"reads"` while the gold `256 KiB` chunk holds only `"import"`/`"read"` — a higher weight was rejected then; section 3 measures it.

### 2. Held-out inflection & exact-guard set (`heldout.json`, 12 in-scope + 2 out-of-scope)

| Metric | Before | After |
|---|---:|---:|
| Picked / answerable | 11 / 12 | 11 / 12 |
| Readable / answerable | 10 / 12 | 10 / 12 |
| First passage | 8 / 12 | 8 / 12 |
| Mean reciprocal rank | 0.7083 | **0.7292** |
| Call latency p50 | 19.5 ms | 20.0 ms |

`"How many microseconds did checked finishes take when recorded against embodb?"` improved from rank `4 -> 2`; all `exact_guard` questions kept their ranks unchanged.

## 3. Both directions, and a weight chosen by measurement (2026-12-26)

Two things were missing. The rules worked one way only (`loader` led to `loading`, `loading` did not lead to `loader`),
and 100 questions are too few to choose a weight with. So:

* `store_variants::inflections` now leads from every form of a word to every other one (`load`, `loads`, `loading`,
  `loaded`, `loader`, `loaders`; `map` / `mapping`; `copy` / `copied`). `nxdb store query --variants` uses the same rules
  ([nxdb-word-variants.md](nxdb-word-variants.md)).
* `scripts/bench/nxdb97_known_item.py` makes questions from the pages themselves: four less common words of one sentence,
  none, one or two of them swapped for another word of the same family that the passage does not hold. The families come
  from the Snowball stemmer, not from our rules. Three samples (seeds 97, 98, 99) of 16 feature pages each, 740 passages
  in all, 300 questions each.
* The weight was tried from 0.3 to 1.0. Higher weights help swapped questions and slowly cost plain ones. Chosen: 0.6 of
  the usual credit, never more than 0.95 of ONE hit on the word itself, and a form never counts as rarer than the word.
  With this rule the claim holds without small print: in passages of the same length, one hit on the asked word beats
  any number of hits on another form of it (unit test with 1, 2, 5 and 40 repeats).

Passage found first, of 900 questions (300 per seed), and mean reciprocal rank per seed:

| Words swapped | Without forms | 2026-12-24 | Now |
|---:|---|---|---|
| 0 | 845 (0.972, 0.972, 0.947) | 843 (0.971, 0.973, 0.944) | 839 (0.969, 0.970, 0.941) |
| 1 | 718 (0.900, 0.874, 0.861) | 763 (0.931, 0.904, 0.891) | 792 (0.950, 0.935, 0.905) |
| 2 | 389 (0.615, 0.598, 0.601) | 570 (0.777, 0.758, 0.757) | 697 (0.881, 0.861, 0.851) |

The same two question sets as in section 2, with today's pages:

| Set | Answerable | Readable (without / 12-24 / now) | First passage | Mean reciprocal rank |
|---|---:|---|---|---|
| 65 | 20 | 19 / 19 / 19 | 8 / 9 / 10 | 0.616 / 0.647 / 0.660 |
| 114 | 20 | 19 / 19 / 19 | 11 / 12 / 12 | 0.710 / 0.742 / 0.742 |
| 146 | 24 | 24 / 24 / 24 | 17 / 17 / 16 | 0.808 / 0.815 / 0.797 |
| 148 | 23 | 23 / 23 / 23 | 19 / 19 / 20 | 0.863 / 0.863 / 0.883 |
| Held-out set | 12 | 10 / 10 / 11 | 8 / 8 / 8 | 0.708 / 0.729 / 0.743 |

Set 146 lost a first place: "How many pins can the LAN pin store hold at most?" went from 1 to 3, because the page is
about "pinning" and nearly every passage of it holds a form of "pins". Time per call (median per set,
release build): 4.6 to 8.0 ms before, 5.5 to 8.8 ms now.

Limits: other endings (`configure` / `configuration`) and irregular forms are not covered; English only.

## 4. Tests

`cargo test --locked -p nxdb --lib nxdb97` (every form of eight word families leads to every other one; an exact hit beats
any number of forms; long passages show the asked sentence; citations need the exact words) and
`--lib inflections_cover_the_common_forms`. Commands: [nxdb97-word-forms.md](../commands/nxdb97-word-forms.md).
