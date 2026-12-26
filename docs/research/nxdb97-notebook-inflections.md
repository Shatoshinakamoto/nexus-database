# NXDB-97: Word-form inflections in notebook ranking (`store_variants` fallback, 2026-12-24)

**Question.** Plan row `NXDB-97` asks whether notebook BM25 ranking (`crates/nxdb/src/notebook.rs`) and long-passage windowing should fold common English word forms (`store_variants::inflections`, extended for `-er`/`-ers` like `"importer"` -> `"import"` and plurals like `"polls"` -> `"poll"`), measured first on a newly written held-out set and checked so wrong passages do not outrank exact matches.

**Verdict.** Kept (`store_variants::inflections` extended for `-er`/`-ers` with stem length >= 4; `bm25_top` uses exact-word matches at full `1.0x` BM25 weight and inflected matches only when the exact word is absent at `VARIANT_FACTOR = 0.3 < 1/(k1+1)`, and `window` uses `3x` exact vs `1x` inflected sentence weights; `attribute` stays strictly un-stemmed). Development MRR rose on 3 of 4 sets (`0.6158 -> 0.6467`, `0.7100 -> 0.7417`, `0.8083 -> 0.8153`, `0.8625 -> 0.8625`), `readable_first` rose from `55 -> 57` of 88, held-out MRR rose `0.7083 -> 0.7292`, zero `readable` questions were lost, and median `nxdb notebook prompt` time remained ~17.5–23.9 ms.

## Method & Safety Design

1. **Held-out set written before the ranking edit:** [data/nxdb97/heldout.json](data/nxdb97/heldout.json) (14 questions: 8 inflection questions, 4 exact-preference guard questions, 2 out-of-scope questions across `docs/features/body-{pack,skills,done,gaps}.md` with 4 distractor pages). Runner: `scripts/bench/nxdb97_notebook_inflections.py`.
2. **Exact-dominance bound (`VARIANT_FACTOR = 0.3`):** Standard BM25 TF weighting `f*(k1+1)/(f + k1*norm)` is strictly bounded above by `k1 + 1 = 2.2`. Multiplying inflected fallback scores by `0.3` bounds any number of inflected hits at `0.66 < 1.0`, so repeated false-stem or inflected distractors cannot displace an exact match of equal rarity. `store_variants::inflections` strips `-er`/`-ers` only when the remaining stem is at least 4 ASCII letters so short words (`user`, `other`, `over`, `her`) are left untouched.
3. **Strict attribution unchanged:** `notebook::attribute` keeps exact token matching (`OWASP LLM09`) so inflections never widen citation checks.

## Results (Release Builds, Windows Host)

Comparison artifacts: [data/nxdb97/dev-retrieval.json](data/nxdb97/dev-retrieval.json) and [data/nxdb97/heldout-retrieval.json](data/nxdb97/heldout-retrieval.json).

### 1. Development sets (`scripts/bench/nxdb91_notebook_retrieval.py`, 88 in-scope questions)

| Set | Answerable | Readable before | Readable after | First passage before | First passage after | MRR before | MRR after | p50 ms before / after |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 65 (20) | 20 | 19 | 19 | 8 | 9 | 0.6158 | **0.6467** | 23.8 / 23.9 ms |
| 114 (20) | 20 | 19 | 19 | 11 | 12 | 0.7100 | **0.7417** | 21.0 / 20.5 ms |
| 146 (24) | 24 | 24 | 24 | 17 | 17 | 0.8083 | **0.8153** | 18.0 / 18.1 ms |
| 148 (24) | 23 | 23 | 23 | 19 | 19 | 0.8625 | 0.8625 | 17.7 / 17.5 ms |
| **Total (88)** | **87** | **85** | **85** | **55** | **57** | — | — | — |

Rank changes (`before -> after`): Set 114 `"How often does the Activity view poll for held tool calls?"` (`3 -> 1`), Set 65 `"What converter id is recorded..."` (`2 -> 1`), Set 65 `"What is the size cap per transcript file?"` (`3 -> 2`), Set 146 `"How many records per section..."` (`3 -> 2`), and two minor within-top-6 shifts (`4 -> 5` and `5 -> 6`), zero dropped readable questions. Set 114 `"roster importer"` remains outside top 6 because four competing `agent-roster.md` chunks hold exact `"importer"`/`"reads"` while the gold `256 KiB` chunk holds only `"import"`/`"read"` — raising `VARIANT_FACTOR` above `0.45` was rejected because it would break exact-match dominance.

### 2. Held-out inflection & exact-guard set (`heldout.json`, 12 in-scope + 2 out-of-scope)

| Metric | Before | After |
|---|---:|---:|
| Picked / answerable | 11 / 12 | 11 / 12 |
| Readable / answerable | 10 / 12 | 10 / 12 |
| First passage | 8 / 12 | 8 / 12 |
| Mean reciprocal rank | 0.7083 | **0.7292** |
| Call latency p50 | 19.5 ms | 20.0 ms |

`"How many microseconds did checked finishes take when recorded against embodb?"` improved from rank `4 -> 2`; all `exact_guard` questions kept their ranks unchanged.

## Test Verification

- `cargo test --locked -p nxdb --lib notebook` (`12/12`, incl. `nxdb97_inflections_help_miss_without_promoting_wrong_passages_above_exact`)
- `cargo test --locked -p nxdb --lib store::variants` (`1/1`)
- `cargo test --locked -p nxdb --tests --examples` (CI suite)
