# NXDB-77: Paraphrase hits vs wrong-page poisoning for stored teacher answers (2026-12-24)

**Question.** Plan row `NXDB-77`: if `NXDB-49` check 2 cached teacher answers (`distil_answer`, `store teach` under `distil:<teacher>`) are queried with reworded prompts instead of exact repeats, what hit rate and wrong-page rate do the relevance floor (`compose --min-overlap`) and word variants (`store query --variants`) achieve? Gate rule in `NXDB-ARCHITECTURE-PLAN.md`: **built only at zero wrong pages on a held-out set** (a wrong cached answer would poison training).

**Verdict.** **Not built** (`0` paraphrase cache changes to `distil` / `compose` / `store`). On [data/nxdb77/paraphrases.json](data/nxdb77/paraphrases.json) (12 cached Q&As, 12 exact repeats, 12 reworded paraphrases, 12 domain-adjacent out-of-scope traps, 4 high-overlap opposite-predicate confusable traps):
- `compose --min-overlap 0.5` + `variants 8` + inflected overlap achieves **10 / 12** paraphrase hits with **0 / 12** wrong pages on non-confusable traps (`compose --min-overlap 0.5` alone gets **8 / 12** paraphrases, **0 / 12** non-confusable wrong pages).
- **However**, adding realistic high-overlap opposite/confusable traps (e.g., asking `"What is the minimum request size for workflow submission?"` when `"What is the maximum request size..."` is cached — 4 of 5 content words match) produces **1 wrong page returned across every threshold `0.5`, `0.67`, and `0.8`** (`got=1`).
- Raising overlap to `1.0` eliminates the wrong page (`0 / 16`) but drops paraphrase hits to `0 / 12`.

Per `NXDB-77`'s zero-wrong-page requirement, word-form / overlap-based cache lookup cannot safely substitute for a teacher model without predicate/antonym verification, so exact-repeat caching (`NXDB-49` check 2) stays unchanged.

## Measured Results (`docs/research/data/nxdb77/study.json`)

Runner: `scripts/bench/nxdb77_paraphrase_study.py` against `target/release/nxdb.exe` (12 distilled pages + 40 background corpus pages across 4 topic leaves).

| Regime | Exact hits (/12) | Paraphrase hits (/12) | Wrong pages on 12 domain traps | Wrong pages on 4 confusable traps | Total wrong pages |
|---|---:|---:|---:|---:|---:|
| `store query --variants 0` | 12 | 3 | 6 | 2 | **8** |
| `store query --variants 8` | 12 | 3 | 6 | 2 | **8** |
| `store query --variants 8` + `overlap >= 0.5` (exact words) | 12 | 0 | 0 | 1 | **1** |
| `store query --variants 8` + `overlap >= 0.5` (inflected) | 12 | 2 | 0 | 1 | **1** |
| `compose --min-overlap 0.0` (floor off) | 12 | 12 | 12 | 4 | **16** |
| `compose --min-overlap 0.5` | 12 | 8 | 0 | 1 | **1** |
| `compose --min-overlap 0.67` | 12 | 1 | 0 | 1 | **1** |
| `compose --min-overlap 0.8` | 12 | 1 | 0 | 1 | **1** |
| `compose --min-overlap 1.0` | 12 | 0 | 0 | 0 | **0** |
| `compose + variants 8` (`overlap >= 0.5`, inflected) | 12 | 10 | 0 | 1 | **1** |
| `compose + variants 8` (`overlap >= 0.67`, inflected) | 12 | 2 | 0 | 1 | **1** |
| `compose + variants 8` (`overlap >= 1.0`, inflected) | 12 | 0 | 0 | 0 | **0** |

## Findings

1. **Unguarded topic fallback poisons caches:** without a relevance floor (`variants 0/8` or `compose --min-overlap 0.0`), 6/12 to 12/12 unrelated domain traps return a cached teacher Q&A page.
2. **Overlap floors filter topic noise cleanly, not predicate inversions:** `min_overlap = 0.5` drops every non-confusable trap (`0/12`), yet a lexical overlap count cannot tell `"minimum"` from `"maximum"` or `"mass casualty"` from `"child safety"`, letting `1/4` confusable traps poison the cache unless `overlap == 1.0` (which recovers `0/12` paraphrases).
