# Relevance floor for composed context (`--min-overlap`, 2026-12-21)

Why: PC check NXDB-PC-20 (desktop runtime, store learned from semver.org, auto-bound to Qwen3.5 0.8B). "What is the
capital of France?" got 7+ unrelated semver.org passages on the topic path; the answer was right but the first
token took 11.8 s on CPU. Owner rule: judge on speed, accuracy and usage; keep switchable if it costs accuracy.

## What was built

`ComposeCfg::min_overlap` / `nxdb compose --min-overlap F` (0 = off, default of the library and CLI). A document
that does not hold the question (or the run found) as written is kept only if it holds at least `ceil(F x n)` of
the question's `n` content words, and at least one. Exact documents are never dropped. The report counts the rest in
`dropped_irrelevant`. The runtime chat hook (nexus-engine `nxdb.json` `min_overlap`) passes 0.5 by default.

## Study (`scripts/bench/nxdb_relevance_floor.py`)

Store: 407 paragraphs of nexus-engine docs (configuration, specs, userguide, security: a narrow, site-like store).
On-topic: 200 questions per seed built from three 5+-letter words of a random document in random order inside a
question template (no document holds them as written). Hit = the document is among the composed sources. Off-topic:
60 general-knowledge questions. Budget 1,024 tokens. Seeds 61 and 62 (off-topic set is the same).

| `min_overlap` | On-topic hits (61 / 62) | On-topic mean tokens | Off-topic empty | Off-topic mean tokens |
|---:|---:|---:|---:|---:|
| 0 (off) | 187 / 192 | 1,011 / 1,017 | 0/60 | 974 |
| any word (0.01) | 187 / 192 | 962 | 26/60 | 284 |
| 0.34 | 191 / 192 | 546 / 534 | 30/60 | 161 |
| **0.5** | **191 / 192** | **384 / 432** | **31/60** | **159** |
| 0.67 | 116 / 134 | 130 / 122 | 35/60 | 131 |

25 of the 60 off-topic questions take the `span` path (a document holds a rare run of their words as written, such
as "the speed of light"); those exact documents are kept at every floor, which is why off-topic context does not go
to zero.

## Verdict

0.5: no on-topic loss (seed 61 gains 4 hits, because the budget is no longer spent on unrelated text), about 60 %
fewer context tokens on-topic and 84 % fewer off-topic, so less prompt-processing time on CPU. 0.67 loses a third
of the on-topic hits. Kept switchable: library and CLI default off (old behaviour), runtime chat default 0.5.
