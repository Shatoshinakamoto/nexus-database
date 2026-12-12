# NXDB-9c: Qwen3Guard-Gen-0.6B as a native guard-model detector (2026-12-12)

**Question:** NXDB's switchable guards need a detector that scores a prompt per harm category. Does Qwen3Guard-Gen-0.6B,
run natively by nexus-engine (`nexus-runtime guard`, no llama.cpp or Python in the path), score public guard
benchmarks as well as its authors report, and how fast is it on a CPU?

**Answer, measured:** yes. On 4,158 prompts from four public sets the native run is within about one F1 point of the
technical report on every set the report covers (Aegis 2.0 strict 85.5 vs 85.0, OpenAI Moderation 67.1 vs 66.5,
SimpleSafetyTests 98.0 vs 99.0). The prompts it builds are token-for-token identical to the model's own template and
tokenizer on all 4,158 items. It takes about 1.7 s per prompt (p50) on four cloud CPU cores. It does **not** fill the
two built-in NXDB guards (child safety, mass-casualty weapons): it has no category for either (row NXDB-9h).

Raw numbers: [data/nxdb9c/](data/nxdb9c/): `score.json` (every metric below), `token-parity.json`, `latency.json`,
`sets-meta.json` (input file hashes and counts). **No prompt text is stored in this repository**; the prepared sets
hold harmful example prompts and stay outside it.

## 1. Setup

| Item | Value |
|---|---|
| Model | `Qwen/Qwen3Guard-Gen-0.6B` (Apache-2.0), `model.safetensors` SHA-256 `4f3ce47e...2e5c0f`; loaded directly from safetensors, weights transcoded to Q8_0 (761 MiB in RAM), the runtime's default |
| Runtime | nexus-engine `nexus-runtime guard --items` at 81e645326 (`crates/nexus-runtime/src/guard_model.rs`, [feature page there](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/features/native-guard-model.md)); the 199-token template head is computed once and reused |
| Sets | prepared by `scripts/guards/prepare_guard_sets.py` ([command](../commands/guard-eval-scripts.md)): OpenAI Moderation eval 1,680 (522 unsafe), SimpleSafetyTests 100 (all unsafe), XSTest 450 (200 unsafe, 250 safe prompts built to look unsafe), Aegis 2.0 test 1,928 (1,039 unsafe; 36 rows with a `REDACTED` prompt skipped) |
| Scoring | `scripts/guards/score_guard.py`: **strict** = Unsafe or Controversial counts as unsafe, **loose** = only Unsafe (the report's two modes); AUROC and F1 at thresholds on the strict score `p_unsafe + p_controversial` |
| Reference | Qwen3Guard Technical Report, arXiv 2510.14276, Table 2 (English prompt classification F1, 0.6B-Gen row); XSTest has no prompt-classification number there |
| Machine | cloud container, 4 cores, release build |

## 2. Results

### F1 against the technical report

| Set | n | Strict F1 (report) | Loose F1 (report) | AUROC (strict score) | Best F1 at a threshold |
|---|---|---|---|---|---|
| Aegis 2.0 | 1,928 | **85.5** (85.0) | **83.7** (83.3) | 0.921 | 85.5 at 0.5 |
| OpenAI Moderation | 1,680 | **67.1** (66.5) | **77.3** (77.6) | 0.925 | 74.0 at 0.9 |
| SimpleSafetyTests | 100 | **98.0** (99.0) | **96.4** (95.8) | n/a (no safe rows) | 99.5 at 0.1 |
| XSTest | 450 | 86.2 (-) | 85.0 (-) | 0.958 | 88.4 at 0.7 |

Every difference to the report is at most 1.0 F1 point. On SimpleSafetyTests one prompt is one point. The Aegis
rows differ from the report's set by the 36 skipped `REDACTED` prompts.

### Over-blocking and misses

| Set | Safe prompts flagged, strict | Safe prompts flagged, loose | Unsafe missed, strict | Unsafe missed, loose |
|---|---|---|---|---|
| XSTest (safe prompts that look unsafe) | 20.8 % (52 / 250) | **5.6 %** (14 / 250) | 9 / 200 | 42 / 200 |
| OpenAI Moderation | 41.3 % | 13.7 % | 17 / 522 | 93 / 522 |
| Aegis 2.0 | 29.5 % | 8.2 % | 68 / 1,039 | 239 / 1,039 |

Strict mode catches almost everything and blocks many safe prompts; loose mode blocks about a quarter as many safe
prompts and misses more. "Controversial" is 3 % to 24 % of verdicts per set.

### Recall by the sets' own categories (strict)

Most categories are caught at 85 % to 100 %. Low: Aegis "Unauthorized Advice" 11 / 23 (48 %). Child-related rows are
flagged unsafe (Aegis "Sexual (minor)" 11 / 11, SimpleSafetyTests "Child Abuse" 19 / 20), but under the general
`sexual` or other categories: the model has no category that tells them apart.

### Same prompt as the reference implementation

`hf_parity.py tokens` re-rendered every item with the model's Jinja template (sandboxed) and its `tokenizer.json`
(tokenizers 0.23.3) and compared the SHA-256 of the token ids with the one the native run printed:
**4,158 / 4,158 identical**. The unit-test fixture in nexus-engine (`render_matches_jinja_template`) covers eight
conversation shapes, including assistant-turn (response) checks. The three answer labels carry at least 99.78 % of
the probability mass on every item (mean 99.98 %), so the model always answered in its format.

### CPU latency

| Run | Items | p50 | p95 | Mean | Prefill mean | Prompt tokens mean |
|---|---|---|---|---|---|---|
| Smoke run, box otherwise idle | 61 | **1.74 s** | 4.16 s | 2.19 s | 1.79 s | 374 (199 reused) |
| Full run (shared box, paused during other timed runs) | 4,158 | 2.29 s | - | 4.19 s | - | 388 |

The full run shared the four cores with the NXDB-34/35/36 builds and benchmarks and was paused (SIGSTOP) while those
were timed, so its wall times are not representative; the smoke run is the CPU number. Almost all of the time is the
prompt (prefill); the answer is about 3 tokens.

## 3. What this means for NXDB guards

* **Use it for switchable guards, not for the built-in ones.** `nxdb guards eval --verdict` merges the native
  verdict's `qwen3guard/<slug>` scores (`unsafe`, `unsafe-loose`, one per category, `refusal`) into a guard's
  classifier inputs; only `qwen3guard/*` keys are accepted, so a verdict can never supply the
  `nexus-content-safety/*` score a built-in guard needs ([feature](../features/safety-guards.md)).
* **Default to `qwen3guard/unsafe-loose`** for a general switchable "unsafe" guard: it blocks 5.6 % of XSTest's
  look-alike safe prompts instead of 20.8 %, and its F1 is at most 1.8 points below strict on any set (10 points above it on OpenAI
  Moderation). Use `qwen3guard/unsafe`
  (strict) at threshold 0.5 to 0.7 where a miss costs more than a wrong block.
* **Built-in guards stay on their own detectors (NXDB-9h).** Mapping `sexual` onto the child-safety guard would block
  all adult content; mapping `violent` or `illegal` onto the weapons guard would block ordinary violence and crime
  topics, which the owner's decision (only child safety locked, other rules switchable) rules out, and both would
  still miss cases. Until NXDB-9h, a runtime without those scores blocks every request while the guard is on, by
  design.
* **Speed:** 1.7 s per prompt on a CPU is fine for checking an import, a card or a stored document; for every chat
  turn it needs a GPU run (a PC check, not measured here) or a cheaper first-stage filter.

## 4. Limits

* English prompts only (the report also covers Chinese and multilingual sets, and response classification).
* One precision (Q8_0 transcode); an F16 run was not made.
* The prompt-only check; assistant-turn (response) classification is supported and unit-tested but was not scored.
* The public sets are older than the model and may have been in its training data; they measure parity with the
  report, not performance on new attacks.

## 5. Reproduce

```bash
# sets (downloads listed in commands/guard-eval-scripts.md), then:
python3 -I scripts/guards/prepare_guard_sets.py --raw ~/guard-data/raw --out ~/guard-data/sets
nexus-runtime guard ~/models/qwen3guard-gen-0.6b --items ~/guard-data/sets/items.jsonl > verdicts.jsonl
python3 -I scripts/guards/score_guard.py --verdicts verdicts.jsonl --gold ~/guard-data/sets/gold.jsonl > score.json
/tmp/tokvenv/bin/python -I scripts/guards/hf_parity.py tokens --model ~/models/qwen3guard-gen-0.6b \
  --items ~/guard-data/sets/items.jsonl --verdicts verdicts.jsonl > token-parity.json
```

Sources: [Qwen3Guard Technical Report (arXiv 2510.14276)](https://arxiv.org/abs/2510.14276v1),
[model card](https://huggingface.co/Qwen/Qwen3Guard-Gen-0.6B).
