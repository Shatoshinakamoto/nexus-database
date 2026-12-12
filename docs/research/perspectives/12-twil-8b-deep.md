# 12. TwIL-8B in depth: what was converted, what matches, and what a fair LiveCodeBench run costs

2026-12-12, second pass. Basic facts, licence and the TWL rows are in [twil-8b.md](../twil-8b.md) and plan
section 4. This page records what the second pass found by actually running the model.

## 1. Results so far

| Check | Result | Evidence (nexus-engine `HistoryTest/runs/`) |
|---|---|---|
| Download matches Hugging Face (verbose Q4_K_M) | SHA-256 `5646abbb...e64ef0` matches | `2026-12-12_124403Z_twil-dbrt_3589a9e` |
| Native NEXUS load and generate, CPU (TWL-2) | Coherent answer; 1.46 tokens/s on 4 vCPU; 15.2 s to first token; 81 of 363 tensors used in place, 8,908 MiB transcoded | same run |
| Pack into the current `.dbrt` container (TWL-3) | 9,344,401,408 bytes, 363 tensors, family granite, 2 min 01 s | same run |
| `.dbrt` vs GGUF logits (TWL-3) | **Bit-identical**: 24 positions x 100,352 vocabulary = 2,408,448 logits, 0 differ, greedy choice identical everywhere | `2026-12-12_124348Z_twil-dbrt_3589a9e` |

Bit-identical logits mean every benchmark score of the `.dbrt` copy equals the GGUF's score with the same sampler
and seed. This is the strongest form of "same score" that exists, and it is exact, not statistical. The NXDB copy
(TWL-4) will be held to the same test once the NXDB partition layout (NXDB-10) exists.

## 2. A gap found: thinking is switched off by accident

TwIL's chat template ends the prompt with `<|im_start|>assistant\n<think>\n` when thinking is enabled, which is
the default. The NEXUS template renderer adds only `<|im_start|>assistant\n`. Without the `<think>` prefix the model
immediately closes an empty `<think></think>` and answers without reasoning (seen in the TWL-2 run).

webAI's published numbers were measured with thinking on (temperature 1.0, top-p 0.95, up to 32k tokens). A
LiveCodeBench run without the prefix would understate TwIL and would not be comparable. New row **TWL-4b**: render
the template's generation prefix (including `<think>\n` when `enable_thinking` is true), with a test that compares
the rendered prompt to the Jinja template's output for TwIL, Qwen3 and Granite.

## 3. Variants

| Variant | What webAI says | Use |
|---|---|---|
| balanced (default) | shorter reasoning | everyday use, CPU |
| verbose | longer reasoning; the 81.6 LiveCodeBench number is for this variant | benchmark comparison |

The vendor number is for **bf16** weights. Q4_K_M changes the logits slightly. To compare with 81.6 the run must use
bf16 or Q8_0 (about 17.6 GB or 9.3 GB of weights), not Q4_K_M.

## 4. What a fair run costs

Reasoning on LiveCodeBench typically takes thousands of tokens per problem, up to the 32k cap. Using the measured
cloud speed and the bounds from `nxdb bound`:

| Machine | Decode speed | One problem at 8k tokens | v6 (175 problems), 1 sample |
|---|---|---|---|
| Cloud 4 vCPU (measured, Q4_K_M) | 1.46 tokens/s | about 1.5 hours | about 11 days: **not feasible** |
| 5900X CPU (bound 9.1 tokens/s Q4; real speed lower) | under 9 tokens/s | 15+ minutes | 2+ days |
| 24 GB GPU (bound 182 tokens/s Q4; bf16 17.6 GB fits but leaves only ~6 GB for a 32k-token KV cache of ~5.2 GB) | 60-150 tokens/s expected at Q8_0 (estimate, to be measured) | 1-2 minutes | **3-8 hours**: the realistic path |

So:

* the cloud runs **smoke subsets** with thinking capped, to check the pipeline and to compare formats (where
  bit-identical logits already settle the question);
* the full comparison with the vendor's 81.6 runs on the owner's PC GPU (TWL-6, NXDB-PC-4) under the GPU display
  safety rules, at Q8_0, verbose, thinking on, vendor sampling;
* `pass@1` is reported with its Wilson interval; at 175 problems the 95 % interval is about +-6 points, so "81.6
  matched" means the interval contains 81.6.

## 5. Claude Opus 5.5 column (TWL-7)

* The same problems, prompts and grader, through the Anthropic API.
* It needs an API key in the environment; the harness reads it only from an environment variable (never a flag or
  file).
* The cost is estimated and shown before the run, because the run sends the problems to an outside service.
* The Opus 4.8 "87.8" on the TwIL card is a copied public number and is not used as our baseline.

## 6. Contamination

LiveCodeBench v6 problems are dated 2025-01-04 to 2025-04-06. TwIL's base model (Granite 4.2) was released after
that, so v6 may have been seen in training. The LiveCodeBench method page in nexus-engine requires every report to
state the problem window and the model's training cut-off where known. A newer problem window, when LiveCodeBench
publishes one, should be preferred.

## 7. Updated TWL status

| Id | Status |
|---|---|
| TWL-1 | done (hash matches) |
| TWL-2 | done on cloud CPU (native load and generate); llama.cpp comparison dropped, because the owner counts llama.cpp as a mock and the `.dbrt` parity test is stronger |
| TWL-3 | done: bit-identical logits |
| TWL-4 | waits on NXDB-10 |
| TWL-4b | **new**: thinking generation prefix in the NEXUS template renderer |
| TWL-5 | harness built (nexus-engine `scripts/lcb`, LCB-0..2); TwIL smoke run waits on TWL-4b |
| TWL-6..10 | unchanged; TWL-6 and TWL-9 are PC checks |
