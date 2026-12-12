# NXDB-27: decision primitives, first measurement (2026-12-12)

## What was built

* nexus-engine `nexus-runtime decide` ([command page](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/commands/decide.md)):
  choice (2..255 options), score (2..11 levels) and yes/no probabilities from one prefill of any local causal
  model. Label mode reads the next-token probability of each option's letter (or yes/no); sequence mode scores
  each option's text on a copy of the prefill state.
* This repository: `nxdb decide-eval` (`crates/nxdb/src/decision.rs`): accuracy, expected calibration error (10
  equal-width bins), Brier score, negative log-likelihood, label mass, timings, agreement with generation, and a
  temperature fitted by NLL on the first half of the items, reported on the second half before and after
  (temperature scaling, Guo et al. 2017, arXiv:1706.04599).

## Setup

| Item | Value |
|---|---|
| Model | Qwen2.5-0.5B-Instruct Q8_0 GGUF (Apache-2.0), native NEXUS runtime, gguf-direct load |
| Machine | cloud, 4 vCPU, CPU only |
| Sets | ARC-Easy test (CC BY-SA 4.0, `allenai/ai2_arc` rev `210d026f`), 200 items, seed 0; BoolQ validation (CC BY-SA 3.0, `google/boolq` rev `35b264d0`), 200 items, seed 0 |
| Item files | built by nexus-engine `scripts/decision/prepare_sets.py` (SHA-256 `b1bf507b...` and `016fc168...`; not committed) |
| Comparison | the same prompt generated greedily, at most 8 tokens, stop at newline, parsed back to an option; generation runs first for each item; one untimed warm-up item |
| Evidence | nexus-engine `HistoryTest/runs/2026-12-12_141805Z_decision-primitives_3d006f9` |

## Results

| Measure | ARC-Easy (4 options) | BoolQ (yes/no) |
|---|---|---|
| Accuracy, decision | **63.5 %** | **71.0 %** |
| Accuracy, generating the answer | 63.0 % (4 answers could not be parsed) | 71.0 % (0 unparsed) |
| Same answer as generation | 98 % | 100 % |
| Mean label mass | 0.908 | 0.999 |
| Median time, decision | 646 ms (88 prompt tokens) | 1,329 ms (173 prompt tokens) |
| Median time, generation | 867 ms (5 tokens) | 1,415 ms (2 tokens) |
| Speed-up | **1.34x** | **1.06x** |
| ECE, all items, raw | 0.110 | 0.149 |
| Fitted temperature (first 100) | 1.34 | 2.73 |
| Held-out 100: ECE raw -> scaled | 0.112 -> **0.066** | 0.136 -> **0.071** |
| Held-out 100: NLL raw -> scaled | 0.961 -> 0.909 | 0.613 -> 0.568 |
| Accuracy when confidence >= 0.9 | 94 % (71 items) | 83 % (83 items) |

## What this shows

* Same accuracy as generating the answer, with no unparseable answers, and an honest probability for every option.
* The model is over-confident, more on yes/no (T = 2.7) than on choice (T = 1.3). One temperature fitted on 100
  items halves the calibration error on 100 other items. So NXDB fits and stores a temperature per model and per
  decision kind before the router or a guard trusts a threshold.
* Confidence is useful for escalation (plan NXDB-7): on ARC-Easy the 71 decisions at confidence >= 0.9 are 94 %
  right, against 63.5 % overall.
* Speed: small for a model that answers in 2-5 tokens, because the prefill dominates both paths. The gain grows
  with the length of the answer a model would otherwise write: a thinking model such as TwIL-8B writes hundreds of
  tokens before answering, at 1.4 tokens/s on this machine.

## Limits of this measurement

One small model, two sets, 200 items each, CPU only; the confidence intervals are wide (about +-7 points on
accuracy). ARC-Easy and BoolQ are older than the model, so contamination is possible; that affects both paths
equally, so the comparison stands, but the absolute accuracies are not a model ranking. Next measurements: the
catdb router's category choice (real routing logs), a guard set (NXDB-9c), and TwIL-8B with thinking off.
