# NXDB-7: escalation policy, first measurement (2026-12-12)

## Question

Focal execution (plan section 2.6) answers with the smallest model that can, and escalates **once** to a larger
model or wider routing when the answer looks unreliable. Two questions:

1. Does the small model's own decision confidence pick out its wrong answers better than escalating at random?
2. Does reading that confidence through a temperature fitted per (model, decision kind) (NXDB-27, moved here from
   NXDB-27b) escalate better than raw confidence?

## Setup

| Item | Value |
|---|---|
| Decisions | the NXDB-27 run: Qwen2.5-0.5B-Instruct Q8_0, native NEXUS runtime, ARC-Easy 200 (`choice`, 4 options) + BoolQ 200 (`yes_no`); nexus-engine `HistoryTest/runs/2026-12-12_141805Z_decision-primitives_3d006f9/results/res/*.decide.jsonl` |
| Split | per kind, temperature fitted by NLL on the first 100 decisions (file order), the second 100 of both kinds pooled: 200 held-out decisions, 65 wrong |
| Policies compared | escalate the lowest-confidence share at a fixed **rate** (budget), and escalate everything below a fixed **threshold**; each with raw and with tempered confidence |
| Uncertainty | 1,000-round paired bootstrap of (tempered - raw) precision, 95 % interval |
| Command | `nxdb escalate eval arc-easy.decide.jsonl boolq.decide.jsonl` (defaults: rates 0.1-0.4, thresholds 0.5-0.9) |
| Raw output | [data/nxdb7/escalation-eval.json](data/nxdb7/escalation-eval.json) |

Fitted temperatures on the first halves: choice 1.34, yes_no 2.73 (the model is over-confident, most on yes/no).

## Results

**Escalation precision** (share of escalated answers that were wrong) at a fixed escalation rate. Escalating at
random would give 32.5 % (the error rate).

| Rate | Raw | Tempered | Tempered - raw, 95 % CI | Escalated (choice / yes_no), raw -> tempered |
|---|---|---|---|---|
| 10 % | 65.0 % | 65.0 % | -15.0 .. +10.0 pts | 20 / 0 -> 20 / 0 |
| 20 % | 60.0 % | 65.0 % | -2.5 .. +12.5 pts | 29 / 11 -> 35 / 5 |
| 30 % | 58.3 % | 56.7 % | -3.3 .. +5.0 pts | 39 / 21 -> 40 / 20 |
| 40 % | 48.8 % | 50.0 % | -3.8 .. +3.8 pts | 46 / 34 -> 44 / 36 |

AUROC of confidence for telling right from wrong answers: raw 0.748, tempered 0.755.

**Fixed threshold**: escalate everything below it.

| Threshold | Raw: escalated / precision / accuracy kept | Tempered: escalated / precision / accuracy kept |
|---|---|---|
| 0.5 | 20 / 65.0 % / 71.1 % | 33 / 66.7 % / 74.3 % |
| 0.6 | 52 / 53.8 % / 75.0 % | 77 / 50.6 % / 78.9 % |
| 0.7 | 69 / 52.2 % / 77.9 % | 117 / 46.2 % / 86.7 % |
| 0.8 | 90 / 50.0 % / 81.8 % | 149 / 40.3 % / 90.2 % |
| 0.9 | 127 / 43.3 % / **86.3 %** | 179 / 35.2 % / **90.5 %** |

## What this shows

* **Confidence-based escalation works**: escalating the least confident 10-30 % catches wrong answers at 1.8-2x the
  rate of random escalation (58-65 % vs 32.5 %). Kept.
* **A temperature does not choose better whom to escalate** at a fixed budget: every difference is inside its 95 %
  interval, and AUROC moves by 0.007. Temperature scaling is monotonic within one kind, so it can only reorder
  answers across kinds, and here that reordering is noise. Negative for ranking.
* **A temperature makes a threshold mean what it says.** With raw confidence, "accept at >= 0.9" keeps answers that
  are right only 86.3 % of the time (the model over-promises); with the stored temperatures the kept answers are
  right 90.5 % of the time, and at every tested threshold kept accuracy is at least the threshold. The price is
  more escalations (179 vs 127 of 200 at 0.9), which is what an honest 0.9 costs with a 0.5B model.
* So the policy is configured by a threshold on **tempered** confidence and refuses to run for a (model, kind)
  without a stored temperature unless the operator passes `--raw`. An operator who wants a fixed escalation budget
  instead can rank by either (same result) and pick the threshold from the eval's rate table.

## Limits

* One small model, two decision kinds, 100 held-out answers per kind. The fixed-threshold honesty result should be
  re-checked on each model before a threshold is trusted (`nxdb escalate eval` on that model's decisions).
* Escalation **benefit** (how often the larger model fixes the escalated answers, and at what cost) is NXDB-8:
  it needs a second model's answers on the same items.
* The temperatures in [data/nxdb7/temperatures.json](data/nxdb7/temperatures.json) are fitted on all 200 decisions
  per kind (choice 1.44, yes_no 2.33) and only apply to that model and prompt format.
