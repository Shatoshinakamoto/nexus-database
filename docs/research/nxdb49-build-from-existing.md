# NXDB-49: build and train from existing models (study, with the store-side pieces a measurement justified)

Date 2026-12-19. Sources used: only files in this repository and in the read-only nexus-engine checkout
(`docs/roadmap/MODEL-BUILDING-TERMS-PLAN.md`, `crates/nexus-runtime/src/grow_native.rs` doc comments). No outside
paper is cited: none was fetched and verified in this run, so none is quoted. Every number below is either from those
files (marked "engine") or measured here (marked "measured", fixture sizes, Linux CI container, debug build).

## Question

Can the store build a database model quickly from existing models (Merge / Grow, NXDB-47), Distil a teacher's checked
answers into store pages (the teach path), then heal with one short Self-train round (NXDB-48), and does that beat
its best source or the same compute spent training from scratch?

## What can be judged here, and what cannot

| Part of the claim | Judged here? | Result |
|---|---|---|
| Bytes written to build a grown model | yes (measured) | depth grow by reference writes 0 tensor bytes (NXDB-47 test: 5,152 of 5,152 tensor bytes shared); only schema, metadata and lineage (about 64 KiB manifest reserve each on a fixture) are written |
| Bytes written to build a merged model | yes (measured) | no saving: a linear merge of two separate GGUF imports writes 100 % of its tensor bytes (2,752 of 2,752 on the F32 fixture), because the source file's SHA-256 is a partition attribute and so part of every partition root; identical tensors in two imports never share a root. By reference helps only when the sources share partition files (a second import of the same GGUF, or layers of one model) |
| Deterministic merge equals a reference algorithm | yes (measured) | F32, F16, BF16 export bytes equal an independent reference (f64 sum, RNE rounding, identity rule), 3 of 3 types |
| Quality of the quick model vs best source and vs training from scratch | **no** | needs the engine's trainer, a real model pair and the LCB-style score; PC checks PC-NXDB-49-1..3 |
| Engine facts (not re-measured) | engine | copies stay within 1 % perplexity of the parent, mixed experts land between their parents, stacked layers are clearly worse until trained; unrelated parents (weight cosine 0.45) answered 0 of 8 probes, base vs fine-tune cosine 0.997 |

## Decision per piece (owner rule: build only what a measurement shows gains on a corner of the triangle)

* **Depth grow by reference: built (NXDB-47).** Bytes corner: 0 tensor bytes instead of a full copy. Accuracy is the
  engine's finding above: stacked layers need a Heal round before they are good, so the store records that the model is
  grown (lineage) and does not claim quality.
* **Linear merge: built, switchable accuracy is not an issue** (deterministic, exact for identical parts). Bytes corner:
  no gain over a copy today (see table); built because the lineage record, the kinship check, and the cap check are
  needed for any later merge path, and it gives the reference the engine's output is compared with (PC check).
* **TIES, widen, moe, Bundle, Bake, Carve: studied, not built.** TIES needs a trimmed task vector against a common
  base and a per-tensor sign election that only a runtime comparison can judge; widen and moe change tensor shapes and
  need a router that is untrained until healed; Bundle, Bake and Carve are engine-side containers or adapter bakes
  (MODEL-BUILDING-TERMS-PLAN rows). No measurement here shows a store-side gain, so no code (same standard as
  NXDB-58.30b).
* **Distil, store side: built (`distil.rs`).** A teacher answer that the engine's verifier accepted is stored as a
  page through the existing teach path. Measured: teach 5.29 ms, then the router retrieves the page in 0.355 ms
  (fixture store, debug build), against an engine-side teacher call that the store cannot measure (PC-NXDB-49-2). The
  gain claimed is tokens and time on the next similar question, and it is only a gain when the page is retrieved:
  the router matches adjacent word pairs, so "quince tree" found the page while "quince fruit" (both words present,
  not adjacent) did not. That is existing router behaviour (not changed here).
* **Heal and Self-train: store side built in NXDB-48; training stays engine-side.**

## What stays engine-side

Asking the teacher; the verifier ("checked"); content-classifier scores; training an adapter; before / after scoring;
real logits of a grown or merged model. Each is a PC check below.

## PC checks (not run here; no real model in this container)

* PC-NXDB-49-1: quick model (grow or merge from two real same-parent GGUFs) vs its best source, LCB-style score.
* PC-NXDB-49-2: tokens and seconds saved when distilled pages answer repeated questions instead of the teacher.
* PC-NXDB-49-3: quick model plus one Heal round vs the same compute training from scratch.
* PC-NXDB-47-1: logits of a depth-grown model read from the store equal nexus-runtime's own `grow` output for the same plan.
* PC-NXDB-47-2: logits of a linear merge read from the store equal nexus-runtime's merge output (the engine rounds in
  its own way; if it differs from the rule in lineage.rs, record the difference, do not change the rule silently).

## Cloud results (2026-12-22, Qwen2.5-0.5B, nexus-engine 8cf788721)

Tests in nexus-engine: `tests/nxdb49_heal_vs_scratch_real.rs`, `tests/nxdb49_distil_savings_real.rs`,
`scripts/research/nxdb49_quick_model.py`. Evidence in nexus-engine HistoryTest.

| Check | Result | Run |
|---|---|---|
| 49-3 heal vs best source vs scratch (LoRA rank 8, 40 steps x 4 x 96 tokens, held-out code files) | grown (24 -> 30 layers, 0 tensor bytes written) 4.90 -> 2.65; source 2.87 -> 2.45; random same shape 12.10 -> 11.32 | 2026-12-22_083548Z_runtime-nxdb49-heal-real (pass) |
| 49-2 distil savings (12 questions, 0.5B Q8 teacher, Qwen3Guard) | 12/12 stored, 0 refused; exact repeats 12/12 from store (0.35 ms vs 284 tokens / 26 s); paraphrases 0/12, 0 wrong pages | 2026-12-22_091357Z_runtime-nxdb49-distil-real (pass) |
| 49-1 base + Instruct merge 0.5/0.5 on LCB v6 easy 40 | Instruct 1/40, merge 0/40 (36/40 hit 1000 tokens) | 2026-12-22_084535Z_lcb-nxdb49-quick-model (partial) |

Reading: a grown model is a far better start than random weights (8.7 nats/token after the same round) but one
short round does not catch up with its source (0.20 behind). Distilled pages save every teacher token for repeated
questions; paraphrases miss because the router matches adjacent word pairs. Same-parent pairs: Qwen2.5 Coder-Instruct
vs Instruct have cosine 0.52 (the store refuses, KINSHIP_MIN 0.8), so 49-1 merges base with Instruct (cosine 0.9975).
The 1.5B pair on the PC is the real 49-1 score.

## PC results (2026-12-22, the owner's Windows PC, CPU only)

Evidence in nexus-engine HistoryTest.

| Check | Result | Run |
|---|---|---|
| 49-1 base + Instruct merge 0.5 / 0.5 at 1.5B on LCB v6 easy 40 (seed 1, greedy, 1000 tokens; answers made on the PC, graded in the cloud sandbox) | base 1/40 (2.5 %; all 40 answers cut at the limit); Instruct 14/40 (35.0 %, interval 22.13 to 50.49); merged 10/40 (25.0 %, interval 14.19 to 40.19). Merged minus Instruct -10.0 points (interval -22.5 to +2.5, not significant at 40 problems); merged minus base +22.5 points (interval +7.5 to +37.5). Both solved 8; merged alone 2; Instruct alone 6 | 2026-12-22_135016Z_lcb-nxdb49-quick-model-pc (pass) |
| 49-2 distil savings with a 7B teacher (Qwen2.5-Coder-7B-Instruct, 12 questions) | 12/12 stored, 0 refused; exact repeats 12/12 from the store in 1.04 ms in total instead of 115 teacher tokens / 236 s; paraphrases 0/12 (teacher 104 tokens / 229 s), 0 wrong pages | 2026-12-22_135016Z_runtime-nxdb49-distil-real-pc (pass) |
| 49-3 heal vs best source vs scratch at 1.5B (Qwen2.5-1.5B-Instruct grown 28 -> 35 layers, 0 tensor bytes written; LoRA rank 8, 40 steps x 4 x 96 tokens, held-out code files) | grown 5.07 -> 2.43; source 2.71 -> 2.24; random same shape 12.21 -> 11.15. Grown minus source +0.19, grown minus random -8.72; 91 minutes on the CPU | 2026-12-22_190406Z_runtime-nxdb49-heal-real-pc_0bc2a85 (pass) |

Reading of 49-1, which answers the first half of the question at the top: **no, the quick merged model does not beat
its best source.** A half-and-half linear merge of a tuned model with its untuned base lands between the two (25 %
against 35 % and 2.5 %). It keeps the chat behaviour (it stops by itself on 39 of 40 answers; the base model never
does), so it is far nearer the tuned source than the base, but nothing is gained on the score corner, and the bytes
corner shows no gain either (a merge writes all of its tensor bytes, see the table above). Decision under the owner's
rule (build only what a measurement shows gains): the linear merge stays as it is, a checked reference with lineage
and kinship records, and is not offered as a way to make a better model. A merge that could gain needs sources that
each add something the other lacks (two tunings of one base, with a trimmed task-vector rule such as TIES); the store
refuses the one such public pair tried (Coder-Instruct against Instruct, cosine 0.52), so that stays a study row.
Reading of 49-2: the saving for repeated questions holds with a real 7B teacher and grows with the teacher's cost
(236 s saved here against 26 s with the 0.5B teacher); paraphrases still miss, as in the cloud run.

Reading of 49-3, the second half of the question at the top: a model built quickly from an existing one is far better
than the same training from random numbers, at 1.5B as at 0.5B. It is **not** better than its source after the same
round (0.19 behind here, 0.20 in the cloud). With 49-1 this closes the question: in the forms measured, building from
existing models saves the start, not the training. Growing makes sense as the first step of further training.
