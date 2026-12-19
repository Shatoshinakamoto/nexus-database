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
