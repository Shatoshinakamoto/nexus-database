# Merge, Grow, Self-train and Distil with the store (NXDB-47, NXDB-48, NXDB-49)

Names follow `docs/roadmap/MODEL-BUILDING-TERMS-PLAN.md`: Build lane = Merge, Grow, Bundle, Bake, Carve; Train lane =
Train, Distil, Fuse, Heal, Self-train (old names stay as aliases). Files: `crates/nxdb/src/{growth_caps,lineage,selftrain,distil}.rs`.

## 1. Overview

* **growth_caps.rs**: the owner's two caps (parameter count, storage size) plus a free-disk floor, checked before any
  growth writes a byte. Same limits and 10 GiB default floor as nexus-engine `growth_limits.rs`.
* **lineage.rs (NXDB-47)**: `grow_depth` and `merge_linear` write a new model folder that keeps unchanged partitions
  by reference and records sources, method, weights, kinship and output root in `lineage.nxdbp`.
* **selftrain.rs (NXDB-48)**: guard-filtered training data for per-category adapters; each trained adapter stored as a
  signed, hash-chained, reversible generation, only under both caps and the wear budget.
* **distil.rs (NXDB-49)**: a teacher's verified answer stored as a page through the teach path, under the caps.

## 2. How it works

```mermaid
flowchart LR
  S[source model folders] -->|open + kinship| L[lineage.rs]
  L -->|shared partitions by root| O[new folder: model.nxdbp + lineage.nxdbp (+ written partitions)]
  C[growth_caps] --> L
  C --> T[selftrain.rs]
  C --> D[distil.rs]
  W[wear ledger] --> T
  W --> D
  G[guards + classifier scores] --> T
  G --> D
  T --> A[adapters/CAT/gNNNNN.nxdbp + .sig + log.jsonl]
  D --> P[store page via teach]
```

Lineage: depth grow maps new layer i to source layer j; the new `layers/lNNNNN.nxdbp` is the source's file named by
root, so only the schema (renumbered tensors, new offsets, `block_count`) is written. Linear merge: weights are
normalised; per element, equal bits in all sources are copied, otherwise `round(round_f32(sum w_i x_i))` with an f64
sum in source order and round-to-nearest-even; a non-finite result is an error. Quantised tensors must be
byte-identical in every source. Generation log: `selftrain/log.jsonl`, each entry holds `prev` and `hash`.

## 3. How it is secure

Caps and wear are checked before writes (NIST SC-5, CWE-400); sources are opened with strict schema checks and verified
chunk reads (SI-7, CWE-345); shared partitions are named by Merkle root and re-checked on open; kinship check (cosine
at least 0.8, the engine's measured threshold) refuses unrelated parents; no paths in records (CWE-22, CWE-200); child
safety guard must be on and fails closed on missing scores (owner D10); teach examples must match the edit log by text
hash; adapters are Ed25519-signed (IA-9) and the log is append-only (AU-10). No formal compliance is claimed.

## 4. How to use it

```rust
let caps = GrowthCaps::from_json(r#"{"max_parameters":70000000000,"max_storage_bytes":200000000000}"#)?;
let lim = Limits { caps: &caps, existing_bytes: 0, free_override: None };
grow_depth(&[src], &[DepthSeg{source:0,from:0,to:24}, DepthSeg{source:0,from:8,to:32}], dest, &lim)?;
merge_linear(&[a, b], &[0.5, 0.5], dest2, &lim)?;
let (model, lineage) = open_composed(dest, &[src])?;          // checks roots, then reads like any model
let prep = prepare("medicine", &examples, &guards, &scores, Some(store))?;
commit_generation(store, &prep, adapter_bytes, params, &round)?;   // refused past either cap or the wear budget
select_generation(store, "medicine", 1)?;                        // rollback; deletes nothing
let bytes = read_generation(store, "medicine", 1, &trusted_keys, cap)?;  // engine reload: verified + signed first
distil_answer(store, "a/b/c", question, answer, &teacher, &guards, &caps, &wear, None)?;
```
There is no CLI flag yet (not requested; the lead may add one line to `nxdb`).

## 5. Dependencies

No new dependency: serde, serde_json, sha2, ring (all pinned in Cargo.toml), libc (statvfs, already pinned). Live CVE
scan not run in this container; run `cargo audit` / `osv-scanner` on Cargo.lock.

## 6. Limitations and known risks

* A merge of two separate GGUF imports shares no partitions (the source SHA-256 is a partition attribute, so it is in
  every root): merge writes the full tensor bytes. Fix would be a format change (not done).
* Source models that are themselves composed cannot be sources yet (they need their own sources to open).
* TIES, widen, moe, Bundle, Bake, Carve not built (studied: `docs/research/nxdb49-build-from-existing.md`).
* Per-layer metadata arrays refuse a depth grow. A grown model is untrained at its seams: Heal before trusting it.
* Model hash is recomputed by streaming every partition once at build (reads, no writes).
* Windows free-space figure is not read (callers pass it; a floor with an unknown figure refuses).
* Real logits, training and before / after scores are engine / PC checks: PC-NXDB-47-1, 47-2, 48-1 (score before vs
  after one round, rollback restores the earlier score), 48-2 (teach-journal examples train a category adapter),
  49-1..3.

## 7. Troubleshooting

"unrelated to source 0": sources are not fine-tunes of one parent. "storage cap" / "parameter cap" / "kept free":
raise the cap or free disk. "wear budget": wait for the next UTC day or raise the rating. "child-safety guard is not
on" or everything dropped by the guard: the scorer returned no scores (fail closed). "chain is broken": the log was
edited; restore it, nothing is appended meanwhile.

Test evidence: unit tests in the four files (lineage 5, selftrain 3, distil 1, growth_caps 3); no HistoryTest folder
in this repo, measured numbers are in `docs/research/nxdb49-build-from-existing.md`.
