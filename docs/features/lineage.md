# Merge, Grow, Self-train and Distil with the store (NXDB-47, NXDB-48, NXDB-49)

Names follow `docs/roadmap/MODEL-BUILDING-TERMS-PLAN.md`: Build lane = Merge, Grow, Bundle, Bake, Carve; Train lane =
Train, Distil, Fuse, Heal, Self-train (old names stay as aliases). Files:
`crates/nxdb/src/{growth_caps,lineage,lineage_evidence,selftrain,distil}.rs`.

## 1. Overview

* **growth_caps.rs**: the owner's two caps (parameter count, storage size) plus a free-disk floor, checked before any
  growth writes a byte. Same limits and 10 GiB default floor as nexus-engine `growth_limits.rs`.
* **lineage.rs (NXDB-47)**: `grow_depth` and `merge_linear` write a new model folder that keeps unchanged partitions
  by reference and records sources, method, weights, kinship and output root in `lineage.nxdbp`. A merge can also be
  kept as a **recipe** (NXDB-83): a few KB that name the sources and weights and the exact result, built when needed.
* **lineage_evidence.rs (NXDB-73)**: verified benchmark results beside the model they belong to, and the merged model
  next to its best source where the two values may be compared.
* **selftrain.rs (NXDB-48)**: guard-filtered training data for per-category adapters; each trained adapter stored as a
  signed, hash-chained, reversible generation, only under both caps and the wear budget.
* **distil.rs (NXDB-49)**: a teacher's verified answer stored as a page through the teach path, under the caps.

## 2. How it works

```mermaid
flowchart LR
  S["source model folders"] -->|"open + kinship"| L["lineage.rs"]
  L -->|"shared partitions by root"| O["new folder: model.nxdbp + lineage.nxdbp (+ written partitions)"]
  C[growth_caps] --> L
  C --> T[selftrain.rs]
  C --> D[distil.rs]
  W[wear ledger] --> T
  W --> D
  G["guards + classifier scores"] --> T
  G --> D
  T --> A[adapters/CAT/gNNNNN.nxdbp + .sig + log.jsonl]
  D --> P[store page via teach]
```

Lineage: depth grow maps new layer i to source layer j; the new `layers/lNNNNN.nxdbp` is the source's file named by
root, so only the schema (renumbered tensors, new offsets, `block_count`) is written. Linear merge: weights are
normalised; per element, equal bits in all sources are copied, otherwise `round(round_f32(sum w_i x_i))` with an f64
sum in source order and round-to-nearest-even; a non-finite result is an error. Quantised tensors must be
byte-identical in every source. Generation log: `selftrain/log.jsonl`, each entry holds `prev` and `hash`.

**Recipes (NXDB-83).** `nxdb lineage merge ... --recipe-only` checks the sources as a full merge does and streams the
blended tensors through the hash without writing them. The folder then holds only `lineage.nxdbp`: the sources by model
root, the weights, and the root and SHA-256 the merged model will have. `nxdb lineage materialize` builds the model from
the same sources and refuses when it does not reach that root. The recorded weights are used bit for bit, so
weights such as 0.1 and 0.3 give the same bytes on every machine.

**Results (NXDB-73).** `nexus-bench evidence` (nexus-engine) prints one JSON line per benchmark result whose signature it
verified. `nxdb lineage evidence` keeps such lines in the record of the model:

* A line with `model_sha256` belongs to the model with that file: the output or one of the sources. A line that names
  none of them is refused (`evidence_other_model`).
* A line without it counts for the model you name with `--subject`, and is shown with `file_checked: false`.
* The output is set beside its best source only for equal benchmark, version and run settings (which include the items).
  A row says which value is better by the benchmark's own direction.
* The results have a segment of their own in `lineage.nxdbp`, and the output's SHA-256 an attribute, so older programs
  still open the model.

## 3. How it is secure

Caps and wear are checked before writes (NIST SC-5, CWE-400); sources are opened with strict schema checks and verified
chunk reads (SI-7, CWE-345); shared partitions are named by Merkle root and re-checked on open; kinship check (cosine
at least 0.8, the engine's measured threshold) refuses unrelated parents, and parents that cannot be compared; no paths in records (CWE-22, CWE-200); child
safety guard must be on and fails closed on missing scores (owner D10); teach examples must match the edit log by text
hash; adapters are Ed25519-signed (IA-9) and the log is append-only (AU-10). No formal compliance is claimed.

| Threat | Control | Reference |
|---|---|---|
| A recipe from somebody else that builds another model than it names | the sources are checked by root before a byte is written, the weights must be positive, finite and sum to 1, and the built model must reach the recorded root and SHA-256; otherwise the new folder is removed | NIST SI-7, CWE-345, CWE-20 |
| A result credited to another model | a line that names a model file counts only for the model with that SHA-256; a line without one is shown as not checked | CWE-345 |
| Values that cannot be compared set side by side | equal benchmark, version and settings hash required | CWE-682 |
| Hostile evidence lines | 4 KiB a line, 256 results a model, a pattern or range for every field, whole numbers only, a known field given twice is refused, unknown fields are dropped; a stored entry is checked again when it is read | CWE-20, CWE-400, CWE-436 |

An evidence line is not signed itself. It is as good as whoever ran `nexus-bench evidence`, and it names the signed
record by SHA-256, so whoever has the record can check it again.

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
`merge_linear_with(.., &MergeOptions { soft_metadata: true })` lets same-parent sources differ in two allow-listed
metadata keys only, `tokenizer.chat_template` and `<arch>.context_length` (source 0's values are kept and the keys
are listed in the lineage field `metadata_from_first`); any other differing key (vocabulary, merges, rope, shapes) is
still refused with its name. `general.*` keys may always differ.

### CLI

```
nxdb lineage merge <new-dir> --source DIR --weight W [--source DIR --weight W ...] [--soft-metadata] [--recipe-only] [caps]
nxdb lineage materialize <recipe-dir> <new-dir> --source DIR [...] [caps]   # build the model a recipe names
nxdb lineage grow <new-dir> --source DIR [...] --seg SOURCE:FROM:TO [--seg ...] [caps]
nxdb lineage export <dir> <new.gguf> --source DIR [...]     # rebuild; refused unless it equals the recorded SHA-256
nxdb lineage show <dir> [--source DIR ...]                  # the record; with the sources, their roots are checked too
nxdb lineage evidence <dir> --file LINES|- [--subject output|source:N]      # keep benchmark results with the model
nxdb lineage kinship <dir-a> <dir-b>                        # are these two models fine-tunes of one parent?
caps: --max-parameters N, --max-storage-bytes N, --min-free-bytes N (default 10 GiB)
```

| Flag | Type | Default | Meaning / security |
|---|---|---|---|
| `--source DIR` | path, 1..8 | none | source model folders in lineage order; each is root-checked (NIST SI-7) |
| `--weight W` | f64 > 0 | none | one per source (merge); normalised to sum 1 |
| `--seg S:F:T` | u32 triple | none | grow: layers [F, T) of source S, in output order |
| `--soft-metadata` | switch | off | merge only: allow chat template / context length to differ (allow-list, CWE-20) |
| `--recipe-only` | switch | off | merge only: write the recipe, not the model; the sources are needed again to build it |
| `--file LINES` | path or `-` (stdin) | none | evidence: JSON Lines from `nexus-bench evidence`; nothing is kept unless every line is taken |
| `--subject WHO` | `output`, `source:N` | none | evidence: the model that lines without `model_sha256` are about; N counts the sources from 0 |
| `--max-parameters`, `--max-storage-bytes` | u64 | no cap | the owner's growth caps (CWE-400) |
| `--min-free-bytes` | u64 | 10 GiB | free-disk floor; lowering it risks filling the disk |

Exit codes: 0 ok, 1 refusal or error (message on stderr, no paths of other users), 2 usage.

Example (NXDB-49-1): `nxdb lineage merge m --source instruct --weight 0.5 --source base --weight 0.5`, then
`nxdb lineage export m m.gguf --source instruct --source base`.

A recipe, built later and measured (`nexus-bench` is in nexus-engine):

```sh
nxdb lineage kinship instruct base                          # stop here when `compatible` is false
nxdb lineage merge recipe --source instruct --weight 0.7 --source base --weight 0.3 --recipe-only
nxdb lineage materialize recipe merged --source instruct --source base
nxdb lineage export merged merged.gguf --source instruct --source base
nexus-bench evidence results/ --model-file merged.gguf | nxdb lineage evidence merged --file -
nxdb lineage show merged | jq .evidence_comparison
```

`kinship` answers `{model_a_root, model_b_root, cosine, tensors, min_cosine, compatible, ...}`. `compatible` asks the
checks of the merge itself, so it is true only for a pair that a merge takes. `soft_metadata_keys` names what a merge takes
only with `--soft-metadata`, and `refused_because` holds the merge's own message when it is false.

`show` answers `{lineage, output_sha256, results, evidence_comparison, sources_checked}`, `evidence` answers
`{taken, results, evidence_comparison}`.

## 5. Dependencies

No new dependency (`serde_json` is built with `float_roundtrip` since 2026-12-26, so that the shares of a recipe are read back
exactly and the same model comes out): serde, serde_json, sha2, ring (all pinned in Cargo.toml), libc (statvfs, already pinned). Live CVE
scan not run in this container; run `cargo audit` / `osv-scanner` on Cargo.lock.

## 6. Limitations and known risks

* A merge of two separate GGUF imports shares no partitions (the source SHA-256 is a partition attribute, so it is in
  every root): merge writes the full tensor bytes. Fix would be a format change (not done).
* The kinship check compares `attn_output.weight` and `ffn_down.weight` stored as F32, F16 or BF16. Compressed
  (quantised) files cannot be compared, so they are refused: combine the F16 or BF16 files and compress the result.
* Source models that are themselves composed cannot be sources yet (they need their own sources to open). A recipe
  cannot be opened or exported: build it first.
* A recipe saves disk, not time: making it reads every source once, and building it again reads them once more.
* Models merged or grown before 2026-12-26 have no `output_sha256` in their record, so a line that names the output's
  file cannot be placed (`evidence_other_model`). Build the model again, or give lines without a file and
  `--subject output`.
* Training data, generations and the distilled answers (`selftrain.rs`, `distil.rs`) are library functions. There is no `nxdb`
  command for them: the engine that trains the adapter calls `prepare`, `commit_generation` and `select_generation`.
* TIES, widen, moe, Bundle, Bake, Carve not built (studied: `docs/research/nxdb49-build-from-existing.md`).
* Per-layer metadata arrays refuse a depth grow. A grown model is untrained at its seams: Heal before trusting it.
* Model hash is recomputed by streaming every partition once at build (reads, no writes).
* Free space is read with `statvfs` on Unix and `GetDiskFreeSpaceExW` on Windows. On other systems it is unknown, and a
  floor with an unknown figure refuses.
* Real logits, training and before / after scores are engine / PC checks: PC-NXDB-47-1, 47-2, 48-1 (score before vs
  after one round, rollback restores the earlier score), 48-2 (teach-journal examples train a category adapter),
  49-1..3.

## 7. Troubleshooting

"unrelated to source 0": sources are not fine-tunes of one parent (`nxdb lineage kinship` tells before a merge).
"cannot tell whether source N is related": no tensor could be compared, most often because the files are compressed; use
the F16 or BF16 files. "this folder is a recipe": run `nxdb lineage materialize` first. "the merged model is not the one
the recipe names": other sources than the recipe's, or a damaged one. `line 2: bad_evidence_line`: the second line is
not one that `nexus-bench evidence` prints. `evidence_needs_subject`: a line names no model file; add `--subject`.
`evidence_other_model`: the line is about a model that is neither the output nor a source. "storage cap" / "parameter cap" / "kept free":
raise the cap or free disk. "wear budget": wait for the next UTC day or raise the rating. "child-safety guard is not
on" or everything dropped by the guard: the scorer returned no scores (fail closed). "chain is broken": the log was
edited; restore it, nothing is appended meanwhile.

Test evidence: `cargo test --locked -p nxdb --lib lineage` (16 tests: merge, grow, recipes with three fixed roots for F32,
F16 and BF16, refused sources before a byte is written, evidence lines against the shared examples of nexus-engine in
`tests/data/nexus-bench-evidence-vectors.json`), `--test lineage_cli` (the whole flow above on the command line), selftrain
3, distil 1, growth_caps 3. No HistoryTest folder in this repo; measured numbers are in
`docs/research/nxdb49-build-from-existing.md`.
