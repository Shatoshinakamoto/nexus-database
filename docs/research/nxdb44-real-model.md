# NXDB-44 on real models (2026-12-20)

Done-when of row NXDB-44: "NXDB -> `.nxm` component -> NXDB byte-identical with the same Merkle root; nexus-detect
reports it as declared, not polyglot; the runtime loads a model from it with identical logits". The first two parts
were met on 2026-12-19 (synthetic fixtures, engine test `nxdb_written_nxm.rs`). This page covers the third part and
PC-NXDB-44-2 (a real `.nexus`), both run in the cloud; no PC was needed.

## How the runtime loads it

nexus-engine `direct_load::open_nxm_nxdb_model(nxm, component, cache_root, opts)` (engine 80d6b24e9):
`NxmFile::open` (this crate's strict reader) -> unpack the `nxdb-folder-v1` component once into
`cache_root/<folder root>.nxdbm` (blob, chunk tree and member hashes checked before the rename) -> `open_nxdb_model`
(zero-copy partitions, every chunk verified). A later open re-hashes the cached folder and refuses a changed one.

The copy is one model's size on disk. Reading members in place would need 4 KiB-aligned members inside the packed
blob (`pack_folders` writes them back to back); not built: no measured need yet.

## Results (release build, cloud, 8 tokens each)

| Model | GGUF bytes | `.nxm` bytes | pack | first open (unpack + verify + load) | cached open (rehash + load) | logits vs GGUF |
|---|---|---|---|---|---|---|
| Qwen2.5 0.5B Instruct Q8_0 (dense) | 675,710,816 | 676,634,624 | 4.36 s | 2.88 s | 1.26 s | bit-identical |
| Granite 3.1 1B-A400M Q8_0 (MoE) | 1,422,239,776 | 1,425,121,280 | 9.43 s | 5.93 s | 2.60 s | bit-identical |
| Granite 4.0-H 350M Q8_0 (Mamba-2 hybrid) | 366,195,616 | 368,263,168 | 2.44 s | 1.69 s | 0.71 s | bit-identical |

Tamper checks in the same test: a flipped byte in the cached `model.nxdbp` is refused at the next open; a flipped
byte in the middle of the `.nxm` is refused at unpack and nothing is published; a missing component is refused.

## PC-NXDB-44-2: a real `.nexus` through `NexusView`

nexus-ollama `compile_gguf` (policy `q8_0`) of the same three GGUFs, opened by the engine (`NexusFile::open`) and by
`NexusView::open`: every tensor's bytes equal (Qwen 291 tensors / 669,763,072 B; Granite MoE 2,474 / 1,418,190,016 B;
Granite-H 402 / 362,624,768 B), one layer kind per manifest layer (24 / 24 / 32), payload SHA-256 verifies, and a
flipped payload byte makes `verify_payload` return `Some(false)`.

Evidence: nexus-engine `HistoryTest/runs/2026-12-20_205040Z_nxdb44-real-models_5263e10` (test
`crates/nexus-runtime/tests/nxdb_nxm_real.rs`, `NEXUS_REAL_NXDB_GGUF=<gguf>`). Models are not committed.
