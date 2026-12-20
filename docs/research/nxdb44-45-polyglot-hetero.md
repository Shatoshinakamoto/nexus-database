# NXDB-44 / NXDB-45 measurements (2026-12-19)

Fixtures: synthetic tiny GGUFs and partition files written by the test helpers (no real model, no weights committed).

## Tests (cargo test -p nxdb --lib -- nxm_interop hetero): 11 passed, 1 ignored (the benchmark)
- NXDB folder -> `.nxm` -> folder: byte-identical members, same folder root, same model partition Merkle root; pack is
  deterministic; 3 folders with one duplicate share a blob; hostile cases refused (hidden tail, non-zero padding, ZIP
  end record, flipped directory bit, wrong magic, truncation, flipped blob byte, second locator slot, unknown format,
  extra pipelines, unknown key, linked blob, unaligned/overlapping blob, `../` and `.pkl` members, non-canonical JSON,
  foreign files, symlinks, overwrite).
- `.nexus` view: tensors and layer lists as extents; hidden tail, bad manifest hash, non-zero padding, truncation
  refused; payload digest checked or reported "not recorded".
- NXDB-45: an old `nxdb-model-v1` folder opens and exports byte-identical with no sidecar and with one (root unchanged);
  bad sidecars refused; bundle of 5 models / 3 families (two sizes + one adapter of llama): each model's root, exported
  GGUF bytes and a row read identical to its separate store; whole bundle packed as one `.nxm` (5 components) and every
  model unpacked with the same roots; a changed byte caught by `bundle_check`.
- Executor picking: 64 labelled requests (families x layer lists x sources x ternary, with and without a layer list):
  64/64 right. Caveat: labels follow the documented rule, so this is conformance, not independent accuracy.

## `.nxm` round trip cost (release build, 4-core shared box, warm page cache, 269.7 MB folder, 9 partitions)
overhead 12,288 B (0.0046%); folder_root hash-only 0.23 s; pack incl. self-check read-back 1.68 s; open 0.3 ms
(header + directory only); verify 0.61 s; unpack 0.82 s. Throughput is SHA-256-bound (~0.4-1.2 GB/s); cold-disk cost
not measured (PC check).

## Not built
Engine loading of the written file; `.nexus` -> NXDB tensor conversion; signing; multi-generation append; per-partition
sidecar records inside `model.nxdbp` itself (the sidecar stays outside nxdb-model-v1 so old stores and roots do not change).

## PC checks
- PC-NXDB-44-1: `nexus-ollama` `open_composite` + `verify_composite` on an NXDB-written `.nxm`; then nexus-detect reports
  "declared, not polyglot"; runtime loads a model from it with identical logits (needs NXDB-50).
- PC-NXDB-44-2: a real `.nexus` (compiled by nexus-ollama) opened by `NexusView`.
- PC-NXDB-45-1: executor choice on real catalog records from nexus-detect for the PC's models. PASSED 2026-12-20, 5/5 (MambaHybrid for qwen35, StandardProxy for the qwen2 GGUFs, NativeNexus for the ternary .nexus; archived on the PC pass).
