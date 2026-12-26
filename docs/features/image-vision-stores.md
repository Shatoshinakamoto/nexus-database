# Image generation stores and vision inputs (NXDB-41, NXDB-42)

Modules: `crates/nxdb/src/safetensors.rs`, `imagegen.rs`, `vision.rs`. Measurements: `docs/research/nxdb41-42-image-vision.md`.

## 1. Overview
Diffusion and vision models ship as safetensors. This feature imports them (and LoRA / style / edit adapters, and
diffusers folders) into NXDB partitions byte for byte, picks an adapter from a prompt, caches latents, frames and
vision-encoder outputs under content hashes, and looks images up by embedding. It never decodes an image and never
runs a model.

## 2. How it works
- `safetensors`: `import` validates the header, streams the file into ONE partition (`source/header` + one `t/<name>`
  extent per tensor) while hashing; `StPartition` reads one tensor with chunk verification, or `export`s the exact
  source file and compares SHA-256 with the one recorded. `nxdb convert export | tensor` read these partitions too; a
  partition made by `nxdb convert import` has another layout and is refused with a message that says so.
- `imagegen`: `KeyedCache` (one-segment `cache` partitions named by a 64-hex key, byte caps, oldest-first eviction);
  `GenCache` keys latents / frames by SHA-256 of (kind, model, prompt, seed, step|frame) and stores provenance (the
  prompt only as a hash); `AdapterStore` / `AdapterTable::pick` choose an adapter by keyword weight (rarer words weigh
  more; a tie or low score picks none); `import_diffusers` imports `model_index.json` plus an allow-list of component
  folders as one model folder and exports it back byte-identical.
- `vision`: `ImageStore` (content-hash id, magic sniff only), `EncoderCache` ((encoder id, image id) key),
  `EmbeddingIndex` (exact cosine scan, f32 or int8, saved as a partition).

## 3. How it is secure
Header caps (32 MiB, 65,000 tensors, 8 dims, 2^48 elements, 1 TiB file), checked arithmetic, offsets tile the data
exactly (inside the file, sorted, no gap, no overlap: CWE-20/190/787), dtype allow-list (CWE-1284), strict JSON, tensor
names never become paths (CWE-22), no pickle formats (`.bin .ckpt .pt` skipped: CWE-502), links never followed
(CWE-59), no overwrite, source re-read compared with the validated header (CWE-367), SHA-256 on import / export and
chunk checks on every read (NIST SI-7), byte caps and eviction (CWE-400, NIST SC-5), no image decoder (CWE-502/787),
keys and ids are hex hashes, bounded prompt / id lengths and charset (CWE-117). Formal assessment is still required.

## 4. How to use it
```rust
let rep = nxdb::safetensors::import(src, dest, &Limits::default())?;      // new partition
let mut p = StPartition::open(dest, &Limits::default())?;
let w = p.read_tensor("unet.block.weight", 64 << 20)?;                    // one tensor, verified
p.export(out)?;                                                           // byte-identical, hash-checked
let bytes = p.to_bytes(cap)?;                                             // same, in memory (runtime load)
let mut g = GenCache::open(dir, CacheLimits { max_entry_bytes: 8 << 20, max_total_bytes: 1 << 30 })?;
g.put_latent("sd21", prompt, seed, step, "F16", &[4, 64, 64], &bytes)?;
let id = ImageStore::open(root, 32 << 20, 100_000)?.put(&png_bytes, "camera")?;
```
No CLI command was added; the API is the surface (the runtime links the crate).

## 5. Dependencies
None new (serde, serde_json, sha2 already pinned). CVE check: no new third-party code; no live scan was run for this
change. Verify with `cargo audit` / `osv-scanner --lockfile Cargo.lock`.

## 6. Limitations and known risks
- Adapter routing is keyword based. On real prompts (NXDB-41, 2026-12-22: 40 Civitai LoRAs, 240 prompts) a plain `pick` is wrong more often than right; use `AdapterTable::pick_confident(prompt, 0.5, CONFIDENT_RATIO)` (83 % of picks right, 1 of 48 base prompts given an adapter) whenever an adapter is applied without the person choosing it. See research/nxdb41-42-image-vision.md.
- Adapter routing is keyword based: a prompt using a synonym the table lacks gets no adapter (88/100 correct, 0 wrong
  on the 20 no-style prompts; the 12 misses are synonyms or ties). Embedding routing would cost a model call; not built.
- Safetensors files with gaps or trailing bytes are refused (they cannot be rebuilt exactly).
- `ImageStore::count` scans the folder (fine for thousands, not millions; the full-store cap uses it).
- This crate proves byte identity of the weights. Equal pictures were proven with NEXUS Engine and Stable Diffusion 2.1
  (section 7). Wan2.1 was not run: the engine has no native runtime for it.
- Embedding scan is O(N*d); fine to about 10^6 vectors, an index (HNSW) would be a separate row if a measurement asks.

## 7. Troubleshooting and test evidence
"destination exists" means delete or choose another path (never overwritten). "dtype not allowed" means a sub-byte or
unknown dtype. "header too large / tensor count" raise `Limits` only for a source you trust. Evidence:
`docs/research/nxdb41-42-image-vision.md` (no HistoryTest folder in this repo); unit tests 17 in the three modules,
plus `tests/nxdb41_42_measure.rs` (`--ignored`).
Checks with real models, all passed, in the `HistoryTest/runs/` folder of nexus-engine:

| Check | Result | Run |
|---|---|---|
| PC-NXDB-41-1: SD 2.1 loaded from partitions against the runtime's own load | 0 differing bytes in 2 cases; in the cloud, then on a Windows PC | `2026-12-21_003903Z_runtime-nxdb41-sd-real_0b721be`, `2026-12-21_112038Z_runtime-nxdb41-sd_ab1f3f3` |
| PC-NXDB-41-2: 4 video frames (Text2Video-Zero on SD 2.1) from partitions | byte-identical | `2026-12-21_100658Z_runtime-nxdb41-video-resume_d3b3a20` |
| PC-NXDB-41-3: go on from step 15 of 20 with cached latents | byte-identical, 106 s instead of 334 s | the same run |
| PC-NXDB-42-1: SmolVLM-256M with cached image tokens | 16 of 16 answers identical, 0.4 ms instead of 1,543 ms per picture | `2026-12-20_212500Z_nxdb42-vision-cache_80d6b24` |
