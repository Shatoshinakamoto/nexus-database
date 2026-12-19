# NXDB-44 / NXDB-45: declared `.nxm` / `.nexus` interop and heterogeneous bundles

Code: `crates/nxdb/src/nxm_interop.rs`, `crates/nxdb/src/hetero.rs`; CLI `nxdb nxm pack|verify|unpack`.
Evidence: `docs/research/nxdb44-45-polyglot-hetero.md` (no HistoryTest folder in this repo).

## 1. Overview
- NXDB-44: an NXDB partition / model folder becomes a **declared component** of a `.nxm` v2.1 composite (one packed
  `file-set` blob, every member listed with SHA-256 and absolute offset in the JCS directory), and reads back
  byte-identical with the same folder root. A `.nexus` v1 file is readable as NXDB-style extents (name, layer, role,
  dtype, offset, length), read-only, with its layer-kind list.
- NXDB-45: an optional `kinds.json` sidecar (`nxdb-kinds-v1`) per model (family, modality, executor, role, per-layer kind),
  `pick_executor` (from catalog fields only), and bundles (`bundle.json`, `nxdb-bundle-v1`): many models of one family
  (sizes, adapters) or of several families in one store, writable as one `.nxm` with one component per model.

## 2. How it works
`.nxm` layout: page 0 (legacy v2 header + locator slot A) | SEG 0 | blob per distinct folder (4096-aligned, members
back to back) | canonical JSON directory | zero padding (+65,536 zero bytes if the tail would hold a ZIP end record).
Folder root = SHA-256 over `name 0x00 member-sha256 0x0a` for sorted members. Executor rule (first match):
recurrent layer (or recurrent family when no layer list) -> `mamba_hybrid`; ternary or `.nexus` source ->
`native_nexus`; else `standard_proxy`. `fourth_mode` is never picked (owner's choice).

## 3. How it is secure (plan 2.10: declared structures only, no hidden second format)
| Control | Standard |
|---|---|
| File must end at the declared end: no hidden tail | CWE-434, CWE-502, UNX-SR-02 |
| Every undeclared byte (padding, page-0 filler, tail guard) is zero and bounded | CWE-436 |
| Unaligned / overlapping / out-of-bounds extents, segments 1..7 non-empty: refused | CWE-190, CWE-787, UNX-SR-01 |
| Unknown component format, linked blobs, bindings / pipelines / licences / tag records: refused, not skipped | CWE-20 |
| Directory hash checked before parse; strict canonical form (parse, re-encode, compare); unknown keys refused; caps | CWE-345, CWE-400 |
| Member names allow-listed (depth <= 2, `.nxdbp` with partition magic or <=1 MiB `.json`); no links | CWE-22, CWE-59, CWE-434 |
| Blob SHA-256, RFC 6962 chunk-tree root and every member SHA-256 checked; unpack = temp folder + rename, no overwrite | NIST SI-7, CWE-367 |
| Sidecar must agree with the model's tensors; executor must fit layer kinds | CWE-693 |
| `.nexus`: manifest hash before parse, aligned non-overlapping tensors, zero padding, no tail, read-only handle | CWE-345, CWE-434 |
Not proven: origin (unsigned here; signatures are the engine's layer). Formal compliance needs assessment.

## 4. How to use it
```
nxdb nxm pack 11111111-2222-3333-4444-555555555555 out.nxm llama-s=./store/llama-s qwen2-s=./store/qwen2-s
nxdb nxm verify out.nxm
nxdb nxm unpack out.nxm llama-s ./restored-llama-s
```
Rust: `pack_folders`, `NxmFile::open/verify/unpack_component/read_member`, `NexusView::open/layer_extents/read_extent`,
`hetero::{derive_kinds, write_sidecar, pick_executor, bundle_add, bundle_check, bundle_to_nxm, bundle_pick}`.

## 5. Dependencies
None new (serde, serde_json, sha2 already pinned). No CVE lookup was needed or run for new packages.

## 6. Limitations and known risks
- Spec/engine drift: the spec text puts `reserved_zero` at locator bytes 88..96 and a u32 `flags`; the engine's
  `composite_v21.rs` writes `logical_eof` there and u16 `minor_version` + `flags`. This module follows the engine code.
  **The engine has not loaded these files** (PC-NXDB-44-1).
- Reader accepts only unsigned, single-generation files with `nxdb-folder-v1` components, packed blobs; engine-edited
  composites (extra generations, licences, signatures) are refused by design.
- `.nexus` has no per-tensor hash: `read_extent` is unchecked; `verify_payload` is the only integrity check.
- `.nexus` is read as a view only; no `.nexus` -> NXDB tensor conversion is built (needs an NXDB-60 source kind).
- The executor accuracy set is labelled from the documented rules, so it checks the function against the rules, not
  against what the engine would actually choose.

## 7. Troubleshooting
"hidden tail" / "undeclared region": the file has bytes the header does not account for; do not load it.
"unknown component format": the composite holds something other than NXDB folders. "kinds record does not match":
the sidecar was written for another model; delete it and run `derive_kinds`. Test evidence: see the research page.
