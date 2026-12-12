# Partition files and GGUF split/join (NXDB-10, TWL-4)

## 1. Overview

An NXDB **partition** is one file holding named, typed **segments**: weight extents, postings, vectors, graph data,
tables, caches, tool bundles and metadata. Each segment is cut into fixed-size **chunks** with a SHA-256 per chunk,
so any byte range of any segment can be read and checked on its own. The partition is the unit the placement planner
([storage-planner.md](storage-planner.md)) puts on RAM, NVMe, SSD or HDD, and the unit a peer can send.

The GGUF bridge splits a GGUF model into a partition, one segment per tensor, and joins it back. The join is
checked to be **byte-identical** to the source (SHA-256), so a model kept in NXDB gives exactly the same logits and
scores as the original file. This is row TWL-4 for TwIL-8B and the GGUF half of NXDB-20.

Why a small format of its own instead of nexus-engine's `.nxm` v2 container (the plan's first idea for NXDB-10):
this repository does not depend on nexus-engine. Plain `.nxm` v2 is 8 fixed segments; the `.nxm` v2.1 composite in
nexus-engine (`nexus-ollama` crate) already has Merkle roots and ranged verification, but pulling it in would bring
the whole Track 2 crate. A partition uses the same ideas (4096-byte alignment, chunk hashes, one root) in about 700
lines with no new dependency. The bridge in nexus-engine (NXDB-20) can read partitions directly or carry one as a
v2.1 composite component.

## 2. How it works

```mermaid
flowchart LR
  G[model.gguf] -->|nxdb gguf import| P[model.nxdbp]
  P -->|nxdb gguf export| G2[copy.gguf]
  G2 -. SHA-256 equal .- G
  P -->|nxdb cat / read_range| R[verified bytes of one tensor]
  P -->|nxdb verify| V[every chunk checked]
```

File layout (full spec: [files/nxdb-partition-format.md](../files/nxdb-partition-format.md)):

| Part | Content |
|---|---|
| Header (24 bytes) | magic `NXDBPRT1`, version 1, flags 0, manifest length |
| Manifest | JSON: format name, chunk size, segments (name, kind, offset, length, chunk hashes, root, attributes), partition root, attributes |
| Segments | each at a 4096-byte aligned offset, in manifest order, never overlapping |

Hashes: chunk leaf `SHA-256(0x00 || bytes)`; tree node `SHA-256(0x01 || left || right)` (an odd node is carried up);
segment leaf `SHA-256(0x02 || kind || 0 || name || 0 || length || segment root || attributes)`; partition root
`SHA-256(0x03 || tree root of segment leaves || chunk size || partition attributes)`.

Writing: segments stream into a temp file in the destination folder; the manifest is written last into space
reserved at the front, the file is synced, and it is published under the final name with a hard link that fails if
the name already exists.

GGUF split: the header parser reads only the GGUF header (key/values and tensor table), with caps. The partition
gets `gguf/header` (every byte before the first tensor) plus one `extent` segment per tensor, named
`tensor/<tensor name>`, spanning from its offset to the next tensor's offset (so GGUF alignment padding is kept).
Segment attributes record the ggml type, dims, GGUF offset and the tensor's exact byte size. Partition attributes
record `source_format=gguf`, `source_len`, `source_sha256`, `gguf.alignment` and `architecture`. Export joins the
segments in order while verifying every chunk and hashing the output, and keeps the result only if the hash matches.

## 3. How it is secure

Threat model: a partition or GGUF file can come from a download or a peer (STRIDE: tampering, denial of service);
destination paths come from the operator.

| Control | What it stops | Standard |
|---|---|---|
| Hard caps: manifest 64 MiB, 65,536 segments, names 256 bytes, 32 attributes of 1 KiB; GGUF header 512 MiB, strings 16 MiB, arrays 16 Mi items, nesting depth 2, 65,535 tensors, 4 dims, 2^48 elements | memory and CPU exhaustion from a hostile header | CWE-400, NIST SC-5 |
| Checked arithmetic on every offset, length and size | integer overflow into a wrong read | CWE-190 |
| Layout check: segments aligned, in bounds, in order, not overlapping; GGUF tensors in order, inside the file, not overlapping (using each type's block size) | out-of-bounds reads by later loaders | CWE-125, CWE-787 |
| Allow-lists: segment kinds, name characters `[A-Za-z0-9._/:+-]` with no `..`/empty parts/leading `/`, attribute key characters, no control characters in values, GGUF value types, ggml types for size checks | path traversal when names become file names, log injection | CWE-22, CWE-117, CWE-1284 |
| Per-chunk SHA-256 checked on every read; manifest roots recomputed on open | corrupted or swapped bytes reaching a model | CWE-345, NIST SI-7 |
| Domain-separated Merkle tree binding names, kinds, lengths, attributes and chunk size | renamed, re-typed or re-described segments passing as valid | NIST SI-7 |
| Export hashed and deleted on mismatch | a wrong model file under the final name | NIST SI-7 |
| New files only: `create_new` temp, sync, hard-link publish (no clobber); `cat --out` uses `create_new` | overwriting a user's file, check-then-act races | CWE-367, CWE-459 |
| Errors are one line with no file contents | information exposure | CWE-209 |

What this does **not** prove: who made the file. An unsigned partition is only internally consistent; anyone who can
edit the file can recompute the hashes. `TODO(security)`: Ed25519 signature over the root (NXDB-10b), reusing the
signed-pack scheme of nexus-engine EMB-14. Until then, compare the root or the `source_sha256` with a value from a
trusted place.

Licences: the tool moves bytes and does not change a model's licence. Do not commit or share partitions of weights
whose licence forbids it (TwIL-8B is under the webAI Non-Commercial License 1.0).

## 4. How to use it

```sh
cargo build --release -p nxdb        # -> target/release/nxdb
# pack any files as segments, list, verify, read a range
nxdb pack notes.nxdbp --seg table docs/readme README.md --seg extent blob/a data.bin
nxdb ls notes.nxdbp
nxdb verify notes.nxdbp
nxdb cat notes.nxdbp blob/a --offset 4096 --len 64 --out first64.bin
# GGUF: inspect, split into a partition, join back byte-identical
nxdb gguf info model.gguf
nxdb gguf import model.gguf model.nxdbp
nxdb gguf export model.nxdbp model-copy.gguf     # refuses unless the SHA-256 equals the source
sha256sum model.gguf model-copy.gguf
```

From Rust: `nxdb::partition::{PartitionWriter, PartitionReader}`, `nxdb::gguf::{read_layout, import_gguf,
export_gguf, read_tensor}`.

## 5. Dependencies

No new dependency. Uses `serde =1.0.230`, `serde_json =1.0.157`, `sha2 =0.10.9`, already pinned in
`crates/nxdb/Cargo.toml`; OSV check of these three on 2026-12-12: no advisories (see SECURITY-LOG).

## 6. Limitations and known risks

- No signature yet (see section 3); treat partitions from others like any download.
- Space: each segment starts on a 4096-byte boundary, so a split model is slightly larger than the GGUF (TwIL-8B:
  see [research/twil-8b.md](../research/twil-8b.md)). The importer reserves manifest space up front from the file
  size; `finish` fails cleanly if a hand-built manifest outgrows it.
- On filesystems without hard links (FAT, exFAT, some network shares) publishing falls back to check + rename, which
  has a small race window.
- The GGUF parser accepts versions 2 and 3 only. Unknown ggml types are copied but their size is not checked.
- Loading a model straight from a partition (no export) is NXDB-20 in nexus-engine; today the runtime loads the
  exported GGUF.

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `destination exists; refusing to overwrite` | the output path is taken | choose a new path or remove the old file yourself |
| `manifest needs N bytes; reserve more` | many segments or small chunks | use bigger chunks (`--chunk-kb`) |
| `integrity check failed: segment chunk K does not match its hash` | the file changed on disk or in transit | fetch or copy the partition again |
| `gguf: only versions 2 and 3 are supported` | very old GGUF | re-convert with a current llama.cpp `convert_hf_to_gguf.py` |
| `exported bytes do not match the source SHA-256` | partition damaged or edited | run `nxdb verify`, then re-import from the original |
