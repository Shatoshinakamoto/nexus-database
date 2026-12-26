# Partition files, signatures and GGUF split/join (NXDB-10, NXDB-10b, TWL-4)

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

Per-chunk compression (audit 2026-12-19 item 14, opt-in): `PartitionWriter::set_codec(Some(Codec::Zstd(level)))`
compresses each chunk of the segments added next. The segment gets the attribute `codec=zstd` (inside the segment
leaf, so it is covered by the partition root) and a `frames` list: one `{n, z, h}` per chunk (stored bytes, zstd or
raw, SHA-256 of the stored bytes with domain tag 0x04). `chunks` and `root` stay the hashes of the UNCOMPRESSED bytes,
so `read_range` / `copy_segment` return exactly what a raw segment returns. A read checks the frame hash, decodes with
the exact chunk length as the ceiling, then checks the chunk hash. Compressed segments cannot be memory-mapped
(`VerifiedMap` refuses them) or read lazily (`lazy_segment` refuses). Measured gains: document text 87 %, f16 weights
24 %, Q8 weights 1-2 % (not worth it) ([research](../research/nxdb-chunk-compression.md)).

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

The root alone does not prove **who** made the file: anyone who can edit it can recompute the hashes. **Signatures
(NXDB-10b)** add that: `nxdb sign` writes a detached Ed25519 signature over the root into `<file>.sig`, and
`nxdb verify --sig` accepts it only for a public key the reader lists (`--trust` / `--trust-file`). Format and key
files: [files/nxdb-partition-signature.md](../files/nxdb-partition-signature.md).

| Control | What it stops | Standard |
|---|---|---|
| Ed25519 (RFC 8032) over a domain-separated message: format tag, root, signing time, label | forged origin; a signature made for another NEXUS file type replayed here | NIST SI-7, IA-9; FIPS 186-5; CWE-345, CWE-347 |
| Deny by default: only listed public keys; strict lowercase hex, one spelling per key | a valid signature from an unknown key being accepted | NIST AC-3, IA-9 |
| Signed root compared with the root recomputed from the manifest, before and after the full chunk check | a signature moved onto other content | CWE-354 |
| Signing time more than 5 minutes ahead refused | back-dating tricks with far-future times | NIST AU-8 |
| Key file `nxdb-signing.key`: PKCS#8, created with `create_new`, mode 0600 (Unix) or owner-only ACL (Windows); a key folder made here is 0700; symlinks, files over 4 KiB, keys owned by another account and (Unix) keys that others can read or change refused (`key_not_private`), asked of the open file; the private key is never printed | key theft or key swap by another local account | CWE-59, CWE-276, CWE-367, CWE-522, CWE-732, NIST SC-12 |
| `nxdb sign` reads and checks the whole file before it signs; a damaged one gets no signature (`damaged_partition`) | your signature vouching for content that is already broken | CWE-354, NIST SI-7 |
| `nxdb verify`, `sign` and every check of a whole file also look at the bytes that belong to no segment: they must be zero | data that someone put between or behind the segments and that no hash covers (added zeros are not reported) | CWE-354, NIST SI-7 |
| `nxdb verify` without `--sig` says `signature_checked: false` and what was not checked; trust options without `--sig` are refused | an `ok` about the bytes read as proof of who made them | CWE-347 |

Compressed segments (CWE-409, NIST SI-7): the stored frame's SHA-256 is checked before the decoder sees it; the
decoder may write at most the chunk's length and must write exactly that; the result must match the chunk hash. The
manifest check refuses a codec other than `zstd`, frames without a codec or a codec without frames, a raw frame whose
size differs from its chunk, a zstd frame larger than the chunk plus a small margin, and frames that run past the end
of the file. `codec` is reserved: callers cannot set it as an attribute. zstd is built without its legacy decoders.
Old nxdb builds refuse compressed manifests (unknown `frames` field) instead of misreading them.

Keys can be revoked: `nxdb verify` takes `--revoke HEX` and `--revoke-file FILE`, and a revoked key is refused even when
it is on the trust list. Not covered yet: an expiry date for keys, and signatures inside the partition file itself (the detached file keeps the partition format unchanged and allows
several signers).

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
# signatures: make (or load) this machine's key, sign, and check with the publisher's public key
nxdb key ~/.config/nxdb/keys                      # prints {"public_key": "...", "created": true|false}
nxdb sign model.nxdbp --key-dir ~/.config/nxdb/keys --label "owner-pc"   # writes model.nxdbp.sig
nxdb verify model.nxdbp --sig model.nxdbp.sig --trust <publisher public key hex>
```

From Rust: `nxdb::partition::{PartitionWriter, PartitionReader}`, `nxdb::gguf::{read_layout, import_gguf,
export_gguf, read_tensor}`, `nxdb::sign::{load_or_create_key, sign_partition, read_signature, verify_signature}`.

Zero-copy verified slices (`nxdb::partition_map::VerifiedMap`, audit 2026-12-19 item 15): `VerifiedMap::open(path)`
maps the partition read-only; `slice(segment, offset, len)` returns `&[u8]` borrowed from the page cache after every
chunk the range touches has had its SHA-256 checked once (a per-chunk bit remembers it); `recheck()` hashes every
verified chunk again. Warm reads run at unchecked-mmap speed, with each chunk hashed once instead of on every cache
miss ([research/nxdb-verified-map-bench.md](../research/nxdb-verified-map-bench.md)). Use it only for folders no other
principal can write (see section 6).

## 5. Dependencies

`serde =1.0.230`, `serde_json =1.0.157`, `sha2 =0.10.9` (pinned in `crates/nxdb/Cargo.toml`), and for signatures
`ring =0.17.14` (Ed25519 and OS randomness; latest stable; the same pin nexus-engine uses for EMB-14 packs) plus,
on Windows only, `windows-sys =0.61.2` for the owner-only key ACL. OSV checks on 2026-12-12: no advisories for any of
them or for the crates they pull in (`untrusted 0.9.0`, `getrandom 0.2.17`, build-time `cc 1.14.0`, full list in
SECURITY-LOG). Neither
`ring` nor `sha2` is a FIPS 140-3 validated module; a FIPS deployment would swap in a validated provider.
Compression: `zstd =0.14.5` (default features off), pulling `zstd-safe 8.4.0` and `zstd-sys 2.2.0+zstd.1.6.0` (C
library built by `cc`). OSV and cargo-audit on 2026-12-21: no advisories.

## 6. Limitations and known risks

- Signatures prove who signed, not that the content is good or allowed: a trusted key can sign a bad model. Keep
  the trust list short, and keep licence rules (no redistributing TwIL-8B weights) regardless of signatures.
- Keys do not expire, and nobody is told about a stolen key by itself: every reader has to add it to their revocation
  list (`--revoke`, `--revoke-file`) or take it off their trust list.
- Space: each segment starts on a 4096-byte boundary, so a split model is slightly larger than the GGUF (TwIL-8B:
  see [research/twil-8b.md](../research/twil-8b.md)). The importer reserves manifest space up front from the file
  size; `finish` fails cleanly if a hand-built manifest outgrows it.
- On filesystems without hard links (FAT, exFAT, some network shares) publishing falls back to check + rename, which
  has a small race window.
- The GGUF parser accepts versions 2 and 3 only. Unknown ggml types are copied but their size is not checked.
- Compression (accepted risk): the zstd decoder is C code that sees frame bytes after only a hash check, and anyone
  who can rewrite the manifest can choose those bytes. zstd's decoder is built for untrusted input and fuzzed
  continuously upstream; legacy-format decoders are compiled out. Compression is off unless a writer asks for it.
- `VerifiedMap` (accepted risk): a memory map shows later changes to the file. A chunk changed by another process
  after it was verified is only caught by `recheck()`, and a file truncated under the map ends the process (SIGBUS
  on Unix, access violation on Windows). Partitions are never edited in place by NXDB, so use it only on the
  caller's own owner-only model or store folders; for shared, removable or network folders use
  `PartitionReader::read_range` or lookup.rs, which copy and verify.
- Loading a model straight from a partition (no export) is NXDB-20 in nexus-engine; today the runtime loads the
  exported GGUF.

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `destination exists; refusing to overwrite` | the output path is taken | choose a new path or remove the old file yourself |
| `manifest needs N bytes; reserve more` | many segments or small chunks | use bigger chunks (`--chunk-kb`) |
| `integrity check failed: segment chunk K does not match its hash` | the file changed on disk or in transit | fetch or copy the partition again |
| `gguf: only versions 2 and 3 are supported` | very old GGUF | re-convert with a current llama.cpp `convert_hf_to_gguf.py` |
| `byte N of the file belongs to no segment and is not empty: something was added to the file` | bytes were written behind or between the segments. What nxdb reads from the file is still right | fetch or copy the partition again, or make it again from its source |
| `exported bytes do not match the source SHA-256` | partition damaged or edited | run `nxdb verify`, then re-import from the original |
| `signature check failed: untrusted_key` | the signer's public key is not in `--trust` / `--trust-file` | get the publisher's key from a trusted channel and add it |
| `signature check failed: bad_signature` | the signature file was edited (label, time, root, key) or belongs to another key | fetch the `.sig` again from the publisher |
| `signature check failed: root_mismatch` | the signature is for another version of the partition | fetch the matching partition or signature |
| `signature check failed: exists` | `sign` output path already exists | pass `--out` with a new path |
| `signature check failed: bad_key` | key file is not an Ed25519 PKCS#8 key, or (Windows) another account owns it | move it away and run `nxdb key` to make a new one |
