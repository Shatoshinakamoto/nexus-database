# Native model schema: a model converted into keyed records (`nxdb model`; NXDB-60a)

## 1. Overview

Owner ask 2026-12-13 08:54Z: NXDB must **truly convert** models into its own database-driven format, so a runtime
pulls exactly what it needs by key instead of loading a model file. Before this row, `nxdb gguf import` (TWL-4) only
packed a GGUF into partition segments and kept the GGUF header as the description: storage, not conversion.

`nxdb model import` is the first real converter (plan section 2.12, row NXDB-60). It reads a GGUF and writes a
**model folder** (`nxdb-model-v1`) in which NXDB itself knows what every piece is:

* the **schema** record: family, layer count, and for every tensor its kind (`layer`, `global` or `rows`), block
  number, role, element type, shape, size and the partition that holds it;
* the **metadata** record: every GGUF key with its type and exact value (floats as their bit patterns, so nothing is
  rounded);
* **one partition per transformer block** (`layers/lNNNNN.nxdbp`), so a layer is read as a unit;
* **one segment per MoE expert**: a stacked expert tensor (`ffn_*_exps`) is split into `<role>/eNNNN` segments, so a
  runtime can read only the experts the router chose;
* **row tables** (`rows.nxdbp`): token embeddings and per-layer embeddings, stored as tables read by row id with
  64 KiB chunks, so one token's row is read and checked without touching the rest of the table;
* the source's **padding bytes** and hash, so `nxdb model export` rebuilds the source file byte for byte and proves
  it with SHA-256. A model run from NXDB therefore gives the same logits as the source by construction.

`nxdb model import` takes GGUF only. Other files (safetensors, `.nxm`, `.nexus`, `.dbrt`, ONNX and more) go through
[`nxdb convert`](convert.md), which stores each tensor in one partition instead of this folder schema. NEXUS Engine opens a
model folder for inference (`open_nxdb_model` in its `direct_load.rs`, NXDB-50).

## 2. How it works

```mermaid
flowchart LR
  G[model.gguf<br/>untrusted] -->|parse header with caps<br/>hash whole file| S[schema + metadata<br/>+ padding]
  G -->|copy bytes, never interpret| L[layers/l00000..lN.nxdbp<br/>one per block, experts split]
  G --> R[rows.nxdbp<br/>token / per-layer embeddings]
  G --> X[globals.nxdbp<br/>output norm, head]
  S --> M[model.nxdbp]
  M & L & R & X -->|verify every chunk| E[export: rebuilt GGUF<br/>SHA-256 = source]
  R -->|row id| K[keyed row read<br/>only its chunk read and checked]
```

* **import** hashes the source, parses only the header (bounded reader), classifies each tensor (`token_embd.weight`
  and `per_layer_token_embd.weight` with 2+ dimensions become row tables; `blk.N.*` go to block N; the rest are
  global), reads the padding between tensors, then writes one partition per group, the schema partition last. The
  new folder is removed if anything fails.
* **export** opens the folder (every record verified, schema checked strictly), rebuilds the GGUF header from the
  records, streams padding and tensors in source order while hashing, and publishes the file only if size and SHA-256
  equal the source's.
* **verify** runs the same rebuild into a hashing sink: it proves the folder rebuilds the source exactly while writing
  nothing (the check a peer or server runs on a model it was given).
* **row** opens a row table once and reads rows by id: each read touches only the chunk(s) holding the row and checks
  them against their SHA-256 before returning bytes. Rows are the outermost dimension (ggml order), so a row is
  contiguous.

Format: [files/nxdb-model.md](../files/nxdb-model.md).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Hostile GGUF header (huge counts, lengths, nesting) | Bounded reader: header 512 MiB, strings 16 MiB, arrays 16 Mi items, nesting depth 2, 1 Mi keys, 65,535 tensors, 4 dims, 2^48 elements, 100,000 layers, 4,096 experts; checked arithmetic | CWE-400, CWE-190 |
| Tensor bytes outside the file or overlapping | Every tensor must be aligned, inside the data area, in order, without overlap; unknown element types are refused (their size is unknown) | CWE-787, CWE-20 |
| Path tricks through tensor names or schema | Tensor names allow-listed (`[A-Za-z0-9._:+-]`, no `/`); partition paths come from a fixed pattern (`globals.nxdbp`, `rows.nxdbp`, `layers/lNNNNN.nxdbp`), never from free text | CWE-22 |
| Changed weights in a model folder | Every chunk is SHA-256 checked on read; export and verify compare the rebuilt file's hash with the source's and publish nothing on a mismatch | NIST SI-7, CWE-345 |
| Rounded metadata changes a model's behaviour | Floats kept as bit patterns, booleans as their byte; display decodes them but never stores the decoded value | CWE-681 |
| A row read that straddles rows | Row tables must have 2+ dims and a size that splits evenly into rows; row ids are range-checked | CWE-682, CWE-129 |
| Overwriting a file or folder | Import refuses an existing folder; export publishes no-clobber from a temp file | CWE-73 |
| Weights leaking into logs | Reports print names, sizes and hashes only; `model row` prints a row's SHA-256, never its bytes | CWE-532 |

Licences are not changed by conversion: never commit or share converted copies of weights whose licence forbids it
(for example TwIL-8B, webAI Non-Commercial 1.0).

## 4. How to use it

```sh
nxdb model import qwen2.5-coder-1.5b-instruct-q4_k_m.gguf ~/models/coder-nxdb
nxdb model show ~/models/coder-nxdb                     # family, layers, kinds, types, row tables
nxdb model show ~/models/coder-nxdb --metadata          # every GGUF key, floats decoded, arrays as type + length
nxdb model show ~/models/coder-nxdb --tensors           # every tensor record
nxdb model verify ~/models/coder-nxdb                   # rebuilds in a hashing sink, writes nothing
nxdb model row ~/models/coder-nxdb token_embd.weight 0 151643 151645   # keyed reads, hashes and microseconds
nxdb model export ~/models/coder-nxdb coder-copy.gguf   # byte-identical file, or nothing
nxdb model import big.gguf /data/big-nxdb --wear-ledger "$HOME/.local/state/nxdb/wear.json" --enforce-wear
```

## 5. Dependencies

No new dependency: `serde` / `serde_json` and `sha2` as pinned in `crates/nxdb/Cargo.toml` (OSV check 2026-12-12,
clean); element sizes come from `gguf::ggml_block` (TWL-4).

## 6. Limitations and known risks

* **This folder schema takes GGUF only.** Other formats are stored tensor by tensor with [`nxdb convert`](convert.md).
* **Loading is not faster by itself.** NEXUS Engine loads model folders with the same logits (NXDB-50), but the folder
  proves conversion and keyed reads, not faster inference; the comparison with a memory map is NXDB-61.
* **A verified row read costs more than a memory-mapped one.** Measured on the 1.5B model below: about 54 us per row
  (one 64 KiB chunk read and hashed) against about 0.5-0.9 us to read the same row straight from the GGUF in the page
  cache, which checks nothing. Fine per decoded token, costly for long prompts. NXDB-61 has to close this (a bounded
  cache of verified chunks, prefetch by token id, or smaller row chunks) before it can beat the memory-mapped path.
* The tokenizer and chat template are stored inside the metadata record, not yet as their own `vocab` / `template`
  records (plan section 2.12).
* Element types without a known block size are refused rather than guessed.

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `tensor X: element type N is not supported yet` | a GGUF element type NXDB has no size for | Convert with a supported quantisation, or add the type to `gguf::ggml_block` with a test |
| `tensor name ... is not allowed or repeated` | a name with characters outside the allow-list, or twice | The file is malformed or hostile; get it from its source again |
| `destination exists; refusing to overwrite` | the output path is taken | Pick a new path |
| `rebuilt bytes do not match the source SHA-256` | a record changed after import | Re-import from the source; run `nxdb verify` on each partition to find which one |
| `no lookup table named X` | the name is not a row table in this model | `nxdb model show DIR` lists `row_tables` |
| `table is not row-shaped` | a damaged or hand-edited schema | Re-import |

## 8. Test evidence

* Unit tests (`cargo test --release -p nxdb`): `model::tests::a_gguf_becomes_records_and_comes_back_byte_identical`
  (synthetic GGUF with metadata of every kind, padding bytes, a row table, globals, two blocks and a 4-expert stacked
  tensor: byte-identical export, rebuild check, keyed rows equal the source rows, float display),
  `a_changed_stored_byte_stops_the_export` (no file published, rebuild check fails),
  `hostile_inputs_are_refused` (unknown element type with nothing left behind, existing destination, partition paths
  and tensor names outside the allow-lists, metadata values that do not fit their type, arrays nested too deeply).
* Real model, 2026-12-13 (cloud, 4 cores, while a model evaluation used about 3.4 of them):
  Qwen2.5-Coder-1.5B-Instruct Q4_K_M GGUF (1,117,320,768 bytes, SHA-256 `cc324af0...933bb046`) became 31 partitions
  (28 blocks, globals, rows, schema; 336 layer tensors, 2 global, 1 row table of 151,936 rows x 864 bytes, 26
  metadata keys) in 4.1 s at 42.7 MiB peak RSS; the folder is 1,118.5 MB (+0.1 %). `nxdb model verify` rebuilt the
  file in 2.0 s with the source's exact SHA-256. 1,000 random keyed row reads: p50 about 54-56 us, p90 61-69 us; all
  1,000 rows equal the GGUF's bytes. Results in [research/nxdb60-model-schema.md](../research/nxdb60-model-schema.md).
