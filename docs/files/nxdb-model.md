# Model folder: `model.nxdbp`, `layers/lNNNNN.nxdbp`, `globals.nxdbp`, `rows.nxdbp` (`nxdb-model-v1`, NXDB-60a)

**What:** a model converted into NXDB's native model schema (plan section 2.12): keyed records a database-driven
runtime asks for, instead of a model file kept as it is. **Written by:** `nxdb model import`
(`crates/nxdb/src/model.rs`). **Read by:** `nxdb model export / verify / show / row`; later the runtime (NXDB-50,
61), the catalog (NXDB-59 members of kind `model`) and the server (NXDB-64). Feature page:
[features/model-schema.md](../features/model-schema.md).

## Folder

| Path | What | Chunk size |
|---|---|---|
| `model.nxdbp` | the schema, the metadata and the source's padding bytes (three `meta` segments) | 1 MiB |
| `layers/lNNNNN.nxdbp` | one partition per transformer block `N` (five digits): every `blk.N.*` tensor, one `extent` segment each, named by its role (`attn_q.weight`); a stacked MoE expert tensor becomes one segment per expert, `<role>/eNNNN` (four digits) | 1 MiB |
| `globals.nxdbp` | tensors outside the blocks (`output_norm.weight`, `output.weight`, rope tables), one `extent` segment each, named by the whole tensor name | 1 MiB |
| `rows.nxdbp` | lookup tables read by row: `token_embd.weight` and `per_layer_token_embd.weight` (when they have 2+ dims), one `table` segment each | 64 KiB (the format minimum), so one row read checks little more than the row |

Every file is an ordinary partition ([format](nxdb-partition-format.md)) with attributes `model_format` =
`nxdb-model-v1` and `source_sha256`; `model.nxdbp` also carries `family`. Each segment of a tensor carries attributes
`tensor` (the full GGUF name), `ggml_type` and `dims` (`AxBxC`), and `expert` for an expert segment. Because they are
partitions, `nxdb verify`, `nxdb ls` and `nxdb sign` work on each file.

## `model/json` (the schema)

Strict JSON (unknown keys refused), at most 64 MiB:

| Key | Type | Meaning |
|---|---|---|
| `format` | string | `nxdb-model-v1` |
| `family` | string or null | `general.architecture` of the source (`qwen2`, `llama`, `gemma3n`, ...) |
| `layers` | u32 | transformer blocks (highest `blk.N` + 1), at most 100,000 |
| `source.format` | string | `gguf` |
| `source.version` | u32 | GGUF version (2 or 3) |
| `source.bytes` | u64 | source file size |
| `source.sha256` | 64 hex | SHA-256 of the whole source file; export and verify must reproduce it |
| `source.alignment` | u64 | power of two, 8..1 MiB (`general.alignment`, default 32) |
| `source.data_start` | u64 | absolute offset of the tensor data area |
| `source.tensor_order` | array of strings | tensor names in the order the source header lists them (offsets may differ) |
| `source.gap_lens` | array of u64 | padding lengths: `[0]` from the header's end to the first tensor, then one after each tensor in offset order (sum at most 64 MiB) |
| `tensors[]` | array | at most 65,535, in source offset order |
| `tensors[].name` | string | 1..200 of `[A-Za-z0-9._:+-]` (no `/`), unique |
| `tensors[].kind` | string | `layer`, `global` or `rows` |
| `tensors[].layer` | u32 | block number; present exactly when `kind` is `layer` |
| `tensors[].role` | string | name inside the block (`ffn_down.weight`), or the whole name outside blocks |
| `tensors[].ggml_type` | u32 | GGUF element type; only types with a known block size are accepted |
| `tensors[].dims` | array of u64 | 1..4 dims, ggml order (innermost first); a `rows` tensor has 2+ and its rows are the last dim |
| `tensors[].bytes` | u64 | must equal the size the type and dims give |
| `tensors[].offset` | u64 | offset in the source data area; tensors in order, without overlap |
| `tensors[].part` | string | `globals.nxdbp`, `rows.nxdbp` or `layers/lNNNNN.nxdbp` (must match `layer`) |
| `tensors[].experts` | u64 | present when the tensor was split per expert: 3 dims, role containing `_exps`, experts = last dim (2..4,096) |

## `model/metadata`

A JSON array of `{key, ty, v}` in source order, at most 512 MiB and 1 Mi entries. `key` is the GGUF key (at most 256
bytes, printable, unique); `ty` the GGUF value type (0 u8, 1 i8, 2 u16, 3 i16, 4 u32, 5 i32, 6 f32, 7 bool, 8 string,
9 array, 10 u64, 11 i64, 12 f64). Values keep their exact bits: integers are JSON numbers, `f32` / `f64` their bit
patterns as unsigned integers, `bool` its byte (0 or 1), strings UTF-8, arrays `{"elem": T, "values": [...]}` (one
level of nesting at most). Tokenizer vocabulary, merges and the chat template live here until they get their own
records.

## `source/gaps`

The padding bytes of the source, concatenated in `gap_lens` order (kept as they are, not assumed to be zeros).

## Rebuilding the source

Header = magic `GGUF`, version, tensor count, key count, the metadata entries, then the tensor infos in
`tensor_order` (name, dims, type, offset); then `gap_lens[0]` padding bytes; then each tensor in offset order (its
segments concatenated, experts in order) followed by its padding. The result must have `source.bytes` bytes and hash
to `source.sha256`, or nothing is published.

## Changing this format

A new key or record is a new format name (`nxdb-model-v2`); readers refuse names they do not know. Changes are
reviewed like any parser change (caps, allow-lists, a hostile-input test).

## Risks of misuse

* Converting does not change a model's licence: do not publish folders of non-redistributable weights.
* A folder proves only that it rebuilds the source it names; whether that source is the model you think it is depends
  on where the source came from (sign folders with `nxdb sign` and check against trusted keys when origin matters).
