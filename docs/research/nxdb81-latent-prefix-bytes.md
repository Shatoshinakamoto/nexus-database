# NXDB-81: what an int8 latent prefix file would cost

Measured 26 December 2026 in the cloud container, release profile. Plan row NXDB-81 says "measure first: bytes and
read time per prefix on one such model", so this is the measurement and the decision it supports. Nothing here is a
model's own cache: the shapes are real, the values are generated.

## What the code does today

Prefix KV files (NXDB-32) are written by `crates/nexus-runtime/src/prefix_disk.rs` in nexus-engine as flat
little-endian `f32` key and value rows with a SHA-256 over the payload. The rows come from
`KvLayerCache::export_rows`, which **refuses** the `int8c` and `k8v5` stores, with the reason written in the code:
re-quantising decoded rows would not rebuild the same pages. `engine.rs::persist_prefix` then writes nothing at all
for that layer.

A DeepSeek-style model keeps a compressed latent KV cache (BML-6), and the `int8c` store is one int8 per value plus
one `f32` scale per token and head (absmax / 127), with page 0 kept exact as the centre. So for exactly the models
this row is about, **there is no prefix cache on disk at all today** — not a slower one, none.

## The measurement

1,024 tokens by 8 attention layers, each case in its own folder, written and read through the product's own writer
and reader. Write time, and the median of three reads, come from that code; the dequantisation an int8 read path
would add is timed separately in the same run. Byte counts are identical across runs; timings are given as the range
of the two runs, because the container's disk is shared.

| Shape | Bytes per token per layer | Write (1,024 x 8) | Read (1,024 x 8) |
|---|---|---|---|
| MHA `f32`, as written today (8 key-value heads x 128, keys and values) | 8,193 B | 90 to 112 ms | 98 to 99 ms |
| Latent `f32` (576 values: `kv_lora_rank` 512 + rope 64) | 2,305 B | 27 to 30 ms | 23 to 25 ms |
| Latent int8 (576 B + a scale per row) | 577 B | 7.7 ms | 3.9 to 4.0 ms + 2.3 to 2.8 ms dequantisation |

Against an `f32` latent file, int8 is **4.0x fewer bytes and about 3.6x less read time**. Against today's MHA file it
is 14.2x fewer bytes. Scaled to a 61-layer model and a 4,096-token prefix (30.5x this run): about **144 MB and
207 ms** for int8 against about **576 MB and 754 ms** for `f32` latent.

Evidence: `HistoryTest/runs/2026-12-26_174204Z_runtime-nxdb81_b642306` in nexus-engine (with a dated note giving both
runs' timings), test `crates/nexus-runtime/tests/nxdb81_prefix_latent.rs`.

## Verdict: worth building, and it should store the quantised bytes

Worth it, on two of the three sides of the owner's triangle.

- **Usage.** 4x fewer bytes a prefix, so a 4 GiB prefix folder holds four times the prefixes, and the per-day write
  budget (`NEXUS_PREFIX_DISK_WRITE_MIB_DAY`) buys four times as many.
- **Speed.** 3.6x less read time than an `f32` latent file, and the comparison that matters for a DeepSeek-style
  model is against recomputing the prefix, which NXDB-32 measured in seconds to minutes.
- **Accuracy.** Only if it is built the right way, and this is the design point: **write the cache's own int8 bytes,
  its per-token-and-head scales and page 0's exact centre**, not a re-quantisation of decoded rows. Then the round
  trip is exact by construction, and the reason `export_rows` refuses `int8c` today disappears. An `f32` latent file
  for an `int8c` cache cannot be exact and should not be built as a stepping stone.

## What is still open

- The quantisation error of an int8 latent against an `f32` latent on a real model's values is **not** measured here
  and is not needed for the design above (storing the cache's own bytes adds no error at all). It is needed only if
  someone wants to quantise an `f32` latent cache on the way to disk, which this note does not recommend.
- A real-model check on the owner's PC (an MLA model with `int8c`, prefix written and reused) is the next step
  before the row is ticked; it was waiting on the BML-6 PC result.
- The file format needs a store name of its own (`int8c` beside `f32` and `f16`), a scale block per layer, and a
  reader that refuses a file whose scale count does not match its rows.
