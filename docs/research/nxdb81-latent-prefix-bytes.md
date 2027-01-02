# NXDB-81: prefix files in the format the cache already holds

Measured and built 26 December 2026 in the cloud container (release profile). The code is in nexus-engine
(`crates/nexus-runtime/src/prefix_disk.rs`, `kv_store.rs`, `engine.rs`, pull request 603). The shapes are those of real
models; the values are generated. The check on a real DeepSeek-style model on the owner's PC is still open.

## What was wrong

A prefix file (NXDB-32) keeps the KV cache of a prompt, so a restarted server reads it instead of computing it again.

- A session with `int8c` or `k8v5` pages got **no file at all**, for any model. The export refused those pages, because
  quantising decoded rows a second time would not give the same pages back.
- A DeepSeek-style model keeps one latent row per token that serves as key and value. The file held that row **twice**.
- `f16` pages were written as `f32`, four bytes for a two-byte value.

## What is written now

The page's own bytes: halves for `f16`, codes and scales for `int8c`, rotated blocks for `k8v5`. Page 0 stays exact for
the last two, because later keys are centred on its mean. Nothing is quantised again, so the cache that comes back is
the same cache. A latent row is written once. Chats that grow still add only their new tokens. Older files still load,
and `f32` files of ordinary models have not changed.

## The measurement

1,024 tokens and 27 layers (DeepSeek-V2-Lite: `kv_lora_rank` 512 and `qk_rope_head_dim` 64, so 576 values a token) through
the real caches, writer and reader. Medians of five interleaved rounds; every rebuilt cache was compared with the
original. Times include SHA-256, and for writes the flush to disk.

| Cache | Bytes per token and layer | Write | Read |
|---|---|---|---|
| Latent `f32`, before | 4,608 | 186 ms | 166 ms |
| Latent `f32`, now | 2,304 | 94 ms | 71 ms |
| Latent `f16`, before | 4,608 | 191 ms | 181 ms |
| Latent `f16`, now | 1,152 | 54 ms | 46 ms |
| Latent `int8c`, now (no file before) | 639 | 29 ms | 25 ms |
| 8 heads of 128, `f32` (unchanged) | 8,192 | 371 ms | 300 ms |
| 8 heads of 128, `f16`, before | 8,192 | 332 ms | 331 ms |
| 8 heads of 128, `f16`, now | 4,096 | 182 ms | 164 ms |
| 8 heads of 128, `int8c`, now (no file before) | 2,207 | 112 ms | 90 ms |
| 8 heads of 128, `k8v5`, now (no file before) | 1,955 | 90 ms | 68 ms |

An `int8c` latent token costs 612 bytes (576 codes and nine 4-byte scales); the exact first page raises the average of
this prefix to 639. Turning the bytes back into a cache adds 5 to 19 ms, or 72 ms for the `f32` file with heads.

So for a DeepSeek-style model, an `int8c` prefix is **7.2 times smaller** and reads **6.6 times faster** than the `f32`
prefix written before.

Evidence: nexus-engine run `HistoryTest/runs/2026-12-26_194759Z_runtime-nxdb81-formats_127a3d0`, test
`crates/nexus-runtime/tests/nxdb81_prefix_latent.rs`.

**Correction.** The first version of this note gave 577 bytes for an int8 latent and 2,305 for the `f32` one. The first
used one scale a row, where the cache keeps nine a token. The second counted the row once, where the file held it twice.

## Still open

- The check on a real DeepSeek-style model on the owner's PC. Until now, such models were tested in synthetic form: the
  answer after a restart equals a cold run token for token, for V2 and V3 shapes in every format.
- Accuracy is a property of the cache format, not of the file: `f16`, `int8c` and `k8v5` can change an answer against
  `f32`, and the file adds nothing to that.
