# Lookup-native execution: keyed row and expert reads with a verified-chunk cache (NXDB-61)

## 1. Overview

A runtime that runs a model from an NXDB model folder asks for a few rows of a big table per token (token
embeddings, per-layer embeddings, Engram or memory-layer value tables) and a few experts per MoE layer. `src/lookup.rs`
serves those reads by key. Before it, a checked row read cost about 42-56 us because every read hashed a whole 64 KiB
chunk. Now each chunk is hashed once and kept in a byte-capped cache, so a repeat is a copy. Measured: 0.3-0.9 us warm
(about 100x faster than the old checked read, 2-5x slower than an unchecked memory map). It does **not** beat the
memory map on bytes read or RAM; see [research/nxdb61-lookup-native.md](../research/nxdb61-lookup-native.md) and low-bit block row measurements (`Q2_K` / `Q4_K` vs `Q8_0` / `F16`) in [research/nxdb82-lowbit-lookup.md](../research/nxdb82-lowbit-lookup.md).

## 2. How it works

```mermaid
flowchart LR
  T[token ids] --> K{row cache?}
  K -- hit --> C[copy row]
  K -- miss --> H{chunk cache?}
  H -- hit --> C
  H -- miss --> V[read 64 KiB chunk, SHA-256 vs manifest] --> A{admission}
  A -- keep --> H
  V --> C
  P[prefetcher thread] -.warms next layer's chunks.-> H
  E[expert ids] --> S[per-expert segments, only top-k read and verified]
```

- `Lookup::open(&model, dir, &Placement, LookupConfig)` opens each `rows` table (and later the layer partitions).
- `read_row(table, row)`: row cache, then chunk cache, else read + verify the chunk(s) holding the row.
- `read_rows(table, &rows)`: all rows in the order asked; keys sorted by position, grouped in windows of at most 64
  distinct chunks (4 MiB), each window loaded (on `threads` threads) and cut into rows. Each chunk is read once.
- `warm_rows` / `Prefetcher`: a helper thread with a bounded queue (1-64 jobs) loads the chunks of the next layer's
  keys, bypassing admission; `cancel()` stops queued and running jobs; the thread is joined on drop.
- `read_experts(layer, role, &ids)`: reads only the chosen `<role>/eNNNN` segments, ids sorted and distinct;
  `ExpertRead` reports bytes returned/verified and the whole tensor's size.
- `Placement { rows_dir, layers_dir }`: `rows.nxdbp` (and layer partitions) may live in another directory or drive.
- Cache policy (as cache.rs, NXDB-18): byte cap, LRU, single flight, one-byte use counters with aging; once full, a
  key is kept only if it is used more than the entry it would push out.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Tampered or truncated partition bytes returned to the model | Bytes enter a cache or a result only through `PartitionReader::read_range` of whole chunks, which checks the chunk's SHA-256; a failing chunk is an error and is not kept | NIST SI-7, CWE-345 |
| Hostile token / expert ids (overflow, past the end) | checked `row * row_bytes`, range checks before any I/O (whole batch validated first) | CWE-20, CWE-190, CWE-125 |
| Memory or CPU exhaustion by a huge batch or cache | caps: 65,536 rows and 256 MiB per batch, 16 MiB per row, 16 GiB per cache, 256 experts and 1 GiB per expert call, queue 64, readers 8 per file, 64-chunk windows | CWE-400, CWE-770 |
| Swapping in another model's rows after relocation | relocated partition must carry this model's `model_format` and `source_sha256` and the schema's segment size | CWE-345 |
| Path tricks | partition names from the model.rs allow-list pattern joined to an operator directory | CWE-22 |
| Deadlock / hang | in-flight guard clears on error or panic; poisoned locks recovered; prefetch never blocks (drops when full); joined on drop | CWE-833, CWE-404 |

Residual risk: the attributes are not signed per partition, so a self-consistent partition forged with the same
source hash and sizes would pass the relocation check (its chunks still match its own manifest). TODO(security): store
partition roots in model.nxdbp and compare. Formal compliance is not claimed.

## 4. How to use it

```rust
let model = Model::open(&dir)?;
let place = Placement { rows_dir: Some("/mnt/bigdrive/m1".into()), layers_dir: None };
let lk = Arc::new(Lookup::open(&model, &dir, &place,
    LookupConfig { chunk_cache_bytes: 256 << 20, row_cache_bytes: 16 << 20, threads: 4, map_rows: false })?);
let rows = lk.read_rows("per_layer_token_embd.weight", &token_ids)?;   // rows.row(i)
let pf = Prefetcher::new(lk.clone(), 4);
pf.submit("per_layer_token_embd.weight", &next_layer_keys)?;           // while this layer computes
let ex = lk.read_experts(7, "ffn_gate_exps.weight", &router_top_k)?;
```

Size the chunk cache to the touched working set (the whole table if it is small); a cache much smaller than the
working set gives no gain. Benchmark: `cargo test -p nxdb --release --lib lookup::tests::bench -- --ignored --nocapture`.
No CLI command was added.

Mapped rows (2026-12-21, opt-in): `LookupConfig { map_rows: true, ..Default::default() }` serves row tables from
`partition_map::VerifiedMap` instead of the chunk cache. Each 64 KiB chunk is hashed once on first touch; later reads
copy from the page cache. Warm single-row reads: 6-75x the chunk64 cache, every byte still checked
([research](../research/nxdb-verified-map-bench.md)). Only for model folders no other account can write (section 6).
Experts still use the verified chunk reads.

## 5. Dependencies

None new (std, `model.rs`, `partition.rs`, sha2 through partition). One-line visibility change: `model::valid_part`
is `pub(crate)`. CVE status: no third-party code added, nothing to look up (2026-12-14).

## 6. Limitations & known risks

- `map_rows` (accepted risk): a memory map shows later changes to the file, so a chunk changed by another process
  after it was verified is not caught, and a truncated file ends the process (SIGBUS / access violation). Keep it
  off for shared, removable or network folders; `partition_map::VerifiedMap::recheck` re-hashes verified chunks.

- Rows smaller than 64 KiB cost a whole chunk to verify: read amplification 3-25x against mmap in the measured shapes; RAM is the cache
  plus the OS page cache. Use only where integrity matters or where batch/prefetch help.
- No gain when the working set exceeds the cache (admission refuses it). Prefetch helps only if the next chunks can
  be hashed within the layer's compute time.
- Experts are not cached (each call reads its segments again); only accounted.
- Second-drive and remote speed not measured (PC-NXDB-61-1..3).

## 7. Troubleshooting

- `not a partition of this model`: the relocated file came from another import; copy it again from the same folder.
- `stored size differs from the schema`: truncated or replaced file; re-import.
- `chunk does not verify`: the file changed on disk after import; restore it.
- `batch ... above the cap`: split the token list.
- Slow warm reads: check `stats().chunk_cache.bypassed` / `evictions`; raise `chunk_cache_bytes`.
