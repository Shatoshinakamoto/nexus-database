# NXDB-61: lookup-native execution, keyed reads against the memory map (measured 2026-12-14)

Feature page: [features/lookup-native.md](../features/lookup-native.md). Code: `crates/nxdb/src/lookup.rs`. Raw numbers:
[data/nxdb61/bench.json](data/nxdb61/bench.json) (numbers only; the data is generated, no weights).

## Question

The plan (section 2.12) says the baseline is the memory map, not "load everything": a map reads only touched pages
and a verified NXDB row read costs about 56 us p50 against under 1 us for an unchecked map. NXDB-61 is kept only if it
improves one side of the Speed / Accuracy / Usage triangle.

## Method

- `cargo test -p nxdb --release --lib lookup::tests::bench -- --ignored --nocapture` (4-core cloud VM, 16 GB RAM,
  virtio disk, ext4). Source: `src/lookup/tests/bench.rs`.
- Synthetic `per_layer_token_embd.weight` tables imported with `nxdb model import`'s code path: 262,144 rows (the
  Gemma vocabulary) of **Q8_0 x 256 (272 B/row, 68 MiB)** and **F16 x 512 (1,024 B/row, 256 MiB)**. Real per-layer
  tables are wider (Gemma 4 E2B: 35 layers x 256 = 8,960 values per token); these shapes are one layer's slice.
- Token streams: Zipf(1.0) over a random permutation of the vocabulary (30,529 distinct rows in 100,000 reads) and
  uniform (83,166 distinct). 100,000 single reads per run; batches of 512 tokens (prefill) x 200.
- Cold = `posix_fadvise(DONTNEED)` on rows.nxdbp, fresh mapping or empty caches. Warm = the same stream again.
  The VM's virtio disk is fast, so "cold" shows CPU and syscall cost more than a spinning drive would.
- Baseline: unchecked `mmap` of the same file, row copied to a `Vec` (same work as `read_row`). Also the existing
  uncached verified path (`Model::row_table().read`, first 20,000 reads).

## Results (single reads, p50 / p99 per call, warm pass)

| Path | Q8 272 B zipf | Q8 uniform | F16 1 KiB zipf | F16 uniform |
|---|---|---|---|---|
| mmap, unchecked | 66 ns / 448 ns | 222 / 478 ns | 171 / 536 ns | 250 / 494 ns |
| existing verified RowTable (no cache) | 42.3 us / 66.8 us | 43.4 / 69.8 us | 41.5 / 62.8 us | 45.3 / 78.6 us |
| lookup, chunk cache 64 MiB | 393 ns / 42 us | 577 ns / 47 us | 886 ns / 62 us | 45.8 us / 71 us |
| lookup, chunk cache 256 MiB (table fits) | **311 ns / 716 ns** | **468 / 783 ns** | **402 / 863 ns** | **571 / 905 ns** |
| lookup, 64 MiB + 16 MiB row cache | 400 ns / 918 ns | 631 / 43 us | 803 ns / 59 us | 45.7 us / 71 us |

Throughput, warm, single reads (rows/s): mmap 3.1-6.4 M; lookup with the table cached 1.4-2.4 M; lookup with the
table 4x larger than the cache 28-60 k (Zipf) and 28 k (uniform); existing verified path 21-24 k.

Cold first pass, lookup (table fits, 256 MiB): p50 340-645 ns, p99 73-132 us (one 64 KiB chunk read + hash is
~40-100 us); rows/s 172-596 k against mmap 0.36-1.3 M.

Bytes read from the file (100,000 Zipf reads, 1 KiB rows, 64 MiB cache): lookup 2.4 GB, mmap about 105 MB of pages
touched (kernel read-ahead may read more), existing path 1.3 GB (20,000 reads). With the table fitting the cache:
lookup 269 MB (the whole table once).

Batch of 512 tokens (rows/s, warm; chunk cache 64 MiB): F16 Zipf: 1 verify thread 56.5 k, **4 threads 155.6 k (2.75x)**;
F16 uniform 29.1 k -> 80.9 k; Q8 Zipf 765 k (1 thread; 4 threads slower, 526 k, thread start cost dominates small
batches). mmap batch copy: 6.6-35 M rows/s.

Prefetch (batch of 512 Zipf tokens, simulated 2 ms layer compute, helper thread warms the next batch's chunks):
Q8: read p50 817 us -> **270 us**; p99 unchanged (38 -> 45 ms is run noise from cold misses). F16: **no gain**
(12.0 ms vs 11.4 ms): 512 scattered 1 KiB rows touch about 200 distinct 64 KiB chunks (about 20 ms of hashing)
and the helper cannot finish inside a 2 ms layer.

MoE experts: tested on a synthetic 8-expert tensor: reading experts {1, 5} reads and hashes exactly 2/8 of the
tensor (bytes accounted in `ExpertRead`). No real MoE model was available; measured only for correctness.

## What wins, plainly

1. **Verified reads, Speed corner of the checked path: yes.** A verified row costs 0.3-0.9 us warm instead of the
   existing 42 us (about 100x) once the touched chunks are in the cache and each chunk is hashed once. That is
   about 2-5x slower than an unchecked mmap copy (not equal), but the map gives no integrity check at all.
2. **Batch + threads: yes** for rows that are large relative to the chunk work (2.7x on F16 prefill batches).
3. **Prefetch: only when the next layer's chunks can be hashed inside the layer's compute time** (Q8 yes, F16
   1 KiB rows scattered no).
4. **MoE experts: bytes read = k/n of the tensor** by construction (segments per expert); no speed claim measured.

## What does not win

- **Bytes read and RAM are worse than mmap.** Chunks are 64 KiB (the format minimum) so a 272 B or 1 KiB row costs a
  whole chunk to verify: 23x (Q8) to 23x (F16 Zipf, 64 MiB cache) read amplification, and the cache is RAM on top of
  the OS page cache the `read` also fills (double buffering; no O_DIRECT here). The RSS deltas in the JSON are
  noisy (allocator reuse); rely on `cache_resident_bytes`.
- **Working set larger than the cache: no gain.** Uniform tokens over a table 4x the cache run at the uncached
  speed (about 46 us) because admission refuses one-off chunks; the cache only helps when the touched chunks fit.
  The hot-row cache helps Zipf a little (F16 zipf warm 886 -> 803 ns, rows/s 60 k -> 127 k) and nothing for uniform.
- **Second drive and remote server: not measured.** Placement works (tests use two temp dirs) but this VM has one
  drive. Expected, not shown: a table on a slower drive gains most from the cache; a remote read is a later row.
- Real Gemma 4 E2B tables and a real MoE model were not available here: PC checks below.

## Decision

Kept (opt-in module, nothing else changed): one corner improves, the verified-read speed corner, plus the
byte-accounted expert reads and the placement option. Not claimed: faster than mmap, lower RAM, fewer bytes. A
smaller-chunk or per-row-hash row format would cut the amplification; studied, not built (needs a partition-format
change, NXDB-10 territory): the 64 KiB floor is `partition::MIN_CHUNK`.

## PC checks

- PC-NXDB-61-1: import the real Gemma 4 E2B GGUF, run the bench on `per_layer_token_embd.weight` (8,960-wide Q8 rows
  of about 9.5 KB, 2.5 GB table) with rows.nxdbp on a second NVMe / HDD (`Placement::rows_dir`), cold and warm.
- PC-NXDB-61-2: same on Windows (file cache behaviour differs; `posix_fadvise` is unix only in the bench).
- PC-NXDB-61-3: a real MoE GGUF (for example a Qwen3 MoE): `read_experts` top-k bytes and latency per layer.
