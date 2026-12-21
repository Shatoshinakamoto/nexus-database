# Per-chunk compression of NXDB partitions (audit 2026-12-19 item 14, 2026-12-21)

Owner rule: judge on speed, accuracy and usage (disk, memory); a gain on one side is enough to keep a feature, as a
switch if it costs on another.

## 1. Study: what shrinks (64 KiB chunks, each stored raw unless it saves an eighth)

Throwaway tool, release build, cloud container. Files: 51.6 MiB of nexus-engine `docs/**/*.md` as JSONL (document
segments look like this), and real GGUF weights.

| Data | lz4 | zstd 1 | zstd 3 | zstd 9 | zstd 3 decode |
|---|---:|---:|---:|---:|---:|
| Document JSONL (51.6 MiB) | 20.1 % kept | 13.7 % | 13.2 % | 12.3 % | 1.44 GB/s |
| Qwen2.5 0.5B Q8_0 (first 256 MiB) | 98.6 % | 98.2 % | 98.2 % | 98.1 % | 0.73 GB/s |
| SmolVLM projector F16 (181 MiB) | 99.1 % | 75.9 % | 75.9 % | 75.9 % | 0.82 GB/s |
| Mamba 130M Q8_0 (135 MiB) | 99.3 % | 98.9 % | 98.8 % | 98.5 % | 0.71 GB/s |

zstd beats lz4 on text and is the only one that helps f16 weights, so only zstd was built (one dependency). Q8
weights are not worth compressing: the writer stores such chunks raw anyway.

## 2. Built

`PartitionWriter::set_codec` (any segment) and `nxdb store build --compress zstd[:L]` (document text of every
partition; recorded in the router as `docs_codec`, kept by teach / forget / compact). Reads return the uncompressed
bytes; chunk hashes and segment roots are unchanged.

## 3. Store benchmark (`examples/store_compress_bench.rs`)

13,188 paragraphs (13.7 MB JSONL) from nexus-engine docs, 300 queries of 2-3 words taken from the texts (seed 59),
cold pass after dropping the page cache, then a warm pass.

| Store | Bytes | Build | Same answers as raw | Cold p50 / p95 | Warm p50 / p95 |
|---|---:|---:|---:|---:|---:|
| raw | 19.36 MB | 0.82 s | 300/300 | 52.3 / 132.4 ms | 51.5 / 120.0 ms |
| zstd 1 | 11.20 MB | 1.20 s | 300/300 | 58.7 / 131.7 ms | 56.9 / 121.0 ms |
| zstd 3 | 10.95 MB (-43 %) | 1.00 s | 300/300 | 53.5 / 121.3 ms | 50.4 / 122.8 ms |
| zstd 9 | 10.70 MB (-45 %) | 1.22 s | 300/300 | 50.6 / 113.8 ms | 48.4 / 112.6 ms |

Query time is within run-to-run noise (matching dominates). The rest of the store (word sketches, hash records,
router) is random-looking and stays raw, which is why the store shrinks 43 % while its text shrinks 87 %.

## Verdict

Kept as an opt-in switch: a clear usage gain (disk), no accuracy change, no measured speed cost. Default stays raw
(older nxdb builds cannot read compressed stores). Not applied to model weights by default; an f16 model folder
could use it later (-24 %) once a converter asks for it.
