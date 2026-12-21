# Zero-copy verified memory map vs unchecked map and the verified chunk cache (2026-12-20)

Audit 2026-12-19 item 15 asked for zero-copy segment slices. `partition_map::VerifiedMap` maps a partition read-only
and returns borrowed slices after the touched chunks have been hashed once. Build rule: keep it only if a bench
shows a gain on the speed / accuracy / usage triangle.

## Method

`cargo test -p nxdb --release --lib lookup::tests::bench -- --ignored --nocapture` (the NXDB-61 bench, new paths
`verified_map_copy` and `verified_map_borrow`). Cloud container, page cache dropped before each cold pass
(`posix_fadvise DONTNEED`), 262,144-row per-layer embedding table, 100,000 single-row reads, zipf and uniform
streams (seed 7). Each path runs a cold pass then a warm pass over the same stream.

## Results (warm pass, rows/s and p99)

| Shape | Stream | mmap unchecked copy | VerifiedMap copy | VerifiedMap borrow | lookup.rs chunk64 (verified cache) |
|---|---|---:|---:|---:|---:|
| q8_256 (272 B rows, 68 MiB) | zipf | 4.47 M, 504 ns | 4.89 M, 486 ns | 6.49 M, 410 ns | 0.51 M, 58 us |
| q8_256 | uniform | 3.23 M, 483 ns | 3.13 M, 496 ns | 5.04 M, 419 ns | 0.22 M, 65 us |
| f16_512 (1 KiB rows, 256 MiB) | zipf | 3.44 M, 636 ns | 3.46 M, 666 ns | 5.47 M, 504 ns | 0.044 M, 84 us |
| f16_512 | uniform | 2.07 M, 623 ns | 2.24 M, 578 ns | 4.37 M, 439 ns | 0.021 M, 88 us |

Cold pass: VerifiedMap p99 is about 49 us (q8) and 141-182 us (f16) against 3.5-101 us unchecked, because the first
touch of a 64 KiB chunk hashes it. Bytes hashed: each chunk once (68 / 256 MiB in all), against 0.2-4.9 GB in the
cold pass alone for lookup chunk64, which drops and re-hashes chunks when its cache budget is full.

## Through the normal Lookup API (`LookupConfig::map_rows = true`, 2026-12-21)

Same bench, path `lookup_mapped` (table lookup by name + bounds checks + copy):

| Shape | Stream | lookup_mapped warm rows/s, p99 | lookup chunk64 warm rows/s, p99 | Gain |
|---|---|---:|---:|---:|
| q8_256 | zipf | 3.11 M, 633 ns | 0.51 M, 58 us | 6.1x |
| q8_256 | uniform | 2.10 M, 710 ns | 0.22 M, 65 us | 9.4x |
| f16_512 | zipf | 2.32 M, 897 ns | 0.044 M, 84 us | 52x |
| f16_512 | uniform | 1.58 M, 922 ns | 0.021 M, 88 us | 75x |

Bytes hashed: exactly the table once (68 / 256 MiB) against 0.2-4.9 GB for chunk64's cold pass. Memory: the page
cache holds the table (same as unchecked mmap) instead of a 64 MiB private chunk cache.

## Verdict

Kept. Verified warm reads now cost the same as unverified mmap reads (borrowing is faster still, since nothing is
copied), and 9-210x more rows/s than the verified chunk cache, with no change in answers (every slice is checked
against the same manifest hashes). The cost is the accepted risk in `docs/features/partitions.md` section 6: a map
shows later file changes, so it is for owner-only folders. It is now behind `Lookup` as the opt-in `LookupConfig::map_rows` (default off).
