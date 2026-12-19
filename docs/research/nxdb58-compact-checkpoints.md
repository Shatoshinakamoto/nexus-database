# NXDB-58.33c: compact small checkpoints

Date 2026-12-19. Row NXDB-58.33c ([embodied body](../features/embodied-body.md)). Stores bench, wave 2 sections
(`--only turn,bschema,vocal,voice,episodes`), seeds 59-61, with all history (`--history-keep 0`), `--history-keep
8192` and `--history-keep 65536`. Every answer equal to nexus-embodb (the bench panics on any difference). Raw
numbers: [data/nxdb58/compact-checkpoints-58.33c.json](data/nxdb58/compact-checkpoints-58.33c.json); the "before"
column is the NXDB-58.33b run ([nxdb58-history-keep.md](nxdb58-history-keep.md)).

## Why

58.33b bounded the history, but a trimmed small body still took about 112 KB for a few KB of data: every checkpoint
partition reserved a 20 KiB header and put each of its 9 segments on a 4 KiB boundary (about 56 KB per file), and a
cut body holds two of them (base + checkpoint).

## What was built

* Partition format (`partition.rs`): optional manifest attribute `segment_align` (a power of two, 64..=4096, written
  in canonical decimal; absent = 4096). `PartitionWriter::set_segment_align` places the first segment right after the
  manifest space and every next one on that boundary; `finish` always writes the attribute that matches the layout
  (covered by the partition root). Readers check offsets against the recorded alignment, so a file cannot claim
  one layout and use another. Files without the attribute are byte-for-byte unchanged.
* Body (`body.rs`): a checkpoint with under 1 MiB of segment data gets a tight manifest reserve (1 KiB + 400 B per
  segment + 72 B per chunk) and 64-byte alignment. If that manifest still does not fit, the writer removes the temp
  file and writes the old roomy layout. Bigger bodies keep 4 KiB alignment. Body format `nxdb-embodied-v12` (v11's
  segments; v1..v11 still read).

## Results (folder bytes)

| Store | trimmed before | trimmed now | keep 8 KiB | keep 64 KiB before / now | embodb |
|---|---|---|---|---|---|
| turn | 112 KB | 18.2 KB (0.89x embodb) | 26.4 KB (1.29x) | 178-230 / 84-136 KB | 20.5 KB |
| bschema | 168 KB | 74.5 KB (1.30-1.40x) | 82.6 KB (1.44-1.55x) | 282-291 / 188-197 KB | 53-57 KB |
| vocal | 135-136 KB | 41.3-42.1 KB (1.44-1.47x) | 49.0-50.1 KB (1.71-1.75x) | 213-216 / 119-122 KB | 28.7 KB |
| voice | 117-119 KB | 22.9-24.6 KB (0.80-0.86x) | 31.6-32.6 KB (1.10-1.14x) | 186-212 / 104-139 KB | 28.7 KB |
| episodes | 1.45-1.48 MB | 1.36-1.39 MB | not run | 1.49-1.54 / 1.42-1.47 MB | 418-434 KB |

With a 64 KiB keep the folder is the kept journal (64-128 KiB, the fold cuts at twice the keep) plus two small
checkpoints, so it can only be as small as the history the person chose to keep. The row's goal (turn and bschema at
most 2x embodb with `--history-keep`) is **met** at an 8 KiB keep (1.29x and 1.44-1.55x) and with `trim` (0.89x and
1.30-1.40x); turn and voice are now smaller than embodb's SQLite files. Episodes stays about 3.2x: its data itself
(keyframe hashes and links) is larger than embodb's rows, not padding.

## Speed

Read and write p50 of every section are level or lower than the 58.33b run (for example turn record 95-98 -> 81-83
us, bschema metric 92-103 -> 82-85 us, voice fit 57-72 -> 48-50 us; cloud runs swing 10-20 %, so read these as
"not slower"). Positional reads do not need page-aligned segments; the 1 MiB limit keeps big bodies, whose keyed
blocks are read many times, on the 4 KiB layout.

## Checks

`cargo test -p nxdb --lib` (new tests `partition::compact_alignment_round_trips_and_is_checked`,
`body::small_checkpoints_are_compact_and_still_verify`), the 12 body and MCP integration test files, clippy.
