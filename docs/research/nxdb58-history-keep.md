# NXDB-58.33b: bounded journal history against the disk gap

Date 2026-12-19. Row NXDB-58.33b ([embodied body](../features/embodied-body.md), bounded history). Stores bench, the
wave 2 sections (`--only turn,vocal,bschema,episodes,voice`), seeds 59-61, once with all history and once with
`--history-keep 65536` (every bench body calls `Body::set_history_keep(65536)`). Raw numbers:
[data/nxdb58/history-keep-58.33b.json](data/nxdb58/history-keep-58.33b.json).

## Why

Every wave 2 store answered exactly like nexus-embodb and wrote 4-6x faster, but its folder was 7-75x larger: the
journal keeps every change (verifiable history, `history --at`), embodb keeps only the current rows. `trim` drops all
history at once; nothing kept "the recent part".

## What was built

`Body::trim_keep(bytes)` (CLI `nxdb body trim <dir> --keep BYTES`) replays the base up to the first record it keeps,
writes that state as the new base, copies the kept records byte for byte into a new journal (the chain continues
from the new base's head, so open and verify check them as before), then points the checkpoint at both and removes
the old files. `Body::set_history_keep(bytes)` makes every fold that leaves more than twice that much history cut it
back, so the copy is amortised. Off by default: keeping all history stays the default.

## Results (folder bytes; write p50 in us)

| Store | all history | keep 64 KiB | embodb | write p50 all / keep / embodb |
|---|---|---|---|---|
| turn (10,000 pauses) | 1.55 MB | 178-230 KB (-85 %) | 20 KB | 95-98 / 94-96 / 493-545 |
| bschema (4,000 metrics) | 723-732 KB | 282-291 KB (-61 %) | 53-57 KB | 92-103 / 89-105 / 508-648 |
| episodes (10,000 frames) | 2.70-2.75 MB | 1.49-1.54 MB (-45 %) | 418-434 KB | 94-112 / 94-108 / 476-585 |
| vocal (500 upserts) | 212-215 KB | 213-216 KB | 29 KB | under the limit: no cut |
| voice (about 200 adds) | 186-221 KB | 186-212 KB | 29 KB | under the limit: no cut |

Every answer stayed equal to embodb on every seed (the bench asserts them). Write p50 and p99 are level with and
without the limit (the cut runs inside a fold, once per 64 KiB of history).

## What is left (row NXDB-58.33c)

The row's goal (turn and bschema folders at most 2x embodb) is **not met**: what remains is not history but the
fixed shape of a body. Each checkpoint aligns every faculty segment to 4 KiB after a 20 KiB header (9 segments:
56 KB for about 3 KB of turn data), and a cut body holds two of them (base and checkpoint), plus the kept journal.
One body holds every store, so this cost is paid once per body, not per store as in this bench, but small bodies
still pay it. Row NXDB-58.33c: compact small checkpoints (smaller alignment for small segments, or no base file when
the base equals the checkpoint), measured on the same bench.

## Reproduce

```bash
cd scripts/bench/body_vs_embodb
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=/tmp/bodybench-target cargo build --release --offline --bin stores
for k in 0 65536; do for s in 59 60 61; do p=$(mktemp -d); /tmp/bodybench-target/release/stores --dir "$p/run" \
  --seed "$s" --only turn,vocal,bschema,episodes,voice --history-keep "$k" > "hk-$k-$s.json"; rm -rf "$p"; done; done
```
