# NXDB-58.28 / 58.29 / 58.33: vocal gestures, body schema and turn-taking against nexus-embodb

Date 2026-12-19. Rows NXDB-58.28 ([feature](../features/body-vocal.md)), NXDB-58.29
([feature](../features/body-schema.md)), NXDB-58.33 ([feature](../features/body-turn-taking.md)). Same `stores`
bench as the wave 3 stores (`--only turn,vocal,bschema`), seeds 59-61, release build, 4-core cloud container. Raw
numbers: [data/nxdb58/wave2a.json](data/nxdb58/wave2a.json).

## Method

* turn: 10,000 pauses from 50 speakers (half crisp, half thoughtful; mid-sentence or turn end), a bad label 1 in 200
  and an absurd pause 1 in 500; after each record, classify a random pause for the same speaker. Every cadence,
  verdict and refusal compared, then every cadence again after a reopen.
* vocal: 500 upserts of random programs (some out of range, some bad names or notes, some overriding defaults),
  then 100 renders of random names; every program, refusal and rendered sample compared, `list` after a reopen.
* bschema: 12 profiles (a DPI scale of 9 is refused), 4,000 metrics over 13 profile names (one never stored) and
  20 apps with click errors up to 600 px (above 500 refused), 4,000 adapted points and waits; every answer compared.

The bench panics on any difference: all three seeds finished, so every answer was equal (turn held the floor
3,325-3,377 times of 10,000; 9.4-10.1 million samples rendered).

## Results

| Operation | NXDB p50 (us) | embodb p50 | NXDB p99 | embodb p99 |
|---|---|---|---|---|
| turn record | 87-92 | 478-489 | 353-379 | 1,799-1,837 |
| turn classify | 2 | 17-19 | 6-9 | 77-85 |
| vocal upsert | 101-112 | 524-645 | 437-678 | 1,497-2,509 |
| vocal render | 2,465-3,582 | 2,367-3,475 | 10,302-14,130 | 10,290-12,934 |
| bschema metric | 87-89 | 459-501 | 290-360 | 1,441-1,853 |
| bschema adapt | 8 | 28-30 | 25-29 | 99-109 |

Writes are 5-6x faster (one journal append against a SQLite transaction), reads 3-9x; render is the same synthesis
in both, so equal within noise.

Folder bytes (Usage, where NXDB loses):

| Store | NXDB | NXDB after `Body::trim` | embodb |
|---|---|---|---|
| turn | 1.55 MB | 112 KB | 20 KB |
| vocal | 213-215 KB | 135-136 KB | 29 KB |
| bschema | 723-732 KB | 168 KB | 53-57 KB |

The journal keeps every change (verifiable history, `history_at`); embodb keeps only the current row. Trimming
drops the history; what is left is mostly the body's fixed files. Follow-up row NXDB-58.33b: per-kind retention
(keep only the newest records of a key for high-rate kinds such as `turn` and `bschema_m`), measured on the same
bench before it is built.

## Reproduce

```bash
cd scripts/bench/body_vs_embodb
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=/tmp/bodybench-target cargo build --release --offline --bin stores
for s in 59 60 61; do p=$(mktemp -d); /tmp/bodybench-target/release/stores --dir "$p/run" --seed "$s" \
  --only turn,vocal,bschema > "w2a-$s.json"; rm -rf "$p"; done
```
