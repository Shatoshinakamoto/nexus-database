# NXDB-58.7: voice bank and singing score against nexus-embodb

Date 2026-12-19. Row NXDB-58.7 ([feature page](../features/body-voice.md)). Stores bench (`--only voice`), seeds
59-61, release build, 4-core cloud container. Raw numbers: [data/nxdb58/voice.json](data/nxdb58/voice.json).

## Method

1,000 random operations over 12 voice ids, each with its own seeded Ed25519 key:

* add or renew (20 %): random uses; 1 in 15 signed by another voice's key, 1 in 20 expired, 1 in 15 widened after
  signing. Both sides' signing bytes compared first.
* measure (20 %): 0.5-1.5 s phrases of 1-3 tones (90-590 Hz) with noise, 1 in 20 silent.
* fit (30 %): random scores of 1-40 notes (names, rests, techniques, lyrics with melisma, vibrato, glides); every
  25th score's timeline, 10 ms contour and 16 kHz guide tone also compared sample for sample.
* authorize and get (20 %), revoke (2.5 %). Every voice read again after a reopen.

All three seeds finished, so every answer and refusal code was equal.

## Results

| Operation | NXDB p50 (us) | embodb p50 | NXDB p99 | embodb p99 |
|---|---|---|---|---|
| add / renew | 156-177 | 650-771 | 373-895 | 1,174-3,169 |
| authorize | 47-48 | 56-60 | 77-87 | 122-145 |
| fit | 49-51 | 70-79 | 106-135 | 166-256 |
| measure (YIN dominates) | 98-4,828 | 130-5,352 | 16,146-17,560 | 16,940-17,639 |

Authorize is mostly the Ed25519 verify in both; NXDB saves the SQLite read. Measure is the YIN analysis in both
(the p50 spread is how many calls were refused before analysis).

Folder bytes: NXDB 186-221 KB (117-119 KB after `Body::trim`) against embodb 28 KB; row NXDB-58.33b.

## Reproduce

```bash
cd scripts/bench/body_vs_embodb
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=/tmp/bodybench-target cargo build --release --offline --bin stores
for s in 59 60 61; do p=$(mktemp -d); /tmp/bodybench-target/release/stores --dir "$p/run" --seed "$s" \
  --only voice > "vx-$s.json"; rm -rf "$p"; done
```
