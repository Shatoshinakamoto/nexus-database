# NXDB-58.6 / 58.8: visual episodes and sound events against nexus-embodb

Date 2026-12-19. Rows NXDB-58.6 and NXDB-58.8 ([feature page](../features/body-episodes.md)). Stores bench
(`--only episodes`), seeds 59-61, release build, 4-core cloud container. Raw numbers:
[data/nxdb58/episodes.json](data/nxdb58/episodes.json).

## Method

* 10,000 frames of 64x48 over 4 streams: 60 random scenes, the scene changing about every third frame, each frame
  with up to 40 changed pixels; random links (atlas state, task, note), a bad stream 1 in 300 and a bad atlas
  state 1 in 400. Every keep/skip verdict, id and surprise compared.
* 1,000 recalls of new frames with a radius of 0..16 bits and a limit of 1..20: every list compared (without
  `at_ms`, which is each side's own clock); counts compared, also after a reopen.
* 40 sounds of 2-3 tones (1 s, 16 kHz, a bad rate or label 1 in 50), 500 clips of 0.5 s cut from a sound at a
  random offset with noise, minimum score 0.30..0.89; every 100 clips one sound is forgotten and one relearned.
  Every match list and score compared bit for bit.

All three seeds finished, so every answer was equal (6,407-6,547 keyframes kept).

## Results

| Operation | NXDB p50 (us) | embodb p50 | NXDB p99 | embodb p99 |
|---|---|---|---|---|
| see (one frame) | 106-108 | 547-567 | 433-510 | 1,460-1,886 |
| recall (about 6,500 keyframes) | 413-448 | 1,781-1,844 | 639-889 | 2,418-3,264 |
| learn a sound | 1,095-1,176 | 1,638-1,881 | 1,818-3,139 | 2,478-5,352 |
| hear (40 sounds) | 451-470 | 455-488 | 748-1,067 | 794-1,075 |

`recall` reads each keyframe's hash from the start of its JSON text and decodes only the hits. `hear` is the
query's FFT in both (level); the first version decoded masks with a slower hex parser and was 2-3 % behind, a
nibble decoder made it level.

Folder bytes: NXDB 2.70-2.75 MB (1.45-1.48 MB after `Body::trim`) against embodb 0.42-0.43 MB. Usage gap, shared
with the other high-rate stores: row NXDB-58.33b.

## Reproduce

```bash
cd scripts/bench/body_vs_embodb
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=/tmp/bodybench-target cargo build --release --offline --bin stores
for s in 59 60 61; do p=$(mktemp -d); /tmp/bodybench-target/release/stores --dir "$p/run" --seed "$s" \
  --only episodes > "ep-$s.json"; rm -rf "$p"; done
```
