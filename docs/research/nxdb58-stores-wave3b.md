# NXDB-58.17 / 20 / 21 / 22: second wave 3 stores against nexus-embodb

Date 2026-12-19. Rows NXDB-58.17 fact vault, 58.20 affordance manual, 58.21 overlay rehearsal, 58.22 preferences.
Same bench as [part 1](nxdb58-stores-wave3a.md) (`stores`, which now runs all eight stores; the part 1 stores gave
equal answers again), seeds 59-61, release build. Raw numbers: [data/nxdb58/stores-wave3b.json](data/nxdb58/stores-wave3b.json).

## Method

* **Vault:** 40 fields with the same values and policies in both (allow lists with `site:*.` wildcards and apps,
  every fifth `ask_first`, caps 20-26 a day); 2,000 fills of 1-4 handles (names up to 41, so some are unknown) for
  random sites and apps, approval half the time. Every fill's result or error code must be equal, then the whole
  use log (times removed) and the field list.
* **Preferences:** 2,000 learns (random half-lives) and contradictions over 8 scopes x 12 keys x 5 values with time
  moving forward by up to 6 hours; every tenth step `explain_at`, then the full list. Compared as JSON numbers,
  so weights must match to the last bit.
* **Affordances:** 2,000 observations over 6 apps x 40 controls; every tenth step `predict_reversible`; then
  `list(None, 500)`.
* **Rehearsal:** 100 batches of 1-60 ops on a 300-item live state (collisions, stale expectations and protected
  items planted); full reports equal (run ids, conflict strings, diff, diff SHA-256); clean runs approved and
  committed on both, live maps equal; then the session list.

## Results

All answers equal on all three seeds (119 successful fills per seed and every refusal code, 600 explain answers,
600 predictions, 300 rehearsal reports with byte-equal diff digests).

| Store | Operation | NXDB p50 (us) | embodb p50 | NXDB p99 | embodb p99 |
|---|---|---|---|---|---|
| vault | fill | 86-101 | 431-497 | 299-462 | 1,330-1,600 |
| preferences | write | 111-121 | 943-1,025 | 344-525 | 1,848-3,128 |
| preferences | explain | 19-21 | 87-95 | 42-55 | 140-194 |
| affordance | observe | 93-94 | 447-481 | 260-342 | 1,038-1,374 |
| affordance | predict | 5-5 | 25-27 | 11-22 | 64-79 |
| rehearsal | rehearse | 523-645 | 704-889 | 1,105-2,990 | 1,228-2,877 |

Disk (whole folders after the run, NXDB includes its journal):

| Store | NXDB folder (MB) | embodb file (MB) |
|---|---|---|
| vault | 0.88-0.88 | 0.18-0.18 |
| preferences | 1.16-1.17 | 0.19-0.19 |
| affordance | 0.75-0.75 | 0.05-0.05 |
| rehearsal | 0.57-0.60 | 0.42-0.47 |

## Reading

* **Speed:** writes 4-8x faster at p50 (vault fill 5x, preference write 8x, observe 5x); reads 4-5x. Rehearsal is
  1.3x at p50 and level at p99: its cost is the overlay itself (the same code in both) plus writing the diff.
* **Usage:** folders 1.3-15x larger (journal history). Affordances rewrite the whole sample list per observation;
  preferences store evidence per item. Both stay under a megabyte here; `trim` drops history.
* **Accuracy:** equal. The first run found preference weights differing in the last bit after a JSON round trip
  (serde_json's default float parsing is not exact for every value): weights are now stored as IEEE-754 bit
  patterns, with a test.
