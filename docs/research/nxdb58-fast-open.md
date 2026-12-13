# NXDB-58.5b: a body opens what a call needs, not the whole state (2026-12-13)

Row NXDB-58.5b (plan section 2.16) fixes the reopen losses that NXDB-58.3, 58.5 and 58.10 measured against
nexus-embodb: "fast body open: verify and decode each faculty segment on first use instead of all at open (a skill
list should not parse the atlas), and fold by journal bytes as well as by record count; done when the reopen to the
first skill list is under embodb's on bench J with the same answers". Code: `crates/nxdb/src/body.rs`
(`Lazy`, `Faculties`, `fold_due`) and `crates/nxdb/src/body_skills.rs` (shape-only checks); feature page
[features/embodied-body.md](../features/embodied-body.md); data
[data/nxdb58/fast-open-58.5b.json](data/nxdb58/fast-open-58.5b.json) and
[data/nxdb58/body-vs-embodb-1k-58.5b.json](data/nxdb58/body-vs-embodb-1k-58.5b.json) (numbers only).

## Where the time went

Measured before the change (temporary timers, removed): a folded competence body opened in about 4.5 ms, of which
0.1 ms partition open, 1.1 ms reading and SHA-checking all five segments (790 KB), 2.1 ms JSON parsing and 1.15 ms
building the atlas indexes; the assessment itself took 1.3 us. A skill body: 1.2 ms checks, 2.3 ms parsing, 2.0 ms
atlas, 0.8 ms skills. And a body nobody folded replayed up to 20,000 journal records at every open (bench J: 5,920
records, 14.4 ms; bench K: 4,948, 9.9 ms). SQLite (embodb) reads nothing until a query asks.

## What changed

1. **Each faculty is decoded on first use.** Opening reads the checkpoint's attributes and manifest only; each
   faculty's segment is read, its chunks SHA-checked against the manifest, and decoded the first time a call needs
   it. `status` and `verify` decode all.
2. **Journal-tail records wait for their faculty.** The tail is still read and hash-checked at open (the chain must
   continue the checkpoint), but each record is kept for its faculty and applied when that faculty is decoded, up to
   1 MiB of lines per faculty (past that the faculty is decoded at open).
3. **Skills get shape checks when read** (checkpoint or tail), as the checkpoint already did for most fields: whether
   a skill's screens are in the atlas was checked when it was written, and `verify` replays in journal order with
   every check. This was the last link to the atlas: before it, a reopen after a skill import decoded the atlas
   (3.3 of 5.0 ms on bench J).
4. **Folds by bytes.** A writer also folds when the tail reaches 64 KiB or an eighth of the checkpoint, whichever is
   larger, so an open replays at most a small share of the state.
5. **Folds copy what was never decoded.** A faculty a writer never used goes into the next checkpoint as its checked
   bytes (current format only); `verify` decodes both sides and compares encodings, so a non-canonical segment is
   still caught.

## Results (3 seeds for J and K, quiet machine)

| Reopen to the first answer, median us | NXDB before | NXDB now | embodb |
|---|---|---|---|
| J: skill list, body as the writer left it | 14,400 (5,920-record tail) | **2,394** (4-record tail) | 2,839 (skills file only), 3,123 (with its atlas) |
| J: skill list after `fold` | 6,300 | **2,507** | as above |
| K: one assessment, body as the writer left it | 9,900 (4,948-record tail) | 2,462 (5-6 records) | **385** |
| K: one assessment after `fold` | 4,100 | 2,037 | **385** |
| 1k wave-1 workload: open + first plan, as left | 7,787 (3,936 records) | **4,434** (146 records) | 5,754 |
| 1k wave-1 workload: open + first plan after `fold` | 3,931 | **4,049** | 5,754 |

Answers unchanged: J 0 mismatches on every seed (skills, runs, replans, exports, cross-imports), K 600 / 600
assessments bit-equal to embodb's, the 1k workload's routes, checklists and verify as before. Writes did not slow
down from the more frequent folds (1k workload, p50 / p99 us: observe 116 / 606, record 95 / 551; embodb 537 / 1,161
and 508 / 1,036); a fold of the 0.83 MB skills body now takes 4.9-6.3 ms because it also applies the waiting tail
records it used to apply at open.

## Reading

* **Row met**: a skill list after a reopen is now faster than embodb's (2.4 vs 2.8 ms, and 3.1 with the atlas that a
  run needs), whether or not the body was folded.
* **Competence still loses** (2.0 vs 0.38 ms): an assessment of one domain decodes the whole competence segment
  (20,000 outcomes, ~400 KB of JSON) where SQLite reads only that domain's rows through its index. Fix row
  **NXDB-58.5c**: keyed blocks (the domains sorted into small blocks with an index, so one assessment reads and
  checks one block).
* Open + first plan after a fold did not get faster (3.9 -> 4.0 ms): a plan needs the whole atlas, and the atlas
  decode is the cost. It stays ahead of embodb (5.8 ms).

## Limits

* A long-lived reader keeps a handle on the checkpoint it opened until each faculty is decoded; a writer's fold
  renames a new checkpoint over it (fine on Linux; Windows needs POSIX rename semantics, Windows 10 1607 or later):
  PC check NXDB-PC-10.
* A forged tail record that breaks a faculty rule is now reported when its faculty is first used (`body_damaged`,
  every use) instead of at open; other faculties keep answering. `verify` still refuses it.

## Reproduce

```bash
cd scripts/bench/body_vs_embodb && CARGO_TARGET_DIR=/tmp/bodybench-target cargo build --release --offline
for s in 59 60 61; do
  /tmp/bodybench-target/release/body-vs-embodb --dir /tmp/bb-sk-$s --skills 200 --skills-only --seed $s > sk-$s.json
  /tmp/bodybench-target/release/body-vs-embodb --dir /tmp/bb-co-$s --competence 20000 --competence-only --seed $s > co-$s.json
done
/tmp/bodybench-target/release/body-vs-embodb --dir /tmp/bb-1k --screens 1000 --pix 1000 --tasks 500 > bb-1k.json
```
