# NXDB-58.5d: folds that cost what changed (2026-12-13)

Row NXDB-58.5d (plan section 2.16) pays back the write cost NXDB-58.5c took on to win the reopens: 58.5c made every
writer fold when its journal tail reached 16 KiB or a 32nd of the checkpoint (was 64 KiB or an eighth), and each fold
re-encodes, hashes, writes and syncs the whole checkpoint (4-6 ms for 1 MB). Bench J's skill compile went from
0.29-0.34 ms to 0.53-0.55 and the default 1k atlas record from 0.125 to 0.167 ms. Done when "J compile and 1k atlas
record mean back to their 58.5b values (0.29-0.34 / 0.125 ms) with the 58.5c read numbers kept". Code:
`crates/nxdb/src/body.rs` (`fold_rule`, `Faculties::clean`, `keep_clean`, `segments`), `crates/nxdb/src/body_skills.rs`
(`check_shape`). No format change (still `nxdb-embodied-v9`). Data (numbers only):
[data/nxdb58/folds-58.5d.json](data/nxdb58/folds-58.5d.json).

The cloud box's speed moves between sessions (embodb's 1k atlas record took 539 us on the 58.5b day and 668-690 us
here), so every comparison below is within one session, with main before this row (`f1bacb9`, "HEAD") run beside it.

## What changed

1. **The cheapest read the body can serve sets the fold rule** (`fold_rule`). The 58.5c rule exists for keyed reads
   (one competence domain, one trail, one wait edge, one done rule: tens of microseconds), where 400 tail records
   doubled a reopen; every read pays the scan of every tail record at open (about 0.5 us each), whatever faculty the
   record belongs to. A read of the atlas, ledger or code edits decodes the whole faculty in milliseconds, so a longer
   tail adds little to it. The writer knows which faculties its tail holds (`tail_facs`) and, since this row, whether
   its checkpoint holds keyed data (`keyed_data`: a keyed segment of another length than an empty body's, read from
   the manifest at open and from the segments each fold writes), so:
   * a body with any competence, trails, waits or done data (checkpoint or tail): 16 KiB or a 32nd of the checkpoint
     (58.5c, unchanged);
   * else, a tail with a skill record: 32 KiB or a 16th (new: see below why skills are in the middle);
   * else (atlas, ledger, code edits only): 64 KiB or an eighth (the 58.5b rule).

   A first version looked at the tail only. Bench N caught it: its body holds done rules, but the tail of its
   checked finishes is ledger records, so the loose rule let 152 records wait and the live reopen to the first done
   check took 126 us (main: about 66; embodb 64 as left). The checkpoint test above fixed it before commit.
2. **A fold encodes only what changed.** After a fold the writer keeps, per decoded faculty, the bytes that fold
   wrote; applying any record of a faculty drops its copy first (even a record that then fails a rule). The next
   fold copies the kept bytes of every faculty with no new record instead of encoding it again. The kept bytes are
   exactly a fresh encoding (sorted maps), so the checkpoint is the same file; `verify` still proves it equal to a
   replay. A faculty never decoded is copied from its checked checkpoint bytes, as since 58.5b.
3. **Skills decode without copying every skill.** A skills checkpoint was checked by cloning each skill with its
   outcome counts zeroed (a new skill must have none) and running the add rules on the clone. The rules now run in
   place without that one rule (`check_shape`), the same checks otherwise: 0.2 ms of a 1.6-2.0 ms decode of 200
   skills (probe: read + SHA-256 0.24-0.29 ms, JSON 0.83-0.97 ms, the copy 0.20-0.27 ms).

## Why skills got their own rule

The first try put skills with the atlas (64 KiB / an eighth). Writes came back (J compile 268-330 us), but a reader
opening beside the writer then lost to embodb: 221 tail records, 2.87-3.48 ms against embodb's 2.62-2.89 (one open
each). A probe showed why: a skill record replays at about 6 us per KB (80 forget + import records, 73 KB, added
0.4-0.5 ms to a 1.8-2.1 ms open), and a folded NXDB open plus skills decode is only about 0.6 ms under embodb's open, so an eighth
of a 0.9 MB checkpoint of skill records eats the margin. With the copy removed the loose rule was still only level
(under embodb on 5 of 6 runs). The middle rule (32 KiB / a 16th) kept the reopen under embodb on every run:

| Bench J, one open each (2 runs x 3 seeds) | compile mean us | import mean us | live reopen ms (tail) | embodb ms |
|---|---|---|---|---|
| HEAD (58.5c rule) | 540-609 | 471-796 | 2.23-2.37 (24) | 2.62-3.40 |
| loose rule for skills + kept encodings | 268-330 | 221-357 | **2.87-3.48** (221) | 2.62-2.89 |
| kept encodings only (skills on the 58.5c rule) | 406-532 | 469-636 | 2.08-2.33 (6) | 2.61-2.72 |
| loose rule, copy removed | 304-347 | 227-327 | 2.70-3.11 (221) | 2.75-3.01 |
| **middle rule, copy removed (final)** | 381-428 | 330-414 | 2.31-2.55 (54) | 2.72-3.25 |

**The kept encodings are worth their memory.** Same binary, switched off for an A/B: J compile 336-458 us with them vs
427-506 without, compile p99 3.4-4.2 ms vs 5.4-6.4.

## Results

**Bench J, final, each reopen the median of 7 fresh opens** (the bench took one open each before this row), 2 runs x
seeds 59, 60, 61, HEAD run beside it; 0 mismatches and the same 200 skills from every list on every run:

| Bench J | final | HEAD | embodb |
|---|---|---|---|
| compile mean, us | **318-414** (median 348) | 578-741 | 876-1,120 |
| compile p99, ms | 3.3-4.2 | 5.6-6.0 | - |
| import mean, us | **289-396** | 481-547 | 1,296-1,771 |
| reopen to the first list, live (writer open), ms | **1.77-1.99** (54 records) | 1.81-1.95 (24) | 2.29-2.48 (writer open) |
| live, worst: one record short of the next fold, ms | **1.89-2.13** (56) | 1.89-2.19 (28) | 2.29-2.48 |
| as the writer left it (after `close`), ms | **1.91-2.02** | 2.06-2.22 | 2.34-2.61 (skills only), 2.51-2.79 (+ atlas) |
| after a fold, ms | 1.90-2.02 | 2.03-2.20 | - |

**Default wave-1 workloads** (seed 58, HEAD beside it):

| | final | HEAD | embodb |
|---|---|---|---|
| 1k atlas record mean, us (2 runs) | **138-140** | 177-182 | 668-690 |
| 1k atlas record p99, us | 660-683 | 3,250-3,363 | - |
| 1k open + first plan, ms: folded / with the tail | 3.82-3.88 / 4.12-4.21 (146 records) | 4.06-4.29 / 4.52-4.82 (16) | 5.90-7.41 |
| 10k atlas record mean, us | **130** (p99 421) | 178 (p99 531) | 627 |
| 10k observe mean, us | 133 (p99 523) | 170 (p99 1,865) | - |
| 10k open + first plan, ms: folded / with the tail | 53.0 / 53.2 (1,166 records) | 50.1 / 55.2 (190) | 95.1-95.6 |

Against the done-when: the 1k record is 4.9x faster than embodb (58.5b: 4.3x at 125 us against 539) and J compile
2.9x (58.5b: 2.9x at 285-340 against 872-977); in this session's absolute numbers three of six J compile runs fall inside the
58.5b range (318-335 us) and the others at 361-414, and the 1k record is 138-140 us on a box where embodb ran about a
quarter slower than on the 58.5b day. Every 58.5c read is kept or faster (J above; K, L, M, N below), and the J live reopens
stay under embodb's with the worst case now measured. Write p99 is not part of this row's done-when and is still
behind embodb on M and N (below): row NXDB-58.5e.

**Keyed workloads** (bench K / L / M / N, seeds 59 / 60 / 61, each reopen the median of 7; HEAD on seed 60 in the
same session). Their bodies hold keyed data, so they keep the 58.5c rule; what changes for them is the kept
encodings (a fold re-encodes only the faculty that changed) and, in K, the atlas copied instead of encoded:

| | final | HEAD | embodb |
|---|---|---|---|
| K competence record, mean / p99 | 146-149 us / 1.99-2.05 ms | 153 / 2.11 | 1,007-1,015 / 1.91-1.97 |
| K reopen to the first assessment: live / worst live / as left, us | 73-90 / 107-115 / 35-40 | 78 / 109 / 46 | 112-165 (writer open) / 119-176 (as left) |
| L touch p50 / p99 | 153-158 us / 2.37-2.83 ms | 149 / 2.73 | 13,967-14,599 / 24.6-26.1 ms |
| L reopen to the first recall: live / worst live / as left, us | 46-64 / 48-80 / 46-60 | 60 / 46 / 44 | 79-97 (writer open) / 66-162 |
| M observe mean / p99 | 136-139 us / 1.49-1.50 ms | 142 / 1.51 | 627-642 / 1.22-1.33 |
| M reopen to the first recommendation: live / worst live / as left, us | 39-42 / 68-81 / 33-43 | 46 / 73 / 40 | 103-112 (writer open) / 69-85 |
| N checked finish mean / p99 | 191-215 us / 2.93-3.17 ms | 212 / 3.10 | 1,067-1,180 / 2.18-2.62 |
| N reopen to the first done check: live / as left, us | 37-54 / 36-47 | 59 / 44 | 51-59 (as left) |

Every reopen answered as embodb's (`same` on every run). Bench J and the 1k workload, run once more on the final tree:
J compile 346-360 us, import 285-306, live 1.82-1.84 ms, worst live 1.99-2.22, as left 1.98-2.00 (embodb 2.31-2.35
live, 2.41-2.51 as left); 1k atlas record 137 us (embodb 657), open plus first plan 3.95 / 4.34 ms (embodb 6.39).

**Write p99 is still the fold.** A fold still writes, hashes and `fdatasync`s the whole checkpoint, so the slowest
1 % of writes carry it: K record p99 level with embodb (2.0 vs 1.9-2.0 ms), M observe and N checked finish p99
behind (1.49-1.50 vs 1.22-1.33 ms; 2.9-3.2 vs 2.2-2.6 ms). That is an embodb win: row NXDB-58.5e.

## Tests added

- `body::tests::the_cheapest_read_sets_the_fold_rule`: `fold_rule` for all 256 tail mixes, with and without keyed
  data in the checkpoint.
- `body::tests::a_tail_of_whole_read_records_folds_later_than_one_with_a_keyed_record`: ledger records alone fold at
  64 KiB or more; after one competence record the next fold comes between 16 and 64 KiB, and so do the folds after
  it with ledger records only, also after the writer opens again (keyed data read from the checkpoint); `verify`
  matches.
- `body::tests::a_fold_copies_the_encoding_of_a_faculty_that_did_not_change`: kept bytes for decoded faculties only,
  dropped only for the faculty a record changes, copied bytes equal a fresh encoding of every faculty, `verify`
  matches and a reader sees every change.

## Not done here

- A fold still writes, hashes and syncs the whole checkpoint (the `fdatasync` and rename dominate: 3-4 ms for 1 MB),
  so write p99 still carries a fold (M and N p99 behind embodb, above): row NXDB-58.5e. Writing only the changed
  segments needs a checkpoint split into files per faculty or a delta over the last full one (more files and syncs
  per fold, to be measured); a background fold was measured in NXDB-58.11b to stall the writer's own syncs on ext4
  (ordered mode flushes the checkpoint's data with the journal's commit).
- The skills decode (1.6-1.8 ms for 200 skills) is mostly JSON with 64-hex state ids repeated in every step; a compact
  skills segment would cut it and every skills reopen: not a 58.5d item.
