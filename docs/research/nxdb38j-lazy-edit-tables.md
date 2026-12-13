# NXDB-38j: edit word tables read per block, edited partitions' sketches read where the edit wrote them

Plan row NXDB-38j ([plan](../roadmap/NXDB-ARCHITECTURE-PLAN.md)). Raw numbers (numbers only, no text):
[data/nxdb38j/compose.json](data/nxdb38j/compose.json) (one-shot compose, every store and order),
[profile.json](data/nxdb38j/profile.json) (open stages before and after),
[identity.json](data/nxdb38j/identity.json) (contexts compared with NXDB-38i),
[rss.json](data/nxdb38j/rss.json) (peak RAM of one compose),
[remember.json](data/nxdb38j/remember.json) (remember, 38i and 38j interleaved on the same store),
[scale2000.json](data/nxdb38j/scale2000.json) (remember over 2,000 pages, J2 build),
[bench-a.json](data/nxdb38j/bench-a.json) and [bench-b.json](data/nxdb38j/bench-b.json) (two NXDB-38 bench runs).
Benches: [scripts/bench/nxdb38b_scale.py](../../scripts/bench/nxdb38b_scale.py),
[scripts/bench/nxdb38_bench.py](../../scripts/bench/nxdb38_bench.py). Formats:
[files/nxdb-store-edits.md](../files/nxdb-store-edits.md).

## The gap

After NXDB-38i a one-shot compose on the fresh bench store took about 18 ms, but about 29 ms on a store that had
remembered 2,000 pages (catdb about 41). A probe build (timers around the open stages, never committed) split the
extra open time on the learned store (286 edited partitions, 53 edit word tables):

| Stage (learned store, 38i code) | ms |
|---|---|
| edits load (checkpoint head JSON, journal, record heads) | 1.9 |
| edit word tables: decode and validate every table whole, to sum the per-topic totals | 4.2 |
| open the 286 edited partitions (manifest parse, chunk check) to get their sketches, 4 threads | 3.6 |

## What was built

* **J1: tables that store their totals.** Edit word tables are now `NXDBEWT2`: the header also holds the word
  count, the pair count and the signed total per topic. A full open reads the header and block index only, checks
  that the stored counts fit the index, and uses the stored totals. A block is hash-checked and validated (same
  checks as a whole decode) the first time a lookup reads it. The checkpoint is now `nxdb-edits-v4`, written in
  64 KiB chunks (v3: 1 MiB), and its table is read positionally through the handle the open already verified
  (`LazySegment`, as the router since NXDB-38i). A failure is sticky and every query surface fails closed. Fold and
  `store compact` decode every table whole and refuse when stored and computed numbers differ. `NXDBEWT1` tables
  and v1 to v3 checkpoints are still read whole; the first 38j edit folds them into v4.
* **J2: sketch places.** Each edit records, for the partition it wrote, the offset of its `router/sketch` segment
  and the SHA-256 of those bytes. A full open that may use the sliced sketch reads exactly those bytes (4 threads)
  and uses them only when the hash matches; otherwise it opens the file as before (root check, chunk check). The
  partition's root is checked when a query first reads its documents.

Edit tables at open went from 4.2 to 1.1 ms (J1). Not built, after measuring: a binary edits head and a skipped
teardown at exit (row NXDB-38k, below).

## Results

One-shot `nxdb compose STORE Q --render` against catdb `context Q`, one process per question, 100 NXDB-38c plain
questions after 3 warm-ups, ms, cloud box with 4 cores, files in the OS page cache. The order of the variants is
shuffled for every question (seed 38); the fixed order used for 38h and 38i gave the variant that runs right after
another on the same store about 2 ms (see `final_fixed_order` in compose.json).

| Store | 38i | **38j** | catdb |
|---|---|---|---|
| 2,000 remembered pages (written by 38i), p50 | 29.02 | 29.45 unfolded (v3 read whole); **25.76** after one 38j edit folded it | 38.28 |
| same, mean | 38.54 | 38.82; **34.83** | 39.29 |
| 2,000 remembered pages written by 38j, p50 | | 24.82 | |
| fresh bench store, p50 | 18.04 | 18.24 | |

Learned compose is now 3.3 ms faster on the same documents and 12.5 ms faster than catdb at p50; the gap to the
fresh store went from 11.0 to 7.5 ms. The row's target (within 2 ms of fresh) is **not met**.

**Same answers.** `nxdb compose-batch` contexts (every field but the timing) for 2,000 known-item, 2,000 topical and
1,000 plain questions: 38j equals 38i on the fresh store, on the 38i-written learned store, and on the same store
after 38j folded it to v4 (one teach of a nonsense page, then its forget): 15,000 of 15,000 identical, no errors.

**Remember.** Interleaved per page (order shuffled) on two copies of the 38i-written store, 120 pages of 2,000
words after 5 not counted: 38i 15.23 ms p50, 38j 15.40 (means 16.56 / 16.62): no measurable change. The
2,000-page scale run on the J2 build (15.8 vs catdb 27.0 ms at 2,000 pages) ran at another time than the 38i run
(15.1); the interleaved run is the fair comparison. The one fold of an older store by its first 38j edit took about
80 ms (teach 82 ms, the following forget 17 ms).

**Peak RAM** of one compose, p50 over 40 questions: learned 15.2 -> 14.0 MiB (catdb on its learned file 14.1); fresh
13.8 both.

**NXDB-38 bench** (two runs each, fresh copies): research questions 22.7 -> 20.9 ms p50 (catdb 50), research phrases
15.9 -> 14.1 ms (catdb 34); document questions and phrases, remember, lookup and import unchanged; every recall count
the same (pages answered 60 / 60 vs catdb 8 / 60).

## What is left (row NXDB-38k)

Open stages on the 38j-written learned store against the fresh store (cumulative ms from the start of open,
median of 30 composes):

| Stage | fresh | learned |
|---|---|---|
| router read | 2.34 | 2.32 |
| edits load (head JSON 190 KB: parts 87 KB, ids_added 54 KB, text_keys 62 KB) | +0.04 | +1.69 |
| edit tables (lazy) | +0 | +0.65 |
| list and open partitions, loop | +1.35 | +1.76 |
| edited partitions' sketch bytes (286, 4 threads) | +0.05 | +2.12 |
| sliced sketch, device class | +0.54 | +0.64 |
| open total | 4.3 | 9.2 |

The sketch stage spends, summed over its 4 threads, 2.2 ms on SHA-256 (2.35 MB; the same 1.55 ms on one core with
`sha2` 0.10.9 or `ring` 0.17.14, both using the CPU's SHA extensions), 1.4 ms on first-touch page faults of the new
bitmaps, and 1.1 ms on opening and reading. Hashing the bytes used is the floor for per-partition sketches;
storing the edited partitions' rows sliced in the checkpoint at fold time would let a query read only the rows its
word pairs need. Freeing the store at exit costs 0.3 ms fresh and 0.7 ms learned. These, and a binary or lazily
parsed edits head, are row NXDB-38k; each is to be built only if a bench shows the gain.

## Reproduce

```sh
# learned store: remember 2,000 pages (writes copies under --work), then interleaved one-shot timing per question
python3 -I scripts/bench/nxdb38b_scale.py --nxdb target/release/nxdb --catdb ../nexus-engine/target/release/nexus-catdb \
  --nxdb-store /tmp/nx-fresh --catdb-file ~/stores/full.catdb --work /tmp/nx38j-scale --pages 2000 --block 250
# one process per question, variants in shuffled order: `nxdb compose STORE "<question>" --render`
# and `nexus-catdb --db FILE context "<question>"`
# NXDB-38 bench on fresh copies (it writes to them)
python3 -I scripts/bench/nxdb38_bench.py --nxdb target/release/nxdb --catdb ../nexus-engine/target/release/nexus-catdb \
  --docconv "$PWD/../nexus-engine/target/release/nexus-docconv" --nxdb-store /tmp/nx-copy \
  --catdb-file /tmp/cat-copy.catdb --work /tmp/nx38-work > bench.json
# same answers: compose-batch with both binaries, compare every field except compose_ms
target/release/nxdb compose-batch /tmp/nx38j-scale/nx queries-known-eval.jsonl > known.jsonl
```

The store is the v2 bench store built from DBpedia abstracts (CC BY-SA). No document text is kept in this
repository.
