# NXDB-36: open in milliseconds (2026-12-12)

**Question:** NXDB-34 found the one row where catdb beat NXDB: a one-shot command (start the process, open the store,
answer one question) took 0.10 s for catdb and 0.59 s for NXDB. Can NXDB open fast enough to win that row too,
without changing a single answer?

**Answer, measured:** yes. On the same 240,942-document store, a one-shot `nxdb compose` now takes **0.046 s**
(median of 70 runs) against catdb's 0.104 s and the old 0.587 s. Every routing score, every composed context and
every known-item hit is identical to before. The router file is 2.25 times smaller, the process uses 16 to 27 MiB
instead of 191 MiB, and teach, forget and compact got faster as a side effect.

Raw numbers: [data/nxdb36/runs.json](data/nxdb36/runs.json) (everything below),
[data/nxdb36/oneshot.json](data/nxdb36/oneshot.json) (one-shot timings), and the before/after `route-bench` and
`route-calib` reports in [data/nxdb36/](data/nxdb36/).

## 1. Where the time went

Profiled on the NXDB-34 store with the NXDB-34 code (in-process open, `route-bench` `build_s` = 0.513 s):

| Step at open | Time |
|---|---|
| Turn the leaf-major topic counts into per-level naive Bayes tables (`Index::from_counts`) | **about 400 ms** |
| Everything else: read and verify `router.nxdbp` (21.9 MB), load the sketches, read every partition's manifest | about 110 ms together |
| Answer one question (not part of open) | 3 to 40 ms |

The router stored, for every topic, the count of every word in it. Every open had to invert that into "for every word,
its count in each topic" before the first question could be scored.

## 2. What changed

| Change | Effect |
|---|---|
| **Router v2** (`router_format = nxdb-router-v2`): words stored word-major, sorted, in blocks of 64 with a block index (`router/word-index` + `router/words`), varint-packed | open reads the table as it is; no inversion. Router 21.9 MB -> 9.7 MB |
| **Partition list in the router** (`router/parts`): file name, shard, topic, sizes and the expected Merkle root of every partition | open touches no partition file; a partition is opened only when a question reads it |
| **Expected-root check** on every partition read | a whole partition file swapped for another valid one is now refused (before, only a changed byte inside a file was caught) |
| **Parallel chunk verification** for reads of 8 or more chunks (at most 8 threads) | large reads (the router, big partitions) hash on several cores; same bytes and the same error on a bad chunk (unit test); its share of the gain was not measured separately |
| **Parallel word-table checks** (at most 4 threads) | every block is still checked (sort order, UTF-8, counts, leaf numbers) before use |
| **`--sliced one-shot`** (default for `compose` with one question and for `store query`) | the sliced sketch rows a question needs are read from disk (0.5 ms) instead of loading the whole 19 MB file into RAM (25 ms) |
| **Teach / forget work on the word table directly** (an overlay of changed words) | no per-open conversion for edited stores either |
| **`store compact` upgrades a v1 store** to v2 even with no edits | old stores get the speed-up with one command; a fresh `store build` writes a byte-identical router |

Not done: reading only the question's words lazily. The whole word table is read and checked at open (about 16 ms on
this store), because the topic totals the scores need are sums over all words. At 16 ms this was not worth a second
format; it is the first thing to revisit if a store's router grows past about 100 MB.

## 3. Results

### Same answers

| Check | Questions | Result |
|---|---|---|
| `route-bench`: every router configuration, recall, partitions, bytes, modelled read time | 2,000 known + 2,000 topical | **0 differences** (v1 store, old binary vs v2 store, new binary) |
| `route-calib`: NLL, ECE and fitted temperature at full float precision | 2,000 topical | **0 differences** |
| `compose-batch`: id, sources, rendered context, tokens, bytes read, partitions read and unreadable, path | 2,000 known | **2,000 / 2,000 identical** |
| same | 2,000 topical | **2,000 / 2,000 identical** |
| New binary on the old v1 store (read through a converter) | 4,000 | 0 differences |
| Known-item hit: before / v2 / after 402 edits and a compact | 2,000 | 1,982 / 1,982 / 1,982 (99.1 %) |
| Unit test `router::tests::scores_match_the_v1_model`: scores bit-identical to the v1 formula, flat and level 1, after a round trip, after teach then forget | | pass |

The scores are bit-identical because the per-topic sums run over the question's words in the same order, from the same
integer counts, as before.

### One-shot command (process start + open + one 1,024-token context)

Interleaved, 7 rounds over 5 known-item and 5 topical questions, files in the page cache
(`scripts/bench/nxdb36_oneshot.py`):

| Command | Known p50 | Topical p50 | All p50 | Peak RAM |
|---|---|---|---|---|
| `nxdb compose` (new default, sliced rows from disk) | **31.7 ms** | **66.7 ms** | **46.3 ms** | 16 to 27 MiB |
| `nxdb compose --sliced auto` (sliced sketch loaded into RAM) | 54.7 ms | 88.0 ms | 64.6 ms | 45 MiB |
| `nexus-catdb context` (defaults, k = 4) | 87.4 ms | 202.1 ms | 104.0 ms | 9 to 10 MiB |
| `nxdb compose`, NXDB-34 binary on the v1 store | 564.2 ms | 604.5 ms | 586.7 ms | 191 MiB |

NXDB is now 2.2 times faster than catdb for a one-shot question, and 12.7 times faster than before. catdb still uses
less memory for one question (SQLite reads pages on demand); NXDB's 16 to 27 MiB is the checked word table plus the
partitions the question reads.

In-process open (`route-bench` `build_s`, router plus sketches): 0.513 s -> **0.056 s**. Reading a v1 store with the
new binary costs 0.683 s (it converts at open), so run `nxdb store compact` once on old stores.

Open profile with the v2 router: router words and leaves 16 ms, partition list 1.5 ms, sliced sketch into RAM 25 ms
(`auto`) or 0.5 ms (`one-shot`), question 8 to 10 ms.

### Build, edits and compact

| Measure | Before (NXDB-34) | Now |
|---|---|---|
| `store build` 240,942 documents | 19.8 s, 1.67 GB peak | 16.7 s, 1.67 GB peak |
| Store size (documents, sketches, router, sliced sketch, id index) | 249.8 MB | 237.6 MB |
| Router file | 21.9 MB | 9.7 MB |
| `store edit-bench --n 200`: open | 0.669 s | 0.048 s |
| teach p50 / forget p50 | 5.37 / 7.86 ms | 5.06 / 7.44 ms |
| whole edit run wall / peak RAM | 4.05 s / 230 MiB | 2.92 s / 47.7 MiB |
| teach + forget exact, probe returns the same documents | yes | yes |
| `store compact` after 402 edits (with sliced rebuild) | 1.70 s, 236 MiB | 0.57 s, 99 MiB |
| Audit log after compact | | 404 entries, chain ok |

## 4. Security notes

* **Whole-file swap now caught.** Each partition's expected Merkle root lives in the router (which is itself
  chunk-verified and can be signed). A partition file replaced by another valid partition, for example one copied from
  a different store, used to be served; it is now refused and listed in `partitions_unreadable` (CWE-345, NIST SI-7).
* **Stray files refused.** A `pNNNNNN.nxdbp` file in `parts/` that neither the router nor the edits file lists makes
  open fail, so a planted partition cannot be picked up (CWE-345). A listed file that is missing keeps its place and is
  reported unreadable, as before.
* **Hostile word tables.** Every block of the word table is checked before use: offsets strictly increasing and in
  bounds, entries sorted and unique, UTF-8, the first word matching the index, leaf numbers in range, counts at least 1,
  sizes capped (CWE-20, CWE-400). Tests flip bytes and feed non-increasing offsets.
* **No overflow.** Topic totals use saturating sums, edit arithmetic uses i128 and checks before changing anything
  (CWE-190).
* **Old binaries cannot read a v2 store**: they stop with `missing segment router/topics` rather than misread it.

## 5. Limits

* One corpus, one machine, files in the page cache: this measures CPU and syscalls, not cold drives (NXDB-PC-6).
* catdb was measured with its CLI defaults (k = 4), as in NXDB-34; the one-shot row compares tools, not equal context
  sizes. Context quality at matched sizes is NXDB-34's table.
* Every "now" number ran on an idle box (a guard-model evaluation had finished). The NXDB-34 "before" queries and
  edits also ran with that evaluation paused, so those rows compare fairly; the "before" build ran while it used about
  2.6 cores, so the build-time row (19.8 s -> 16.7 s) is not a fair comparison and is not claimed as a gain.

## 6. Reproduce

```bash
nxdb store build ~/rb-data/s200/corpus.jsonl ~/nx36/store && nxdb store slice ~/nx36/store
# or upgrade an existing v1 store in place:
nxdb store compact ~/nx34/nxdb-fresh
nxdb route-bench --dir ~/rb-data/s200 --store ~/nx36/store > route-bench-v2.json
nxdb route-calib --dir ~/rb-data/s200 --store ~/nx36/store > route-calib-v2.json
nxdb compose-batch ~/nx36/store q-known.jsonl > known.jsonl      # compare with NXDB-34's output
python3 -I scripts/bench/nxdb36_oneshot.py --nxdb target/release/nxdb --store ~/nx36/store \
  --old-nxdb ~/nx34/nxdb-v1-bin --old-store ~/nx34/nxdb-fresh \
  --catdb ~/nexus-engine/target/release/nexus-catdb --catdb-db ~/nx34/full.catdb \
  --known q-known.jsonl --topical q-topical.jsonl > oneshot.json
cp -r ~/nx36/store ~/nx36/edit && nxdb store edit-bench ~/nx36/edit ~/rb-data/s200/corpus.jsonl --n 200
nxdb store compact ~/nx36/edit && nxdb store log ~/nx36/edit
```
