# NXDB-38i: the router word table is read when a query needs it, not at open

Plan row NXDB-38i ([plan](../roadmap/NXDB-ARCHITECTURE-PLAN.md)). Raw numbers (numbers only, no text):
[data/nxdb38i/compose.json](data/nxdb38i/compose.json) (one-shot compose, fresh and learned stores),
[profile.json](data/nxdb38i/profile.json) (open stages before 38i, upgrade cost),
[identity.json](data/nxdb38i/identity.json) (contexts compared with NXDB-38h),
[rss.json](data/nxdb38i/rss.json) (peak RAM of one compose),
[scale2000.json](data/nxdb38i/scale2000.json) (remember over 2,000 pages),
[bench-a.json](data/nxdb38i/bench-a.json) and [bench-b.json](data/nxdb38i/bench-b.json) (two NXDB-38 bench runs).
Benches: [scripts/bench/nxdb38b_scale.py](../../scripts/bench/nxdb38b_scale.py),
[scripts/bench/nxdb38_bench.py](../../scripts/bench/nxdb38_bench.py). Formats:
[files/nxdb-store-layout.md](../files/nxdb-store-layout.md#routerword-sums-v2-nxdb-38i).

## The gap

After NXDB-38h, every one-shot command still paid about 16 ms to open the router, on a fresh store as much as on
a learned one. A probe build (timers around the open stages, never committed) split one `nxdb compose` on the
fresh 241k-document bench store (ms, typical values):

| Stage | ms |
|---|---|
| open, total | 17.8 |
| reading `router/words` (9.3 MB) and checking every chunk's SHA-256 | 7.0-7.3 |
| validating every block of the word table | 6.5 |
| parsing `router/leaves` and `router/parts` (JSON) | 1.4 |
| compose itself (route, read, rank, render) | 6.3 |
| process wall time | 28 |

The whole table was read and checked so that open could sum the per-topic word totals (the naive Bayes class
totals). One question then reads a few dozen of its 3,000-odd blocks.

## What was built

* **Stored totals.** `store build` and `store compact` write a small router segment `router/word-sums`
  (`nxdb-word-sums-v1`: word count, pair count, one total per topic; 1,491 bytes on the bench store), computed from
  the table they write.
* **Lazy segment reads** (`partition.rs` `PartitionReader::lazy_segment`, `LazySegment`). Open keeps a duplicated
  handle of the router file whose manifest it verified. A chunk is read at its position when first needed, its
  SHA-256 is checked against the manifest, and it is kept. A chunk that fails stays failed.
* **Lazy word table** (`words.rs` `WordTable::load_lazy`). Open parses and checks the block index (magic, offsets
  increasing and inside the data, first words sorted) and checks that the stored totals fit it. A block is checked
  (`check_block`: bounds, UTF-8, order, topic numbers, counts) the first time a lookup or walk reads it, once.
* **Fail closed.** A failed chunk or block becomes a sticky `Index::word_table_error`. `Store::query` reports it as
  `router_error` with no matches, `nxdb store query` exits with the error, `compose`, `batch` and `concurrency`
  return it, and the MCP tool `nxdb_store_query` answers `store_damaged`.
* **Compaction.** `compact` makes the table resident first (`make_resident`: reads every chunk, runs the full
  validation, recomputes the totals and refuses if they differ from the stored ones). It rewrites a router that has
  no `router/word-sums` even without edits, so older stores are upgraded once (0.2 s on the bench store).
* Routers written before NXDB-38i, and platforms without positional reads, load and validate the table whole at
  open, exactly as before.

## Results

One-shot `nxdb compose STORE Q --render` against catdb `context Q`, one process per question, interleaved per
question, 100 NXDB-38c plain questions after 3 warm-ups, ms (cloud box, 4 cores, files in the OS page cache):

| Store | NXDB-38h | 38i, router without totals | **38i** | catdb |
|---|---|---|---|---|
| fresh bench store, p50 | 34.05 | 33.0 | **18.11** | 42.06 |
| fresh, mean | 44.06 | 42.28 | **27.0** | 60.82 |
| after 2,000 learned pages, p50 | 45.59 | 44.04 | **29.08** | 41.06 |
| after 2,000 learned pages, mean | 56.38 | 53.95 | **38.76** | 41.35 |

The "router without totals" column is the 38i binary on a store written before 38i: no gain until `store compact`
adds the totals. On the learned store NXDB is now ahead of catdb at the median and the mean.

Peak RAM of one compose (20 questions, MiB p50): fresh 17.4 -> **9.1** (catdb 9.0); learned 22.2 -> 14.1. This
closes most of the RAM gap NXDB-34 and NXDB-36 left open (catdb 9-10 MiB).

NXDB-38 bench (two runs, p50, NXDB-38h -> 38i, catdb in brackets):

| Measure | NXDB-38h | NXDB-38i | catdb |
|---|---|---|---|
| question about an imported document | 38.6 / 38.2 ms | **23.4 / 23.1** | 50.1 / 49.8 |
| phrase of an imported document | 31.5 / 31.8 | **16.7 / 16.4** | 33.8 / 34.0 |
| question about a remembered page | 37.1 / 36.6 | **22.7 / 22.8** | 50.4 / 49.3 |
| phrase of a remembered page | 31.0 / 30.4 | **15.8 / 16.0** | 33.8 / 33.6 |
| page answers found | 60 / 60 | 60 / 60 | 8 / 60 |
| remember | 10.9 / 10.8 | 10.6 / 10.6 | 12.1 / 11.9 |
| research lookup | 2.7 / 2.7 | 2.7 / 2.7 | 3.6 / 3.8 |
| import 120 parts, docx / pdf (s) | 0.082, 0.059 / 0.24, 0.20 | 0.063, 0.056 / 0.197, 0.197 | 0.90, 0.83 / 0.73, 0.74 |

Remember over 2,000 pages (edit-only open, which never read the word table): 15.14 ms at 2,000 pages vs catdb
27.71 (38h 15.39), same edits and research file sizes as 38h.

**Same answers.** `nxdb compose-batch` contexts (every field but the timing: render, ids, path, bytes and
partitions read) for 2,000 known, 2,000 topical and 1,000 plain questions, 38h binary against 38i binary:
identical on the fresh store (lazy against resident), on the learned store (38h-written against 38i-written), and
on one learned store read by both binaries (old router). 15,000 of 15,000 compared contexts identical.

## Row target

| Target | Result |
|---|---|
| One-shot compose on the fresh bench store at least 10 ms faster | 34.05 -> 18.11 ms p50 (-15.9 ms): met |
| Every context identical | 15,000 / 15,000: met |
| A changed byte in any block still refused when that block is read | unit and store tests (below): met |
| `nxdb verify` still checks the whole file | unchanged (`verify_all` reads every chunk): met |

Still open from NXDB-38h, now in NXDB-38j: the learned store composes 11 ms slower than the fresh one (29.1 vs
18.1 ms). The 38h profile puts it in the edits head, the edit word tables, the journal records and opening the
286 edited partitions.

## Checks

* `cargo test --release -p nxdb`: 136 unit + 2 process tests pass. New:
  * `words::tests::lazy_tables_answer_like_resident_ones_and_fail_closed`: a table spanning several chunks answers
    every lookup and walk like the resident one, one lookup reads at most the two chunks its block spans, wrong totals are refused
    at load and by `make_resident`, a changed chunk and a hash-valid block naming a topic out of range fail closed,
    and the error stays.
  * `store::tests::lazy_router_answers_like_resident_and_fails_closed`: a 6,000-document store gives identical
    `query`, `compose` and posteriors lazy, resident, with an old router and after the upgrade compaction; compact
    is a no-op with totals; a changed byte in `router/words` sets `router_error`, empties the matches, makes
    compose fail, and makes compact refuse with "does not match its hash".
* `cargo clippy --release -p nxdb --all-targets -- -D warnings`: clean. The Windows positional read was
  type-checked for `x86_64-pc-windows-msvc` in a scratch crate (the full crate cannot be checked for Windows in the
  cloud box: ring's C build).
* The data files hold numbers only. `gitleaks detect --no-git` on them found no leaks.

## Reproduce

```sh
# upgrade a copy of the bench store (adds router/word-sums), then time one-shot compose against catdb
cp -a ~/stores/dbpedia /tmp/nx38i && target/release/nxdb store compact /tmp/nx38i
# one process per question, alternating: `nxdb compose /tmp/nx38i "<question>" --render`
# and `nexus-catdb --db ~/stores/full.catdb context "<question>"`
# remember over 2,000 pages, then the same timing on the learned copies under --work
python3 -I scripts/bench/nxdb38b_scale.py --nxdb target/release/nxdb --catdb ../nexus-engine/target/release/nexus-catdb \
  --nxdb-store /tmp/nx38i --catdb-file ~/stores/full.catdb --work /tmp/nx38i-scale --pages 2000 --block 250
# NXDB-38 bench on fresh copies (it writes to them)
python3 -I scripts/bench/nxdb38_bench.py --nxdb target/release/nxdb --catdb ../nexus-engine/target/release/nexus-catdb \
  --docconv "$PWD/../nexus-engine/target/release/nexus-docconv" --nxdb-store /tmp/nx-copy \
  --catdb-file /tmp/cat-copy.catdb --work /tmp/nx38-work > bench.json
# same answers: compose-batch with both binaries, compare every field except compose_ms
target/release/nxdb compose-batch /tmp/nx38i queries-known-eval.jsonl > known.jsonl
```

The store is the v2 bench store built from DBpedia abstracts (CC BY-SA). No document text is kept in this
repository.
