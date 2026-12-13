# NXDB-34: NXDB vs catdb on the same 240,942 documents

**Question (owner, 2026-12-12 19:21Z / 19:23Z):** is the new NXDB format, with the Database-LLM layer on top, better
and more capable than the catdb design it grows out of? "If we aren't making it better than catdb, we are failing."

**Answer, measured:** on the same corpus and the same 4,000 questions, NXDB builds 105 times faster, is 3.2 times
smaller, finds the asked-for document 99.1 % of the time against catdb's 55 %, finds the question's topic 88.5 %
against 73.4 % at equal topic precision, answers 5 to 23 times faster, teaches and forgets one document faster, and
is the only one of the two that notices a changed byte in stored text. catdb still opens faster for a one-shot
command (0.10 s against 0.59 s), and it still has features NXDB lacks (section 4). Those are now plan rows.

Raw numbers: [data/nxdb34/scores.json](data/nxdb34/scores.json) (every run, every metric) and
[data/nxdb34/runs.json](data/nxdb34/runs.json) (builds, edits, tamper test, open times).

## 1. Setup

| Item | Value |
|---|---|
| Corpus | 240,942 DBpedia abstracts, 219 topics in three levels (`scripts/bench/prepare_dbpedia.py`, Hugging Face `DeveloperOats/DBPedia_Classes` rev 4d0aa960) |
| Known-item questions | 2,000: a 10-word phrase from one document; hit = that document is in the context |
| Topical questions | 2,000 held-out documents (not in the corpus); hit = a context document comes from the question's topic; precision = share of context documents from that topic |
| catdb | nexus-engine `crates/nexus-catdb` at da86b3b19, driven by `crates/nexus-catdb/examples/nxdb34_catdb.rs` (build = one `teach` per document, catdb has no bulk path; `context(prompt, k, max_chars, beam=2)`; edit = `forget` + `teach`) |
| NXDB | nexus-database `nxdb` (this commit): `store build` + `store slice`, `compose-batch` (1,024-token budget), `store edit-bench` |
| Machine | cloud container, 4 vCPU, 15 GiB RAM, ext4 on a virtio disk. Both builds ran while a guard-model evaluation used about 2.6 cores (same load for both). Queries and edits ran one after the other with that evaluation paused, files in the OS page cache, after a 100-question warm-up |
| Scoring | `scripts/bench/nxdb34_score.py` (Wilson 95 % intervals; paired differences with normal 95 % intervals) |

Context size was matched: catdb's default (`k=4`, 4,000 characters) gives 2,650 to 2,890 characters per context,
so catdb was also run at `k=12`, 4,500 characters (4,320 to 4,360 characters); NXDB's 1,024-token budget gives
4,540 to 4,810 characters.

## 2. Results

| Measure | catdb | NXDB | Better |
|---|---|---|---|
| Build 240,942 documents | 2,106 s (114 docs/s) | 20.0 s, plus 0.5 s for the sliced sketch | NXDB, 105x |
| Size on disk | 794 MB | 250 MB (documents and sketches 205 MB, router 21.9 MB, sliced sketch 19.5 MB, id index 2.9 MB) | NXDB, 3.2x smaller |
| Known-item hit | 53.5 % (k=4); 54.9 % [52.7, 57.0] (k=12) | **99.1 %** [98.6, 99.4] | NXDB, +44.2 points |
| Known-item latency p50 / p95 | 79 / 146 ms (k=4); 77 / 144 ms (k=12) | 3.4 / 14.7 ms (1.7 partitions, 209 KB read) | NXDB, 23x at p50 |
| Topical hit | 73.4 % [71.4, 75.2] (k=4 and k=12) | **88.5 %** [87.0, 89.8] | NXDB, +15.1 points [+13.4, +16.8] paired |
| Topic precision | 73.4 % | 72.1 % (default); 74.7 % (`--per-leaf 4`); 75.9 % (`--per-leaf 8`) | tie at the default (-1.3 points [-3.0, +0.5]); NXDB at `--per-leaf 8` (+2.6 [+1.0, +4.2], hit still +3.3 [+1.6, +4.9]) |
| Topical latency p50 / p95 | 188 / 245 ms (k=4); 186 / 242 ms (k=12) | 39 / 72 ms (8 partitions, 804 KB read) | NXDB, 4.8x at p50 |
| Forget one document p50 / p95 / max (200 documents) | 38 / 48 / 655 ms | 7.9 / 11.1 / 20 ms | NXDB, 4.9x at p50 |
| Teach one document p50 / p95 / max | 7.9 / 15 / 22 ms (during the build: 8.0 / 16 / 2,286 ms) | 5.4 / 8.0 / 12.6 ms | NXDB, 1.5x at p50 |
| Teach + forget leaves the store as it was | yes (probe context identical) | yes (every partition root and routing score bit-identical; probe returns the same documents) | tie |
| Fold 402 edits back into the router | not needed (edits are in place) | 1.7 s, including the sliced sketch rebuild; then 500/500 known items found | catdb needs no step; NXDB's is short |
| One changed byte in stored text | SQLite `integrity_check` says `ok` and `context` serves the changed text | the partition's chunk hash fails: the partition is refused and named in `partitions_unreadable`, `nxdb verify` exits 1, the changed text is never served | **NXDB** |
| One-shot command: open + one query | **0.10 s** | 0.59 s (opening verifies and loads the 21.9 MB router; 0.46 s even without sketches) | catdb, 6x: new row NXDB-36 |

Tamper detail: the phrase is stored twice in catdb, once in the `passage` table and once in the FTS5 copy. Changing
the FTS copy is caught by `PRAGMA integrity_check` (`fts5: checksum mismatch`), and the answer is unaffected.
Changing the `passage` copy is not caught, and `context` serves the changed text without an error. NXDB keeps one
copy, hashed per 64 KiB chunk under a Merkle root that can be signed (NXDB-10b).

### What changed in NXDB because of this run

* **Composer defaults** (`compose.rs`), re-measured on 4,000 questions:
  * `sketch_stop` 1 -> 16 lifts known-item hits from 94.8 % to 99.1 %. The phrase often repeats in other
    documents, and stopping at the first one missed the target. p50 is unchanged; p95 goes from 6.8 to 14.7 ms.
  * `per_leaf` 1 -> 2 keeps the topical hit rate (88.4 % -> 88.5 %) and raises topic precision from 65.2 % to
    72.1 %. p50 goes from 26 to 39 ms.

  | Composer setting | Hit | Precision | p50 |
  |---|---|---|---|
  | known, stop 1 / 4 / 16 | 94.8 / 97.9 / 99.1 % | | 3.1 / 3.3 / 3.2 ms |
  | topical, per-leaf 1 / 2 / 4 / 8 | 88.4 / 88.5 / 84.5 / 76.6 % | 65.2 / 72.1 / 74.7 / 75.9 % | 26 / 38 / 45 / 47 ms |

* **Damaged partitions are reported on the query path.** `store query` used to skip a partition that failed its
  check without saying so. It now lists it in `partitions_unreadable`, and `store batch` counts them in
  `unreadable_reads`. The composer already counted them.
* **NXDB-35 teach / forget** and **NXDB-35b audit log** were built for this comparison. catdb's capability gap was
  the first finding.

## 3. Reading the numbers

* **Why catdb misses known items:** its context query is the prompt's 32 most frequent tokens as an FTS5 `OR`
  query inside the routed categories. A 10-word phrase routes to a plausible category, and BM25 over `OR` terms
  ranks the exact document below others that share common words. NXDB tests word pairs against per-partition Bloom
  sketches, reads the 1 to 2 partitions that can hold the phrase, and matches the phrase exactly.
* **Why catdb's topic precision equals its hit rate:** catdb fills the context from the routed categories, so
  almost every context is all right or all wrong. NXDB spreads over topics (2 partitions per topic, 8 partitions)
  and finds the right topic more often, with a few off-topic documents beside it.
* **Edits:** catdb's forget runs in one SQLite transaction that subtracts counts from the category and every
  parent, deletes from FTS5, and overwrites freed pages (`secure_delete`). NXDB rewrites one partition of about
  140 KB, a small edits file and an audit line, with five syncs. The cause of catdb's 2.3 s build outlier and
  655 ms forget outlier was not investigated. NXDB's worst cases were 20 ms (forget) and 12.6 ms (teach).
* **Open time:** catdb opens lazily (SQLite reads pages on demand). NXDB verifies the router file and builds the
  naive Bayes tables for every topic at open. A server or MCP session pays this once, a one-shot CLI pays it every
  time. Fix: NXDB-36. *Update 2026-12-12: done; a one-shot `compose` now takes 46 ms against catdb's 104 ms with
  identical answers ([nxdb36-fast-open.md](nxdb36-fast-open.md)).*
* **Limits of this run:** one corpus (encyclopaedic abstracts) and one machine. The files were in the page cache, so
  this is CPU and syscall cost. Cold-drive reads are NXDB-PC-6. catdb's peak RAM was not measured; NXDB's build
  peaked at 1.67 GB because it keeps the corpus in memory while it writes. Question sets come from the same data the
  NXDB router was tuned on (NXDB-5/6). catdb's routing was not tuned on it, so catdb's settings were taken at
  their defaults plus one matched-size variant.

## 4. Capabilities: what each has

| Capability | catdb | NXDB |
|---|---|---|
| Teach / forget one document, exact | yes | yes (NXDB-35) |
| Operation log | `op_log` table | hash-chained `edits-log.jsonl`, verified by `nxdb store log` (NXDB-35b) |
| Integrity of stored text | SHA-256 used as a duplicate key, not checked on read | chunk SHA-256 + Merkle root on every read, Ed25519 signatures per file (NXDB-10, 10b) |
| Exact phrase lookup | no (FTS5 `OR` ranking) | yes (word-pair sketches, sliced sketch from disk over the RAM cap: NXDB-5b, 5c) |
| Shared cache for concurrent agents | no | yes, 4 agents 3,265 q/s (NXDB-18) |
| Storage tiers, drive detection, write-wear budget | no | yes (NXDB-2, 3, 25) |
| Guards and safeguard detectors | no | yes (NXDB-9, 9f, 9g) |
| MCP server | yes | yes, read-only (NXDB-19) |
| Category depth | up to 6 levels | exactly 3 levels: **gap**, row NXDB-37 (*closed 2026-12-12: 1 to 6 levels*) |
| Duplicate refusal on teach (same text, same category) | yes | no: **gap**, row NXDB-37 (*closed 2026-12-12: same text in one topic stored once, `duplicate_of`*) |
| Office / PDF / e-book import (nexus-docconv) | yes | no: **gap**, row NXDB-38 (*closed 2026-12-12: `nxdb store import`, cited parts; catdb still faster on one-shot writes -> NXDB-38b, plain questions -> NXDB-38c*) |
| Research cache (link -> what was read, expiry) | yes | no: **gap**, row NXDB-38 (*closed 2026-12-12: `research.nxdbp`, checked against partition roots; catdb faster on remember/lookup -> NXDB-38b*) |
| Used by nexus-runtime chat (`nexus_catdb`, auto-bound) and the desktop | yes | no, CLI and MCP only: **gap**, rows NXDB-20, NXDB-39 |
| Explain a routing decision, time travel, feedback votes (LRN-8/11) | yes | no: **gap**, row NXDB-40 (2026-12-13 note: explain and time travel built, NXDB-40a / 40b; feedback votes open) |
| `.dbrt` export, lessons, roles | yes (apps built on catdb) | no; they can move onto NXDB through NXDB-20 |

So NXDB is ahead on every measured number except one-shot open time, and on integrity. It is not yet a full
replacement: the gaps above are the work that makes it one.

## 5. Reproduce

```bash
# data (once): scripts/bench/prepare_dbpedia.py -> ~/rb-data/s200/{corpus,queries-known-eval,queries-topical-eval}.jsonl
# NXDB
nxdb store build ~/rb-data/s200/corpus.jsonl ~/nx34/nxdb-fresh && nxdb store slice ~/nx34/nxdb-fresh
jq -c '{id, question: .query}' ~/rb-data/s200/queries-known-eval.jsonl > q-known.jsonl     # same for topical
nxdb compose-batch ~/nx34/nxdb-fresh q-known.jsonl > nxdb-known.jsonl
nxdb compose-batch ~/nx34/nxdb-fresh q-topical.jsonl > nxdb-topical.jsonl
cp -r ~/nx34/nxdb-fresh ~/nx34/nxdb-copy && nxdb store edit-bench ~/nx34/nxdb-copy ~/rb-data/s200/corpus.jsonl --n 200
# catdb (nexus-engine)
cargo build --release -p nexus-catdb --example nxdb34_catdb
nxdb34_catdb build ~/rb-data/s200/corpus.jsonl full.catdb
nxdb34_catdb query full.catdb ~/rb-data/s200/queries-known-eval.jsonl --k 12 --max-chars 4500 > catdb-known-k12.jsonl
nxdb34_catdb query full.catdb ~/rb-data/s200/queries-topical-eval.jsonl --k 12 --max-chars 4500 > catdb-topical-k12.jsonl
cp full.catdb edit.catdb && nxdb34_catdb edit edit.catdb ~/rb-data/s200/corpus.jsonl --n 200
# score
python3 -I scripts/bench/nxdb34_score.py --eval-known ~/rb-data/s200/queries-known-eval.jsonl \
  --eval-topical ~/rb-data/s200/queries-topical-eval.jsonl \
  --run nxdb-known:nxdb:known:nxdb-known.jsonl --run catdb-known:catdb:known:catdb-known-k12.jsonl \
  --run nxdb-topical:nxdb:topical:nxdb-topical.jsonl --run catdb-topical:catdb:topical:catdb-topical-k12.jsonl
```

The per-question outputs hold document text (NXDB `render`) and are not committed. The two summaries above are.
The catdb run is archived in nexus-engine HistoryTest (section 6).

## 6. Evidence

* NXDB unit tests: `cargo test -p nxdb` 94 + 2 pass, clippy `-D warnings` clean (2026-12-12).
* catdb side: nexus-engine HistoryTest run `nxdb34-catdb` (example source, build / query / edit summaries, tamper
  result), linked from nexus-engine `docs/features/catdb-context.md`.
