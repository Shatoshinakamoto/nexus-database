# NXDB-38: research cache and document import, measured against catdb

> **Update 2026-12-12 (later the same day).** The two recall gaps found here are closed:
> * Plain questions: handbook 0 / 40 -> 40 / 40 ([NXDB-38c](nxdb38c-plain-questions.md)).
> * Pages: 0 / 60 -> 60 / 60 answers cited, and phrases 21 / 60 -> 60 / 60 ([NXDB-38d](nxdb38d-long-documents.md));
>   catdb has 8 / 60.
>
> catdb still wins the one-shot write and lookup times (NXDB-38b).

Plan row NXDB-38 ([plan](../roadmap/NXDB-ARCHITECTURE-PLAN.md)). Raw numbers:
[data/nxdb38/bench.json](data/nxdb38/bench.json). Benchmark script:
[scripts/bench/nxdb38_bench.py](../../scripts/bench/nxdb38_bench.py) ([command page](../commands/nxdb38-bench.md)).

## What was built

* **Research cache** (`research.nxdbp`, `nxdb store research-lookup / research-remember`, MCP tool
  `nxdb_research_lookup`): a link that was already read and learned is not fetched again. Same link rules and key
  as catdb (normalised link, SHA-256 key, credentials refused), same answers (fresh / stale / missing, hit count,
  time-to-live up to 3,650 days). [Feature page](../features/research-cache.md).
* **Document import** (`nxdb store import`): office files, PDFs and e-books go through nexus-engine's isolated
  `nexus-docconv` (the same converter catdb uses); Markdown and text files are read directly. Parts are cited as
  `name` and `name#part-N`. [Feature page](../features/document-import.md).
* **Citations in context**: documents now carry an optional `source`, and `compose` shows it beside the store
  location (`[1] https://example.org/launch (nxdb:web/news/n001315#240962)`).

## Same behaviour as catdb's tests

| catdb test | NXDB test | Result |
|---|---|---|
| `research_cache_answers_without_a_second_fetch` (crates/nexus-catdb/tests/catdb_contracts.rs) | `store::research::tests::research_cache_answers_without_a_second_fetch` | Same steps pass: missing, remember, fresh with topic, text and hits 1, context cites the link, a changed page keeps one copy, one cache entry, credentials refused |
| `converted_markdown_is_taught_with_citable_sources` (crates/nexus-catdb/src/docs.rs) | `store::import::tests::converted_markdown_is_taught_with_citable_sources` | Same steps pass: parts cited by file name, re-import writes nothing, context names the file, empty document refused |
| `spellings_of_one_page_share_a_key` / `hostile_urls_are_refused` (research.rs) | same names in `store_research.rs` | Same link rules; the key of a normalised link is the same SHA-256 hex in both |

Two behaviours go further than catdb (tests `shared_and_hand_taught_text_survives_a_page_change`,
`big_page_in_parts_and_damage_is_refused`):

* A changed page forgets only documents the cache itself taught for that link and that no other cached link still
  uses. catdb forgets the passage the link points at, so a second link with the same text, or a passage a person
  taught by hand with the same text, loses it.
* A page over 64 KiB is learned as heading-aware parts. A damaged partition or cache file is refused (fail
  closed); catdb has no per-passage integrity check (NXDB-34: a changed byte is served).

## Head-to-head run (2026-12-12, cloud box)

Copies of the NXDB-34 stores (240,942 DBpedia documents in both), NXDB (main + NXDB-38) and `nexus-catdb` (built
from nexus-engine main dbf8a4cc7), each called through its CLI, one process per call, one after the other. Both
used the same `nexus-docconv`. Documents and pages are synthetic (generated from a fixed word list, seed 38): a
120-section handbook (206 KB Markdown; 72 KB docx, 355 KB PDF) with one unique fact per section, and 60 web
pages of about 14.7 KB with one unique fact each (median at paragraph 12 of 30).

### Answers

| Check | NXDB | catdb |
|---|---|---|
| Document, phrase lookup ("zq005 valve at station kelmar005"): answer in context / file cited | **40 / 40**, 40 / 40 | 40 / 40, 40 / 40 |
| Document, plain question ("At what pressure does the zq005 valve ... open?") | **0 / 40**, 0 / 40 | **40 / 40**, 40 / 40 |
| Web page, phrase lookup: answer in context / link cited | **21 / 60**, 60 / 60 | 8 / 60, 60 / 60 |
| Web page, plain question | **0 / 60**, 0 / 60 | 8 / 60, 60 / 60 |
| Lookups that said fresh after remember | 60 / 60 | 60 / 60 |
| Changed page keeps one copy | 10 / 10 | 10 / 10 (passage count unchanged) |

* **Plain questions about a learned page or document: catdb wins.** NXDB's topic router is a naive Bayes model
  over 241k documents: two rare words (`zq005`, `kelmar005`) cannot outweigh a topic prior 10x smaller, so the
  router picks DBpedia topics and the sketch path needs every word pair of the question. catdb searches its
  full-text index inside the routed category, then everywhere. Fix row **NXDB-38c**.
* **Long pages: NXDB keeps more answers, but not all.** Both find the page by phrase; catdb cuts a passage from
  its start (4,000 characters), so it shows the fact only when it sits early (8 / 60). NXDB's compression keeps
  sentences that share a word with the question, but many sentences share common words and the budget cut falls
  in document order (21 / 60). Fix row **NXDB-38d**.

### Speed and memory (median per CLI call)

| Operation | NXDB | catdb |
|---|---|---|
| research lookup (counted) | 7.8 ms | **3.8 ms** |
| research remember | 48 ms, 23 MiB | **12 ms, 12 MiB** |
| import docx, 120 parts (conversion 0.02 s) | 0.94 s | **0.59 s** |
| import PDF, 120 parts (conversion 0.16 s) | 1.06 s | **0.71 s** |
| import the same docx again (nothing written) | 0.25 s | **0.03 s** |
| context for one question | 40-78 ms | 32-48 ms |

catdb wins every one-shot write. Where the time goes in NXDB (strace and timings on the 241k copy): opening the
store reads and checks the whole 9.7 MB word table (needed for routing, not for a write), the 2.9 MB id index is
read whole to find the next id, and every part of an import is its own committed edit (partition rewrite, edits
file, log entry, three syncs). Fix row **NXDB-38b**. Changes made during this run:

* `research-lookup` now reads only the cache, the router's partition list and the page's partitions (no topic
  models): 51 ms -> 4-8 ms (3.8-5.9 ms without counting the hit).
* `teach`, `forget`, `research-remember` and `import` now default to `--sliced one-shot` (the 19 MB sliced sketch is
  read per lookup instead of loaded): CLI teach 57 -> 31-42 ms.

In process (a store opened once, as the MCP server or a runtime hook holds it) the comparison is different:
NXDB-34 measured teach 5.4 ms vs catdb 7.9 ms; NXDB-38 does not change that path.

### Unchanged answers on the 241k store

`compose-batch` on a store built by this code (NXDB-37 build) against the NXDB-34 final outputs: 2,000 / 2,000
known-item and 2,000 / 2,000 topical contexts identical (paths, partitions, render, sources, tokens); no `cite`
field appears for build documents; p50 3.38 -> 3.23 ms and 38.98 -> 36.46 ms.

## Fix rows from this run

| Row | catdb win or gap | Target |
|---|---|---|
| NXDB-38b | one-shot writes: remember 48 vs 12 ms, lookup 7.8 vs 3.8 ms, import 0.94 vs 0.59 s, re-import 0.25 vs 0.03 s | Under catdb on each: write-only open without the word table, id index read by chunk, one commit per import |
| NXDB-38c | plain questions about learned text: 0 / 40 and 0 / 60 vs catdb 40 / 40 and 60 / 60 cited | At least catdb's numbers, DBpedia topical hit not lower |
| NXDB-38d | long pages: answer kept 21 / 60 (catdb 8 / 60) | At least 55 / 60 at the same budget |

## Limits of this run

* One synthetic handbook and 60 synthetic pages; real pages have more varied wording. The fact questions are
  constructed, not sampled from users.
* Shared cloud box; each number is one run of each call (medians over 60 or 40 calls where listed).
* `nexus-docconv` runs on Linux x86_64 only (its isolation); on other platforms `nxdb store import` reads Markdown
  and text files only.
