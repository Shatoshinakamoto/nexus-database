# Explain a context and look back in time (`nxdb explain`, `nxdb store history`; NXDB-40a / 40b)

## 1. Overview

Two read-only questions a person or an agent can ask a store, the NXDB equivalents of catdb's LRN-11 `explain` and
`knowledge_at` (plan section 2.11):

* **`nxdb explain STORE QUESTION`** (NXDB-40a): why did this question get this context? It runs the normal composer,
  so the outcome is exactly what `nxdb compose` or a chat gets, and puts the router's own facts beside it: which of
  the question's words the store knows, whether the whole-question sketch path was taken, which rare runs of words the
  composer looked for (and how many partitions may hold each), the top topics with their probability, the score gap
  between the first two topics split word by word, and the passages that went in (source, citation, score, exact or
  not, tokens). No passage text is printed.
* **`nxdb store history STORE --at MOMENT`** (NXDB-40b): what had the store learned at a moment? It folds the
  hash-chained edit log (`edits-log.jsonl`, NXDB-35b) up to that moment: committed teaches, forgets and compactions
  before and after it, the documents learned through edits and still live then, per topic, and the built documents
  forgotten by then. Metadata only, like catdb's `knowledge_at`.

They answer "why did the model see this?" and "when did the store learn that?" without opening anything for writing.

## 2. How it works

```mermaid
flowchart LR
  Q[question] --> C[compose::compose<br/>same code as nxdb compose]
  Q --> R[router facts<br/>words, sketch pass, runs, topics]
  R --> G[Index::topic_gap<br/>chosen vs runner-up, word pushes]
  C --> E[Explained JSON<br/>sources and numbers only]
  R --> E
  G --> E
  L[edits-log.jsonl] --> V[verify chain<br/>seq, prev, hash] --> F[fold up to --at<br/>skip uncommitted] --> H[HistoryAt JSON]
```

### Explain

1. The composer runs with the given flags (the same flags as `compose`, without `--render` / `--chat`). Its outcome
   gives `path` (`sketch`, `sketch+topics`, `span`, `span+topics`, `topics`), `span_words`, the passages, `tokens`,
   `partitions_read`, `partitions_unreadable` and `compose_ms`.
2. `words` are the question's words as tokenised (at most 32); `unknown_words` are those no topic holds (they cannot
   steer the router).
3. `sketch`: the number of consecutive word pairs, whether the composer took the sketch path (1..`--max-sketch`
   partitions may hold every pair) and how many partitions that path selected.
4. `runs`: when the composer searched for a rare run of words (NXDB-38c), the runs in its try order, each with its
   share of what the question is about (runs under 0.7 are not tried) and the partitions that may hold it. Empty on
   the sketch path or with `--span-reads 0`.
5. `topics`: the flat model's top 5 topics with their posterior `p`.
6. `topic_gap`: for the first two topics, `gap` = the log score difference, `prior_gap` = the part that comes from
   the topics' sizes, and `top_words` = each word's push towards the chosen topic (negative = towards the runner-up),
   largest first, at most 8. The pushes of all the words plus `prior_gap` add up to `gap` (a unit test checks this);
   a word that occurs twice is listed once with the push of both occurrences, as the model counts repeats.

Example (`nxdb explain` on the 241,942-document DBpedia bench store; topic names, sources and citations replaced
by placeholders here):

```json
{
  "path": "span", "span_words": 2,
  "words": ["who", "is", "edwin", "towler"], "unknown_words": [],
  "sketch": {"pairs": 3, "used": false, "partitions": 0},
  "runs": [{"words": "edwin towler", "share": 1.0, "partitions": 4},
           {"words": "towler", "share": 0.857, "partitions": 20}],
  "topics": [{"topic": "<topic>", "p": 0.219}, {"topic": "<topic>", "p": 0.048}, "..."],
  "topic_gap": {"chosen": "<topic>", "runner_up": "<topic>", "gap": 1.515, "prior_gap": 0.002,
                "top_words": [{"word": "towler", "push": 0.999}, {"word": "who", "push": 0.623},
                              {"word": "is", "push": -0.462}, {"word": "edwin", "push": 0.353}]},
  "passages": [{"n": 1, "source": "<source>", "cite": "<cite>", "score": 1000016.09, "exact": true, "tokens": 24},
               "..."],
  "tokens": 1009, "partitions_read": 4, "partitions_unreadable": 0, "compose_ms": 24.9
}
```

Read it as: no document holds the whole question and the sketch path was not taken, so the composer looked for the
run "edwin towler" (the whole of what the question is about), found it in 4 candidate partitions and read them; the
first passage holds the run exactly. The topic model leans to its first topic mostly because of "towler".

### Store history

1. `edits-log.jsonl` is read with the same checks as `nxdb store log` (4 KiB per line, 1 GiB per file, consecutive
   `seq`, `prev` = previous `hash`, `hash` recomputed). At most 4,000,000 entries are folded.
2. The fold stops at the first line that does not verify: `chain_ok` false, `first_bad_line` set, and nothing after
   it is counted (fail closed).
3. An entry whose edit did not commit (a later entry uses its generation again, or the store never reached it) is skipped
   and counted in `uncommitted`.
   After a crash in the middle of an import these can be many in a row; all are found.
4. Each committed entry is counted before or after `--at` by its `unix_ms`. Teaches and forgets up to `--at` are
   folded into a map of live document ids to topics; a forget of an id never taught through the log is a built
   document (`built_forgotten`).
5. `learned_live` is that map counted per topic.
6. The store itself knows how many edits it has had (`store_generation`), which root the last one gave its partition, and
   which root the last compaction gave the router. Edits and compactions that no entry names are counted in
   `missing_edits`: lines were cut off the end, the log was deleted, or the edits are older than the log. Then the counts
   above are wrong: too low when a teach has no entry, and `learned_live` too high when a forget has none. The exit code
   is 1. When the state of the store cannot be read, nothing can be compared:
   `missing_edits` is null, and the exit code is 1 as well.
7. `edits_before_log` counts the edits before the first entry. A store that was pulled from a snapshot starts without a log.
   The snapshot says how many edits the store had had when it was made (attribute `edits_generation` of `snapshot.nxdbp`),
   and only those are not missing. Another file of that name excuses nothing.

Output (the 2,000-page learned store of NXDB-38j, asked about a moment before its first edit):

```json
{"at_unix_ms": 1797120000000, "log_started_unix_ms": 1797132427648, "chain_ok": true, "first_bad_line": null,
 "taught_until": 0, "forgotten_until": 0, "compactions_until": 0, "learned_live": {}, "built_forgotten": 0,
 "taught_since": 2000, "forgotten_since": 0, "compactions_since": 1, "uncommitted": 0, "store_generation": 2000,
 "edits_before_log": 0, "missing_edits": 0}
```

`--at` takes `YYYY-MM-DDTHH:MM:SSZ`, `YYYY-MM-DDTHH:MM:SS.mmmZ` (UTC, years 1970..9999) or a whole number of
milliseconds since 1970 (at most 16 digits). Without `--at` the moment is now.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Explaining changes the store | Both commands only open files for reading; explain calls the composer, which never writes | NIST AC-6 (least privilege) |
| Passage text leaks into logs next to a chat | Explain prints sources, citations and numbers, never passage text; history prints counts, topics and times, never document text (the log itself only holds text hashes) | CWE-532, CWE-200 |
| Oversized question or output | The composer's question checks (64 KiB, no NUL; `-` reads stdin with the same cap); every list is capped (words 32, runs 16, topics 5, gap words 8, passages as composed) | CWE-20, CWE-400 |
| A damaged or cut audit log is believed | History verifies the hash chain line by line and stops at the first bad line (`chain_ok` false, exit 1); a cut end or a deleted log shows against the store's own count of edits (`missing_edits`, exit 1). Not covered: a log that someone wrote anew as a whole ([limits](#6-limitations-and-known-risks)) | NIST AU-9, CWE-354, CWE-778 |
| A huge log exhausts memory or time | 4 KiB per line, 1 GiB per file, 4,000,000 entries folded at most | CWE-400 |
| A crafted moment string | `parse_moment` accepts only the two documented forms and digit counts; anything else is a usage error (exit 2) | CWE-20 |
| A half-done edit counts as learned | Entries whose edit did not commit are skipped and counted separately | NIST SI-7 |

## 4. How to use it

```sh
# why did this question get this context?
nxdb explain /data/my-store "Who is Edwin Towler?"
# the question from stdin, so it never shows in the process list; same flags as compose
printf '%s' "$QUESTION" | nxdb explain /data/my-store - --budget 2048 --span-reads 16

# what had the store learned by noon UTC yesterday, and what came after?
nxdb store history /data/my-store --at 2026-12-12T12:00:00Z
nxdb store history /data/my-store --at 1797105600000
nxdb store history /data/my-store            # now
```

Explain takes every `compose` flag except `--render` and `--chat` (they are refused, exit 2). History's exit code
is 1 when the chain breaks or edits have no entry (the JSON is still printed), or when the folder holds no store; 2 on a
usage error.

## 5. Dependencies

No new dependency. `serde` / `serde_json` and `sha2` as already pinned in `crates/nxdb/Cargo.toml` (OSV check
2026-12-12, clean).

## 6. Limitations and known risks

* **History is metadata only.** It counts documents per topic and edit times; it cannot show a past document's text
  or answer a past question (the store does not keep old versions, and the log only holds text hashes). catdb's
  `knowledge_at` has the same limit.
* Edits made before the log existed (stores edited before NXDB-35b) and documents from `store build` are not in the
  log: `learned_live` counts only documents taught through it.
* **The log is no proof against a person who can write to the store folder.** The chain has no key, so such a person can write
  `edits-log.jsonl` anew with other topics and times and with correct hashes. When the number of edits and the last roots
  stay the same, `store log` and `store history` report no fault. Copy the log regularly to a place that the editing
  account cannot change, and compare (NIST AU-9 (2), CWE-345). Of the compactions only the last one is compared.
* A snapshot from before 2026-12-26 does not say how many edits the store had had. In a store pulled from one, edits made
  before the first entry are not reported as missing.
* The log's times are the editing machine's clock (`unix_ms`); a clock set wrong puts entries on the wrong side of
  `--at`.
* Explain explains one run of the composer with the given flags; different flags (budget, reads, span reads) can
  give a different context.
* The word pushes explain the flat topic model only. When the sketch or span path picks the partitions, the topics
  only fill what is left (`sketch+topics`, `span+topics`) or play no part (`sketch`, `span`).
* Feedback votes (NXDB-40c) are not built: they are designed and measured first and built only if held-out topical
  questions improve.

## 7. Troubleshooting

| Message / exit | Cause | Fix |
|---|---|---|
| `explain prints its own JSON; it takes no --render or --chat` (exit 2) | Those flags shape compose output | Drop them; use `nxdb compose` for the context text |
| `topic_gap.top_words` is empty | The store knows no word of the question (see `unknown_words`) | Expected: the gap is all `prior_gap` then. Ask with words that the documents use |
| `runs` is empty | The sketch path was taken, a document held the whole question, or `--span-reads 0` | Expected |
| `--at must be YYYY-MM-DDTHH:MM:SSZ (UTC) or milliseconds since 1970` (exit 2) | The moment is not one of the two forms | Use `2026-12-12T12:00:00Z` or milliseconds |
| `chain_ok: false` (exit 1) | A log line was changed, removed or cut | Run `nxdb store log` for the bad line; restore the log from a backup. Counts after the bad line are not shown |
| `N edit(s) of this store have no entry in edits-log.jsonl` (exit 1) | The end of the log was cut off, the log was deleted, or the store was edited before the log existed (NXDB-35b) | Compare with a backup of the log. For edits older than the log nothing is wrong, but the message stays, because the two look the same |
| All counts are 0 | No `edits-log.jsonl` (no edits since NXDB-35b) | Expected for a store never edited |

## 8. Test evidence

* Unit tests (`cargo test --release -p nxdb`): `router::tests::a_topic_gap_adds_up_to_the_score_difference`,
  `explain::tests::the_explanation_matches_the_composed_context_and_holds_no_text`,
  `store_edit::tests::history_folds_the_log_up_to_a_moment` (teach, forget of a learned and a built document,
  compaction, an uncommitted entry, a broken chain), `store_edit::tests::moments_parse_strictly`.
* Real stores, 2026-12-13: explain on the 241,942-document DBpedia bench store (above; 25-36 ms per one-shot command,
  pushes plus prior gap equal the gap to 1e-12); history on the NXDB-38j 2,000-page learned store (now: 2,000 taught,
  1 compaction, 2,000 live in 1 topic, chain ok; before the first edit: all counts after the moment).
