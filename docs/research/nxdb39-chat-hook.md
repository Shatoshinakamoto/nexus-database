# NXDB-39: NXDB stores as the chat context of the NEXUS runtime, and chat messages that find the asked-about page

Plan row NXDB-39 ([plan](../roadmap/NXDB-ARCHITECTURE-PLAN.md)). Raw numbers (numbers only, no text):
[data/nxdb39/retrieval.json](data/nxdb39/retrieval.json) (every set, every variant, catdb),
[identity.json](data/nxdb39/identity.json) (contexts compared with main cd4f4f7),
[oneshot-v7.json](data/nxdb39/oneshot-v7.json) and [oneshot-v6.json](data/nxdb39/oneshot-v6.json) (one process
per question, as the runtime runs it),
[fact-retrieval-base.json](data/nxdb39/fact-retrieval-base.json) and
[fact-retrieval-fixed.json](data/nxdb39/fact-retrieval-fixed.json) (the 200 fact-eval items),
[chat-eval.json](data/nxdb39/chat-eval.json) (the model answering through the runtime).
Question sets: [scripts/bench/nxdb39_chat_forms.py](../../scripts/bench/nxdb39_chat_forms.py) (new) on top of
[nxdb38c_plain.py](../../scripts/bench/nxdb38c_plain.py). The runtime side is in nexus-engine
(`crates/nexus-runtime/src/nxdb_routes.rs`, feature page `docs/features/nxdb-chat-context.md`, eval
`tests/real/runtime/nxdb_chat_eval.py`).

## What was built

* **`nxdb compose STORE - --chat`.** `-` reads the question from stdin (UTF-8, at most 64 KiB), so a chat prompt never
  shows in the process list. `--chat` prints one JSON answer, format `nxdb-chat-context-v1`: the `--render` block and
  its numbered sources (`n`, `source`, `partition_root`, neutralised `cite`), plus path, tokens, partitions read and
  unreadable, and compose time.
* **nexus-runtime `nexus_nxdb`.** A chat names a registered store; the runtime runs that command once per turn in a
  read-only jail, checks every field of the answer, gates the block like the prompt and adds it as its own system
  message. The response carries the sources. Config `<models_dir>/.nexus-nxdb/nxdb.json`, off by default; routes
  `/v1/nexus/nxdb/{config,list,context}` behind the management token.
* **Sentence search for chat messages (compose.rs).** The finding below: a chat message is more than its question.
  Built after measuring seven variants.

## The gap: chat messages

The first chat eval asked the model the fact-eval items as a person would type them: the question, four lettered
options and "Answer with the letter of the best option first." NXDB put the asked-about document in the context for
**15 of 200** of those messages, against **158 of 200** bare questions. catdb found 50 and 43.

The NXDB-38c run search looks for the question's rarest run of words as written ("edwin towler" in "What is Edwin
Towler?"), but only uses a run that carries 70 % of the whole question's word rarity. That rule kept topical
questions on the topic path (NXDB-38c: a run naming a small part of a long passage cost 285 topical hits). In a chat
message the options ("B) figure skater") and the small talk ("I'm writing a short report") carry rarity too, so no
run reaches 70 % and the search gives up; the topic path then follows the options' topics.

Measured on 1,000 questions per form (the NXDB-38c plain questions, wrapped by `nxdb39_chat_forms.py`):

| Form | NXDB before | catdb (chat settings: k 4, 4,000 characters) |
|---|---|---|
| bare question ("Who is X?") | 97.6 % | 41.2 % (k 12, NXDB-38c) |
| question + 4 lettered options | **5.8 %** | 16.3 % |
| question inside small talk | **4.8 %** | 1.3 % |

## The fix and the variants measured

When the whole message finds nothing, each sentence or line is searched on its own with the same 70 % rule inside
it, within the reads left of `--span-reads`. A run found this way does not replace the topic path: its documents rank
first and the topics fill the rest of the budget with their own `--partitions` reads (path `span+topics`).

| Variant | Options | Small talk | Topical hit | Topical p50 / mean / p95 ms |
|---|---|---|---|---|
| before | 5.8 % | 4.8 % | 88.65 % | 37.4 / 38.8 / 64.6 |
| v1: every sentence alike, split at `? ! .` | 80.9 % | 78.4 % | 90.30 % | 50.0 / 64.5 / 169.7 |
| v2: also split at `:` and `;` | 80.9 % | 97.3 % | 90.20 % | 51.2 / 67.2 / 181.4 |
| v3: asking sentences first | 94.6 % | 97.2 % | 90.15 % | 51.8 / 68.3 / 183.7 |
| v4: v3, topics share the run search's reads | 94.4 % | 97.2 % | **87.30 %** | 46.0 / 58.2 / 152.7 |
| v5: v3, only asking sentences searched | 83.9 % | 83.3 % | 89.00 % | 38.7 / 41.7 / 70.8 |
| **v6: v3 + more asking words, no search without an asking run** | **97.2 %** | **97.1 %** | **89.15 %** | **40.4 / 44.0 / 75.5** |
| v7 (shipped): v6 + word-pair passes reused, other sentences searched only when needed | same contexts as v6 (5,000 of 5,000) | | | |

* **Why asking sentences first (v3).** Options name topics, and topic names are the rarest words per topic, rarer than
  most names: v1 tried "figure skater" before "union pacific bridge" and served skaters. An asking sentence ends with
  `?` or holds an asking word (who, what, which, when, where, why, how, tell, describe, explain, summarize, summary,
  overview, define, know, give, show, list).
* **Why the topics keep their own reads (not v4).** Sharing the allowance cost 27 topical hits against the baseline.
* **Why statements skip the search (v6).** A pasted passage has no asking sentence; searching its sentences cost
  topical questions 14 ms p50 and 119 ms p95 (v3) for 30 more hits. v6 keeps 10 of them at 3 ms p50.
* **v7.** The sentence search reuses the word-pair sketch passes the whole-message search made, and computes the
  other sentences' runs only when the asking sentences found nothing. Every context is identical to v6 (options,
  small talk, topical, plain: 5,000 of 5,000).

## Results (v7, shipped)

* **Chat forms:** 97.2 % with options (catdb 16.3 %), 97.1 % in small talk (catdb 1.3 %), against 97.6 % for the
  bare questions: the wrapping no longer matters.
* **Nothing else moved where it should not:** the 1,000 bare questions and the 2,000 known items give identical
  contexts (3,000 of 3,000); topical questions 88.65 -> 89.15 % (1,864 of 2,000 contexts identical), leaf precision
  0.726 -> 0.730.
* **Fact-eval items (200, the chat eval's messages):** asked-about document in the context 15 -> **185** with options
  (catdb 50), 158 -> 183 for the bare item question (catdb 43).
* **Time of one chat turn's compose** (one process per question, shuffled, 100 questions per form; what the runtime
  runs): options 46.2 -> 53.9 ms p50 (process wall 57.1 -> 65.7), small talk 46.0 -> 56.1 ms, bare questions
  unchanged (10.6 / 10.5 ms). Before the pass reuse (v6) it was 65.5 ms.

## Chat eval (the model answering through the runtime)

Qwen2.5-Coder-1.5B (Q4_K_M) answers the 100 fact-eval items (four lettered options) through the runtime's
`/v1/chat/completions` three ways: no context, catdb context (`nexus_catdb`, k 4, 4,000 characters) and NXDB context
(`nexus_nxdb`, budget 1,024 tokens). Numbers: [chat-eval.json](data/nxdb39/chat-eval.json).

| Run | none | catdb | NXDB |
|---|---|---|---|
| **Final binaries** (eval3) | 52 (42.3-61.5) | 57 (47.2-66.3) | **94 (87.5-97.2)** |
| Run 1, before the `fit_to_gate` fix | 52 | 57 | 82 |
| Free-form answers, 20 items | 4 | 6 | 8 |

Right answers of 100, Wilson 95 % interval in brackets.

* **NXDB against catdb:** 40 items right only with NXDB, 3 only with catdb (exact McNemar p = 3e-9). Against no
  context: 45 against 3. catdb against no context is not significant (20 against 15, p = 0.50).
* **Run 1 to eval3:** the 12 NXDB turns that run 1 lost were refused by the runtime's gate (the context did not fit
  the model window). With `fit_to_gate` they are answered and all 12 are right; no item went from right to wrong.
* **The 6 NXDB misses:** in 4 the asked-about page was in the context and the model still chose another option; in 2
  the page was not in the context (94 of 100 turns had it).
* **catdb's 3 unanswered turns:** the runtime's content screen refused the catdb context (child-safety prompt rule);
  the runtime build predates the switchable broad screen (2026-12-13). NXDB's contexts were not refused.
* **Cost:** NXDB prompts are longer (1,226 tokens mean against 806 for catdb and 72 for none), and compose took
  80 ms p50 per turn. The seconds per turn (NXDB 36.8, catdb 25.5, none 1.6 p50) are indicative only: the machine was
  also building and benchmarking NXDB-58 rows during the run.
* **Run 2 is invalid:** the runtime's spin worker pool collapsed while cargo builds shared the CPU and the run crawled;
  eval3 used `NEXUS_MATVEC_POOL=rayon`. Reported to the runtime owners.

## Limits

* The asking words are English. In other languages a sentence counts as asking only when it ends with `?`; a message
  with no asking sentence keeps the topic path alone.
* A name cut by a full stop ("Edwin E. Lewis") is split into two sentences; the whole-message search, which runs
  first, is not affected.
* One `nxdb` process per chat turn: the store is opened for every turn (about 10-55 ms of compose plus about 11 ms
  of process start). A resident composer would remove the open; it is not a row yet because the chat's model
  prefill (seconds) dominates.

## Reproduce

```bash
# question sets (outputs quote DBpedia names: keep them outside the repository)
python3 -I scripts/bench/nxdb38c_plain.py --corpus ~/rb-data/s200/corpus.jsonl --out ~/p38c --n 1000 --seed 38
python3 -I scripts/bench/nxdb39_chat_forms.py --plain ~/p38c/queries-plain.jsonl --out ~/p39chat --seed 39
# NXDB and catdb (nexus-engine examples/nxdb34_catdb, the runtime's k 4 / 4,000 characters)
nxdb compose-batch STORE ~/p39chat/q-options.jsonl --budget 1024 > nx-options.jsonl
nxdb34_catdb query full.catdb ~/p39chat/queries-options.jsonl > cat-options.jsonl
python3 -I scripts/bench/nxdb34_score.py --eval-known ~/p39chat/queries-options.jsonl \
  --eval-topical ~/rb-data/s200/queries-topical-eval.jsonl \
  --run nx:nxdb:known:nx-options.jsonl --run cat:catdb:known:cat-options.jsonl
# the same for q-verbose / queries-verbose, and the NXDB-34 known / topical sets (docs/research/nxdb34-vs-catdb.md)
# one chat turn's compose, as the runtime runs it
printf %s "Who is Edwin Towler? Choose the best description." | nxdb compose STORE - --chat --budget 1024
# chat eval through the runtime (nexus-engine)
python3 -I tests/real/runtime/nxdb_chat_eval.py --runtime target/release/nexus-runtime --nxdb PATH/nxdb \
  --model MODEL.gguf --store STORE --catdb full.catdb --items items-nocontext.jsonl --gold gold.jsonl \
  --limit 100 --max-tokens 48
```

The per-question outputs hold DBpedia text, so they are not committed.
