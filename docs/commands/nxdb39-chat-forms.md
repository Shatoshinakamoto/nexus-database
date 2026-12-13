# `scripts/bench/nxdb39_chat_forms.py` (NXDB-39)

**Purpose:** wraps the NXDB-38c plain questions ([nxdb38c-plain](nxdb38c-plain.md)) the way people type them into
a chat, keeping each item's target document, so a store's chat behaviour can be scored with
[nxdb34_score.py](nxdb34-score.md) as "known" sets, for `nxdb compose-batch` and for nexus-engine's
`nxdb34_catdb query`. Results: [research/nxdb39-chat-hook.md](../research/nxdb39-chat-hook.md).

Two forms per question:

* **options**: the question, four lettered options (the target's topic name, such as "soccer player", and three
  other topic names from the set, shuffled), then "Answer with the letter of the best option first." The same shape
  as the fact-eval items ([prepare-fact-eval](prepare-fact-eval.md)) as a chat sends them.
* **verbose**: the question inside one of four small-talk wrappers ("Hi! ... I'm writing a short report and need two
  or three facts, nothing too long. Thanks!", "Quick question for my notes: ... Please keep the answer brief and say
  where it comes from.", "... My friend and I were arguing about this yesterday, so a clear answer would really
  help.", "Hello, I hope you're doing well. ... Explain it simply, like you would to a student.").

**Synopsis:**

```text
python3 -I scripts/bench/nxdb39_chat_forms.py --plain queries-plain.jsonl --out NEW_DIR [--seed 39]
```

**Privileges:** normal user. It reads one local file and writes only new files. No network.

## Flags

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--plain F` | path | required | `queries-plain.jsonl` from [nxdb38c-plain](nxdb38c-plain.md), <= 64 MiB / 100,000 lines / 64 KiB per line | Source questions; every line must have an allow-listed `id` (`[A-Za-z0-9._:-]{1,128}`), a `query` of at most 4,096 characters, a `target_shard` like `L1/L2/Leaf/s000` and an integer `target_doc`, else the script stops |
| `--out DIR` | path | required | must not exist | Writes the files listed below (folder created 0700) |
| `--seed S` | int | 39 | any | Option and wrapper choice (`random.Random`; not security relevant) |

Files written to `--out`:

* `queries-options.jsonl` and `queries-verbose.jsonl`: `{id, query, target_shard, target_doc}`, the catdb and scorer
  format; ids are `options-<plain id>` and `verbose-<plain id>`.
* `q-options.jsonl` and `q-verbose.jsonl`: `{id, question}`, the `compose-batch` format.
* `meta.json`: seed, item count, and the input and output SHA-256.

**Environment variables:** none.

**Exit codes:** 0 ok. Non-zero with a one-line message when the input is missing, oversized or has a line of the
wrong shape, when it holds fewer than four topics, or when the output folder exists.

**Security implications:**

* JSON parsing only; the input and its lines are capped, and every field written back out is allow-listed.
* Outputs never overwrite existing files (`mode "x"`, new folder).
* The questions quote DBpedia / Wikipedia names (CC BY-SA). Keep the generated files outside the repository and
  commit only `meta.json` and scores.

## Examples

```sh
# basic: both forms of the 1,000 NXDB-38c questions
python3 -I scripts/bench/nxdb39_chat_forms.py --plain ~/p38c/queries-plain.jsonl --out ~/p39chat
# score NXDB and catdb (catdb with the runtime's chat settings: k 4, 4,000 characters, the example's defaults)
nxdb compose-batch ~/stores/dbpedia ~/p39chat/q-options.jsonl --budget 1024 > nx-options.jsonl
nxdb34_catdb query full.catdb ~/p39chat/queries-options.jsonl > cat-options.jsonl
python3 -I scripts/bench/nxdb34_score.py --eval-known ~/p39chat/queries-options.jsonl \
  --eval-topical ~/rb-data/s200/queries-topical-eval.jsonl \
  --run nx:nxdb:known:nx-options.jsonl --run cat:catdb:known:cat-options.jsonl
# advanced: another draw of options and wrappers
python3 -I scripts/bench/nxdb39_chat_forms.py --plain ~/p38c/queries-plain.jsonl --out ~/p39chat-s7 --seed 7
```
