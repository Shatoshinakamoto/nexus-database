# `scripts/bench/nxdb38c_plain.py` (NXDB-38c)

**Purpose:** builds the NXDB-38c question set from the DBpedia bench corpus. It asks plain questions about stored
entities ("Who is Edwin Towler?", "Tell me about Fighter World.") and keeps the bare name as a control form. Each
item's target is the one document that names the entity, so both forms can be scored with
[nxdb34_score.py](nxdb34-score.md) as "known" sets, for `nxdb compose-batch` and for nexus-engine's
`nxdb34_catdb query`. Results: [research/nxdb38c-plain-questions.md](../research/nxdb38c-plain-questions.md).

**Synopsis:**

```text
python3 -I scripts/bench/nxdb38c_plain.py --corpus corpus.jsonl --out NEW_DIR [--n 1000] [--seed 38]
```

**Privileges:** normal user. It reads one local file and writes only new files. No network.

## Flags

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--corpus F` | path | required | `corpus.jsonl` from [prepare-dbpedia](prepare-dbpedia.md), <= 4 GiB / 1,000,000 lines / 64 KiB per line | Source documents (lines without an integer `id`, `shard` and `text` are skipped) |
| `--out DIR` | path | required | must not exist | Writes the files listed below |
| `--n N` | int | 1000 | 1..100,000 | Items to sample |
| `--seed S` | int | 38 | any | Sampling and template seed (`random.Random`; not security relevant) |

Files written to `--out`:

* `queries-plain.jsonl` and `queries-name.jsonl`: `{id, query, target_shard, target_doc}`, the catdb and scorer
  format.
* `q-plain.jsonl` and `q-name.jsonl`: `{id, question}`, the `compose-batch` format.
* `meta.json`: the corpus and output SHA-256, counts and the six templates.

The name rule is the same as [prepare-fact-eval](prepare-fact-eval.md): the abstract up to ` (`, ` is `, ` was `,
` are `, ` were ` or `, `, 1-8 words, 2-80 characters, starting with a capital or a digit. A name that starts more
than one abstract ("Spring Creek") has no single target, so it is skipped and counted. The templates are "What is
X?", "Who is X?", "Tell me about X.", "What do you know about X?", "Give me a short summary of X." and "Can you
describe X for me?". None of them is a phrase of an abstract.

**Environment variables:** none.

**Exit codes:** 0 ok. Non-zero with a one-line message when an input is missing, oversized or invalid, when
`--n` is out of range, or when the output folder exists.

**Security implications:**

* JSON parsing only; files and lines are capped.
* Ids are made by the script (`plain-00000`), and outputs never overwrite existing files.
* The questions quote DBpedia / Wikipedia names (CC BY-SA). Keep the generated files outside the repository and
  commit only `meta.json` and scores.

## Examples

```sh
# basic: 1,000 items
python3 -I scripts/bench/nxdb38c_plain.py --corpus ~/rb-data/s200/corpus.jsonl --out ~/p38c
# score NXDB and catdb on the plain form (catdb: nexus-engine example nxdb34_catdb)
nxdb compose-batch ~/stores/dbpedia ~/p38c/q-plain.jsonl > plain.jsonl
nxdb34_catdb query full.catdb ~/p38c/queries-plain.jsonl --k 12 --max-chars 4500 > catdb-plain.jsonl
python3 -I scripts/bench/nxdb34_score.py --eval-known ~/p38c/queries-plain.jsonl \
  --eval-topical ~/rb-data/s200/queries-topical-eval.jsonl \
  --run nxdb-plain:nxdb:known:plain.jsonl --run catdb-plain:catdb:known:catdb-plain.jsonl
# advanced: another sample, and the run search turned off for comparison
python3 -I scripts/bench/nxdb38c_plain.py --corpus ~/rb-data/s200/corpus.jsonl --out ~/p38c-s7 --n 5000 --seed 7
nxdb compose-batch ~/stores/dbpedia ~/p38c-s7/q-plain.jsonl --span-reads 0 > plain-off.jsonl
```
