# `scripts/bench/prepare_fact_eval.py` (NXDB-8)

**Purpose:** builds the NXDB-8 fact-heavy evaluation ("small model + composed context vs a larger model without
it") from the DBpedia bench corpus. Each item names an entity stored in the corpus and asks what it is, with four
options: the entity's own level-3 type and three other types from the same level-1 branch.

**Synopsis:**

```text
python3 -I scripts/bench/prepare_fact_eval.py prepare --corpus corpus.jsonl --out NEW_DIR [--n 200] [--seed 0]
python3 -I scripts/bench/prepare_fact_eval.py attach --items items-nocontext.jsonl --contexts contexts.jsonl --out NEW_FILE
```

**Privileges:** normal user; reads local files, writes only new files. No network.

## Flags

| Step | Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|---|
| prepare | `--corpus F` | path | required | `corpus.jsonl` from [prepare-dbpedia](prepare-dbpedia.md), <= 4 GiB / 1,000,000 lines / 64 KiB per line | Source documents |
| prepare | `--out DIR` | path | required | must not exist | Writes `questions.jsonl` (`{id, question}` = the entity name, for `nxdb compose-batch`), `items-nocontext.jsonl` (`nexus-runtime decide --items` format), `gold.jsonl` (`{id, doc, shard, leaf}`), `meta.json` (corpus and output SHA-256, counts) |
| prepare | `--n N` | int | 200 | 1..100,000 | Items to sample |
| prepare | `--seed S` | int | 0 | any | Sampling seed (`random.Random`, not security relevant) |
| attach | `--items F` | path | required | <= 256 MiB | `items-nocontext.jsonl` |
| attach | `--contexts F` | path | required | <= 256 MiB | `nxdb compose-batch` output; lines with `render` are used |
| attach | `--out F` | path | required | must not exist | Items with the rendered context placed before the question |

The entity name is the first sentence up to ` (`, ` is `, ` was `, ` are `, ` were ` or `, ` (1-8 words, 2-80
characters, starting with a capital or digit); documents without a usable name are skipped and counted. Type names
are split from CamelCase (`NCAATeamSeason` -> `ncaa team season`).

**Environment variables:** none. **Exit codes:** 0 ok; non-zero with a one-line message on a missing, oversized or
invalid input, or an existing output.

**Security implications:** JSON parsing only; files and lines capped; ids made by the script (`fact-00000`);
outputs never overwrite. The texts are DBpedia / Wikipedia abstracts (CC BY-SA): keep the generated files outside
the repository; commit only `meta.json` and scores.

## Examples

```sh
# basic
python3 -I scripts/bench/prepare_fact_eval.py prepare --corpus ~/rb-data/s200/corpus.jsonl --out ~/fact-eval
# contexts from the store, then the "with context" items
nxdb compose-batch ~/rb-store ~/fact-eval/questions.jsonl --budget 256 > ~/fact-eval/contexts.jsonl
python3 -I scripts/bench/prepare_fact_eval.py attach --items ~/fact-eval/items-nocontext.jsonl \
    --contexts ~/fact-eval/contexts.jsonl --out ~/fact-eval/items-context.jsonl
# advanced: run both models and score them (nexus-engine runtime, then nxdb)
nexus-runtime decide small.gguf --items ~/fact-eval/items-context.jsonl > small-ctx.decide.jsonl
nxdb decide-eval small-ctx.decide.jsonl
```
