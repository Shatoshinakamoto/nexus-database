# Word form measurements: `nxdb_word_variants.py`, `nxdb97_notebook_inflections.py`, `nxdb97_known_item.py`

**Purpose:** three scripts in `scripts/bench/` measure what the word form rules (`crates/nxdb/src/store_variants.rs`) do:
for `nxdb store query --variants`, for the notebook on questions written by people, and for the notebook on many made
questions. None of them needs a model. Results: [research/nxdb-word-variants.md](../research/nxdb-word-variants.md) and
[research/nxdb97-notebook-inflections.md](../research/nxdb97-notebook-inflections.md).

**Privileges:** normal user. The scripts run the given `nxdb` binaries with argument lists (no shell), use no network and
write only into fresh temporary folders (removed at the end) and to the files you name. Run them with `python3 -B`, so that
no bytecode cache lands in the repository.

## `nxdb_word_variants.py`: search in a store

```text
python3 -I -B scripts/bench/nxdb_word_variants.py --corpus FILE --store DIR --nxdb PATH [--seed N] [--n N]
        [--swap inflect|agent|family] [--families FILE]
```

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--corpus FILE` | JSON Lines of `{"id", "text"}` | required | the texts the store was built from |
| `--store DIR` | folder | required | the store (`nxdb store build`) |
| `--nxdb PATH` | file | required | the binary to ask |
| `--seed N` | integer | 61 | chooses the phrases |
| `--n N` | integer | 200 | phrases per run |
| `--swap MODE` | `inflect`, `agent`, `family` | `inflect` | the swapped word gets: its plural, `-y`/`-ies` or `-ing` form; its `-er`/`-ing` counterpart; a random other word of its family |
| `--families FILE` | JSON `{word: [words]}` | none | needed for `--swap family`; made with `nxdb97_known_item.py families` |

Output: three lines, for `--variants` 0, 8 and 16: how many of the source texts were among the first 50 matches, for the
original phrase and for the swapped one, the median time of a call and the answer paths.

## `nxdb97_notebook_inflections.py`: 14 held-out notebook questions

```text
python3 -I -B scripts/bench/nxdb97_notebook_inflections.py --nxdb LABEL=PATH [--nxdb LABEL=PATH ...]
        [--db-root DIR] [--questions FILE] [--out FILE]
```

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--nxdb LABEL=PATH` | repeatable | required | binaries; the others are compared with the first |
| `--db-root DIR` | folder | `.` | a nexus-database checkout; its `docs/features/body-*.md` pages become the store |
| `--questions FILE` | JSON | `docs/research/data/nxdb97/heldout.json` | the questions and their gold facts |
| `--out FILE` | path | stdout | writes the JSON there |

The pages are read as they are today, so two builds are only comparable when both are run on the same checkout.

## `nxdb97_known_item.py`: many made notebook questions

```text
python3 -B scripts/bench/nxdb97_known_item.py families --engine-root DIR --out NEW-FILE
python3 -B scripts/bench/nxdb97_known_item.py ask --engine-root DIR --families FILE --nxdb LABEL=PATH [...]
        [--seed N] [--n N]
```

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--engine-root DIR` | folder | required | a nexus-engine checkout; pages from `docs/features/` |
| `--out FILE` | path, must not exist | required (`families`) | where the word families go |
| `--families FILE` | JSON | required (`ask`) | the file made by `families` |
| `--nxdb LABEL=PATH` | repeatable | required (`ask`) | binaries to ask |
| `--seed N` | integer | 97 | chooses 16 pages, the passages and the words |
| `--n N` | integer | 300 | questions for each number of swapped words (0, 1, 2) |

`families` needs the Python package `snowballstemmer` (3.2.1 used, BSD-3-Clause, pure Python; looked up on
2026-12-26: no advisory in OSV or on PyPI). Install it in a virtual environment of its own; `ask` needs only the standard
library.

## Examples

```sh
# Basic: plural and -ing swaps in a store.
python3 -I -B scripts/bench/nxdb_word_variants.py --corpus c.jsonl --store store --nxdb target/release/nxdb
# Common: compare two builds on the held-out notebook questions.
python3 -I -B scripts/bench/nxdb97_notebook_inflections.py --nxdb before=old/nxdb --nxdb after=target/release/nxdb
# Advanced: word families from a stemmer that is not ours, then 900 made questions per build.
python3 -m venv /tmp/snow && /tmp/snow/bin/pip install snowballstemmer==3.2.1
/tmp/snow/bin/python -B scripts/bench/nxdb97_known_item.py families --engine-root ../nexus-engine --out /tmp/families.json
python3 -B scripts/bench/nxdb97_known_item.py ask --engine-root ../nexus-engine --families /tmp/families.json \
    --nxdb before=old/nxdb --nxdb after=target/release/nxdb --seed 98
```

Exit codes: 0 when all questions were asked, 1 with a Python error otherwise (a binary that fails, a file that exists).
