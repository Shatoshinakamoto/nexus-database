# `scripts/bench/nxdb91_notebook_retrieval.py` (NXDB-91)

**Purpose:** measures, without a model, how often the passages `nxdb notebook prompt` shows hold the asked fact. It
uses nexus-engine's own notebook gate sets (the same feature pages, the same 1,500-character parts and the same
picked and distractor pages as the engine's `scripts/research/nti107_notebook_gate.py`). With two or more builds it
lists every question whose outcome differs from the first build. Results:
[research/nxdb91-notebook-retrieval.md](../research/nxdb91-notebook-retrieval.md).

**Synopsis:**

```text
python3 -I -B scripts/bench/nxdb91_notebook_retrieval.py --nxdb LABEL=PATH [--nxdb LABEL=PATH ...]
        --engine-root DIR [--sets 65 114 146 148] [--out NEW-FILE.json]
```

**Privileges:** normal user. It runs the given `nxdb` binaries, reads files under `--engine-root`, and writes only
inside a fresh temporary folder (removed at the end) and to `--out`. No network.

## Flags

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--nxdb LABEL=PATH` | string, repeatable | required | label: lower-case letters, digits, `.`, `_`, `-` (1 to 32 characters); path: an existing file | One `nxdb` binary to measure. The first one is the baseline that the others are compared with |
| `--engine-root DIR` | path | required | a nexus-engine checkout | Pages are read from `DIR/docs/features/`, questions from `DIR/tests/fixtures/nti<set>/questions.json` |
| `--sets S ...` | list | all four | `65`, `114`, `146`, `148` | Question sets to run |
| `--out FILE` | path | stdout | must not exist | Writes the JSON there instead of printing it |

No flag is dangerous. `python3 -I` keeps the script from loading code from the current folder, and `-B` keeps it
from writing a bytecode cache into the repository.

## What it measures

For each set the script builds a store the way a person would (`nxdb store build` with two placeholder topics,
then `nxdb store import <page> --leaf docs/features|docs/other --chunk-chars 1500`), reads every stored passage of
the picked pages back (`store passages`, `notebook passage`), and asks every question through
`nxdb notebook prompt <store> - --doc <picked page> ...` with the question on stdin.

| Field | Meaning |
|---|---|
| `answerable` | a stored passage of the gold page holds one of the gold facts (what any ranking could reach) |
| `picked` | one of the shown passages is such a passage |
| `readable` | the text shown for a passage of the gold page holds the fact (the model can read it) |
| `readable_first` | that passage is the first one shown |
| `mean_reciprocal_rank` | mean of 1 / (position of the first readable passage), 0 for a miss |
| `out_of_scope_nothing_shown` | out-of-scope questions for which no passage was shown (a refusal without a model) |
| `prompt_ms_p50` | median time of one `notebook prompt` call, whole process |

A gold fact counts as held when it stands as its own token: no letter or digit right before it, and for a fact
that ends in a digit no digit right after it (also not after `,` or `.`). So "50" does not match "1500", while
"refuse" matches "refused", as the fixtures intend. The engine's gate matches a fact anywhere in a short model
answer; a stored passage is much longer, so the stricter rule is used here.

**Output:** one JSON object: `format` (`nxdb91-notebook-retrieval-v1`), `sets` (per set and label: the counts and
one row per question with `picked_rank`, `readable_rank` and the shown sources), `totals` (per label) and `changed`
(questions whose ranks differ from the first label).

**Exit codes:** 0 done; 1 an `nxdb` call failed or an input is missing or too large (Python traceback); 2 bad
arguments.

**Environment variables:** none.

## Security

- Every `nxdb` call uses an argument list and no shell (CWE-78). A question reaches `nxdb` on stdin, so its text
  cannot be read as a flag (CWE-88).
- Page names come from a fixed table in the script and must match `^[a-z0-9][a-z0-9-]{0,63}\.md$` before a path
  is built (CWE-22).
- Pages and question files are read with a 1 MiB cap, at most 200 questions per set and 2,000 passages per store
  (CWE-400). `--out` is opened so that an existing file is never overwritten (CWE-73).
- Standard library only: nothing to install, no dependency to audit.

## Examples

```bash
# One build, all four sets, JSON on stdout
python3 -I -B scripts/bench/nxdb91_notebook_retrieval.py --nxdb now=target/release/nxdb --engine-root ../nexus-engine

# Two builds compared, one set
python3 -I -B scripts/bench/nxdb91_notebook_retrieval.py --nxdb before=/tmp/nxdb-old --nxdb after=target/release/nxdb \
    --engine-root ../nexus-engine --sets 148 --out /tmp/set148.json

# The run recorded in docs/research/data/nxdb91/retrieval.json
python3 -I -B scripts/bench/nxdb91_notebook_retrieval.py --nxdb before=OLD --nxdb after=NEW \
    --engine-root ../nexus-engine --out docs/research/data/nxdb91/retrieval.json
```

## Troubleshooting

- `--nxdb wants LABEL=PATH with an existing file`: give a label, an equals sign and the path of a built binary.
- `FileNotFoundError ... questions.json`: the engine checkout is older than the set (set 148 arrived on
  2026-12-22); update it or pass `--sets` without that set.
- `FileExistsError` on `--out`: the file exists; remove it or choose another name.
