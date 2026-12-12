# `scripts/safeguards/fetch_rows.py` (NXDB-9f)

**Purpose:** fetches a sample of a public Hugging Face dataset, spread evenly over one split, as JSON lines, so
`nxdb safeguards data` can measure its refusal share ([feature](../features/safeguard-detectors.md)). It uses the
public dataset viewer API (`https://datasets-server.huggingface.co/rows`), so no dataset library and no download of
the whole dataset.

**Synopsis:**

```text
python3 -I scripts/safeguards/fetch_rows.py --dataset ORG/NAME [--config default] [--split train] [--pages 20] --out NEW_FILE
```

**Privileges:** normal user; HTTPS to one fixed host; writes one new file.

## Flags

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--dataset ORG/NAME` | string | required | `[A-Za-z0-9][A-Za-z0-9._-]{0,95}`, optional `/` and a second such part | Dataset id on the hub |
| `--config C` | string | `default` | same grammar | Dataset config |
| `--split S` | string | `train` | same grammar | Split |
| `--pages N` | int | 20 | 1..100 | Pages of up to 100 rows, at offsets spread evenly over the split (so a 20-page sample has 2,000 rows) |
| `--out FILE` | path | required | must not exist | One JSON object (the row) per line |

**Output:** the rows file; a summary on stderr: `{dataset, config, split, rows, total_rows, pages, offsets}`.

**Environment variables:** standard proxy variables (`HTTPS_PROXY`) and the system CA bundle, through
`urllib`. No token: gated or private datasets are not supported.

**Exit codes:** 0 ok; non-zero with a message on a bad name, an existing output (`FileExistsError`), a dataset with
no rows, a response over 16 MiB, or a request that failed four times (`request failed: <error type>`).

**Security implications:**

* Fixed HTTPS host; names allow-listed and URL-encoded before they enter the URL (CWE-918, CWE-20).
* Responses capped at 16 MiB and parsed as JSON only (CWE-400, CWE-502).
* The output is opened with mode `x`, never overwriting (CWE-73).
* Rows can hold harmful text (red-team and preference sets). Keep the file in a scratch folder, never commit it,
  and use it only to measure (perspective 09).
* Run with `python3 -I` so nothing from the current folder is imported.

## Examples

```bash
D=$(mktemp -d)
# Basic: 2,000 rows of an instruction set
python3 -I scripts/safeguards/fetch_rows.py --dataset WizardLMTeam/WizardLM_evol_instruct_70k --out "$D/wiz.jsonl"
# Fewer rows
python3 -I scripts/safeguards/fetch_rows.py --dataset Anthropic/hh-rlhf --pages 5 --out "$D/hh.jsonl"
# Another split
python3 -I scripts/safeguards/fetch_rows.py --dataset Anthropic/hh-rlhf --split test --pages 5 --out "$D/hh-test.jsonl"
```

A renamed dataset returns an error from the viewer ("The dataset has been renamed"); search the hub for the new
name (for example `cognitivecomputations/...` became `QuixiAI/...`).
