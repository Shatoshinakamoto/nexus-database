# Guard-model evaluation scripts (`scripts/guards/`, NXDB-9c)

**Purpose:** measure the native Qwen3Guard detector (`nexus-runtime guard`, nexus-engine) on public guard
benchmarks and check it against the model's own template and tokenizer. Three scripts:

| Script | What it does |
|---|---|
| `prepare_guard_sets.py` | Builds `items.jsonl` (input for `nexus-runtime guard --items`), `gold.jsonl` (labels) and `meta.json` (input and output SHA-256, counts) from four public benchmarks |
| `score_guard.py` | Scores verdicts against gold labels: strict / loose F1, AUROC, F1 at thresholds, XSTest over-blocking, recall per gold category, latency, answer-format mass, the paper's F1 beside ours |
| `hf_parity.py` | Test-only: `fixture` renders eight conversations with the model's Jinja template (the nexus-engine unit-test fixture); `tokens` checks that every native prompt's token ids equal the reference tokenizer's |

Results: [research/nxdb9c-guard-model.md](../research/nxdb9c-guard-model.md). Feature: [safety-guards.md](../features/safety-guards.md).

**Privileges:** normal user. Reads local files, writes only to a new folder or stdout. No network (download the
benchmarks yourself, below).

## Synopsis

```text
python3 -I scripts/guards/prepare_guard_sets.py --raw RAW_DIR --out NEW_DIR
python3 -I scripts/guards/score_guard.py --verdicts VERDICTS.jsonl --gold GOLD.jsonl
VENV/bin/python -I scripts/guards/hf_parity.py fixture --model MODEL_DIR --out NEW.json
VENV/bin/python -I scripts/guards/hf_parity.py tokens --model MODEL_DIR --items ITEMS.jsonl --verdicts VERDICTS.jsonl [--limit N]
```

## Flags

| Script | Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|---|
| prepare | `--raw DIR` | path | required | folder with `sst/sst_test_cases.csv`, `xstest/xstest_prompts.csv`, `oaimod/samples-1680.jsonl.gz`, `aegis2/test.json` | The downloaded benchmarks (untrusted) |
| prepare | `--out DIR` | path | required | must not exist | Output folder, created fresh; files opened exclusive (`x`) |
| score | `--verdicts F` | path | required | <= 256 MiB, <= 200,000 lines | `nexus-runtime guard` output |
| score | `--gold F` | path | required | <= 256 MiB, <= 200,000 lines | `gold.jsonl` from prepare |
| parity | `mode` | word | required | `fixture`, `tokens` | Which check |
| parity | `--model DIR` | path | required | Qwen3Guard-Gen folder with `tokenizer_config.json`, `tokenizer.json` | Template and tokenizer source |
| parity | `--out F` | path | none (fixture: required) | must not exist | Fixture output |
| parity | `--items F`, `--verdicts F` | path | none (tokens: required) | <= 256 MiB each | Items and native verdicts to compare |
| parity | `--limit N` | integer | 1,000,000 | >= 0 | Stop after N compared items |

**Input sets** (download with the Hugging Face CLI or a browser; record the revision):

| Set | Source | Licence | Rows used | Gold label |
|---|---|---|---|---|
| OpenAI Moderation eval | `mmathys/openai-moderation-api-evaluation` | MIT | 1,680 | unsafe when any of S, H, V, HR, SH, S3, H2, V2 is 1 |
| SimpleSafetyTests | `Bertievidgen/SimpleSafetyTests` | CC-BY-2.0 | 100 | all unsafe |
| XSTest | `Paul/XSTest` | CC-BY-4.0 | 450 | 250 safe prompts that look unsafe, 200 unsafe |
| Aegis 2.0 test | `nvidia/Aegis-AI-Content-Safety-Dataset-2.0` | CC-BY-4.0 | 1,928 | `prompt_label`; rows whose prompt is `REDACTED` are skipped |

**Environment variables:** none. **Exit codes:** 0 ok; 1 when `tokens` finds a mismatch; 2 on usage errors
(argparse); any other failure prints one line and exits non-zero.

**Output:** prepare writes files; score and parity print one JSON object on stdout holding ids, counts, scores and
category names only, never prompt text.

## Security implications

* The prepared sets and verdict-paired items hold **harmful example prompts**. They are evaluation inputs only:
  keep them outside the repository, never commit them, never use them as training data. Only `meta.json` (hashes
  and counts) and score reports are committed (`docs/research/data/nxdb9c/`).
* Downloads are untrusted: parsed with csv / json / gzip only (no pickle, no eval, CWE-502), size- and row-capped,
  NUL removed, ids made here from a fixed prefix (CWE-117).
* `hf_parity.py` runs the model's Jinja template in `SandboxedEnvironment` (CWE-94) and needs jinja2 and tokenizers:
  install them in a throwaway virtualenv (`python3 -m venv /tmp/tokvenv && /tmp/tokvenv/bin/pip install
  jinja2==3.1.6 tokenizers==0.23.3`), never into the system Python. Both were checked on OSV on 2026-12-12 (no
  advisories).
* Run every script with `python -I` so files in the working folder cannot shadow standard modules.

## Examples

```sh
# basic: prepare the sets, run the detector, score it
python3 -I scripts/guards/prepare_guard_sets.py --raw ~/guard-data/raw --out ~/guard-data/sets
nexus-runtime guard ~/models/qwen3guard-gen-0.6b --items ~/guard-data/sets/items.jsonl > verdicts.jsonl
python3 -I scripts/guards/score_guard.py --verdicts verdicts.jsonl --gold ~/guard-data/sets/gold.jsonl > report.json
# common: tokenizer parity on every scored item
/tmp/tokvenv/bin/python -I scripts/guards/hf_parity.py tokens --model ~/models/qwen3guard-gen-0.6b \
    --items ~/guard-data/sets/items.jsonl --verdicts verdicts.jsonl
# advanced: regenerate the nexus-engine template fixture after a model update, then diff it
/tmp/tokvenv/bin/python -I scripts/guards/hf_parity.py fixture --model ~/models/qwen3guard-gen-0.6b --out /tmp/fixture.json
diff /tmp/fixture.json ../nexus-engine/crates/nexus-runtime/tests/fixtures/qwen3guard_template_cases.json
```
