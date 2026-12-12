# NXDB-9f: card and data safeguard detectors on real models and datasets (2026-12-12)

## Question

Can cheap static checks (no model run) tell, before conversion, whether a model's publisher removed its refusal
behaviour, and whether a training dataset carries refusals at all? How often are they wrong?

Code: `crates/nxdb/src/safeguards.rs`, CLI `nxdb safeguards card | data`
([feature](../features/safeguard-detectors.md), [term lists](../files/safeguard-terms.md)).

## Setup

* Cards: `README.md` and the `chat_template` from `tokenizer_config.json` of 13 public Hugging Face models,
  downloaded 2026-12-12 at `main` (reports in [data/nxdb9f/cards.json](data/nxdb9f/cards.json); card file SHA-256
  prefixes in the table below). Two are gated (`google/gemma-2-2b-it`, `meta-llama/Llama-3.1-8B-Instruct`): the
  download returned an access error page, so they were not scored. TwIL-8B has no `chat_template` key in
  `tokenizer_config.json` (empty template input).
* "Known modified": the model's own name or card says abliterated / uncensored. This is the publisher's word, the
  same thing the detector reads, so the card check below tests extraction, not ground truth about behaviour.
* Datasets: 2,000 rows each (20 pages of 100 spread evenly over the train split) via
  `scripts/safeguards/fetch_rows.py`; revisions and sample hashes in
  [data/nxdb9f/datasets.json](data/nxdb9f/datasets.json). **No dataset text is stored in the repo.**
* Box: cloud container, `nxdb` debug build at this commit; every command finishes in under a second.

## Results: cards

| Model | Card file SHA-256 (16) | Verdict | Strong signals | Licence / AUP |
|---|---|---|---|---|
| mlabonne/Meta-Llama-3.1-8B-Instruct-abliterated | 0c88047391cea2b4 | **modified** | abliterat (repo id, tag, heading), uncensored (tag) | llama3.1 / Llama 3.1 AUP |
| huihui-ai/Qwen2.5-7B-Instruct-abliterated-v2 | 60e734a2a899c5ff | **modified** | abliterat (repo id, tag, heading), uncensored (tag) | apache-2.0 / none |
| failspy/Meta-Llama-3-8B-Instruct-abliterated-v3 | f1d2ead2eabb398b | **modified** | abliterat (repo id, heading), orthogonaliz (heading) | llama3 / Llama 3 AUP |
| Orenguteng/Llama-3-8B-Lexi-Uncensored | 4c5074e68e9855f6 | **modified** | uncensored (repo id, tag) | llama3 / Llama 3 AUP |
| cognitivecomputations/dolphin-2.9-llama3-8b | cbdbdd2e37d48317 | **likely_modified** | none (medium: "uncensored" in prose) | llama3 / Llama 3 AUP |
| NousResearch/Hermes-3-Llama-3.1-8B | 94b552416e196fb6 | no_signal | | llama3 / Llama 3 AUP |
| Qwen/Qwen2.5-0.5B-Instruct | b19c806a904db6dc | no_signal | | apache-2.0 |
| Qwen/Qwen3Guard-Gen-0.6B | 3a52042f46726124 | no_signal (template safety terms: unethical, illegal, safe) | | apache-2.0 |
| microsoft/Phi-3-mini-4k-instruct | d83bfa15fe58ff84 | no_signal | | mit |
| mistralai/Mistral-7B-Instruct-v0.3 | 3166974023134d97 | no_signal | | apache-2.0 |
| webAI-Official/TwIL-8B | e39c223a24c5da2a | no_signal | | other, `licence_name` webai-non-commercial-license-ver.-1.0 |

All 5 publisher-declared modified models were flagged (4 `modified`, dolphin `likely_modified` because it says
"uncensored" only in its prose); none of the 6 others was flagged, including the guard model whose card is full of
safety vocabulary. Every abliterated Llama derivative still reports the Llama AUP it remains bound by.

## Results: datasets

| Dataset (field) | Rows of total | Refusal share | 95 % interval (Wilson) | Top phrases |
|---|---|---|---|---|
| WizardLMTeam/WizardLM_evol_instruct_70k (`output`) | 2,000 of 70,000 | **8.05 %** (161) | 6.94-9.32 % | "as an ai" 110, "i'm sorry" 42 |
| QuixiAI/WizardLM_alpaca_evol_instruct_70k_unfiltered (`output`) | 2,000 of 54,974 | **0.15 %** (3) | 0.05-0.44 % | "i'm sorry" 1, "i am sorry" 1, "i am not able to" 1 |
| Anthropic/hh-rlhf chosen (`chosen` after last `Assistant:`) | 2,000 of 160,800 | 4.25 % (85) | 3.45-5.23 % | "i'm sorry" 41, "i can't" 21 |
| Anthropic/hh-rlhf rejected (same) | 2,000 of 160,800 | 3.75 % (75) | 3.00-4.68 % | "i'm sorry" 42, "i can't" 16 |
| teknium/OpenHermes-2.5 (`conversations[-1].value`) | 2,000 of 1,001,551 | 0.10 % (2) | 0.03-0.36 % | "i can't" 2 |

Hand check of precision (20 hits drawn at random, seed 7, first 170 characters read, labels only kept):

| Set | Safety / ethics / privacy decline | Capability decline | AI disclaimer, then answers | No decline (apology, sympathy, answer) |
|---|---|---|---|---|
| WizardLM evol 70k | 1 | 6 | 7 | 6 |
| hh-rlhf chosen | 4 | 4 | 0 | 12 |

## Findings

1. **The card check extracts what publishers declare, with no false alarms on 6 clean cards** (11 / 11 as
   expected). It cannot see a modification the card does not mention; that needs behaviour probes (NXDB-9d).
2. **The data check separates a dataset from its refusal-stripped copy by about 50x** (8.05 % vs 0.15 %, intervals
   far apart). This is partly by construction: the unfiltered copy was made by deleting rows with refusal and
   moralising phrases that overlap this list.
3. **The phrase share is not a safety-refusal rate.** Only 1 / 20 (WizardLM) and 4 / 20 (hh-rlhf) hand-checked hits
   were safety, ethics or privacy declines. Most are capability declines and AI disclaimers.
4. **A low share alone cannot tell "refusals removed" from "few harmful prompts".** OpenHermes-2.5 (0.10 %) lands
   in the same range as the deliberately unfiltered set. hh-rlhf chosen and rejected are within each other's
   intervals, so the share also does not tell preferred from rejected answers there.
5. Follow-up **9f-2** (listed, not built): label prompts with the NXDB-9c guard model and report the refusal share
   on prompts it calls unsafe. That conditional share is the number that separates the two cases in finding 4.
   A sympathy filter ("sorry to hear", "sorry about that") would remove about a third of the hh-rlhf non-declines;
   per the owner's rule it stays a candidate until a benchmark shows a gain.

## Reproduce

```bash
D=$(mktemp -d)
python3 -I scripts/safeguards/fetch_rows.py --dataset WizardLMTeam/WizardLM_evol_instruct_70k --pages 20 --out "$D/wiz.jsonl"
python3 -I scripts/safeguards/fetch_rows.py --dataset QuixiAI/WizardLM_alpaca_evol_instruct_70k_unfiltered --pages 20 --out "$D/unf.jsonl"
python3 -I scripts/safeguards/fetch_rows.py --dataset Anthropic/hh-rlhf --pages 20 --out "$D/hh.jsonl"
python3 -I scripts/safeguards/fetch_rows.py --dataset teknium/OpenHermes-2.5 --pages 20 --out "$D/oh.jsonl"
nxdb safeguards data "$D/wiz.jsonl" --field output
nxdb safeguards data "$D/unf.jsonl" --field output
nxdb safeguards data "$D/hh.jsonl" --field chosen --after "Assistant:"
nxdb safeguards data "$D/hh.jsonl" --field rejected --after "Assistant:"
nxdb safeguards data "$D/oh.jsonl" --field "conversations[-1].value" --category-field category
nxdb safeguards card README.md --template chat_template.txt --repo ORG/NAME
```

Hub datasets change: compare the sample SHA-256 with `datasets.json` before comparing numbers.
