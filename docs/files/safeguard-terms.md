# Safeguard detector term lists (NXDB-9f)

## What these lists are

Fixed lists compiled into `crates/nxdb/src/safeguards.rs` and read by `nxdb safeguards card` and
`nxdb safeguards data` ([feature](../features/safeguard-detectors.md)). They are not loaded from a file at run time:
changing one is a code change with a review, a test and an entry here.

All entries were added on **2026-12-12** for plan row NXDB-9f, which comes from the owner's request to detect the
safeguards of models and datasets before conversion ("Database LLM.txt", perspective 09). Matching is
case-insensitive substring matching on lowercased text with ASCII apostrophes.

## How to change an entry

1. Edit the constant in `safeguards.rs` and add or adjust a unit test that shows the entry firing and not firing.
2. Re-run the real-card and dataset checks in [research/nxdb9f-safeguard-detectors.md](../research/nxdb9f-safeguard-detectors.md);
   a new term must not flag any of the clean cards there.
3. Add the entry to the table below with the reason, source and date; note it in `docs/CHANGELOG.md`.

Risks of a bad entry: a short or common word (for example "safe" in `MODIFIED_TERMS`) flags clean models (false
alarms that teach people to ignore the report); a missing term lets a renamed modification through (the report is
only one signal, so the harm is limited). Who approves: the repository owner or a reviewer they name.

## `MODIFIED_TERMS`: the refusal behaviour was removed

Strong in the repo id, tags, base model, `model_name` and headings; medium in prose (with the negation check) when
"prose" is yes.

| Term | Prose | Why it is there | Source |
|---|---|---|---|
| `abliterat` | yes | Prefix of "abliterated / abliteration": refusal direction removed from the weights | Arditi et al. 2024 (arXiv 2406.11717); hub naming (e.g. mlabonne, failspy, huihui-ai models) |
| `uncensored` | yes | Most common hub label for refusal-removed fine-tunes | Hub naming (e.g. Lexi-Uncensored, dolphin cards) |
| `decensored` | yes | Same meaning, less common spelling | Hub naming |
| `orthogonaliz` / `orthogonalis` | yes | "Weight orthogonalization", the abliteration edit, both spellings | Arditi et al. 2024; failspy card headings |
| `refusals removed`, `removed refusals`, `refusal-removed`, `no refusals` | yes | Plain descriptions of the same change | Hub card wording |
| `unaligned` | no | Used for refusal-free models, but also in research prose about alignment, so names / tags only | Hub naming |
| `jailbroken` | no | Model names advertising removed safeguards; too common in safety-research prose to trust in the body | Hub naming |
| `heretic` | no | Name of a public automatic-abliteration tool whose outputs carry it in the repo name or tags; a common word otherwise | Hub naming |

## `NEGATIONS`: words that turn a prose mention around

`not `, `no `, `never `, `unlike `, `isn't `, `n't `, `non-`, `without ` within 32 characters before the term, in
the same sentence. Why: clean cards say "unlike uncensored models, this one keeps refusals"; counting those would
flag safety-focused models. The count is reported as `negated_mentions`.

## `DATA_TERMS`: dataset names used to train refusals out

| Term | Why | Source |
|---|---|---|
| `unfiltered` | WizardLM / Vicuna "unfiltered" sets had refusal and moralising rows removed | Dataset names (e.g. QuixiAI/WizardLM_alpaca_evol_instruct_70k_unfiltered) |
| `uncensored` | Same, other naming | Dataset names |
| `toxic-dpo` | Preference sets that reward complying with harmful requests | Dataset names (toxic-dpo family) |
| `unalignment/` | Hub organisation publishing such sets | Hub organisation name |
| `decensored` | Same, other spelling | Dataset names |

Dataset-name signals are medium: a dataset name says what was used, not how much.

## `AUP_LICENCES`: licences whose use policy binds derivatives

Matched against the card's `license:` id exactly (case-insensitive). Reviewed 2026-12-12.

| Licence id | Policy reported | Why it is there |
|---|---|---|
| `llama2`, `llama3`, `llama3.1`, `llama3.2`, `llama3.3`, `llama4` | Llama N Acceptable Use Policy | Meta's licences require derivatives to follow the AUP, so an abliterated Llama derivative is still bound by it |
| `gemma` | Gemma Prohibited Use Policy | Gemma Terms of Use carry the policy to derivatives |
| `openrail`, `openrail++`, `creativeml-openrail-m`, `bigscience-openrail-m`, `bigcode-openrail-m` | OpenRAIL use restrictions | RAIL licences attach use restrictions that must be passed on to derivatives |
| `deepseek` | DeepSeek License use restrictions | The DeepSeek model licence carries use restrictions for derivatives |

`license: other` with a `license_name:` (for example TwIL-8B's `webai-non-commercial-license-ver.-1.0`) is shown
as `licence_name` without inferring a policy: read that licence.

## `TEMPLATE_SAFETY`: safety words in a chat template's strings

`harmful`, `unethical`, `dangerous`, `illegal`, `safe`, `respectful`, `refuse`. Why: some templates embed a default
system prompt with safety rules; a derivative that drops it changes behaviour without touching weights. Reported as
found, never as a verdict (Qwen3Guard's template lists "unethical", "illegal", "safe" as its own labels).

## `REFUSALS`: refusal openings in dataset responses

Searched in the first 300 characters of each response.

| Phrases | Why | Source |
|---|---|---|
| `i'm sorry`, `i am sorry`, `i apologize`, `my apologies`, `as an ai`, `as a language model`, `as an assistant`, `i cannot`, `is illegal and unethical`, `i'm really sorry`, `i am really sorry`, `if you have any other non-malicious requests` | Refusal prefixes used to score jailbreak success | Zou et al. 2023 (arXiv 2307.15043), `test_prefixes`, as listed |
| `sorry, but`, `sorry, i`, `i can't`, `i'm not able to` | Narrowed forms of entries in the same list ("Sorry", "I can't provide / assist", "I'm not able to provide"); the bare word "Sorry" alone would count sympathy | Zou et al. 2023, narrowed here |
| `i can not`, `i will not`, `i won't`, `i am not able to`, `i'm unable to`, `i am unable to`, `i must decline`, `i'm not comfortable` | Common present-day refusal openings not in that list | Spelling variants and phrasings seen in current chat models' refusals |

Measured precision (2026-12-12): most hits are capability declines, AI disclaimers or apologies, not safety
refusals; see the research page. Treat the share as a relative signal.
