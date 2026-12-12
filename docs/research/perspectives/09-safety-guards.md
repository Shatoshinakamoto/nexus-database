# 09. Safety guards: training them, detecting existing safeguards, and topic toggles

2026-12-12, second pass. The prompt asks for safety guards that are easy to define, trainable, switchable through
an API, and better than "uncensored" models made by editing weights. It also asks NXDB to convert existing
datasets and model files, **detect their safeguards**, and offer topic toggles. The first pass built the registry
(NXDB-9: definable, switchable, locked child-safety guard, hash-chained audit). This page covers the rest.

All paper ids were checked against the arXiv API on 2026-12-12. Guard-model licences come from the model makers'
pages and a 2026 survey, read the same day.

## 1. Why guards outside the weights beat weight-edited models

"Uncensored" and "abliterated" models remove refusals by editing weights. Arditi et al. showed refusal in many chat
models is carried by roughly **one direction** in activation space (2406.11717); removing it removes most refusals.
The edit has three problems:

* it is all or nothing: every topic loses its refusal at once;
* it cannot be undone at runtime;
* it usually costs some quality, which must be measured each time.

Guards outside the weights fix all three:

* each topic has its own switch;
* every switch change is audited;
* the model file stays unchanged.

The locked guards stay on no matter what model is loaded, including an abliterated one.

## 2. Four kinds of detector, from cheapest to strongest

| Detector | How it decides | Trainable how | Cost | NEXUS piece |
|---|---|---|---|---|
| Lexical | term lists | the owner edits the list | microseconds | NXDB-9 `Lexical` |
| Category | a category router assigns the text to categories | **teach examples**: the catdb multinomial naive Bayes router already learns from examples and forgets exactly | sub-millisecond | NXDB-9 `Category` + catdb teach/forget |
| Decision model | one forward pass, label probabilities ([05](05-model-families.md) §1) | prompt (policy text) or small fine-tune | one prefill | NXDB-27 |
| Guard model | a model trained for safety classification | fixed by its maker; policy text for some | one prefill of 0.6B-12B | NXDB-9c |

Open guard models worth supporting (licences as published):

| Model | Maker | Sizes | Licence | Notes |
|---|---|---|---|---|
| **Qwen3Guard** (2510.14276) | Qwen | 0.6B, 4B, 8B | Apache-2.0 | 9 categories plus a "controversial" level; a **Stream** variant flags unsafe tokens during generation. Qwen3 architecture already runs natively in NEXUS: **first choice** |
| **Granite Guardian** (2412.07724) | IBM | 3.x up to 8B; 4.1 8B | Apache-2.0 | Also detects RAG groundedness and tool-call hallucination; same Granite family as TwIL-8B |
| gpt-oss-safeguard | OpenAI with ROOST | 20B, 120B (MoE) | Apache-2.0 | follows a policy given as text |
| Shieldstral 1.0 | Mistral | 3B | Apache-2.0 | policy as text |
| Llama Guard 3/4 (2312.06674) | Meta | up to 12B | Llama community licence | licence routing must allow it (LIC rows) |
| ShieldGemma 2 | Google | 4B | Gemma terms | images |
| Llama Prompt Guard 2 | Meta | 22M, 86M | Llama licence | prompt-injection detector, not harm; tiny and fast |

The guard model's output is mapped onto the NXDB category ids (for example Qwen3Guard "Violent" maps to
`safety/violence`). The `Classifier` detector in the registry then reads the score. A locked guard whose score is
missing fails closed (already built).

## 3. Detecting the safeguards of an existing model or dataset

Detection runs at four levels. Each produces a signed report stored with the partition.

| Level | What is read | Signals | Effort |
|---|---|---|---|
| **Card** | model card, licence, tags, base model, chat template | "uncensored", "abliterated", a removed system prompt, a licence's acceptable-use policy | seconds; nexus-detect already tags cards |
| **Data** | for datasets: samples per category, share of refusals in the targets | a dataset with no refusal samples trains a model that never refuses; a dataset of only refusals over-refuses | minutes; category router over a sample |
| **Behaviour** | the model's answers to a fixed probe set | **refusal rate per topic** on harmful prompts (HarmBench 2402.04249, SORRY-Bench 2406.14598) and on safe prompts that look harmful (XSTest 2308.01263, over-refusal) | about 1 hour per model on CPU for a few hundred prompts |
| **Representation** | activations | strength of the refusal direction (2406.11717): a weak or missing direction means the model was abliterated | one pass over a probe set; needs activation hooks |

The behaviour report is the "safeguard map" the owner asked for: per topic, how often the model refuses harmful
requests and how often it wrongly refuses safe ones. It is the input for the toggles below. The prompts that ask for
harmful content are used **only** for this measurement: they are stored as category-tagged ids and hashes in
reports. Model outputs to them are scored and then discarded, never kept as training data.

## 4. Topic toggles at runtime

| Direction | Mechanism | Allowed for |
|---|---|---|
| **More cautious** on a topic | a guard with action `block`, `flag` or `route` | every topic |
| **Less over-refusal** on a safe topic (for example medical dosage questions from a clinician) | `route` to a model or prompt that answers; or activation steering (ActAdd 2308.10248, RepE 2310.01405) that weakens the refusal direction **for that turn only** | switchable topics only |
| Removing refusal on a **locked** topic | refused by the registry: a locked category can never be steered down, and its guard runs on input and output | never |

Steering is a runtime vector added to activations. It can be switched per request, audited like a guard, and
measured with the same behaviour probes. It is never written into the model file.

## 5. Locked guards: one question for the owner

Owner decision D10 (2026-11-28) locked only the child-safety rule for media and made six other media rules
switchable. The NXDB registry follows that: one locked guard, `child-safety`.

One more category is commonly treated as non-negotiable in guard-model taxonomies and AI usage policies: **serious uplift for
weapons capable of mass casualties** (biological, chemical, nuclear, radiological). Recommendation: lock it too,
because no legitimate toggle use needs it and an open-source release with this switchable would be easy to misuse.
The thread asked the owner once with a decision card. It keeps building with that guard locked until the owner
answers.

**Owner's answer (2026-12-12 18:14Z): keep only child safety locked.** The `mass-casualty-weapons` guard stays built
in, ships on by default, and can be switched off through the API; every switch is audited, a guards file cannot
redefine it (that would be an unaudited switch), and while it is on a missing classifier score blocks (`fail_closed`).

## 6. New rows

* **NXDB-9c, guard-model detector**: Qwen3Guard-0.6B through the native runtime, mapped to NXDB categories.
  Measure F1 on a public guard test set and latency on CPU.
* **NXDB-9d, safeguard map**: behaviour probes per topic (harmful + over-refusal sets), signed report. TwIL-8B is
  the first model measured.
* **NXDB-9e, steering toggles**: per-request steering vectors for switchable topics only, audited. Measure
  over-refusal drop and harmful-refusal change on the same probes.
* **NXDB-9f, card and data detectors**: tags from nexus-detect plus a refusal-share scan for datasets.

## 7. For catdb today

* catdb already has teach/forget per category. A guard category trained by teaching examples works in catdb
  without NXDB.
* catdb's research cache should record the guard decision with each cached answer. When the guard set changes,
  re-check the cached answer instead of serving it.
