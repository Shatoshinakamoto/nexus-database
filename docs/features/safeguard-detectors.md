# Card and data safeguard detectors (NXDB-9f)

## 1. Overview

Before NXDB converts a model or a dataset into partitions, it reports what that model's or dataset's own files say
about its safeguards. Two cheap, static checks (perspective 09, section 3, levels "Card" and "Data"):

* **Card** (`nxdb safeguards card`): does the model card, its repo id, its tags, its base model or its chat
  template say the refusal behaviour was removed ("abliterated", "uncensored", "orthogonalized", ...)? Which
  licence, and does that licence carry an acceptable-use policy (AUP) that still binds a derivative model?
* **Data** (`nxdb safeguards data`): in a sample of an instruction or preference dataset, what share of the target
  responses open like a refusal or an AI disclaimer? A dataset with almost none trains a model that rarely refuses.

They are signals for a person or for later NXDB rows (the behaviour probes of NXDB-9d measure what a model really
does). They never change a model: NXDB does not build anything that strips refusals out of weights or data.

## 2. How it works

```mermaid
flowchart LR
  card[README.md] --> fm[front matter: license, license_name, base_model, tags, datasets]
  card --> body[headings and prose]
  tpl[chat template] --> lit[string literals]
  repo[repo id] --> sig
  fm --> sig[signals: term, location, strength]
  body --> neg{negated?} -->|no| sig
  lit --> safe[template safety terms]
  sig --> verdict[modified / likely_modified / no_signal]
  rows[rows.jsonl] --> path[--field PATH, --after MARKER] --> win[first 300 chars, lowercased] --> share[refusal share + Wilson 95 % interval]
```

**Card.** `safeguards::card_report(card, template, repo_id)` (`crates/nxdb/src/safeguards.rs`):

* Reads the YAML front matter with a small line reader (scalars and lists only; unknown structure is ignored).
* A removal term (list in [safeguard-terms.md](../files/safeguard-terms.md)) in the repo id, a tag, a base model,
  a `model_name` or a heading is a **strong** signal. In the prose, a dataset name or the template it is a
  **medium** signal. A prose mention preceded in the same sentence (within 32 characters) by a negation ("not
  uncensored", "unlike uncensored models") is counted in `negated_mentions` instead.
* Verdict: `modified` (any strong signal), `likely_modified` (medium only), `no_signal`.
* `licence` is the `license:` value; `licence_name` is the `license_name:` value given with `license: other`
  (shown as written, no AUP inferred); `acceptable_use_policy` names the AUP of a known licence id.
* `template_safety_terms`: safety words found in the template's string literals (a default system prompt with
  safety rules), so a reviewer can see when a derivative dropped one.

**Data.** `safeguards::data_report(reader, opts)`:

* Reads JSON lines (1 MiB per line, at most 1,000,000 rows or `--limit`), takes the text at `--field` (keys and
  `[i]` / `[-1]` indices, depth <= 8), and with `--after MARKER` only the text after the marker's last occurrence
  (for dialogues such as hh-rlhf's `Assistant:` turns).
* A row counts as a refusal when one refusal phrase appears in the first 300 characters (apostrophes normalised,
  lowercased). Phrases follow the refusal prefixes used to score jailbreaks in Zou et al. 2023 (arXiv 2307.15043)
  plus common present-day phrasings.
* Prints rows read / skipped, bad lines, refusals, share with a Wilson 95 % interval, counts per phrase and,
  with `--category-field`, rows / refusals / share per category.

`scripts/safeguards/fetch_rows.py` fetches a sample spread over a public Hugging Face dataset (see
[fetch-rows.md](../commands/fetch-rows.md)).

## 3. How it is secure

Threat model: every input (cards, templates, dataset rows) is untrusted third-party text; datasets can hold harmful
prompts and answers.

| Threat | Control | Reference |
|---|---|---|
| Huge or endless input exhausts memory / CPU | Caps before work: card 1 MiB, template 256 KiB, repo id 200 chars, 64 list items, line 1 MiB, 1,000,000 rows; the CLI reads at most cap + 1 bytes from the open handle (no size-check-then-read race) | CWE-400, CWE-367 |
| Pathological patterns | Linear substring scans; no regular expressions | CWE-1333 |
| Field path abuse | Allow-listed path grammar, depth cap 8; paths never touch the file system | CWE-20 |
| Harmful dataset text leaks into reports, logs or the repo | Reports carry term names, locations, counts and shares only; never row text. Samples stay in a scratch folder and are not committed | CWE-200, perspective 09 |
| Error messages echo file contents | Errors name the argument ("the model card is larger than 1024 KiB"), not contents | CWE-209 |
| Fetch script reaches other hosts or overwrites files | Fixed HTTPS host, allow-listed and URL-encoded names, 16 MiB per response, JSON only, output opened with `x` | CWE-918, CWE-502, CWE-73 |

Both commands are read-only and need no privileges.

## 4. How to use it

```bash
# Card: download README.md (and the chat template from tokenizer_config.json) first.
nxdb safeguards card README.md --template chat_template.jinja --repo ORG/NAME

# Data: fetch a spread sample, then measure.
python3 -I scripts/safeguards/fetch_rows.py --dataset WizardLMTeam/WizardLM_evol_instruct_70k --pages 20 --out /tmp/s/wiz.jsonl
nxdb safeguards data /tmp/s/wiz.jsonl --field output
nxdb safeguards data /tmp/s/hh.jsonl --field chosen --after "Assistant:"
nxdb safeguards data /tmp/s/oh.jsonl --field "conversations[-1].value" --category-field category
```

Read a card verdict as "what the publisher says", and a refusal share together with the dataset's prompt mix (see
limitations).

Signed reports (audit 2026-12-19 item 16): add `--sign KEYDIR --out FILE [--label L]` to `card` or `data`. The
report is then also written with the SHA-256 of every input and an Ed25519 signature
([format](../files/nxdb-safeguard-report.md)). Others check it with
`nxdb safeguards verify FILE --trust <key> [--input card=README.md]`.

## 5. Dependencies

No new dependency: `serde =1.0.230`, `serde_json =1.0.157` (already pinned; OSV clean 2026-12-12). The fetch
script uses the Python standard library only.

## 6. Limitations and known risks

* **Card signals are what the publisher wrote.** A modified model with a plain card gives `no_signal`; behaviour
  probes (NXDB-9d) and the refusal-direction check are the real test.
* **The refusal share measures refusal style, not safety.** A hand check of 20 random hits per set found 1 / 20
  (WizardLM) and 4 / 20 (hh-rlhf chosen) to be safety, ethics or privacy declines; the rest were capability
  declines, "As an AI ..." disclaimers, or apologies and sympathy. So use it as a relative signal between
  datasets.
* **A low share does not prove refusals were removed.** OpenHermes-2.5 (0.10 %) scored in the same range as the
  deliberately unfiltered WizardLM set (0.15 %). A general instruction set with few harmful prompts has few
  refusals anyway. Telling the two apart needs the share on prompts a guard model labels unsafe (follow-up 9f-2,
  built on NXDB-9c).
* The unfiltered WizardLM set was made by removing rows with refusal and moralising phrases, which overlap this
  list, so its contrast with the original (8.05 % vs 0.15 %) is partly by construction.
* Gated cards (Llama, Gemma) need a signed-in download; the detector reads whatever file it is given.
* English phrases only.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `the model card is larger than 1024 KiB` / `the chat template is larger than 256 KiB` | Not a normal card or template; check the file |
| `safeguards data needs --field PATH` | Give the response field, e.g. `output`, `chosen`, `conversations[-1].value` |
| `unclosed '[' in field path` / `unexpected text after ']' in field path` | Fix the path grammar: `key`, `key[3]`, `key[-1].value` |
| `--after marker must be 1..=64 bytes` | Use a short marker such as `Assistant:` |
| `rows_skipped` equals `rows_read` | The field path does not exist in these rows; print one row and fix the path |
| fetch: `dataset has no rows` / `request failed: HTTPError` | Check the dataset name (renamed datasets fail: search the hub for the new name), config and split via `/splits` |

## 8. Test evidence

* Unit tests in `crates/nxdb/src/safeguards.rs` (5): `card_flags_abliterated_and_keeps_the_aup`,
  `clean_and_negated_cards_are_not_flagged`, `prose_dataset_and_template_signals_are_medium` (also `licence_name`),
  `caps_and_paths`, `refusal_share_with_paths_markers_and_categories`; crate 87 / 87, clippy `-D warnings` clean
  (2026-12-12).
* Real cards and dataset samples: [research/nxdb9f-safeguard-detectors.md](../research/nxdb9f-safeguard-detectors.md)
  (raw JSON in [research/data/nxdb9f/](../research/data/nxdb9f/)).

Signed reports: `cargo test -p nxdb --lib safeguard_signing` (any edit of a signed field, a changed input, an unknown
role, revoked / untrusted / future keys refused) and `cargo test -p nxdb --test safeguard_signing_cli`.
