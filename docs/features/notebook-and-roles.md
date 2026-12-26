# Notebook and specialist roles (NXDB-54)

## Overview
Two catdb capabilities on an NXDB store:
- **Notebook** (catdb NTI-107/114/146/148): answer a question from sources the person picked (documents by name, topics),
  with citations attached by the system, never by the model. A sentence no shown passage supports is marked
  "not found in your sources".
- **Roles** (catdb NTI-12): import a roster of specialist agents (agency-agents layout) into a store, then pick the
  best specialists and division for a task.

## How it works
```mermaid
flowchart LR
  Q[question + picks] --> P[notebook prompt: candidates of picked sources, BM25 top 6]
  P --> M[caller's model]
  M --> C[notebook check: re-derive shown passages, attribute each sentence]
  C --> A[answer JSON + Markdown]
  R[roster folder] --> I[roles import: profiles -> roles/div/slug topics]
  I --> S[(store)]
  T[task] --> K[roles pick: search BM25 vote or tree walk] --> S
```
- `notebook prompt` reads only the picked sources through the chunk-verified partition reader, ranks passages with
  BM25 (k1 1.2, b 0.75, heading words x3), shows at most 6 (at most 1,000 characters each) and prints the prompt
  and a digest of the shown passages. Nothing shown means a refusal without a model.
- Ranking words (NXDB-91, catdb NTI-148): a word with a hyphen or an underscore also counts as its parts, so a
  question about "section" finds "per-section" and "records" finds `MAX_RECORDS`. The joined word still counts.
- Shown part of a long passage (NXDB-91, catdb NTI-146): a passage over 1,000 characters used to be cut at its
  start. Now the shown part is built around the sentence that best matches the question and grows to its
  neighbours while they fit; see [Which part of a long passage is shown](#which-part-of-a-long-passage-is-shown-nxdb-91).
- Other word forms (NXDB-97): a passage that holds only another form of a question word (`importer` for `import`, `polls`
  for `poll`) gets 60 % of the credit of the word itself, and never more than one hit on the word itself gives in a
  passage of that length. The forms are the ones `store query --variants` uses. They count for the ranking and for the
  shown part only.
- `notebook check` reads the model's answer, re-derives the shown passages (the caller cannot supply its own) and
  cites a sentence only when a shown passage holds at least 60 % of its claim words or an exact span.
- `roles import` parses each role file (front matter + persona), flags suspicious phrases, and builds a new store
  (or teaches an existing one) with one topic per role.
- `roles pick` scores from the router word table only: `search` = catdb's FTS5 BM25 with a 1/rank division vote;
  `tree` = catdb's naive-Bayes walk roles -> division -> role with beam 3.

### Which part of a long passage is shown (NXDB-91)
A passage of at most 1,000 characters is shown whole. A longer one is split into lines and sentences, and each
sentence gets a score from the question's ranking words it holds:

1. A word counts more the fewer sentences of the passage hold it (60 for one sentence, 30 for two, down to 1). The
   one sentence with the rare asked word wins over the many that repeat a common one. NXDB's own rule.
2. A word with a digit in it counts double (catdb's rule).
3. The two label lines the importer writes on every part of a document (`name › heading` and `Source: name`) never
   score, so a question that names the document does not always show the start of the passage. NXDB's own rule.
4. Sentences are compared with the ranking words (parts of hyphen and underscore words included), so the passage
   that was found through a part also shows that sentence. NXDB's own rule.

The first sentence with the highest score is the centre. The shown part grows from it, taking the neighbour that
fits and matches the question better, until 1,000 characters are used. A short leading Markdown heading line stays
as context. The text is the passage's own, in its own order; nothing is rewritten. With no shared word the start
is shown, as before. `nxdb notebook passage ID` always prints the whole stored passage.

Measured on four question sets of nexus-engine (88 questions, no model): the asked fact was readable in the shown
passages for 73 before and 86 after, and stood in the first shown passage for 32 before and 55 after. Details and
limits: [research/nxdb91-notebook-retrieval.md](../research/nxdb91-notebook-retrieval.md).

With word forms (NXDB-97, 2026-12-26): 58 of the 88 in the first passage, 85 readable. On 900 questions with two of four
words in another form the right passage came first 697 times, 389 without; on the 900 without such words 839 times, 845
without. A call takes 5.5 to 8.8 ms instead of 4.6 to 8.0
([research/nxdb97-notebook-inflections.md](../research/nxdb97-notebook-inflections.md)).

## How it is secure
| Threat | Control | Reference |
|---|---|---|
| Model invents a citation | citations come only from the system's attribution | OWASP LLM09 |
| Caller swaps passages between prompt and check | check re-derives them; `--expect` refuses a changed digest | NIST SI-7 |
| Changed partition bytes | chunk + root checks; a failed read refuses the call | NIST SI-7 |
| Persona prompt injection | personas are labelled reference data; `tools` requests are reported, never granted | OWASP LLM01, NIST AC-6 |
| Hostile roster files | no YAML library, no symlinks, `.md` only, depth/count/byte caps, SHA-256 per file | CWE-22, CWE-59, CWE-400, CWE-502 |
| Oversized inputs | question 2,000 chars, answer file 64 KiB, task 64 KiB, eval file 64 MiB | CWE-400 |
| A huge or odd passage makes choosing the shown part slow, or breaks it | every sentence is scored once (linear cost), the result never passes 1,000 characters, and cuts happen only next to ASCII bytes, so multi-byte text cannot break a cut | CWE-400, CWE-135 |
| Looser word matching becomes looser citations | parts and other forms of words are used only to rank and to choose the shown part; a citation still needs the strict words and exact spans in the shown text | OWASP LLM09 |
| Shown part changed between prompt and check | the shown part is in the digest, so `--expect` refuses a check made with another question or another build | NIST SI-7 |
| Error leaks | fixed error codes | CWE-209 |

## How to use it
```
nxdb store build corpus.jsonl notes            # corpus lines may carry "source": "guide.md"
nxdb notebook prompt notes "How do I deploy?" --topic docs --model local > p.json
# give p.json's "prompt" to your local model, save its answer to a.txt
nxdb notebook check notes "How do I deploy?" --topic docs --answer-file a.txt --expect <shown_digest from p.json>
nxdb roles import third_party/agency-agents roles-store --upstream agency-agents
nxdb roles pick roles-store "design the PostgreSQL schema for our REST API"
nxdb roles eval roles-store heldout_tasks.jsonl --mode tree
```

## Dependencies
No new crates and no lockfile change (serde, serde_json and sha2 were already pinned in the workspace).

## Limitations and known risks
- Tree mode is within 1 of catdb's correct count on the held-out set, not identical (word-total approximation).
- No voice: `overview_speech_text` returns the text for the runtime to speak.
- A roles store holds only roles; catdb's tree also sees other categories in the same database.
- `prompt` and `check` must come from the same build. The shown part of a long passage is in the digest, so a
  digest from a build before 2026-12-22 no longer matches for a store with passages over 1,000 characters
  (`sources_changed`): run `prompt` again.
- Word forms follow a few English rules (`-s`, `-ing`, `-ed`, `-er`): "written" does not find "write", and other languages
  have no forms at all.
- The three NXDB rules of the shown part rest on four development question sets and unit tests; no question set
  was written only for them, and no model was in the measurement.
- A citation is checked against the shown part, not the whole passage. A true sentence about a part that was not
  shown is marked "not found in your sources" (the safe side).
- nexus-engine's runtime notebook route uses the earlier single-folder notebook (`notebook::quick`), not this
  ranking; this page describes `nxdb notebook prompt | check` and library callers of `prepare_ask`.

## Troubleshooting
- `sources_changed`: the picked sources changed between prompt and check, the question differs, or the two
  commands come from different builds; run prompt again.
- The answer is in the document but the shown passages miss it: open the passage with `nxdb notebook passage ID`
  to see the whole text, and ask with the words the document uses (synonyms are not matched).
- `no_sources`: give at least one `--doc` or `--topic`.
- `router_unreadable`: the word table failed its check; check the file with
  `nxdb verify <store>/router.nxdbp`, then rebuild the store from the corpus.

## Evidence
- [research/nxdb54-notebook-roles.md](../research/nxdb54-notebook-roles.md)
- [research/nxdb91-notebook-retrieval.md](../research/nxdb91-notebook-retrieval.md) (NXDB-91, 2026-12-22): 73 to
  86 of 88 facts readable; the same passages in the same order as catdb's newest build on 263 of 263 questions.
  Tests: `crates/nxdb/src/notebook.rs` `nxdb91_*` (3), `cargo test -p nxdb --lib -- notebook` 11 / 11.
