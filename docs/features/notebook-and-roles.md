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
  cites a sentence only when a shown passage holds all its values and at least 60 % of its claim words that the question
  did not already contain. Values are numbers in digits with their sign, unit and currency, dates and clock times, names
  with a digit in them (`RTX3060`, `SHA-256`), `code` and "quoted text".
- One rule decides: a value of the sentence must be equal to a value of the passage. Both texts are read in the same way,
  and nothing is searched inside a longer number or name. So "8 bar" and "1 bar" get no source from a passage that says
  "1.8 bar", "5" none from "-5" or "$5 million", "2 inch" none from "1/2 inch", "5 mg" none from "5 mg/kg", and
  `--allow-write` none from `--allow-writes`. What the amount is counted by belongs to it: "5 mg per hour" gets none from
  "5 mg per day", "500 mg every hour" none from "500 mg every 4 hours", and "$100 per night" none from "$100 per week". When
  the number of the passage has no rate, the same sentence of the passage must name it ("The daily dose is 4 g"); a
  duration is no rate, so "$30 per month" gets none from "$30 for 3 months". When in doubt the sentence stays without a
  source.
- Other spellings of the same value are equal: "10ms" and "10 milliseconds", "1,200" and "1200", "30-second" and
  "30 Seconds", "5 mg/day" and "5 mg per day", "-20 °C" and "minus 20 °C", "5 million" and "5,000,000", "$5 million" and
  "5 million dollars", "EUR 200" and "200 €", "4x8 GB" and "4 modules of 8 GB", "SHA-256" and "SHA256", "v1.25" and "version
  1.25", "20 m²" and "20 square metres", "9:00 AM", "09:00" and "9:00", "5 p.m." and "17:00", "$20.00" and "$20", "60 mph" and
  "60 miles per hour", "3x" and "3 times". A number that the passage writes as an English word counts, too: "3 pumps" gets
  the source of "three pumps". Two values with a slash are read apart ("8GB/16GB", "250 mg/5 ml", "5 L/100 km"). A bare number ("64 of them") may stand for a number with a unit ("64 MB"), but not the other way round, and not
  when a word like "million" belongs to it.
- Dates are compared as dates: "2026-12-22", "22 December 2026", "Dec. 22, 2026", "22. Dezember 2026" and "22.12.2026" are one
  day. With slashes a date counts only when it can be read in one way: "12/22/2026" can, "12/05/2026" cannot, so it
  matches only itself. The names of the months, with their short forms, and of the units of time are known in English,
  German, French and Spanish.
- The unit of the last number of a list or range is that of the others ("200, 400 and 600 mg", "EUR 5 to 10 million"). A comma
  alone joins nothing: "In group 2, 10 mg was given" does not say 2 mg, and "In 2024, 15 %" does not say 2024 %.
- Each item of a list, each row of a table, each heading and each paragraph of the answer is a sentence of its own. The
  number of a list item is shown but not compared, when the list has more than one item.
- Only a sentence that says nothing but "not in the sources" counts as a refusal and is left out. A sentence that also
  claims something stays in the answer and is marked like any other.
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
| Changed partition bytes | chunk + root checks. An unreadable file refuses the call (`source_unreadable`) when it is in a picked topic or in a topic that holds a part of a picked document, or when a picked document was found nowhere. One in another topic is left out, counted in `partitions_unreadable` and named in the text of the answer; it may still hold another document of the same name | NIST SI-7 |
| A number gets a source that says another number | values are compared for equality, with sign, unit, currency and rate, never as a piece of a longer one; a quotation is compared also when it is open at one end | OWASP LLM09 |
| An answer looks different from what was compared | characters that nobody sees (zero width spaces, marks of the writing direction) are dropped from the answer; digits of all scripts are read as digits | CWE-150, CWE-1007 |
| Persona prompt injection | personas are labelled reference data; `tools` requests are reported, never granted | OWASP LLM01, NIST AC-6 |
| Hostile roster files | no YAML library, no symlinks, `.md` only, depth/count/byte caps, SHA-256 per file | CWE-22, CWE-59, CWE-400, CWE-502 |
| Oversized inputs | question 2,000 chars, answer file 64 KiB, task 64 KiB, eval file 64 MiB | CWE-400 |
| A huge or odd passage makes choosing the shown part slow, or breaks it | every sentence is scored once (linear cost), the result never passes 1,000 characters, and cuts happen only next to ASCII bytes, so multi-byte text cannot be cut in half | CWE-400, CWE-838 |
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
- To find a passage, words are also tried in their other English forms (`-s`, `-ing`, `-ed`, `-er`): "importer" finds
  "import", but "written" does not find "write", and other languages have no forms at all. A citation needs the words of the
  passage themselves: "the import read the rosters" gets no source from "the importer reads the roster".
- The three NXDB rules of the shown part rest on four development question sets and unit tests; no question set
  was written only for them, and no model was in the measurement.
- A citation is checked against the shown part, not the whole passage. A true sentence about a part that was not
  shown is marked "not found in your sources" (the safe side).
- Only values are compared exactly, not the words around them. When enough other words match, "at most 5 bar" can get the
  source of a passage that says "at least 5 bar", "< 5 bar" that of "> 5 bar", and "nine bar" (an answer with its number in
  words) that of "8 bar". Read the source where such a word decides.
- A bare number is not compared with the word behind it: "5 desks" gets the source of "3 desks and 5 chairs" when enough other
  words match.
- Two values that changed places in one passage are not noticed: to "8 cores and 16 threads" the sentence "16 cores and 8
  threads" gets the source, and so does a sentence that takes a number from the wrong column of a table. Each value is
  there; only the words say what it belongs to.
- Amounts are not converted: "1,000 m" gets no source from "1 km". The usual units are known in their common spellings
  (bytes and bits, time, length, area, weight, volume, amount of substance, force and torque, frequency, energy, power,
  voltage, current, resistance, capacitance, pressure, temperature, %, and the larger currencies; the list is `UNITS` in
  `src/notebook_spans.rs`). Another unit, or a longer spelling of one ("megawatt hours" for "MWh"), is an ordinary word.
- "1,800" and "1.800" are different numbers (a comma before three digits groups thousands, a point is a decimal sign). So
  "1.500" in a German text is 1.5 here, and "1500" gets no source from it. A space groups thousands only after one or two
  digits: "2 500 mg" is 2,500 mg, while "300 000" are two numbers.
- Numbers in words are read in English, and only when they are one word with at most one scale word ("twenty-five", "two
  hundred"). "Two hundred and fifty", "two thirds" and "three and a half" are not read as numbers. In the passage they are
  read everywhere. In the answer they are read only behind "every", "each" or "per": "every five hours" gets no source from "every 4
  hours", but "nine bar" is not compared with "8 bar" (see above). Digits in an answer are always compared.
- "5 days" gets no source from "5 business days", because five business days are a week. "Pounds" are read as a weight and as
  money, whatever the passage means.
- True sentences that stay without a source because the value is written in a rare way: "- 20 °C" (a space after the minus
  sign), "27 in" for 27 inches, "15m" for 15 minutes, "2h 30m" for "2 hours 30 minutes", `width = 80` for `width=80`, and source marks that the
  model writes itself ("[1]", "[Source 1]").
- Single quotes are not compared, because the same character is the apostrophe.
- A sentence that only repeats words of the question and holds no value gets no source: to "Is the pump red?" both "The
  pump is red." and "The pump is not red." are marked "not found in your sources", because "not" is no claim word. Ask
  "What colour is the pump?" instead.
- Lines of an answer without a full stop, a list mark or an empty line between them are read as one sentence.
- NXDB is stricter than catdb here since 2026-12-22: equal values, and only a bare refusal is dropped.
- nexus-engine's runtime notebook route uses the earlier single-folder notebook (`notebook::quick`), not this
  ranking; this page describes `nxdb notebook prompt | check` and library callers of `prepare_ask`.

## Troubleshooting
- `sources_changed`: the picked sources changed between prompt and check, the question differs, or the two
  commands come from different builds; run prompt again.
- The answer is in the document but the shown passages miss it: open the passage with `nxdb notebook passage ID`
  to see the whole text, and ask with the words the document uses (synonyms are not matched).
- `no_sources`: give at least one `--doc` or `--topic`.
- `source_unreadable`: a file that probably holds a part of the picked sources is damaged or [archived](tiers.md). Check the
  files with `nxdb verify <store>/parts/FILE`, list archived ones with `nxdb store tiers <store> status`, or pick other
  sources.
- `router_unreadable`: the word table failed its check; check the file with
  `nxdb verify <store>/router.nxdbp`, then rebuild the store from the corpus.

## Evidence
- [research/nxdb54-notebook-roles.md](../research/nxdb54-notebook-roles.md)
- [research/nxdb91-notebook-retrieval.md](../research/nxdb91-notebook-retrieval.md) (NXDB-91, 2026-12-22): 73 to
  86 of 88 facts readable; the same passages in the same order as catdb's newest build on 263 of 263 questions.
  Tests: `crates/nxdb/src/notebook.rs` `nxdb91_*` (3), `cargo test -p nxdb --lib -- notebook` 11 / 11.
