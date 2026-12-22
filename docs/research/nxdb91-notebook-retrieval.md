# NXDB-91: does the notebook show the asked fact? Ranking and shown part after catdb's NTI-146 / NTI-148 (2026-12-22)

**Question.** Plan row NXDB-91 said: check whether `nxdb notebook` fell behind catdb's notebook, and fix it only if
it misses. catdb changed twice after the NXDB port of 2026-12-19:

- NTI-146 (2026-12-21): of a passage over 1,000 characters catdb shows the part around the sentence that best
  matches the question, not the first 1,000 characters.
- NTI-148 (2026-12-22): a ranking word with a hyphen or an underscore also counts as its parts ("section" finds
  "per-section", "records" finds `MAX_RECORDS`).

**Answer.** NXDB missed. Both changes are ported, with three NXDB rules on top for the shown part. On 88 questions
the asked fact is now readable in the shown passages for 86 (73 before), and NXDB shows the same passages in the
same order as catdb's newest build on 263 of 263 questions.

## Method

`scripts/bench/nxdb91_notebook_retrieval.py` ([command page](../commands/nxdb91-notebook-retrieval.md)), no model.
It uses nexus-engine's four notebook gate sets (main d3b16b64c): for each set the four picked feature pages and
four distractor pages are imported with `nxdb store import --chunk-chars 1500`, as the engine's gate does with
catdb, and every question is asked through `nxdb notebook prompt` with the four picked pages as sources.

Per in-scope question:

- **answerable**: a stored passage of the gold page holds a gold fact.
- **picked**: one of the six shown passages is such a passage.
- **readable**: the text shown for a passage of the gold page holds the fact, so a model could read it.
- **first passage**: that passage is S1.

A fact counts as held when it stands as its own token (so "50" does not match "1500").
Sets 146 and 148 were written by the catdb thread before its two changes were run on them. Binaries: nexus-database
6d9598b (before) and this change (after), release builds, cloud container (4 cores). Raw rows:
[data/nxdb91/retrieval.json](data/nxdb91/retrieval.json).

## Result

| Set | In scope | Answerable | Picked before | Picked after | Readable before | Readable after | First passage before | First passage after |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 65 | 20 | 20 | 20 | 20 | 20 | 20 | 9 | 7 |
| 114 | 20 | 20 | 19 | 19 | 16 | 19 | 7 | 12 |
| 146 | 24 | 24 | 23 | 24 | 19 | 24 | 6 | 17 |
| 148 | 24 | 23 | 21 | 23 | 18 | 23 | 10 | 19 |
| **All** | **88** | **87** | **83** | **86** | **73** | **86** | **32** | **55** |

Mean reciprocal rank of the first readable passage: 0.616, 0.528, 0.484, 0.525 before; 0.618, 0.731, 0.808, 0.863
after. Of the 44 questions whose ranks changed, the readable passage moved up (or appeared) for 38 and moved down
for 6; all 6 stay among the six shown. None of the 16 out-of-scope questions shows nothing, before or after: a
refusal there depends on the model and on the citation check, which this measure does not run.

**Where the 15 misses came from.** 10 were the shown part: the right passage was picked, but the fact stood after
its first 1,000 characters. 4 were the ranking. 1 is not answerable from any stored passage.

**The 2 misses left.**

- Set 114, "What is the largest size of one file the roster importer reads?" The passage says "Import: 5,000
  files, 256 KiB per file". "importer" and "reads" are other word forms than "import" and nothing else is rare
  enough, so the passage is not among the six. Plan row NXDB-97 (measure first).
- Set 148, "How many outbound text paths does the mesh egress check list in its table?" No passage states the
  number (it is the row count of a table). Not a retrieval miss.

## Cost

Median time of one `nxdb notebook prompt` call (whole process: open the store, read the picked sources, rank,
choose the shown parts, print), release builds, two runs each:

| Set (stored passages of the picked pages) | Before | After |
|---|---:|---:|
| 65 (75) | 6.4 / 6.1 ms | 7.4 / 7.3 ms |
| 114 (49) | 4.8 / 4.7 ms | 5.8 / 5.6 ms |
| 146 (30) | 3.8 / 3.6 ms | 4.2 / 4.1 ms |
| 148 (26) | 3.6 / 3.7 ms | 3.8 / 3.8 ms |

So a call is 0.1 to 1.2 ms slower (the parts of hyphen and underscore words are counted for every candidate
passage, and long shown passages are scored sentence by sentence). No bytes on disk change and the prompt stays
within the same six passages of at most 1,000 characters. Under the owner's rule (speed, accuracy, usage) the
accuracy gain keeps the change.

## Which rules were built, and what each one measured

All variants use the ported ranking. They differ in how the shown part of a long passage is chosen. The variants
were measured with debug builds made from scratch copies of the code; only C is in the tree.

| Variant | Readable of 88 | Note |
|---|---:|---|
| Before (6d9598b) | 73 | first 1,000 characters |
| A: catdb's rule exactly (sentence score = question words it holds, plain words) | 85 | set 65: 19 |
| B: A, but sentences compared with the ranking words | 84 | set 114: 18. The label line `held-tool-calls.md › ...` matched "held" and "tool" and pulled the centre to the start |
| B2: B, and the importer's label lines never score | 85 | same rows as A |
| **C (built): B2, and a word counts more the fewer sentences hold it** | **86** | set 65: 20. Every picked gold passage is readable |

- Why not A as it is: with catdb's ranking a passage can be found only through a part of a word ("section" in
  "per-section"), while its shown part is chosen with whole words. Such a passage then shows its first 1,000
  characters and can miss the sentence it was found for. Unit test
  `nxdb91_window_keeps_the_sentence_with_the_asked_number` holds that case. It did not occur in the 88 questions
  (A and B2 score the same), so this rule rests on the test, not on the sets.
- Why C: in set 65, "What is the input size cap of the document conversion helper?" picked the right passage, but
  five sentences each held one question word and the first of them won. Only one sentence holds "input"; with
  rarer words counting more it wins, and the fact is shown. One question on a development set, so the evidence is
  thin; the rule is the usual one for ranking (a word that is everywhere says nothing about where).
- An over-long first line is not kept as a heading (catdb's rule would return it whole and pass the cap), and
  every sentence is scored once, so the cost is linear in the passage length.

## Against catdb's newest build

`scripts/bench/nxdb54_notebook_vs_catdb.py` ([command page](../commands/nxdb54-notebook-vs-catdb.md)): 269 prose
paragraphs of the 26 `docs/features/body-*.md` pages (16 of them over 1,000 characters), 263 questions, one mock
model for both tools. catdb: nexus-engine c6c56bffc, release build. Raw numbers:
[data/nxdb91/notebook-vs-catdb-before.json](data/nxdb91/notebook-vs-catdb-before.json),
[data/nxdb91/notebook-vs-catdb-after.json](data/nxdb91/notebook-vs-catdb-after.json).

| Result (of 263) | NXDB 6d9598b | NXDB after |
|---|---:|---:|
| same passages in the same order | 170 | 263 |
| same shown text | 129 | 251 |
| same refusals | 263 | 263 |
| same sentence citations | 247 | 260 |
| true sentences cited (NXDB / catdb) | 261 / 261 | 261 / 261 |
| made-up sentences cited (NXDB / catdb) | 0 / 0 | 0 / 0 |

The ranking is the same as catdb's on every question. The shown text differs on 12 questions, each with a passage
over 1,000 characters among the six: the three NXDB rules choose another part. The 3 citation differences follow
from that (the mock model quotes the first sentence of S1, which is another sentence when another part is shown);
both tools cite 261 true sentences and no made-up one.

## Limits

- No model answered. "Readable" says the fact is in the prompt, not that a model answers right and gets cited.
  catdb's own gate with a 7B model reports 23 of 24 on set 148 after its changes (nexus-engine changelog); that is
  catdb's number, not NXDB's. Plan row NXDB-98 is the same gate on NXDB.
- The two ported changes are measured on sets 146 and 148, which were written before them. The three NXDB rules
  were chosen on these same four sets (one question each, plus unit tests); no set was written for them.
- The fact check is a token match on the page text. A gold fact that also stands elsewhere on the gold page can
  count as readable there. This affects before and after alike.
- `prompt` and `check` of different builds no longer agree on the digest for a long passage (`sources_changed`).
- nexus-engine's runtime notebook route uses the earlier single-folder notebook, not this ranking.

## How to repeat

```bash
cargo build -p nxdb --bin nxdb                      # the build to measure
python3 -I -B scripts/bench/nxdb91_notebook_retrieval.py --nxdb before=OLD-BINARY --nxdb after=target/debug/nxdb \
    --engine-root ../nexus-engine --out /tmp/retrieval.json
cargo build --release -p nexus-catdb --bin nexus-catdb --manifest-path ../nexus-engine/Cargo.toml
python3 -I -B scripts/bench/nxdb54_notebook_vs_catdb.py --nxdb target/debug/nxdb \
    --catdb ../nexus-engine/target/release/nexus-catdb --docs docs/features/body-*.md --out /tmp/parity.json
cargo test -p nxdb --lib -- notebook                # 11 tests, 3 of them nxdb91_*
```
