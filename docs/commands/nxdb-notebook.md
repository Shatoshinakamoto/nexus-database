# `nxdb notebook` (NXDB-54)

Answers from picked sources with system citations. Read-only; runs as the normal user; no network (the caller's
model answers between `prompt` and `check`). Output: JSON on stdout; errors one line on stderr, exit 1 (runtime)
or 2 (usage).

```
nxdb notebook prompt  <store-dir> (<question> | - | --overview) [--doc NAME ...] [--topic TOPIC ...] [--model NAME]
nxdb notebook check   <store-dir> (<question> | --overview) --answer-file FILE|- [--doc NAME ...] [--topic TOPIC ...]
                      [--expect SHOWN-DIGEST] [--model NAME]
nxdb notebook passage <store-dir> <id>
nxdb notebook pick-role <store-dir> <query>      # the older NotebookStore (notebook::quick), unchanged
```

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--doc NAME` | string, repeatable | none | pick a document by its source name (its `#part-N` parts included) |
| `--topic TOPIC` | topic name, repeatable | none | pick a topic sub-tree |
| `--overview` | switch | off | ask for a 3-5 sentence overview instead of a question |
| `--model NAME` | string | empty | recorded as the answer's model id only |
| `--answer-file FILE\|-` | path | required for check | the model's answer (64 KiB cap; untrusted text) |
| `--expect DIGEST` | hex | none | refuse with `sources_changed` if the shown passages differ from the prompt's |

At least one `--doc` or `--topic` is required (at most 32). Question and answer cannot both come from stdin. No flag
is dangerous; `--expect` should always be passed in automation.

`prompt` shows at most six passages of at most 1,000 characters each. Of a longer passage it shows the part around
the sentence that best matches the question (NXDB-91, 2026-12-22); `passage <id>` prints the whole stored text.
The shown part is in `shown_digest`, so `check` must get the same question from the same build as `prompt`, or
`--expect` answers `sources_changed`.

`check` prints `{question, refused, sentences: [{text, cite, passage_id}], shown, shown_digest, model, markdown}`.
Each item of a list, table row, heading and paragraph of the answer is one entry of `sentences`. `cite` is set only when a
shown passage holds every value of the sentence as an equal value ([the rule](../features/notebook-and-roles.md#how-it-works),
[what it does not see](../features/notebook-and-roles.md#limitations-and-known-risks)).
`partitions_unreadable` (also in the output of `prompt`) is there only when damaged or archived files were left out. They
are in topics where no part of the picked documents was found, but may hold another document or part under the same name,
so `markdown` says it too. A file in a topic that holds a part refuses the call with `source_unreadable`.

Example: see [features/notebook-and-roles.md](../features/notebook-and-roles.md).
