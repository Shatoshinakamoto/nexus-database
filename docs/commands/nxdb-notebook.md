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

Example: see [features/notebook-and-roles.md](../features/notebook-and-roles.md).
