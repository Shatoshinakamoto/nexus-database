# Notebook and specialist roles (NXDB-54)

## Overview
Two catdb capabilities on an NXDB store:
- **Notebook** (catdb NTI-107/114): answer a question from sources the person picked (documents by name, topics),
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
  BM25 (k1 1.2, b 0.75, heading words x3), shows at most 6 (1,000 characters each) and prints the prompt and a
  digest of the shown passages. Nothing shown means a refusal without a model.
- `notebook check` reads the model's answer, re-derives the shown passages (the caller cannot supply its own) and
  cites a sentence only when a shown passage holds at least 60 % of its claim words or an exact span.
- `roles import` parses each role file (front matter + persona), flags suspicious phrases, and builds a new store
  (or teaches an existing one) with one topic per role.
- `roles pick` scores from the router word table only: `search` = catdb's FTS5 BM25 with a 1/rank division vote;
  `tree` = catdb's naive-Bayes walk roles -> division -> role with beam 3.

## How it is secure
| Threat | Control | Reference |
|---|---|---|
| Model invents a citation | citations come only from the system's attribution | OWASP LLM09 |
| Caller swaps passages between prompt and check | check re-derives them; `--expect` refuses a changed digest | NIST SI-7 |
| Changed partition bytes | chunk + root checks; a failed read refuses the call | NIST SI-7 |
| Persona prompt injection | personas are labelled reference data; `tools` requests are reported, never granted | OWASP LLM01, NIST AC-6 |
| Hostile roster files | no YAML library, no symlinks, `.md` only, depth/count/byte caps, SHA-256 per file | CWE-22, CWE-59, CWE-400, CWE-502 |
| Oversized inputs | question 2,000 chars, answer file 64 KiB, task 64 KiB, eval file 64 MiB | CWE-400 |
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

## Troubleshooting
- `sources_changed`: the picked sources changed between prompt and check; run prompt again.
- `no_sources`: give at least one `--doc` or `--topic`.
- `router_unreadable`: the word table failed its check; run `nxdb store verify` and rebuild from the corpus.

## Evidence
[research/nxdb54-notebook-roles.md](../research/nxdb54-notebook-roles.md)
