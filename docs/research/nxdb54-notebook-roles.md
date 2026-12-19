# NXDB-54: notebook citations and specialist roles against catdb (2026-12-19)

**Question.** Do `nxdb notebook` and `nxdb roles` give the same answers as catdb's notebook (NTI-107/114) and roles
(NTI-12) on the same inputs, and at what cost?

## Roles

**Method.** `scripts/bench/nxdb54_roles_vs_catdb.py`: both tools import the agency-agents roster (283 roles, nexus-engine
`third_party/agency-agents`), then pick a division for every task of catdb's own sets, the NTI-76 held-out set
(184 tasks) and the NTI-12 set (50 tasks), in both modes, one process per pick for both tools. Raw numbers:
[data/nxdb54/roles-vs-catdb.json](data/nxdb54/roles-vs-catdb.json).

| Set / mode | NXDB correct | catdb correct | same division | same role list |
|---|---:|---:|---:|---:|
| held-out 184, search (default) | 123 | 123 | 184 | 183 |
| held-out 184, tree | 88 | 89 | 181 | 172 |
| NTI-12 50, search | 32 | 32 | 50 | 49 |
| NTI-12 50, tree | 27 | 27 | 48 | 47 |

| Cost | NXDB | catdb |
|---|---:|---:|
| import 283 roles | 0.36 s | 2.53 s |
| store bytes | 12,530,822 | 17,920,000 |
| pick p50 (search, process start included) | 4.8 ms | 5.9 ms |
| pick p50 (tree) | 5.4 ms | 6.8 ms |

**Findings.**
- Search mode is catdb's FTS5 BM25 formula over the router word table: same division on every task; the one role
  list that differs swaps two roles with equal scores (tie order).
- The tree mode on main before this change was the router's flat naive Bayes over all roles: 81/184 and 20/50
  correct, 8 and 7 below catdb. It is now catdb's tree walk (roles -> division -> role, beam 3, Laplace 1); 88/184
  and 27/50. The store keeps every word, catdb drops stop words and one-character words, so topic totals subtract
  those words' counts; the remaining gap (V 22,204 vs 22,175, totals 1.6 % apart) moves near-ties only (3 of 184
  divisions).
- NXDB imports 7x faster and stores 30 % fewer bytes.

## Notebook

**Method.** `scripts/bench/nxdb54_notebook_vs_catdb.py`: 114 prose paragraphs of 12 NXDB feature pages
(`docs/features/body-*.md`), one passage each with the same topic and source name in both tools; 120 questions
(the 4 longest words of a random paragraph, seed 54) plus 3 off-topic ones. One deterministic mock model answers
both: the first sentence of passage S1 (true) plus a made-up sentence. catdb reaches it over loopback HTTP
(`notebook ask`); NXDB gets the same answer through `notebook prompt` then `notebook check --expect`. Raw numbers:
[data/nxdb54/notebook-vs-catdb.json](data/nxdb54/notebook-vs-catdb.json).

| Result | NXDB | catdb |
|---|---:|---:|
| same shown passages (text and order) | 123 / 123 | |
| same refusals | 123 / 123 | |
| same sentence citations | 123 / 123 | |
| true sentences cited | 122 | 122 |
| made-up sentences cited | 0 | 0 |
| ask p50 (NXDB: prompt + check, two processes; catdb: one process + mock HTTP) | 5.3 ms | 4.8 ms |
| store bytes | 449,776 | 442,368 |

**Findings.** The first run found the NXDB port one catdb change behind (NTI-114, 2026-12-16): 4 shown passages
instead of 6, 1,500 instead of 1,000 characters each, no heading boost; 52 of 123 shown lists differed. After the
port all 123 agree. NXDB never calls a model itself (the caller's runtime answers between `prompt` and `check`), so
its two-process ask is 0.5 ms slower; a library caller does both steps in one process.

**Not measured here.** Answers from a real model (the attribution rule is the same code, so the mock isolates the
database half); catdb's `--speak` voice (NXDB has `overview_speech_text` only; the runtime speaks).
