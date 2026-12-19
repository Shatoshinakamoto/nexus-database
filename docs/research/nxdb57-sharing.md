# NXDB-57: sharing a store read-only, remote range reads, pulls (2026-12-19)

**Question.** Can a store be shared read-only so a remote reader gets the same contexts as a local one, fetches
only what its questions need, and refuses any changed byte? Which way of reading remotely pays?

**Method.** `scripts/bench/nxdb57_make_corpus.py` (200 topics x 60 documents, 200 partitions, 18 MB store) ->
`nxdb store build` -> `nxdb snapshot create` (202 files, 21,680,689 B) -> `nxdb snapshot bench --n 300`: the snapshot
served on loopback, 300 two-word questions, each naming one of the 200 topics (uniform). Modes: **local** (the
folder opened directly: reference contexts), **range** (cold mirror: manifest + router + sliced sketch at open, then
only routed partitions by HTTP range, each checked), **warm** (the mirror reopened on its cache), **context** (the
server composes; one POST per question: per-prompt retrieval, DBA-12), **pull** (whole snapshot downloaded and
checked first). Cloud box, 4 vCPU, loopback (no network latency). Raw:
[data/nxdb57/snapshot-bench-300.json](data/nxdb57/snapshot-bench-300.json).

| Mode | identical to local | bytes moved | first answer | p50 / p95 per question | verify |
|---|---:|---:|---:|---:|---:|
| local | 300 / 300 | 0 | 10.5 ms | 7.2 / 12.1 ms | - |
| range (cold) | 300 / 300 | 21,787,355 (3.47 MB after 1 question, 10.4 MB after 10) | 68 ms | 8.9 / 28.4 ms | 170 ms total |
| warm mirror | 300 / 300 | 60,194 | 18.8 ms | 8.8 / 14.2 ms | - |
| context route | 300 / 300 | 1,578,000 | 12.4 ms | 12.3 / 19.0 ms | - |
| pull | 300 / 300 | 21,787,355 | 1,072 ms | 8.3 / 14.0 ms | 146 ms |

**Findings.**
- Same answers everywhere: every context (source, partition root and text of every chunk) equals local in all modes.
- Range mirror: first answer 15.7x sooner than a full pull (68 vs 1,072 ms) with 16 % of the bytes; with questions
  spread evenly over every topic it has fetched the whole store by question 100, so for a reader that will touch
  everything a pull is as good. It pays for readers who ask about part of a store.
- Context route moves the fewest bytes (1.58 MB for 300 questions, 7 % of the store) at +5 ms per question: best for
  thin clients; the reader trusts the server's composition (the server checked every byte it read).
- A changed byte on the server side is refused by the mirror and by `pull` (tests
  `remote_mirror_gives_local_contexts_and_refuses_a_changed_byte`, `pull_copies_and_checks_every_file...`).

**Decision.** Built (speed: first answer; usage: bytes; accuracy: identical). Open: over a real network and a TLS
tunnel (NXDB-PC-19); `nxdb serve` (NXDB-64b, TLS 1.3) and the snapshot server are separate endpoints today (the
snapshot server is loopback-only plain HTTP behind a tunnel); merging them is a follow-up.
