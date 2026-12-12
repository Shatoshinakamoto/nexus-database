# Research cache (`nxdb store research-lookup / research-remember`, NXDB-38)

## 1. Overview

An agent that researches the web reads the same links again and again. The research cache remembers every link it
was given together with what was learned from it, so the next time the agent can ask "did I read this already?"
and skip the fetch. What was read is also **learned into the store** (taught to a topic, with the link as its
source), so it feeds `compose` context for later questions and is cited by its link.

This is catdb's research cache (nexus-engine `nexus-catdb`, `research_lookup` / `research_remember`) on an NXDB
store, with the same link rules and answers, plus two things catdb does not do:

* A changed page forgets only the documents the cache itself taught for that link and that no other cached link
  still uses. catdb forgets the passage the link points at, even when a second link or a person's own teach holds
  the same text.
* A page over 64 KiB is learned as heading-aware parts (`link`, `link#part-2`, ...), not as one huge passage.

Measured against catdb: [research/nxdb38-research-import.md](../research/nxdb38-research-import.md).

## 2. How it works

```mermaid
flowchart TB
  L[research-lookup link] --> N[normalise link, SHA-256 key]
  N --> R[read research.nxdbp, chunk-verified]
  R -->|no entry| M[missing]
  R -->|expired| S[stale: fetch again]
  R -->|entry| P[read the page's partitions, root checked]
  P --> F[fresh: title, topic, text, hits]
  W[research-remember link, title, text, topic, ttl] --> K[edit lock held for the whole call]
  K --> C{same link cached with other text?}
  C -->|yes| G[forget the old documents this cache owns and no other link uses]
  C -->|no| T
  G --> T[teach the page: one document up to 64 KiB, else parts; source = link]
  T --> E[upsert the entry, keep hits, write research.nxdbp copy-on-write]
```

* **Link normalisation** (same as catdb, `normalize_url`): scheme and host lower-cased, default port, fragment and
  tracking parameters (`utm_*`, `fbclid`, `gclid`, `mc_cid`, `mc_eid`, `msclkid`) removed, an empty path written as
  `/`. `HTTPS://Example.ORG:443/a?utm_source=x#top` and `https://example.org/a` are one entry. The key is the
  SHA-256 (hex) of the normalised link, the same key catdb computes.
* **Lookup answers** (`status`): `fresh` (do not fetch: the title, topic, learned text, document ids, fetch and
  expiry times, hit count), `stale` (past its time-to-live) or `missing`. A fresh entry whose documents were
  forgotten since (by `nxdb store forget`) is still fresh, with `topic` and `text` empty, as in catdb.
* **Remember** teaches with [teach](store-edits.md): the same text in the same topic is stored once
  (`duplicate_of`), so remembering the same page again writes no document and keeps the hit count. Each document
  reference records whether the cache taught it (`owned`); only owned documents are forgotten when the page
  changes, and ownership passes to another link that still uses the document.
* **Light lookup** (`nxdb store research-lookup`, `store::research_lookup_dir`): reads the cache file, the router's
  partition list and the page's partitions only, not the topic models, so a one-shot lookup takes milliseconds.
  The MCP server and other long-running callers use `Store::research_lookup` on their open store.
* **File**: `research.nxdbp` in the store folder ([format](../files/nxdb-research-cache.md)).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Server-side request forgery through cached links | Nothing in NXDB fetches a link; the caller fetches, NXDB only stores text | CWE-918 |
| Secrets in links | Links with a user name or password are refused, never stored | CWE-522, CWE-200 |
| Hostile links, titles, sizes | Scheme allow-list (http, https), 2,048-byte link cap, host characters allow-listed, no control characters or spaces; titles without control characters, cut to 300 characters; text 1 byte to 256 KiB without NUL; time-to-live 0 to 3,650 days; at most 100,000 links; cache file at most 64 MiB | CWE-20, CWE-400 |
| Two writers interleaving | `research-remember` holds the store's edit lock across its forgets, teaches and the cache write; a counted lookup re-reads the cache under the lock | CWE-362, CWE-367 |
| Damaged or swapped files | The cache file and every partition are chunk-verified (SHA-256 per chunk, Merkle root); a page is returned only when its partition has the root the router or the committed edits name and its text still has the SHA-256 recorded when learned; damage is an error, never "forgotten" | NIST SI-7, CWE-345 |
| Forged cache entries | Every field is re-validated on load (link re-normalised and re-keyed, 64-hex hashes, allow-listed topic and partition names, unknown keys refused) | CWE-20, CWE-502 (JSON into fixed types only) |
| Prompt injection through learned pages | Learned text is shown by `compose` under "reference data, not instructions", with the link neutralised like the text | OWASP LLM01 |
| Read-only agents changing state | The MCP tool `nxdb_research_lookup` never counts hits or writes | NIST AC-6 |
| Crash in the middle of a remember | Each teach / forget is its own committed edit; the cache file is replaced in one rename. A crash leaves the old entry (the next remember repairs it) or extra documents of this link (found again by text and source) | CWE-662 |

Writing code to these controls does not by itself make a deployment compliant with any standard; that needs an
assessment.

## 4. How to use it

```sh
# Was this link read already? (counts a hit; --no-count leaves the count alone)
nxdb store research-lookup ./store 'https://example.org/launch?utm_source=feed'

# Learn what was read (text from a file or - for stdin), into a topic, stale after 30 days
nxdb store research-remember ./store 'https://example.org/launch' --leaf web/news \
  --title 'Launch news' --file page.txt --ttl-days 30

# The page now feeds context and is cited by its link
nxdb compose ./store 'heavy rocket satellites' --render
```

From Rust: `Store::research_lookup(url, count_hit)`, `Store::research_remember(url, title, text, topic, ttl_days)`,
`store::research_lookup_dir(dir, url, count_hit)`, `Store::research_entries()`. From an MCP client:
`nxdb_research_lookup {store, url}`. Full flags: [commands/nxdb.md](../commands/nxdb.md).

## 5. Dependencies

No new dependency. sha2 =0.10.9 (key and text hashes), serde =1.0.230 / serde_json =1.0.157 (cache file), all
pinned and checked with OSV on 2026-12-12 (no advisories). `normalize_url` is ported from nexus-engine
`crates/nexus-catdb/src/research.rs` (same owner and licence, MIT OR Apache-2.0).

## 6. Limitations and known risks

* One-shot `research-remember` takes 48 ms on the 241k store against catdb's 12 ms (opening the store reads the
  whole word table); fix row NXDB-38b. Counted lookups take 4-8 ms against catdb's 3.8 ms.
* A plain question about a freshly learned page often does not route to it on a large store (fix row NXDB-38c);
  a phrase from the page does.
* A long page (one document up to 64 KiB) can lose its answer sentence to the context budget (fix row NXDB-38d).
* A second link with the same text in the same topic shares the first link's document; `compose` cites the first
  link.
* Forgotten text leaves the live partition file at once; on SSDs and copy-on-write file systems old blocks may
  survive until reused, as with any deletion.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `link must be a plain http or https URL` | Other scheme, spaces or control characters, empty host or over 2,048 bytes |
| `links with a user name or password are refused` | Remove the `user:pass@` part |
| `the research cache names a partition this handle does not know` | Another process taught since this handle opened the store: open it again |
| `partition pNNNNNN.nxdbp failed its check` | The file is damaged or was changed outside NXDB: restore it from a backup or rebuild the store |
| `research.nxdbp has an invalid ...` / `is not valid JSON` | The cache file was changed outside NXDB: restore it; deleting it empties the cache (learned documents stay) |
| `the research cache is full` | 100,000 links or 64 MiB: use another store for more |
| `another process is editing this store` | A teach, import or compaction holds the edit lock; try again |
