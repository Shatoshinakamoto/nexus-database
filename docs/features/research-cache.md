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
  N --> R[journal keys, else one index block + one entry line of research.nxdbp, verified]
  R -->|no entry| M[missing]
  R -->|expired| S[stale: fetch again]
  R -->|entry| P[read the page's partitions, root checked]
  P --> F[fresh: title, topic, text, hits]
  W[research-remember link, title, text, topic, ttl] --> K[edit lock held for the whole call]
  K --> C{same link cached with other text?}
  C -->|yes| G[forget the old documents this cache owns and no other link uses]
  C -->|no| T
  G --> T[teach the page: one document up to 64 KiB, else parts; source = link]
  T --> E[append one research.journal record: the entry and a stamp change; fold at 256 KiB]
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
* **NXDB-38b fast lookup.** The cache file carries a stamp of the store state (router root, edits generation, roots
  of the partitions it cites). When the two manifests still match, the lookup reads no partition list, reads each
  document's own line by its recorded offset (one verified chunk) and validates only the looked-up entry: 2.7 ms
  against catdb's 4.0 ms ([research](../research/nxdb38b-one-shot-writes.md)). Otherwise it takes the slow path
  above (same answer), and a counted lookup restamps.
* **NXDB-38b hit log.** A counted lookup appends a 40-byte record to `research-hits.bin` and syncs it, instead of
  rewriting the cache file; the next fold (or a 1 MiB log) adds the records to the entries.
* **NXDB-38g keyed cache with a journal.** `research.nxdbp` is a checkpoint with a sorted binary index (44 bytes a
  link) and one JSON entry per line; `research.journal` holds the writes since. A remember appends one hash-chained
  record (the entry, plus the roots of the partitions it changed so the stamp stays current) instead of reading,
  checking and rewriting every link; a lookup reads one index block and one entry line. At 256 KiB of journal a fold
  writes a new checkpoint (hits from the log folded in) and removes the journal and the log. A v1 / v2 file is read
  as before and folded into v3 by the first write. At 2,000 cached pages a remember went from 38.4 to 14.7 ms
  (catdb 26.6 ms) ([research](../research/nxdb38g-flat-remember.md)).
* **NXDB-38b one commit per page.** A remember is an edit-only open (no topic word table) and teaches all of a
  page's parts as one edit (one partition write, one log sync, one commit).
* **Files**: `research.nxdbp`, `research.journal` and `research-hits.bin` in the store folder
  ([formats](../files/nxdb-research-cache.md)).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Server-side request forgery through cached links | Nothing in NXDB fetches a link; the caller fetches, NXDB only stores text | CWE-918 |
| Secrets in links | Links with a user name or password are refused, and since 2026-12-22 also links whose query or fragment carries a token, key, password, code or signature. Nothing is stored, and the message names the parameter, never its value | CWE-522, CWE-598, CWE-200 |
| Hostile links, titles, sizes | Scheme allow-list (http, https), 2,048-byte link cap, host characters allow-listed, no control characters or spaces; titles without control characters, cut to 300 characters; text 1 byte to 256 KiB without NUL; time-to-live 0 to 3,650 days; at most 100,000 links; entries at most 64 MiB, one entry at most 1 MiB, journal at most 64 MiB; every count and offset in the binary index, stamp and journal records checked against the bytes present before use | CWE-20, CWE-125, CWE-400 |
| Two writers interleaving | `research-remember` holds the store's edit lock across its forgets, teaches and the journal append; a counted lookup and a fold re-read the cache under the lock; an unlocked reader reads the journal before the checkpoint, so a concurrent fold is seen as an already-folded journal | CWE-362, CWE-367 |
| Damaged or forged index / journal (NXDB-38g) | Journal records are hash-chained from the checkpoint's Merkle root; heads and second parts are hashed before use; an index block must be sorted; an entry is returned only when its own key is the key looked up, so a wrong offset can never return another link's page; a journal of another checkpoint with unfolded records refuses the cache | NIST SI-7, CWE-345 |
| Damaged or swapped files | The cache file and every partition are chunk-verified (SHA-256 per chunk, Merkle root); a page is returned only when its partition has the root the router or the committed edits name and its text still has the SHA-256 recorded when learned; damage is an error, never "forgotten" | NIST SI-7, CWE-345 |
| Forged cache entries | Every field is re-validated on load (link re-normalised and re-keyed, 64-hex hashes, allow-listed topic and partition names, unknown keys refused) | CWE-20, CWE-502 (JSON into fixed types only) |
| Prompt injection through learned pages | Learned text is shown by `compose` under "reference data, not instructions", with the link neutralised like the text | OWASP LLM01 |
| Read-only agents changing state | The MCP tool `nxdb_research_lookup` never counts hits or writes | NIST AC-6 |
| Crash in the middle of a remember | Each teach / forget is its own committed edit; the cache entry is committed by one synced journal append (a torn append is never read and is cut by the next one); a fold publishes the new checkpoint in one rename before it removes the journal. A crash leaves the old entry (the next remember repairs it) or extra documents of this link (found again by text and source) | CWE-662 |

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

* One-shot `research-remember` takes 10.4-10.7 ms on the 241k store against catdb's 11.9-12.8 ms (NXDB-38g; 48 ms
  in NXDB-38, 14.8 ms in NXDB-38b, 11.0-11.3 ms in NXDB-38e). It still grows slowly with what the store learned:
  9.8 ms after 50 distinct pages, 12.1 ms after 400, 14.7 ms after 2,000 (catdb 16.1, 25.1, 26.6 ms). The rest of
  the growth is the edits head (taught ids, text keys and partition records are JSON: +1.3 ms at 1,660 pages) and
  the teach itself (+1.9 ms): fix row NXDB-38h ([research](../research/nxdb38g-flat-remember.md)).
* A fold rewrites the whole checkpoint (about 0.45 KB per cached link) once per 256 KiB of journal (about 300
  remembers): rare, but that one remember takes a few ms longer at 2,000 links and more at 100,000.
* A second link with the same text in the same topic shares the first link's document; `compose` cites the first
  link.
* Forgotten text leaves the live partition file at once; on SSDs and copy-on-write file systems old blocks may
  survive until reused, as with any deletion.

* The check for secrets in links goes by the parameter's name, in any spelling (`access_token`, `accessToken`,
  `X-Amz-Signature`, also percent-encoded). `password`, `secret`, `token`, `api_key`, `sig` and the like count with
  any value but a plain switch (`?reset_password=true`) or, for `token`, a currency symbol or its public address
  (`?token=USDC`). `signature`, `session_id` and `access_key` count when the value is long and mixed; unclear names
  such as `code`, `session` or `key` when it looks like a secret. Page tokens (`page_token`, `next_token`) are places
  in a list and are kept.
* A secret under an ordinary name, inside the path of the link, or inside another link that is itself a value, is not
  recognised: do not cache private links.
* A link with a secret that an older version stored stays as it is: NXDB does not rewrite your store on its own. It
  is still found and shown by `research-lookup`. To remove it, make the secret invalid where it was issued (that is
  the part that matters), forget the page's documents (`nxdb store forget`, ids in the `docs` of the lookup), and
  delete the three cache files while no program uses the store. The other cached links are then forgotten too; their
  documents stay.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `link must be a plain http or https URL` | Other scheme, spaces or control characters, empty host or over 2,048 bytes |
| `links with a user name or password are refused` | Remove the `user:pass@` part |
| `link carries a secret (...)` | The link holds a token, key, password or signature: use the page's public address, or remove that parameter |
| `the research cache names a partition this handle does not know` | Another process taught since this handle opened the store: open it again |
| `partition pNNNNNN.nxdbp failed its check` | The file is damaged or was changed outside NXDB: restore it from a backup or rebuild the store |
| `research.nxdbp has an invalid ...` / `is not valid JSON` | The cache file was changed outside NXDB: restore it; deleting the three cache files empties the cache (learned documents stay) |
| `the research cache is damaged (...)` / `research.journal is damaged` | A record, the index or a stamp was changed outside NXDB: restore the store folder from one copy |
| `research.journal does not extend the research cache checkpoint` | The journal and the checkpoint come from different copies: restore both from one copy |
| `the research cache is full` | 100,000 links or 64 MiB: use another store for more |
| `another process is editing this store` | A teach, import or compaction holds the edit lock; try again |
