# NXDB network server (`nxdb serve`, NXDB-64 / 64b, NXDB-66 client, NXDB-58.40 pack commons)

## 1. Overview

`nxdb serve` serves one NXDB store to many clients over NXDB's own JSON API, over **HTTPS with TLS 1.3** (owner
decision O-1). Clients query the store, ask the OpenAI-compatible chat route for context, and fetch whole partitions
byte range by byte range for replicas, verifying every chunk. `NxdbClient` (Rust) is the matching client.

## 2. How it works

```mermaid
flowchart LR
  C[NxdbClient / curl / OpenAI-style tools] -->|TLS 1.3, HTTP/1.1, one request per connection| L[listener]
  L --> CAP{connections < max-conns?}
  CAP -- no --> R503[503 or drop]
  CAP -- yes --> P[request parser: 16 KiB header, 256 KiB body]
  R503 --> AU
  P -- refused --> R4xx[400 / 413 + audit]
  P --> A{bearer token?}
  A -- no --> R401[401 + audit]
  A -- yes --> RL{rate limit}
  RL --> RT[routes]
  RT --> S[(shared opened store)]
  RT --> F[partition files]
  RT --> AU[audit.jsonl]
```

Routes: `GET /health` (no token), `GET /v1/snapshot/query?q=..&limit=1..20` (raw hits), `POST /v1/snapshot/query`
(focal context: JSON `{"query", "budget"?, "partitions"?, "chunks"?}` -> the composed, neutralised context block
`render` with one `sources` entry per `[n]` marker and its partition root; the same context `nxdb compose --chat` gives;
unknown fields and out-of-range numbers are 400; `NxdbClient::focal_context`), `POST /v1/chat/completions`
(context service: the reply is the store's top passages; no model runs here), `GET /v1/partitions/<name>/meta`,
`GET /v1/partitions/<name>/range?offset=O&len=L` (L at most 4 MiB). `<name>` is a `.nxdbp` file that lies directly in the
served folder, without the ending; one that is not there answers 404.

The document partitions of a store lie in its `parts/` folder and are **not** served by these two routes, on purpose: a
reader token gives answers to questions, not the whole text of the store. The files a store keeps beside them for its owner
(`edits.nxdbp`, `ids.nxdbp`, `lessons.nxdbp`, `research.nxdbp`, `imports.nxdbp`) answer 404 as if they were not there. To copy a store to another machine, use
`nxdb snapshot` ([snapshot-sharing.md](snapshot-sharing.md)), which has its own server and its own token.

The store is opened once and shared by all connections. Before each answer the server looks at the size and time of
`router.nxdbp`, `edits.nxdbp` and `edits.journal` and opens the store again when one of them changed. So `nxdb store
teach`, `forget` and `compact` on the same folder count from the next request on, without a restart.

An empty list of hits means "searched and not found". When that would be a guess, the answer says so. (An empty question
finds nothing and is not searched. A chat request whose last message has no text, such as a list of parts, gets 400.)

| Situation | `GET /v1/snapshot/query` | `POST /v1/snapshot/query` | `POST /v1/chat/completions` |
|---|---|---|---|
| No store in the folder, it does not open, or its word table fails its check | 503 `store unavailable` | 503 | 503 `store unavailable` |
| A partition that should be searched cannot be read | 200, the partition is named in `partitions_unreadable` (topic and shard, for example `B/Z/z/s0`) | 200, counted in `partitions_unreadable` | 200 when other files hold hits, else 503 `part of the store is unreadable` |

`nxdb serve` checks the folder before it starts: a folder that does not exist (a mistyped path, a drive that is not
connected) is always refused and never made. A folder without a store, with one that does not open, or with a router file
that fails its check is refused (exit 1). Partition files are not read then: one that cannot be read is named in the
answers (see the table). A folder without a store only gives a warning when the server has another use (`--packs`, `--embodied`, `--tenants`,
`--receipt-log-key`, `--revocations-key`) or when loose partition files are in the folder. The folder of a tenant only
gives a warning in every case, so that one tenant's damaged store does not stop the others.

### Pack commons (NXDB-58.40)

With `--packs`, the server also keeps a commons of signed embodied body packs (nexus-embodb pack v1 / v2, the files
`nxdb body pack export` writes, [body-pack.md](body-pack.md)) under `<store>/packs/<sha256>.pack`:

| Route | Token | Result |
|---|---|---|
| `POST /v1/packs` | admin | body = one pack file (at most 4 MiB). Refused with `irreversible_step` when a skill or an edge of its screen map sends, pays, deletes or the like. Kept only if its signatures (v2: Ed25519 AND ML-DSA-65), head (every app id 1 to 64 of `A-Z a-z 0-9 . _ : -`), Merkle root and every segment present verify, and its recipes, sounds and vocal items pass the content rules every reader applies (no values in a recipe; a voice-derived item carries its speaker's signed consent to sharing, not expired); `NEXUS_REQUIRE_PQ=1` refuses v1. `{pack: summary, duplicate}`; codes `bad_pack`, `pq_required`, `irreversible_step`, `recipe_has_values_or_bad_step`, `needs_consent`, `consent_not_share`, `consent_expired`, `bad_consent` (400), `too_large` (413), `commons_full` (503, 10,000 packs) |
| `GET /v1/packs?after=<sha256>&limit=1..200` | any | `{packs: [{sha256, bytes, publisher, envelope, format, created_at, apps, segments}], next}` sorted by id |
| `GET /v1/packs/<sha256>` | any | the exact pack bytes, re-hashed on every read (`pack_damaged` 500 if the file changed on disk) |

The server does not decide whom to trust: any well-formed signed pack can be published by an admin. Each reader
decides: `NxdbClient::fetch_pack(id, trusted_keys, policy)` re-hashes the bytes against the id and runs the full
`body_pack::verify` with the reader's own publisher list, so a compromised server can only withhold packs, never
change one or pass off an untrusted publisher. Import the fetched pack with `nxdb body pack import`.

**Replay votes and app-update warnings (EMB-41 / EMB-42).** Nodes report how a pack's skills replayed on an app
version. A vote is signed by the node's Ed25519 key over `nxdb-replay-vote-v1\n<pack>\n<app_version>\n<ok>\n<fail>\n<signed_at>`
(`serve_votes::sign`, `NxdbClient::vote`). Modelled on the P2P-AI gateway commons, with four differences: votes are
signed by the voter (there the voter is a server token); the limit of 32 app versions holds per voter (there per pack),
because an app version is free text and one voter could otherwise fill the list for everybody; versions are compared by
number (the gateway compares them as text); and only versions with ok votes count as working (the gateway also counts
the version a pack was published for):

| Route | Token | Result |
|---|---|---|
| `POST /v1/packs/<sha256>/votes` | any | body `{pack, app_version, ok, fail, signed_at, voter, signature}` (4 KiB, unknown keys refused; counts 0..1000, not both 0; `signed_at` 30 days back to 5 minutes ahead). One vote per (voter key, pack, version): a newer `signed_at` replaces, an equal or older one is `stale_vote` (409). A key holds votes on at most 32 versions of a pack: a newer vote on one more version takes the place of the same key's oldest vote (`stale_vote` when it is not newer than that one). The pack's publisher key gets `own_pack` (403). 120 votes per token per hour (429). Returns the tally |
| `GET /v1/packs/<sha256>/votes` | any | `{pack, ok_votes, fail_votes, reporters, score, versions: [[version, ok, fail]], more_versions}`. `reporters` = distinct voter keys. `score` = Wilson lower bound (z 1.96) over the KEYS: each is one voice, worth the share of its versions on which the pack worked. `versions` lists the 32 versions with the most weight (a key's voice is split evenly over its versions); `more_versions` counts the rest |
| `GET /v1/pack-warnings?app=` | any | `{warnings: [{pack, apps, app_version, reporters, fail_share, worked_on}], min_reporters}`: the newest version where at least k distinct voters reported and half or more failed, while the pack had ok votes on another version |
| `GET /v1/pack-votes-export?after=&limit=` | any | `{votes: [{pack, app_version, ok, fail, signed_at, voter, signature}], next, max}`: the stored votes as their voters signed them, for a replica to mirror (NXDB-105). Ordered by `pack|voter|version`; `after` is the cursor of the previous page (at most 256 characters, hex and version characters only), `limit` is clamped to 500, and `next` is null on the last page. An entry kept before 2026-12-26 has no signature and is never handed out. |

**Which asked skill a pack answered (NXDB-104).** A report that names one app, app version and intent of a pack goes
to `/v1/packs/<sha256>/replays` (`serve_intents::sign`, `NxdbClient::replay_intent`); the asked gap rows with the
packs that answer them are at `GET /v1/embodied/gaps/board?app=&intent=&status=open|closed`
(`NxdbClient::gap_board`, needs `--embodied` as well as `--packs`). A pack's overall vote above says nothing about
one of its skills, so the board goes by reports that name the intent. Full rules, bodies and refusals:
[body-gaps.md](body-gaps.md) section 2.

k comes from `--warn-k` (default 5, at least 3). Voter keys are never listed (counts only). "Newest" compares the numbers in
a version as numbers (10.0 is newer than 9.0), and a version that goes on with `-` and a letter is older than the plain
one (2.0-beta before 2.0). Versions are free text, so no rule is always right.

**Replicas (NXDB-65).** `nxdb replica pull-packs <store> --from HOST:PORT --tls-ca cert.pem` (token in
`NXDB_PULL_TOKEN`) copies a primary's commons into another store, verifying every pack as if it were published there
(`serve_packs::pull`); a replica can be stricter (`NEXUS_REQUIRE_PQ=1` skips Ed25519-only packs, counted as
`refused`). A pack that an older primary stored and that fails a rule added since (the content rules of 2026-12-22,
for example) is counted as `refused` too. When `refused` is over 0 the command ends with exit 1 after its report, also in a
replica that is stricter on purpose: a script that keeps such a replica reads the number.

Since NXDB-105 the same pull also mirrors the votes. The primary hands each vote over exactly as its voter signed it
(`GET /v1/pack-votes-export`), and the replica puts every one through `serve_votes::record`, the same path a vote
from a node takes: the signature, the counts, the 30-day window, the "a publisher cannot vote on its own pack" rule
and every cap are checked on the replica, so a primary cannot invent a vote or a count. The report gains
`votes_kept` and `votes_skipped`; a second pull skips what is already stored, because an equal or older vote is
refused (CWE-294). A vote on a pack the replica does not hold is skipped too, so pulling votes never brings in a
pack. Votes kept before 2026-12-26 have no signature on the primary and stay where they are: the primary cannot
prove they were signed, so it does not pass them on, and a replica catches up as nodes vote again.

### Receipt-log witness and revocation mirror (EMB-46 / EMB-47)

The P2P-AI-Private master keeps an RFC 6962 receipt transparency log and signs its tree heads; it also signs the
revocation list of remote-hands scopes and requester keys. With the master's public keys pinned, `nxdb serve`
witnesses the log and mirrors the list (formats byte-compatible with `receipt_log.ts` / `embodied_revocations.ts`,
shared vectors in `crates/nxdb/tests/data/`):

| Route | Token | Result |
|---|---|---|
| `POST /v1/receipt-heads` | admin | `{head: {sth, sig, log_key}, consistency: [hex64]}`. Kept only if the master signed it with `--receipt-log-key` and, when a head is held, the RFC 9162 consistency proof shows the held tree is a prefix of the new one. Codes: `bad_head`, `wrong_key` (400), `rollback` (smaller tree), `inconsistent` (bad proof, or same size with another root = split view) (409). Every kept head is appended to `witness/receipt-heads.jsonl` |
| `GET /v1/receipt-heads` | any | `{head, log_key}` (head null when none is held). `NxdbClient::receipt_head(key)` re-checks the signature with the caller's own pinned key |
| `POST /v1/revocations` | admin | the master's `{list, sig}` document (at most 8 MiB, 100,000 entries), kept only if signed by `--revocations-key`, dated at most 2 minutes ahead of this server's clock (`list_from_future` 400) and strictly newer (`issued_at`) than the held one (`stale_list` 409) |
| `GET /v1/revocations` | any | the held document byte for byte; `NxdbClient::revocations(key)` verifies it and returns `issued_at` so the node applies its own max age |

A cron job on the operator's side posts the master's current head (`GET /v1/receipts/sth` and
`/v1/receipts/consistency?first=<held size>&second=<new size>` on the master) and its list
(`GET /v1/embodied/revocations`). The witness never contacts the master itself (no outbound requests, no SSRF).

### Embodied network records (NXDB-58.W2, W3, W13)

`--embodied` adds `/v1/bodies` and `/v1/reputation`; `--packs` adds `/v1/pack-consensus`. Routes, events and controls:
[embodied-network.md](embodied-network.md).

### Tenants (audit 2026-12-19)

`nxdb serve <store> --tenants tenants.json` serves several isolated tenants from one process
([file format](../files/nxdb-serve-tenants.md)). A request authenticated by a tenant token:

1. Is admitted against the tenant's quotas: requests in flight, then requests per minute. Either refusal returns 429.
2. Is routed only to the per-folder routes, `GET`/`POST /v1/snapshot/query`, `POST /v1/chat/completions` and
   `GET /v1/partitions/...`, inside the tenant's own folder. The folder comes from the token, never from the request.
3. Gets `403 forbidden` on the server-wide routes (`/v1/packs*`, `/v1/pack-warnings`, `/v1/pack-consensus`, `/v1/bodies`, `/v1/reputation*`, `/v1/receipt-heads`,
   `/v1/revocations`), even with an admin tenant token. Other paths get 404.
4. Is charged its response bytes. A response that would pass the hourly byte quota becomes `429 tenant byte quota
   exceeded`.
5. Is logged twice: to the server's `audit.jsonl` and to `<tenant root>/audit.jsonl`, with `"tenant":"<name>"`.

Each tenant has its own opened-store cache and lock, so one tenant's slow store open never blocks another's. The
server's own tokens work exactly as before, on the server root.

```mermaid
flowchart LR
  R[request + bearer token] --> A{authenticate: server tokens + tenant digests, full scan}
  A -- server token --> S[server root: every enabled route]
  A -- tenant i --> Q{quotas of i: in flight, per minute}
  Q -- refused --> E[429]
  Q --> F[per-folder routes in tenant i's root] --> B{bytes per hour}
  B -- over --> E
  B --> OK[response + tenant audit line]
  A -- none --> U[401]
```

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Token or data read on the network | TLS 1.3 only (rustls, ring provider; TLS 1.2 not compiled in); plain HTTP refused unless bound to 127.0.0.1 / ::1 | NIST SC-8, SC-13, SP 800-52r2, CWE-319 |
| Token sent to another machine in clear text | `NxdbClient::new` (no TLS) works with loopback addresses only and refuses any other before it connects; use `with_tls` | CWE-319, NIST SC-8 |
| Token that can be guessed | the admin and reader tokens under 16 characters are refused on an address other machines can reach and warned about on loopback. Of a tenant's token the server knows only the digest, so `serve-tenants digest` warns when it is made | CWE-521, NIST IA-5 |
| Wrong server | client verifies the certificate chain and name against the roots it was given; no insecure mode | CWE-295 |
| Unauthenticated access | deny by default; only `/health` without a token | NIST AC-3, AC-6 |
| Token guessing by timing | fixed-length digest comparison, every token checked | CWE-208, IA-5 |
| Floods, slow clients | per-token requests per minute, at most `--max-conns` connections, 5 s read / write timeouts (handshake included), header 16 KiB, body 256 KiB, range 4 MiB, response cap on the client | CWE-400, CWE-770 |
| Path traversal | partition names `[A-Za-z0-9._-]`, no dot-only names | CWE-22 |
| Request smuggling | `Transfer-Encoding` refused; `Content-Length` only | CWE-444 |
| Log forgery | audit lines are JSON (control characters escaped) | CWE-117, AU-3 |
| Attacks that leave no trace | a request refused while it is read, or a TLS handshake that was begun and broke off, is logged with `"role":"none"`, its status, and `-` for a method or path that was not read; connections refused as busy are counted | CWE-778, AU-2 |
| A client that makes the log unreadable | method and path cut to 16 and 512 characters (`...[N bytes]` gives the full length); no line over 16 KiB is written; busy refusals take one line per 10 seconds at most, with `count`. Other requests take a line each: see section 6 | CWE-400, CWE-779, AU-4 |
| A log that cannot be written stops the server | a line for stderr that cannot be written is dropped, and the server goes on; `audit.jsonl` follows the stricter rule below | CWE-248 |
| Audit log edited, lines deleted or reordered | every line carries `prev` = SHA-256 of the line before (`audit_chain.rs`); `nxdb serve-audit verify` names the first broken line, and `--head` shows a cut end against a head that was kept elsewhere | AU-9, AU-10 |
| Audit log cannot be written | the line is written before the answer; on failure the client gets 503 `audit_unavailable`; logs that cannot be opened stop the server at start | AU-5 |
| Information leaks | fixed error strings; OS errors and paths stay on the server | CWE-209 |
| "Nothing found" although the store could not be read | 503, or the unreadable partitions are named (table in section 2); a folder without a usable store is refused at the start | CWE-636, SI-7 |
| A forgotten text is still answered by a running server | the state of the files is checked before each answer; a store that cannot be opened again gives 503, never an answer from the old state | CWE-212, SI-12 |
| Requests that make the server read a damaged store again and again | a failed open is remembered for 5 seconds, or until a file changes | CWE-400 |
| Tampered partitions | `fetch_verified_partition` checks every chunk, the Merkle root and the file SHA-256 before the rename | SI-7 |
| Forged or changed packs (commons) | publish verifies signatures, head, Merkle root, segments; file name = SHA-256, re-checked on every read; readers re-verify with their own trust list | SI-7, CWE-345, CWE-347 |
| A pack that every reader refuses, kept and counted by the server (a recipe with a phone number, a voice item without consent) | publish runs the readers' own content rules (`body_pack::check_v2`) before a pack is stored, so the commons, its consensus and its votes hold only packs a reader can import (NXDB-92) | CWE-359, CWE-20, NIST SI-10 |
| A skill, step or whole record written as a bare JSON list, which the Go gateway refuses and whose steps the check for actions that cannot be undone did not see | packs, votes, tree heads, revocation lists and the embodied records are read from named fields only, at every depth (NXDB-100) | CWE-436, CWE-20 |
| Free text in a pack's signed head (a 70,000-character "app id" was stored with a summary the server could not read back) | every app id in the head is an allow-listed id at publish, at verify and at export (NXDB-92) | CWE-20, CWE-400 |
| Inflated or replayed votes | Ed25519-signed votes, one per key / pack / version, newer replaces and older is refused, time window, publisher cannot vote on its own pack, 120 votes per token per hour, caps 4,096 per pack / 200,000 in all | CWE-294, CWE-347, CWE-770 |
| One key that votes on many made-up app versions to lift a score, or to push others' versions out | the score counts keys, not votes: a key with 32 versions weighs as much as a key with one. The limit of 32 versions holds per key and only ever drops that key's own oldest vote (NXDB-102) | CWE-294, CWE-770 |
| Voter privacy | counts only, voter keys never listed, no warning below k voters (k >= 3) | CWE-359 |
| Master rewrites the receipt log or shows a split view | heads kept only with a valid RFC 9162 consistency proof from the held head; same size with another root and smaller trees refused; history append-only | AU-9, AU-10, SI-7 |
| Forged or rolled-back revocation lists | Ed25519 by the pinned master key over the exact list text; strictly newer `issued_at` only; clients re-verify | CWE-294, CWE-347 |
| A signed list with a date far ahead (a wrong clock at the master) that would make every later list "older" | more than 2 minutes ahead of the server's clock is refused before anything is kept, also by `replica pull-packs`. The P2P-AI reader has the same limit (NXDB-92) | CWE-672, NIST AU-8 |
| A new vote or revocation list that the running server does not see | the caches of the scores and of the revoked keys are renewed after every write by this server, also when the new file has the length and time of the old one (NXDB-92) | CWE-367 |
| Big uploads before auth | the 4 MiB body cap applies only to `POST /v1/packs` with an admin token, checked before the body is read; everyone else 256 KiB | CWE-400 |
| Pack ids as paths | exactly 64 lowercase hex; files read only if regular (links refused); new files 0600 / owner ACL, written to a temp name then renamed | CWE-22, CWE-59, CWE-732 |
| Token in process list | `NXDB_SERVE_TOKEN` preferred; `--token` only for local tests | CWE-214 |
| One tenant reads another's data | the folder comes from the token; tenant roots canonicalized and may not overlap each other or the server root; token digests unique across tenants and server; server-wide routes 403 for tenants | CWE-639, NIST AC-3, AC-4, AC-6 |
| One tenant starves the others | per-tenant requests per minute, bytes per hour (checked before sending), requests in flight; separate store locks | CWE-400, CWE-770, NIST SC-5 |
| Tenants file leaks or is changed | it holds SHA-256 digests, not tokens; refused when group- or world-writable (Unix); strict parse, unknown keys refused, capped read | CWE-256, CWE-522, CWE-732, CWE-20 |

Writing secure code does not by itself make a deployment compliant with any standard; that needs an assessment.

## 4. How to use it

```sh
# Certificate for a LAN or tunnel name (or use your CA's); keep the key readable by the server's user only.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 -subj "/CN=nxdb.example" \
  -addext "subjectAltName=DNS:nxdb.example" -keyout key.pem -out cert.pem && chmod 600 key.pem
export NXDB_SERVE_TOKEN="$(openssl rand -hex 32)"
nxdb serve ./store --addr 0.0.0.0:8787 --tls-cert cert.pem --tls-key key.pem --max-conns 64
curl --cacert cert.pem -H "Authorization: Bearer $NXDB_SERVE_TOKEN" \
  "https://nxdb.example:8787/v1/snapshot/query?q=Tomichi%20Creek&limit=3"
# Composed focal context for a chat prompt (POST form)
curl --cacert cert.pem -H "Authorization: Bearer $NXDB_SERVE_TOKEN" -H "Content-Type: application/json" \
  -d '{"query":"Where does Tomichi Creek flow?","budget":512}' https://nxdb.example:8787/v1/snapshot/query
```

Browser pages cannot call `nxdb serve` directly: it sends no CORS headers and needs a bearer token. Call it from a
server-side proxy on the same origin.

Behind a Cloudflare Tunnel connector on the same machine, plain HTTP on loopback is allowed
(`nxdb serve ./store --addr 127.0.0.1:8787`); the tunnel provides TLS to the outside. A short token only gives a warning
there, so make a long one before you open the tunnel.

What the audit log holds (`<store>/audit.jsonl`, one JSON object per line):

| Event | `role` | `method`, `path` | `status` | More |
|---|---|---|---|---|
| Answered request | `reader` or `admin` | as sent, without the part after `?` | the answer's | `tenant` for a tenant's token |
| Missing or wrong token | `none` | as sent | 401 | |
| Refused while being read | `none` | as sent, or `-` when the first line could not be read (also a TLS handshake that failed or broke off) | 400 or 413 | |
| Server full | `none` | `-` | 503 | `count`: connections this line stands for |

`GET /health`, a connection that sends nothing, and one that ends after a complete TLS handshake without a request are not
logged.

Rust: `NxdbClient::with_tls(addr, "nxdb.example", token, serve::tls_client_config(Path::new("cert.pem"))?)?`, then
`query`, `chat_completion`, `fetch_verified_partition`. Flags: [commands/nxdb.md](../commands/nxdb.md) (`serve` rows).

## 5. Dependencies

| Crate | Version | Purpose | CVE check |
|---|---|---|---|
| rustls (ring provider, `std`, no `tls12`) | =0.23.46 | TLS 1.3 server and client | OSV clean 2026-12-19 (with rustls-pki-types 1.16.0, rustls-webpki 0.103.17, subtle 2.6.1, zeroize 1.9.2) |
| ring | =0.17.14 | crypto provider (already a dependency) | OSV clean 2026-12-12 |
| rcgen (dev only) | =0.14.12 | throwaway certificates in tests and the benchmark | OSV clean 2026-12-19 |

## 6. Limitations and known risks

* The audit chain alone shows edits, deletions and reordering inside the log, but not lines cut off the end, a changed last
  line or a whole rewritten file. Record the `head` printed by `nxdb serve-audit verify` somewhere the server cannot write
  (another host, a signed note) and check later with `nxdb serve-audit verify FILE --head HEX`: exit 1 when the log no longer
  holds that line. What was written after the head was noted is vouched for by nothing. Lines written before chaining are reported as `legacy`. A 503
  `audit_unavailable` can follow a write that already happened (teach, forget); the stderr line tells the operator.

* The log does not hold client addresses, and wrong tokens are not slowed down beyond the connection cap.
* Every request takes a line of up to about 3.3 KB, also one without a token. A client that can connect can therefore make
  the log grow without a limit, and `serve-audit verify` reads at most 1 GiB. Watch the size, limit requests per client in
  the proxy or tunnel in front, and move the log away in time: stop the server, verify the log, note its `head`, rename
  the file, start again.
* Connections refused as busy are counted for up to 10 seconds before their line is written. A server that is stopped with
  Ctrl-C or killed loses that last count.
* One request per connection: each HTTPS request pays a handshake (about 0.4 ms on loopback,
  [research](../research/nxdb64b-https-cost.md)). Keep-alive is the next measured lever, not built.
* HTTP/1.1 only (the plan named HTTP/2; nothing measured needs it yet). No streamed tokens: no model runs in the server.
* Two server tokens from the CLI at most (admin from `NXDB_SERVE_TOKEN`, reader from `NXDB_SERVE_READER_TOKEN`);
  tenants add up to 64 tokens each through `--tenants`. Tenants file changes need a restart.
* Tenants cannot write through `nxdb serve` (it has no write routes for stores); per-tenant disk quotas therefore do
  not apply. Tenants get no pack commons of their own.
* Quotas live in memory: a restart resets the windows.
* Witness: the server does not fetch heads or lists itself; an operator job must post them (a stale mirror makes
  nodes with a max-age rule fail closed, which is safe but stops remote hands). One master key per kind.
* Pack commons: votes prove which key voted, not that the count is true. One key is one voice, but a token holder can
  make many keys (Sybil), so scores are advice and k only hides small groups. There is no delete route (remove
  `packs/<sha256>.pack` and `.json` by hand). A replica pulls packs only when you run `nxdb replica pull-packs`; nothing
  does it on a schedule.
* Packs are checked when they arrive, not again later. A voice item whose consent ends after the upload is still served,
  and so is a pack that an older build stored without today's content rules. Readers refuse both when they import, so
  nothing gets past them. To clean such a commons, pull it into a new store with `nxdb replica pull-packs`: only packs
  that pass today's rules arrive.
* A votes file or revocation list that **another process** writes into the store of a running server is noticed by its
  length and time. Two files of one length within one tick of the file system's clock would look the same until the next
  change or a restart. What is posted to the server itself always counts at once.
* No client certificates (mTLS) yet; no `nxdb connect` yet. A small Python client is an example, not a package:
  [http_client.py](../../site/examples/files/http_client.py).
* The certificate is loaded at start; restart the server to rotate it.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `refusing plain HTTP on 0.0.0.0:...` | give `--tls-cert` and `--tls-key`, or bind to 127.0.0.1 |
| `cannot read private key from ...` | the key must be PEM (PKCS#8, PKCS#1 or SEC1) |
| client: `invalid peer certificate` | the client does not trust the certificate, or the name differs from its subjectAltName |
| curl `(35) ... protocol version` | the client asked for TLS 1.2 or older; only TLS 1.3 is offered |
| `429` | the token's requests-per-minute limit |
| `429 tenant rate limit exceeded` / `tenant busy` / `tenant byte quota exceeded` | the tenant's `max_rpm`, `max_inflight` or `max_bytes_per_hour` (see the tenants file) |
| `403 forbidden` with a tenant token | server-wide routes are not served to tenants (by design) |
| serve exits with `root overlaps ...` | each tenant needs its own folder, outside the server's store and other tenants' |
| `503 server busy` | more than `--max-conns` connections at once |
| `503 store unavailable` | the word table is damaged or the store does not open. On the server's machine `nxdb verify <store>/router.nxdbp` shows the first, `nxdb store stats <store>` the second. The server tries again by itself |
| `503 part of the store is unreadable`, or names in `partitions_unreadable` | the names are topics and shards, not files: run `nxdb verify` on every file in `<store>/parts/` and restore the damaged one from a copy. Archived files are listed under `seals` in `nxdb store tiers <store> status` |
| `400 the last message has no text content` | send the question as one string in `content`; a list of parts is not read |
| serve exits with `... is not a store (no router.nxdbp), or its build has not finished` | wrong folder, no store yet (`nxdb store build`), or a build that is still running |
| serve exits with `... is damaged: its router.nxdbp is missing or empty` | restore the store folder from a copy, or build it again |
| `403 forbidden` on `POST /v1/packs` | the token is a reader token; publishing needs the admin token |
| `404` on `/v1/packs` | the server runs without `--packs` |
| client `untrusted_publisher` | the pack's publisher key is not in the reader's trusted list (by design) |
| `400 recipe_has_values_or_bad_step`, `needs_consent`, `consent_not_share`, `consent_expired`, `bad_consent` on `POST /v1/packs` | the pack's recipes or voice items break a content rule ([body-pack.md](body-pack.md)); the publisher must fix the pack. Readers refuse the same pack with the same word |

## 8. Test evidence

`cargo test --lib serve::` (5 tests: end to end with auth, rate limit, chat and verified fetch; TLS 1.3 end to end with
wrong name, untrusted certificate and plain client refused; plain HTTP off loopback refused, bad PEM files refused; 11
hostile requests; strict URL decoding; pack commons end to end: off by default, reader cannot publish, duplicate,
junk refused, list, reader trust and pq policy, 256 KiB cap before auth, traversal-shaped id) and
`serve_packs::` (publish / list pages / exact bytes, pq policy, tampered segment, unknown field, oversize, id
allow-list, disk tampering caught on read, 0600 files) and `serve_votes::` (replace / stale / forged / window /
unknown field / wrong pack / damaged votes file fails closed; warning at k and not below; Wilson bounds; one key with 32
versions weighs as much as one with a single version, and cannot push out another key's votes); the end to
end test also sends votes from three node keys and sees the warning appear only at the third. Witness:
`serve_witness::` (the Private vector's 7 roots and 6 consistency proofs, tampered proofs fail, signed head checks;
grow / same / rollback / split view / wrong key / damaged held head; revocation vector, stale and tampered lists,
bad scope ids) and `serve::tests::witness_routes_end_to_end`; replica pull inside the pack commons test (2 added, then
2 already; a pq-only replica adds 1 and refuses 1). Benchmark: [research/nxdb64b-https-cost.md](../research/nxdb64b-https-cost.md).
This repository keeps evidence in `docs/research` and `docs/research/data`, not HistoryTest.

Tenants (2026-12-20): `cargo test --lib serve` includes `serve::tests::tenants_are_isolated_and_quotas_hold_per_tenant`
and 4 `serve_tenants::tests`; `cargo test --test serve_tenants_cli`.
