# Snapshot sharing: read-only stores, remote range mirrors, pulls (NXDB-57)

## Overview
Share a store without letting anyone change it. A **snapshot** is a frozen copy of one store generation plus
`snapshot.nxdbp`, a manifest listing every file with size, SHA-256 and (partitions) Merkle root, optionally signed
with the store's Ed25519 key. Readers can open it remotely and fetch only the partitions their questions route to
(byte ranges, each checked), pull the whole thing (and serve it on: peer / mesh sharing), or ask the server for a
composed context per prompt. Never per-token remote weights (owner decision O-2). Code: `snapshot.rs`,
`snapshot_server.rs`, `snapshot_bench.rs`; `store.rs` opens a partition through the mirror's fetcher on first use.

## How it works
```mermaid
sequenceDiagram
  participant R as Reader (nxdb snapshot query)
  participant S as nxdb snapshot serve (loopback, tunnel in front)
  R->>S: GET manifest (+ signature)
  Note over R: check signature (trusted key) or pinned root
  R->>S: range reads: router, sliced sketch
  R->>R: route the question
  R->>S: range reads: only routed partitions
  Note over R: SHA-256 of every file + Merkle root, publish to cache, then the store checks chunks on read
```
Routes of the snapshot server (all read-only): manifest and listed-file range reads, `query`, `context`. Nothing
else: no edit, no history, no research cache (they can hold private links), no id index.

**When the server is busy.** Its answers 429 (a limit is reached) and 503 (no free connection) name the seconds to wait in
`Retry-After`. `nxdb snapshot query` and `pull` wait that long, at least 1 second, and ask again. For one request they go on asking for at
most 75 seconds by the clock, which is a little more than the one-minute window in which the server counts; only the time of the last
answer itself comes on top. Without that header they wait 1, 2, 4, ... seconds after a 429 and do not repeat after a 503. Each wait is told on stderr. Before 2026-12-26 one such answer ended the
whole question.

## How it is secure
| Threat | Control | Reference |
|---|---|---|
| Changed bytes on the server or in transit | every listed file SHA-256 over all bytes + partition root; published only after checks | NIST SI-7, CWE-345, CWE-354 |
| A fake snapshot | deny by default: `pull` and `query` require a trusted Ed25519 key or a pinned root; `verify` accepts either and otherwise says that the maker was not checked | CWE-347, NIST IA-9 |
| Someone adding a reader | a users file that group or others can write is refused (Linux, macOS) | CWE-732 |
| SSRF from a URL | `http://` loopback literals / `localhost` only, no user info, query, fragment or redirects | CWE-918 |
| Clear text off the machine | server binds loopback only; TLS tunnel in front (owner plan: Cloudflare Tunnel) | CWE-319, plan O-1 |
| Abuse of a public endpoint | connection caps total / per IP, in-flight per user, per-minute limits per IP and per user (switch `--no-rate-limit`), `--public` refuses to start without a users file; only token hashes stored | owner rules 2026-12-07, CWE-770, CWE-256 |
| Private data leaking | only query data copied into a snapshot | CWE-359 |
| A server that is always busy, or names a very long wait | the client's own limits decide: it asks for at most 75 seconds by the clock and at most once a second, and a longer wait than what is left of them ends it with the server's status | CWE-400, CWE-835 |
| Path tricks | only `router.nxdbp`, `sketch-sliced.nxdbp`, `parts/pNNNNNN.nxdbp`; cache folder named by the root | CWE-22, CWE-59 |

## How to use it
```
nxdb snapshot create STORE /srv/snap --label docs-2026-12 --key-dir ~/.nxdb/keys
nxdb snapshot verify /srv/snap --trust <pubkey-hex>   # who made it and every byte
nxdb snapshot new-token                       # hand the token over; put "NAME <hash>" in users.txt
chmod 600 users.txt                           # a file others can write is refused
nxdb snapshot serve /srv/snap --bind 127.0.0.1:8457 --users users.txt --public
# reader (through a tunnel that forwards to its own loopback, or on the same machine):
NXDB_SNAPSHOT_TOKEN=... nxdb snapshot query http://127.0.0.1:8457 ~/.cache/nxdb "question" --trust <pubkey-hex>
nxdb snapshot pull http://127.0.0.1:8457 /srv/copy --pin-root <root-hex>
```
All flags: [commands/nxdb-snapshot.md](../commands/nxdb-snapshot.md).

## Dependencies
serde, serde_json, sha2, ring (Ed25519 via sign.rs); all pinned already. No new crate.

## Limitations and known risks
- Plain HTTP on loopback only; public use needs a TLS tunnel. `nxdb serve` (NXDB-64b) has TLS but a different API.
- One fetch at a time per mirror; the mirror cache is not evicted (at most the snapshot's size).
- Stores with uncompacted edits are refused by `create` (compact first). So are stores with partitions on the warm or archive
  [tier](tiers.md), because only `parts/` is copied and the snapshot would look complete: bring them back with `move --to hot --all` first.
- A snapshot is a copy: a document forgotten in the store later is still in it. Make a new snapshot and delete the
  old one.
- `verify` reports extra files only under `parts/`.

## Troubleshooting
- `the snapshot is not signed`: it was made without `--key-dir`. Ask its maker for the `snapshot_root` over a channel
  you trust and pass `--pin-root`.
- `the users file is writable by group or others`: check its lines, then `chmod 600` it.
- `server answered 429: too many requests` or `server answered 503: it is busy`: the message says whether the client has already
  waited and how long the server asks to wait. Ask again then, or ask the operator for higher limits (`--per-ip-per-min`,
  `--per-user-per-min`, `--max-conns`).
- `untrusted manifest`: pass `--trust` with the publisher's key or `--pin-root`.
- `the snapshot does not verify`: the served folder changed; re-create it.
- `plain HTTP binds to loopback only`: put the tunnel in front instead of binding a public address.

## Evidence
[research/nxdb57-sharing.md](../research/nxdb57-sharing.md); tests `tests/snapshot_share.rs` (4) and the unit tests of `snapshot.rs` and
`snapshot_server.rs` (among them `a_busy_server_is_asked_again` and `a_slow_busy_server_cannot_stretch_the_bound`).
