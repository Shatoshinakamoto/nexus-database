# NXDB-64b: what HTTPS costs the NXDB server (2026-12-19)

**Question.** The owner chose NXDB's own API over HTTPS first (decision O-1), with a binary protocol only if the HTTPS
overhead is measured to matter. How much does TLS 1.3 add per request, and what did the server cost before this change?

**Answer.** On loopback, TLS 1.3 adds about **0.4 ms per request** (health round trip 0.09-0.11 ms plain, 0.33-0.48 ms
TLS 1.3), almost all of it the handshake that every request repeats because connections close after one response. On a
real store query that is 0.2-1.1 ms on top of 2.5-3.1 ms (p50, one client). A binary protocol would not remove this
cost (it is the handshake, not HTTP parsing), so O-1's condition for building one is **not met**. The server before
this change answered a query in **117.6 ms p50** (8.1 queries/s), against **3.3-3.6 ms over TLS** now (206-237
queries/s at one client): it opened the store for every query and polled for connections every 10 ms.

## Setup

* Store: DBpedia classes train split, 240,942 documents, 219 topics, 1,313 partitions (`scripts/bench/prepare_dbpedia.py`,
  Hugging Face `DeveloperOats/DBPedia_Classes` revision `4d0aa960`, input SHA-256 in the script's `meta.json`), built
  with `nxdb store build` in 16.7 s.
* Queries: the first 500 or 1,000 known-item queries of `queries-known-eval.jsonl` (10 words from a stored document);
  `limit` 5 snippets.
* Machine: cloud container, 4 cores, one virtual disk; store files in the page cache (all modes alike).
* Tool: `cargo run --release --example serve_bench -- <store> <queries> [--n N] [--clients 1,4,16]`
  (`crates/nxdb/examples/serve_bench.rs`). Modes: `in_process` (one opened store, no network), `plain_http_loopback`
  and `tls13_loopback` (the same server code on 127.0.0.1, client verifies a throwaway self-signed certificate),
  `open_store_per_request_in_process` (what the old server did inside each request). The old server (commit `3d36656`)
  was measured with the same client in `--addr` mode, at 100 queries because its CLI caps a token at 120 per minute.
* Every mode's answers are compared with the in-process answers.

## Results

Raw JSON: [data/nxdb64b](data/nxdb64b/) (timings and counts only, no document text).

| Mode | Clients | Run 1 p50 / p95 ms, q/s | Run 2 | Run 3 | Answer differences |
|---|---|---|---|---|---|
| in-process | 1 | 1.86 / 7.05, 374 | 2.14 / 7.60, 331 | 2.45 / 8.65, 289 | reference |
| plain HTTP, loopback | 1 | 2.51 / 8.16, 288 | 3.07 / 9.19, 245 | 3.02 / 9.59, 246 | 0 |
| TLS 1.3, loopback | 1 | 3.61 / 10.29, 206 | 3.27 / 9.33, 237 | 3.56 / 10.01, 215 | 0 |
| in-process | 4 | 2.42 / 9.90, 793 | 2.31 / 7.52, 1,140 | 2.10 / 7.51, 1,254 | reference |
| plain HTTP, loopback | 4 | 2.80 / 9.77, 869 | 3.08 / 8.99, 919 | 2.87 / 9.30, 913 | 0 |
| TLS 1.3, loopback | 4 | 3.68 / 11.65, 746 | 3.77 / 10.74, 776 | 3.08 / 10.15, 904 | 0 |
| in-process | 16 | 10.62 / 36.62, 1,120 | | | reference |
| plain HTTP, loopback | 16 | 11.39 / 35.52, 980 | | | 0 |
| TLS 1.3, loopback | 16 | 12.44 / 36.22, 870 | | | 0 |
| open store per request (in-process) | 1 | 38.6 / 50.7, 25 | 36.8 / 44.6, 26 | 49.0 / 56.8, 21 | 0 |
| **old server `3d36656`, plain HTTP** | 1 | **117.6 / 165.1, 8.1** (100 queries) | | | **100 / 100** |

Transport alone (`/health`, 300 round trips): plain 0.098 / 0.087 / 0.107 ms p50, TLS 1.3 0.330 / 0.482 / 0.476 ms p50.
Run 1 was taken before the response was written in one piece (header and body went as two TLS records); runs 2-3 after.

## Reading the numbers

* **TLS 1.3 cost: about 0.4 ms per request**, the handshake (key exchange, certificate signature and its check), paid
  on every request because the server closes after one response. With 4-16 clients the share shrinks (1-16 % fewer
  queries per second than plain HTTP at 4 clients, 11 % at 16), because the store work dominates.
* **The old server's 100 / 100 answer differences are a correctness bug, not noise:** it decoded `+` but not `%XX`, so a
  client that percent-encodes spaces (as standard HTTP clients do) searched for words like `Tomichi%20Creek`. The server
  now decodes the query strictly (invalid escapes or non-UTF-8 are refused with 400).
* **The old server's latency came from two things this change removes:** opening the store per query (37-49 ms here) and a
  non-blocking accept loop that slept 10 ms whenever no connection was waiting. A first version of this change still
  polled with a 2 ms sleep and measured 2.1 ms per health round trip; the blocking accept brought it to 0.1 ms.
* **Same answers everywhere:** 0 differences against the in-process store in every new-server run (11,000 requests
  over HTTP and HTTPS).

## Decision

* Keep TLS 1.3 on (a security requirement: tokens must not cross a network in clear text); plain HTTP only on loopback.
* No binary protocol (O-1 condition not met: the cost is the handshake).
* **Next lever, not built:** HTTP keep-alive (or TLS session resumption with a server ticketer) would remove most of the
  0.4 ms for clients that send many requests; worth building when a client measurably sends request bursts (remote
  replicas fetching many 512 KiB ranges, chat front ends).
* PC check NXDB-PC-16 (new): the same benchmark between two machines on the owner's LAN and through Cloudflare Tunnel,
  where round-trip time, not CPU, decides the handshake's share.
