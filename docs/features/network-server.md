# NXDB network server (`nxdb serve`, NXDB-64 / 64b, NXDB-66 client)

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
  P --> A{bearer token?}
  A -- no --> R401[401 + audit]
  A -- yes --> RL{rate limit}
  RL --> RT[routes]
  RT --> S[(shared opened store, reopened when router or edits change)]
  RT --> F[partition files]
  RT --> AU[audit.jsonl]
```

Routes: `GET /health` (no token), `GET /v1/snapshot/query?q=..&limit=1..20`, `POST /v1/chat/completions`
(context service: the reply is the store's top passages; no model runs here), `GET /v1/partitions/<name>/meta`,
`GET /v1/partitions/<name>/range?offset=O&len=L` (L at most 4 MiB). The store is opened once and shared by all
connections; it is reopened when `router.nxdbp` or `edits.nxdbp` changes size or time, so answers match a fresh open
after `teach`, `forget` or `compact`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Token or data read on the network | TLS 1.3 only (rustls, ring provider; TLS 1.2 not compiled in); plain HTTP refused unless bound to 127.0.0.1 / ::1 | NIST SC-8, SC-13, SP 800-52r2, CWE-319 |
| Wrong server | client verifies the certificate chain and name against the roots it was given; no insecure mode | CWE-295 |
| Unauthenticated access | deny by default; only `/health` without a token | NIST AC-3, AC-6 |
| Token guessing by timing | fixed-length digest comparison, every token checked | CWE-208, IA-5 |
| Floods, slow clients | per-token requests per minute, at most `--max-conns` connections, 5 s read / write timeouts (handshake included), header 16 KiB, body 256 KiB, range 4 MiB, response cap on the client | CWE-400, CWE-770 |
| Path traversal | partition names `[A-Za-z0-9._-]`, no dot-only names | CWE-22 |
| Request smuggling | `Transfer-Encoding` refused; `Content-Length` only | CWE-444 |
| Log forgery | audit lines are JSON (control characters escaped) | CWE-117, AU-3 |
| Information leaks | fixed error strings; OS errors and paths stay on the server | CWE-209 |
| Tampered partitions | `fetch_verified_partition` checks every chunk, the Merkle root and the file SHA-256 before the rename | SI-7 |
| Token in process list | `NXDB_SERVE_TOKEN` preferred; `--token` only for local tests | CWE-214 |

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
```

Behind a Cloudflare Tunnel connector on the same machine, plain HTTP on loopback is allowed
(`nxdb serve ./store --addr 127.0.0.1:8787`); the tunnel provides TLS to the outside.

Rust: `NxdbClient::with_tls(addr, "nxdb.example", token, serve::tls_client_config(Path::new("cert.pem"))?)?`, then
`query`, `chat_completion`, `fetch_verified_partition`. Flags: [commands/nxdb.md](../commands/nxdb.md) (`serve` rows).

## 5. Dependencies

| Crate | Version | Purpose | CVE check |
|---|---|---|---|
| rustls (ring provider, `std`, no `tls12`) | =0.23.46 | TLS 1.3 server and client | OSV clean 2026-12-19 (with rustls-pki-types 1.16.0, rustls-webpki 0.103.17, subtle 2.6.1, zeroize 1.9.2) |
| ring | =0.17.14 | crypto provider (already a dependency) | OSV clean 2026-12-12 |
| rcgen (dev only) | =0.14.12 | throwaway certificates in tests and the benchmark | OSV clean 2026-12-19 |

## 6. Limitations and known risks

* One request per connection: each HTTPS request pays a handshake (about 0.4 ms on loopback,
  [research](../research/nxdb64b-https-cost.md)). Keep-alive is the next measured lever, not built.
* HTTP/1.1 only (the plan named HTTP/2; nothing measured needs it yet). No streamed tokens: no model runs in the server.
* One token from the CLI (role admin, 120 requests per minute); several tokens and roles only through the library.
* No client certificates (mTLS) yet; no Python client or `nxdb connect` yet.
* The certificate is loaded at start; restart the server to rotate it.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `refusing plain HTTP on 0.0.0.0:...` | give `--tls-cert` and `--tls-key`, or bind to 127.0.0.1 |
| `cannot read private key from ...` | the key must be PEM (PKCS#8, PKCS#1 or SEC1) |
| client: `invalid peer certificate` | the client does not trust the certificate, or the name differs from its subjectAltName |
| curl `(35) ... protocol version` | the client asked for TLS 1.2 or older; only TLS 1.3 is offered |
| `429` | the token's requests-per-minute limit |
| `503 server busy` | more than `--max-conns` connections at once |

## 8. Test evidence

`cargo test --lib serve::` (5 tests: end to end with auth, rate limit, chat and verified fetch; TLS 1.3 end to end with
wrong name, untrusted certificate and plain client refused; plain HTTP off loopback refused, bad PEM files refused; 11
hostile requests; strict URL decoding). Benchmark: [research/nxdb64b-https-cost.md](../research/nxdb64b-https-cost.md).
This repository keeps evidence in `docs/research` and `docs/research/data`, not HistoryTest.
