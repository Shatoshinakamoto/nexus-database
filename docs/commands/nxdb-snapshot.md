# `nxdb snapshot` (NXDB-57)

```
nxdb snapshot create <store-dir> <new-snapshot-dir> [--label TEXT] [--key-dir DIR]
nxdb snapshot verify <snapshot-dir> [--trust HEX ...] [--pin-root HEX]
nxdb snapshot serve <snapshot-dir> [--bind 127.0.0.1:PORT] [--users FILE] [--public] [--no-rate-limit]
                    [--max-conns N] [--max-conns-per-ip N] [--max-inflight-per-user N]
                    [--per-ip-per-min N] [--per-user-per-min N] [--client-ip-header NAME]
nxdb snapshot new-token
nxdb snapshot pull <url-or-dir> <new-dir> (--trust HEX ... | --pin-root HEX)
nxdb snapshot query <url-or-dir> <cache-dir> <question> (--trust HEX ... | --pin-root HEX)
nxdb snapshot bench <snapshot-dir> <questions.jsonl> --work NEW-DIR [--n N]
```
Runs as the normal user. JSON on stdout; exit 1 runtime error (including a snapshot that does not verify), 2 usage.

| Option | Type / default | What it does | Security note |
|---|---|---|---|
| `--key-dir` | folder / none | sign the manifest with the store key | key stays owner-only |
| `--trust` | Ed25519 public key hex, repeatable | accept manifests signed by it | required (or `--pin-root`) for pull / query. `verify` works without either, but then says under `not_checked` that nobody checked who made the snapshot |
| `--pin-root` | 64 hex | accept exactly this manifest root (`verify` too) | out-of-band pin: get it from the maker, not from the folder. `pull` and `query` take this or `--trust`, not both; `verify` checks both when both are given |
| `--bind` | IP:PORT / `127.0.0.1:8457` | listen address | must be loopback; use a TLS tunnel for others |
| `--users` | file of `NAME SHA256-OF-TOKEN` lines | signed-in identity | tokens never stored in clear; on Linux and macOS a file that group or others can write is refused, because a line added there lets its writer in: `chmod 600 FILE` (many systems make new files group-writable) |
| `--public` | switch | public gateway mode | refuses to start without `--users` |
| `--no-rate-limit` | switch | turn per-minute limits off | caps on connections stay |
| `--max-conns` / `--max-conns-per-ip` / `--max-inflight-per-user` | 1..100000 / 64, 16, 4 | concurrency caps | resource limits (CWE-770) |
| `--per-ip-per-min` / `--per-user-per-min` | 1..100000 / 1200, 1200 | rate limits | toggled by `--no-rate-limit` |
| `--client-ip-header` | header name | real client IP from the operator's tunnel | only trust a header your tunnel sets |
| `--work` / `--n` | new folder / 200 | bench work folder / questions | work folder must not exist |

`create` refuses a store with uncompacted edits or with partitions on the warm or archive tier.

`pull` and `query` wait when the server says that it is busy (429, or 503 with a time to wait) and ask again, at least a second later
and for at most 75 seconds for one request. Each wait gives one line on stderr, `nxdb: the server is busy; asking again in N s`, so the JSON on stdout
stays alone. `serve` sends the seconds to wait with every 429 and with 503 `busy` (`Retry-After`).

Environment: `NXDB_SNAPSHOT_TOKEN` (reader token for `pull` / `query` over HTTP; never pass tokens in argv).
`verify` prints `ok`, and `not_checked` with one sentence for each check it left out. An unknown option, an option
without its value or a second folder is refused (exit 2). It compares the files the manifest lists and reports extra
partition files under `parts/`; other extra files in the folder are not looked at.

`serve` prints its start report on stdout and one access line per request on stderr:
`TIME CLIENT USER METHOD ROUTE STATUS SIZE DURATION` (for example `... GET /v1/snapshot/manifest 200 5120B 0.4ms`), with `-`
for what is not known. Headers, request bodies and the part of an address after `?` are never in it, so tokens and
questions stay out. A request refused while it was being read (400, 413, 431, 501) has its line too, with the address of
the socket when its headers could not be read. Connections refused because `--max-conns` is reached are counted: at most
every 10 seconds one line `TIME - - - - 503 - - refused_busy=N`. A connection that sends nothing gives no line. When
stderr cannot be written, the lines are dropped and the server goes on.

`<url-or-dir>`: `http://127.0.0.1:PORT` (loopback only) or a local folder (a peer's disk or a USB copy).
