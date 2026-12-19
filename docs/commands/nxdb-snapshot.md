# `nxdb snapshot` (NXDB-57)

```
nxdb snapshot create <store-dir> <new-snapshot-dir> [--label TEXT] [--key-dir DIR]
nxdb snapshot verify <snapshot-dir> [--trust HEX ...]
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
| `--trust` | Ed25519 public key hex, repeatable | accept manifests signed by it | required (or `--pin-root`) for pull / query |
| `--pin-root` | 64 hex | accept exactly this manifest root | out-of-band pin |
| `--bind` | IP:PORT / `127.0.0.1:8457` | listen address | must be loopback; use a TLS tunnel for others |
| `--users` | file of `NAME SHA256-OF-TOKEN` lines | signed-in identity | tokens never stored in clear |
| `--public` | switch | public gateway mode | refuses to start without `--users` |
| `--no-rate-limit` | switch | turn per-minute limits off | caps on connections stay |
| `--max-conns` / `--max-conns-per-ip` / `--max-inflight-per-user` | 1..100000 / 64, 16, 4 | concurrency caps | resource limits (CWE-770) |
| `--per-ip-per-min` / `--per-user-per-min` | 1..100000 / 1200, 1200 | rate limits | toggled by `--no-rate-limit` |
| `--client-ip-header` | header name | real client IP from the operator's tunnel | only trust a header your tunnel sets |
| `--work` / `--n` | new folder / 200 | bench work folder / questions | work folder must not exist |

Environment: `NXDB_SNAPSHOT_TOKEN` (reader token for `pull` / `query` over HTTP; never pass tokens in argv).
`<url-or-dir>`: `http://127.0.0.1:PORT` (loopback only) or a local folder (a peer's disk or a USB copy).
