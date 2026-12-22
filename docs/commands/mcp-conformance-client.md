# `scripts/mcp/conformance_client.py`

**Purpose:** checks `nxdb mcp` with a client nobody here wrote, the official MCP Python SDK. The server's own Rust
tests share their author with the server; this check does not. Test-only: never shipped.

**Synopsis:**

```sh
python3 -I scripts/mcp/conformance_client.py --nxdb PATH --store NAME=DIR --partitions DIR --query TEXT \
  [--verify FILE] [--out REPORT.json]
```

**Privileges:** none beyond reading the store. Run as a normal user.

## Setup (throwaway virtualenv)

```sh
python3 -m venv /tmp/mcpvenv
/tmp/mcpvenv/bin/pip install mcp==2.3.0
```

The SDK pulls `anyio`, `httpx`, `pydantic` and `pydantic-core`; versions used on 2026-12-12 (OSV clean that day):
mcp 2.3.0, anyio 4.16.0, httpx 0.29.0, pydantic 2.14.4, pydantic-core 2.50.5. Re-check with
`osv-scanner` or `pip-audit` before you rely on a newer set.

## Flags

| Flag | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--nxdb PATH` | path | required | a built `nxdb` binary | Server to start (no shell; argv list) |
| `--store NAME=DIR` | string | required | must contain `=` | Store passed to the server; NAME is used in the query call |
| `--partitions DIR` | path | required | | Server's partition folder |
| `--query TEXT` | string | required | <= 4,096 chars | Phrase for `nxdb_store_query`; the check passes when it returns at least one match |
| `--verify FILE` | string | none | relative to `--partitions` | Also run `nxdb_partition_verify` on this file |
| `--out FILE` | path | none | must not exist | Saves the report (opened with mode `x`, never overwrites) |

## What it checks

initialize (version `2025-06-18`, tools capability), tools/list (the six basic tools are there, and every listed
tool says `readOnlyHint`; newer tools may be listed too), store list, store
query, five refusals (unknown store, unknown argument, k out of range, `../` traversal, absolute path), optional chunk
verify, and that the server still answers after the refusals.

## Security

The server is started with an environment holding only `PATH`, so no tokens in your shell reach it (CWE-526). No
shell is used (CWE-78). The report holds tool names, codes, counts and timings, never document text (CWE-532).
Run with `python3 -I` so the script's folder cannot shadow a module.

**Environment variables:** reads `PATH` only. **Exit codes:** 0 all checks passed; 1 a check failed; 2 bad
arguments. **Output:** JSON report on stdout (`format: nxdb-mcp-conformance-v1`, client versions, passed, total,
checks); the server's audit lines appear on stderr.

## Examples

```sh
# basic
/tmp/mcpvenv/bin/python -I scripts/mcp/conformance_client.py --nxdb target/release/nxdb \
  --store dbpedia=$HOME/rb-store --partitions $HOME/rb-store --query "is a football club based in"
# with a chunk check and a saved report (the run recorded in docs/research/data/nxdb19/)
/tmp/mcpvenv/bin/python -I scripts/mcp/conformance_client.py --nxdb target/release/nxdb \
  --store dbpedia=$HOME/rb-store --partitions $HOME/rb-store --query "is a football club based in" \
  --verify parts/p000000.nxdbp --out report.json
```
