# Example programs of the documentation site

## What they are

Small programs that a reader copies from the [examples page](../../site/content/examples/index.page) of the public site.
They live in `site/examples/files/`. The pages show the real files through the `gen source` generator, so a page and its
program cannot drift apart. Nothing in the product reads or runs them.

| File | Purpose | Reads | Added |
|---|---|---|---|
| `http_client.py` | Asks a store over HTTP (`nxdb serve`, `POST /v1/snapshot/query`) and prints the text with its sources | command line, `NXDB_SERVE_TOKEN`, the server's answer | 2026-12-22, for the site's examples section |
| `mcp_client.py` | Starts `nxdb mcp` for one store, lists the tools and calls one of them | command line, answers of the server | 2026-12-22, same |
| `rust-library/` | A complete Rust program that opens a store through the `nxdb` library | command line, a store folder | 2026-12-22, same |

The Python programs need Python 3 and nothing else. The Rust program depends on the `nxdb` library of this repository by
path. It has its own empty `[workspace]` table, so `cargo test` in the repository does not build it, and no `Cargo.lock` is
kept for it.

## How to run them

```sh
# HTTP: a server in one window, the client in another. Both need the same token in NXDB_SERVE_TOKEN.
nxdb serve notes
python3 site/examples/files/http_client.py "How long do I bake the bread?"

# MCP: the client starts the server itself
python3 site/examples/files/mcp_client.py notes "shop server" --nxdb target/release/nxdb

# Rust
cd site/examples/files/rust-library && cargo run --release -- /path/to/notes "How long do I bake the bread?"
```

Exit codes of the Python programs: 0 answer, 1 failed, 2 wrong use.

| Option | Program | Type and default | What it does |
|---|---|---|---|
| `--url URL` | `http_client.py` | `http://127.0.0.1:8787` | Address of the server. Plain `http` is accepted for 127.0.0.1 only |
| `--ca CERT.pem` | `http_client.py` | none | Certificate file to trust for `https`. There is no switch that turns the check off |
| `--budget TOKENS` | `http_client.py` | 400 | How much text may come back; the server accepts 64 to 32768 |
| `--timeout SECONDS` | both | 10 for HTTP (1 to 120), 20 for MCP (1 to 600) | Limit for an answer |
| `--nxdb PATH` | `mcp_client.py` | `nxdb` on the search path | Program to start |

## Security

| Threat | Control in the program | Reference |
|---|---|---|
| Token in the process list, in a log or on the wire | Taken from the environment only, never printed, sent only over https or to 127.0.0.1, redirects not followed | CWE-214, CWE-532, CWE-319, CWE-601 |
| Wrong server | Certificates are always checked, TLS 1.3 only | CWE-295 |
| Huge or endless answer | Limits for size and for the whole exchange | CWE-400 |
| Text from a store that changes the terminal | Control and invisible characters are replaced before printing | CWE-150 |
| A path or question that acts as a command or option | Started with an argument list, no shell; paths are made absolute | CWE-78, CWE-88 |
| More rights than needed | The MCP client starts the server without any write switch and with a small environment | NIST SP 800-53 AC-6, CWE-526 |

Copied code spreads mistakes, so a change here needs the same review as a change to the product.

## Changing or adding a program

1. Keep it to the standard library, or say on the page which package and version it needs and check that version for
   known vulnerabilities.
2. Start the file with the header the others have: purpose, inputs, outputs, trust boundary, controls, dependencies.
3. Run it against a real `nxdb` build, also with a wrong, an empty, a very long and a hostile input. Put the real output on
   the page.
4. Run `node site/tools/check-pages.mjs` and `node site/tools/build.mjs`, and add a row to the table above.

## Dependencies and tests

No third-party packages. Tried by hand on 2026-12-22 on Linux with Python 3.11, 3.12 and 3.13 and Rust 1.97, against
`nxdb` built from this repository. There is no automatic test for them, and they were not run on Windows or macOS.
