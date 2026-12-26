# `scripts/win_cross_check.py` (NXDB-94)

**Purpose:** checks on Linux or macOS that the whole `nxdb` crate (library, tests, examples) still compiles for Windows
(`x86_64-pc-windows-gnu`), so that a mistake in code that only Windows compiles shows before a run on a Windows PC. It
compiles, it does not run anything: tests on Windows stay a separate step.

**Synopsis:**

```text
python3 -I scripts/win_cross_check.py [--dry-run] [--offline] [--json] [--target-dir DIR]
```

**Privileges:** normal user. Needs the Rust target (`rustup target add x86_64-pc-windows-gnu`) and the mingw-w64 compiler
(Debian and Ubuntu: `gcc-mingw-w64-x86-64`), which the `ring` and `zstd` crates use for their C and assembly parts.

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--dry-run` | switch | off | prints the cargo command and exits 0 |
| `--offline` | switch | off | passes `--offline` to cargo (no network) |
| `--json` | switch | off | prints one JSON line with the result |
| `--target-dir DIR` | path inside the repository or the system's temporary folder | `target/wincheck-nxdb` | cargo's build folder; anywhere else is refused (CWE-22) |

Exit codes: 0 compiles, 2 the Rust target is missing, otherwise cargo's exit code. The build folder is a full second
build of the crate for another target, so plan for a few gigabytes and point `--target-dir` at a drive with room.

```sh
python3 -I scripts/win_cross_check.py --dry-run
python3 -I scripts/win_cross_check.py --offline --json
```
