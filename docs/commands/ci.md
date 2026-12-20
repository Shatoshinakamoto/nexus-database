# CI gates (`.github/workflows/ci.yml`) and how to run them locally

## Purpose
Four gates run on every push and pull request to `main`. Run the same commands locally before pushing: the hosted
runs are a second check, not the first. No step needs root.

| Job | Command | Fails when |
|---|---|---|
| `test` | `cargo test --locked -p nxdb --tests --examples` | any unit or integration test fails, or an example no longer builds |
| `clippy` | `cargo clippy --locked -p nxdb --all-targets -- -D warnings` | any clippy or compiler warning in any target |
| `supply-chain` | `cargo audit --deny warnings` (cargo-audit 0.23.0) | any RustSec advisory, unmaintained or yanked crate in `Cargo.lock` |
| `secrets` | `gitleaks detect --no-banner --redact --source .` and `... --no-git --source .` (gitleaks 8.30.1) | a secret in git history or the working tree that `.gitleaksignore` does not list |

## Flags used
| Flag | Tool | What it does | Security note |
|---|---|---|---|
| `--locked` | cargo | refuse to change `Cargo.lock`; build exactly the reviewed versions | supply-chain integrity (NIST SSDF PS.3) |
| `-p nxdb` | cargo | only the `nxdb` package | |
| `--tests` | cargo test | unit tests of the lib and bin plus every `tests/*.rs` file | |
| `--examples` | cargo test | build (and run `#[test]`s in) every example | catches examples left behind by an API change |
| `--all-targets` | cargo clippy | lib, bin, tests, examples, benches | |
| `-D warnings` | clippy | every warning is an error | zero-warning gate |
| `--deny warnings` | cargo audit | unmaintained / yanked / unsound crates fail too, not only vulnerabilities | NIST RA-5 |
| `--no-banner` | gitleaks | quieter output | |
| `--redact` | gitleaks | never print a found secret in the log | CWE-532 (secrets in logs) |
| `--no-git` | gitleaks | scan files on disk instead of history | |
| `--source .` | gitleaks | folder to scan | |

Full flag lists: [cargo test](https://doc.rust-lang.org/cargo/commands/cargo-test.html),
[cargo clippy](https://doc.rust-lang.org/clippy/usage.html), [cargo-audit](https://github.com/rustsec/rustsec/tree/main/cargo-audit),
[gitleaks](https://github.com/gitleaks/gitleaks#usage).

Dangerous flags never used here: `cargo audit --ignore` without a reviewed reason, `gitleaks --exit-code 0`
(would hide findings), `clippy -A` on whole lint groups.

## Fuzzing untrusted bytes
`tests/fuzz_untrusted_bytes.rs` runs inside the `test` gate with a fixed seed: mutated partition files (NXDBPRT1),
store files (router, edits, edit journal), embodied body journals and checkpoints, signature and key-rotation JSON and
knowledge-branch commits must never panic, and an accepted partition must serve only its original bytes. Longer runs:

```bash
NXDB_FUZZ_ITERS=20000 NXDB_FUZZ_SEED=42 cargo test --locked -p nxdb --test fuzz_untrusted_bytes -- --nocapture
```
A failure names the iteration and seeds to replay. 20,000 iterations per format took 70 s on 4 cloud cores
(2026-12-20, no failures).

## Toolchain
CI pins Rust 1.97.0 (`toolchain:` in each job). The runner's moving `stable` (1.100.1 on 2026-12-20) added clippy
lints that failed unchanged code. Run the gates locally with the same version (`rustup toolchain install 1.97.0`,
`cargo +1.97.0 clippy ...`), and bump the pin in the same commit that fixes the new lints.

## Environment
`CARGO_INCREMENTAL=0` and `CARGO_PROFILE_DEV_DEBUG=0` keep the target folder small (a debug target folder reached
44 GB once and filled a disk). Exit codes: 0 pass, non-zero fail (cargo 101 on test failure, gitleaks 1 on a finding).

## Examples
```bash
# Basic: the test gate
cargo test --locked -p nxdb --tests --examples
# Common: all four gates in a row, stop at the first failure
set -euo pipefail
cargo test --locked -p nxdb --tests --examples
cargo clippy --locked -p nxdb --all-targets -- -D warnings
cargo install cargo-audit --version 0.23.0 --locked && cargo audit --deny warnings
gitleaks detect --no-banner --redact --source . && gitleaks detect --no-banner --redact --no-git --source .
# Advanced: Windows cross-check of the crate (not a hosted gate; needs mingw-w64)
CARGO_TARGET_DIR=/tmp/wincheck-nxdb cargo check --locked -p nxdb --lib --tests --target x86_64-pc-windows-gnu
```

## How it is secure
- The workflow token is read-only; `release.yml` gives `contents: write` only to the job that uploads assets.
- Every action is pinned to a full commit SHA (a moved tag cannot change what runs, CWE-829); checkout keeps no
  credentials (`persist-credentials: false`).
- gitleaks is downloaded at a fixed version and checked against the SHA-256 in its release checksums file before it
  runs (CWE-494).
- `.gitleaksignore` lists reviewed false positives, each with the reason (see that file); add an entry only after
  confirming the value is not a real credential.

## Release (`.github/workflows/release.yml`)

Runs on a `v*` tag (or by hand). For each of the four targets it:

1. builds `nxdb` with the pinned toolchain (1.97.0, the one the gates ran on) and `--locked`, using reproducible
   flags:
   - `RUSTFLAGS=--remap-path-prefix=<workspace>=/build --remap-path-prefix=<cargo home>=/cargo`;
   - `SOURCE_DATE_EPOCH` = the tagged commit's time;
   - `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1`, `CARGO_INCREMENTAL=0`;
2. writes a CycloneDX 1.5 SBOM of that binary's dependency graph with `cargo-cyclonedx` 0.5.10
   (`--describe binaries --target <triple>`).

The upload job then:

1. signs GitHub build-provenance attestations (SLSA provenance v1, Sigstore, through the job's OIDC identity: no
   stored signing key) for every binary and SBOM;
2. uploads them with `SHA256SUMS.txt`.

| Flag / variable | Purpose | Security note |
|---|---|---|
| `--locked` | build exactly `Cargo.lock` | the audited dependency set (SLSA, NIST SP 800-161) |
| `--remap-path-prefix A=B` | replaces build-machine paths in panics and debug info | no runner paths or user names in the binary; needed for byte-identical rebuilds |
| `SOURCE_DATE_EPOCH` | fixed time for tools that embed one (the SBOM timestamp) | reproducible output |
| `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1` | one codegen unit | deterministic code layout |
| `cargo cyclonedx -f json --spec-version 1.5 --describe binaries --target T --target-in-filename -q` | SBOM per binary for one target | lists the crates and versions that are in the shipped file ([tool docs](https://github.com/CycloneDX/cyclonedx-rust-cargo)) |
| `permissions: id-token: write, attestations: write` | upload job only | lets that job alone request a Sigstore certificate for the repository's workflow identity |

Check a downloaded release:

```sh
gh attestation verify nxdb-linux-x86_64 --repo <owner>/nexus-database   # provenance: built by this repo's workflow
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Reproduce locally. Build in two different folders with the same flags and compare:

```sh
RUSTFLAGS="--remap-path-prefix=$PWD=/build --remap-path-prefix=$HOME/.cargo=/cargo" SOURCE_DATE_EPOCH=$(git log -1 --pretty=%ct) \
  CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 cargo build --locked --release -p nxdb --bin nxdb
sha256sum target/release/nxdb
```

Checked 2026-12-20 on Linux x86_64: `/tmp/repro-a` and `/tmp/repro-b` gave the same SHA-256 (`63049fc7...9374058`, 0 build paths in the binary). The SBOM was byte-identical across runs.

Not done:
- the Windows SignPath job is still a placeholder, since code signing is parked by the owner;
- no SLSA build L3: the builder is the hosted runner, not an isolated reusable workflow.

## Not gated yet
`cargo fmt --check`: 239 files on `main` are not rustfmt-clean, and formatting all of them at once would collide with
every open branch. Format only the files you change (`rustfmt --edition 2021 <file>`).
