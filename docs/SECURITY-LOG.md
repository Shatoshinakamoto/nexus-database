# Security log

## 2026-12-12 — Second pass: filesystem type and tokens-per-pass inputs are bounded
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-117 (log/output injection), CWE-1284
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `storage.rs` (`fs_type`, `fs_traits`), `feasibility.rs` (`bound_with`), `bin/nxdb.rs`
- **What changed:** the filesystem type read from `/proc/mounts` is kept only if it is at most 32 characters of
  `[A-Za-z0-9._]`, otherwise it becomes `unknown`, so a crafted mount entry cannot inject text into JSON output or
  logs. `--tokens-per-pass` is range-checked (1..=64, finite) in the CLI and again in the library. Unknown
  filesystems get the most careful traits (no O_DIRECT assumed, no crash-consistency assumed).
- **Why it is secure now:** input validation at the trust boundary (NIST SI-10, OWASP ASVS V5.1); fail safe defaults.
- **Verification:** `cargo test` 24/24, `cargo clippy --all-targets` clean; gitleaks 8.28.0 over the repository: no
  leaks. No dependency changed (OSV check of 2026-12-12 still applies).

## 2026-12-12 — Initial NXDB crate hardening and dependency check
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-117, CWE-190, CWE-209, CWE-400, CWE-1284, CWE-1333
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb 0.1.0
- **What changed:** read-only, byte/time-capped probes; /sys device names allow-listed; typed, range-checked JSON with
  size caps; checked size arithmetic and release overflow checks; regex-free guard matching; locked child-safety guard
  (owner D10) that refuses disable/redefine/downgrade and fails closed on a missing classifier score; hash-chained
  guard audit log with sanitised actor text; one-line CLI errors.
- **Why it is secure now:** NIST AC-3, AC-6, AU-2/3/9/10, SC-5, SI-10; OWASP ASVS V5.1, V7.
- **Verification:** `cargo test` 20/20 pass; `cargo clippy --all-targets` clean; OSV.dev querybatch on all 21 locked
  crates.io packages on 2026-12-12 returned no advisories. serde 1.0.229 (the version nexus-engine pins) is marked
  yanked on crates.io, so this crate uses 1.0.230.

## 2026-12-12 — Accepted risk: TwIL-8B licence
- **Type:** accepted risk
- **CVE / CWE / advisory:** none
- **Severity:** licence, not a vulnerability
- **Affected:** TwIL-8B conversions (TWL rows)
- **What changed:** TwIL-8B is under the webAI Non-Commercial License 1.0. Converted copies are derivatives and may
  be used for non-commercial research and education only. Weights are never committed (`.gitignore` blocks
  `*.gguf`, `*.safetensors`, `*.dbrt`, `*.nxm`, `*.nexus`).
- **Why it is secure now:** licence recorded per model; no redistribution from this repository.
- **Verification:** `git ls-files | grep -E '\.(gguf|safetensors|dbrt|nxm|nexus)$'` returns nothing.
