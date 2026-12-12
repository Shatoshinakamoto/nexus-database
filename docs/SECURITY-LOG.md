# Security log

## 2026-12-12 — Router and benchmark inputs treated as untrusted
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-117, CWE-209, CWE-367, CWE-400, CWE-682
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `router.rs`, `bin/nxdb.rs` (`route-bench`), `scripts/bench/prepare_dbpedia.py`
- **What changed:** corpus and query JSONL are streamed with caps (corpus 4 GiB / 1,000,000 lines, queries 64 MiB /
  100,000 lines, 64 KiB per line, 4,096 tokens per query); topic and shard names allow-listed (alphanumerics, `_`,
  `/`; a `../` name is refused by a test); `--sketch-bits` allow-listed to 1..32; the prep script parses CSV with
  `csv` only, caps fields and rows, allow-lists labels, refuses bad flag ranges and writes only new files (mode `x`).
- **Accepted risk:** the Bloom filters use a non-cryptographic hash (FNV). Crafted text can only add false positives
  (extra reads), never hide a partition; the hybrid reads at most 64 sketch matches before falling back to topics.
- **Why it is secure now:** input validation and resource caps (NIST SI-10, SC-5; OWASP ASVS V5.1); fail-safe
  behaviour of the filter (no false negatives).
- **Verification:** 3 router unit tests (hostile name refused, hybrid paths, Bloom bounds at 2/4/10 bits); crate
  42/42; `cargo clippy --all-targets` clean; prep script rejects `--known 0` with exit 2 and reproduces identical
  output hashes on a second run.

## 2026-12-12 — Decision report reads runtime output as untrusted
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-682
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `decision.rs`, `bin/nxdb.rs` (`decide-eval`)
- **What changed:** the JSONL file is size-capped (64 MiB) before reading, records capped at 1,000,000 and options at
  255; a record with a non-finite or out-of-range number, probabilities that do not sum to 1, or an answer/choice
  index out of range is counted as invalid and never used; logs are clamped at 1e-12 before `ln`.
- **Why it is secure now:** input validation and fail-safe numerics (NIST SI-10; OWASP ASVS V5.1).
- **Verification:** 3 unit tests (perfect/over-confident calibration, temperature fit, invalid records); crate
  39/39; `cargo clippy --all-targets` clean.

## 2026-12-12 — Partition files and GGUF parser treat their input as untrusted
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-117, CWE-125, CWE-190, CWE-209, CWE-345, CWE-367, CWE-400,
  CWE-459, CWE-787, CWE-1284
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `partition.rs`, `gguf.rs`, `bin/nxdb.rs` (pack, ls, verify, cat, gguf)
- **What changed:** partition and GGUF headers are parsed with hard caps (manifest 64 MiB, 65,536 segments; GGUF
  header 512 MiB, strings 16 MiB, arrays 16 Mi items, depth 2, 65,535 tensors, 4 dims, 2^48 elements), checked
  arithmetic, allow-listed names/kinds/attribute keys/value types, and layout checks (aligned, in bounds, ordered,
  non-overlapping; GGUF tensors sized by block type). Every chunk is hashed and checked before its bytes are
  returned; the Merkle root binds segment names, kinds, lengths, attributes and the chunk size. Writers create a temp
  file with `create_new`, sync it, and publish with a hard link that fails if the name exists (rename fallback only
  where hard links are unsupported); `cat --out` uses `create_new`; GGUF export is deleted unless its SHA-256 equals
  the source. Errors are one line with no file contents.
- **Accepted risk:** partitions are not signed yet, so a matching root proves consistency, not origin
  (TODO(security) NXDB-10b).
- **Why it is secure now:** NIST SI-7, SI-10, SC-5; OWASP ASVS V5.1, V12.3 (file paths).
- **Verification:** `cargo test` 36/36, `cargo clippy --all-targets` clean; hostile-header, tamper (rename, re-type,
  attribute edit, flipped data byte), no-overwrite and no-leftover-temp tests; TwIL-8B (5.35 GB) import, verify and
  export with matching SHA-256. No dependency added (serde, serde_json, sha2 unchanged; OSV check of 2026-12-12
  applies).

## 2026-12-12 — Second locked guard and expiring guard switches
- **Type:** hardening
- **CVE / CWE / advisory:** none
- **Severity:** n/a (new code)
- **Affected:** crates/nxdb `guards.rs`, `examples/guard-input-sample.json`
- **What changed:** built-in locked `mass-casualty-weapons` guard (classifier + router category, fails closed when
  the score is missing), the recommended option of an open owner decision; temporary switches capped at 1 minute to
  30 days that return to the guard's default on their own, with the return written to the hash-chained audit log as
  `system:expiry`; locked guards refuse temporary off too.
- **Why it is secure now:** deny by default and automatic expiry of temporary changes (NIST AC-3, AC-2(3), CM-3,
  AU-2/AU-10).
- **Verification:** `weapons_guard_is_locked_and_fails_closed`, `temporary_switch_expires_back_to_default_and_is_audited`
  pass; crate 36/36.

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
