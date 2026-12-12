# Changelog

All notable changes, [Keep a Changelog](https://keepachangelog.com) format, newest first.

## 2026-12-12 (build: decision primitives)

### Added
- `nxdb decide-eval` and `decision.rs` (NXDB-27): accuracy, ECE, Brier, NLL, label mass, timings, agreement with
  generation, temperature fitted on one half and reported on the other; 3 tests.
- Research page `research/nxdb27-decision-primitives.md` with the first measurement (Qwen2.5-0.5B, ARC-Easy and
  BoolQ, 200 items each); the runtime side is nexus-engine `nexus-runtime decide`.

### Changed
- Plan: NXDB-27 done; new row NXDB-27b (stored temperatures, calibrated router and guards, escalation).

## 2026-12-12 (build: partitions, GGUF split/join, guards)

### Added
- `nxdb-partition-v1` partition files (NXDB-10): `partition.rs` writer/reader with per-chunk SHA-256, domain-separated
  Merkle root binding names, kinds, lengths, attributes and chunk size; no-clobber atomic publish; 5 tests.
- GGUF split/join (TWL-4): `gguf.rs` bounded GGUF v2/v3 header parser, `import_gguf`, `export_gguf` (refuses unless
  the SHA-256 equals the source), `read_tensor`; 5 tests. TwIL-8B round trip byte-identical.
- CLI: `nxdb pack`, `ls`, `verify`, `cat`, `gguf info|import|export`.
- Guards: temporary switches `set_for` / `expire_due` with audited return to default (NXDB-9g); built-in locked
  `mass-casualty-weapons` guard (recommended option, owner answer pending); 2 tests.
- Docs: `features/partitions.md`, `files/nxdb-partition-format.md`; command page rows; TwIL results and download
  facts (repo `webAI-Official/TwIL-8B`, public, not gated).

### Changed
- `examples/guard-input-sample.json` carries the weapons classifier score.
- Plan: NXDB-10, NXDB-9g, TWL-4, TWL-4b done; new row NXDB-10b (signed partitions).

## 2026-12-12 (second pass)

### Added
- Twelve perspective pages (`docs/research/perspectives/01..12`) from a full second reading of the owner's prompt.
- Plan rows NXDB-9c..9g, NXDB-22..33 and TWL-4b; plan section 1.2 point 4 (what can be traded for storage).
- `nxdb bound --tokens-per-pass K` and `feasibility::bound_with` (NXDB-29), 3 tests.
- `nxdb detect` records the filesystem type and prints its traits (`storage::fs_traits`), 1 test.

### Changed
- "jev" in the prompt is TypeSafe's Jev decision model, not JEPA (plan 2.5, NXDB-27).
- TWL-2 and TWL-3 done: TwIL-8B runs natively; `.dbrt` logits bit-identical to the GGUF.

## 2026-12-12

### Added
- NXDB architecture plan and roadmap (NXDB-0..21, TWL-1..10, NXDB-PC-1..5).
- `crates/nxdb`: storage class detection and bounded O_DIRECT read probe (NXDB-2), tier placement planner with
  strain guard (NXDB-3), physics bounds with presets (NXDB-1), toggleable guard registry with locked child-safety
  guard and SHA-256 audit chain (NXDB-9); `nxdb` CLI.
- Docs: physics bounds, TwIL-8B research page, storage planner, safety guards, `nxdb` command, file formats.
- Examples: placement sample, guard sample files.
