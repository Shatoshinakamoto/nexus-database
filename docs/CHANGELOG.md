# Changelog

All notable changes, [Keep a Changelog](https://keepachangelog.com) format, newest first.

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
