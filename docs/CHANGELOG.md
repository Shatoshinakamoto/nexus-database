# Changelog

All notable changes, [Keep a Changelog](https://keepachangelog.com) format, newest first.

## 2026-12-12

### Added
- NXDB architecture plan and roadmap (NXDB-0..21, TWL-1..10, NXDB-PC-1..5).
- `crates/nxdb`: storage class detection and bounded O_DIRECT read probe (NXDB-2), tier placement planner with
  strain guard (NXDB-3), physics bounds with presets (NXDB-1), toggleable guard registry with locked child-safety
  guard and SHA-256 audit chain (NXDB-9); `nxdb` CLI.
- Docs: physics bounds, TwIL-8B research page, storage planner, safety guards, `nxdb` command, file formats.
- Examples: placement sample, guard sample files.
