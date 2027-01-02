---
name: credits
description: where nexus-engine credits/licence notices/citations live (PR #357, 2026-11-30) and the owner's required credits
metadata:
  type: project
  modified: 2026-11-30T20:44:44.973Z
---

Owner asked 2026-11-30 for proper credits. nexus-engine PR #357 (merged 2026-11-30) added CREDITS.md, NOTICE (ggml MIT line), third_party/licenses/, CITATION.cff, docs/references/references.bib, docs/files/credits-and-citations.md and `Attribution:` header lines.

Owner-required credits (keep them): Anthropic Claude, Google Antigravity, Arena (arena.ai, ex-LMArena), Google Research Cogentic (arXiv:2609.40324 + google-research/cogentic_research_papers), OpenAI Codex and OpenCode (anomalyco/opencode, ex sst/opencode) for the Rust sandbox design and Codex workflow.

**Why:** ggml dequantizers were reimplemented without the MIT notice; owner wants every borrowed idea credited.
**How to apply:** when porting code or following a paper/design, add an `Attribution:` header line plus CREDITS.md / NOTICE / bib entries, verified at the source. P2P-AI already vendors Codex's Windows sandbox with LICENSE+NOTICE.
