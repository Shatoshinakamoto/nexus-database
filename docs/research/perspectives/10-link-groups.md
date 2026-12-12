# 10. Every link group, seen from the database

2026-12-12, second pass. The prompt holds two link lists:

* the "Additionals" list: LLMLingua, Repomix, MarkItDown, browser-use, awesome MCP servers, awesome-selfhosted,
  llama.cpp, REA, Caveman, agentic-flow, oh-my-claudecode, agency-agents and others;
* a 158-repository list from a video in four groups: coding tools, motion websites, free alternatives, and
  productivity / skills / MCP.

**Who decides what.** Tool decisions (native, study, support or skip) belong to the thread "Plan native tools and
integrations for NEXUS". They are recorded in nexus-engine
[`docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md`](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md)
(NTI rows). This page does not re-decide them. For each group it asks one question: **what does this group need
from a database, and what does NXDB or catdb gain from it?**

Facts reused from that thread's checks (2026-12-12):

* all 158 repositories exist;
* `llama-cpp.com` and `markitdown.online` are unofficial fan sites;
* Firecrawl, Odysseus, EdgeEver and ChatTTS are AGPL, so they get support only and are never linked in;
* most of the others are MIT or Apache-2.0.

## 1. Coding agents and model gateways

Free Claude Code, OmniRoute, 9router, LiteLLM, the Claude Code proxy, Codex, Gemini CLI, Qwen Code, Cline, Kilo,
Roo, Aider, Continue, Goose, Crush, llama.cpp, LocalAI and vLLM.

| Need from storage | NXDB answer |
|---|---|
| Prompt-prefix reuse across many short calls (system prompt + repository map repeated each turn) | KV page partitions keyed by (model hash, prefix hash) ([03](03-storage-for-compute.md) §2). Agents repeat the same prefix all day, so this is the most reliably cacheable data in the whole project |
| Token cost tracking (ccusage, TokenEconomizer) | Count-Min heat per partition and per prefix ([08](08-math-and-cs.md)); no raw prompts stored |
| Many concurrent agents on one machine | tokens per weight pass = number of agents ([05](05-model-families.md) §2); shared partition cache (NXDB-18) |
| Routing between providers (9router, OmniRoute, LiteLLM) | already in nexus-router9. NXDB adds a per-route answer cache that respects the guard set |

## 2. Context reducers

LLMLingua, Repomix, Caveman, TokenSave, Serena, Context7 and MarkItDown.

These are the "focal context" tools: the composer slot of plan section 2.6.

* **Repomix-style packing.** The code graph (EMB-3) is already a partition kind. A packed repository becomes a
  `postings` + `graph` partition, not one giant text blob, so a question reads only the files it needs.
* **LLMLingua-style compression.** It plugs into the `compress` slot with a token budget. Whether it beats the
  Airlock and Packer is NTI-3's study, decided there.
* **MarkItDown-style conversion** (NTI-1) is the import path for office documents into partitions. Without it,
  most of a person's own knowledge never reaches the database.
* **Context7** (current library docs) shows a demand NXDB can serve offline: versioned documentation partitions,
  keyed by (library, version), refreshed by the site-learning crawler (SL rows) and never fetched at query time.

## 3. Browser and computer agents

browser-use, jev-ultrafast, Skyvern, Playwright MCP, Chrome DevTools MCP, OpenManus, OpenHands and Vexor.

* They repeat the same pages and the same decisions. The embodied atlas (EMB-1) already stores screens. NXDB adds
  **decision caching**: state hash to chosen action with its probability (NXDB-27). A browser agent that has seen
  a page before should not ask a model again.
* jev-ultrafast's "indexed action space" (number every control, let a decision model pick one) is the same shape
  as the router's "pick k of N partitions". One decision primitive serves both.

## 4. Research and chat apps

LibreChat, LobeHub, NextChat, Jan, AnythingLLM, Open Notebook, Vane, Khoj, GPT Researcher, DeerFlow and
karpathy/autoresearch.

* They all build private RAG stores, each in its own format. NXDB's value for them is **one local store behind the
  OpenAI-compatible API**, so a person's knowledge is not copied into five apps.
* Research tools fetch the same sources again and again. The catdb research cache (normalised URL key, never fetches
  by itself) is the existing answer. NXDB adds provenance and expiry per partition.

## 5. Media models

diffusers, Stable Diffusion WebUI, InvokeAI, Qwen-Image-2.1, Bernini, Wan 2.1, WhisperX, Fish Speech, ChatTTS,
Audio8 TTS and Unlimited-OCR.

* What they store: large dense weights plus many small add-ons (LoRAs, styles, voices, languages). The add-ons are
  ideal partitions: small, many, and each used by a minority of requests (plan NXDB-16).
* Latent caches (image) and codec-token caches (audio) are cacheable intermediate results, the media version of KV
  pages.
* Licence routing (LIC) decides which can be used. ChatTTS is AGPL; check each model's weights licence separately
  from its code licence.

## 6. Automation and workspace apps

n8n, Activepieces, Flowise, Dify, EdgeEver, AppFlowy, Quill, Cap and MoneyPrinter Turbo.

* They call models in fixed workflows: the same template with different fields. **Template-aware caching** (cache
  the KV of the fixed part, recompute only the fields) is the storage win. It is the same mechanism as §1.
* n8n-mcp shows the pattern NXDB should follow: expose the store as MCP tools (NXDB-19), not as a new GUI.

## 7. Skills, methods and prompt libraries

Superpowers, gstack, spec-kit, BMAD, Taskmaster, planning-with-files, deja-vu, the awesome-* skill lists,
Anthropic skills, scientific and academic research skills, and the marketing skills.

* Skills are small text and code bundles with metadata: a natural partition kind (`tool` segment in the plan). The
  embodied skills store (EMB-5) and signed packs (EMB-14) already hold them.
* What NXDB adds is **routing to skills**: pick the 1-3 skills relevant to a task from thousands, instead of loading
  a list into every prompt. That is the same router again.
* Marketing and social skills (no-ai-slop, instagram, email marketing, x-article publisher, jev-social) are
  content. NTI marks them skip for the engine. They are importable as user data.

## 8. Motion websites

GSAP, Motion, Anime.js, Lenis, Three.js, R3F, Remotion and others: front-end libraries. Nothing for the database
itself. The desktop and site threads own them.

## 9. Lists and catalogs

awesome-selfhosted, awesome MCP servers (glama.ai), sindresorhus/awesome and context-awesome.

* A catalog is a dataset: thousands of entries with tags and links. As a categorized partition it lets an agent
  answer "which tool does X" offline. It is a good mid-size real test for the router (NXDB-5) next to the Lean
  corpus (NXDB-21).

## 10. New rows from this page

* **NXDB-32, prefix and template KV cache** for agents and workflows. It is the KV page partition of
  [03](03-storage-for-compute.md) with a concrete first user. Measure time to first token on repeated agent turns,
  cold vs warm.
* **NXDB-33, versioned documentation partitions** (library, version), filled by the site-learning crawler.
