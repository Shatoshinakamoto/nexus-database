---
name: public-site
description: public NEXUS website rebuild (site/ on Vercel): builder layout, Vercel project facts, rules, status (thread "Rebuild the public NEXUS website", 2026-12-01)
metadata:
  type: project
  modified: 2026-12-01T10:46:32.350Z
---

Owner asked 2026-12-01 to rebuild the public Vercel site (repo nexus-engine, folder `site/`) into a full
developer + plain-English site: every feature, config key, API route, math, interactive tutorials with REAL
engine examples (no mocks), a three.js Visual Lab, honest roadmap status. Many review passes wanted.

- Started from branch `arena/be4b149c-nexus-engine` (held the latest site code; it is the Vercel
  PRODUCTION branch today). Work branch `claude/project-thread-b7tykl`.
- Vercel project `nexus-engine-docs` (team slug <redacted-name>), no build step: generated HTML is committed.
- Builder: `site/tools/build.mjs` (+ lib/), `check.mjs` (links, CSP, privacy scrub, must be clean),
  `serve.mjs` (local server with the vercel.json headers), `vendor.mjs` (three.js same-origin).
  Hand-written pages: `site/content/**/*.page`. API reference generated from the Rust routers.
- Rules: strict CSP (script/style 'self', connect-src only loopback), no inline style/script, docs published
  by allow-list with deny list + redactions (`site/tools/lib/docs.mjs`).
- Engine CORS allows only localhost origins, so live API panels work only when the site is served locally;
  decided NOT to widen engine CORS.
- Owner complaints to keep fixed: lab buttons must work; slicing scene must stay bounded in height; show
  what moves (text labels, RAM gauge per slice).

Related: [[sweep-modes]] [[peer-swarm]] [[rubiks-cube-runtime]] [[mid-prompt-injection]]
