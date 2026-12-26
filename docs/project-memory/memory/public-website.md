---
name: public-website
description: public NEXUS website in site/ (Vercel project nexus-engine-docs): builder, rules, real-stack examples, PR #437 status
metadata:
  type: project
  modified: 2026-12-01T16:02:14.776Z
---

Public website rebuild, PR #437 merged 2026-12-01 (merge f31ffc3) with the owner's approval and deployed to Vercel production from main (<hosting-id>, public alias nexus-engine-docs-sigma.vercel.app). Production used to come from branch arena/be4b149c-nexus-engine; deploy production from main now.

- Static builder `site/tools/build.mjs` writes committed HTML; Vercel has no build step. Always run `node site/tools/build.mjs && node site/tools/check.mjs` after changing docs or site content, then commit the generated pages.
- Vercel project `nexus-engine-docs` does NOT auto-deploy from git pushes on this branch; deployments are created through the Vercel connector (create_deployment with gitSource org/repo/ref/sha).
- Owner rule: examples must be real-stack, not mocks. Transcripts are recorded from a real nexus-runtime by `site/tools/capture.mjs`; example e2e is `site/tools/test-examples.cjs`.
- check.mjs flags the text "javascript:" in prose; strict CSP, same-origin assets only, no analytics.
- Management token is optional in the runtime (needed only when NEXUS_MANAGEMENT_TOKEN is set); foreign Origin always 403.

Related: [[sweep-modes]], [[mid-prompt-injection]], [[native-runtime]]
