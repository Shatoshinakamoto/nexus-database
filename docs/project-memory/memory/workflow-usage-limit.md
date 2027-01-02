---
name: workflow-usage-limit
description: Multi-agent workflow runs can exhaust the account's 5-hour usage limit and stall the thread; how to order work around that
metadata:
  type: project
  modified: 2026-11-24T03:05:29.966Z
---

On 2026-11-23 a nine-agent review workflow (largest model, two agents at a time) hit the account's 5-hour usage
limit nine minutes in, after a long working session in the same window. Every agent failed with no result, and the
thread itself stopped until the limit reset about three and a half hours later.

**Why:** workflow agents and the thread draw on the same usage window, and a failed agent leaves nothing to resume.

**How to apply:** before starting a workflow, finish, commit and push whatever is already certain, so nothing is
lost if the window runs out. Tell workflow agents to batch repeated look-ups in one script instead of one tool call
per item. If a run fails on the limit, report it and restart once after the reset; do not retry in a loop. The
owner's opt-in to workflows ("ultracode") was given for the [[universal-nxm-plan]] thread, not as a standing rule.
