import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-9b \u00b7 Runtime /v1/nexus/nxdb/guards",
  "metricLabel": "ms/eval",
  "formula": "disable(child_safety) => HTTP 403 guard_locked",
  "controls": [
    {
      "id": "req",
      "label": "Req/s",
      "min": 5,
      "max": 200,
      "step": 5,
      "value": 40
    },
    {
      "id": "guards",
      "label": "Guards",
      "min": 2,
      "max": 8,
      "step": 1,
      "value": 2
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Inspect Req/s Boundary",
        "Check Allow-List & Schema",
        "Evaluate Runtime /v1/nexus/nxdb",
        "Admit Inside Sandbox",
        "Append Signed Audit Line"
      ]
    },
    {
      "id": "tamper",
      "label": "Fail-Closed Guard Path",
      "ops": [
        "Inject Hostile / Missing Input",
        "Trigger Fail-Closed Guard",
        "Block Execution & Redact",
        "Preserve Asset Integrity",
        "Record Refusal Code"
      ]
    }
  ],
  "archetype": "shield",
  "nodes": [
    "Ingress Request",
    "Req/s Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
