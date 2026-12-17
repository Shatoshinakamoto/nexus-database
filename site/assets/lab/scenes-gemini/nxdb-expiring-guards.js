import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-9g \u00b7 Expiring Guard Switches (TTL)",
  "metricLabel": "evals/s",
  "formula": "active iff now < expires_at else default_state",
  "controls": [
    {
      "id": "ttl",
      "label": "TTL min",
      "min": 1,
      "max": 1440,
      "step": 15,
      "value": 60
    },
    {
      "id": "checks",
      "label": "Checks/s",
      "min": 10,
      "max": 500,
      "step": 10,
      "value": 100
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Inspect TTL min Boundary",
        "Check Allow-List & Schema",
        "Evaluate Expiring Guard Switche",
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
    "TTL min Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
