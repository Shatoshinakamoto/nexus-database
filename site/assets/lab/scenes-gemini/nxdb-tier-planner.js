import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-3 \u00b7 Strain-Guarded Tier Planner",
  "metricLabel": "us/q",
  "formula": "busy_us[t] + load <= max_tier_load * 1e6",
  "controls": [
    {
      "id": "qps",
      "label": "Queries/s",
      "min": 1,
      "max": 100,
      "step": 5,
      "value": 25
    },
    {
      "id": "ram",
      "label": "RAM GiB",
      "min": 4,
      "max": 128,
      "step": 4,
      "value": 32
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Inspect Queries/s Boundary",
        "Check Allow-List & Schema",
        "Evaluate Strain-Guarded Tier Pl",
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
    "Queries/s Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
