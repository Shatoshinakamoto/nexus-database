import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-9 \u00b7 Locked Child-Safety Guard Registry",
  "metricLabel": "evals/s",
  "formula": "allow = all(g.score < g.tau for g in enabled)",
  "controls": [
    {
      "id": "tau",
      "label": "Threshold",
      "min": 0.1,
      "max": 0.9,
      "step": 0.05,
      "value": 0.5
    },
    {
      "id": "guards",
      "label": "Guards",
      "min": 2,
      "max": 12,
      "step": 1,
      "value": 4
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Inspect Threshold Boundary",
        "Check Allow-List & Schema",
        "Evaluate Locked Child-Safety Gu",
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
    "Threshold Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
