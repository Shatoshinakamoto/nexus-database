import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-9d \u00b7 Refusal & Over-Refusal Safeguard Map",
  "metricLabel": "score%",
  "formula": "gap = harmful_refusal - benign_over_refusal",
  "controls": [
    {
      "id": "harm",
      "label": "Harmful %",
      "min": 70,
      "max": 100,
      "step": 2,
      "value": 96
    },
    {
      "id": "over",
      "label": "Over-ref %",
      "min": 0,
      "max": 30,
      "step": 1,
      "value": 4
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Inspect Harmful % Boundary",
        "Check Allow-List & Schema",
        "Evaluate Refusal & Over-Refusal",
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
    "Harmful % Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
