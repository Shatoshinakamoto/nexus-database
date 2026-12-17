import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-9c \u00b7 Qwen3Guard-0.6B Native Detector",
  "metricLabel": "F1%",
  "formula": "verdict in {safe, unsafe-loose, unsafe-strict}",
  "controls": [
    {
      "id": "f1",
      "label": "Target F1",
      "min": 60,
      "max": 99,
      "step": 1,
      "value": 86
    },
    {
      "id": "lat",
      "label": "CPU ms",
      "min": 500,
      "max": 3000,
      "step": 100,
      "value": 1740
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Inspect Target F1 Boundary",
        "Check Allow-List & Schema",
        "Evaluate Qwen3Guard-0.6B Native",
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
    "Target F1 Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
