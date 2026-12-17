import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-9h \u00b7 Dedicated Child-Safety Classifiers",
  "metricLabel": "F1%",
  "formula": "fail_closed on missing nexus-content-safety score",
  "controls": [
    {
      "id": "prec",
      "label": "Precision %",
      "min": 80,
      "max": 100,
      "step": 1,
      "value": 98
    },
    {
      "id": "rec",
      "label": "Recall %",
      "min": 80,
      "max": 100,
      "step": 1,
      "value": 97
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Inspect Precision % Boundary",
        "Check Allow-List & Schema",
        "Evaluate Dedicated Child-Safety",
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
    "Precision % Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
