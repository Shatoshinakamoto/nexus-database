import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-22 \u00b7 Activation-Sparse FFN Row Bundles",
  "metricLabel": "GB/s",
  "formula": "bytes_fraction = active_rows / total_rows",
  "controls": [
    {
      "id": "frac",
      "label": "Active %",
      "min": 5,
      "max": 80,
      "step": 5,
      "value": 25
    },
    {
      "id": "dim",
      "label": "FFN dim",
      "min": 1024,
      "max": 16384,
      "step": 1024,
      "value": 4096
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Load Verified Active %",
        "Plan Bounded DAG Split",
        "Apply Activation-Sparse FFN ",
        "Check FFN dim Constraints",
        "Emit Signed Output"
      ]
    },
    {
      "id": "tamper",
      "label": "Fail-Closed Guard Path",
      "ops": [
        "Cap / Kinship Violation Probe",
        "Halt Growth Past Limit",
        "Rollback Pending Delta",
        "Restore Base Merkle Root",
        "Log Policy Refusal"
      ]
    }
  ],
  "archetype": "pipeline",
  "nodes": [
    "Base (Active %)",
    "Transform Branch",
    "Gate (FFN dim)",
    "Verified Artifact"
  ]
});
