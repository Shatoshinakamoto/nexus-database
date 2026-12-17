import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-9f \u00b7 Model Card & Dataset Refusal Scan",
  "metricLabel": "recall%",
  "formula": "flag iff card_tags intersect UNSAFE_TAGS != empty",
  "controls": [
    {
      "id": "cards",
      "label": "Cards",
      "min": 5,
      "max": 50,
      "step": 5,
      "value": 11
    },
    {
      "id": "share",
      "label": "Refusal %",
      "min": 0,
      "max": 20,
      "step": 1,
      "value": 8
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Load Verified Cards",
        "Plan Bounded DAG Split",
        "Apply Model Card & Dataset R",
        "Check Refusal % Constraints",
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
    "Base (Cards)",
    "Transform Branch",
    "Gate (Refusal %)",
    "Verified Artifact"
  ]
});
