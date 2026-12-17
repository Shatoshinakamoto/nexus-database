import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-30 \u00b7 Episodic Consolidation Loop",
  "metricLabel": "merges/h",
  "formula": "merge(episodes) => consolidated.nxdbp",
  "controls": [
    {
      "id": "ep",
      "label": "Episodes",
      "min": 10,
      "max": 500,
      "step": 10,
      "value": 80
    },
    {
      "id": "mb",
      "label": "Wear MiB",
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
        "Load Verified Episodes",
        "Plan Bounded DAG Split",
        "Apply Episodic Consolidation",
        "Check Wear MiB Constraints",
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
    "Base (Episodes)",
    "Transform Branch",
    "Gate (Wear MiB)",
    "Verified Artifact"
  ]
});
