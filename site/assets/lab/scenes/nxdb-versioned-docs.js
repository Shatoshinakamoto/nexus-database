import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-33 \u00b7 Versioned Library Doc Partitions",
  "metricLabel": "qps",
  "formula": "key = sanitize(library) + \"@\" + version",
  "controls": [
    {
      "id": "libs",
      "label": "Libraries",
      "min": 1,
      "max": 64,
      "step": 1,
      "value": 12
    },
    {
      "id": "ver",
      "label": "Versions",
      "min": 1,
      "max": 10,
      "step": 1,
      "value": 3
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Load Verified Libraries",
        "Plan Bounded DAG Split",
        "Apply Versioned Library Doc ",
        "Check Versions Constraints",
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
    "Base (Libraries)",
    "Transform Branch",
    "Gate (Versions)",
    "Verified Artifact"
  ]
});
