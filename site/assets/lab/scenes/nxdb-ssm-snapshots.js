import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-12/28 \u00b7 SSM & Hybrid State Snapshots",
  "metricLabel": "x faster",
  "formula": "resume_ms << re_prefill_ms",
  "controls": [
    {
      "id": "layers",
      "label": "SSM layers",
      "min": 8,
      "max": 64,
      "step": 4,
      "value": 24
    },
    {
      "id": "mb",
      "label": "State MiB",
      "min": 4,
      "max": 128,
      "step": 4,
      "value": 18
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Load Verified SSM layers",
        "Plan Bounded DAG Split",
        "Apply SSM & Hybrid State Sna",
        "Check State MiB Constraints",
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
    "Base (SSM layers)",
    "Transform Branch",
    "Gate (State MiB)",
    "Verified Artifact"
  ]
});
