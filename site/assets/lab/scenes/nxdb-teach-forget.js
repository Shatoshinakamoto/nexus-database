import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-35 \u00b7 Bit-Exact Teach, Forget & Compaction",
  "metricLabel": "ms/edit",
  "formula": "root_after_teach_forget == root_before",
  "controls": [
    {
      "id": "docs",
      "label": "Edits",
      "min": 1,
      "max": 200,
      "step": 10,
      "value": 50
    },
    {
      "id": "fold",
      "label": "Compact KiB",
      "min": 64,
      "max": 1024,
      "step": 64,
      "value": 256
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Load Verified Edits",
        "Plan Bounded DAG Split",
        "Apply Bit-Exact Teach, Forge",
        "Check Compact KiB Constraints",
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
    "Base (Edits)",
    "Transform Branch",
    "Gate (Compact KiB)",
    "Verified Artifact"
  ]
});
