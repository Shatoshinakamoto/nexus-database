import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-10b \u00b7 Ed25519 Partition Root Signatures",
  "metricLabel": "MB/s",
  "formula": "verify(trusted_pk, root_bytes, sig) == OK",
  "controls": [
    {
      "id": "mb",
      "label": "Part MiB",
      "min": 16,
      "max": 5120,
      "step": 64,
      "value": 512
    },
    {
      "id": "threads",
      "label": "Verify threads",
      "min": 1,
      "max": 16,
      "step": 1,
      "value": 8
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Load Verified Part MiB",
        "Plan Bounded DAG Split",
        "Apply Ed25519 Partition Root",
        "Check Verify threads Constraints",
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
    "Base (Part MiB)",
    "Transform Branch",
    "Gate (Verify threads)",
    "Verified Artifact"
  ]
});
