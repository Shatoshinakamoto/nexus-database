import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-57 \u00b7 Read-Only Snapshot Server & Byte-Range Client",
  "metricLabel": "MB/s",
  "formula": "client_accept iff merkle(chunks) == root",
  "controls": [
    {
      "id": "parts",
      "label": "Partitions",
      "min": 1,
      "max": 32,
      "step": 1,
      "value": 8
    },
    {
      "id": "kb",
      "label": "Range KiB",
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
        "Load Verified Partitions",
        "Plan Bounded DAG Split",
        "Apply Read-Only Snapshot Ser",
        "Check Range KiB Constraints",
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
    "Base (Partitions)",
    "Transform Branch",
    "Gate (Range KiB)",
    "Verified Artifact"
  ]
});
