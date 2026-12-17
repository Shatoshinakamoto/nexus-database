import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-10 \u00b7 Partition v1 Segment & Merkle Layout",
  "metricLabel": "MB/s",
  "formula": "root = MerkleRoot(segment_chunk_sha256s)",
  "controls": [
    {
      "id": "segs",
      "label": "Segments",
      "min": 1,
      "max": 16,
      "step": 1,
      "value": 9
    },
    {
      "id": "kb",
      "label": "Chunk KiB",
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
        "Load Verified Segments",
        "Plan Bounded DAG Split",
        "Apply Partition v1 Segment &",
        "Check Chunk KiB Constraints",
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
    "Base (Segments)",
    "Transform Branch",
    "Gate (Chunk KiB)",
    "Verified Artifact"
  ]
});
