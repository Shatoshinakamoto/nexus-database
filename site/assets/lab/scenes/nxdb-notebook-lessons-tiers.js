import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-54/55/56 \u00b7 Notebook, Lessons & Seal Chains",
  "metricLabel": "verifies/s",
  "formula": "cite_ok iff quote in picked_source && sha256_ok",
  "controls": [
    {
      "id": "src",
      "label": "Picked srcs",
      "min": 1,
      "max": 16,
      "step": 1,
      "value": 4
    },
    {
      "id": "seals",
      "label": "Seal depth",
      "min": 1,
      "max": 12,
      "step": 1,
      "value": 4
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Stage Picked srcs Payload",
        "Compute Canonical SHA-256",
        "Link to Previous Digest",
        "Fold at Seal depth Threshold",
        "Seal Atomic Checkpoint"
      ]
    },
    {
      "id": "tamper",
      "label": "Fail-Closed Guard Path",
      "ops": [
        "Simulate Torn / Altered Byte",
        "Recompute Chain Digest",
        "Detect Merkle Mismatch",
        "Refuse Corrupt Tail",
        "Roll Forward Clean Base"
      ]
    }
  ],
  "archetype": "journal",
  "nodes": [
    "Delta Entry #1",
    "Delta Entry #2",
    "Batch (Picked srcs)",
    "SHA-256 Link",
    "Merkle Vault"
  ]
});
