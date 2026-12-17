import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-45/46 \u00b7 Heterogeneous Bundle & Sweep Receipts",
  "metricLabel": "slices/s",
  "formula": "sweep_delta = changed_since(last_receipt)",
  "controls": [
    {
      "id": "slices",
      "label": "Slices",
      "min": 4,
      "max": 64,
      "step": 4,
      "value": 16
    },
    {
      "id": "fams",
      "label": "Families",
      "min": 1,
      "max": 6,
      "step": 1,
      "value": 3
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Stage Slices Payload",
        "Compute Canonical SHA-256",
        "Link to Previous Digest",
        "Fold at Families Threshold",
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
    "Batch (Slices)",
    "SHA-256 Link",
    "Merkle Vault"
  ]
});
