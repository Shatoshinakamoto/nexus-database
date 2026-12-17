import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-27 \u00b7 Single-Prefill Decision Primitives",
  "metricLabel": "ECE%",
  "formula": "p = softmax(logits[candidates] / T)",
  "controls": [
    {
      "id": "cands",
      "label": "Candidates",
      "min": 2,
      "max": 16,
      "step": 1,
      "value": 4
    },
    {
      "id": "temp",
      "label": "Temp T",
      "min": 0.5,
      "max": 2.5,
      "step": 0.1,
      "value": 1.1
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Stage Candidates Payload",
        "Compute Canonical SHA-256",
        "Link to Previous Digest",
        "Fold at Temp T Threshold",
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
    "Batch (Candidates)",
    "SHA-256 Link",
    "Merkle Vault"
  ]
});
