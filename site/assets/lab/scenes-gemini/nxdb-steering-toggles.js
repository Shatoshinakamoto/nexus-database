import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-9e \u00b7 Audited Per-Request Steering Toggles",
  "metricLabel": "audits/s",
  "formula": "toggle(topic) => append(steering_audit.jsonl)",
  "controls": [
    {
      "id": "toggles",
      "label": "Toggles/s",
      "min": 1,
      "max": 50,
      "step": 2,
      "value": 10
    },
    {
      "id": "topics",
      "label": "Topics",
      "min": 2,
      "max": 16,
      "step": 1,
      "value": 6
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Stage Toggles/s Payload",
        "Compute Canonical SHA-256",
        "Link to Previous Digest",
        "Fold at Topics Threshold",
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
    "Batch (Toggles/s)",
    "SHA-256 Link",
    "Merkle Vault"
  ]
});
