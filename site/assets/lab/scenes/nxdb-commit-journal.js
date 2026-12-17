import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-38e/g \u00b7 Append-Only Commit & Research Journals",
  "metricLabel": "ms/save",
  "formula": "H_n = SHA256(H_{n-1} || delta_n)",
  "controls": [
    {
      "id": "pages",
      "label": "Pages",
      "min": 50,
      "max": 2000,
      "step": 50,
      "value": 400
    },
    {
      "id": "fold",
      "label": "Fold KiB",
      "min": 64,
      "max": 512,
      "step": 64,
      "value": 256
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Stage Pages Payload",
        "Compute Canonical SHA-256",
        "Link to Previous Digest",
        "Fold at Fold KiB Threshold",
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
    "Batch (Pages)",
    "SHA-256 Link",
    "Merkle Vault"
  ]
});
