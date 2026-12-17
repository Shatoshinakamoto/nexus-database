import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-40 \u00b7 Routing Explain & History Time-Travel",
  "metricLabel": "ms",
  "formula": "gap(t1, t2) = prior_gap + sum_w push(w)",
  "controls": [
    {
      "id": "words",
      "label": "Words",
      "min": 2,
      "max": 20,
      "step": 2,
      "value": 8
    },
    {
      "id": "ops",
      "label": "Log ops",
      "min": 10,
      "max": 500,
      "step": 20,
      "value": 100
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Stage Words Payload",
        "Compute Canonical SHA-256",
        "Link to Previous Digest",
        "Fold at Log ops Threshold",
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
    "Batch (Words)",
    "SHA-256 Link",
    "Merkle Vault"
  ]
});
