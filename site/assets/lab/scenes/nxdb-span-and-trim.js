import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-38c/d \u00b7 Run Span Search & Sentence Trim",
  "metricLabel": "hit%",
  "formula": "rank(s) = w_exact*phrase + w_bm25*bm25(s, q)",
  "controls": [
    {
      "id": "budget",
      "label": "Budget tok",
      "min": 128,
      "max": 2048,
      "step": 128,
      "value": 512
    },
    {
      "id": "sents",
      "label": "Sentences",
      "min": 10,
      "max": 200,
      "step": 10,
      "value": 60
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Load Verified Budget tok",
        "Plan Bounded DAG Split",
        "Apply Run Span Search & Sent",
        "Check Sentences Constraints",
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
    "Base (Budget tok)",
    "Transform Branch",
    "Gate (Sentences)",
    "Verified Artifact"
  ]
});
