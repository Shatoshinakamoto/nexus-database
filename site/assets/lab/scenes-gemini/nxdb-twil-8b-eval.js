import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "TWL-1..10 \u00b7 TwIL-8B GGUF, NXDB & PC CPU/GPU",
  "metricLabel": "MB/s",
  "formula": "SHA256(export(twil_nxdb)) == SHA256(twil_gguf)",
  "controls": [
    {
      "id": "layers",
      "label": "Layers",
      "min": 16,
      "max": 64,
      "step": 4,
      "value": 40
    },
    {
      "id": "parts",
      "label": "Partitions",
      "min": 8,
      "max": 64,
      "step": 4,
      "value": 43
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Load Verified Layers",
        "Plan Bounded DAG Split",
        "Apply TwIL-8B GGUF, NXDB & P",
        "Check Partitions Constraints",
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
    "Base (Layers)",
    "Transform Branch",
    "Gate (Partitions)",
    "Verified Artifact"
  ]
});
