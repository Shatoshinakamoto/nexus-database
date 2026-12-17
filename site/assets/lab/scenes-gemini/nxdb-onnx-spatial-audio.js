import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-14..17 \u00b7 ONNX, Graph, Audio & JEPA Executors",
  "metricLabel": "ops/s",
  "formula": "exec(family, partition) => verified_output",
  "controls": [
    {
      "id": "fams",
      "label": "Families",
      "min": 1,
      "max": 6,
      "step": 1,
      "value": 4
    },
    {
      "id": "mb",
      "label": "Cache MiB",
      "min": 16,
      "max": 512,
      "step": 16,
      "value": 128
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Decode Bounded Families",
        "Compute Content / Band Hash",
        "Lookup Cache MiB Store",
        "Synthesize / Project Frame",
        "Pass Output Safety Gate"
      ]
    },
    {
      "id": "tamper",
      "label": "Fail-Closed Guard Path",
      "ops": [
        "Barge-In / Cache Miss Event",
        "Cancel Stale Stream Buffer",
        "Re-Encode Fresh Window",
        "Enforce Latency Ceiling",
        "Emit Verified Frame"
      ]
    }
  ],
  "archetype": "wave",
  "nodes": [
    "Signal Ingest",
    "Families Encoder",
    "Cache MiB Cache",
    "Gated Output"
  ]
});
