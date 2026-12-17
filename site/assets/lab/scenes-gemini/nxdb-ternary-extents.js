import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-13 \u00b7 Packed 2-Bit Ternary Tensor Extents",
  "metricLabel": "GB/s",
  "formula": "weights_per_byte = 4; 0b11 = reserved_fail_safe",
  "controls": [
    {
      "id": "rows",
      "label": "Rows",
      "min": 128,
      "max": 4096,
      "step": 128,
      "value": 1024
    },
    {
      "id": "cols",
      "label": "Cols",
      "min": 128,
      "max": 4096,
      "step": 128,
      "value": 1024
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Align 4 KiB Tensor Slabs",
        "Schedule Rows Wave",
        "Execute Cols Kernel",
        "Zero-Skip / Parity Reduce",
        "Verify 0.0 Drift Output"
      ]
    },
    {
      "id": "tamper",
      "label": "Fail-Closed Guard Path",
      "ops": [
        "TDR / Corrupted Stripe Probe",
        "Subdivide Submission Batch",
        "Reconstruct / Clamp Tile",
        "Verify Reference Parity",
        "Commit Bounded Buffer"
      ]
    }
  ],
  "archetype": "matrix",
  "nodes": [
    "Tile 0 (Rows)",
    "Tile 1 (Aligned)",
    "Tile 2 (Cols)",
    "Exact Accumulator"
  ]
});
