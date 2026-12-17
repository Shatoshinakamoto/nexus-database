import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NXDB-4 \u00b7 Batched Async Positional Reads",
  "metricLabel": "MB/s",
  "formula": "T_batch = max_i(T_read_i) + verify_us",
  "controls": [
    {
      "id": "batch",
      "label": "Batch",
      "min": 1,
      "max": 32,
      "step": 1,
      "value": 8
    },
    {
      "id": "kb",
      "label": "Chunk KiB",
      "min": 64,
      "max": 1024,
      "step": 64,
      "value": 256
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Probe Batch Profile",
        "Evaluate Roofline & Strain",
        "Place Across Tiers (Chunk KiB)",
        "Stream Positional Reads",
        "Verify Chunk SHA-256"
      ]
    },
    {
      "id": "tamper",
      "label": "Fail-Closed Guard Path",
      "ops": [
        "Simulate Memory / Wear Pressure",
        "Engage Strain & TBW Guard",
        "Spill Cold Extents Safely",
        "Throttle Background Writes",
        "Preserve SLA Latency"
      ]
    }
  ],
  "archetype": "tiers",
  "nodes": [
    "L1 Hot RAM/VRAM",
    "L2 NVMe / PCIe",
    "L3 Cold Archive",
    "Budget (Batch)"
  ]
});
