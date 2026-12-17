import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-2 \u00b7 Bounded O_DIRECT / Seek Probe",
  "metricLabel": "MB/s",
  "formula": "p95_us <= cap_us && bytes <= 64 MiB",
  "controls": [
    {
      "id": "reads",
      "label": "Reads",
      "min": 32,
      "max": 256,
      "step": 32,
      "value": 128
    },
    {
      "id": "mb",
      "label": "Max MiB",
      "min": 4,
      "max": 64,
      "step": 4,
      "value": 16
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Probe Reads Profile",
        "Evaluate Roofline & Strain",
        "Place Across Tiers (Max MiB)",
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
    "Budget (Reads)"
  ]
});
