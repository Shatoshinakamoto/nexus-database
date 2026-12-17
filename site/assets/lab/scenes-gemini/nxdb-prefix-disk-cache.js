import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NXDB-32 \u00b7 Persistent Prefix KV Disk Cache",
  "metricLabel": "s TTFT",
  "formula": "verify(first_kv_page) bit_for_bit before reuse",
  "controls": [
    {
      "id": "tok",
      "label": "Prefix tok",
      "min": 256,
      "max": 8192,
      "step": 256,
      "value": 2430
    },
    {
      "id": "gb",
      "label": "Model GiB",
      "min": 1,
      "max": 32,
      "step": 1,
      "value": 7
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Read/Write",
      "ops": [
        "Probe Prefix tok Profile",
        "Evaluate Roofline & Strain",
        "Place Across Tiers (Model GiB)",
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
    "Budget (Prefix tok)"
  ]
});
