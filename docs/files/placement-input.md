# Placement input (`nxdb plan` JSON)

Read by `nxdb plan`. Sample: `examples/placement-sample.json` (20 category partitions with Zipf heat, 64 expert
extents, 5 cold archives; RAM 1 GB, NVMe 4 GB, HDD 2 TB).

| Key | Type | Default | Allowed | Meaning |
|---|---|---|---|---|
| `tiers[]` | array | required | 1-16 | storage tiers |
| `tiers[].name` | string | required | 1-128 of `[A-Za-z0-9-_./:]` | tier name |
| `tiers[].profile` | object | required | output of `nxdb detect`/`probe` | speeds; `seq_read_mb_s` > 0 |
| `tiers[].capacity_bytes` | integer | required | u64 | bytes the tier may use |
| `partitions[]` | array | required | <= 1,000,000 | partitions to place |
| `partitions[].id` | string | required | as tier name | partition id |
| `partitions[].bytes` | integer | required | u64 | stored size |
| `partitions[].heat` | number | required | finite >= 0 | touches per query |
| `partitions[].bytes_per_touch` | integer | required | <= bytes | bytes read per touch |
| `partitions[].reads_per_touch` | integer | 1 | u32 | small reads per touch (random) |
| `partitions[].pattern` | string | required | `sequential`, `random` | read pattern |
| `queries_per_sec` | number | 0 | finite >= 0 | load for the strain guard; 0 disables it |
| `max_tier_load` | number | 0.5 | 0.05-1.0 | max busy share per drive |

Security: a too-high `max_tier_load` lets the plan saturate a drive; keep the default unless measured otherwise.
