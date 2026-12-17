//! Bandwidth-Aware Partition Planner for `nxdb` (Video `26oVpZpUFmg`):
//! Ranks memory/storage tiers by effective GB/s throughput rather than raw GB capacity.

#[derive(Debug, Clone)]
pub struct TierDevice {
    pub id: String,
    pub capacity_gb: f64,
    pub bandwidth_gb_s: f64,
}

/// Select the highest-bandwidth tier that can hold `required_gb` (even if another tier has more raw capacity).
pub fn pick_fastest_fitting_tier<'a>(devices: &'a [TierDevice], required_gb: f64) -> Option<&'a TierDevice> {
    devices
        .iter()
        .filter(|d| d.capacity_gb >= required_gb)
        .max_by(|a, b| a.bandwidth_gb_s.total_cmp(&b.bandwidth_gb_s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_smaller_higher_bandwidth_tier_over_larger_slower_tier() {
        let devs = vec![
            TierDevice { id: "ram-128gb-slow".into(), capacity_gb: 128.0, bandwidth_gb_s: 38.0 },
            TierDevice { id: "vram-12gb-fast".into(), capacity_gb: 12.0, bandwidth_gb_s: 360.0 },
            TierDevice { id: "vram-16gb-narrow".into(), capacity_gb: 16.0, bandwidth_gb_s: 288.0 },
        ];
        let best = pick_fastest_fitting_tier(&devs, 10.0).unwrap();
        assert_eq!(best.id, "vram-12gb-fast");
    }
}
