//! Colibri 3-Tier Hierarchical Expert Residency (Hot GPU -> Warm RAM -> Cold NVMe)
//! + IBM NorthPole Load-Once Locality & Batch-Amortized Bandwidth Math for `nxdb`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PartitionResidency {
    HotGpuVram,
    WarmPinnedRam,
    ColdNvmeStream,
}

/// Compute per-user amortized byte movement when `batch_users` share one weight/partition read.
pub fn amortized_partition_bytes(partition_bytes: u64, batch_users: usize) -> u64 {
    partition_bytes / (batch_users.max(1) as u64)
}

/// Place a partition into Hot GPU, Warm RAM, or Cold NVMe based on access heat & tier budgets.
pub fn choose_colibri_residency(
    hits_per_min: u64,
    partition_bytes: u64,
    free_vram_bytes: u64,
    free_ram_bytes: u64,
) -> PartitionResidency {
    if hits_per_min >= 50 && partition_bytes <= free_vram_bytes {
        PartitionResidency::HotGpuVram
    } else if hits_per_min >= 10 && partition_bytes <= free_ram_bytes {
        PartitionResidency::WarmPinnedRam
    } else {
        PartitionResidency::ColdNvmeStream
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colibri_northpole_nxdb_residency_and_batch_amortization() {
        assert_eq!(amortized_partition_bytes(16_000_000, 16), 1_000_000);
        assert_eq!(
            choose_colibri_residency(120, 500, 1000, 2000),
            PartitionResidency::HotGpuVram
        );
        assert_eq!(
            choose_colibri_residency(25, 500, 1000, 2000),
            PartitionResidency::WarmPinnedRam
        );
        assert_eq!(
            choose_colibri_residency(2, 500, 1000, 2000),
            PartitionResidency::ColdNvmeStream
        );
    }
}
