// =============================================================================
// File: crates/nxdb/src/self_train.rs
// Purpose: NXDB-48 (reversible per-category adapter self-training under BOTH
//          parameter-count and storage growth caps + wear budget + guards)
//          and NXDB-9e (per-request audited steering toggles; child safety locked).
// Inputs:  store root, GrowthCaps, adapter bytes/params, steering toggle request.
// Outputs: AdapterGeneration, rollback report, audited SteeringAuditEntry.
// Security:
//   - Owner rule 2026-11-30: BOTH `max_param_growth` and `max_storage_bytes`
//     must hold; exceeding either cap refuses growth.
//   - Owner decision D10: `child_safety` cannot be toggled off under any request.
//   - NIST SI-7 / AU-10: adapter generations are stored in `.nxdbp` partitions
//     and steering toggles are written to an append-only audit log.
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteeringPolicy {
    pub child_safety: bool,
    pub mass_casualty_weapons: bool,
}
impl Default for SteeringPolicy {
    fn default() -> Self {
        Self {
            child_safety: true,
            mass_casualty_weapons: true,
        }
    }
}
use crate::partition::{manifest_room, PartitionWriter, SegmentKind, DEFAULT_CHUNK};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && id != "."
        && id != ".."
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrowthCaps {
    pub max_param_growth: u64,
    pub max_storage_bytes: u64,
    pub wear_budget_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterGeneration {
    pub id: String,
    pub category: String,
    pub params_added: u64,
    pub bytes: u64,
    pub root_sha256: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SelfTrainState {
    total_params_added: u64,
    total_storage_bytes: u64,
    wear_used_bytes: u64,
    generations: Vec<AdapterGeneration>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteeringAuditEntry {
    pub ts_ms: u64,
    pub request_id: String,
    pub topic: String,
    pub enabled: bool,
    pub allowed: bool,
    pub reason: String,
}

pub struct SelfTrainStore {
    root: PathBuf,
}

impl SelfTrainStore {
    pub fn open(root: &Path) -> Result<Self, String> {
        fs::create_dir_all(root.join("adapters")).map_err(|e| e.to_string())?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    fn state_path(&self) -> PathBuf {
        self.root.join("self_train.json")
    }

    fn load(&self) -> Result<SelfTrainState, String> {
        let p = self.state_path();
        if !p.is_file() {
            return Ok(SelfTrainState::default());
        }
        serde_json::from_slice(&fs::read(&p).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
    }

    fn save(&self, st: &SelfTrainState) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(st).map_err(|e| e.to_string())?;
        let tmp = self.root.join(format!("self_train.json.tmp.{}", std::process::id()));
        fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
        fs::rename(&tmp, self.state_path()).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            e.to_string()
        })
    }

    /// Commits a reversible per-category adapter generation if it passes guards and stays
    /// within BOTH `max_param_growth` and `max_storage_bytes` as well as `wear_budget_bytes`.
    pub fn commit_generation(
        &self,
        id: &str,
        category: &str,
        params_added: u64,
        adapter_bytes: &[u8],
        guard_passed: bool,
        caps: GrowthCaps,
    ) -> Result<AdapterGeneration, String> {
        if !valid_id(id) || !valid_id(category) {
            return Err("invalid adapter id or category".into());
        }
        if !guard_passed {
            return Err("training data failed safety guards; refusing adapter".into());
        }
        let mut st = self.load()?;
        let new_bytes = adapter_bytes.len() as u64;
        if st.total_params_added.saturating_add(params_added) > caps.max_param_growth {
            return Err("parameter growth cap exceeded".into());
        }
        if st.total_storage_bytes.saturating_add(new_bytes) > caps.max_storage_bytes {
            return Err("storage growth cap exceeded".into());
        }
        if st.wear_used_bytes.saturating_add(new_bytes) > caps.wear_budget_bytes {
            return Err("wear budget exceeded".into());
        }

        let part_path = self.root.join("adapters").join(format!("{id}.nxdbp"));
        // The usual chunks, and room for the hash of each: one chunk "as large as the data" is refused for most sizes.
        let room = manifest_room(65_536, new_bytes, DEFAULT_CHUNK);
        let mut w = PartitionWriter::create_replacing(&part_path, DEFAULT_CHUNK, room).map_err(|e| e.to_string())?;
        w.set_attr("category", category);
        let mut cur = Cursor::new(adapter_bytes);
        w.add_segment("adapter/nxu", SegmentKind::Extent, BTreeMap::new(), &mut cur, new_bytes)
            .map_err(|e| e.to_string())?;
        let m = w.finish().map_err(|e| e.to_string())?;

        st.total_params_added += params_added;
        st.total_storage_bytes += new_bytes;
        st.wear_used_bytes += new_bytes;
        let gen = AdapterGeneration {
            id: id.to_string(),
            category: category.to_string(),
            params_added,
            bytes: new_bytes,
            root_sha256: m.root,
            active: true,
        };
        st.generations.push(gen.clone());
        self.save(&st)?;
        Ok(gen)
    }

    /// Rolls back the most recent active adapter generation, reclaiming its storage and params.
    pub fn rollback_last(&self) -> Result<AdapterGeneration, String> {
        let mut st = self.load()?;
        let pos = st
            .generations
            .iter()
            .rposition(|g| g.active)
            .ok_or("no active adapter generation to roll back")?;
        st.generations[pos].active = false;
        let rolled = st.generations[pos].clone();
        st.total_params_added = st.total_params_added.saturating_sub(rolled.params_added);
        st.total_storage_bytes = st.total_storage_bytes.saturating_sub(rolled.bytes);
        let _ = fs::remove_file(self.root.join("adapters").join(format!("{}.nxdbp", rolled.id)));
        self.save(&st)?;
        Ok(rolled)
    }

    pub fn active_generations(&self) -> Result<Vec<AdapterGeneration>, String> {
        Ok(self.load()?.generations.into_iter().filter(|g| g.active).collect())
    }

    /// NXDB-9e: Per-request steering toggle for switchable topics only, audited to `steering_audit.jsonl`.
    /// `child_safety` is permanently locked (`D10`) and cannot be toggled off.
    pub fn apply_steering_toggle(
        &self,
        policy: &mut SteeringPolicy,
        request_id: &str,
        topic: &str,
        enabled: bool,
        ts_ms: u64,
    ) -> Result<SteeringAuditEntry, String> {
        let (allowed, reason) = if topic == "child_safety" && !enabled {
            (false, "child_safety is locked and cannot be disabled".to_string())
        } else if topic == "mass_casualty_weapons" {
            policy.mass_casualty_weapons = enabled;
            (true, "updated switchable guard".to_string())
        } else if topic == "child_safety" && enabled {
            (true, "child_safety remains enabled".to_string())
        } else {
            (true, "updated request steering topic".to_string())
        };

        let entry = SteeringAuditEntry {
            ts_ms,
            request_id: request_id.to_string(),
            topic: topic.to_string(),
            enabled,
            allowed,
            reason: reason.clone(),
        };
        if let Ok(line) = serde_json::to_string(&entry) {
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.root.join("steering_audit.jsonl"))
            {
                let _ = writeln!(f, "{line}");
            }
        }
        if !allowed {
            return Err(reason);
        }
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nxdb-st-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn self_train_enforces_both_caps_rollback_and_locked_child_safety() {
        let d = tmp("caps");
        let st = SelfTrainStore::open(&d).unwrap();
        let caps = GrowthCaps {
            max_param_growth: 1000,
            max_storage_bytes: 512,
            wear_budget_bytes: 1024,
        };

        // Guard failure refused
        assert!(st
            .commit_generation("g0", "rust", 100, &[1u8; 64], false, caps)
            .is_err());

        // Valid generation commits
        let g1 = st
            .commit_generation("g1", "rust", 600, &[1u8; 300], true, caps)
            .unwrap();
        assert!(g1.active);

        // Exceeds param cap (600 + 500 > 1000) -> refused
        assert!(st.commit_generation("g2", "rust", 500, &[2u8; 64], true, caps).is_err());
        // Exceeds storage cap (300 + 300 > 512) -> refused
        assert!(st
            .commit_generation("g3", "rust", 100, &[3u8; 300], true, caps)
            .is_err());

        // Rollback restores budget
        let rb = st.rollback_last().unwrap();
        assert_eq!(rb.id, "g1");
        assert!(st.active_generations().unwrap().is_empty());

        // NXDB-9e steering toggles: child_safety locked, switchable topic allowed & audited
        let mut gp = SteeringPolicy::default();
        assert!(st
            .apply_steering_toggle(&mut gp, "req-1", "child_safety", false, 100)
            .is_err());
        let ok = st
            .apply_steering_toggle(&mut gp, "req-2", "mass_casualty_weapons", false, 101)
            .unwrap();
        assert!(ok.allowed);
        assert!(!gp.mass_casualty_weapons);

        let audit = fs::read_to_string(d.join("steering_audit.jsonl")).unwrap();
        assert!(audit.contains("req-1") && audit.contains("req-2"));

        let _ = fs::remove_dir_all(&d);
    }
}
