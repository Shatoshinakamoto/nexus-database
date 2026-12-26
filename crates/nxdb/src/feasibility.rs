// =============================================================================
// File: crates/nxdb/src/feasibility.rs
// Purpose: Physics bounds for running a model from a database-shaped store
//          (plan row NXDB-1). The owner asked whether split database files
//          can make 671B-class models "virtually immediate" on low-end
//          devices. This module answers with arithmetic instead of hope:
//          per-token time can never beat the larger of (a) the FLOPs the
//          active weights need and (b) the bytes those weights must move,
//          from RAM at memory bandwidth and from disk at storage bandwidth.
//          Routing (MoE experts, category partitions) shrinks the *active*
//          bytes; it cannot make bytes that must be read free.
// Inputs:  `ModelShape`, `Machine` (operator JSON or presets).
// Outputs: `Bound` (seconds per token, tokens/s, which resource binds).
// Trust boundaries: operator-supplied numbers; validated (finite, > 0).
// Security controls: input validation (CWE-20, CWE-1284); no I/O.
// Dependencies: serde only.
// =============================================================================

use serde::{Deserialize, Serialize};

/// Shape of the model as far as per-token cost is concerned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelShape {
    pub name: String,
    /// Parameters read for every token (attention, embeddings row, norms,
    /// shared experts, dense layers).
    pub always_params: f64,
    /// Routed parameters read per token (top-k experts). 0 for dense models.
    pub routed_active_params: f64,
    /// All routed parameters stored (all experts). 0 for dense models.
    pub routed_total_params: f64,
    /// Stored bytes per parameter (Q4_K ~0.5625, Q8_0 ~1.0625, bf16 2.0,
    /// ternary 1.58-bit ~0.2).
    pub bytes_per_param: f64,
}

/// The machine the model runs on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Machine {
    pub name: String,
    /// RAM (or VRAM) the model may use, bytes.
    pub model_ram_bytes: f64,
    /// Sustained memory read bandwidth, GB/s (10^9 B/s).
    pub mem_bw_gb_s: f64,
    /// Sustained storage read bandwidth, MB/s, for expert/partition reads.
    pub storage_mb_s: f64,
    /// Effective dense compute, GFLOP/s (what kernels really reach).
    pub gflops: f64,
}

/// How the routed weights hit the RAM cache.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheModel {
    /// Every expert equally likely: hit rate = share of experts that fit.
    Uniform,
    /// Caller-measured hit rate (0..=1) from a real routing trace.
    Measured(f64),
}

/// Result of `bound`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bound {
    pub model: String,
    pub machine: String,
    pub always_bytes: f64,
    pub routed_bytes_per_token: f64,
    pub ram_for_experts_bytes: f64,
    pub expert_hit_rate: f64,
    /// Tokens served by one pass over the weights (1 = plain batch-1 decode).
    pub tokens_per_pass: f64,
    pub compute_s: f64,
    pub ram_read_s: f64,
    pub storage_read_s: f64,
    /// Optimistic: compute, RAM and disk fully overlapped (max of the three).
    pub best_case_s_per_token: f64,
    /// Pessimistic: no overlap (sum).
    pub no_overlap_s_per_token: f64,
    pub best_case_tokens_per_s: f64,
    /// "compute", "memory", "storage" or "does_not_fit".
    pub bound_by: String,
    pub notes: Vec<String>,
}

fn pos(x: f64) -> bool {
    x.is_finite() && x > 0.0
}
fn nonneg(x: f64) -> bool {
    x.is_finite() && x >= 0.0
}

/// Computes the per-token lower bound with one token per weight pass.
///
/// Same as [`bound_with`] with `tokens_per_pass = 1.0`.
pub fn bound(m: &ModelShape, hw: &Machine, cache: CacheModel) -> Result<Bound, String> {
    bound_with(m, hw, cache, 1.0)
}

/// Largest accepted `tokens_per_pass`. Batches, accepted speculative runs and
/// parallel diffusion-LM steps beyond this are outside what the simple model
/// below describes (attention and KV reads start to dominate).
pub const MAX_TOKENS_PER_PASS: f64 = 64.0;

/// Computes the per-token lower bound when one read of the weights serves
/// `tokens_per_pass` tokens.
///
/// `tokens_per_pass` (1.0..=64.0) covers every proven way of getting more than
/// one token out of one pass over the weights: batching concurrent requests
/// (agents, swarm members), the mean accepted length of speculative decoding,
/// multi-token prediction heads, and tokens committed per step by a diffusion
/// language model. It divides the always-resident weight reads only:
/// * compute is not divided (every token still costs 2 FLOPs per active
///   parameter; speculative verification costs even more);
/// * routed (MoE expert) bytes are not divided, because different tokens in a
///   pass usually pick different experts. That is pessimistic for skewed
///   routers; a measured trace (NXDB-PC-3) replaces it.
///
/// Assumptions (stated so nobody reads more into the number than it holds):
/// * decode, batch 1, one token at a time; prompt prefill not included;
/// * 2 FLOPs per active parameter per token; attention over long context
///   adds more and is ignored here (so the bound is optimistic);
/// * `always` weights must be resident; if they do not fit, the model does
///   not run at interactive speed at all (`does_not_fit`);
/// * routed bytes not in the RAM cache stream from storage at `storage_mb_s`.
///
/// Errors: a message if any number is not finite / out of range.
pub fn bound_with(m: &ModelShape, hw: &Machine, cache: CacheModel, tokens_per_pass: f64) -> Result<Bound, String> {
    // SECURITY: range check before use; NaN/inf or huge values would make the
    // report meaningless rather than unsafe, but the CLI takes this from a user (CWE-20).
    if !(tokens_per_pass.is_finite() && (1.0..=MAX_TOKENS_PER_PASS).contains(&tokens_per_pass)) {
        return Err(format!("tokens_per_pass must be within 1..={MAX_TOKENS_PER_PASS}"));
    }
    if !(pos(m.always_params)
        && nonneg(m.routed_active_params)
        && nonneg(m.routed_total_params)
        && pos(m.bytes_per_param))
    {
        return Err("model numbers must be finite; always_params and bytes_per_param > 0".into());
    }
    if m.routed_active_params > m.routed_total_params {
        return Err("routed_active_params cannot exceed routed_total_params".into());
    }
    if !(pos(hw.model_ram_bytes) && pos(hw.mem_bw_gb_s) && pos(hw.storage_mb_s) && pos(hw.gflops)) {
        return Err("machine numbers must be finite and > 0".into());
    }
    let mut notes = Vec::new();
    let always_bytes = m.always_params * m.bytes_per_param;
    let routed_total_bytes = m.routed_total_params * m.bytes_per_param;
    let routed_tok = m.routed_active_params * m.bytes_per_param;
    let ram_left = (hw.model_ram_bytes - always_bytes).max(0.0);
    let fits_always = always_bytes <= hw.model_ram_bytes;
    if let CacheModel::Measured(h) = cache {
        // Checked for every model, and said when it changes nothing.
        if !(h.is_finite() && (0.0..=1.0).contains(&h)) {
            return Err("measured hit rate must be within 0..=1".into());
        }
        if routed_total_bytes <= 0.0 {
            notes.push("the hit rate was not used: this model has no routed experts".into());
        }
    }
    let hit = match cache {
        _ if routed_total_bytes <= 0.0 => 1.0,
        CacheModel::Uniform => (ram_left / routed_total_bytes).min(1.0),
        CacheModel::Measured(h) => h,
    };
    let active = m.always_params + m.routed_active_params;
    let compute_s = 2.0 * active / (hw.gflops * 1e9);
    // One pass over the always-resident weights serves `tokens_per_pass` tokens.
    let ram_read_s = (always_bytes / tokens_per_pass + routed_tok * hit) / (hw.mem_bw_gb_s * 1e9);
    let storage_read_s = routed_tok * (1.0 - hit) / (hw.storage_mb_s * 1e6);
    let mut best = compute_s.max(ram_read_s).max(storage_read_s);
    let mut sum = compute_s + ram_read_s + storage_read_s;
    let mut bound_by = if best == storage_read_s && storage_read_s > 0.0 {
        "storage"
    } else if best == ram_read_s {
        "memory"
    } else {
        "compute"
    }
    .to_string();
    if !fits_always {
        // The always-needed weights alone stream from disk every token.
        let extra = (always_bytes - hw.model_ram_bytes) / tokens_per_pass / (hw.storage_mb_s * 1e6);
        best += extra;
        sum += extra;
        bound_by = "does_not_fit".into();
        notes.push(format!(
            "always-needed weights ({:.1} GB) exceed model RAM ({:.1} GB); {:.1} GB re-read from disk per token",
            always_bytes / 1e9,
            hw.model_ram_bytes / 1e9,
            (always_bytes - hw.model_ram_bytes) / 1e9
        ));
    }
    if matches!(cache, CacheModel::Uniform) && m.routed_total_params > 0.0 {
        notes.push(
            "uniform expert routing assumed; real routers are skewed, so a measured hit rate is usually higher".into(),
        );
    }
    if tokens_per_pass > 1.0 {
        notes.push(format!(
            "{tokens_per_pass} tokens per weight pass: always-resident reads divided, compute and routed expert reads not"
        ));
    }
    notes.push("decode only, attention cost over long context ignored: this is a lower bound on time".into());
    Ok(Bound {
        model: m.name.clone(),
        machine: hw.name.clone(),
        always_bytes,
        routed_bytes_per_token: routed_tok,
        ram_for_experts_bytes: ram_left,
        expert_hit_rate: hit,
        tokens_per_pass,
        compute_s,
        ram_read_s,
        storage_read_s,
        best_case_s_per_token: best,
        no_overlap_s_per_token: sum,
        best_case_tokens_per_s: 1.0 / best,
        bound_by,
        notes,
    })
}

/// Built-in model presets. Numbers are derived from public configs; the
/// derivation is in the comment of each entry and in docs/research.
pub fn model_preset(name: &str, bytes_per_param: f64) -> Option<ModelShape> {
    match name {
        // DeepSeek-V3/R1: 671B total, 37B active. Routed experts: 58 MoE
        // layers x 256 experts x (3 x 7168 x 2048) = 653B stored; 8 active
        // per layer = 20.4B per token. Always = 37B - 20.4B = 16.6B.
        "deepseek-v3" => Some(ModelShape {
            name: "deepseek-v3-671b".into(),
            always_params: 16.6e9,
            routed_active_params: 20.4e9,
            routed_total_params: 653.0e9,
            bytes_per_param,
        }),
        // TwIL-8B (Granite 4.2 8B, dense): 8.79B parameters, all read per token.
        "twil-8b" => Some(ModelShape {
            name: "twil-8b".into(),
            always_params: 8.79e9,
            routed_active_params: 0.0,
            routed_total_params: 0.0,
            bytes_per_param,
        }),
        _ => None,
    }
}

/// Built-in machine presets (typical, not measured; replace with
/// `nexus-fit --hardware` / `nxdb probe` numbers for real decisions).
pub fn machine_preset(name: &str) -> Option<Machine> {
    match name {
        // 16 GB laptop: ~10 GB usable for the model, dual-channel DDR4 ~40 GB/s
        // sustained, PCIe 3 NVMe ~3,000 MB/s, ~150 GFLOP/s effective CPU.
        "low-end-laptop" => Some(Machine {
            name: "low-end-laptop".into(),
            model_ram_bytes: 10e9,
            mem_bw_gb_s: 40.0,
            storage_mb_s: 3_000.0,
            gflops: 150.0,
        }),
        // Owner-class desktop: Ryzen 9 5900X, 64 GB DDR4 (~48 GB for model),
        // ~45 GB/s measured class, PCIe 4 NVMe ~6,000 MB/s, ~400 GFLOP/s.
        "desktop-5900x" => Some(Machine {
            name: "desktop-5900x".into(),
            model_ram_bytes: 48e9,
            mem_bw_gb_s: 45.0,
            storage_mb_s: 6_000.0,
            gflops: 400.0,
        }),
        // 24 GB consumer GPU, ~900 GB/s VRAM, weights beyond VRAM over PCIe 4
        // x16 (~25,000 MB/s), ~80 TFLOP/s effective fp16.
        "gpu-24gb" => Some(Machine {
            name: "gpu-24gb".into(),
            model_ram_bytes: 22e9,
            mem_bw_gb_s: 900.0,
            storage_mb_s: 25_000.0,
            gflops: 80_000.0,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deepseek_on_low_end_is_storage_bound_and_slow() {
        let m = model_preset("deepseek-v3", 0.5625).unwrap();
        let hw = machine_preset("low-end-laptop").unwrap();
        let b = bound(&m, &hw, CacheModel::Uniform).unwrap();
        assert_eq!(b.bound_by, "storage");
        // 20.4e9 * 0.5625 = 11.5 GB per token, ~0.1% cached, at 3 GB/s ~ 3.8 s.
        assert!(b.best_case_s_per_token > 3.0 && b.best_case_s_per_token < 4.5, "{b:?}");
        assert!(b.best_case_tokens_per_s < 0.5);
    }

    #[test]
    fn measured_hit_rate_helps_but_physics_remains() {
        let m = model_preset("deepseek-v3", 0.5625).unwrap();
        let hw = machine_preset("low-end-laptop").unwrap();
        let b = bound(&m, &hw, CacheModel::Measured(0.9)).unwrap();
        // Even 90% hits leaves 1.15 GB/token from disk: ~0.38 s.
        assert!(b.storage_read_s > 0.3);
    }

    #[test]
    fn twil_on_laptop_is_memory_bound() {
        let m = model_preset("twil-8b", 0.5625).unwrap();
        let hw = machine_preset("low-end-laptop").unwrap();
        let b = bound(&m, &hw, CacheModel::Uniform).unwrap();
        assert_eq!(b.bound_by, "memory");
        assert!(
            b.best_case_tokens_per_s > 5.0 && b.best_case_tokens_per_s < 12.0,
            "{b:?}"
        );
    }

    #[test]
    fn does_not_fit_is_reported() {
        let m = model_preset("twil-8b", 2.0).unwrap(); // bf16 17.6 GB
        let hw = machine_preset("low-end-laptop").unwrap();
        let b = bound(&m, &hw, CacheModel::Uniform).unwrap();
        assert_eq!(b.bound_by, "does_not_fit");
    }

    #[test]
    fn rejects_bad_numbers() {
        let mut m = model_preset("twil-8b", 0.5625).unwrap();
        let hw = machine_preset("low-end-laptop").unwrap();
        m.bytes_per_param = f64::NAN;
        assert!(bound(&m, &hw, CacheModel::Uniform).is_err());
        let m = model_preset("deepseek-v3", 0.5625).unwrap();
        assert!(bound(&m, &hw, CacheModel::Measured(1.5)).is_err());
    }

    /// B7 of the findings of 2026-12-22: a hit rate for a model without experts was neither checked nor mentioned.
    #[test]
    fn hit_rate_is_checked_and_noted_for_dense_models() {
        let m = model_preset("twil-8b", 0.5625).unwrap();
        let hw = machine_preset("low-end-laptop").unwrap();
        for wrong in [7.0, -0.1, f64::NAN] {
            assert!(bound(&m, &hw, CacheModel::Measured(wrong)).is_err(), "{wrong}");
        }
        let b = bound(&m, &hw, CacheModel::Measured(0.1)).unwrap();
        assert!(b.notes.iter().any(|n| n.contains("not used")), "{:?}", b.notes);
        let plain = bound(&m, &hw, CacheModel::Uniform).unwrap();
        assert_eq!(b.best_case_s_per_token, plain.best_case_s_per_token);
        assert!(!plain.notes.iter().any(|n| n.contains("not used")));
    }

    #[test]
    fn tokens_per_pass_moves_dense_model_to_compute_bound() {
        // Batching 4 agents (or 4 accepted speculative tokens) divides the
        // weight reads, so an 8B Q4 model on the laptop stops being memory
        // bound and hits the compute ceiling instead: the gain is capped.
        let m = model_preset("twil-8b", 0.5625).unwrap();
        let hw = machine_preset("low-end-laptop").unwrap();
        let one = bound(&m, &hw, CacheModel::Uniform).unwrap();
        let four = bound_with(&m, &hw, CacheModel::Uniform, 4.0).unwrap();
        assert_eq!(four.bound_by, "compute");
        assert!(four.ram_read_s < one.ram_read_s / 3.9);
        assert_eq!(four.compute_s, one.compute_s);
        assert!(
            four.best_case_tokens_per_s < 1.2 * one.best_case_tokens_per_s,
            "{four:?}"
        );
    }

    #[test]
    fn tokens_per_pass_does_not_divide_routed_reads() {
        let m = model_preset("deepseek-v3", 0.5625).unwrap();
        let hw = machine_preset("desktop-5900x").unwrap();
        let one = bound(&m, &hw, CacheModel::Uniform).unwrap();
        let eight = bound_with(&m, &hw, CacheModel::Uniform, 8.0).unwrap();
        assert_eq!(eight.storage_read_s, one.storage_read_s);
        assert_eq!(eight.bound_by, "storage");
    }

    #[test]
    fn tokens_per_pass_range_checked() {
        let m = model_preset("twil-8b", 0.5625).unwrap();
        let hw = machine_preset("low-end-laptop").unwrap();
        for bad in [0.0, 0.5, 65.0, f64::NAN, f64::INFINITY] {
            assert!(bound_with(&m, &hw, CacheModel::Uniform, bad).is_err(), "{bad}");
        }
    }
}
