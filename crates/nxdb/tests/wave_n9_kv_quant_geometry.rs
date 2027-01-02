// =============================================================================
// File: crates/nxdb/tests/wave_n9_kv_quant_geometry.rs
// Purpose: Integration tests for Wave W9-C (`NXH-W9-03` LastKV opt-in planner,
//          `NXH-W9-07` clean-room Trellis feasibility & loop-tax KLD lookup,
//          `NXH-W9-08` pre-peer-review R&D 3D hyperplane-sector index vs.
//          brute-force L2 k-NN and `MortonOctree3D`).
// =============================================================================

use nxdb::four_bucket_ram_guard::MIN_FREE_OS_RAM_MIB;
use nxdb::morton_octree_3d::{squared_distance_3d, Bounds3D, MortonOctree3D};
use nxdb::wave_n9_kv_quant_geometry::{
    evaluate_trellis_loop_feasibility, lookup_loop_tax_kld, plan_lastkv_opt_in, HyperplaneSectorRAndDIndex, LastKvMode,
    LastKvOptInConfig, SectorQueryConfig, TrellisLoopSpec, WaveN9Error, FLM05_RAM_FLOOR_BYTES, HYPERPLANE_COUNT,
    LASTKV_DEFAULT_ENABLED, LASTKV_FP8K_INT4V_BYTES_PER_TOK, LASTKV_FULL_BF16_BYTES_PER_TOK,
    LASTKV_PREFILL_SLOWDOWN_RANGE, LASTKV_SELECTIVE_BF16_BYTES_PER_TOK, LASTKV_VISION_REPLAY_KL_WARNING,
    LOOP_TAX_BF16CHECK_KLD, MAX_POINTS, MAX_SECTOR_SLOTS, PEER_REVIEWED, STATUS, TRELLIS_AVG_REF_BPW,
    TRELLIS_OFFICIAL_RUNTIME_CLOSED_COMMERCIAL, TRELLIS_WEIGHTS_LICENSE, TRELLIS_WEIGHTS_PER_TILE,
};
use std::collections::BTreeSet;

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_f64(&mut self, lo: f64, hi: f64) -> f64 {
        let unit = (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64);
        lo + unit * (hi - lo)
    }
}

fn brute_force_knn(points: &[(u64, [f64; 3])], query: [f64; 3], k: usize) -> Vec<u64> {
    let mut scored: Vec<(f64, u64)> = points
        .iter()
        .map(|&(id, coords)| (squared_distance_3d(coords, query), id))
        .collect();
    scored.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    scored.truncate(k.min(scored.len()));
    scored.into_iter().map(|(_, id)| id).collect()
}

// -----------------------------------------------------------------------------
// NXH-W9-03: LastKV opt-in planner
// -----------------------------------------------------------------------------

#[test]
fn lastkv_defaults_disabled_and_refuses_without_acknowledgement() {
    let default_cfg = LastKvOptInConfig::default();
    const { assert!(!LASTKV_DEFAULT_ENABLED) };
    assert!(!default_cfg.default_enabled);
    assert!(!default_cfg.opt_in_acknowledged);
    assert_eq!(plan_lastkv_opt_in(&default_cfg), Err(WaveN9Error::LastKvOptInRequired));

    let unacked_enabled = LastKvOptInConfig {
        default_enabled: true,
        opt_in_acknowledged: false,
        weights_bytes: 4_000_000_000,
        context_tokens: 4_096,
        available_os_ram_bytes: 16 * 1024 * 1024 * 1024,
        ..Default::default()
    };
    assert_eq!(
        plan_lastkv_opt_in(&unacked_enabled),
        Err(WaveN9Error::LastKvOptInRequired)
    );
}

#[test]
fn lastkv_overflow_and_input_validation() {
    let base = LastKvOptInConfig {
        opt_in_acknowledged: true,
        weights_bytes: 1_000_000,
        context_tokens: 128,
        available_os_ram_bytes: 16 * FLM05_RAM_FLOOR_BYTES,
        ..Default::default()
    };

    assert_eq!(
        plan_lastkv_opt_in(&LastKvOptInConfig {
            weights_bytes: 0,
            ..base
        }),
        Err(WaveN9Error::ZeroWeights)
    );
    assert_eq!(
        plan_lastkv_opt_in(&LastKvOptInConfig {
            context_tokens: 0,
            ..base
        }),
        Err(WaveN9Error::ZeroContextTokens)
    );
    assert_eq!(
        plan_lastkv_opt_in(&LastKvOptInConfig {
            context_tokens: u64::MAX,
            ..base
        }),
        Err(WaveN9Error::ArithmeticOverflow("full_kv_hot_bytes"))
    );
    assert_eq!(
        plan_lastkv_opt_in(&LastKvOptInConfig {
            weights_bytes: u64::MAX,
            ..base
        }),
        Err(WaveN9Error::ArithmeticOverflow("full_kv_buckets"))
    );
    assert_eq!(
        plan_lastkv_opt_in(&LastKvOptInConfig {
            cold_ssd_bytes: u64::MAX,
            ..base
        }),
        Err(WaveN9Error::ArithmeticOverflow("full_kv_buckets"))
    );
}

#[test]
fn lastkv_four_bucket_equality_ratios_and_warnings() {
    assert_eq!(FLM05_RAM_FLOOR_BYTES, 1_073_741_824);
    assert_eq!(FLM05_RAM_FLOOR_BYTES, MIN_FREE_OS_RAM_MIB * 1024 * 1024);

    let weights = 4_000_000_000u64;
    let ssm = 128_000_000u64;
    let cold_ssd = 512_000_000u64;
    let ctx = 16_384u64;

    let cfg_bf16 = LastKvOptInConfig {
        opt_in_acknowledged: true,
        mode: LastKvMode::SelectiveLayerDropBf16,
        weights_bytes: weights,
        ssm_bytes: ssm,
        cold_ssd_bytes: cold_ssd,
        context_tokens: ctx,
        available_os_ram_bytes: 16 * FLM05_RAM_FLOOR_BYTES,
        ..Default::default()
    };
    let plan_bf16 = plan_lastkv_opt_in(&cfg_bf16).expect("bf16 plan should succeed");
    assert_eq!(plan_bf16.source_ref, "Zefan-Cai/LastKV");
    assert_eq!(plan_bf16.source_license, "MIT");
    assert_eq!(plan_bf16.full_kv_bytes_per_tok, LASTKV_FULL_BF16_BYTES_PER_TOK);
    assert_eq!(
        plan_bf16.selective_bf16_bytes_per_tok,
        LASTKV_SELECTIVE_BF16_BYTES_PER_TOK
    );
    assert_eq!(
        plan_bf16.selective_fp8k_int4v_bytes_per_tok,
        LASTKV_FP8K_INT4V_BYTES_PER_TOK
    );

    for b in [
        plan_bf16.full_kv_buckets,
        plan_bf16.selective_bf16_buckets,
        plan_bf16.selective_fp8k_int4v_buckets,
        plan_bf16.selected_buckets,
    ] {
        assert_eq!(
            b.weights_bytes + b.ssm_bytes + b.hot_kv_bytes + b.cold_ssd_bytes,
            b.total_bytes
        );
        assert_eq!(b.to_kv_four_buckets().total_bytes_checked().unwrap(), b.total_bytes);
    }

    assert_eq!(plan_bf16.full_kv_buckets.hot_kv_bytes, ctx * 20_480);
    assert_eq!(plan_bf16.selective_bf16_buckets.hot_kv_bytes, ctx * 2_048);
    assert_eq!(plan_bf16.selective_fp8k_int4v_buckets.hot_kv_bytes, ctx * 792);
    assert_eq!(plan_bf16.selected_buckets, plan_bf16.selective_bf16_buckets);
    assert!((plan_bf16.bf16_drop_reduction_ratio - 10.0).abs() < 1e-12);
    assert!((plan_bf16.bf16_drop_savings_pct - 90.0).abs() < 1e-12);
    assert!((plan_bf16.fp8k_int4v_reduction_ratio - (20_480.0 / 792.0)).abs() < 1e-12);
    assert!((plan_bf16.fp8k_int4v_reduction_ratio - 25.86).abs() < 0.01);
    assert_eq!(plan_bf16.prefill_slowdown_range, LASTKV_PREFILL_SLOWDOWN_RANGE);
    assert_eq!(plan_bf16.prefill_slowdown_range, (1.81, 2.50));
    assert!(plan_bf16.vision_replay_kl_warning);
    assert_eq!(plan_bf16.vision_replay_kl_warning, LASTKV_VISION_REPLAY_KL_WARNING);
    assert!(!plan_bf16.flm05_floor_warning);
    assert_eq!(plan_bf16.flm05_spilled_to_cold_bytes, 0);
    assert_eq!(
        plan_bf16.flm05_clamped_hot_kv_bytes,
        plan_bf16.selected_buckets.hot_kv_bytes
    );

    // Tight OS RAM: leaves 1 GiB floor and spills excess hot KV.
    let tight_available = FLM05_RAM_FLOOR_BYTES + weights + ssm + 4_096;
    let tight_plan = plan_lastkv_opt_in(&LastKvOptInConfig {
        mode: LastKvMode::SelectiveLayerDropFp8KInt4V,
        available_os_ram_bytes: tight_available,
        ..cfg_bf16
    })
    .expect("tight plan should succeed with warning");
    assert!(tight_plan.flm05_floor_warning);
    assert_eq!(tight_plan.flm05_clamped_hot_kv_bytes, 4_096);
    assert_eq!(
        tight_plan.flm05_spilled_to_cold_bytes,
        tight_plan.selected_buckets.hot_kv_bytes - 4_096
    );
    assert_eq!(tight_plan.flm05_max_context_tokens, 4_096 / 792);
    assert_eq!(tight_plan.prefill_slowdown_range, (1.81, 2.50));
    assert!(tight_plan.vision_replay_kl_warning);

    // Below 1 GiB free OS RAM entirely: clamps hot KV to zero and warns.
    let breach_plan = plan_lastkv_opt_in(&LastKvOptInConfig {
        available_os_ram_bytes: FLM05_RAM_FLOOR_BYTES - 1,
        ..cfg_bf16
    })
    .expect("breach plan should clamp and warn");
    assert!(breach_plan.flm05_floor_warning);
    assert_eq!(breach_plan.flm05_clamped_hot_kv_bytes, 0);
    assert_eq!(breach_plan.flm05_max_context_tokens, 0);
    assert_eq!(
        breach_plan.flm05_spilled_to_cold_bytes,
        breach_plan.selected_buckets.hot_kv_bytes
    );
}

// -----------------------------------------------------------------------------
// NXH-W9-07: Trellis tile math & loop-tax KLD lookup
// -----------------------------------------------------------------------------

#[test]
fn trellis_rate_tile_bytes_validation_and_avg_ref_mode() {
    assert_eq!(TRELLIS_WEIGHTS_PER_TILE, 576);
    const { assert!(TRELLIS_OFFICIAL_RUNTIME_CLOSED_COMMERCIAL) };
    assert_eq!(TRELLIS_WEIGHTS_LICENSE, "Fermion-Community-1.1");

    for r in 4u8..=8 {
        let report = evaluate_trellis_loop_feasibility(&TrellisLoopSpec {
            rate_r: r,
            weight_count: 576 * 100,
            use_avg_ref_mode: false,
            reference_quant: "q4_k_m".to_string(),
        })
        .expect("valid rate");
        let expected_tile_bytes = 18 * u64::from(r);
        assert_eq!(report.tile_bytes, expected_tile_bytes);
        assert_eq!(report.tile_count, 100);
        assert_eq!(report.tile_vram_bytes, expected_tile_bytes * 100);
        assert_eq!(report.compressed_vram_bytes, expected_tile_bytes * 100);
        assert!((report.rate_bpw - 0.25 * f64::from(r)).abs() < 1e-12);
        assert_eq!(report.active_bpw, report.rate_bpw);
        assert!(report.official_runtime_closed_commercial);
        assert_eq!(report.weights_license, "Fermion-Community-1.1");
        assert!((report.reference_kld - 0.01180).abs() < 1e-12);
        assert_eq!(report.q4_k_m_baseline_bytes, (576 * 100 * 9) / 16);
        assert!(
            (report.effective_bandwidth_speedup_vs_q4_k_m
                - (report.q4_k_m_baseline_bytes as f64 / report.compressed_vram_bytes as f64))
                .abs()
                < 1e-12
        );
    }

    // Ceiling rounding for partial tile + 1.34 bpw average reference mode.
    let avg_report = evaluate_trellis_loop_feasibility(&TrellisLoopSpec {
        rate_r: 6,
        weight_count: 577,
        use_avg_ref_mode: true,
        reference_quant: "  NVFP4 ".to_string(),
    })
    .expect("avg ref report");
    assert_eq!(avg_report.tile_count, 2);
    assert_eq!(avg_report.tile_vram_bytes, 2 * 108);
    assert!((avg_report.active_bpw - TRELLIS_AVG_REF_BPW).abs() < 1e-12);
    assert_eq!(avg_report.compressed_vram_bytes, avg_report.avg_ref_vram_bytes);
    assert!((avg_report.reference_kld - 0.00238).abs() < 1e-12);

    // 1B weights: exact 1.34 bpw vs 4.5 bpw ratio ~3.358x.
    let bill_report = evaluate_trellis_loop_feasibility(&TrellisLoopSpec {
        rate_r: 5,
        weight_count: 1_000_000_000,
        use_avg_ref_mode: true,
        reference_quant: "q4_k_m".to_string(),
    })
    .expect("1B weights report");
    assert_eq!(bill_report.avg_ref_vram_bytes, 167_500_000);
    assert_eq!(bill_report.q4_k_m_baseline_bytes, 562_500_000);
    assert!((bill_report.compression_ratio_vs_q4_k_m - (4.5 / 1.34)).abs() < 1e-9);
    assert!((bill_report.effective_bandwidth_speedup_vs_q4_k_m - (4.5 / 1.34)).abs() < 1e-9);
    assert!((bill_report.compression_ratio_vs_bf16 - (16.0 / 1.34)).abs() < 1e-9);

    // Rejection of out-of-range rates, zero weights, and unknown quant profiles.
    for bad_r in [0u8, 3, 9, 255] {
        assert_eq!(
            evaluate_trellis_loop_feasibility(&TrellisLoopSpec {
                rate_r: bad_r,
                ..Default::default()
            }),
            Err(WaveN9Error::InvalidTrellisRate(bad_r))
        );
    }
    assert_eq!(
        evaluate_trellis_loop_feasibility(&TrellisLoopSpec {
            weight_count: 0,
            ..Default::default()
        }),
        Err(WaveN9Error::ZeroWeightCount)
    );
    assert!(matches!(
        evaluate_trellis_loop_feasibility(&TrellisLoopSpec {
            reference_quant: "unknown_quant".to_string(),
            ..Default::default()
        }),
        Err(WaveN9Error::UnknownLoopTaxQuant(_))
    ));
}

#[test]
fn loop_tax_kld_reference_table_matches_exact_values() {
    let expected = [
        ("nvfp4", 0.00238),
        ("q8_0", 0.00261),
        ("iq4_nl_ggml", 0.00692),
        ("q4_k_m", 0.01180),
        ("iq4_nl_bf16", 0.01474),
    ];
    assert_eq!(LOOP_TAX_BF16CHECK_KLD.len(), expected.len());
    for (name, kld) in expected {
        assert_eq!(lookup_loop_tax_kld(name), Some(kld));
        assert_eq!(lookup_loop_tax_kld(&name.to_ascii_uppercase()), Some(kld));
    }
    assert_eq!(lookup_loop_tax_kld(""), None);
    assert_eq!(lookup_loop_tax_kld("q2_k"), None);
}

// -----------------------------------------------------------------------------
// NXH-W9-08: HyperplaneSectorRAndDIndex vs brute-force and MortonOctree3D
// -----------------------------------------------------------------------------

#[test]
fn hyperplane_sector_metadata_bounds_and_determinism() {
    const { assert!(!PEER_REVIEWED) };
    const { assert!(!HyperplaneSectorRAndDIndex::PEER_REVIEWED) };
    assert_eq!(STATUS, "PRE_PEER_REVIEW_R_AND_D");
    assert_eq!(HyperplaneSectorRAndDIndex::STATUS, "PRE_PEER_REVIEW_R_AND_D");
    assert_eq!(HyperplaneSectorRAndDIndex::MAX_POINTS, MAX_POINTS);

    assert_eq!(
        HyperplaneSectorRAndDIndex::new([f64::NAN, 0.0, 0.0]).unwrap_err(),
        WaveN9Error::NonFiniteValue("hyperplane origin")
    );
    assert_eq!(
        HyperplaneSectorRAndDIndex::with_max_points([0.0; 3], 0).unwrap_err(),
        WaveN9Error::InvalidCapacity(0)
    );
    assert_eq!(
        HyperplaneSectorRAndDIndex::with_max_points([0.0; 3], MAX_POINTS + 1).unwrap_err(),
        WaveN9Error::InvalidCapacity(MAX_POINTS + 1)
    );

    let mut capped = HyperplaneSectorRAndDIndex::with_max_points([0.0; 3], 2).unwrap();
    assert_eq!(capped.status(), STATUS);
    assert!(!capped.peer_reviewed());
    capped.insert(1, [1.0, 0.2, 0.1]).unwrap();
    capped.insert(2, [1.0, 0.3, 0.1]).unwrap();
    assert_eq!(capped.insert(3, [1.0, 0.4, 0.1]), Err(WaveN9Error::CapacityExceeded(2)));
    assert_eq!(
        capped.knn_query(
            [1.0, 0.2, 0.1],
            1,
            SectorQueryConfig {
                max_bit_flips: HYPERPLANE_COUNT as u32 + 1,
                max_sectors_visited: 8,
            }
        ),
        Err(WaveN9Error::InvalidSectorExpansion)
    );
    assert_eq!(
        capped.knn_query(
            [1.0, 0.2, 0.1],
            1,
            SectorQueryConfig {
                max_bit_flips: 1,
                max_sectors_visited: 0,
            }
        ),
        Err(WaveN9Error::InvalidSectorExpansion)
    );
    assert_eq!(
        capped.knn_query(
            [1.0, 0.2, 0.1],
            1,
            SectorQueryConfig {
                max_bit_flips: 1,
                max_sectors_visited: MAX_SECTOR_SLOTS + 1,
            }
        ),
        Err(WaveN9Error::InvalidSectorExpansion)
    );

    // Insertion-order independence & exact tie-breaking by point_id.
    let pts = [
        (30u64, [1.0, 0.5, 0.25]),
        (10u64, [1.0, 0.5, 0.25]),
        (20u64, [1.0, 0.5, 0.25]),
        (40u64, [-1.0, -0.5, -0.25]),
        (50u64, [0.5, 1.0, 0.25]),
    ];
    let mut fwd = HyperplaneSectorRAndDIndex::new([0.0; 3]).unwrap();
    let mut rev = HyperplaneSectorRAndDIndex::new([0.0; 3]).unwrap();
    for &(id, c) in &pts {
        fwd.insert(id, c).unwrap();
    }
    for &(id, c) in pts.iter().rev() {
        rev.insert(id, c).unwrap();
    }
    let cfg = SectorQueryConfig {
        max_bit_flips: 2,
        max_sectors_visited: 8,
    };
    let r1 = fwd.knn_query([1.0, 0.5, 0.25], 4, cfg).unwrap();
    let r2 = rev.knn_query([1.0, 0.5, 0.25], 4, cfg).unwrap();
    assert_eq!(r1, r2);
    assert_eq!(r1.status, STATUS);
    assert!(!r1.peer_reviewed);
    assert_eq!(
        r1.hits.iter().map(|h| h.point_id).collect::<Vec<_>>(),
        vec![10, 20, 30, 50]
    );
}

#[test]
fn hyperplane_sector_head_to_head_vs_brute_force_and_morton_octree() {
    let mut rng = XorShift64(0xD1B5_4A32_D192_ED03);
    let bounds = Bounds3D::new([-1.0, -1.0, -1.0], [1.0, 1.0, 1.0]).unwrap();
    let n_points = 2_048usize;
    let n_queries = 64usize;
    let k = 10usize;

    let mut points = Vec::with_capacity(n_points);
    let mut morton = MortonOctree3D::with_max_points(bounds, n_points).unwrap();
    let mut hp = HyperplaneSectorRAndDIndex::with_bounds_midpoint(bounds, n_points).unwrap();

    // Normalized spherical-shell points with small radial jitter (natural regime for angular hyperplanes).
    for id in 0..n_points as u64 {
        let mut x = rng.next_f64(-1.0, 1.0);
        let mut y = rng.next_f64(-1.0, 1.0);
        let mut z = rng.next_f64(-1.0, 1.0);
        let norm = (x * x + y * y + z * z).sqrt().max(1e-6);
        let radius = rng.next_f64(0.85, 0.99);
        x = (x / norm) * radius;
        y = (y / norm) * radius;
        z = (z / norm) * radius;
        let coords = [x, y, z];
        points.push((id, coords));
        morton.insert(id, coords).unwrap();
        hp.insert(id, coords).unwrap();
    }

    assert!(hp.active_sector_count() <= 48);

    let queries: Vec<[f64; 3]> = (0..n_queries)
        .map(|_| {
            let mut x = rng.next_f64(-1.0, 1.0);
            let mut y = rng.next_f64(-1.0, 1.0);
            let mut z = rng.next_f64(-1.0, 1.0);
            let norm = (x * x + y * y + z * z).sqrt().max(1e-6);
            let radius = rng.next_f64(0.85, 0.99);
            x = (x / norm) * radius;
            y = (y / norm) * radius;
            z = (z / norm) * radius;
            [x, y, z]
        })
        .collect();

    // Verify MortonOctree3D matches brute-force with 100.0% exact recall.
    let brute_results: Vec<Vec<u64>> = queries.iter().map(|&q| brute_force_knn(&points, q, k)).collect();
    let mut morton_exact_hits = 0usize;
    for (q, expected) in queries.iter().zip(&brute_results) {
        let got: Vec<u64> = morton
            .knn_query(*q, k)
            .unwrap()
            .into_iter()
            .map(|h| h.point_id)
            .collect();
        assert_eq!(&got, expected);
        morton_exact_hits += got.len();
    }
    let morton_recall = morton_exact_hits as f64 / (n_queries * k) as f64;
    let morton_node_count = morton.node_count();
    let morton_leaf_count = morton.leaf_count();

    println!(
        "[W9-08 bench] N={n_points} Q={n_queries} k={k} active_sectors={} morton_nodes={morton_node_count} morton_leaves={morton_leaf_count} morton_max_depth={} morton_recall={:.4}",
        hp.active_sector_count(),
        morton.max_depth(),
        morton_recall
    );
    println!(
        "[W9-08 note] MortonOctree3D does not expose an internal per-query visited-node counter; reporting hp_visited_sectors/morton_nodes and hp_visited_points/N honestly."
    );

    let mut prev_recall = -1.0_f64;
    let mut prev_visited_ratio = -1.0_f64;

    for max_bit_flips in [0u32, 1, 2, 3, 9] {
        let cfg = SectorQueryConfig {
            max_bit_flips,
            max_sectors_visited: MAX_SECTOR_SLOTS,
        };
        let mut total_overlap = 0usize;
        let mut total_visited_pts = 0usize;
        let mut total_visited_sectors = 0usize;

        for (q, expected) in queries.iter().zip(&brute_results) {
            let report = hp.knn_query(*q, k, cfg).unwrap();
            assert!(!report.peer_reviewed);
            assert_eq!(report.status, STATUS);
            assert!(!report.expansion_truncated);
            assert!(report.visited_sectors <= cfg.max_sectors_visited);

            let truth: BTreeSet<u64> = expected.iter().copied().collect();
            let overlap = report.hits.iter().filter(|h| truth.contains(&h.point_id)).count();
            total_overlap += overlap;
            total_visited_pts += report.visited_points;
            total_visited_sectors += report.visited_sectors;

            if max_bit_flips == 9 {
                let got_ids: Vec<u64> = report.hits.iter().map(|h| h.point_id).collect();
                assert_eq!(&got_ids, expected);
            }
        }

        let recall = total_overlap as f64 / (n_queries * k) as f64;
        let visited_pt_ratio = total_visited_pts as f64 / (n_queries * n_points) as f64;
        let visited_sector_ratio = total_visited_sectors as f64 / (n_queries * hp.active_sector_count()) as f64;
        let visited_sectors_vs_morton_nodes = total_visited_sectors as f64 / (n_queries * morton_node_count) as f64;

        println!(
            "[W9-08] flips={max_bit_flips} recall={recall:.4} visited_pt_ratio_vs_brute={visited_pt_ratio:.4} visited_sector_ratio={visited_sector_ratio:.4} hp_sectors_vs_morton_nodes={visited_sectors_vs_morton_nodes:.4}"
        );

        assert!(recall >= prev_recall - 1e-12);
        assert!(visited_pt_ratio >= prev_visited_ratio - 1e-12);
        prev_recall = recall;
        prev_visited_ratio = visited_pt_ratio;

        if max_bit_flips == 9 {
            assert!((recall - 1.0).abs() < 1e-12);
            assert!((visited_pt_ratio - 1.0).abs() < 1e-12);
        }
    }

    // Verify hard `max_sectors_visited` cap triggers truncation cleanly.
    let truncated = hp
        .knn_query(
            queries[0],
            k,
            SectorQueryConfig {
                max_bit_flips: 9,
                max_sectors_visited: 4,
            },
        )
        .unwrap();
    assert!(truncated.expansion_truncated);
    assert_eq!(truncated.visited_sectors, 4);
    assert!(truncated.visited_point_ratio < 0.25);
}
