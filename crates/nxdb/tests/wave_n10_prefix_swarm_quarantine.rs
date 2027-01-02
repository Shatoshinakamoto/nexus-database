// =============================================================================
// File: crates/nxdb/tests/wave_n10_prefix_swarm_quarantine.rs
// Purpose: Integration tests for Wave N10 (`NXH-W9-01` shared-prefix swarm
//          4-bucket KV page planner, `NXH-W9-05` paired `pass@1` compression
//          gate, and `NXH-W8-12` `OpenLifeQuarantineLedger`).
// =============================================================================

use nxdb::four_bucket_ram_guard::MIN_FREE_OS_RAM_MIB;
use nxdb::wave_n10_prefix_swarm_quarantine::{
    evaluate_paired_compression_gate, plan_shared_prefix_swarm_cache, CompressionGateDisposition, EscrowReceiptInput,
    KvQuantFormat, OpenLifeAgentState, OpenLifeAuditKind, OpenLifePolicy, OpenLifeQuarantineLedger,
    OutboundBlockReason, PairedCompressionGateConfig, PairedCompressionTask, SharedPrefixSwarmSpec, SwarmAgentRole,
    SwarmLaneDecision, WaveN10Error, BLOOD_MIN_PATCHED_VERSION, COMPRESSION_GATE_SCHEMA, FLM05_RAM_FLOOR_BYTES,
    GENESIS_HASH_HEX, MAX_PAIRED_TASKS, OPENLIFE_DEFAULT_ENABLED, OPENLIFE_LEDGER_SCHEMA, SHARED_PREFIX_PLAN_SCHEMA,
    STATUS_PAUSED_NEEDS_HUMAN, STATUS_STOPPED_BUDGET_EXHAUSTED, UNSOLICITED_QUARANTINED_TAG,
};
use serde_json::Value;

const SIG_64_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SIG_128_HEX: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn base_swarm_spec() -> SharedPrefixSwarmSpec {
    SharedPrefixSwarmSpec {
        agent_count: 16,
        model_params_billions: 4.0,
        roles: vec![
            SwarmAgentRole::WebBrowse,
            SwarmAgentRole::WebCrawl,
            SwarmAgentRole::VideoAnalysis,
            SwarmAgentRole::TranscriptPull,
            SwarmAgentRole::Research,
        ],
        weights_bytes: 2_500_000_000,
        ssm_bytes_per_agent: 16_000_000,
        cold_ssd_bytes: 256_000_000,
        shared_prefix_tokens: 4_000,
        per_agent_suffix_tokens: 512,
        page_tokens: 64,
        kv_bytes_per_token: 4_096,
        kv_quant: KvQuantFormat::Fp8E4m3,
        exact_quote_rag: true,
        available_os_ram_bytes: 16 * FLM05_RAM_FLOOR_BYTES,
    }
}

fn paired_task(id: &str, base_tok: u64, comp_tok: u64, base_ok: bool, comp_ok: bool) -> PairedCompressionTask {
    PairedCompressionTask {
        task_id: id.to_string(),
        baseline_tokens: Some(base_tok),
        compressed_tokens: Some(comp_tok),
        baseline_pass_at_1: Some(base_ok),
        compressed_pass_at_1: Some(comp_ok),
    }
}

// -----------------------------------------------------------------------------
// NXH-W9-01: Shared-prefix multi-agent swarm 4-bucket KV page planner
// -----------------------------------------------------------------------------

#[test]
fn swarm_planner_valid_bounds_honest_four_buckets_and_duplicate_comparison() {
    assert_eq!(FLM05_RAM_FLOOR_BYTES, 1_073_741_824);
    assert_eq!(FLM05_RAM_FLOOR_BYTES, MIN_FREE_OS_RAM_MIB * 1024 * 1024);

    for (agents, params) in [(4u32, 3.0), (8, 4.0), (16, 7.0), (64, 8.0)] {
        let mut spec = base_swarm_spec();
        spec.agent_count = agents;
        spec.model_params_billions = params;
        if spec.roles.len() > agents as usize {
            spec.roles.truncate(agents as usize);
        }
        let plan = plan_shared_prefix_swarm_cache(&spec).expect("valid swarm spec");

        assert_eq!(plan.schema, SHARED_PREFIX_PLAN_SCHEMA);
        assert_eq!(plan.blood_min_patched_version, BLOOD_MIN_PATCHED_VERSION);
        assert!(plan.requires_loopback_auth);
        assert!(plan.single_chat_b1_lane_unchanged);
        assert_eq!(plan.agent_count, agents);
        assert!((plan.model_params_billions - params).abs() < 1e-12);

        // Ceiling paging math: 4_000 / 64 = 63 pages = 4_032 tokens (32 wasted tokens).
        assert_eq!(plan.prefix_pages, 63);
        assert_eq!(plan.prefix_page_waste_tokens, 32);
        assert_eq!(plan.per_agent_suffix_pages, 8);
        assert_eq!(plan.total_shared_pages, 63 + 8 * u64::from(agents));
        assert_eq!(plan.total_duplicate_pages, (63 + 8) * u64::from(agents));
        assert_eq!(plan.saved_kv_pages, 63 * u64::from(agents - 1));
        assert_eq!(plan.saved_kv_bytes, plan.saved_kv_pages * plan.page_bytes);

        // Exact 4-bucket sums matching shared KvFourBuckets.
        for b in [
            plan.duplicate_kv_buckets,
            plan.shared_prefix_buckets,
            plan.clamped_shared_buckets,
        ] {
            assert_eq!(
                b.weights_bytes + b.ssm_bytes + b.hot_kv_bytes + b.cold_ssd_bytes,
                b.total_bytes
            );
        }
        assert_eq!(
            plan.duplicate_kv_buckets
                .to_kv_four_buckets()
                .total_bytes_checked()
                .unwrap(),
            plan.duplicate_kv_buckets.total_bytes
        );
        assert_eq!(
            plan.shared_prefix_buckets
                .to_kv_four_buckets()
                .total_bytes_checked()
                .unwrap(),
            plan.shared_prefix_buckets.total_bytes
        );
        assert_eq!(plan.shared_prefix_buckets.ssm_bytes, 16_000_000 * u64::from(agents));
        assert_eq!(
            plan.duplicate_kv_buckets.hot_kv_bytes - plan.shared_prefix_buckets.hot_kv_bytes,
            plan.saved_kv_bytes
        );
        // Honest comparison: including weights & SSM means total ratio < KV-only ratio.
        assert!(plan.kv_reuse_ratio > plan.total_memory_reduction_ratio);
        assert!(plan.kv_savings_pct > plan.total_savings_pct);
        assert!(!plan.flm05_floor_warning);
        assert_eq!(plan.decision, SwarmLaneDecision::SharedPrefixSwarmAdmitted);
        assert_eq!(plan.flm05_spilled_to_cold_bytes, 0);
        assert_eq!(plan.flm05_max_agents_in_ram, agents);

        let json = serde_json::to_string(&plan).expect("serialize plan");
        let roundtrip: serde_json::Value = serde_json::from_str(&json).expect("deserialize plan");
        assert_eq!(roundtrip["schema"], SHARED_PREFIX_PLAN_SCHEMA);
    }

    // Suffix-dominated workload surfaces honest warning note.
    let suffix_heavy = plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
        shared_prefix_tokens: 128,
        per_agent_suffix_tokens: 4_096,
        agent_count: 8,
        ..base_swarm_spec()
    })
    .expect("suffix-heavy plan");
    assert!(suffix_heavy.suffix_dominated_note);
    assert!(suffix_heavy.prefix_share_of_shared_kv < 0.25);
}

#[test]
fn swarm_planner_rejects_q40_non_qat_for_exact_quote_rag_and_negative_bounds() {
    // Reject Q4_0 non-QAT for exact-quote RAG.
    assert_eq!(
        plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
            kv_quant: KvQuantFormat::Q4_0NonQat,
            exact_quote_rag: true,
            ..base_swarm_spec()
        }),
        Err(WaveN10Error::Q40NonQatRejectedForExactQuoteRag)
    );
    // Allow Q4_0 non-QAT when exact-quote RAG is false, and allow Q4_0 QAT when true.
    assert!(plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
        kv_quant: KvQuantFormat::Q4_0NonQat,
        exact_quote_rag: false,
        ..base_swarm_spec()
    })
    .is_ok());
    for q in [
        KvQuantFormat::Bf16,
        KvQuantFormat::Fp16,
        KvQuantFormat::Fp8E4m3,
        KvQuantFormat::Q8_0,
        KvQuantFormat::Q4_0Qat,
        KvQuantFormat::Q4KM,
    ] {
        assert!(plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
            kv_quant: q,
            exact_quote_rag: true,
            ..base_swarm_spec()
        })
        .is_ok());
    }

    // Negative bounds.
    for bad_agents in [0u32, 1, 3, 65, u32::MAX] {
        assert_eq!(
            plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
                agent_count: bad_agents,
                ..base_swarm_spec()
            }),
            Err(WaveN10Error::InvalidSwarmAgentCount(bad_agents))
        );
    }
    for bad_params in [0.0, 2.99, 8.01, -4.0, f64::NAN, f64::INFINITY] {
        assert_eq!(
            plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
                model_params_billions: bad_params,
                ..base_swarm_spec()
            }),
            Err(WaveN10Error::InvalidSwarmModelSize)
        );
    }
    assert_eq!(
        plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
            roles: vec![],
            ..base_swarm_spec()
        }),
        Err(WaveN10Error::InvalidSwarmRoles)
    );
    assert_eq!(
        plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
            agent_count: 4,
            roles: vec![SwarmAgentRole::Research; 5],
            ..base_swarm_spec()
        }),
        Err(WaveN10Error::InvalidSwarmRoles)
    );
    assert_eq!(
        plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
            weights_bytes: 0,
            ..base_swarm_spec()
        }),
        Err(WaveN10Error::ZeroWeights)
    );
    assert_eq!(
        plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
            shared_prefix_tokens: 0,
            ..base_swarm_spec()
        }),
        Err(WaveN10Error::ZeroSharedPrefixTokens)
    );
    assert_eq!(
        plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
            page_tokens: 0,
            ..base_swarm_spec()
        }),
        Err(WaveN10Error::ZeroPageTokens)
    );
    assert_eq!(
        plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
            kv_bytes_per_token: 0,
            ..base_swarm_spec()
        }),
        Err(WaveN10Error::ZeroKvBytesPerToken)
    );

    // Overflow safety.
    assert_eq!(
        plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
            page_tokens: u64::MAX,
            kv_bytes_per_token: 2,
            ..base_swarm_spec()
        }),
        Err(WaveN10Error::ArithmeticOverflow("page_bytes"))
    );
    assert_eq!(
        plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
            ssm_bytes_per_agent: u64::MAX,
            ..base_swarm_spec()
        }),
        Err(WaveN10Error::ArithmeticOverflow("total_ssm_bytes"))
    );
    assert_eq!(
        plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
            weights_bytes: u64::MAX,
            ..base_swarm_spec()
        }),
        Err(WaveN10Error::ArithmeticOverflow("duplicate_kv_buckets"))
    );
    assert_eq!(
        plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
            cold_ssd_bytes: u64::MAX,
            ..base_swarm_spec()
        }),
        Err(WaveN10Error::ArithmeticOverflow("duplicate_kv_buckets"))
    );
}

#[test]
fn swarm_planner_flm05_one_gib_clamp_and_refusal() {
    let base = base_swarm_spec();
    let base_live = base.weights_bytes + base.ssm_bytes_per_agent * u64::from(base.agent_count);
    let prefix_bytes = 63 * base.page_tokens * base.kv_bytes_per_token;
    let suffix_bytes_per_agent = 8 * base.page_tokens * base.kv_bytes_per_token;

    // Room for 1 GiB OS floor + weights + SSM + shared prefix + exactly 3 agent suffixes.
    let tight_ram = FLM05_RAM_FLOOR_BYTES + base_live + prefix_bytes + 3 * suffix_bytes_per_agent;
    let tight = plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
        available_os_ram_bytes: tight_ram,
        ..base.clone()
    })
    .expect("tight plan");
    assert!(tight.flm05_floor_warning);
    assert_eq!(tight.decision, SwarmLaneDecision::SpillSuffixToColdRequired);
    assert_eq!(tight.flm05_max_agents_in_ram, 3);
    assert_eq!(
        tight.flm05_clamped_hot_kv_bytes,
        prefix_bytes + 3 * suffix_bytes_per_agent
    );
    assert_eq!(tight.flm05_spilled_to_cold_bytes, 13 * suffix_bytes_per_agent);
    // Byte conservation across spill to cold SSD.
    assert_eq!(
        tight.clamped_shared_buckets.total_bytes,
        tight.shared_prefix_buckets.total_bytes
    );

    // Below 1 GiB OS RAM altogether: refuse and clamp hot KV to zero.
    let refused = plan_shared_prefix_swarm_cache(&SharedPrefixSwarmSpec {
        available_os_ram_bytes: FLM05_RAM_FLOOR_BYTES - 1,
        ..base
    })
    .expect("refused plan");
    assert!(refused.flm05_floor_warning);
    assert_eq!(refused.decision, SwarmLaneDecision::RefusedRamFloorBreach);
    assert_eq!(refused.flm05_clamped_hot_kv_bytes, 0);
    assert_eq!(refused.flm05_max_agents_in_ram, 0);
    assert_eq!(
        refused.flm05_spilled_to_cold_bytes,
        refused.shared_prefix_buckets.hot_kv_bytes
    );
    assert_eq!(
        refused.clamped_shared_buckets.total_bytes,
        refused.shared_prefix_buckets.total_bytes
    );
}

// -----------------------------------------------------------------------------
// NXH-W9-05: Paired pass@1 retention & token-delta compression gate
// -----------------------------------------------------------------------------

#[test]
fn compression_gate_accepts_paired_win_and_rejects_regression_or_expansion() {
    let accepted = evaluate_paired_compression_gate(&PairedCompressionGateConfig {
        candidate_id: "headroom-ast-v1".to_string(),
        license_spdx: "MIT".to_string(),
        max_pass_at_1_drop_pct: 2.0,
        min_token_savings_pct: 15.0,
        min_paired_tasks: 4,
        tasks: vec![
            paired_task("t1", 1_000, 700, true, true),
            paired_task("t2", 2_000, 1_400, true, true),
            paired_task("t3", 500, 350, false, true),
            paired_task("t4", 500, 350, false, false),
        ],
    })
    .expect("accepted gate");
    assert_eq!(accepted.schema, COMPRESSION_GATE_SCHEMA);
    assert!(accepted.accepted);
    assert_eq!(accepted.disposition, CompressionGateDisposition::Accepted);
    assert_eq!(accepted.unmeasured_claims_count, 0);
    assert_eq!(accepted.baseline_total_tokens, 4_000);
    assert_eq!(accepted.compressed_total_tokens, 2_800);
    assert_eq!(accepted.token_delta, -1_200);
    assert!((accepted.aggregate_token_savings_pct - 30.0).abs() < 1e-12);
    assert!((accepted.mean_per_task_token_savings_pct - 30.0).abs() < 1e-12);
    assert_eq!(accepted.baseline_pass_count, 2);
    assert_eq!(accepted.compressed_pass_count, 3);
    assert!((accepted.pass_at_1_delta_pct - 25.0).abs() < 1e-12);
    assert!((accepted.pass_at_1_retention_ratio.unwrap() - 1.5).abs() < 1e-12);
    assert_eq!(accepted.improved_task_ids, vec!["t3"]);
    assert!(accepted.regressed_task_ids.is_empty());
    assert!(accepted.rejection_reasons.is_empty());

    // Excessive accuracy regression fails even with huge token savings.
    let regressed = evaluate_paired_compression_gate(&PairedCompressionGateConfig {
        candidate_id: "caveman-aggressive".to_string(),
        license_spdx: "MIT".to_string(),
        max_pass_at_1_drop_pct: 5.0,
        min_token_savings_pct: 10.0,
        min_paired_tasks: 4,
        tasks: vec![
            paired_task("t4", 1_000, 300, true, false),
            paired_task("t2", 1_000, 300, true, false),
            paired_task("t3", 1_000, 300, true, true),
            paired_task("t1", 1_000, 300, true, true),
        ],
    })
    .expect("regressed report");
    assert!(!regressed.accepted);
    assert_eq!(
        regressed.disposition,
        CompressionGateDisposition::RejectedAccuracyRegression
    );
    assert_eq!(regressed.regressed_task_ids, vec!["t2", "t4"]);
    assert!((regressed.pass_at_1_delta_pct - (-50.0)).abs() < 1e-12);
    assert!((regressed.aggregate_token_savings_pct - 70.0).abs() < 1e-12);
    assert!(!regressed.rejection_reasons.is_empty());

    // Token expansion rejected.
    let expanded = evaluate_paired_compression_gate(&PairedCompressionGateConfig {
        candidate_id: "graphify-bloated".to_string(),
        license_spdx: "Apache-2.0".to_string(),
        max_pass_at_1_drop_pct: 0.0,
        min_token_savings_pct: 0.0,
        min_paired_tasks: 1,
        tasks: vec![paired_task("t1", 100, 120, false, false)],
    })
    .expect("expanded report");
    assert!(!expanded.accepted);
    assert_eq!(expanded.disposition, CompressionGateDisposition::RejectedTokenExpansion);
    assert_eq!(expanded.token_delta, 20);
    // All-zero baseline pass count emits None instead of NaN/Infinity.
    assert_eq!(expanded.pass_at_1_retention_ratio, None);

    // Insufficient savings rejected; also verifies Simpson's paradox gap.
    let low_savings = evaluate_paired_compression_gate(&PairedCompressionGateConfig {
        candidate_id: "minor-trim".to_string(),
        license_spdx: "MIT".to_string(),
        max_pass_at_1_drop_pct: 0.0,
        min_token_savings_pct: 20.0,
        min_paired_tasks: 2,
        tasks: vec![
            paired_task("small", 100, 50, true, true),      // 50% savings
            paired_task("large", 1_900, 1_800, true, true), // 5.26% savings
        ],
    })
    .expect("low savings report");
    assert!(!low_savings.accepted);
    assert_eq!(
        low_savings.disposition,
        CompressionGateDisposition::RejectedInsufficientSavings
    );
    assert!(low_savings.mean_per_task_token_savings_pct > low_savings.aggregate_token_savings_pct);
}

#[test]
fn compression_gate_rejects_savings_only_entries_bounds_and_overflow() {
    let base_cfg = PairedCompressionGateConfig {
        candidate_id: "cand".to_string(),
        license_spdx: "MIT".to_string(),
        max_pass_at_1_drop_pct: 2.0,
        min_token_savings_pct: 5.0,
        min_paired_tasks: 1,
        tasks: vec![],
    };

    // Savings-only entries missing accuracy or token measurements must error fail-closed.
    for missing in [
        PairedCompressionTask {
            task_id: "t1".to_string(),
            baseline_tokens: Some(100),
            compressed_tokens: Some(50),
            baseline_pass_at_1: None,
            compressed_pass_at_1: Some(true),
        },
        PairedCompressionTask {
            task_id: "t1".to_string(),
            baseline_tokens: Some(100),
            compressed_tokens: Some(50),
            baseline_pass_at_1: Some(true),
            compressed_pass_at_1: None,
        },
        PairedCompressionTask {
            task_id: "t1".to_string(),
            baseline_tokens: None,
            compressed_tokens: Some(50),
            baseline_pass_at_1: Some(true),
            compressed_pass_at_1: Some(true),
        },
        PairedCompressionTask {
            task_id: "t1".to_string(),
            baseline_tokens: Some(100),
            compressed_tokens: None,
            baseline_pass_at_1: Some(true),
            compressed_pass_at_1: Some(true),
        },
    ] {
        assert!(matches!(
            evaluate_paired_compression_gate(&PairedCompressionGateConfig {
                tasks: vec![missing],
                ..base_cfg.clone()
            }),
            Err(WaveN10Error::SavingsOnlyEntryRejected { .. })
        ));
    }

    assert!(matches!(
        evaluate_paired_compression_gate(&PairedCompressionGateConfig {
            tasks: vec![
                paired_task("t1", 100, 50, true, true),
                paired_task("t1", 90, 40, true, true)
            ],
            ..base_cfg.clone()
        }),
        Err(WaveN10Error::DuplicateTaskId(_))
    ));
    assert!(matches!(
        evaluate_paired_compression_gate(&PairedCompressionGateConfig {
            tasks: vec![paired_task("t1", 0, 50, true, true)],
            ..base_cfg.clone()
        }),
        Err(WaveN10Error::InvalidTokenCount { .. })
    ));
    assert_eq!(
        evaluate_paired_compression_gate(&PairedCompressionGateConfig {
            tasks: vec![
                paired_task("t1", u64::MAX, 10, true, true),
                paired_task("t2", 1, 10, true, true),
            ],
            ..base_cfg.clone()
        }),
        Err(WaveN10Error::ArithmeticOverflow("baseline_total_tokens"))
    );
    assert_eq!(
        evaluate_paired_compression_gate(&PairedCompressionGateConfig {
            max_pass_at_1_drop_pct: f64::NAN,
            tasks: vec![paired_task("t1", 10, 5, true, true)],
            ..base_cfg.clone()
        }),
        Err(WaveN10Error::InvalidGateConfig("max_pass_at_1_drop_pct"))
    );
    assert_eq!(
        evaluate_paired_compression_gate(&PairedCompressionGateConfig {
            min_token_savings_pct: 101.0,
            tasks: vec![paired_task("t1", 10, 5, true, true)],
            ..base_cfg.clone()
        }),
        Err(WaveN10Error::InvalidGateConfig("min_token_savings_pct"))
    );
    assert_eq!(
        evaluate_paired_compression_gate(&PairedCompressionGateConfig {
            min_paired_tasks: 2,
            tasks: vec![paired_task("t1", 10, 5, true, true)],
            ..base_cfg.clone()
        }),
        Err(WaveN10Error::InsufficientPairedTasks { got: 1, required: 2 })
    );
    let too_many: Vec<PairedCompressionTask> = (0..=MAX_PAIRED_TASKS)
        .map(|i| paired_task(&format!("t{i}"), 10, 5, true, true))
        .collect();
    assert_eq!(
        evaluate_paired_compression_gate(&PairedCompressionGateConfig {
            tasks: too_many,
            ..base_cfg
        }),
        Err(WaveN10Error::TooManyPairedTasks(MAX_PAIRED_TASKS + 1))
    );
}

// -----------------------------------------------------------------------------
// NXH-W8-12: OpenLifeQuarantineLedger
// -----------------------------------------------------------------------------

#[test]
fn openlife_ledger_defaults_off_quarantines_airdrops_pauses_captcha_and_checks_slop() {
    const { assert!(!OPENLIFE_DEFAULT_ENABLED) };

    assert_eq!(
        OpenLifeQuarantineLedger::new(OpenLifePolicy {
            default_enabled: true,
            ..Default::default()
        }),
        Err(WaveN10Error::DefaultEnabledMustBeFalse)
    );
    assert_eq!(
        OpenLifeQuarantineLedger::new(OpenLifePolicy {
            max_similarity_jaccard: 1.5,
            ..Default::default()
        }),
        Err(WaveN10Error::InvalidPolicy("max_similarity_jaccard"))
    );
    assert_eq!(
        OpenLifeQuarantineLedger::new(OpenLifePolicy {
            max_outbound_per_domain_per_window: 0,
            ..Default::default()
        }),
        Err(WaveN10Error::InvalidPolicy("max_outbound_per_domain_per_window"))
    );
    assert_eq!(
        OpenLifeQuarantineLedger::new(OpenLifePolicy {
            outbound_window_secs: 0,
            ..Default::default()
        }),
        Err(WaveN10Error::InvalidPolicy("outbound_window_secs"))
    );

    let mut ledger = OpenLifeQuarantineLedger::new(OpenLifePolicy {
        default_enabled: false,
        max_outbound_per_domain_per_window: 2,
        outbound_window_secs: 300,
        max_similarity_jaccard: 0.75,
    })
    .expect("new ledger");
    assert_eq!(ledger.schema(), OPENLIFE_LEDGER_SCHEMA);
    assert!(!ledger.default_enabled());
    assert!(!ledger.is_enabled());
    assert_eq!(ledger.agent_state(), OpenLifeAgentState::Disabled);
    assert_eq!(ledger.head_hash(), GENESIS_HASH_HEX);
    assert_eq!(ledger.spendable_balance(), 0);

    // Refuses opt-in without operator_ack and refuses spending while disabled.
    assert_eq!(ledger.set_enabled(true, false, 10), Err(WaveN10Error::OptInRequired));
    assert_eq!(
        ledger.spend_spendable("s1", 10, 10),
        Err(WaveN10Error::AutonomousModeDisabled)
    );
    assert_eq!(
        ledger.record_escrow_receipt(EscrowReceiptInput {
            receipt_id: "r1".to_string(),
            counterparty_id: "agent-b".to_string(),
            amount_units: 10,
            signer_id: "signer-1".to_string(),
            signature_hex: SIG_64_HEX.to_string(),
            timestamp_s: 10,
        }),
        Err(WaveN10Error::AutonomousModeDisabled)
    );

    // Unsolicited memecoin spam (even u64::MAX) is strictly quarantined outside spendable_balance.
    let drop1 = ledger
        .quarantine_unsolicited_airdrop("SCAMCOIN", "0xbad", u64::MAX, "tx-airdrop-1", 11)
        .expect("quarantine airdrop 1");
    let drop2 = ledger
        .quarantine_unsolicited_airdrop("DUST", "0xbad2", 500, "tx-airdrop-2", 12)
        .expect("quarantine airdrop 2");
    assert_eq!(drop1.tag, UNSOLICITED_QUARANTINED_TAG);
    assert!(!drop1.spendable);
    assert_eq!(drop2.tag, UNSOLICITED_QUARANTINED_TAG);
    assert_eq!(ledger.spendable_balance(), 0);
    assert_eq!(ledger.quarantined_total_units(), u128::from(u64::MAX) + 500);
    assert_eq!(
        ledger.deposit_spendable("tx-airdrop-1", 100, 13),
        Err(WaveN10Error::QuarantinedAssetNotSpendable("tx-airdrop-1".to_string()))
    );
    assert_eq!(
        ledger.quarantine_unsolicited_airdrop("DUST", "0xbad2", 500, "tx-airdrop-2", 13),
        Err(WaveN10Error::DuplicateTxRef("tx-airdrop-2".to_string()))
    );

    // Explicit deposit + opt-in + signed escrow receipt + budget exhaustion halt.
    assert_eq!(ledger.deposit_spendable("tx-legit-1", 1_000, 20).unwrap(), 1_000);
    ledger.set_enabled(true, true, 21).unwrap();
    assert_eq!(ledger.agent_state(), OpenLifeAgentState::Active);

    // Bad signature / bad domain / timestamp regression fail closed.
    assert_eq!(
        ledger.record_escrow_receipt(EscrowReceiptInput {
            receipt_id: "rcp-bad".to_string(),
            counterparty_id: "agent-b".to_string(),
            amount_units: 100,
            signer_id: "signer-1".to_string(),
            signature_hex: "not-hex".to_string(),
            timestamp_s: 22,
        }),
        Err(WaveN10Error::InvalidSignatureHex)
    );
    assert_eq!(
        ledger.check_outbound_allowed("https://evil.example/path", "hello world", 22),
        Err(WaveN10Error::InvalidDomain)
    );
    assert!(matches!(
        ledger.check_outbound_allowed("example.com", "hello world", 19),
        Err(WaveN10Error::TimestampRegression { got: 19, last: 21 })
    ));

    // Valid signed escrow receipt deducts cleanly; replay is blocked.
    let receipt = ledger
        .record_escrow_receipt(EscrowReceiptInput {
            receipt_id: "rcp-001".to_string(),
            counterparty_id: "agent-b".to_string(),
            amount_units: 400,
            signer_id: "ed25519-key-01".to_string(),
            signature_hex: SIG_128_HEX.to_string(),
            timestamp_s: 25,
        })
        .expect("escrow receipt");
    assert_eq!(receipt.kind, OpenLifeAuditKind::EscrowReceiptRecorded);
    assert_eq!(ledger.spendable_balance(), 600);
    assert_eq!(
        ledger.record_escrow_receipt(EscrowReceiptInput {
            receipt_id: "rcp-001".to_string(),
            counterparty_id: "agent-b".to_string(),
            amount_units: 1,
            signer_id: "ed25519-key-01".to_string(),
            signature_hex: SIG_128_HEX.to_string(),
            timestamp_s: 26,
        }),
        Err(WaveN10Error::DuplicateReceiptId("rcp-001".to_string()))
    );

    // Anti-slop outbound similarity & sliding-window rate checks.
    let ok1 = ledger
        .check_outbound_allowed(
            "Example.COM.",
            "Checking benchmark latency for Rust SQLite partition scans today.",
            30,
        )
        .unwrap();
    assert!(ok1.allowed);
    let dup = ledger
        .check_outbound_allowed(
            "example.com",
            "Checking benchmark latency for Rust SQLite partition scans today!",
            31,
        )
        .unwrap();
    assert!(!dup.allowed);
    assert_eq!(dup.block_reason, Some(OutboundBlockReason::SimilarityTooHigh));

    let ok2 = ledger
        .check_outbound_allowed("example.com", "Completely distinct quarterly storage wear summary.", 32)
        .unwrap();
    assert!(ok2.allowed);
    let rate_limited = ledger
        .check_outbound_allowed("example.com", "Third unrelated note inside same window.", 33)
        .unwrap();
    assert!(!rate_limited.allowed);
    assert_eq!(rate_limited.block_reason, Some(OutboundBlockReason::RateLimitExceeded));

    // After sliding window expires, outbound is allowed again.
    let after_window = ledger
        .check_outbound_allowed("example.com", "Fresh message well after window expiry.", 400)
        .unwrap();
    assert!(after_window.allowed);

    // CAPTCHA challenge transitions to PAUSED_NEEDS_HUMAN with 0 bypass attempts and blocks actions.
    let captcha = ledger
        .record_captcha_challenge("crawl-task-7", "Portal.Example.Org", "turnstile", 410)
        .expect("record captcha");
    assert_eq!(captcha.status, STATUS_PAUSED_NEEDS_HUMAN);
    assert_eq!(captcha.bypass_attempts, 0);
    assert_eq!(captcha.domain, "portal.example.org");
    assert_eq!(ledger.agent_state(), OpenLifeAgentState::PausedNeedsHuman);
    assert_eq!(ledger.pending_captcha_count(), 1);
    assert_eq!(
        ledger.check_outbound_allowed("example.com", "Should remain paused.", 411),
        Err(WaveN10Error::PausedNeedsHuman)
    );
    assert_eq!(
        ledger.spend_spendable("s-paused", 10, 411),
        Err(WaveN10Error::PausedNeedsHuman)
    );
    assert_eq!(
        ledger.resolve_captcha_item(captcha.item_id, false, 412),
        Err(WaveN10Error::HumanAckRequired)
    );
    ledger.resolve_captcha_item(captcha.item_id, true, 415).unwrap();
    assert_eq!(ledger.pending_captcha_count(), 0);
    assert_eq!(ledger.agent_state(), OpenLifeAgentState::Active);
    assert_eq!(
        ledger.resolve_captcha_item(captcha.item_id, true, 416),
        Err(WaveN10Error::CaptchaItemNotFound(captcha.item_id))
    );

    // Budget exhaustion transitions cleanly to STOPPED_BUDGET_EXHAUSTED with zero retry storms.
    assert_eq!(
        ledger.spend_spendable("overspend", 601, 420),
        Err(WaveN10Error::BudgetExhausted {
            requested: 601,
            available: 600
        })
    );
    assert_eq!(ledger.agent_state(), OpenLifeAgentState::StoppedBudgetExhausted);
    assert_eq!(ledger.spendable_balance(), 600);
    assert!(ledger
        .audit_log()
        .last()
        .unwrap()
        .detail
        .contains(STATUS_STOPPED_BUDGET_EXHAUSTED));

    let verified = ledger.verify_invariants().expect("valid invariants");
    assert_eq!(verified.reconciled_spendable_balance, 600);
    assert_eq!(verified.entries_verified, ledger.audit_log().len());
}

#[test]
fn openlife_ledger_detects_single_byte_tamper_across_chain_and_state() {
    let mut ledger = OpenLifeQuarantineLedger::default();
    ledger.deposit_spendable("dep-1", 500, 10).unwrap();
    ledger.set_enabled(true, true, 11).unwrap();
    ledger
        .quarantine_unsolicited_airdrop("MEME", "0xspam", 999_999, "airdrop-1", 12)
        .unwrap();
    ledger
        .record_captcha_challenge("task-1", "example.org", "hcaptcha", 13)
        .unwrap();
    ledger.resolve_captcha_item(1, true, 14).unwrap();
    ledger
        .record_escrow_receipt(EscrowReceiptInput {
            receipt_id: "rcp-1".to_string(),
            counterparty_id: "worker-1".to_string(),
            amount_units: 200,
            signer_id: "key-1".to_string(),
            signature_hex: SIG_64_HEX.to_string(),
            timestamp_s: 15,
        })
        .unwrap();
    assert_eq!(ledger.verify_invariants().unwrap().reconciled_spendable_balance, 300);

    let baseline_json = serde_json::to_value(&ledger).expect("serialize ledger");

    type TamperCase = (&'static str, fn(&mut Value));
    let cases: &[TamperCase] = &[
        ("first_entry_detail", |v| {
            v["audit_log"][0]["detail"] = Value::String("tampered_detail".to_string());
        }),
        ("last_entry_hash", |v| {
            let last = v["audit_log"].as_array().unwrap().len() - 1;
            let mut h = v["audit_log"][last]["entry_hash"].as_str().unwrap().to_string();
            let flipped = if h.ends_with('0') { '1' } else { '0' };
            h.pop();
            h.push(flipped);
            v["audit_log"][last]["entry_hash"] = Value::String(h);
        }),
        ("escrow_signature_hex", |v| {
            let last = v["audit_log"].as_array().unwrap().len() - 1;
            let mut s = v["audit_log"][last]["signature_hex"].as_str().unwrap().to_string();
            let flipped = if s.ends_with('a') { 'b' } else { 'a' };
            s.pop();
            s.push(flipped);
            v["audit_log"][last]["signature_hex"] = Value::String(s);
        }),
        ("escrow_amount_units_tampered", |v| {
            let last = v["audit_log"].as_array().unwrap().len() - 1;
            v["audit_log"][last]["amount_units"] = Value::from(199u64);
        }),
        ("spendable_balance_inflated", |v| {
            v["spendable_balance"] = Value::from(999_999u64);
        }),
        ("airdrop_flipped_spendable", |v| {
            v["quarantined_airdrops"][0]["spendable"] = Value::Bool(true);
        }),
        ("captcha_bypass_attempts_nonzero", |v| {
            v["captcha_queue"][0]["bypass_attempts"] = Value::from(1u32);
        }),
        ("default_enabled_flipped_true", |v| {
            v["default_enabled"] = Value::Bool(true);
        }),
        ("head_hash_mismatch", |v| {
            v["head_hash"] = Value::String(GENESIS_HASH_HEX.to_string());
        }),
    ];

    for &(name, mutate) in cases {
        let mut tampered = baseline_json.clone();
        mutate(&mut tampered);
        let parsed: OpenLifeQuarantineLedger =
            serde_json::from_value(tampered).unwrap_or_else(|e| panic!("case {name} deserialize failed: {e}"));
        assert!(parsed.verify_invariants().is_err(), "tamper case '{name}' must fail");
    }
}

#[test]
fn wave_n10_source_has_zero_unsafe_and_zero_hardcoded_user_paths() {
    let src = include_str!("../src/wave_n10_prefix_swarm_quarantine.rs");
    assert!(src.contains("#![forbid(unsafe_code)]"));
    let code_lines: Vec<&str> = src
        .lines()
        .map(str::trim_start)
        .filter(|l| !l.starts_with("//"))
        .collect();
    for line in code_lines {
        assert!(!line.contains("unsafe {"), "unexpected unsafe block: {line}");
        assert!(!line.contains("unsafe fn "), "unexpected unsafe fn: {line}");
    }
    let lower = src.to_ascii_lowercase();
    assert!(!lower.contains("c:\\users\\"));
    assert!(!lower.contains("/users/"));
    assert!(!lower.contains("/home/"));
}
