// =============================================================================
// File: crates/nxdb/tests/elastic_slot_ram_floor.rs
// Purpose: Integration tests (`NXH-W7-09`) pairing `plan_elastic_cache_slots`,
//          `scaled_host_ram_floor_mib`, and `next_elastic_window_capacity` with
//          the `four_bucket_ram_guard` `FLM-05` 1 GiB (1024 MiB) free OS RAM
//          floor: fail-closed shrink/clamp under RAM drops, extreme u64 bounds
//          without overflow/underflow, 1,000-step deterministic pressure
//          hysteresis (bounded flips, zero consecutive thrashing), and clean
//          rejection of invalid slot geometry.
// Security controls: fail-closed floor clamping (CWE-636 / NIST SC-5), checked
//                    arithmetic (CWE-190), input validation (CWE-20); pure
//                    in-memory test with zero I/O or network access.
// =============================================================================

use nxdb::four_bucket_ram_guard::{
    admit_allocation, check_flm05_ram_floor, evaluate_guard, next_elastic_window_capacity, plan_elastic_cache_slots,
    scaled_host_ram_floor_mib, ElasticAction, ElasticBudgetInput, GuardError, HostFloorSnapshot, KvFourBuckets,
    ELASTIC_GROW_SLACK_BYTES, ELASTIC_HEADROOM_MARGIN_MIB, ELASTIC_PRESSURE_MARGIN_MIB, ELASTIC_SHRINK_SLACK_BYTES,
    LARGE_HOST_RAM_THRESHOLD_MIB, MG1_CS2_DEFAULT, MIN_FREE_OS_RAM_MIB, NVME_MIN_WRITE_BUFFER_GIB,
    RHO_LOAD_SHED_THRESHOLD, SCALED_FLOOR_LARGE_HOST_MIB, SCALED_FLOOR_SMALL_HOST_MIB,
};

const MIB_BYTES: u64 = 1024 * 1024;
const SLOT_BYTES: u64 = 16 * MIB_BYTES;
const WEIGHTS_BYTES: u64 = 2 * 1024 * MIB_BYTES;
const SSM_BYTES: u64 = 32 * MIB_BYTES;

fn make_buckets(hot_kv_bytes: u64) -> KvFourBuckets {
    KvFourBuckets {
        weights: WEIGHTS_BYTES,
        ssm: SSM_BYTES,
        hot_kv: hot_kv_bytes,
        cold_ssd: if hot_kv_bytes > 0 { 1024 * MIB_BYTES } else { 0 },
    }
}

fn make_host(free_os_ram_mib: u64, utilization_rho: f64) -> HostFloorSnapshot {
    HostFloorSnapshot {
        free_os_ram_mib,
        nvme_free_gib: NVME_MIN_WRITE_BUFFER_GIB * 4,
        utilization_rho,
        cs2: MG1_CS2_DEFAULT,
    }
}

/// Deterministic SplitMix64 step so pressure sequences stay reproducible without external crates.
fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn ram_drop_below_flm05_floor_shrinks_and_clamps_fail_closed() {
    let reserves = [
        0,
        512,
        MIN_FREE_OS_RAM_MIB - 1,
        MIN_FREE_OS_RAM_MIB,
        scaled_host_ram_floor_mib(16_384),
        scaled_host_ram_floor_mib(32_768),
    ];
    let drop_levels = [1023_u64, 512, 128, 1, 0];

    for &reserve_ram_mib in &reserves {
        for &free_os_ram_mib in &drop_levels {
            let current_slots = 64_u64;
            let floor_slots = 8_u64;
            let buckets = make_buckets(current_slots * SLOT_BYTES);
            let host = make_host(free_os_ram_mib, 0.50);

            assert_eq!(
                check_flm05_ram_floor(free_os_ram_mib),
                Err(GuardError::Flm05RamFloorBreach)
            );
            let verdict = evaluate_guard(&buckets, &host).expect("valid buckets and host metrics");
            assert!(verdict.flm05_paused, "expected FLM-05 pause at {free_os_ram_mib} MiB");
            assert_eq!(
                admit_allocation(&buckets, SLOT_BYTES, &host),
                Err(GuardError::Flm05RamFloorBreach)
            );

            // Fully populated: recovered bytes preserve the effective reserve when above floor_slots.
            let decision = plan_elastic_cache_slots(&ElasticBudgetInput {
                free_os_ram_mib,
                reserve_ram_mib,
                slot_bytes: SLOT_BYTES,
                current_slots,
                populated_slots: current_slots,
                floor_slots,
                max_slots: 128,
                cap_bytes: 0,
            })
            .expect("valid drop input must not error");

            assert_eq!(decision.effective_reserve_mib, reserve_ram_mib.max(MIN_FREE_OS_RAM_MIB));
            assert!(decision.effective_reserve_mib >= MIN_FREE_OS_RAM_MIB);
            assert_ne!(decision.action, ElasticAction::Grow);
            assert_eq!(decision.action, ElasticAction::Shrink);
            assert!(decision.target_slots < current_slots);
            assert!(decision.target_slots >= floor_slots);

            if decision.target_slots > floor_slots {
                let reclaimed_bytes = (current_slots - decision.target_slots) * SLOT_BYTES;
                let projected_free_bytes = free_os_ram_mib * MIB_BYTES + reclaimed_bytes;
                let min_expected = (decision.effective_reserve_mib + ELASTIC_HEADROOM_MARGIN_MIB) * MIB_BYTES;
                assert!(
                    projected_free_bytes >= min_expected,
                    "free={free_os_ram_mib} reserve={reserve_ram_mib} projected={projected_free_bytes} < {min_expected}"
                );
            }

            // Unfilled slots are liabilities, never recoverable RAM.
            let empty_decision = plan_elastic_cache_slots(&ElasticBudgetInput {
                free_os_ram_mib,
                reserve_ram_mib,
                slot_bytes: SLOT_BYTES,
                current_slots,
                populated_slots: 0,
                floor_slots,
                max_slots: 128,
                cap_bytes: 0,
            })
            .expect("valid empty-slot drop input");
            assert_eq!(empty_decision.recoverable_bytes, 0);
            assert_eq!(empty_decision.allowance_bytes, 0);
            assert_eq!(empty_decision.action, ElasticAction::Shrink);
            assert_eq!(empty_decision.target_slots, floor_slots);

            // Already at floor_slots: stays clamped fail-closed with zero panics.
            let at_floor = plan_elastic_cache_slots(&ElasticBudgetInput {
                free_os_ram_mib,
                reserve_ram_mib,
                slot_bytes: SLOT_BYTES,
                current_slots: floor_slots,
                populated_slots: floor_slots,
                floor_slots,
                max_slots: 128,
                cap_bytes: 0,
            })
            .expect("valid at-floor drop input");
            assert_eq!(at_floor.action, ElasticAction::Hold);
            assert_eq!(at_floor.target_slots, floor_slots);
            assert!(at_floor.effective_reserve_mib >= MIN_FREE_OS_RAM_MIB);

            // Zero floor allows complete drain down to 0 slots at 0 MiB free RAM.
            if free_os_ram_mib == 0 {
                let zero_drain = plan_elastic_cache_slots(&ElasticBudgetInput {
                    free_os_ram_mib: 0,
                    reserve_ram_mib,
                    slot_bytes: SLOT_BYTES,
                    current_slots: 32,
                    populated_slots: 32,
                    floor_slots: 0,
                    max_slots: 128,
                    cap_bytes: 0,
                })
                .expect("zero drain");
                assert_eq!(zero_drain.action, ElasticAction::Shrink);
                assert_eq!(zero_drain.target_slots, 0);
                assert_eq!(zero_drain.allowance_bytes, 0);
            }
        }
    }

    // Exact 1024 MiB boundary: FLM-05 passes admission, while elastic planner remains under pressure.
    let boundary_buckets = make_buckets(64 * SLOT_BYTES);
    let boundary_host = make_host(MIN_FREE_OS_RAM_MIB, 0.50);
    assert_eq!(check_flm05_ram_floor(MIN_FREE_OS_RAM_MIB), Ok(()));
    assert!(!evaluate_guard(&boundary_buckets, &boundary_host).unwrap().flm05_paused);
    assert!(admit_allocation(&boundary_buckets, SLOT_BYTES, &boundary_host).is_ok());

    let boundary_decision = plan_elastic_cache_slots(&ElasticBudgetInput {
        free_os_ram_mib: MIN_FREE_OS_RAM_MIB,
        reserve_ram_mib: 0,
        slot_bytes: SLOT_BYTES,
        current_slots: 64,
        populated_slots: 64,
        floor_slots: 8,
        max_slots: 128,
        cap_bytes: 0,
    })
    .unwrap();
    assert_eq!(boundary_decision.effective_reserve_mib, MIN_FREE_OS_RAM_MIB);
    assert_eq!(boundary_decision.action, ElasticAction::Shrink);
    assert_eq!(boundary_decision.target_slots, 40);
}

#[test]
fn scaled_floor_and_window_capacity_enforce_bounds_on_extreme_inputs() {
    let floor_cases = [
        (0_u64, SCALED_FLOOR_SMALL_HOST_MIB),
        (1, SCALED_FLOOR_SMALL_HOST_MIB),
        (MIN_FREE_OS_RAM_MIB - 1, SCALED_FLOOR_SMALL_HOST_MIB),
        (MIN_FREE_OS_RAM_MIB, SCALED_FLOOR_SMALL_HOST_MIB),
        (LARGE_HOST_RAM_THRESHOLD_MIB - 1, SCALED_FLOOR_SMALL_HOST_MIB),
        (LARGE_HOST_RAM_THRESHOLD_MIB, SCALED_FLOOR_LARGE_HOST_MIB),
        (LARGE_HOST_RAM_THRESHOLD_MIB + 1, SCALED_FLOOR_LARGE_HOST_MIB),
        (u64::MAX / 2, SCALED_FLOOR_LARGE_HOST_MIB),
        (u64::MAX - 1, SCALED_FLOOR_LARGE_HOST_MIB),
        (u64::MAX, SCALED_FLOOR_LARGE_HOST_MIB),
    ];
    for (total_ram_mib, expected_floor_mib) in floor_cases {
        let floor = scaled_host_ram_floor_mib(total_ram_mib);
        assert_eq!(floor, expected_floor_mib, "total_ram_mib={total_ram_mib}");
        assert!(floor >= MIN_FREE_OS_RAM_MIB);
        assert_eq!(check_flm05_ram_floor(floor), Ok(()));
    }

    // Extreme 0 and u64::MAX combinations for next_elastic_window_capacity (zero panics / wraps).
    assert_eq!(next_elastic_window_capacity(0, 0, 0, 0, false), 0);
    assert_eq!(next_elastic_window_capacity(0, 0, 0, 0, true), 0);
    assert_eq!(next_elastic_window_capacity(0, 0, 1_024, 65_536, false), 1_024);
    assert_eq!(next_elastic_window_capacity(0, 1, 1_024, 65_536, true), 1_024);
    assert_eq!(next_elastic_window_capacity(0, 0, 1, 0, false), 0);
    assert_eq!(next_elastic_window_capacity(1, 0, 0, 0, true), 0);
    assert_eq!(next_elastic_window_capacity(1, 0, 0, 0, false), 1);
    assert_eq!(next_elastic_window_capacity(2_048, 0, 0, 65_536, true), 1);
    assert_eq!(next_elastic_window_capacity(1_024, 513, 0, 65_536, true), 1_024);
    assert_eq!(next_elastic_window_capacity(1_024, 512, 0, 65_536, true), 512);
    assert_eq!(next_elastic_window_capacity(512, 0, 1_024, 256, true), 512);
    assert_eq!(next_elastic_window_capacity(1_024, 0, u64::MAX, 0, false), 1_024);
    assert_eq!(next_elastic_window_capacity(1_024, 0, u64::MAX, 0, true), 1_024);
    assert_eq!(next_elastic_window_capacity(u64::MAX, 0, u64::MAX, 0, true), u64::MAX);
    assert_eq!(
        next_elastic_window_capacity(u64::MAX, u64::MAX, u64::MAX, u64::MAX, false),
        u64::MAX
    );
    assert_eq!(
        next_elastic_window_capacity(u64::MAX, u64::MAX, u64::MAX, u64::MAX, true),
        u64::MAX
    );
    assert_eq!(
        next_elastic_window_capacity(u64::MAX, 0, 1_024, u64::MAX, false),
        u64::MAX
    );
    assert_eq!(next_elastic_window_capacity(u64::MAX, 0, 1_024, u64::MAX, true), 1_024);
    assert_eq!(
        next_elastic_window_capacity(1_024, u64::MAX, 1_024, 65_536, false),
        65_536
    );
    assert_eq!(
        next_elastic_window_capacity(1_024, u64::MAX, 1_024, u64::MAX, false),
        u64::MAX
    );
    assert_eq!(
        next_elastic_window_capacity(1_024, (1_u64 << 63) + 1, 1_024, u64::MAX, false),
        u64::MAX
    );
    assert_eq!(
        next_elastic_window_capacity(1_024, 1_u64 << 63, 1_024, u64::MAX, false),
        1_u64 << 63
    );

    // Lower-bound invariant sweep over representative extreme values.
    let vals = [
        0_u64,
        1,
        2,
        511,
        512,
        1_024,
        65_536,
        1_u64 << 62,
        1_u64 << 63,
        u64::MAX - 1,
        u64::MAX,
    ];
    for &current in &vals {
        for &required in &vals {
            for &min_initial in &[0_u64, 1, 1_024, u64::MAX] {
                for &limit in &[0_u64, 1_024, 65_536, u64::MAX] {
                    for allow_shrink in [false, true] {
                        let out = next_elastic_window_capacity(current, required, min_initial, limit, allow_shrink);
                        let effective_floor = min_initial.min(current);
                        assert!(out >= effective_floor || limit == 0);
                        if !allow_shrink {
                            assert!(out >= current, "unexpected shrink when allow_shrink=false");
                        }
                        if out > current {
                            assert!(out <= limit.max(effective_floor));
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn thousand_step_deadband_noise_produces_zero_oscillation() {
    let reserve_ram_mib = scaled_host_ram_floor_mib(16_384);
    let baseline_external_free_mib = reserve_ram_mib + ELASTIC_HEADROOM_MARGIN_MIB + 512; // 2432 MiB -> 32 slots
    let mut current_slots = 32_u64;
    let mut rng = 0x5EED_CAFE_1234_5678_u64;
    let mut flips = 0_usize;
    let mut grows = 0_usize;
    let mut shrinks = 0_usize;

    for step in 0..1_000_usize {
        // Alternating polarity + deterministic noise staying strictly inside [-128, +192] MiB slack deadband.
        let sign: i64 = if step % 2 == 0 { 1 } else { -1 };
        let noise_mag = (splitmix64_next(&mut rng) % 121) as i64; // [0, 120] MiB
        let delta_mib = sign * noise_mag;
        assert!(delta_mib.unsigned_abs() * MIB_BYTES <= ELASTIC_SHRINK_SLACK_BYTES);
        assert!(delta_mib.unsigned_abs() * MIB_BYTES <= ELASTIC_GROW_SLACK_BYTES);

        let external_free_mib = (baseline_external_free_mib as i64 + delta_mib) as u64;
        let populated_slots = current_slots;
        let free_os_ram_mib = external_free_mib.saturating_sub((populated_slots * SLOT_BYTES) / MIB_BYTES);
        assert!(
            free_os_ram_mib >= reserve_ram_mib + ELASTIC_PRESSURE_MARGIN_MIB,
            "step {step}: free_os_ram_mib={free_os_ram_mib} entered pressure band unexpectedly"
        );

        let rho_bps = 6_800 + (splitmix64_next(&mut rng) % 2_000); // [0.68, 0.8799]
        let utilization_rho = rho_bps as f64 / 10_000.0;
        let buckets = make_buckets(current_slots * SLOT_BYTES);
        let host = make_host(free_os_ram_mib, utilization_rho);
        let verdict = evaluate_guard(&buckets, &host).expect("healthy guard evaluation");
        assert!(!verdict.flm05_paused);
        assert_eq!(verdict.load_shed_429, utilization_rho >= RHO_LOAD_SHED_THRESHOLD);

        let decision = plan_elastic_cache_slots(&ElasticBudgetInput {
            free_os_ram_mib,
            reserve_ram_mib,
            slot_bytes: SLOT_BYTES,
            current_slots,
            populated_slots,
            floor_slots: 8,
            max_slots: 128,
            cap_bytes: 0,
        })
        .expect("elastic plan");
        match decision.action {
            ElasticAction::Grow => grows += 1,
            ElasticAction::Shrink => shrinks += 1,
            ElasticAction::Hold => {}
        }
        if decision.action != ElasticAction::Hold {
            flips += 1;
        }
        current_slots = decision.target_slots;
    }

    assert_eq!(grows, 0);
    assert_eq!(shrinks, 0);
    assert_eq!(flips, 0);
    assert_eq!(current_slots, 32);
}

#[test]
fn thousand_step_pressure_waves_bound_flips_with_zero_consecutive_thrashing() {
    // 5 macro pressure cycles across 1,000 steps (period 200), dipping below FLM-05 (1024 MiB)
    // and recovering high, layered with alternating +/- 56 MiB (112 MiB peak-to-trough) jitter
    // and noisy M/G/1 utilization rho.
    let reserve_ram_mib = scaled_host_ram_floor_mib(16_384); // 1536 MiB
    let floor_slots = 4_u64;
    let max_slots = 128_u64;
    let mut current_slots = 48_u64;
    let mut rng = 0xD00D_F00D_C0DE_0007_u64;

    let mut prev_non_hold: Option<ElasticAction> = None;
    let mut prev_step_action = ElasticAction::Hold;
    let mut grow_to_shrink_flips = 0_usize;
    let mut shrink_to_grow_flips = 0_usize;
    let mut consecutive_reversals = 0_usize;
    let mut flm05_breach_steps = 0_usize;
    let mut load_shed_steps = 0_usize;

    for step in 0..1_000_usize {
        let phase = step % 200;
        let macro_external_mib: i64 = match phase {
            0..=39 => 3_200,    // healthy high headroom
            40..=79 => 2_560,   // moderate headroom
            80..=119 => 1_000,  // hard RAM drop below FLM-05 (1024 MiB) even after reclaiming slots
            120..=159 => 1_664, // partial recovery (still under pressure margin)
            _ => 2_880,         // recovery plateau
        };
        // Alternating +/- 56 MiB max jitter (112 MiB peak-to-trough < 128 MiB shrink slack).
        let sign: i64 = if step % 2 == 0 { 1 } else { -1 };
        let jitter = sign * ((splitmix64_next(&mut rng) % 57) as i64);
        let external_free_mib = (macro_external_mib + jitter).max(0) as u64;

        let populated_slots = current_slots;
        let free_os_ram_mib = external_free_mib.saturating_sub((populated_slots * SLOT_BYTES) / MIB_BYTES);

        let rho_bps = if (80..=119).contains(&phase) {
            8_000 + (splitmix64_next(&mut rng) % 1_900) // [0.80, 0.9899] during pressure
        } else {
            4_500 + (splitmix64_next(&mut rng) % 4_200) // [0.45, 0.8699] noisy alternating load
        };
        let utilization_rho = rho_bps as f64 / 10_000.0;

        let buckets = make_buckets(current_slots * SLOT_BYTES);
        let host = make_host(free_os_ram_mib, utilization_rho);
        let verdict = evaluate_guard(&buckets, &host).expect("valid guard snapshot");
        assert_eq!(verdict.flm05_paused, free_os_ram_mib < MIN_FREE_OS_RAM_MIB);
        assert_eq!(verdict.load_shed_429, utilization_rho >= RHO_LOAD_SHED_THRESHOLD);
        if verdict.load_shed_429 {
            load_shed_steps += 1;
        }

        let decision = plan_elastic_cache_slots(&ElasticBudgetInput {
            free_os_ram_mib,
            reserve_ram_mib,
            slot_bytes: SLOT_BYTES,
            current_slots,
            populated_slots,
            floor_slots,
            max_slots,
            cap_bytes: 0,
        })
        .expect("elastic plan must not fail");

        assert!(decision.effective_reserve_mib >= MIN_FREE_OS_RAM_MIB);
        assert!(decision.target_slots >= floor_slots);
        assert!(decision.target_slots <= max_slots);

        if verdict.flm05_paused {
            flm05_breach_steps += 1;
            assert_eq!(
                admit_allocation(&buckets, SLOT_BYTES, &host),
                Err(GuardError::Flm05RamFloorBreach)
            );
            assert_ne!(decision.action, ElasticAction::Grow);
        } else if decision.action == ElasticAction::Grow {
            let extra = (decision.target_slots - current_slots) * SLOT_BYTES;
            assert!(admit_allocation(&buckets, extra, &host).is_ok());
        }

        if decision.action != ElasticAction::Hold {
            if let Some(prev) = prev_non_hold {
                if prev == ElasticAction::Grow && decision.action == ElasticAction::Shrink {
                    grow_to_shrink_flips += 1;
                } else if prev == ElasticAction::Shrink && decision.action == ElasticAction::Grow {
                    shrink_to_grow_flips += 1;
                }
            }
            prev_non_hold = Some(decision.action);
        }

        let is_consecutive_reversal = (prev_step_action == ElasticAction::Grow
            && decision.action == ElasticAction::Shrink)
            || (prev_step_action == ElasticAction::Shrink && decision.action == ElasticAction::Grow);
        if is_consecutive_reversal {
            consecutive_reversals += 1;
        }
        prev_step_action = decision.action;
        current_slots = decision.target_slots;
    }

    let total_flips = grow_to_shrink_flips + shrink_to_grow_flips;
    println!(
        "1000-step pressure sequence: grow_to_shrink={grow_to_shrink_flips} shrink_to_grow={shrink_to_grow_flips} total_flips={total_flips} consecutive_reversals={consecutive_reversals} flm05_breach_steps={flm05_breach_steps} load_shed_steps={load_shed_steps}"
    );
    assert!(flm05_breach_steps > 0, "sequence must exercise FLM-05 breaches");
    assert!(load_shed_steps > 0, "sequence must exercise M/G/1 load shedding");
    assert!(total_flips > 0, "sequence must exercise real grow/shrink transitions");
    // 5 macro pressure cycles => strictly bounded transitions (<= 10 Grow<->Shrink flips).
    assert!(
        total_flips <= 10,
        "expected <= 10 Grow<->Shrink flips across 5 macro cycles, got {total_flips}"
    );
    assert_eq!(
        consecutive_reversals, 0,
        "expected zero consecutive back-and-forth thrashing, got {consecutive_reversals}"
    );
}

#[test]
fn invalid_slot_geometry_and_overflow_return_typed_errors() {
    let invalid_geometry = [
        ElasticBudgetInput {
            free_os_ram_mib: 2_048,
            reserve_ram_mib: 1_536,
            slot_bytes: 0,
            current_slots: 0,
            populated_slots: 0,
            floor_slots: 0,
            max_slots: 16,
            cap_bytes: 0,
        },
        ElasticBudgetInput {
            free_os_ram_mib: 2_048,
            reserve_ram_mib: 1_536,
            slot_bytes: 0,
            current_slots: 16,
            populated_slots: 8,
            floor_slots: 1,
            max_slots: 32,
            cap_bytes: 0,
        },
        ElasticBudgetInput {
            free_os_ram_mib: 2_048,
            reserve_ram_mib: 1_536,
            slot_bytes: 0,
            current_slots: u64::MAX,
            populated_slots: u64::MAX,
            floor_slots: 0,
            max_slots: u64::MAX,
            cap_bytes: 0,
        },
        ElasticBudgetInput {
            free_os_ram_mib: 2_048,
            reserve_ram_mib: 1_536,
            slot_bytes: SLOT_BYTES,
            current_slots: 0,
            populated_slots: 1,
            floor_slots: 0,
            max_slots: 16,
            cap_bytes: 0,
        },
        ElasticBudgetInput {
            free_os_ram_mib: 2_048,
            reserve_ram_mib: 1_536,
            slot_bytes: SLOT_BYTES,
            current_slots: 16,
            populated_slots: 17,
            floor_slots: 4,
            max_slots: 64,
            cap_bytes: 0,
        },
        ElasticBudgetInput {
            free_os_ram_mib: 2_048,
            reserve_ram_mib: 1_536,
            slot_bytes: SLOT_BYTES,
            current_slots: u64::MAX - 1,
            populated_slots: u64::MAX,
            floor_slots: 0,
            max_slots: u64::MAX,
            cap_bytes: 0,
        },
    ];
    for case in &invalid_geometry {
        assert_eq!(plan_elastic_cache_slots(case), Err(GuardError::InvalidSlotGeometry));
    }

    let overflow_cases = [
        ElasticBudgetInput {
            free_os_ram_mib: u64::MAX,
            reserve_ram_mib: 1_536,
            slot_bytes: SLOT_BYTES,
            current_slots: 1,
            populated_slots: 1,
            floor_slots: 1,
            max_slots: 10,
            cap_bytes: 0,
        },
        ElasticBudgetInput {
            free_os_ram_mib: 2_048,
            reserve_ram_mib: u64::MAX,
            slot_bytes: SLOT_BYTES,
            current_slots: 1,
            populated_slots: 1,
            floor_slots: 1,
            max_slots: 10,
            cap_bytes: 0,
        },
        ElasticBudgetInput {
            free_os_ram_mib: 2_048,
            reserve_ram_mib: (u64::MAX / MIB_BYTES) + 1,
            slot_bytes: SLOT_BYTES,
            current_slots: 1,
            populated_slots: 1,
            floor_slots: 1,
            max_slots: 10,
            cap_bytes: 0,
        },
        ElasticBudgetInput {
            free_os_ram_mib: 2_048,
            reserve_ram_mib: 1_536,
            slot_bytes: u64::MAX,
            current_slots: 2,
            populated_slots: 1,
            floor_slots: 1,
            max_slots: 10,
            cap_bytes: 0,
        },
        ElasticBudgetInput {
            free_os_ram_mib: 2_048,
            reserve_ram_mib: 1_536,
            slot_bytes: SLOT_BYTES,
            current_slots: u64::MAX,
            populated_slots: u64::MAX,
            floor_slots: 0,
            max_slots: u64::MAX,
            cap_bytes: 0,
        },
        ElasticBudgetInput {
            free_os_ram_mib: u64::MAX / MIB_BYTES,
            reserve_ram_mib: 1_536,
            slot_bytes: SLOT_BYTES,
            current_slots: 2,
            populated_slots: 2,
            floor_slots: 1,
            max_slots: 10,
            cap_bytes: 0,
        },
    ];
    for case in &overflow_cases {
        assert_eq!(plan_elastic_cache_slots(case), Err(GuardError::ByteOverflow));
    }
}
