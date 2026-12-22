/**
 * File: site/assets/lab/specs/nxdb-moe-hit-placement.js
 * Purpose: Visual Lab spec for placing the expert blocks of a mixture-of-experts model by how often each one
 *          is used. It follows `plan_moe_experts` in crates/nxdb/src/placement.rs: each expert becomes a
 *          partition whose heat is its hit rate, and the ordinary planner `plan` then puts the most used
 *          experts on the fastest tier with room, under the same load cap as every other partition.
 * Inputs:  slider values (hit rate of one expert, room in memory, queries per second) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `plan_moe_experts` (a hit rate outside 0 to 1 is refused; heat = hit rate;
 *          bytes per touch = min(expert bytes, 4 * 1024 * 1024); one sequential read per touch),
 *          `touch_cost_us` (sequential touch = delay + bytes / speed), `plan` (order by heat x cost gain /
 *          bytes; a tier is skipped when full or when busy + queries_per_sec x heat x cost >
 *          max_tier_load x 1e6), and `DeviceClass::typical` in crates/nxdb/src/storage.rs (memory 20,000 MB/s
 *          and 1 us; NVMe 5,000 MB/s and 80 us; hard disk 150 MB/s and 8,000 us). Those drive figures are
 *          planning defaults written in the code, not measurements. The three experts, their order and
 *          their hit rates (0.05, 0.90, 0.75), the room for 2 experts in memory, 10 queries a second and the
 *          load cap of 0.5 are the values of the unit test `nxdb11_moe_expert_placement_from_hit_rates`.
 *          Each expert is taken to be at least 4 MiB, so one touch reads the 4 MiB cap. That size is this
 *          lab's own assumption: the test uses 100-byte stand-ins. The "deepseek-v3" preset in
 *          feasibility.rs counts 3 x 7168 x 2048 parameters for one expert, which is more than 4 MiB at
 *          any stored size from 0.2 bytes per parameter up. The hit-rate slider runs a little past 1, so
 *          the refusal of an out-of-range value shows.
 */

/** `plan_moe_experts`: bytes_per_touch = e.bytes.min(4 * 1024 * 1024). */
const TOUCH_BYTES = 4 * 1024 * 1024;
/** `DeviceClass::typical`: sequential read MB/s and microseconds for one small random read. */
const RAM = { name: 'Memory', mbps: 20000, us: 1 };
const NVME = { name: 'NVMe', mbps: 5000, us: 80 };
const HDD = { name: 'Hard disk', mbps: 150, us: 8000 };
/** Unit test `nxdb11_moe_expert_placement_from_hit_rates`: max_tier_load 0.5. */
const MAX_TIER_LOAD = 0.5;
/** The same test: experts e-hot-a and e-hot-b. Expert C stands for e-cold, whose hit rate is the slider. */
const HIT_A = 0.9;
const HIT_B = 0.75;

/** `touch_cost_us` for a sequential partition: delay + bytes / (MB/s) gives microseconds. */
const touchUs = (t) => t.us + TOUCH_BYTES / Math.max(t.mbps, 1e-3);

export default {
  id: 'nxdb-moe-hit-placement',
  title: 'Placing model experts by how often they are used',
  summary: 'Some large models are built from expert blocks, and the model uses only a few of them at a time. Given how often each expert is used (its hit rate), an NXDB function plans the most used experts onto the fastest storage, such as memory, and the rest onto the next tier. The usual room and load limits still apply.',
  status: 'experimental',
  statusNote: 'A library function, placement::plan_moe_experts. So far only its unit test calls it, so no nxdb command reaches it. The hit rates here are that test\'s example inputs and the drive speeds are planning figures. None is a measurement.',
  sources: [
    { path: 'crates/nxdb/src/placement.rs', symbols: ['plan_moe_experts', 'MoeExpertHit', 'plan', 'touch_cost_us', 'Partition', 'AccessPattern'] },
    { path: 'crates/nxdb/src/storage.rs', symbols: ['typical', 'DeviceClass', 'TypicalFigures'] },
  ],
  formula: 'heat = hit rate (must be 0 to 1);  bytes per touch = min(expert bytes, 4 MiB);  order by heat × (slowest cost − fastest cost) ÷ bytes;  each expert takes the fastest tier that has room and stays under its load cap',
  archetype: 'tiers',
  nodes: ['Experts and hit rates', 'Memory (fast tier)', 'Next tier', 'Plan'],
  controls: [
    { id: 'hit', label: 'Hit rate given for expert C', min: 0, max: 1.2, step: 0.05, value: 0.05 },
    { id: 'ram', label: 'Experts that fit in memory', min: 0, max: 3, step: 1, value: 2 },
    { id: 'qps', label: 'Queries per second', min: 0, max: 40, step: 1, value: 10 },
  ],
  modes: [
    { id: 'ram-nvme', label: 'Memory, then NVMe' },
    { id: 'ram-hdd', label: 'Memory, then hard disk' },
  ],

  /**
   * @param {{hit:number, ram:number, qps:number}} p Clean slider values.
   * @param {string} mode 'ram-nvme' or 'ram-hdd': the tier that takes what memory cannot hold.
   */
  model(p, mode) {
    const slow = mode === 'ram-hdd' ? HDD : NVME;
    // plan_moe_experts: a hit rate that is not within 0 to 1 is an error, and nothing is planned.
    const refused = p.hit < 0 || p.hit > 1;
    // The unit test's input order: e-cold (here C), e-hot-a (A), e-hot-b (B).
    const experts = [
      { name: 'C', hit: p.hit, order: 0, tier: 'none' },
      { name: 'A', hit: HIT_A, order: 1, tier: 'none' },
      { name: 'B', hit: HIT_B, order: 2, tier: 'none' },
    ];
    // plan: sort by density = heat x (cost on slowest - cost on fastest) / bytes, highest first. All experts
    // have the same bytes and the same cost gain, so the order is by hit rate. The sort is stable: equal
    // hit rates keep their input order.
    const sorted = experts.slice().sort((a, b) => (b.hit - a.hit) || (a.order - b.order));
    // plan: budget_us = max_tier_load * 1e6.
    const budget = MAX_TIER_LOAD * 1e6;
    // plan: tiers fastest first. Memory comes first for every 64 KiB reference touch. The next tier has room
    // for all three experts, as in the unit test.
    const tiers = [{ dev: RAM, room: p.ram, used: 0, busy: 0 }, { dev: slow, room: 3, used: 0, busy: 0 }];
    let expected = 0;
    let unplaced = 0;
    if (!refused) {
      for (const e of sorted) {
        for (const t of tiers) {
          // plan: the tier must have room for the whole expert.
          if (t.used + 1 > t.room) continue;
          const cost = touchUs(t.dev);
          const load = p.qps * e.hit * cost;
          // plan: the strain guard. A query rate of 0 turns it off.
          if (p.qps > 0 && t.busy + load > budget) continue;
          // plan: experts are read front to back (AccessPattern::Sequential), so a seek-bound tier is allowed.
          t.used += 1;
          t.busy += load;
          // PlacementPlan.expected_query_read_us: sum of heat x touch cost.
          expected += e.hit * cost;
          e.tier = t.dev.name;
          break;
        }
        if (e.tier === 'none') unplaced += 1;
      }
    }
    const inRam = tiers[0].used;
    const onSlow = tiers[1].used;
    const inputState = refused ? 'bad' : 'ok';
    // Step colours: bad = the call is refused, or an expert did not fit any tier; ok = the rest.
    const restState = refused || unplaced > 0 ? 'bad' : 'ok';
    const rate = (h) => h.toFixed(2);
    const plural = (n) => (n === 1 ? '' : 's');

    const table = {
      title: 'Experts in planner order',
      head: ['Expert', 'Hit rate', 'Placed on'],
      rows: sorted.map((e) => ({ cells: [e.name, rate(e.hit), refused ? 'not planned' : (e.tier === 'none' ? 'no tier' : e.tier)], cls: !refused && e.tier === 'none' ? 'bad' : undefined })),
    };
    const meter = {
      title: 'Where the experts went',
      total: 3,
      parts: [{ value: inRam, cls: 'ok' }, { value: onSlow, cls: 'accent' }, { value: refused ? 3 : unplaced, cls: 'over' }],
      left: `Memory ${inRam}, ${slow.name} ${onSlow}`,
      right: `Not placed ${refused ? 3 : unplaced}`,
    };

    let ramText = `Memory has room for ${p.ram} expert${plural(p.ram)}. The planner walks the list from the most used expert down and gives each one the fastest tier that still has room. ${inRam} expert${plural(inRam)} land${inRam === 1 ? 's' : ''} in memory.`;
    if (refused) ramText = 'Nothing is placed, because the call was refused.';
    let restText = `Memory holds all three experts, so nothing is sent to the ${slow.name === 'NVMe' ? 'NVMe drive' : 'hard disk'}.`;
    if (refused) restText = 'Nothing is placed, because the call was refused.';
    else if (unplaced > 0) restText = `${unplaced} expert${plural(unplaced)} found no tier. Memory was full, and adding ${unplaced === 1 ? 'its' : 'their'} reads would keep the ${slow.name === 'NVMe' ? 'NVMe drive' : 'hard disk'} busy for more than half of every second. That is the strain guard at work.`;
    else if (onSlow > 0) restText = `${onSlow} expert${plural(onSlow)} did not get a place in memory, so the ${slow.name === 'NVMe' ? 'NVMe drive' : 'hard disk'} takes ${onSlow === 1 ? 'it' : 'them'}.${slow.name === 'NVMe' ? '' : ' Each expert is read front to back, so a hard disk is allowed without a warning.'}`;
    let endText = 'Every expert has a place. The plan also reports the read time it predicts for one query: for each expert, its hit rate times the cost of one read on its tier, added up.';
    if (refused) endText = 'The function returns an error that names the expert whose hit rate is out of range. There is no plan.';
    else if (unplaced > 0) endText = `The plan lists ${unplaced} expert${plural(unplaced)} as unplaced and adds a warning. The predicted read time counts only the experts that have a place.`;

    return {
      metric: { label: 'Predicted read per query', value: expected, unit: 'µs' },
      steps: [
        {
          title: 'Check every hit rate',
          text: refused
            ? `A hit rate is the share of queries that use an expert, so it must be between 0 and 1. Expert C was given ${rate(p.hit)}. The whole call is refused before any planning.`
            : 'A hit rate is the share of queries that use an expert, so it must be between 0 and 1. All three are in range. Each expert becomes a partition whose heat is its hit rate. The rates here are example inputs, not measurements.',
          node: 0,
          state: inputState,
          kv: [['Expert A', rate(HIT_A)], ['Expert B', rate(HIT_B)], ['Expert C', rate(p.hit), refused ? 'bad' : undefined], ['Allowed range', '0 to 1']],
        },
        {
          title: 'Cost one read of an expert on each tier',
          text: 'One use of an expert is costed as one read of at most 4 MiB, front to back. Here each expert is taken to be 4 MiB or larger. On each tier (a kind of storage), the cost is one read delay plus the bytes divided by the read speed. Both are planning figures.',
          node: 0,
          state: inputState,
          kv: [['Bytes for one read', '4 MiB'], ['In memory', `${touchUs(RAM).toFixed(2)} µs`], [`On ${slow.name === 'NVMe' ? 'NVMe' : 'the hard disk'}`, `${touchUs(slow).toFixed(2)} µs`]],
        },
        {
          title: 'Give memory to the most used experts',
          text: ramText,
          node: 1,
          state: inputState,
          kv: [['Room in memory', `${p.ram} expert${plural(p.ram)}`], ['Experts in memory', String(inRam)]],
          table,
        },
        {
          title: 'Send the rest to the next tier',
          text: restText,
          node: 2,
          state: restState,
          kv: [[`Experts on ${slow.name === 'NVMe' ? 'NVMe' : 'the hard disk'}`, String(onSlow)], ['Room on this tier', 'all three experts'], ['Busy budget a second', '500,000 µs'], ['Planned busy time', `${Math.round(tiers[1].busy).toLocaleString('en-US')} µs`], ['Not placed', String(refused ? 3 : unplaced), restState === 'bad' ? 'bad' : 'good']],
          table,
        },
        {
          title: 'Report the plan',
          text: endText,
          node: 3,
          state: restState,
          kv: [['Experts in memory', String(inRam)], [`Experts on ${slow.name === 'NVMe' ? 'NVMe' : 'the hard disk'}`, String(onSlow)], ['Not placed', String(refused ? 3 : unplaced), restState === 'bad' ? 'bad' : 'good'], ['Predicted read, one query', `${expected.toFixed(2)} µs`]],
          meter,
        },
      ],
    };
  },

  // Worked by hand from plan_moe_experts, touch_cost_us and the loop in plan. One read is 4,194,304 bytes.
  // Touch cost: memory 1 + 4,194,304 / 20,000 = 210.7152 us; NVMe 80 + 4,194,304 / 5,000 = 918.8608 us;
  // hard disk 8,000 + 4,194,304 / 150 = 35,962.0267 us. Load cap 0.5, so the budget is 500,000 us a second.
  // 1. The unit test: C at 0.05, room for 2 in memory, NVMe next, 10 queries a second. Order A, B, C.
  //    A and B take memory, C goes to NVMe. Predicted = 0.9 * 210.7152 + 0.75 * 210.7152 + 0.05 * 918.8608
  //    = 189.6437 + 158.0364 + 45.9430 = 393.6231 us.
  // 2. C at 0.80: order A, C, B. A and C take memory, B goes to NVMe.
  //    Predicted = 189.6437 + 0.8 * 210.7152 + 0.75 * 918.8608 = 189.6437 + 168.5722 + 689.1456 = 1,047.3614 us.
  // 3. Hard disk next, no room in memory, C at 0.05: A adds 10 * 0.9 * 35,962.0267 = 323,658.24 us (fits).
  //    B would add 269,715.20, making 593,373.44, over 500,000: B is unplaced. C adds 17,981.01 (fits).
  //    Predicted = (0.9 + 0.05) * 35,962.0267 = 34,163.9253 us, with one expert unplaced.
  // 4. C given as 1.05: over 1, so the call is refused. Nothing is planned and the main number is 0.
  // 5. Hard disk next, room for 2 in memory, C at 0.05: A and B in memory, C on the hard disk.
  //    Predicted = 189.6437 + 158.0364 + 0.05 * 35,962.0267 = 347.6801 + 1,798.1013 = 2,145.7814 us.
  checks: [
    { params: { hit: 0.05, ram: 2, qps: 10 }, mode: 'ram-nvme', metric: 393.6231, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { hit: 0.8, ram: 2, qps: 10 }, mode: 'ram-nvme', metric: 1047.3614, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { hit: 0.05, ram: 0, qps: 10 }, mode: 'ram-hdd', metric: 34163.9253, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { hit: 1.05, ram: 2, qps: 10 }, mode: 'ram-nvme', metric: 0, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
    { params: { hit: 0.05, ram: 2, qps: 10 }, mode: 'ram-hdd', metric: 2145.7814, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
