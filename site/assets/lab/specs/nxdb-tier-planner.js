/**
 * File: site/assets/lab/specs/nxdb-tier-planner.js
 * Purpose: Visual Lab spec for the tier placement planner and its strain guard. It follows `plan` and
 *          `touch_cost_us` in crates/nxdb/src/placement.rs: each partition goes to the fastest tier that has
 *          room and whose planned busy time stays under a share of every second. The lab replays the greedy
 *          loop of `plan` for a few equal partitions, so the guard can be seen moving load to the next tier.
 * Inputs:  slider values (queries per second, load cap, number of partitions) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `touch_cost_us` (random touch = reads x delay + bytes / speed), `plan` (a tier
 *          is skipped when busy + queries_per_sec x heat x cost > max_tier_load x 1e6), `default_strain`
 *          (max_tier_load 0.5), `validate` (max_tier_load 0.05 to 1.0), the serde default of
 *          `queries_per_sec` (0, which turns the guard off), and `DeviceClass::typical` in
 *          crates/nxdb/src/storage.rs (NVMe 5,000 MB/s and 80 us; SATA SSD 500 MB/s and 100 us; hard disk
 *          150 MB/s, 8,000 us and avoid_random). Those drive figures are planning defaults written in the
 *          code, not measurements. The partitions are the ones of the unit test
 *          `strain_guard_moves_load_to_next_tier`: 3 of them, heat 1.0, random access, 4 reads and 65,536
 *          bytes per touch. The two tier sets are the ones of that test (NVMe and SATA SSD) and of
 *          `random_partition_on_hdd_only_with_warning` (a hard disk only). Every tier has room for all
 *          partitions here, so only the load cap decides.
 */

/** `DeviceClass::typical`: sequential read MB/s, microseconds for one small random read, avoid_random. */
const TIERS = {
  nvme: { name: 'NVMe', mbps: 5000, us: 80, avoid: false },
  ssd: { name: 'SATA SSD', mbps: 500, us: 100, avoid: false },
  hdd: { name: 'Hard disk', mbps: 150, us: 8000, avoid: true },
};
/** Test helper `part` in placement.rs: 4 small reads and 65,536 bytes per touch, random access. */
const READS_PER_TOUCH = 4;
const BYTES_PER_TOUCH = 65536;
/** Unit test `strain_guard_moves_load_to_next_tier`: every query touches every partition once. */
const HEAT = 1.0;

/** `touch_cost_us` for a random-access partition: reads x delay + bytes / (MB/s) gives microseconds. */
const touchUs = (t) => READS_PER_TOUCH * t.us + BYTES_PER_TOUCH / Math.max(t.mbps, 1e-3);
const whole = (v) => Math.round(v).toLocaleString('en-US');

export default {
  id: 'nxdb-tier-planner',
  title: 'Placing partitions on drives under a load cap',
  summary: 'NXDB keeps data in many partition files. The planner picks a storage tier (memory, NVMe, SSD or hard disk) for each one, fastest tier first. A tier is skipped when it is full, or when the reads planned for it would keep it busy for more than a set share of every second. That second limit is the strain guard.',
  status: 'opt-in',
  statusNote: 'A separate command: nxdb plan INPUT.json. The strain guard works only when the input gives queries_per_sec above 0. The cap, max_tier_load, defaults to 0.5. Drive speeds here are planning figures for each drive class, not measurements.',
  sources: [
    { path: 'crates/nxdb/src/placement.rs', symbols: ['plan', 'touch_cost_us', 'validate', 'default_strain', 'PlacementInput', 'AccessPattern', 'strain_guard_moves_load_to_next_tier', 'random_partition_on_hdd_only_with_warning'] },
    { path: 'crates/nxdb/src/storage.rs', symbols: ['typical', 'DeviceClass', 'TypicalFigures'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['PlacementInput'] },
  ],
  formula: 'touch cost = reads × delay + bytes ÷ speed;  load = queries per second × heat × touch cost;  a tier is skipped when its load so far + this load > max_tier_load × 1,000,000 µs a second',
  archetype: 'tiers',
  nodes: ['Partitions', 'Fastest tier', 'Next tier', 'Plan'],
  controls: [
    { id: 'qps', label: 'Queries per second', min: 0, max: 1600, step: 5, value: 0 },
    { id: 'cap', label: 'Load cap for each tier', min: 5, max: 100, step: 1, value: 50, unit: '%' },
    { id: 'parts', label: 'Partitions to place', min: 1, max: 8, step: 1, value: 3 },
  ],
  modes: [
    { id: 'nvme-ssd', label: 'NVMe and SATA SSD' },
    { id: 'hdd-only', label: 'Hard disk only' },
  ],

  /**
   * @param {{qps:number, cap:number, parts:number}} p Clean slider values.
   * @param {string} mode 'nvme-ssd' or 'hdd-only': the tiers the planner may use.
   */
  model(p, mode) {
    // plan: tiers sorted fastest first by a 64 KiB random touch. NVMe (80 + 65,536 / 5,000 = 93.1 us) comes
    // before SATA SSD (100 + 65,536 / 500 = 231.1 us).
    const order = mode === 'hdd-only' ? [TIERS.hdd] : [TIERS.nvme, TIERS.ssd];
    // plan: budget_us = max_tier_load * 1e6, the busy microseconds a tier may plan for each second.
    const budget = (p.cap / 100) * 1e6;
    const busy = order.map(() => 0);
    const placed = order.map(() => 0);
    let unplaced = 0;
    let seekWarnings = 0;
    let expected = 0;
    // plan: equal partitions keep their input order, and each one walks the tiers fastest first.
    for (let i = 0; i < p.parts; i++) {
      let chosen = -1;
      let fallback = -1;
      for (let ti = 0; ti < order.length; ti++) {
        const cost = touchUs(order[ti]);
        const load = p.qps * HEAT * cost;
        // plan: the strain guard. A query rate of 0 turns it off.
        if (p.qps > 0 && busy[ti] + load > budget) continue;
        // plan: a random-access partition skips a seek-bound tier, but remembers it as a last resort.
        if (order[ti].avoid) {
          if (fallback < 0) fallback = ti;
          continue;
        }
        chosen = ti;
        break;
      }
      if (chosen < 0 && fallback >= 0) {
        // plan: "only fits on seek-bound tier" warning.
        seekWarnings += 1;
        chosen = fallback;
      }
      if (chosen >= 0) {
        const cost = touchUs(order[chosen]);
        placed[chosen] += 1;
        busy[chosen] += p.qps * HEAT * cost;
        // PlacementPlan.expected_query_read_us: sum of heat x touch cost.
        expected += HEAT * cost;
      } else {
        unplaced += 1;
      }
    }
    // PlacementPlan.tier_load = busy microseconds / 1e6, shown here in percent.
    const loadPct = (i) => busy[i] / 1e4;
    const guardOn = p.qps > 0;
    const second = order.length > 1;
    const rest = p.parts - placed[0];
    const plural = (n) => (n === 1 ? '' : 's');
    const fillState = seekWarnings > 0 ? 'warn' : 'ok';
    const restState = unplaced > 0 ? 'bad' : 'ok';
    const endState = unplaced > 0 ? 'bad' : (seekWarnings > 0 ? 'warn' : 'ok');

    const tierMeter = (i) => ({
      title: `Busy time on ${order[i].name}`,
      total: budget,
      parts: [{ value: busy[i], cls: 'used' }],
      marks: [{ value: budget }],
      left: `Planned ${loadPct(i).toFixed(2)} %`,
      right: `Cap ${p.cap} %`,
    });
    const countMeter = {
      title: 'Where the partitions went',
      total: p.parts,
      parts: [
        { value: placed[0], cls: seekWarnings > 0 ? 'warn' : 'ok' },
        { value: second ? placed[1] : 0, cls: 'accent' },
        { value: unplaced, cls: 'over' },
      ],
      left: `Placed ${p.parts - unplaced} of ${p.parts}`,
      right: `Not placed ${unplaced}`,
    };

    let restText = 'There is no other tier in this case. A partition that would push the hard disk past its busy budget stays without a place.';
    if (second) {
      restText = rest === 0
        ? 'Nothing is left over, so the next tier stays empty.'
        : `${rest} partition${plural(rest)} would push NVMe past its budget. The SATA SSD is tried next, against its own budget. ${placed[1]} land${placed[1] === 1 ? 's' : ''} there.`;
    }
    let endText = 'Every partition has a place and every tier stays within its load cap. The plan also reports the read time it predicts for one query.';
    if (unplaced > 0) endText = `${unplaced} partition${plural(unplaced)} did not fit any tier. The plan lists ${unplaced === 1 ? 'it' : 'them'} as unplaced and adds a warning. Every tier has room here, so the load cap is the reason.`;
    else if (seekWarnings > 0) endText = 'Every partition has a place, but the plan warns that random-access partitions sit on a seek-bound tier. That is a disk where a moving part must travel before each read.';

    const costRows = order.map((t) => [`${t.name}, one touch`, `${touchUs(t).toFixed(2)} µs`]);
    const endRows = [[`On ${order[0].name}`, String(placed[0])]];
    if (second) endRows.push([`On ${order[1].name}`, String(placed[1])]);
    endRows.push(['Not placed', String(unplaced), unplaced > 0 ? 'bad' : 'good']);
    endRows.push(['Predicted read, one query', `${expected.toFixed(2)} µs`]);

    return {
      metric: { label: 'Planned load, fastest tier', value: loadPct(0), unit: '%', limit: p.cap },
      steps: [
        {
          title: 'Cost one touch of a partition on each tier',
          text: 'A touch is one read of a partition by a query. Here a touch makes 4 small reads and moves 64 KiB. Its cost on a tier is 4 times the delay of one small read there, plus the bytes divided by the read speed. The delays and speeds are planning figures.',
          node: 0,
          state: 'ok',
          kv: [['Partitions to place', String(p.parts)], ['Room on each tier', 'enough for all of them'], ...costRows],
        },
        {
          title: 'Set the busy budget of each tier',
          text: guardOn
            ? `Each tier may spend at most ${p.cap} % of every second on these reads. One partition adds queries per second × heat × touch cost. Heat is how often one query touches the partition, here once.`
            : 'No query rate is given, so the strain guard is off and sets no limit. This is the default: the guard works only when the input gives queries_per_sec above 0.',
          node: 1,
          state: 'ok',
          kv: [['Strain guard', guardOn ? 'on' : 'off'], ['Busy budget a second', `${whole(budget)} µs`], ['One partition adds', `${whole(p.qps * HEAT * touchUs(order[0]))} µs a second`]],
        },
        {
          title: 'Fill the fastest tier',
          text: second
            ? `Partitions are taken one at a time. Each goes to the fastest tier whose planned busy time stays within the budget. ${placed[0]} of ${p.parts} land${placed[0] === 1 ? 's' : ''} on NVMe.`
            : `The only tier is a hard disk. Small random reads are slow there, so the planner uses it for them only when no other tier fits, and adds a warning. ${placed[0]} of ${p.parts} land${placed[0] === 1 ? 's' : ''} on it.`,
          node: 1,
          state: fillState,
          kv: [[`On ${order[0].name}`, String(placed[0])], ['Planned load', `${loadPct(0).toFixed(2)} %`], ['Load cap', `${p.cap} %`]],
          meter: tierMeter(0),
        },
        {
          title: 'Send the rest to the next tier',
          text: restText,
          node: 2,
          state: restState,
          kv: second
            ? [['Left over from NVMe', String(rest)], ['On SATA SSD', String(placed[1])], ['Planned load', `${loadPct(1).toFixed(2)} %`]]
            : [['Left over', String(rest)], ['Next tier', 'none']],
          meter: second ? tierMeter(1) : undefined,
        },
        {
          title: 'Report the plan',
          text: endText,
          node: 3,
          state: endState,
          kv: endRows,
          meter: countMeter,
        },
      ],
    };
  },

  // Worked by hand from touch_cost_us and the loop in plan.
  // Touch cost: NVMe 4 * 80 + 65,536 / 5,000 = 333.1072 us; SATA SSD 4 * 100 + 65,536 / 500 = 531.072 us;
  // hard disk 4 * 8,000 + 65,536 / 150 = 32,436.9067 us.
  // 1. The unit test: 100 queries a second, cap 8 % (budget 80,000 us), 3 partitions, NVMe and SATA SSD.
  //    Each adds 33,310.72 us on NVMe. Two fit (66,621.44). The third would make 99,932.16, over the budget,
  //    so it goes to the SSD (53,107.2). NVMe load = 66,621.44 / 1e6 = 6.6621 %. Nothing is unplaced.
  // 2. 800 queries a second, cap 50 % (budget 500,000 us): one adds 266,485.76 on NVMe, a second would make
  //    532,971.52, over. The SSD takes one (424,857.6), a second would make 849,715.2, over. One partition
  //    is unplaced. NVMe load = 26.6486 %.
  // 3. Hard disk only, 5 queries a second, cap 50 %: each adds 162,184.53; three make 486,553.6, within
  //    500,000. All are placed, each with the seek-bound warning. Load = 48.6554 %.
  // 4. Hard disk only, 10 queries a second: one adds 324,369.07; a second would make 648,738.13, over.
  //    One is placed with the warning, two are unplaced. Load = 32.4369 %.
  // 5. No query rate (0): the guard is off, all three land on NVMe and the planned load is 0 %.
  checks: [
    { params: { qps: 100, cap: 8, parts: 3 }, mode: 'nvme-ssd', metric: 6.6621, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { qps: 800, cap: 50, parts: 3 }, mode: 'nvme-ssd', metric: 26.6486, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { qps: 5, cap: 50, parts: 3 }, mode: 'hdd-only', metric: 48.6554, states: ['ok', 'ok', 'warn', 'ok', 'warn'] },
    { params: { qps: 10, cap: 50, parts: 3 }, mode: 'hdd-only', metric: 32.4369, states: ['ok', 'ok', 'warn', 'bad', 'bad'] },
    { params: { qps: 0, cap: 50, parts: 3 }, mode: 'nvme-ssd', metric: 0, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
