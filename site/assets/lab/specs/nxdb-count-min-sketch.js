/**
 * File: site/assets/lab/specs/nxdb-count-min-sketch.js
 * Purpose: Visual Lab spec for the Count-Min sketch. It follows `CountMinSketch` in crates/nxdb/src/words.rs:
 *          `observe` adds a key's count to one counter in each of 4 rows, and `estimate` returns the smallest
 *          of the key's 4 counters. Another key that lands on the same counter can only push it up, so the
 *          estimate is never below the true count.
 * Inputs:  slider values (how often the key was added, the count of another key, in how many rows the two
 *          share a counter) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: the 4 rows are the fixed row count of `CountMinSketch` (`rows: [Vec<u32>; 4]`).
 *          Counters are `u32` and `observe` adds with `saturating_add`, so one counter stops at 4,294,967,295.
 *          `to_bytes` writes 8 bytes of `MAGIC`, 4 bytes of width and 4 rows of 4-byte counters: 12 + 16 x width
 *          bytes. `MAX_WIDTH` (1 << 20) is the most counters per row. The type has no default width, so the lab
 *          does not use one: which counters two keys share is set with a slider, not worked out from a width.
 */

/** Rows of counters in `CountMinSketch` (fixed by the type: `rows: [Vec<u32>; 4]`). */
const ROWS = 4;

/** Writes a whole number with thousands separators, the same on every machine. */
const num = (v) => v.toLocaleString('en-US');

export default {
  id: 'nxdb-count-min-sketch',
  title: 'Count-Min sketch: a count that is never too low',
  summary: 'A Count-Min sketch counts how often keys were seen in a small table of 4 rows of counters. Each key adds to one counter in every row. Its estimate is the smallest of its 4 counters. Other keys can land on the same counters and push them up, so an estimate can be too high. Until a counter is full, it is never too low.',
  status: 'experimental',
  statusNote: 'Library code only. The type CountMinSketch exists in words.rs with a unit test, but no nxdb command and no store read path calls it yet.',
  sources: [
    { path: 'crates/nxdb/src/words.rs', symbols: ['CountMinSketch', 'observe', 'estimate', 'hash_row', 'to_bytes', 'from_bytes', 'MAX_WIDTH', 'MAGIC'] },
  ],
  formula: 'add: counter[row][hash_row(row, key) mod width] += count, in each of 4 rows;  estimate = smallest of the key\'s 4 counters;  saved size = 12 + 16 × width bytes',
  archetype: 'pipeline',
  nodes: ['Key', 'Rows of counters', 'Smallest counter', 'Estimate'],
  controls: [
    { id: 'count', label: 'Times the key was added', min: 0, max: 1000, step: 1, value: 10, unit: 'times' },
    { id: 'other', label: 'Count of another key', min: 0, max: 1000, step: 1, value: 5, unit: 'times' },
    { id: 'shared', label: 'Rows with a shared counter', min: 0, max: 4, step: 1, value: 1, unit: 'rows' },
  ],
  modes: [
    { id: 'lookup', label: 'Look up one key' },
  ],

  /**
   * @param {{count:number, other:number, shared:number}} p Clean slider values.
   * @param {string} mode 'lookup' (the only case, so it is not read).
   */
  model(p, mode) {
    // CountMinSketch::observe: every add of the key raises its counter in each of the 4 rows. In `shared`
    // of those rows another key hashes to the same counter and has added its own count there.
    const counters = [];
    for (let r = 0; r < ROWS; r++) counters.push(r < p.shared ? p.count + p.other : p.count);
    // CountMinSketch::estimate: the minimum across the 4 rows.
    const estimate = Math.min(...counters);
    const tooHigh = estimate - p.count;
    const exact = tooHigh === 0;
    const state = exact ? 'ok' : 'warn';

    const table = {
      title: 'The key\'s 4 counters',
      head: ['Row', 'Shared', 'Counter'],
      rows: counters.map((c, r) => ({ cells: [`Row ${r + 1}`, r < p.shared ? 'yes' : 'no', num(c)], cls: c === estimate ? 'good' : 'dim' })),
    };

    return {
      metric: { label: 'Estimate', value: estimate, unit: 'times' },
      steps: [
        {
          title: 'Hash the key once for each row',
          text: 'The sketch is a table of 4 rows of counters. A hash is a fixed scramble of the key\'s bytes. Each row scrambles with its own start value, so the same key points to one counter in every row, usually at a different place.',
          node: 0,
          state: 'ok',
          kv: [['Rows', ROWS], ['Counter picked in a row', 'hash mod width'], ['Saved size', '12 + 16 x width bytes']],
        },
        {
          title: 'Add the count in all 4 rows',
          text: `The key was added ${num(p.count)} times. Each add raises its counter in every row, so all 4 of its counters hold at least ${num(p.count)}. A counter stops at 4,294,967,295 instead of wrapping around, so only a count above that value could read too low.`,
          node: 1,
          state: 'ok',
          kv: [['True count of the key', num(p.count)], ['Counters raised per add', ROWS]],
        },
        {
          title: 'Another key lands on some of the same counters',
          text: `The table is small, so two keys can point to the same counter. Here another key, added ${num(p.other)} times, shares the counter in ${p.shared} of the 4 rows. Those counters hold both counts.`,
          node: 1,
          state: 'ok',
          kv: [['Rows with a shared counter', p.shared], ['Rows the key has alone', ROWS - p.shared]],
          table,
        },
        {
          title: 'Take the smallest of the 4 counters',
          text: exact
            ? 'A shared counter can only be too high, never too low. The smallest counter is one that holds the key\'s own count and nothing else, so the estimate is exact.'
            : `All 4 counters are shared, so even the smallest one holds the other key's count too. The estimate is ${num(tooHigh)} too high. It still cannot be below the true count.`,
          node: 2,
          state,
          kv: [['Smallest counter', num(estimate)], ['True count', num(p.count)], ['Too high by', num(tooHigh), exact ? 'good' : 'warn']],
          table,
        },
        {
          title: 'Report the estimate',
          text: p.count === 0 && !exact
            ? `This key was never added, yet the sketch answers ${num(estimate)}. A key that was seen is never reported as unseen. The reverse can happen when every row is shared.`
            : `The sketch answers ${num(estimate)} for this key. The true count is ${num(p.count)}. The answer is ${exact ? 'exact' : 'too high'}, and by the rule of the smallest counter it is never too low.`,
          node: 3,
          state,
          kv: [['Estimate', num(estimate), exact ? 'good' : 'warn'], ['Below the true count', 'never', 'good']],
        },
      ],
    };
  },

  // Worked by hand from CountMinSketch::observe and CountMinSketch::estimate.
  // Key added 10 times, other key 5, 1 shared row: counters 15, 10, 10, 10. Smallest = 10: exact.
  // 4 shared rows: counters 15, 15, 15, 15. Smallest = 15: 5 too high.
  // Key never added (0), other key 5, 4 shared rows: counters 5, 5, 5, 5. Estimate 5 for an unseen key.
  // Key never added, 3 shared rows: counters 5, 5, 5, 0. Smallest = 0: exact.
  // The unit test's numbers: "alpha" added 7 and then 5 = 12, "beta" added 3. With no shared row the
  // counters are 12, 12, 12, 12: estimate 12. (The test itself only asserts "at least 12", because it does
  // not know which rows the two keys share.)
  checks: [
    { params: { count: 10, other: 5, shared: 1 }, mode: 'lookup', metric: 10, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { count: 10, other: 5, shared: 4 }, mode: 'lookup', metric: 15, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { count: 0, other: 5, shared: 4 }, mode: 'lookup', metric: 5, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { count: 0, other: 5, shared: 3 }, mode: 'lookup', metric: 0, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { count: 12, other: 3, shared: 0 }, mode: 'lookup', metric: 12, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
