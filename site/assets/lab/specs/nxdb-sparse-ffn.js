/**
 * File: site/assets/lab/specs/nxdb-sparse-ffn.js
 * Purpose: Visual Lab spec for picking the active rows of a model layer. It follows `SparseFfnSelector::select` in
 *          crates/nxdb/src/tiers.rs: rows whose activation, without its sign, is at or above a threshold are kept,
 *          strongest first, up to a row limit, and the kept share of all rows is reported as `bytes_fraction`.
 * Inputs:  slider values (threshold, row limit) cleaned by ../studio-model.js, and the case (which list of
 *          activations).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: the code has no built-in constant or default: the caller gives the activations, the
 *          threshold and the row limit. The first list (0.01, 0.85, 0.02, 0.92, 0.005, 0.44), the threshold 0.25 and
 *          the limit of 4 rows are the values of the unit test `nxdb22_23_24_sparse_ffn_memory_lookup_and_learned_cdf`
 *          in the same file. The other two lists are this lab's own examples. They show that the sign does not
 *          matter and that equal rows keep their order. No list is a measurement of a real model.
 *          Step colours: "warn" when rows over the threshold are left out by the row limit, "bad" when no row is
 *          kept. The code itself raises no error in either case. It just returns a shorter or an empty list.
 */

/** Activations per case. The first list is the unit test's; the others are examples made for this lab. */
const LISTS = {
  few: [0.01, 0.85, 0.02, 0.92, 0.005, 0.44],
  many: [0.61, -0.48, 0.33, -0.72, 0.29, 0.55],
  equal: [0.3, 0.3, 0.3, 0.3, 0.3, 0.3],
};

export default {
  id: 'nxdb-sparse-ffn',
  title: 'Picking the active rows of a model layer',
  summary: 'A layer of a language model holds many rows of weights. For any one word, many rows may react so weakly that they hardly matter. Given how strongly each row reacts (its activation), this function keeps the rows at or above a threshold, strongest first, up to a limit. Only those rows would then have to be read.',
  status: 'experimental',
  statusNote: 'Library code only: SparseFfnSelector::select in tiers.rs, called only by a unit test. The caller must already have the activations. The code does not predict them and does not read any row from a drive.',
  sources: [
    { path: 'crates/nxdb/src/tiers.rs', symbols: ['SparseFfnSelector', 'SparseFfnSelection', 'select', 'active_rows', 'bytes_fraction', 'max_rows', 'threshold'] },
  ],
  formula: 'keep a row if its activation without the sign ≥ threshold;  sort strongest first;  cut the list at the row limit;  share kept = rows kept ÷ all rows',
  archetype: 'matrix',
  nodes: ['Row activations', 'Threshold', 'Strongest first', 'Rows to read'],
  controls: [
    { id: 'threshold', label: 'Threshold', min: 0, max: 1, step: 0.01, value: 0.25 },
    { id: 'max', label: 'Row limit', min: 0, max: 6, step: 1, value: 4, unit: 'rows' },
  ],
  modes: [
    { id: 'few', label: 'A few strong rows' },
    { id: 'many', label: 'Many strong rows' },
    { id: 'equal', label: 'All rows equally strong' },
  ],

  /**
   * @param {{threshold:number, max:number}} p Clean slider values.
   * @param {string} mode 'few', 'many' or 'equal'.
   */
  model(p, mode) {
    const acts = LISTS[mode];
    // select: v.abs(), kept when a >= threshold.
    const rows = acts.map((v, i) => ({ i, v, a: Math.abs(v) }));
    const over = rows.filter((r) => r.a >= p.threshold);
    // select: sort_by total_cmp, highest first. The sort is stable, so equal rows keep their order.
    const sorted = over.slice().sort((x, y) => (y.a - x.a) || (x.i - y.i));
    // select: truncate(max_rows). A limit of 0 returns an empty list at once, which gives the same result.
    const kept = sorted.slice(0, p.max);
    const dropped = sorted.length - kept.length;
    // select: bytes_fraction = active_rows.len() / activations.len().
    const share = kept.length / acts.length;

    const endState = kept.length === 0 ? 'bad' : (dropped > 0 ? 'warn' : 'ok');
    const overState = over.length === 0 ? 'bad' : 'ok';
    const names = (list) => (list.length ? list.map((r) => r.i).join(', ') : 'none');
    const plural = (n) => (n === 1 ? '' : 's');
    const isKept = (r) => kept.includes(r);
    const table = (list, title) => ({
      title,
      head: ['Row', 'Activation', 'Result'],
      rows: list.map((r) => ({ cells: [String(r.i), String(r.v), isKept(r) ? 'kept' : (r.a >= p.threshold ? 'over the limit' : 'too weak')], cls: isKept(r) ? 'good' : (r.a >= p.threshold ? 'warn' : 'dim') })),
    });

    let limitText = over.length === 1
      ? `The one strong row fits under the limit of ${p.max}.`
      : `All ${over.length} strong rows fit under the limit of ${p.max}.`;
    if (over.length === 0) limitText = 'There is no strong row to keep.';
    else if (kept.length === 0) limitText = 'The limit is 0 rows, so nothing is kept.';
    else if (dropped > 0) limitText = `The limit is ${p.max} row${plural(p.max)}, but ${over.length} are strong enough. The weakest ${dropped === 1 ? 'one is' : `${dropped} are`} left out.${mode === 'equal' ? ' Equal rows keep their order, so the later ones go.' : ''} The function does not report this.`;

    return {
      metric: { label: 'Share of the rows kept', value: share * 100, unit: '%' },
      steps: [
        {
          title: 'Take the activation of each row',
          text: 'An activation is a number that says how strongly a row reacts. It can be negative. Only its size counts, so the sign is dropped. Rows are counted from 0. These are example numbers, not measurements.',
          node: 0,
          state: 'ok',
          kv: [['Rows', String(acts.length)]],
          table: table(rows, 'Activations'),
        },
        {
          title: 'Drop the weak rows',
          text: over.length === 0
            ? `No row reaches the threshold of ${p.threshold}. The function returns an empty list, not an error.`
            : `A row stays when its activation is at or above ${p.threshold}. ${over.length} of ${acts.length} rows ${over.length === 1 ? 'stays' : 'stay'}.`,
          node: 1,
          state: overState,
          kv: [['Threshold', String(p.threshold)], ['Rows at or above it', String(over.length), overState === 'ok' ? 'good' : 'bad']],
        },
        {
          title: 'Put the strongest first',
          text: over.length === 0 ? 'There is nothing to sort.' : 'The rows that are left are sorted by strength. This way the row limit cuts off the weakest ones.',
          node: 2,
          state: overState,
          kv: [['Order of the rows', names(sorted)]],
        },
        {
          title: 'Apply the row limit',
          text: limitText,
          node: 2,
          state: endState,
          kv: [['Row limit', String(p.max)], ['Kept', names(kept), endState === 'ok' ? 'good' : endState], ['Left out by the limit', String(dropped), dropped > 0 ? 'warn' : 'good']],
        },
        {
          title: 'Report what would be read',
          text: 'The share is the number of rows kept divided by all rows. It equals the share of bytes only when all rows have the same size. The function returns the list and the share. Reading the rows is up to the caller.',
          node: 3,
          state: endState,
          kv: [['Rows to read', `${kept.length} of ${acts.length}`], ['Share', `${(share * 100).toFixed(1)} %`]],
          table: table(rows, 'Result for each row'),
          meter: {
            title: 'Rows kept',
            total: acts.length,
            parts: [{ value: kept.length, cls: 'ok' }, { value: dropped, cls: 'warn' }, { value: acts.length - over.length, cls: 'dim' }],
            left: `Kept ${kept.length}, cut by limit ${dropped}`,
            right: `Too weak ${acts.length - over.length}`,
          },
        },
      ],
    };
  },

  // Worked by hand from SparseFfnSelector::select.
  // 1. The unit test: threshold 0.25, limit 4. Rows 3 (0.92), 1 (0.85) and 5 (0.44) stay: 3 of 6 = 50 %.
  // 2. The same list with a limit of 2: rows 3 and 1 stay, row 5 is cut: 2 of 6 = 33.3333 %.
  // 3. Threshold 0.95 is above 0.92, so no row stays: 0 %.
  // 4. Many strong rows, threshold 0.25, limit 4: all 6 are over it. Sorted 0.72, 0.61, 0.55, 0.48, 0.33, 0.29.
  //    Four stay, two are cut: 4 of 6 = 66.6667 %.
  // 5. Equal rows at 0.3, threshold 0.3: "at or above" keeps all 6, and a limit of 6 cuts none: 100 %.
  checks: [
    { params: { threshold: 0.25, max: 4 }, mode: 'few', metric: 50, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { threshold: 0.25, max: 2 }, mode: 'few', metric: 33.3333, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { threshold: 0.95, max: 4 }, mode: 'few', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { threshold: 0.25, max: 4 }, mode: 'many', metric: 66.6667, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { threshold: 0.3, max: 6 }, mode: 'equal', metric: 100, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
