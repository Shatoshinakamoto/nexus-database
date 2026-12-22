/**
 * File: site/assets/lab/specs/nxdb-physics-bounds.js
 * Purpose: Visual Lab spec for the per-token time bound. It follows crates/nxdb/src/feasibility.rs: one token
 *          cannot take less time than the largest of three costs. The costs are the arithmetic for the weights
 *          the token uses, the bytes read from memory and the bytes read from disk. The lab runs the rule of
 *          `bound_with` on the two built-in model presets and the "low-end-laptop" machine preset.
 * Inputs:  slider values (stored bytes per parameter, tokens per weight pass, hit rate given) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `model_preset` ("deepseek-v3": 16.6e9 parameters read for every token, 20.4e9
 *          routed per token, 653e9 routed stored; "twil-8b": 8.79e9, all read for every token),
 *          `machine_preset` ("low-end-laptop": 10e9 bytes of memory for the model, 40 GB/s memory, 3,000 MB/s
 *          storage, 150 GFLOP/s), `bound_with` (2 FLOPs per active parameter), `MAX_TOKENS_PER_PASS` (64), and
 *          the command's default of 0.5625 bytes per parameter (`--bpp` in crates/nxdb/src/bin/nxdb.rs). The
 *          machine preset holds typical values written in the code, not measurements; the model presets are
 *          parameter counts the code derives from public model configs. The 0.9 start value of the
 *          hit-rate slider is the value the unit test `measured_hit_rate_helps_but_physics_remains` uses. The
 *          command has no default for `--hit`: without it the even-routing rule (`CacheModel::Uniform`) applies.
 */

/** `model_preset("deepseek-v3")`: 16.6e9 always read, 20.4e9 routed per token, 653e9 routed stored. */
const MOE = { always: 16.6e9, routedActive: 20.4e9, routedTotal: 653.0e9 };
/** `model_preset("twil-8b")`: 8.79e9 parameters, all read for every token, nothing routed. */
const DENSE = { always: 8.79e9, routedActive: 0, routedTotal: 0 };
/** `machine_preset("low-end-laptop")`: memory for the model, memory GB/s, storage MB/s, GFLOP/s. */
const HW = { ramBytes: 10e9, memGbS: 40.0, storageMbS: 3000.0, gflops: 150.0 };

const gb = (bytes) => `${(bytes / 1e9).toFixed(2)} GB`;
const sec = (s) => `${s.toFixed(4)} s`;

export default {
  id: 'nxdb-physics-bounds',
  title: 'Least possible time per token on a given machine',
  summary: 'NXDB works out the least time one token (a small piece of text) can take on a machine. A token needs a fixed amount of arithmetic, and its weights (the model\'s stored numbers) must be read from memory or disk. The largest of the three costs is the floor. Splitting a model into files cannot remove bytes it must read.',
  status: 'opt-in',
  statusNote: 'A separate command: nxdb bound --model NAME --machine NAME. Optional flags are --bpp, --hit and --tokens-per-pass. This lab uses built-in presets. The machine preset holds typical values, not measurements.',
  sources: [
    { path: 'crates/nxdb/src/feasibility.rs', symbols: ['bound_with', 'model_preset', 'machine_preset', 'CacheModel', 'MAX_TOKENS_PER_PASS', 'Bound'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['bound_with', 'CacheModel', 'MAX_TOKENS_PER_PASS'] },
  ],
  formula: 'time ≥ max(compute, memory read, disk read);  compute = 2 × active parameters ÷ operations per second;  memory read = (always bytes ÷ tokens per pass + routed bytes × hit) ÷ memory speed;  disk read = routed bytes × (1 − hit) ÷ disk speed',
  archetype: 'matrix',
  nodes: ['Compute', 'Memory read', 'Disk read', 'Time per token'],
  controls: [
    { id: 'bpp', label: 'Stored bytes per parameter', min: 0.2, max: 2, step: 0.0125, value: 0.5625, unit: 'bytes' },
    { id: 'tpp', label: 'Tokens per weight pass', min: 1, max: 64, step: 1, value: 1 },
    { id: 'hit', label: 'Hit rate given with --hit', min: 0, max: 1, step: 0.05, value: 0.9 },
  ],
  modes: [
    { id: 'moe-uniform', label: '671B MoE, even routing' },
    { id: 'moe-measured', label: '671B MoE, hit rate given' },
    { id: 'dense', label: '8B dense model' },
  ],

  /**
   * @param {{bpp:number, tpp:number, hit:number}} p Clean slider values.
   * @param {string} mode 'moe-uniform', 'moe-measured' or 'dense'.
   */
  model(p, mode) {
    const m = mode === 'dense' ? DENSE : MOE;
    // bound_with: sizes in bytes at the chosen storage format.
    const alwaysBytes = m.always * p.bpp;
    const routedTotalBytes = m.routedTotal * p.bpp;
    const routedTok = m.routedActive * p.bpp;
    const ramLeft = Math.max(HW.ramBytes - alwaysBytes, 0);
    const fits = alwaysBytes <= HW.ramBytes;
    // bound_with: nothing routed means every read is a memory read. CacheModel::Uniform takes the share of
    // routed bytes that fit in the memory left over. CacheModel::Measured takes the caller's value.
    let hit = 1;
    if (routedTotalBytes > 0) hit = mode === 'moe-measured' ? p.hit : Math.min(ramLeft / routedTotalBytes, 1);
    const active = m.always + m.routedActive;
    // bound_with: 2 FLOPs per active parameter. Tokens per pass does not divide this.
    const computeS = (2 * active) / (HW.gflops * 1e9);
    // bound_with: one pass over the always-read weights serves `tpp` tokens. Routed reads are not divided.
    const ramReadS = (alwaysBytes / p.tpp + routedTok * hit) / (HW.memGbS * 1e9);
    const storageReadS = (routedTok * (1 - hit)) / (HW.storageMbS * 1e6);
    let best = Math.max(computeS, ramReadS, storageReadS);
    let sum = computeS + ramReadS + storageReadS;
    // bound_with: the same order of tests as the code (storage first, then memory, then compute).
    let boundBy = 'compute';
    if (best === storageReadS && storageReadS > 0) boundBy = 'storage';
    else if (best === ramReadS) boundBy = 'memory';
    // bound_with: always-read weights that do not fit are read from disk again for every token.
    let extra = 0;
    if (!fits) {
      extra = (alwaysBytes - HW.ramBytes) / p.tpp / (HW.storageMbS * 1e6);
      best += extra;
      sum += extra;
      boundBy = 'does_not_fit';
    }
    // Step colours: bad = the code reports does_not_fit; warn = the disk read is the largest cost; ok = the rest.
    const endState = !fits ? 'bad' : (boundBy === 'storage' ? 'warn' : 'ok');
    const binds = { compute: 'the arithmetic', memory: 'the memory read', storage: 'the disk read' };

    const hitText = mode === 'dense'
      ? 'A dense model reads all of its weights for every token. Nothing is routed, so once the weights fit in memory nothing has to come from disk.'
      : (mode === 'moe-measured'
        ? 'A mixture-of-experts (MoE) model reads only a few expert blocks per token. Here the hit rate is the value given with --hit, which is meant to come from a measured run. A hit means the expert was already in memory. The start value 0.9 is a unit test example.'
        : 'A mixture-of-experts (MoE) model reads only a few expert blocks per token. With no measured value, every expert counts as equally likely. The hit rate is then the share of all expert bytes that fit in the memory left over.');

    const meter = {
      title: 'Three costs for one token',
      total: sum,
      parts: [
        { value: computeS, cls: 'accent' },
        { value: ramReadS, cls: 'cyan' },
        { value: storageReadS, cls: 'amber' },
        { value: extra, cls: 'red' },
      ],
      marks: [{ value: best }],
      left: `Best case ${sec(best)}`,
      right: `No overlap ${sec(sum)}`,
    };

    return {
      metric: { label: 'Least time per token', value: best, unit: 's' },
      steps: [
        {
          title: 'See if the always-read weights fit in memory',
          text: `Some weights (the model's stored numbers) are read for every token, so they must stay in memory. Here they take ${gb(alwaysBytes)} and the machine has ${gb(HW.ramBytes)} for the model. ${fits ? 'They fit.' : 'They do not fit, so the part left over is read from disk again on every pass.'}`,
          node: 1,
          state: fits ? 'ok' : 'bad',
          kv: [['Model preset', mode === 'dense' ? 'twil-8b' : 'deepseek-v3'], ['Machine preset', 'low-end-laptop'], ['Always-read weights', gb(alwaysBytes)], ['Memory for the model', gb(HW.ramBytes)], ['Memory left over', gb(ramLeft)], ['Fits', fits ? 'yes' : 'no', fits ? 'good' : 'bad']],
        },
        {
          title: 'Work out how often routed weights are in memory',
          text: hitText,
          node: 1,
          state: 'ok',
          kv: [['Routed weights stored', gb(routedTotalBytes)], ['Routed weights per token', gb(routedTok)], ['Hit rate', `${(hit * 100).toFixed(2)} %`]],
        },
        {
          title: 'Compute: two operations per active parameter',
          text: `Each token costs 2 arithmetic operations for every parameter it uses. That is ${(active / 1e9).toFixed(2)} billion parameters here, on a machine preset of 150 billion operations a second. More tokens per pass do not lower this cost.`,
          node: 0,
          state: 'ok',
          kv: [['Active parameters', `${(active / 1e9).toFixed(2)} billion`], ['Compute time', sec(computeS)]],
        },
        {
          title: 'Memory read: move the weights that are in memory',
          text: `The always-read weights are read once per pass, so ${p.tpp} token${p.tpp === 1 ? '' : 's'} in a pass share${p.tpp === 1 ? 's' : ''} that read. Routed weights found in memory are read for every token. The preset memory speed is 40 GB a second.`,
          node: 1,
          state: 'ok',
          kv: [['Always-read, per token', gb(alwaysBytes / p.tpp)], ['Routed, from memory', gb(routedTok * hit)], ['Memory read time', sec(ramReadS)]],
        },
        {
          title: 'Disk read: get the routed weights that missed',
          text: fits
            ? 'Routed weights that are not in memory come from disk, at the preset 3,000 MB a second. More tokens per pass do not divide this cost, because tokens in one pass usually pick different experts.'
            : 'Routed weights that are not in memory come from disk, at the preset 3,000 MB a second. The always-read weights that did not fit are added here: they are read from disk again for every pass.',
          node: 2,
          state: endState,
          kv: [['Routed, from disk', gb(routedTok * (1 - hit))], ['Disk read time', sec(storageReadS)], ['Extra re-read from disk', sec(extra), extra > 0 ? 'bad' : undefined]],
        },
        {
          title: 'Take the largest of the three',
          text: fits
            ? `The best case lets arithmetic, memory and disk overlap fully, so the floor is the largest cost. Here ${binds[boundBy]} sets it. Real time cannot be lower: work on a long prompt is left out of this bound.`
            : 'The code reports does_not_fit. The best case is the largest cost plus the disk re-read of the weights that did not fit. The code treats this as too slow for interactive use on this machine.',
          node: 3,
          state: endState,
          kv: [['Bound by', boundBy, endState === 'ok' ? 'good' : endState], ['Best case per token', sec(best)], ['No overlap per token', sec(sum)], ['Best case tokens a second', (1 / best).toFixed(3)]],
          meter,
        },
      ],
    };
  },

  // Worked by hand from bound_with and the two presets. Machine: 10e9 bytes, 40 GB/s, 3,000 MB/s, 150 GFLOP/s.
  // 1. MoE, even routing, 0.5625 bytes, 1 token per pass:
  //    always = 16.6e9 * 0.5625 = 9.3375e9 (fits); left = 0.6625e9; stored = 653e9 * 0.5625 = 367.3125e9;
  //    hit = 0.6625 / 367.3125 = 0.0018036; per token = 20.4e9 * 0.5625 = 11.475e9;
  //    compute = 2 * 37e9 / 150e9 = 0.4933; memory = (9.3375e9 + 11.475e9 * 0.0018036) / 40e9 = 0.2340;
  //    disk = 11.475e9 * (1 - 0.0018036) / 3e9 = 3.8181. Largest: disk, 3.8181 s (storage, a warning).
  // 2. MoE, measured hit rate 0.9: memory = (9.3375e9 + 10.3275e9) / 40e9 = 0.4916;
  //    disk = 1.1475e9 / 3e9 = 0.3825; compute 0.4933 is now the largest (compute, fine).
  // 3. Dense 8.79e9, 0.5625 bytes: always = 4.944375e9; compute = 17.58e9 / 150e9 = 0.1172;
  //    memory = 4.944375e9 / 40e9 = 0.12361; disk = 0. Largest: memory, 0.12361 s.
  // 4. Dense, 4 tokens per pass: memory = 0.12361 / 4 = 0.0309, so compute 0.1172 s is the largest.
  // 5. Dense at 2 bytes: always = 17.58e9 > 10e9, does not fit. memory = 17.58e9 / 40e9 = 0.4395;
  //    re-read = (17.58e9 - 10e9) / 3e9 = 2.52667; total = 0.4395 + 2.52667 = 2.96617 s (does_not_fit).
  // 6. MoE, even routing, 1.0625 bytes: always = 17.6375e9, does not fit; left = 0, so hit = 0;
  //    per token = 21.675e9; disk = 21.675e9 / 3e9 = 7.225; re-read = 7.6375e9 / 3e9 = 2.54583;
  //    total = 7.225 + 2.54583 = 9.77083 s (does_not_fit).
  checks: [
    { params: { bpp: 0.5625, tpp: 1, hit: 0.9 }, mode: 'moe-uniform', metric: 3.8181, states: ['ok', 'ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { bpp: 0.5625, tpp: 1, hit: 0.9 }, mode: 'moe-measured', metric: 0.49333, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { bpp: 0.5625, tpp: 1, hit: 0.9 }, mode: 'dense', metric: 0.12361, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { bpp: 0.5625, tpp: 4, hit: 0.9 }, mode: 'dense', metric: 0.1172, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { bpp: 2, tpp: 1, hit: 0.9 }, mode: 'dense', metric: 2.96617, states: ['bad', 'ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { bpp: 1.0625, tpp: 1, hit: 0.9 }, mode: 'moe-uniform', metric: 9.77083, states: ['bad', 'ok', 'ok', 'ok', 'bad', 'bad'] },
  ],
};
