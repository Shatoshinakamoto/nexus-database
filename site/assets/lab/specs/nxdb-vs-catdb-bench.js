/**
 * File: site/assets/lab/specs/nxdb-vs-catdb-bench.js
 * Purpose: Visual Lab spec for the scoring rules of the NXDB and catdb comparison (catdb is the NEXUS
 *          engine's own database format, which NXDB is compared with). It follows `score`, `wilson` and `pct` in
 *          scripts/bench/nxdb34_score.py: both systems answer the same questions, a question counts once, a
 *          failed answer counts as a miss, a question with no output line is reported as missing and left out of
 *          the rate, and the hit rate gets a 95 % range.
 * Scope:   the lab shows how a score is worked out from counts the reader picks. It shows no measured result of
 *          either system. The script prints one block per run and does not name a winner, so the lab does not
 *          either.
 * Inputs:  slider values (questions, share of returned answers that are a hit, questions with a problem) cleaned
 *          by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `wilson` (z = 1.959964, the value for a 95 % range), `score` (missing = targets
 *          without a line; n = lines seen, errors included; hit_rate = hits / n), `pct` (place
 *          round((n - 1) * p) of the sorted times, with p = 0.5 and 0.95). The start value of 2,000 questions is
 *          the default of `--known` and `--topical` in scripts/bench/prepare_dbpedia.py. The 50 % share and the
 *          100 problem questions are examples picked for this lab. They are not measurements.
 */

/** `wilson(k, n, z=1.959964)`: the z value of a 95 % range. */
const Z = 1.959964;

/** `wilson`: low and high end of the range for k hits in n questions, as fractions. (0, 0) when n is 0. */
function wilson(k, n) {
  if (n === 0) return [0, 0];
  const p = k / n;
  const d = 1 + (Z * Z) / n;
  const c = (p + (Z * Z) / (2 * n)) / d;
  const h = (Z * Math.sqrt((p * (1 - p)) / n + (Z * Z) / (4 * n * n))) / d;
  return [Math.max(0, c - h), Math.min(1, c + h)];
}

/** Python's round(): a value exactly half way goes to the even neighbour. `pct` uses it to pick a place. */
function pyRound(x) {
  const f = Math.floor(x);
  const rest = x - f;
  if (rest < 0.5) return f;
  if (rest > 0.5) return f + 1;
  return f % 2 === 0 ? f : f + 1;
}

const pc = (x) => `${(x * 100).toFixed(2)} %`;

export default {
  id: 'nxdb-vs-catdb-bench',
  title: 'Scoring two databases on the same search questions',
  summary: 'A script scores NXDB and catdb (the NEXUS engine\'s own database format) by the same rules on the same questions. A question is a hit when the text found holds what it asked for. The hit rate gets a 95 % range, which is wide when questions are few. This lab shows how the score is worked out, not a result.',
  status: 'experimental',
  statusNote: 'A test script you run yourself: python3 -I scripts/bench/nxdb34_score.py with --eval-known, --eval-topical and --run. It is not part of the nxdb program.',
  sources: [
    { path: 'scripts/bench/nxdb34_score.py', symbols: ['score', 'wilson', 'pct', 'normalise', 'errors', 'missing', 'hit_rate', 'hit_ci95'] },
    { path: 'scripts/bench/prepare_dbpedia.py', symbols: ['known', 'topical'] },
  ],
  formula: 'rate = hits ÷ n;  range = (rate + z² ÷ 2n ± z × √(rate × (1 − rate) ÷ n + z² ÷ 4n²)) ÷ (1 + z² ÷ n), z = 1.959964;  n = lines seen: failed answers count, missing lines do not',
  archetype: 'pipeline',
  nodes: ['Tool output lines', 'Hit or miss', '95 % range', 'Report'],
  controls: [
    // Default 2,000: `--known` and `--topical` in prepare_dbpedia.py.
    { id: 'questions', label: 'Questions in the test', min: 20, max: 4000, step: 20, value: 2000, unit: 'questions' },
    // An input: the reader picks it. 50 % is a neutral start value.
    { id: 'share', label: 'Returned answers that hit', min: 0, max: 100, step: 1, value: 50, unit: '%' },
    // An input: used by the second and third case. Never more than the questions in the test.
    { id: 'trouble', label: 'Questions with a problem', min: 0, max: 200, step: 10, value: 100, unit: 'questions' },
  ],
  modes: [
    { id: 'complete', label: 'Every question answered' },
    { id: 'errors', label: 'Some answers are errors' },
    { id: 'missing', label: 'Some lines are missing' },
  ],

  /**
   * @param {{questions:number, share:number, trouble:number}} p Clean slider values.
   * @param {string} mode 'complete', 'errors' (lines with an "error" field) or 'missing' (no line at all).
   */
  model(p, mode) {
    const targets = p.questions;
    const trouble = Math.min(p.trouble, targets);
    const missing = mode === 'missing' ? trouble : 0;
    const errors = mode === 'errors' ? trouble : 0;
    // score: n = len(seen). A line with an "error" is in `seen`; a question without a line is not.
    const n = targets - missing;
    // Lines that carry an answer. Only these have documents to check and a time.
    const returned = n - errors;
    const hits = Math.round((returned * p.share) / 100);
    // score: "hit_rate": hits / n if n else 0.0
    const rate = n > 0 ? hits / n : 0;
    const [lo, hi] = wilson(hits, n);
    // pct(v, p): s[round((len(s) - 1) * p)], places counted from 0. An empty list gives 0.0.
    const place = (q) => pyRound((returned - 1) * q) + 1;
    const empty = n === 0;

    const meter = {
      title: 'Hit rate and its range',
      total: 100,
      parts: [
        { value: lo * 100, cls: 'dim' },
        { value: (hi - lo) * 100, cls: 'accent' },
      ],
      marks: [{ value: rate * 100 }],
      left: `Range ${pc(lo)} to ${pc(hi)}`,
      right: `Rate ${pc(rate)}`,
    };

    return {
      metric: { label: 'Low end of the range', value: lo * 100, unit: '%' },
      steps: [
        {
          title: 'Match each output line to a question',
          text: missing > 0
            ? `${missing} questions have no output line. The report lists them as missing and leaves them out of the rate, so read the rate together with that number.`
            : 'Each line carries a question id. A line with an unknown id, or an id seen before, is skipped. Here every question has its line.',
          node: 0,
          state: empty ? 'bad' : (missing > 0 ? 'warn' : 'ok'),
          kv: [['Questions in the test', targets], ['Lines counted (n)', n], ['Missing', missing, missing > 0 ? 'warn' : 'good']],
        },
        {
          title: 'Count failed answers as misses',
          text: errors > 0
            ? `${errors} lines hold an error instead of an answer. They stay in the count, so each one is a miss and lowers the rate.`
            : 'A line that holds an error instead of an answer stays in the count and is a miss. Here no line holds an error.',
          node: 1,
          state: errors > 0 ? 'warn' : 'ok',
          kv: [['Lines with an error', errors, errors > 0 ? 'warn' : 'good'], ['Lines with an answer', returned]],
        },
        {
          title: 'Decide hit or miss',
          text: 'If a question asks for one known document, it is a hit when that document is in the context (the text handed to a model). If it asks about a topic, it is a hit when any document in the context comes from that topic.',
          node: 1,
          state: empty ? 'bad' : 'ok',
          kv: [['Hits', hits], ['Hit rate', empty ? 'none, no line to count' : `${hits} of ${n} = ${pc(rate)}`]],
        },
        {
          title: 'Work out the 95 % range',
          text: 'A rate from a sample of questions is only an estimate. The Wilson formula gives the range that fits it: a 95 % range built this way holds the true rate in about 95 of 100 tests. More questions make it narrower.',
          node: 2,
          state: empty ? 'bad' : 'ok',
          kv: [['Low end', pc(lo)], ['High end', pc(hi)], ['Width in points', ((hi - lo) * 100).toFixed(2)]],
          meter,
        },
        {
          title: 'Pick the middle and the slow answer time',
          text: 'Answer times are sorted from fast to slow. The report gives the time in the middle (p50) and the one that 95 of 100 answers do not pass (p95). Lines with an error have no time.',
          node: 3,
          state: returned === 0 ? 'bad' : 'ok',
          kv: returned === 0
            ? [['Times to sort', 'none, the report prints 0']]
            : [['Times to sort', returned], ['p50 is the time at place', place(0.5)], ['p95 is the time at place', place(0.95)]],
        },
      ],
    };
  },

  // Worked by hand from `wilson` with z = 1.959964, z x z = 3.841459.
  // 1) 2,000 lines, 1,000 hits: d = 1 + 3.841459/2000 = 1.0019207; the middle is 0.5;
  //    half width = 1.959964 x sqrt(0.25/2000 + 3.841459/16,000,000) / d = 1.959964 x 0.01119107 / 1.0019207 = 0.0218921.
  //    Low end 0.5 - 0.0218921 = 47.811 %.
  // 2) 100 lines, 50 hits: d = 1.0384146; half width = 1.959964 x sqrt(0.0025 + 0.0000960365) / d = 0.0961685. Low end 40.383 %.
  // 3) 100 of 2,000 lines are errors: 1,900 answers, 950 hits, still n = 2,000, rate 0.475.
  //    Middle (0.475 + 0.00096036) / 1.0019207 = 0.4750479; half width 1.959964 x sqrt(0.249375/2000 + 0.00000024009) / d
  //    = 0.0218647. Low end 45.318 %. The second step warns.
  // 4) 100 of 2,000 lines are missing: n = 1,900, 950 hits, rate 0.5. d = 1.0020218; half width 0.0224596. Low end 47.754 %.
  // 5) 20 questions, all without a line: n = 0, so wilson gives (0, 0) and there is nothing to score.
  checks: [
    { params: { questions: 2000, share: 50, trouble: 100 }, mode: 'complete', metric: 47.811, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { questions: 100, share: 50, trouble: 0 }, mode: 'complete', metric: 40.383, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { questions: 2000, share: 50, trouble: 100 }, mode: 'errors', metric: 45.318, states: ['ok', 'warn', 'ok', 'ok', 'ok'] },
    { params: { questions: 2000, share: 50, trouble: 100 }, mode: 'missing', metric: 47.754, states: ['warn', 'ok', 'ok', 'ok', 'ok'] },
    { params: { questions: 20, share: 50, trouble: 200 }, mode: 'missing', metric: 0, states: ['bad', 'ok', 'bad', 'bad', 'bad'] },
  ],
};
