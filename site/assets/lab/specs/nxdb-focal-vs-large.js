/**
 * File: site/assets/lab/specs/nxdb-focal-vs-large.js
 * Purpose: Visual Lab spec for the score behind "small model first, larger model for the unsure answers". It
 *          follows `escalation_eval` in crates/nxdb/src/escalate.rs: the least sure share of answered test
 *          items is marked for the larger model (`lowest`), and `side` counts how many of the marked answers
 *          were wrong (precision), how many of all wrong answers were marked (recall) and how many of the kept
 *          answers are right (kept accuracy). The report also gives the precision of marking at random.
 * Scope:   the lab shows how the score is worked out. It shows no measured result. The code scores the small
 *          model's answers only; what a larger model does with the marked answers is not computed anywhere in
 *          this repository except in one unit test on made-up items.
 * Inputs:  slider values (share marked, number of wrong answers) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `escalation_eval` (m = round(rate x n), clamped to 1..n; rates strictly between 0
 *          and 1), `side` (the three ratios), `random_precision` (wrong / n), the default rates
 *          "0.1,0.2,0.3,0.4" in `escalate_cmd` (bin/nxdb.rs). ITEMS = 100 and the 25 wrong answers of the
 *          default view are examples: they are the made-up items of the unit test
 *          `nxdb8_focal_with_escalation_beats_unassisted_baseline`, not a measurement.
 */

/** Example size of the held-out set. The code has no default; 100 is the item count of the unit test named above. */
const ITEMS = 100;

export default {
  id: 'nxdb-focal-vs-large',
  title: 'Scoring which answers to send to a larger model',
  summary: 'Sending a small model\'s unsure answers to a larger model only helps if low confidence really marks the wrong answers. NXDB scores that on test items whose right answers are known. This lab works the score out for 100 example items. It shows no measured result and no larger model\'s answers.',
  status: 'experimental',
  statusNote: 'An evaluation you run yourself: nxdb escalate eval FILE. It scores the small model\'s answers only. The gain from a larger model is covered in this repository by one unit test on made-up items, not by model runs.',
  sources: [
    { path: 'crates/nxdb/src/escalate.rs', symbols: ['escalation_eval', 'lowest', 'side', 'Side', 'kept_accuracy', 'random_precision', 'nxdb8_focal_with_escalation_beats_unassisted_baseline'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['escalate_cmd', 'escalation_eval'] },
  ],
  formula: 'm = round(rate × n), at least 1;  precision = wrong among the m least sure ÷ m;  recall = that count ÷ all wrong;  kept accuracy = right among the kept ÷ (n − m);  random precision = wrong ÷ n',
  archetype: 'pipeline',
  nodes: ['Answered test items', 'Least sure share', 'Marked answers', 'Kept answers'],
  controls: [
    // `escalation_eval` wants rates strictly between 0 and 1. 20 % is one of the defaults "0.1,0.2,0.3,0.4".
    { id: 'rate', label: 'Share sent to larger model', min: 5, max: 95, step: 5, value: 20, unit: '%' },
    // An input: how many of the 100 answers the small model got wrong. 25 is the unit test's made-up share.
    { id: 'wrong', label: 'Wrong answers out of 100', min: 0, max: 100, step: 1, value: 25 },
  ],
  modes: [
    { id: 'sorted', label: 'Unsure answers are wrong' },
    { id: 'random', label: 'Confidence tells nothing' },
    { id: 'reversed', label: 'Wrong answers look sure' },
  ],

  /**
   * @param {{rate:number, wrong:number}} p Clean slider values.
   * @param {string} mode Which answers have the lowest confidence: 'sorted' (the wrong ones), 'random' (no
   *        link between confidence and being right) or 'reversed' (the right ones).
   */
  model(p, mode) {
    const n = ITEMS;
    const wrong = p.wrong;
    // escalation_eval: `((rate * n as f64).round() as usize).clamp(1, n)` items are marked.
    const m = Math.min(n, Math.max(1, Math.round((p.rate / 100) * n)));
    // `lowest` marks the m least sure items. How many of them are wrong depends on the data, so the lab
    // offers three clear cases. 'random' uses the expected count, which is what `random_precision` stands for.
    let markedWrong;
    if (mode === 'sorted') markedWrong = Math.min(m, wrong);
    else if (mode === 'reversed') markedWrong = Math.max(0, m - (n - wrong));
    else markedWrong = (m * wrong) / n;

    // `side`: precision = esc_wrong / esc, recall = esc_wrong / wrong, kept_accuracy = kept_ok / kept.
    const precision = markedWrong / m;
    const recall = wrong > 0 ? markedWrong / wrong : null;
    const kept = n - m;
    const keptOk = (n - wrong) - (m - markedWrong);
    const keptAccuracy = kept > 0 ? keptOk / kept : 0;
    // escalation_eval: `random_precision: Some(wrong as f64 / n as f64)`.
    const randomPrecision = wrong / n;

    // The report gives precision and random precision side by side so they can be compared.
    const gap = precision - randomPrecision;
    const state = gap > 1e-9 ? 'ok' : (gap < -1e-9 ? 'bad' : 'warn');
    const reading = state === 'ok' ? 'Better than a random pick' : (state === 'bad' ? 'Worse than a random pick' : 'Same as a random pick');
    const pct = (x) => `${(x * 100).toFixed(1)} %`;
    // Counts are whole except in the 'random' case, where they are averages (two decimals are enough there).
    const count = (x) => (Number.isInteger(x) ? String(x) : x.toFixed(2));
    const caseText = {
      sorted: 'In this case the wrong answers are the ones the model was least sure of, so they are marked first. That is the best a confidence number can do.',
      random: 'In this case confidence has no link to being right. The marked answers hold the same share of wrong ones as the whole set. The count is an average, so it may not be whole.',
      reversed: 'In this case the model was most sure of its wrong answers, so the right ones are marked first. That is the worst a confidence number can do.',
    }[mode];

    const meter = {
      title: 'Where the 100 answers go',
      total: n,
      parts: [
        { value: keptOk, cls: 'ok' },
        { value: kept - keptOk, cls: 'over' },
        { value: m, cls: 'dim' },
      ],
      marks: [{ value: kept }],
      left: `Kept: ${count(keptOk)} right, ${count(kept - keptOk)} wrong`,
      right: `Marked: ${m}`,
    };

    return {
      metric: { label: 'Kept answers that are right', value: keptAccuracy * 100, unit: '%' },
      steps: [
        {
          title: 'Start from answered test items',
          text: `The score needs items whose right answer is known. This lab uses ${n} of them. The small model got ${wrong} wrong, so ${n - wrong} % of its answers are right before any is sent on.`,
          node: 0,
          state: 'ok',
          kv: [['Test items', n], ['Wrong answers', wrong], ['Right before sending any', `${n - wrong} %`]],
        },
        {
          title: 'Mark the least sure share',
          text: `The items are sorted by the model's confidence and the lowest ${p.rate} % are marked for the larger model. The count is rounded, and at least 1 item is always marked.`,
          node: 1,
          state: 'ok',
          kv: [['Marked', m], ['Kept', kept]],
        },
        {
          title: 'Count the wrong answers among the marked',
          text: `${caseText} Precision is the share of marked answers that were wrong.`,
          node: 2,
          state,
          kv: [['Wrong among the marked', count(markedWrong)], ['Precision', pct(precision), state === 'ok' ? 'good' : state], ['Precision of a random pick', pct(randomPrecision)], ['Reading', reading, state === 'ok' ? 'good' : state], ['Recall', recall === null ? 'none: no wrong answers' : pct(recall)]],
        },
        {
          title: 'Score the answers that are kept',
          text: 'Kept accuracy is the share of kept answers that are right. Recall is the share of all wrong answers that were marked. What a larger model then does with the marked answers is not part of this score.',
          node: 3,
          state,
          kv: [['Kept and right', count(keptOk)], ['Kept', kept], ['Kept accuracy', pct(keptAccuracy), state === 'ok' ? 'good' : state], ['Before sending any', pct((n - wrong) / n)]],
          meter,
        },
      ],
    };
  },

  // Worked by hand from `escalation_eval` and `side` in escalate.rs, with n = 100.
  // 1. Rate 20 %, 25 wrong, wrong answers least sure: m = round(0.2 x 100) = 20. All 20 marked are wrong:
  //    precision 20 / 20 = 1, against 25 / 100 = 0.25 at random. Recall 20 / 25 = 0.8. Kept 80, of which
  //    75 - (20 - 20) = 75 are right: 75 / 80 = 93.75 %.
  // 2. Same sliders, confidence tells nothing: 20 x 25 / 100 = 5 wrong among the marked, precision 0.25, the same
  //    as random. Kept right 75 - (20 - 5) = 60: 60 / 80 = 75 %, no better than before.
  // 3. Same sliders, wrong answers look sure: max(0, 20 - 75) = 0 wrong among the marked, precision 0, worse
  //    than random. Kept right 75 - 20 = 55: 55 / 80 = 68.75 %.
  // 4. Rate 40 %, 25 wrong, wrong answers least sure: m = 40, all 25 wrong are marked plus 15 right ones.
  //    Precision 25 / 40 = 0.625. Kept 60, right 75 - 15 = 60: 100 %.
  // 5. Rate 10 %, no wrong answers: m = 10, precision 0 / 10 = 0, the same as random (0). Kept 90, all right.
  checks: [
    { params: { rate: 20, wrong: 25 }, mode: 'sorted', metric: 93.75, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { rate: 20, wrong: 25 }, mode: 'random', metric: 75, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { rate: 20, wrong: 25 }, mode: 'reversed', metric: 68.75, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { rate: 40, wrong: 25 }, mode: 'sorted', metric: 100, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { rate: 10, wrong: 0 }, mode: 'sorted', metric: 100, states: ['ok', 'ok', 'warn', 'warn'] },
  ],
};
