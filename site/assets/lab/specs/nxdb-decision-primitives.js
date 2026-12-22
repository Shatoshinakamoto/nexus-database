/**
 * File: site/assets/lab/specs/nxdb-decision-primitives.js
 * Purpose: Visual Lab spec for the calibration report on one-shot decisions. A decision is a model's answer to
 *          a choice, score or yes/no question with one probability per option. The decisions are made by
 *          `nexus-runtime decide` in the nexus-engine repository. This repository holds the report that checks
 *          them, and the lab follows it: `calibration`, `tempered`, `fit_temperature` and `evaluate` in
 *          crates/nxdb/src/decision.rs.
 * Scope:   to keep three sliders, every record in the lab is the same yes/no decision: the model gives its
 *          answer the same probability each time, and a set share of the answers is right. Then all answers
 *          fall into one confidence bin and the formulas below are exact for that case.
 * Inputs:  slider values (stated confidence, share right, number of records) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `BINS` (10 equal-width confidence bins), the 1e-12 floor inside the logarithm in
 *          `calibration`, the search range 0.05..=20 of `fit_temperature`, and `half >= 10` in `evaluate` (a
 *          temperature is fitted on the first half only when that half has at least 10 records, so 20 in the
 *          file). The default 100 records is an example; the code has no default.
 */

/** `BINS` in decision.rs: confidence bins of equal width used for the calibration error. */
const BINS = 10;
/** `evaluate` in decision.rs: `if half >= 10 { fit_temperature(fit) } else { None }`. */
const MIN_FIT_HALF = 10;
/** `fit_temperature` in decision.rs searches the temperature between these two values. */
const T_MIN = 0.05;
const T_MAX = 20;

/**
 * `tempered` in decision.rs for two options: softmax of the log-probabilities divided by t.
 * @param {number} p Probability the model gives its answer (above 0.5, below 1).
 * @param {number} t Temperature.
 * @returns {number} Probability of the same answer after the temperature.
 */
function temperedTop(p, t) {
  const s = [Math.log(p) / t, Math.log(1 - p) / t];
  const m = Math.max(s[0], s[1]);
  return Math.exp(s[0] - m) / (Math.exp(s[0] - m) + Math.exp(s[1] - m));
}

/**
 * `fit_temperature` in decision.rs, round for round, for records that are all right: 80 rounds of a
 * golden-section search on the logarithm of the temperature, between ln 0.05 and ln 20, for the lowest negative
 * log-likelihood (`-tempered(lp, t)[*y].max(1e-12).ln()`). The lab runs the real search here because the answer
 * is not a clean formula: once the confidence rounds to exactly 1 the score stops changing, and the search
 * stops at the highest temperature where that is true.
 * @param {number} p Stated confidence (0.55..0.99).
 * @returns {number} Temperature in 0.05..=20.
 */
function searchedTemperature(p) {
  const nll = (lt) => -Math.log(Math.max(temperedTop(p, Math.exp(lt)), 1e-12));
  let a = Math.log(T_MIN);
  let b = Math.log(T_MAX);
  const g = (Math.sqrt(5) - 1) / 2;
  let c = b - g * (b - a);
  let d = a + g * (b - a);
  for (let i = 0; i < 80; i += 1) {
    if (nll(c) < nll(d)) b = d;
    else a = c;
    c = b - g * (b - a);
    d = a + g * (b - a);
  }
  return Math.exp((a + b) / 2);
}

/**
 * The temperature `fit_temperature` finds when every record is the same. It searches 0.05..=20 for the lowest
 * negative log-likelihood. For identical records that is where the confidence after the temperature equals the
 * share of right answers (the unit test `temperature_fit_softens_overconfidence` states the same rule), or the
 * end of the range when no temperature in it gets there. The formula below is that lowest point worked out
 * exactly; the search in decision.rs lands on it to about eight decimal places.
 * @param {number} p Stated confidence (0.55..0.99).
 * @param {number} a Share of answers that are right (0..1).
 * @returns {number} Temperature in 0.05..=20.
 */
function fittedTemperature(p, a) {
  // Confidence only falls to 0.5 as T grows, so an accuracy of 0.5 or less sends the search to the top end.
  if (a <= 0.5) return T_MAX;
  // Every answer right: the score only gets better as T shrinks, until the confidence rounds to 1.
  if (a >= 1) return searchedTemperature(p);
  const t = Math.log(p / (1 - p)) / Math.log(a / (1 - a));
  return Math.min(T_MAX, Math.max(T_MIN, t));
}

export default {
  id: 'nxdb-decision-primitives',
  title: 'Checking whether a model\'s confidence can be trusted',
  summary: 'A model can answer a yes or no question and say how sure it is. Before that number is trusted, a report compares it with how often the model is right. The gap is called the calibration error. One fitted number, a temperature, can then pull the stated confidence toward the truth.',
  status: 'opt-in',
  statusNote: 'A report you run yourself: nxdb decide-eval FILE, on the output of nexus-runtime decide. That program is in the nexus-engine repository, not here. A temperature is fitted only when the file has at least 20 answered records.',
  sources: [
    { path: 'crates/nxdb/src/decision.rs', symbols: ['calibration', 'tempered', 'fit_temperature', 'evaluate', 'Calibration', 'BINS', 'holdout_after'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['evaluate', 'parse_jsonl'] },
  ],
  formula: 'error (ECE) = sum over 10 confidence bins of |summed confidence − right answers| ÷ answers;  after a temperature T: probabilities = softmax(log-probabilities ÷ T);  T is fitted in 0.05 to 20 on the first half',
  archetype: 'pipeline',
  nodes: ['Decision records', 'Confidence bins', 'Temperature fit', 'Calibration report'],
  controls: [
    // An input: the probability the model gives its own answer. 90 is an example.
    { id: 'conf', label: 'Model\'s stated confidence', min: 55, max: 99, step: 1, value: 90, unit: '%' },
    // An input: how many of the answers are right. 70 is an example.
    { id: 'right', label: 'Answers that are right', min: 0, max: 100, step: 5, value: 70, unit: '%' },
    // An input: answered records in the file. `evaluate` needs 20 to fit. 100 is an example.
    { id: 'records', label: 'Answered records in file', min: 2, max: 200, step: 2, value: 100 },
  ],
  modes: [
    { id: 'raw', label: 'As the model said' },
    { id: 'fitted', label: 'With a fitted temperature' },
  ],

  /**
   * @param {{conf:number, right:number, records:number}} p Clean slider values.
   * @param {string} mode 'raw' (the report on the probabilities as given) or 'fitted' (the second half of the
   *        records after the temperature fitted on the first half).
   */
  model(p, mode) {
    const stated = p.conf / 100;
    const acc = p.right / 100;
    // evaluate: `let half = lrows.len() / 2;` the first half is used to fit, the second half is reported.
    const half = Math.floor(p.records / 2);
    const canFit = half >= MIN_FIT_HALF;
    const fitted = mode === 'fitted';
    const t = fitted && canFit ? fittedTemperature(stated, acc) : 1;
    const applied = fitted && canFit;
    const conf = applied ? temperedTop(stated, t) : stated;

    // `calibration` with every answer at the same confidence: they all fall into one bin, so
    // ece = |n x confidence - n x accuracy| / n.
    const bin = Math.min(Math.floor(stated * BINS), BINS - 1);
    const eceRaw = Math.abs(stated - acc);
    const ece = Math.abs(conf - acc);
    // Brier score of a two-option row: right answer 2(1 - c)^2, wrong answer 2c^2.
    const brier = acc * 2 * (1 - conf) ** 2 + (1 - acc) * 2 * conf ** 2;
    // `nll -= p[*y].max(1e-12).ln()`.
    const nll = -(acc * Math.log(Math.max(conf, 1e-12)) + (1 - acc) * Math.log(Math.max(1 - conf, 1e-12)));

    const honest = (x) => x < 1e-9;
    const rawState = honest(eceRaw) ? 'ok' : 'warn';
    const rawReading = honest(eceRaw) ? 'Honest' : (stated > acc ? 'Too sure of itself' : 'Not sure enough');
    // A gap is left only when the search ran into an end of its range (0.05 or 20) before closing it.
    const atEnd = applied && !honest(ece);
    let fitState = 'ok';
    let fitText = 'This case applies no temperature, so the report shows the probabilities as the model gave them. Pick the other case to see what a fitted temperature does.';
    if (fitted && !canFit) {
      fitState = 'bad';
      fitText = `The file has ${p.records} answered records, so the first half holds ${half}. The fit needs at least ${MIN_FIT_HALF} there, which means 20 in the file. No temperature is fitted and the second half is not reported.`;
    } else if (fitted) {
      fitState = atEnd ? 'warn' : 'ok';
      fitText = atEnd
        ? `The search for a temperature runs from ${T_MIN} to ${T_MAX}. Here it ends at ${Number(t.toFixed(3))}, the end of that range, and a gap is left. One number cannot fix a model whose answers are this far from its confidence.`
        : `The log-probabilities of the first ${half} records are divided by a temperature T. The T that makes them fit the right answers best is kept. Here T is ${t.toFixed(3)}: above 1 it lowers the confidence, below 1 it raises it.`;
    }
    const lastState = fitted && !canFit ? 'bad' : (honest(ece) ? 'ok' : 'warn');
    const meter = {
      title: 'Confidence against right',
      total: 1,
      parts: [
        { value: Math.min(conf, acc), cls: 'ok' },
        { value: ece, cls: honest(ece) ? 'ok' : 'warn' },
      ],
      marks: [{ value: acc }],
      left: `Confidence ${conf.toFixed(3)}`,
      right: `Right ${acc.toFixed(2)}`,
    };

    return {
      metric: { label: 'Calibration error (ECE)', value: ece, unit: '' },
      steps: [
        {
          title: 'Read the answered records',
          text: `Each record is one decision: a probability for each option, and the answer that was right. In this lab every record is the same yes or no decision. The model gives its answer ${p.conf} % and is right ${p.right} % of the time.`,
          node: 0,
          state: 'ok',
          kv: [['Answered records', p.records], ['Stated confidence', `${p.conf} %`], ['Answers right', `${p.right} %`]],
        },
        {
          title: 'Sort the answers into confidence bins',
          text: `Answers are sorted into ${BINS} bins by confidence. In each bin the summed confidence is compared with the number of right answers. The gaps are added up and divided by the number of answers. That is the calibration error, ECE for short.`,
          node: 1,
          state: rawState,
          kv: [['Bin of these answers', `${bin * 10} to ${bin * 10 + 10} %`], ['Error as the model said', eceRaw.toFixed(3)], ['Reading', rawReading, rawState === 'ok' ? 'good' : 'warn']],
        },
        {
          title: 'Fit one temperature',
          text: fitText,
          node: 2,
          state: fitState,
          kv: [['First half, used to fit', half], ['Temperature', applied ? t.toFixed(3) : 'none applied'], ['Confidence after', conf.toFixed(3)]],
        },
        {
          title: 'Report how far confidence is off',
          text: 'The report gives the calibration error with two more scores. The Brier score is the squared gap between the probabilities and what happened. The negative log-likelihood punishes being sure and wrong. For all three, lower is better.',
          node: 3,
          state: lastState,
          kv: [['Calibration error (ECE)', ece.toFixed(3), lastState === 'ok' ? 'good' : lastState], ['Brier score', brier.toFixed(3)], ['Negative log-likelihood', nll.toFixed(3)], ['Accuracy', `${p.right} %`]],
          meter,
        },
      ],
    };
  },

  // Worked by hand from `calibration`, `tempered`, `fit_temperature` and `evaluate` in decision.rs.
  // 1. As the model said, 90 % sure, 70 % right: one bin, error |0.9 - 0.7| = 0.2. Too sure: warning.
  // 2. Fitted, same sliders, 100 records: the first half has 50 records, enough to fit. The best T makes the
  //    confidence equal 0.7: T = ln(0.9 / 0.1) / ln(0.7 / 0.3) = 2.1972 / 0.8473 = 2.593. Error 0.
  // 3. Fitted, same sliders, 10 records: the first half has 5, under 10, so nothing is fitted. The error
  //    stays 0.2 and the step is refused.
  // 4. Fitted, 90 % sure, 40 % right: no temperature brings the confidence under 0.5, so the search ends at 20.
  //    ln(9) / 20 = 0.109861. e^0.109861 = 1.116123. Confidence 1.116123 / 2.116123 = 0.527438.
  //    Error 0.527438 - 0.4 = 0.127438. Warning.
  // 5. As the model said, 90 % sure, 50 % right: |0.9 - 0.5| = 0.4, the case in the unit test of `calibration`.
  // 6. As the model said, 70 % sure, 70 % right: error 0. Honest.
  checks: [
    { params: { conf: 90, right: 70, records: 100 }, mode: 'raw', metric: 0.2, states: ['ok', 'warn', 'ok', 'warn'] },
    { params: { conf: 90, right: 70, records: 100 }, mode: 'fitted', metric: 0, states: ['ok', 'warn', 'ok', 'ok'] },
    { params: { conf: 90, right: 70, records: 10 }, mode: 'fitted', metric: 0.2, states: ['ok', 'warn', 'bad', 'bad'] },
    { params: { conf: 90, right: 40, records: 100 }, mode: 'fitted', metric: 0.127438, states: ['ok', 'warn', 'warn', 'warn'] },
    { params: { conf: 90, right: 50, records: 100 }, mode: 'raw', metric: 0.4, states: ['ok', 'warn', 'ok', 'warn'] },
    { params: { conf: 70, right: 70, records: 100 }, mode: 'raw', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
