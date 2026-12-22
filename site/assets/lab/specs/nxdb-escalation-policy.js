/**
 * File: site/assets/lab/specs/nxdb-escalation-policy.js
 * Purpose: Visual Lab spec for the escalation policy. It follows crates/nxdb/src/escalate.rs: a small model's
 *          probabilities are read through a stored temperature (`confidence`, which calls `tempered` in
 *          decision.rs), and `Policy::step` then returns one of three steps: accept, escalate (ask a larger
 *          model, at most once) or uncertain. The command refuses to judge when no temperature is stored.
 * Scope:   `Policy::step` is called only by `nxdb escalate decide` (`escalate_cmd`), which prints the step for
 *          each record. Nothing in this repository calls a larger model; acting on the step is the caller's job.
 *          The lab reduces a decision to two options (yes or no); real records may have more.
 * Inputs:  slider values (the model's own probability, the stored temperature, the threshold) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `MAX_ESCALATIONS` (1) and `Policy::step` in escalate.rs; `tempered` in decision.rs
 *          (softmax of log-probabilities / T); the temperature range 0.05..=20 from `Temperatures::validate`;
 *          the threshold range (strictly between 0 and 1) from `Policy::new`; the refusal without a stored
 *          temperature and the raw value T = 1 from `escalate_cmd` in bin/nxdb.rs. The code has no default
 *          threshold (--threshold is required): 0.8 is the value its unit test and its docs example use.
 */

/** `MAX_ESCALATIONS` in escalate.rs: a request is sent to a larger model at most once. */
const MAX_ESCALATIONS = 1;

/**
 * `tempered` in decision.rs for a decision with two options: softmax of the log-probabilities divided by t.
 * @param {number} p The model's own probability of its top option (0.5..1).
 * @param {number} t Temperature (0.05..20).
 * @returns {number} The top option's probability after the temperature.
 */
function temperedTop(p, t) {
  const s = [Math.log(p) / t, Math.log(1 - p) / t];
  const m = Math.max(s[0], s[1]);
  const z = Math.exp(s[0] - m) + Math.exp(s[1] - m);
  // `confidence` in escalate.rs takes the largest probability. With p of 0.5 or more that is the first one.
  return Math.max(Math.exp(s[0] - m) / z, Math.exp(s[1] - m) / z);
}

export default {
  id: 'nxdb-escalation-policy',
  title: 'When a small model\'s answer goes to a larger model',
  summary: 'A small model answers and says how sure it is. That number can be too high, so NXDB first corrects it with a stored temperature. If the corrected confidence is below your threshold, the policy answers: ask a larger model, once. A second unsure answer is marked uncertain. NXDB only names the step. It calls no model.',
  status: 'opt-in',
  statusNote: 'Runs only when you call nxdb escalate decide with --model NAME, --threshold T and either --temps FILE or --raw. Fit the temperatures first with nxdb escalate fit. --attempt 1 marks answers that already came from the larger model.',
  sources: [
    { path: 'crates/nxdb/src/escalate.rs', symbols: ['Policy', 'step', 'Step', 'confidence', 'MAX_ESCALATIONS', 'Temperatures', 'validate'] },
    { path: 'crates/nxdb/src/decision.rs', symbols: ['tempered'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['escalate_cmd', 'attempt'] },
  ],
  formula: 'confidence = largest of softmax(log-probabilities ÷ T);  accept if confidence ≥ threshold;  else escalate if attempt < 1;  else return the answer marked uncertain',
  archetype: 'pipeline',
  nodes: ['Small model answer', 'Stored temperature', 'Threshold check', 'Next step'],
  controls: [
    // An input: the probability the small model gives its top option of a yes or no decision. 90 is an example.
    { id: 'prob', label: 'Model\'s own probability', min: 50, max: 99, step: 1, value: 90, unit: '%' },
    // Range 0.05..=20 is `Temperatures::validate`. 1 changes nothing; it is what --raw uses in `escalate_cmd`.
    { id: 'temp', label: 'Stored temperature', min: 0.05, max: 20, step: 0.05, value: 1 },
    // `Policy::new` wants a value strictly between 0 and 1. No default in the code; 0.8 is its test's value.
    { id: 'threshold', label: 'Threshold', min: 0.05, max: 0.95, step: 0.05, value: 0.8 },
  ],
  modes: [
    { id: 'first', label: 'First answer' },
    { id: 'second', label: 'After one escalation' },
    { id: 'no-temp', label: 'No temperature stored' },
  ],

  /**
   * @param {{prob:number, temp:number, threshold:number}} p Clean slider values.
   * @param {string} mode 'first' (attempt 0), 'second' (attempt 1) or 'no-temp' (no stored temperature).
   */
  model(p, mode) {
    const raw = p.prob / 100;
    const head = {
      title: 'Read the model\'s own probabilities',
      text: `The small model answers a yes or no question and gives each option a probability. Here it gives its answer ${p.prob} %. That number is the model's own claim. It has not been checked against how often the model is right.`,
      node: 0,
      state: 'ok',
      kv: [['Its answer', `${p.prob} %`], ['The other option', `${100 - p.prob} %`]],
    };

    if (mode === 'no-temp') {
      // escalate_cmd: with --temps and no entry for (model, kind) the record gets an error, not a step.
      return {
        metric: { label: 'Raw confidence, not used', value: raw, unit: '' },
        steps: [
          head,
          {
            title: 'Look up the stored temperature',
            text: 'No temperature is stored for this model and this kind of decision. The command refuses to judge the answer, so a raw probability can never pass the threshold unnoticed. Fit one with nxdb escalate fit, or pass --raw on purpose.',
            node: 1,
            state: 'bad',
            kv: [['Stored temperature', 'none'], ['Result', 'Refused', 'bad']],
          },
          {
            title: 'Compare with the threshold',
            text: 'Not reached. Without a temperature there is no corrected confidence to compare.',
            node: 2,
            state: 'bad',
            kv: [['Threshold', p.threshold.toFixed(2)], ['Compared', 'no', 'bad']],
          },
          {
            title: 'Decide the next step',
            text: 'Not reached. The record gets an error message in place of a step, and the answer is not accepted.',
            node: 3,
            state: 'bad',
            kv: [['Step', 'none', 'bad']],
          },
        ],
      };
    }

    // escalate.rs `confidence`: the chosen option and its probability after dividing log-probabilities by T.
    // The sliders give round numbers, and taking a logarithm and undoing it leaves noise in the last binary
    // digit (0.9 comes back as 0.8999999999999999). Rounding to 12 decimals removes only that noise, so a
    // confidence that equals the threshold is accepted, as the `>=` test in `Policy::step` says. Real records carry
    // the runtime's own log-probabilities and are compared as they are.
    const conf = Math.round(temperedTop(raw, p.temp) * 1e12) / 1e12;
    // escalate.rs `Policy::step`: accept at or above the threshold, else escalate once, else uncertain.
    const attempt = mode === 'second' ? 1 : 0;
    const accept = conf >= p.threshold;
    const step = accept ? 'accept' : (attempt < MAX_ESCALATIONS ? 'escalate' : 'uncertain');
    const state = step === 'accept' ? 'ok' : (step === 'escalate' ? 'warn' : 'bad');
    const stepText = {
      // `nxdb escalate decide` prints the step. Nothing in this repository sends a request to another model.
      accept: 'The corrected confidence reaches the threshold. The step is accept: the answer can be used as it is.',
      escalate: 'The corrected confidence is below the threshold and this is the first answer. The step is escalate: the caller should ask a larger model, or search wider, one time. NXDB only prints the step. It does not call a model.',
      uncertain: 'The corrected confidence is below the threshold and the one escalation is already used. The step is uncertain: the answer should be passed on marked as uncertain. There is no second escalation.',
    }[step];
    const meter = {
      title: 'Confidence and threshold',
      total: 1,
      parts: [{ value: conf, cls: step === 'accept' ? 'ok' : (step === 'escalate' ? 'warn' : 'over') }],
      marks: [{ value: p.threshold }],
      left: `Confidence ${conf.toFixed(3)}`,
      right: `Threshold ${p.threshold.toFixed(2)}`,
    };

    return {
      metric: { label: 'Corrected confidence', value: conf, unit: '' },
      steps: [
        head,
        {
          title: 'Correct them with the stored temperature',
          text: 'The logarithm of each probability is divided by the temperature T. The results are turned back into probabilities that add up to 1. T above 1 lowers the confidence, T below 1 raises it. One T is fitted and stored for each model and kind of decision.',
          node: 1,
          state: 'ok',
          kv: [['Temperature T', p.temp], ['Confidence before', raw.toFixed(3)], ['Confidence after', conf.toFixed(3)]],
        },
        {
          title: 'Compare with the threshold',
          text: `The corrected confidence is ${conf.toFixed(3)} and the threshold is ${p.threshold.toFixed(2)}. At or above the threshold the answer is trusted.`,
          node: 2,
          state: accept ? 'ok' : 'warn',
          kv: [['Confidence', conf.toFixed(3)], ['Threshold', p.threshold.toFixed(2)], ['Reaches it', accept ? 'yes' : 'no', accept ? 'good' : 'warn']],
          meter,
        },
        {
          title: 'Decide the next step',
          text: stepText,
          node: 3,
          state,
          kv: [['Escalations used so far', attempt], ['Escalations allowed', MAX_ESCALATIONS], ['Step', step, state === 'ok' ? 'good' : state]],
          meter,
        },
      ],
    };
  },

  // Worked by hand from `tempered` (decision.rs) and `Policy::step` (escalate.rs).
  // 1. Probability 0.9, T = 1: nothing changes, confidence 0.9. 0.9 >= 0.8: accept.
  // 2. Probability 0.9, T = 2: the two probabilities become sqrt(0.9) = 0.948683 and sqrt(0.1) = 0.316228.
  //    0.948683 / (0.948683 + 0.316228) = 0.75. 0.75 < 0.8 on the first answer (attempt 0 < 1): escalate.
  // 3. The same after one escalation (attempt 1): still 0.75 < 0.8, and 1 is not under 1: uncertain.
  // 4. Probability 0.8, T = 0.5: 0.8^2 = 0.64 and 0.2^2 = 0.04. 0.64 / 0.68 = 0.941176. 0.9412 >= 0.9: accept.
  // 5. No stored temperature: the command refuses. The raw 0.9 is shown as "not used".
  checks: [
    { params: { prob: 90, temp: 1, threshold: 0.8 }, mode: 'first', metric: 0.9, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { prob: 90, temp: 2, threshold: 0.8 }, mode: 'first', metric: 0.75, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { prob: 90, temp: 2, threshold: 0.8 }, mode: 'second', metric: 0.75, states: ['ok', 'ok', 'warn', 'bad'] },
    { params: { prob: 80, temp: 0.5, threshold: 0.9 }, mode: 'first', metric: 0.941176, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { prob: 90, temp: 2, threshold: 0.8 }, mode: 'no-temp', metric: 0.9, states: ['ok', 'bad', 'bad', 'bad'] },
  ],
};
