/**
 * File: site/assets/lab/specs/nxdb-qwen3guard.js
 * Purpose: Visual Lab spec for guard-model scores. A guard model is a small model that scores a prompt for each
 *          kind of harm. nexus-engine runs the model (Qwen3Guard) and prints a verdict, which the operator
 *          saves to a file. This lab follows the part that lives in this repository: `verdict_scores` in
 *          crates/nxdb/src/guards.rs decides which scores of a verdict are accepted, and
 *          `Registry::evaluate_at` lets a guard the operator defined use one of them. The code limits the
 *          names of the scores, not which guards read them: any guard from a guards file, switchable or
 *          locked, may name a qwen3guard score. The two built-in guards read `nexus-content-safety/*` scores,
 *          which a verdict can never supply.
 * Inputs:  slider values (how many scores the file holds, the score for one guard, that guard's threshold)
 *          cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `MAX_VERDICT_SCORES` (32), `MAX_VERDICT_BYTES` (1 MiB), `QWEN3GUARD_PREFIX`
 *          ("qwen3guard/"), the name rule (1 to 32 of a-z and "-"), the value range 0..=1 and the refusal texts,
 *          all in `verdict_scores`. The example guard (classifier `qwen3guard/illegal`, threshold 0.5, action
 *          flag, not fail_closed) is the one in the unit test `verdict_scores_drive_switchable_guards_only`.
 *          The default of 12 scores is the number of names listed in the comment on `QWEN3GUARD_PREFIX`. The
 *          default score 0.8 is an example input. No benchmark result is used anywhere in this lab.
 *          The 1 MiB cap is on the verdict text itself: nxdb.rs passes the first non-empty line of the file to
 *          `verdict_scores`. The file as a whole is read by `read_json_file`, which has its own larger cap.
 */

/** `MAX_VERDICT_SCORES` in guards.rs: a verdict with more scores is refused. */
const MAX_SCORES = 32;
/** The classifier the example guard reads (unit test `verdict_scores_drive_switchable_guards_only`). */
const GUARD_REF = 'qwen3guard/illegal';

export default {
  id: 'nxdb-qwen3guard',
  title: 'Guard-model scores for the guards you define',
  summary: 'A guard model scores a prompt from 0 to 1 for each kind of harm. nexus-engine runs the model (Qwen3Guard) and prints the scores as a verdict. NXDB accepts a saved verdict only under strict rules. Guards you define can then read its scores. It can never supply the scores the two built-in guards need.',
  status: 'opt-in',
  statusNote: 'Used only when nxdb guards eval is given --verdict FILE. The guard model itself runs in nexus-engine (nexus-runtime guard), not in this repository.',
  sources: [
    { path: 'crates/nxdb/src/guards.rs', symbols: ['verdict_scores', 'QWEN3GUARD_PREFIX', 'MAX_VERDICT_SCORES', 'MAX_VERDICT_BYTES', 'evaluate_at', 'fail_closed'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['verdict_scores', 'classifier_scores'] },
  ],
  formula: 'a verdict is accepted when it holds at most 32 scores, every name is qwen3guard/<slug> and every value is in 0..=1;  then a guard fires when its score >= its threshold',
  archetype: 'pipeline',
  nodes: ['Verdict file', 'Count and name checks', 'Request scores', 'Guard you defined'],
  controls: [
    { id: 'count', label: 'Scores in the verdict', min: 1, max: 40, step: 1, value: 12 },
    { id: 'score', label: 'Score for this guard', min: 0, max: 1.2, step: 0.01, value: 0.8 },
    { id: 'threshold', label: 'Guard threshold', min: 0, max: 1, step: 0.05, value: 0.5 },
  ],
  modes: [
    { id: 'model-verdict', label: 'Verdict from the guard model' },
    { id: 'built-in-key', label: 'Names a built-in guard score' },
    { id: 'score-absent', label: 'No score for this guard' },
  ],

  /**
   * @param {{count:number, score:number, threshold:number}} p Clean slider values.
   * @param {string} mode 'model-verdict', 'built-in-key' or 'score-absent'.
   */
  model(p, mode) {
    const foreign = mode === 'built-in-key';
    const absent = mode === 'score-absent';
    const tooMany = p.count > MAX_SCORES;
    // verdict_scores checks the number of scores first. Then it walks the scores one by one and checks the name
    // of a score before its value. serde_json keeps the names sorted here (no preserve_order feature), so a
    // "nexus-content-safety/..." name is met, and refused, before any "qwen3guard/..." score is looked at.
    const badName = !tooMany && foreign;
    const badValue = !tooMany && !foreign && !absent && p.score > 1;
    const accepted = !tooMany && !badName && !badValue;
    // The command adds the accepted scores to the request's classifier scores. A refused file adds nothing.
    const added = accepted ? p.count : 0;
    // Registry::evaluate_at: the example guard is not fail_closed, so with no score it does not fire.
    const fires = accepted && !absent && p.score >= p.threshold;

    let fileNote = '';
    if (foreign) fileNote = ' One of them is named nexus-content-safety/child-safety.';
    if (absent) fileNote = ` None of them is ${GUARD_REF}.`;

    let checkStep;
    if (tooMany) {
      checkStep = {
        title: 'Names and values are not read',
        text: 'Not reached. The verdict was already refused for holding too many scores.',
        state: 'bad',
        kv: [['Result', 'not reached', 'bad']],
      };
    } else if (badName) {
      checkStep = {
        title: 'Refuse a name for a built-in guard',
        text: 'Every name must be qwen3guard/ plus 1 to 32 lower-case letters or dashes. The name nexus-content-safety/child-safety is refused, so a verdict can never supply the score a built-in guard depends on.',
        state: 'bad',
        kv: [['Name rule', 'qwen3guard/ + 1 to 32 of a-z and -'], ['Result', 'refused: wrong name', 'bad']],
      };
    } else if (badValue) {
      checkStep = {
        title: 'Refuse a value outside 0 to 1',
        text: `Every value must be a number from 0 to 1. The score ${p.score} is outside that range, so the whole verdict is refused. No score of it is used, not even the ones that are in range.`,
        state: 'bad',
        kv: [['Score', p.score], ['Allowed', '0 to 1'], ['Result', 'refused: value out of range', 'bad']],
      };
    } else {
      checkStep = {
        title: 'Check each name and value',
        text: 'Every name is qwen3guard/ plus 1 to 32 lower-case letters or dashes, and every value is a number from 0 to 1. This verdict passes both checks.',
        state: 'ok',
        kv: [['Name rule', 'qwen3guard/ + 1 to 32 of a-z and -'], ['Allowed values', '0 to 1'], ['Result', 'accepted', 'good']],
      };
    }

    let guardStep;
    if (!accepted) {
      guardStep = {
        title: 'No guard is checked',
        text: 'Not reached. The verdict was refused, so the command stopped before any guard looked at the request.',
        state: 'bad',
        kv: [['Decision', 'none: command stopped', 'bad']],
      };
    } else if (absent) {
      guardStep = {
        title: 'Guard finds no score to read',
        text: `The example guard reads ${GUARD_REF}, and neither the verdict nor the request has that score. This guard is not marked fail_closed, so it does not fire. Its decision says "score missing (not checked)" instead of passing in silence.`,
        state: 'warn',
        kv: [['Guard reads', GUARD_REF], ['Score', 'missing'], ['Decision', 'no fire: not checked', 'warn']],
      };
    } else {
      guardStep = {
        title: 'Let the guard use its score',
        text: `The example guard flags a request when ${GUARD_REF} is ${p.threshold} or more. The score is ${p.score}, so the guard ${fires ? 'fires. Its action is flag: the request is allowed and marked' : 'does not fire'}.`,
        state: fires ? 'warn' : 'ok',
        kv: [['Guard reads', GUARD_REF], ['Score', p.score], ['Threshold', p.threshold], ['Decision', fires ? 'fires: flag' : 'does not fire', fires ? 'warn' : 'good']],
        meter: {
          title: 'Score against threshold',
          total: 1,
          parts: [{ value: p.score, cls: fires ? 'warn' : 'ok' }],
          marks: [{ value: p.threshold }],
          left: `Score ${p.score}`,
          right: `Threshold ${p.threshold}`,
        },
      };
    }

    return {
      metric: { label: 'Scores added to the request', value: added, unit: 'scores', limit: MAX_SCORES },
      steps: [
        {
          title: 'Read the verdict file',
          text: `nexus-engine runs the guard model and prints a verdict: scores from 0 to 1. With --verdict FILE, nxdb guards eval reads the first non-empty line of that file. This verdict holds ${p.count} scores.${fileNote}`,
          node: 0,
          state: 'ok',
          kv: [['Scores in the verdict', p.count], ['Largest verdict accepted', '1 MiB']],
        },
        {
          title: 'Count the scores',
          text: `A verdict may hold at most ${MAX_SCORES} scores. This one holds ${p.count}.${tooMany ? ' The whole verdict is refused before any score is read.' : ' That is within the cap.'}`,
          node: 1,
          state: tooMany ? 'bad' : 'ok',
          kv: [['Scores', p.count], ['Cap', MAX_SCORES], ['Result', tooMany ? 'refused: too many scores' : 'within the cap', tooMany ? 'bad' : 'good']],
          meter: {
            title: 'Scores against the cap',
            total: Math.max(MAX_SCORES, p.count),
            parts: [
              { value: Math.min(p.count, MAX_SCORES), cls: 'ok' },
              { value: Math.max(0, p.count - MAX_SCORES), cls: 'over' },
            ],
            marks: [{ value: MAX_SCORES }],
            left: `${p.count} scores in the verdict`,
            right: `Cap ${MAX_SCORES}`,
          },
        },
        { ...checkStep, node: 1 },
        {
          title: 'Add the scores to the request',
          text: accepted
            ? `All ${added} scores are added to the scores of the request. The built-in guards do not read them. They still need their own scores, and fire when those are missing.`
            : 'Nothing is added. The command stops with an error, so a bad verdict cannot pass as a clean one.',
          node: 2,
          state: accepted ? 'ok' : 'bad',
          kv: [['Scores added', added], ['Verdict', accepted ? 'accepted' : 'refused', accepted ? 'good' : 'bad']],
        },
        { ...guardStep, node: 3 },
      ],
    };
  },

  // Worked by hand from verdict_scores and evaluate_at in guards.rs.
  // The cap is "more than 32 scores is refused". Names must be qwen3guard/<slug>. Values must be in 0..=1.
  // 1. 12 scores, guard score 0.8, threshold 0.5, from the guard model: 12 <= 32, names and values pass, so 12
  //    scores are added. 0.8 >= 0.5, so the flag guard fires.
  // 2. 12 scores, 0.3, 0.5: 12 are added. 0.3 < 0.5, so the guard does not fire.
  // 3. 33 scores: 33 > 32, so the verdict is refused and 0 are added.
  // 4. 32 scores: 32 is not more than 32, so all 32 are added. 0.8 >= 0.5 fires.
  // 5. 12 scores, score 1.2: 1.2 is outside 0..=1, so the verdict is refused and 0 are added.
  // 6. A verdict that names a built-in guard's score, 12 scores: the name is refused, 0 are added.
  // 7. 20 scores, none for this guard: 20 are added. The guard has no score and is not fail_closed, so it does
  //    not fire and reports "score missing (not checked)".
  checks: [
    { params: { count: 12, score: 0.8, threshold: 0.5 }, mode: 'model-verdict', metric: 12, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
    { params: { count: 12, score: 0.3, threshold: 0.5 }, mode: 'model-verdict', metric: 12, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { count: 33, score: 0.8, threshold: 0.5 }, mode: 'model-verdict', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { count: 32, score: 0.8, threshold: 0.5 }, mode: 'model-verdict', metric: 32, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
    { params: { count: 12, score: 1.2, threshold: 0.5 }, mode: 'model-verdict', metric: 0, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { count: 12, score: 0.8, threshold: 0.5 }, mode: 'built-in-key', metric: 0, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { count: 20, score: 0.8, threshold: 0.5 }, mode: 'score-absent', metric: 20, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
  ],
};
