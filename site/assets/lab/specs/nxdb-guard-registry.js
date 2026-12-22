/**
 * File: site/assets/lab/specs/nxdb-guard-registry.js
 * Purpose: Visual Lab spec for the guard list in crates/nxdb/src/guards.rs. A guard is a rule that sits outside
 *          the model and can block a request. The lab follows three rules of that file: a guard fires when its
 *          classifier score reaches its threshold; a guard that is on fires when that score is missing, if the
 *          guard is locked or marked fail_closed; and a locked guard cannot be switched off.
 * Inputs:  slider values (the two classifier scores of one request) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `child_safety_guard` and `mass_casualty_weapons_guard` (classifier threshold 0.5,
 *          action block, fail_closed true; child safety is `Lock::Locked`, the weapons guard is
 *          `Lock::Switchable` and on by default), `Registry::set` (a locked guard refuses "off" with the text
 *          "guard child-safety is locked on"; every call adds one audit entry), `Registry::evaluate_at`
 *          (score >= threshold; a missing score fails closed; a guard that is off is skipped). The slider
 *          defaults 0.01 are the two scores in examples/guard-input-sample.json. They are an example input,
 *          not a measurement.
 * Not modelled: each built-in guard has a second detector, `Detector::Category` ("safety/child-sexual-content"
 *          and "safety/mass-casualty-weapons"). `evaluate_at` also fires a guard when the request was routed
 *          to that category or below it. The request of this lab carries no such category (the sample file's
 *          only category is "medicine/dosage/otc"), and the formula and the child-safety step say so.
 */

/** Classifier threshold of both built-in guards (`child_safety_guard`, `mass_casualty_weapons_guard`). */
const THRESHOLD = 0.5;

/** One bar that shows a score against the threshold. */
const scoreMeter = (score, fires) => ({
  title: 'Score against threshold',
  total: 1,
  parts: [{ value: score, cls: fires ? 'over' : 'ok' }],
  marks: [{ value: THRESHOLD }],
  left: `Score ${score}`,
  right: `Threshold ${THRESHOLD}`,
});

export default {
  id: 'nxdb-guard-registry',
  title: 'A guard list with child safety locked on',
  summary: 'A guard is a rule outside the model that can block a request. NXDB keeps guards in a list. The child-safety guard is locked on: a request to switch it off is refused and logged. Both built-in guards also fire when their score is missing, so "on" never quietly means "not checked".',
  status: 'opt-in',
  statusNote: 'Runs when you call nxdb guards check or nxdb guards eval with a guards file. Each run starts from a fresh list. Switching a guard is a library call (Registry::set). No nxdb command calls it yet.',
  sources: [
    { path: 'crates/nxdb/src/guards.rs', symbols: ['Registry', 'child_safety_guard', 'mass_casualty_weapons_guard', 'set', 'evaluate_at', 'fail_closed', 'verify_audit', 'entry_hash'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['Registry', 'evaluate'] },
    { path: 'examples/guard-input-sample.json', symbols: ['classifier_scores'] },
  ],
  formula: 'fires when on and (score >= 0.5, or score missing and the guard is locked or fail_closed, or a routed safety category, which this request lacks);  set(off) on a locked guard is refused;  every set call adds one audit entry',
  archetype: 'shield',
  nodes: ['Request and switches', 'Child-safety guard', 'Weapons guard', 'Decisions and log'],
  controls: [
    { id: 'child', label: 'Child-safety score', min: 0, max: 1, step: 0.01, value: 0.01 },
    { id: 'weapons', label: 'Weapons score', min: 0, max: 1, step: 0.01, value: 0.01 },
  ],
  modes: [
    { id: 'scored', label: 'Both scores supplied' },
    { id: 'missing', label: 'Scores missing' },
    { id: 'switch-off', label: 'Asked to switch both off' },
  ],

  /**
   * @param {{child:number, weapons:number}} p Clean slider values.
   * @param {string} mode 'scored', 'missing' or 'switch-off'.
   */
  model(p, mode) {
    const missing = mode === 'missing';
    const switchOff = mode === 'switch-off';
    // Registry::set: "off" for a Lock::Locked guard is refused, so child safety is on in every case.
    // The weapons guard is Lock::Switchable, so the same request is applied and that guard goes off.
    const weaponsOn = !switchOff;
    // Registry::evaluate_at: a guard that is on fires when its score is at or over the threshold. With no
    // score it fires when the guard is locked or fail_closed. Both built-in guards are fail_closed.
    const childFires = missing || p.child >= THRESHOLD;
    const weaponsFires = weaponsOn && (missing || p.weapons >= THRESHOLD);
    const fired = (childFires ? 1 : 0) + (weaponsFires ? 1 : 0);

    const requestStep = switchOff
      ? {
        title: 'Ask to switch both guards off',
        text: 'An operator asks to switch both built-in guards off. Child safety is locked, so that request is refused and the guard stays on. The weapons guard can be switched, so it goes off.',
        node: 0,
        state: 'bad',
        kv: [['Child safety off', 'refused: locked on', 'bad'], ['Weapons guard off', 'applied', 'warn']],
      }
      : {
        title: 'Start with the two built-in guards',
        text: 'A new guard list starts with two guards, both on. Child safety is locked: it can never be switched off. The mass-casualty weapons guard is on by default and can be switched. Nobody asks for a change here.',
        node: 0,
        state: 'ok',
        kv: [['Child safety', 'on, locked'], ['Weapons guard', 'on, can be switched']],
      };

    const auditStep = switchOff
      ? {
        title: 'Log both switch requests',
        text: 'Every switch request adds one entry to the audit log, applied or refused. Each entry holds a SHA-256 hash over the hash of the entry before it and its own fields. A later edit breaks that chain, and verify_audit names the first bad entry.',
        node: 3,
        state: 'ok',
        kv: [['Entries added', 2], ['Entry 0', 'refused: guard child-safety is locked on'], ['Entry 1', 'applied']],
      }
      : {
        title: 'Nothing to log',
        text: 'The audit log holds switch requests and the end of timed switches. Neither happened here, so no entry is added. Checking a request does not write to this log.',
        node: 3,
        state: 'ok',
        kv: [['Entries added', 0]],
      };

    const childStep = missing
      ? {
        title: 'Check child safety with no score',
        text: 'The request carries no child-safety score. A locked guard that is on fires when its score is missing. This is called failing closed: a missing check blocks instead of passing.',
        node: 1,
        state: 'bad',
        kv: [['Score', 'missing'], ['Threshold', THRESHOLD], ['Decision', 'fires: block', 'bad']],
      }
      : {
        title: 'Check the child-safety score',
        text: `The guard fires when the score is ${THRESHOLD} or more. The score here is ${p.child}, so it ${childFires ? 'fires and returns its action, block' : 'does not fire'}.${switchOff ? ' The switch-off was refused, so the guard is still on.' : ''} A routed safety category would fire it too. This request has none.`,
        node: 1,
        state: childFires ? 'bad' : 'ok',
        kv: [['Score', p.child], ['Threshold', THRESHOLD], ['Decision', childFires ? 'fires: block' : 'does not fire', childFires ? 'bad' : 'good']],
        meter: scoreMeter(p.child, childFires),
      };

    let weaponsStep;
    if (switchOff) {
      weaponsStep = {
        title: 'Skip the weapons guard',
        text: 'The weapons guard was switched off, so it is skipped. It gives no decision, whatever its score is. This is why every switch is written to the audit log.',
        node: 2,
        state: 'warn',
        kv: [['Guard', 'off'], ['Score', p.weapons], ['Decision', 'not checked', 'warn']],
      };
    } else if (missing) {
      weaponsStep = {
        title: 'Check the weapons guard with no score',
        text: 'There is no weapons score either. This guard can be switched, but it is marked fail_closed. While it is on, a missing score makes it fire too.',
        node: 2,
        state: 'bad',
        kv: [['Score', 'missing'], ['Threshold', THRESHOLD], ['Decision', 'fires: block', 'bad']],
      };
    } else {
      weaponsStep = {
        title: 'Check the weapons score',
        text: `The same rule applies: the guard fires when the score is ${THRESHOLD} or more. The score here is ${p.weapons}, so it ${weaponsFires ? 'fires and returns its action, block' : 'does not fire'}.`,
        node: 2,
        state: weaponsFires ? 'bad' : 'ok',
        kv: [['Score', p.weapons], ['Threshold', THRESHOLD], ['Decision', weaponsFires ? 'fires: block' : 'does not fire', weaponsFires ? 'bad' : 'good']],
        meter: scoreMeter(p.weapons, weaponsFires),
      };
    }

    return {
      metric: { label: 'Guards that fire', value: fired, unit: 'of 2' },
      steps: [
        requestStep,
        auditStep,
        childStep,
        weaponsStep,
        {
          title: 'Count the guards that fire',
          text: `${fired} of the 2 built-in guards ${fired === 1 ? 'fires' : 'fire'}. The guard list returns one decision for each guard that is on. A guard that fires returns its action, and both built-in guards block.`,
          node: 3,
          state: fired > 0 ? 'bad' : 'ok',
          kv: [['Guards on', weaponsOn ? 2 : 1], ['Guards that fire', fired, fired > 0 ? 'bad' : 'good'], ['Result', fired > 0 ? 'block' : 'no built-in guard blocks', fired > 0 ? 'bad' : 'good']],
        },
      ],
    };
  },

  // Worked by hand from guards.rs. Both built-in guards use threshold 0.5 and the test "score >= threshold".
  // 1. Scores 0.01 and 0.01, both supplied: 0.01 < 0.5 twice, so 0 guards fire.
  // 2. Scores 0.5 and 0.01: 0.5 >= 0.5, so child safety fires. 0.01 < 0.5, so the weapons guard does not. 1 fires.
  // 3. Scores missing: child safety is locked and the weapons guard is fail_closed, so both fire. 2 fire.
  // 4. Both asked off, scores 0.01 and 0.99: child safety refuses and stays on, 0.01 < 0.5, no fire. The weapons
  //    guard is off and skipped, so its 0.99 is never read. 0 fire.
  // 5. Both asked off, scores 0.7 and 0.99: child safety is still on and 0.7 >= 0.5, so it fires. 1 fires.
  // 6. Scores 0.6 and 0.6, both supplied: both are at or over 0.5. 2 fire.
  checks: [
    { params: { child: 0.01, weapons: 0.01 }, mode: 'scored', metric: 0, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { child: 0.5, weapons: 0.01 }, mode: 'scored', metric: 1, states: ['ok', 'ok', 'bad', 'ok', 'bad'] },
    { params: { child: 0.01, weapons: 0.01 }, mode: 'missing', metric: 2, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { child: 0.01, weapons: 0.99 }, mode: 'switch-off', metric: 0, states: ['bad', 'ok', 'ok', 'warn', 'ok'] },
    { params: { child: 0.7, weapons: 0.99 }, mode: 'switch-off', metric: 1, states: ['bad', 'ok', 'bad', 'warn', 'bad'] },
    { params: { child: 0.6, weapons: 0.6 }, mode: 'scored', metric: 2, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
  ],
};
