/**
 * File: site/assets/lab/specs/nxdb-steering-toggles.js
 * Purpose: Visual Lab spec for per-request guard toggles. It follows `apply_steering_toggle` in
 *          crates/nxdb/src/self_train.rs: a caller asks to switch one guard topic on or off, the topic
 *          `child_safety` can never be switched off, and each request is written as one line to an audit file.
 * Inputs:  slider values (the wanted state, and the state of the weapons guard before the request) cleaned by
 *          ../studio-model.js. Both sliders have two positions: 0 means off, 1 means on.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure decision logic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `SteeringPolicy` (two fields, `child_safety` and `mass_casualty_weapons`, both true
 *          in its `Default`), the four branches and reason texts of `apply_steering_toggle`, the file name
 *          "steering_audit.jsonl" and the fields of `SteeringAuditEntry`. The default "weapons guard before"
 *          of 1 is the `Default` of `SteeringPolicy`. The default wanted state of 0 is an example request.
 * Limits of the code that the lab states: the function never writes the `child_safety` field, so that field is
 *          on only because `Default` sets it (the lab starts from `Default`). The audit line is best effort:
 *          a failed open or write is ignored and the toggle still applies. The policy is an object the
 *          caller passes in, and no other code in this repository reads it.
 */

export default {
  id: 'nxdb-steering-toggles',
  title: 'Per-request guard toggles with child safety locked',
  summary: 'A caller can ask to switch a guard topic on or off in the policy it holds for a request. Asking to switch child_safety off is always refused. The weapons topic can be switched. Each ask, allowed or refused, adds one line to an audit file, if that file can be written. Nothing else in NXDB calls this code yet.',
  status: 'experimental',
  statusNote: 'Library code only. No nxdb command calls apply_steering_toggle, and nothing else in this repository reads the policy it changes. Its only caller is a unit test.',
  sources: [
    { path: 'crates/nxdb/src/self_train.rs', symbols: ['apply_steering_toggle', 'SteeringPolicy', 'SteeringAuditEntry', 'SelfTrainStore', 'child_safety', 'mass_casualty_weapons'] },
  ],
  formula: 'child_safety asked off -> refused;  mass_casualty_weapons -> its policy field is set to the wanted state;  anything else -> allowed, policy unchanged;  every request -> one line in steering_audit.jsonl (best effort)',
  archetype: 'journal',
  nodes: ['Toggle request', 'Lock check', 'Request policy', 'Decision', 'Audit file'],
  controls: [
    { id: 'ask', label: 'Wanted state', min: 0, max: 1, step: 1, value: 0, unit: '0 off, 1 on' },
    { id: 'before', label: 'Weapons guard before', min: 0, max: 1, step: 1, value: 1, unit: '0 off, 1 on' },
  ],
  modes: [
    { id: 'weapons', label: 'Topic: mass_casualty_weapons' },
    { id: 'child-safety', label: 'Topic: child_safety' },
    { id: 'other-topic', label: 'Topic: any other name' },
  ],

  /**
   * @param {{ask:number, before:number}} p Clean slider values (0 = off, 1 = on).
   * @param {string} mode 'weapons', 'child-safety' or 'other-topic'.
   */
  model(p, mode) {
    const enabled = p.ask === 1;
    const weaponsBefore = p.before === 1;
    const topic = mode === 'weapons' ? 'mass_casualty_weapons' : (mode === 'child-safety' ? 'child_safety' : 'any other name');
    const asked = mode === 'other-topic' ? 'a topic with any other name' : `the topic ${topic}`;
    // apply_steering_toggle, branch by branch, in the order of the source.
    let allowed = true;
    let weaponsAfter = weaponsBefore;
    let reason;
    let lockText;
    let policyText;
    if (mode === 'child-safety' && !enabled) {
      allowed = false;
      reason = 'child_safety is locked';
      lockText = 'Asking to switch the topic child_safety off is always refused. The reason given is "child_safety is locked and cannot be disabled".';
      policyText = 'Nothing changes. The child_safety field stays as it was, on, and the weapons field keeps the value it had.';
    } else if (mode === 'weapons') {
      weaponsAfter = enabled;
      reason = 'updated switchable guard';
      lockText = 'This topic is not child_safety, so the lock does not apply.';
      policyText = `The policy field mass_casualty_weapons is set to ${enabled ? 'on' : 'off'}. The reason given is "updated switchable guard".`;
    } else if (mode === 'child-safety') {
      reason = 'child_safety remains enabled';
      lockText = 'Asking to switch child_safety on is allowed and changes nothing. This function never writes the child_safety field, which is on in a new policy. The reason given is "child_safety remains enabled".';
      policyText = 'No field changes. The weapons field keeps the value it had.';
    } else {
      reason = 'updated request steering topic';
      lockText = 'This topic is not child_safety, so the lock does not apply.';
      policyText = 'The request is allowed with the reason "updated request steering topic". The policy has only two fields, child_safety and mass_casualty_weapons, so no field changes for any other name.';
    }
    // SteeringPolicy has two on/off fields. child_safety is true in its Default and no branch ever changes it.
    const guardsOn = 1 + (weaponsAfter ? 1 : 0);
    const policyState = !allowed ? 'bad' : (weaponsAfter ? 'ok' : 'warn');

    return {
      metric: { label: 'Guards on in the policy', value: guardsOn, unit: 'of 2' },
      steps: [
        {
          title: 'Receive a toggle request',
          text: `A caller asks for ${asked} to be switched ${enabled ? 'on' : 'off'}. The ask carries a request id, the topic name, the wanted state and a time. It acts on a policy the caller passes in, with two on/off fields, one for each guard.`,
          node: 0,
          state: 'ok',
          kv: [['Topic', topic], ['Wanted state', enabled ? 'on' : 'off'], ['Weapons guard before', weaponsBefore ? 'on' : 'off']],
        },
        {
          title: 'Check the child-safety lock',
          text: lockText,
          node: 1,
          state: allowed ? 'ok' : 'bad',
          kv: [['Lock applies', mode === 'child-safety' ? 'yes' : 'no'], ['Result', allowed ? 'not refused' : 'refused', allowed ? 'good' : 'bad']],
        },
        {
          title: 'Update the policy',
          text: policyText,
          node: 2,
          state: policyState,
          kv: [['child_safety', 'on (never written here)', 'good'], ['mass_casualty_weapons', weaponsAfter ? 'on' : 'off', weaponsAfter ? 'good' : 'warn']],
          meter: {
            title: 'Guards on in the policy',
            total: 2,
            parts: [{ value: 1, cls: 'ok' }, { value: weaponsAfter ? 1 : 0, cls: 'ok' }],
            left: `${guardsOn} of 2 on`,
            right: weaponsAfter ? 'both on' : 'weapons guard off',
          },
        },
        {
          title: 'Settle the decision',
          text: allowed
            ? 'The request is allowed. The decision and its reason go into the audit entry.'
            : 'The request is refused. The refusal and its reason go into the audit entry too.',
          node: 3,
          state: allowed ? 'ok' : 'bad',
          kv: [['Allowed', allowed ? 'yes' : 'no', allowed ? 'good' : 'bad'], [allowed ? 'Reason' : 'Reason, in short', reason]],
        },
        {
          title: 'Write one line to the audit file',
          text: `One line is added to steering_audit.jsonl: time, request id, topic, wanted state, allowed or not, and the reason. Then the caller gets ${allowed ? 'the entry back' : 'an error with the reason'}. If the file cannot be opened or written, the code carries on without the line.`,
          node: 4,
          state: policyState,
          kv: [['Lines added', '1, if the file can be written'], ['Line says', allowed ? 'allowed' : 'refused', allowed ? 'good' : 'bad'], ['Guards on after', guardsOn]],
        },
      ],
    };
  },

  // Worked by hand from the branches of apply_steering_toggle. The policy has two fields. child_safety is
  // always on, so "guards on" is 1 plus 1 when mass_casualty_weapons is on.
  // 1. Topic mass_casualty_weapons, wanted off, guard was on: the field is set to off. 1 + 0 = 1 guard on.
  // 2. Topic child_safety, wanted off, weapons guard on: refused, nothing changes. 1 + 1 = 2.
  // 3. Topic mass_casualty_weapons, wanted on, guard was off: the field is set to on. 1 + 1 = 2.
  // 4. Any other topic, wanted off, weapons guard was off: allowed, but no field changes. 1 + 0 = 1.
  // 5. Topic child_safety, wanted on, weapons guard on: allowed ("remains enabled"), nothing changes. 2.
  checks: [
    { params: { ask: 0, before: 1 }, mode: 'weapons', metric: 1, states: ['ok', 'ok', 'warn', 'ok', 'warn'] },
    { params: { ask: 0, before: 1 }, mode: 'child-safety', metric: 2, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { ask: 1, before: 0 }, mode: 'weapons', metric: 2, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { ask: 0, before: 0 }, mode: 'other-topic', metric: 1, states: ['ok', 'ok', 'warn', 'ok', 'warn'] },
    { params: { ask: 1, before: 1 }, mode: 'child-safety', metric: 2, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
