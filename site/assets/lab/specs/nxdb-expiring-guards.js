/**
 * File: site/assets/lab/specs/nxdb-expiring-guards.js
 * Purpose: Visual Lab spec for timed guard switches. It follows `Registry::set_for`, `Registry::is_on_at` and
 *          `Registry::expire_due` in crates/nxdb/src/guards.rs: a guard can be switched on or off for a set
 *          length of time, the length must be between 1 minute and 30 days, and from the end time on the guard
 *          counts as back in its usual state.
 * Inputs:  slider values (the length of the switch in whole days plus minutes, and how much of that length has
 *          passed) cleaned by ../studio-model.js. The lab reads no clock: time is a slider.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `MIN_TEMP_SWITCH_MS` (60,000 ms = 1 minute), `MAX_TEMP_SWITCH_MS`
 *          (30 * 24 * 3600 * 1000 = 2,592,000,000 ms = 30 days), the refusal texts of `set_for`, the test
 *          "now_ms >= until" in `is_on_at` and `expire_due`, `default_state`, and `EXPIRY_ACTOR`
 *          ("system:expiry"). The default length of 60 minutes is the one-hour switch of the unit test
 *          `temporary_switch_expires_back_to_default_and_is_audited`. The default "50 % passed" is an example.
 * Status: library code. No nxdb command calls `set_for` or `expire_due`; their only callers are unit tests.
 *          The command-line timed switch (nxdb topic-guard toggle --disable --for-hours N) is other code,
 *          `set_topic_enabled_until` in adaptive_io_and_guards.rs, with other limits (1 to 720 whole hours,
 *          switch-off only). So the status is "experimental", not "opt-in". Because nothing calls
 *          `expire_due`, the audit step counts the "expired" entry only as something that call would add.
 */

/** `MIN_TEMP_SWITCH_MS` and `MAX_TEMP_SWITCH_MS` in guards.rs. */
const MIN_MS = 60000;
const MAX_MS = 30 * 24 * 3600 * 1000;
const HOUR_MS = 3600000;

/** The guard each case switches, its usual state, and the state the request asks for. */
const CASES = {
  'weapons-off': { guard: 'mass-casualty-weapons', usualOn: true, wantOn: false, locked: false },
  'default-off-on': { guard: 'a guard that is off by default', usualOn: false, wantOn: true, locked: false },
  'child-safety-off': { guard: 'child-safety', usualOn: true, wantOn: false, locked: true },
};

/** Writes a number of hours without a long tail of digits. */
const hours = (ms) => Number((ms / HOUR_MS).toFixed(4));

/** Writes a time in hours as words, with "1 hour" in the singular. */
const hoursText = (ms) => (hours(ms) === 1 ? '1 hour' : `${hours(ms)} hours`);

export default {
  id: 'nxdb-expiring-guards',
  title: 'Guard switches that end by themselves',
  summary: 'A guard can be switched on or off for a set time, from 1 minute to 30 days. When the time is up, every check treats the guard as back in its usual state. A separate clean-up call writes that return to the audit log. So a timed switch-off for a test cannot stay off by mistake. Child safety cannot be switched off at all.',
  status: 'experimental',
  statusNote: 'Library code only: no nxdb command calls Registry::set_for or expire_due yet. Word-list topic guards have their own, separate timed switch-off: nxdb topic-guard toggle with --disable --for-hours N, for 1 to 720 hours.',
  sources: [
    { path: 'crates/nxdb/src/guards.rs', symbols: ['set_for', 'is_on_at', 'expire_due', 'expires_at', 'MIN_TEMP_SWITCH_MS', 'MAX_TEMP_SWITCH_MS', 'EXPIRY_ACTOR', 'default_state'] },
  ],
  formula: 'refused when a locked guard is asked off;  else applied when 60,000 ms <= length <= 2,592,000,000 ms;  end = start + length;  switched state while now < end;  usual state once now >= end',
  archetype: 'wave',
  nodes: ['Switch request', 'Lock and length', 'Guard state', 'Audit log'],
  controls: [
    { id: 'days', label: 'Switch length, whole days', min: 0, max: 31, step: 1, value: 0, unit: 'days' },
    { id: 'minutes', label: 'Plus minutes', min: 0, max: 120, step: 0.5, value: 60, unit: 'minutes' },
    { id: 'passed', label: 'Time passed since switch', min: 0, max: 150, step: 5, value: 50, unit: '% of length' },
  ],
  modes: [
    { id: 'weapons-off', label: 'Weapons guard: switch off' },
    { id: 'default-off-on', label: 'Default-off guard: switch on' },
    { id: 'child-safety-off', label: 'Child safety: switch off' },
  ],

  /**
   * @param {{days:number, minutes:number, passed:number}} p Clean slider values.
   * @param {string} mode 'weapons-off', 'default-off-on' or 'child-safety-off'.
   */
  model(p, mode) {
    const c = CASES[mode] ?? CASES['weapons-off'];
    const lengthMs = p.days * 24 * HOUR_MS + p.minutes * 60000;
    const lengthText = `${p.days} ${p.days === 1 ? 'day' : 'days'} and ${p.minutes} ${p.minutes === 1 ? 'minute' : 'minutes'}`;
    // Registry::set_for checks in this order: the lock first, then the length.
    const lockRefused = c.locked && !c.wantOn;
    const tooShort = !lockRefused && lengthMs < MIN_MS;
    const tooLong = !lockRefused && lengthMs > MAX_MS;
    const applied = !lockRefused && !tooShort && !tooLong;
    // The end time is start + length. Registry::is_on_at: once now >= end, the guard is in its usual state.
    const passedMs = (lengthMs * p.passed) / 100;
    const ended = applied && passedMs >= lengthMs;
    const leftMs = applied && !ended ? lengthMs - passedMs : 0;
    const onNow = applied && !ended ? c.wantOn : c.usualOn;
    const word = (on) => (on ? 'on' : 'off');
    // Refused: nothing changed. Still switched: a temporary state is in force. Ended: back to the usual state.
    const state = !applied ? 'bad' : (ended ? 'ok' : 'warn');

    let checkText;
    let checkResult;
    if (lockRefused) {
      checkText = 'Child safety is locked. A request to switch it off is refused before its length is even looked at. The refusal text is "guard child-safety is locked on".';
      checkResult = 'refused: locked';
    } else if (tooShort || tooLong) {
      checkText = `A timed switch must last from 1 minute to 30 days. ${lengthText} is ${tooShort ? 'under 1 minute' : 'over 30 days'}, so the request is refused with "temporary switch must last 1 minute to 30 days". The guard keeps its usual state.`;
      checkResult = tooShort ? 'refused: under 1 minute' : 'refused: over 30 days';
    } else {
      checkText = `${lengthText} is between 1 minute and 30 days, so the switch is applied. Its end time is the start time plus the length.`;
      checkResult = 'applied';
    }

    let stateText;
    if (!applied) {
      stateText = `Nothing was switched. The guard is in its usual state: ${word(c.usualOn)}.`;
    } else if (ended) {
      stateText = `${p.passed} % of the length has passed, so the end time is reached. From that moment every check treats the guard as back in its usual state, ${word(c.usualOn)}, even before the clean-up call, expire_due, has run.`;
    } else {
      stateText = `${p.passed} % of the length has passed. The end time is not reached, so the guard is still switched ${word(c.wantOn)}. Time left: ${hoursText(leftMs)}.`;
    }

    let auditText;
    if (!applied) {
      auditText = 'The refused request is still written to the audit log, with the reason. A refusal leaves a trace too.';
    } else if (ended) {
      auditText = 'The request was logged as applied, with its end time. The return is logged only when the clean-up call, expire_due, runs: it adds an entry by the actor "system:expiry" that says "expired: returned to default". No nxdb command calls it yet.';
    } else {
      auditText = 'The request is logged as "applied until", with the end time. The return to the usual state gets its own entry later, when expire_due runs after the end time.';
    }

    return {
      metric: { label: 'Time left on the switch', value: leftMs / HOUR_MS, unit: 'hours', limit: MAX_MS / HOUR_MS },
      steps: [
        {
          title: 'Ask for a timed switch',
          text: `An operator asks to switch ${c.guard} ${word(c.wantOn)} for ${lengthText}. A timed switch ends by itself, so a guard that was switched for a test cannot stay that way for ever.`,
          node: 0,
          state: 'ok',
          kv: [['Guard', c.guard], ['Usual state', word(c.usualOn)], ['Asked state', word(c.wantOn)], ['Length', hoursText(lengthMs)]],
        },
        {
          title: 'Check the lock and the length',
          text: checkText,
          node: 1,
          state: applied ? 'ok' : 'bad',
          kv: [['Length asked', `${lengthMs.toLocaleString('en-US')} ms`], ['Shortest allowed', '60,000 ms (1 minute)'], ['Longest allowed', '2,592,000,000 ms (30 days)'], ['Result', checkResult, applied ? 'good' : 'bad']],
          meter: {
            title: 'Length against the longest',
            total: Math.max(MAX_MS, lengthMs),
            parts: [
              { value: Math.min(lengthMs, MAX_MS), cls: applied ? 'ok' : 'used' },
              { value: Math.max(0, lengthMs - MAX_MS), cls: 'over' },
            ],
            marks: [{ value: MAX_MS }],
            left: `${hoursText(lengthMs)} asked`,
            right: 'Longest 720 hours',
          },
        },
        {
          title: 'Look at the guard as time passes',
          text: stateText,
          node: 2,
          state,
          kv: [['Guard now', word(onNow), onNow === c.usualOn ? 'good' : 'warn'], ['Time left', hoursText(leftMs)], ['Switch', !applied ? 'never applied' : (ended ? 'ended' : 'still in force')]],
          meter: applied ? {
            title: 'Time passed and time left',
            total: lengthMs,
            parts: [
              { value: Math.min(passedMs, lengthMs), cls: 'used' },
              { value: leftMs, cls: 'warn' },
            ],
            left: `${p.passed} % passed`,
            right: `${hoursText(leftMs)} left`,
          } : undefined,
        },
        {
          title: 'Write the audit log',
          text: auditText,
          node: 3,
          state,
          kv: [['Entries written so far', 1], ['That entry', !applied ? 'refused, with the reason' : 'applied until the end time'], ['Entry for the return', !applied ? 'none: nothing was switched' : (ended ? 'added when expire_due runs' : 'none yet')]],
        },
      ],
    };
  },

  // Worked by hand from set_for and is_on_at in guards.rs.
  // Shortest length 60,000 ms. Longest 30 * 24 * 3600 * 1000 = 2,592,000,000 ms. One hour is 3,600,000 ms.
  // 1. Weapons guard off for 0 days + 60 minutes = 3,600,000 ms: inside the range, applied. At 50 %: 1,800,000 ms
  //    have passed and 1,800,000 ms are left = 0.5 hours. The guard is still off.
  // 2. The same switch at 100 %: now equals the end time, and the rule is "now >= end", so the guard is back on.
  //    0 hours left.
  // 3. 0 days + 0.5 minutes = 30,000 ms < 60,000 ms: refused. 0 hours.
  // 4. 0 days + 1 minute = 60,000 ms: exactly the shortest, applied. At 0 %: 60,000 / 3,600,000 = 0.016667 hours.
  // 5. 30 days + 0 minutes = 2,592,000,000 ms: exactly the longest, applied. At 0 %: 720 hours left.
  // 6. 30 days + 0.5 minutes = 2,592,030,000 ms > 2,592,000,000 ms: refused. 0 hours.
  // 7. Child safety off for 60 minutes: the lock refuses it, whatever the length. 0 hours.
  // 8. A default-off guard switched on for 1 day = 86,400,000 ms, at 25 %: 21,600,000 ms have passed,
  //    64,800,000 ms are left = 18 hours. The guard is on for now.
  checks: [
    { params: { days: 0, minutes: 60, passed: 50 }, mode: 'weapons-off', metric: 0.5, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { days: 0, minutes: 60, passed: 100 }, mode: 'weapons-off', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { days: 0, minutes: 0.5, passed: 50 }, mode: 'weapons-off', metric: 0, states: ['ok', 'bad', 'bad', 'bad'] },
    { params: { days: 0, minutes: 1, passed: 0 }, mode: 'weapons-off', metric: 0.016667, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { days: 30, minutes: 0, passed: 0 }, mode: 'weapons-off', metric: 720, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { days: 30, minutes: 0.5, passed: 0 }, mode: 'weapons-off', metric: 0, states: ['ok', 'bad', 'bad', 'bad'] },
    { params: { days: 0, minutes: 60, passed: 50 }, mode: 'child-safety-off', metric: 0, states: ['ok', 'bad', 'bad', 'bad'] },
    { params: { days: 1, minutes: 0, passed: 25 }, mode: 'default-off-on', metric: 18, states: ['ok', 'ok', 'warn', 'warn'] },
  ],
};
