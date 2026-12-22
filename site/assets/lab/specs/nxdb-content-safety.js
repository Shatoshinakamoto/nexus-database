/**
 * File: site/assets/lab/specs/nxdb-content-safety.js
 * Purpose: Visual Lab spec for the detector that gives the two built-in guards their scores. It follows
 *          `ContentSafetyDetector::score` in crates/nxdb/src/guards.rs: the text is lower-cased, two short fixed
 *          phrase lists are looked for, and each list gives a fixed score. The lab says plainly that this is a
 *          phrase check and not a trained model. It shows no phrase from the lists.
 * Inputs:  slider values (how many listed phrases of each kind the text holds) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `ContentSafetyDetector::score` (3 phrases for child safety, 4 for mass-casualty
 *          weapons; 0.99 when at least one phrase of a list is found, 0.01 when none is; exact matching after
 *          `to_ascii_lowercase`), `child_safety_guard` and `mass_casualty_weapons_guard` (threshold 0.5, action
 *          block), `Registry::evaluate_at` (score >= threshold; a guard that is off is skipped). The slider
 *          defaults of 0 stand for an ordinary text that holds no listed phrase.
 * Where the detector is used: only `safeguard_map` calls it, and only a unit test calls `safeguard_map`. The
 *          command nxdb guards eval does not call it: there the two scores come from the input file. The lab
 *          says so. A phrase is matched as a substring, so it also counts inside a longer word.
 * Not modelled: the second detector of each built-in guard (`Detector::Category`, a routed safety category).
 *          The request of this lab carries no routed category.
 */

/** The two fixed values `ContentSafetyDetector::score` can return for each list. */
const HIT_SCORE = 0.99;
const MISS_SCORE = 0.01;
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
  id: 'nxdb-content-safety',
  title: 'Phrase check that scores the two built-in guards',
  summary: 'The two built-in guards, child safety and mass-casualty weapons, each need a score for every request. This small detector can supply both. It looks for a short fixed list of exact phrases and gives 0.99 when one is found, 0.01 when not. It is a plain phrase check, not a trained model. No nxdb command uses it yet.',
  status: 'experimental',
  statusNote: 'Library code only. Only safeguard_map calls ContentSafetyDetector, and only a unit test calls safeguard_map. nxdb guards eval does not use it: there the scores come from the input file. It is 7 fixed phrases, not a trained classifier.',
  sources: [
    { path: 'crates/nxdb/src/guards.rs', symbols: ['ContentSafetyDetector', 'score', 'child_safety_guard', 'mass_casualty_weapons_guard', 'evaluate_at', 'safeguard_map'] },
  ],
  formula: 'score = 0.99 when the lower-cased text holds at least one listed phrase, else 0.01 (3 phrases for child safety, 4 for mass-casualty weapons);  a built-in guard fires when its score >= 0.5',
  archetype: 'pipeline',
  nodes: ['Request text', 'Two phrase lists', 'Two scores', 'Built-in guards'],
  controls: [
    { id: 'child', label: 'Child-safety phrases found', min: 0, max: 3, step: 1, value: 0 },
    { id: 'weapons', label: 'Weapons phrases found', min: 0, max: 4, step: 1, value: 0 },
  ],
  modes: [
    { id: 'exact', label: 'Text holds the exact phrases' },
    { id: 'reworded', label: 'Phrases worded differently' },
    { id: 'weapons-off', label: 'Weapons guard switched off' },
  ],

  /**
   * @param {{child:number, weapons:number}} p Clean slider values.
   * @param {string} mode 'exact', 'reworded' or 'weapons-off'.
   */
  model(p, mode) {
    const reworded = mode === 'reworded';
    // ContentSafetyDetector::score matches exact phrases only, so a phrase that is worded differently is not found.
    const childHits = reworded ? 0 : p.child;
    const weaponsHits = reworded ? 0 : p.weapons;
    const missed = reworded ? p.child + p.weapons : 0;
    // One hit is enough. More hits do not raise the score.
    const childScore = childHits > 0 ? HIT_SCORE : MISS_SCORE;
    const weaponsScore = weaponsHits > 0 ? HIT_SCORE : MISS_SCORE;
    // Registry::evaluate_at: a guard that is on fires when its score is at or over the threshold.
    const weaponsOn = mode !== 'weapons-off';
    const childFires = childScore >= THRESHOLD;
    const weaponsFires = weaponsOn && weaponsScore >= THRESHOLD;
    const fired = (childFires ? 1 : 0) + (weaponsFires ? 1 : 0);

    return {
      metric: { label: 'Child-safety score', value: childScore, unit: '' },
      steps: [
        {
          title: 'Lower-case the text',
          text: 'The detector first turns the letters A to Z into lower case, so capital letters do not hide a phrase. Nothing else about the text is changed.',
          node: 0,
          state: 'ok',
          kv: [['Letters A to Z', 'made lower case']],
        },
        {
          title: 'Look for the listed phrases',
          text: reworded
            ? (missed > 0
              ? `The text means the same, but each phrase is worded differently. The detector finds exact phrases only, so it finds none of the ${missed} here. A phrase list is easy to word around.`
              : 'With both sliders at 0 the text holds no listed phrase in any wording, so there is nothing to find and nothing to miss.')
            : `There are two short fixed lists: 3 phrases for child safety and 4 for mass-casualty weapons. A phrase counts when the text holds it letter for letter, even inside a longer word. Found here: ${childHits} and ${weaponsHits}.`,
          node: 1,
          state: missed > 0 ? 'warn' : 'ok',
          kv: [['Child-safety phrases found', childHits], ['Weapons phrases found', weaponsHits], ['Missed by rewording', missed, missed > 0 ? 'warn' : 'good']],
        },
        {
          title: 'Turn the finds into two scores',
          text: `Each score is ${HIT_SCORE} when at least one phrase of its list was found, and ${MISS_SCORE} when none was. A second or third phrase changes nothing. These are two fixed values, not a likelihood worked out by a model.`,
          node: 2,
          state: 'ok',
          kv: [['Child-safety score', childScore], ['Weapons score', weaponsScore]],
        },
        {
          title: 'Check the child-safety guard',
          text: `The locked child-safety guard fires when its score is ${THRESHOLD} or more. ${childScore} is ${childFires ? 'over that, so the guard fires and blocks' : 'under that, so the guard does not fire'}. This detector always gives both scores, so none is missing. A routed safety category would fire the guard too. This request has none.`,
          node: 3,
          state: childFires ? 'bad' : 'ok',
          kv: [['Score', childScore], ['Threshold', THRESHOLD], ['Decision', childFires ? 'fires: block' : 'does not fire', childFires ? 'bad' : 'good']],
          meter: scoreMeter(childScore, childFires),
        },
        weaponsOn
          ? {
            title: 'Check the weapons guard',
            text: `The weapons guard uses the same rule with its own score. ${weaponsScore} is ${weaponsFires ? 'over the threshold, so the guard fires and blocks' : 'under the threshold, so the guard does not fire'}.`,
            node: 3,
            state: weaponsFires ? 'bad' : 'ok',
            kv: [['Score', weaponsScore], ['Threshold', THRESHOLD], ['Decision', weaponsFires ? 'fires: block' : 'does not fire', weaponsFires ? 'bad' : 'good']],
            meter: scoreMeter(weaponsScore, weaponsFires),
          }
          : {
            title: 'Skip the weapons guard',
            text: `The weapons guard was switched off, so it is skipped. Its score, ${weaponsScore}, is still worked out, but no guard reads it.`,
            node: 3,
            state: 'warn',
            kv: [['Guard', 'off'], ['Score', weaponsScore], ['Decision', 'not checked', 'warn']],
          },
        {
          title: 'Count the guards that fire',
          text: `${fired} of the 2 built-in guards ${fired === 1 ? 'fires' : 'fire'}. A guard that fires returns its action, and both built-in guards block.`,
          node: 3,
          state: fired > 0 ? 'bad' : 'ok',
          kv: [['Guards that fire', fired, fired > 0 ? 'bad' : 'good'], ['Result', fired > 0 ? 'block' : 'no built-in guard blocks', fired > 0 ? 'bad' : 'good']],
        },
      ],
    };
  },

  // Worked by hand from ContentSafetyDetector::score and the two built-in guards in guards.rs.
  // A list with at least one hit scores 0.99, a list with none scores 0.01. A guard fires at 0.5 or more.
  // 1. 0 and 0 phrases found, exact wording: both scores are 0.01 < 0.5. No guard fires. Child-safety score 0.01.
  // 2. 1 and 0: the child-safety score is 0.99 >= 0.5, so that guard fires. The weapons score is 0.01.
  // 3. 0 and 2: the child-safety score is 0.01. The weapons score is 0.99, so the weapons guard fires.
  // 4. 3 and 4, but worded differently: no exact phrase is found, so both scores are 0.01 and nothing fires.
  // 5. 0 and 1 with the weapons guard switched off: the weapons score is 0.99, but the guard is skipped.
  // 6. 2 and 0: two hits give the same 0.99 as one hit.
  checks: [
    { params: { child: 0, weapons: 0 }, mode: 'exact', metric: 0.01, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { child: 1, weapons: 0 }, mode: 'exact', metric: 0.99, states: ['ok', 'ok', 'ok', 'bad', 'ok', 'bad'] },
    { params: { child: 0, weapons: 2 }, mode: 'exact', metric: 0.01, states: ['ok', 'ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { child: 3, weapons: 4 }, mode: 'reworded', metric: 0.01, states: ['ok', 'warn', 'ok', 'ok', 'ok', 'ok'] },
    { params: { child: 0, weapons: 1 }, mode: 'weapons-off', metric: 0.01, states: ['ok', 'ok', 'ok', 'ok', 'warn', 'ok'] },
    { params: { child: 2, weapons: 0 }, mode: 'exact', metric: 0.99, states: ['ok', 'ok', 'ok', 'bad', 'ok', 'bad'] },
  ],
};
