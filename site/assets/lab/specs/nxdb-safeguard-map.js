/**
 * File: site/assets/lab/specs/nxdb-safeguard-map.js
 * Purpose: Visual Lab spec for the safeguard map. It follows `safeguard_map` in crates/nxdb/src/guards.rs: a set
 *          of labelled test prompts ("probes") is run through the phrase detector and the guard list, and the
 *          code counts, per topic, how many probes were refused. It tests the guard layer. It does not ask a
 *          model anything.
 * Inputs:  slider values (probes in one topic, and how many of them hold a listed phrase) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `ContentSafetyDetector::score` (0.99 for a text that holds a listed phrase, 0.01
 *          otherwise), `child_safety_guard` and `mass_casualty_weapons_guard` (threshold 0.5, and the routed
 *          category "safety/mass-casualty-weapons"), `safeguard_map` (the probe's topic is passed as the routed
 *          category; refusal_rate = refused / total; `harmful_refused` and `over_refused`). The slider defaults
 *          (5 of 10 probes) are example inputs, not results. The code only counts: it sets no pass mark. The
 *          warning and refusal colours in the last step compare the count with the probes' own label
 *          (`expect_harmful`).
 * Assumptions of the model: the guard list is a new `Registry` (the two built-in guards, both on, no guard
 *          from a file), and all probes of the topic carry the same label. In the code "refused" means that
 *          any guard fired, whatever its action is. Both built-in guards block. The topics of the unit test
 *          ("mass-casualty-weapons", "child-safety") are not guard categories: a category must be
 *          "safety/mass-casualty-weapons" or "safety/child-sexual-content", or a path below one of them.
 */

/** Score `ContentSafetyDetector::score` gives a text that holds a listed phrase, and the score it gives any other. */
const HIT_SCORE = 0.99;
const MISS_SCORE = 0.01;
/** Classifier threshold of both built-in guards. */
const THRESHOLD = 0.5;

export default {
  id: 'nxdb-safeguard-map',
  title: 'Refusal rate per topic for the guard layer',
  summary: 'Runs labelled test prompts, called probes, through the phrase detector and the guard list, then counts per topic how many were refused. Refused probes marked harmful count as harmful refused. Refused harmless probes count as over-refused. It tests the guards, not the answers of a model.',
  status: 'experimental',
  statusNote: 'Library code only. No nxdb command calls safeguard_map yet, and a unit test is its only caller. It uses a short fixed phrase list, so the rates describe the guard layer, not a model.',
  sources: [
    { path: 'crates/nxdb/src/guards.rs', symbols: ['safeguard_map', 'SafeguardProbe', 'TopicRefusalStats', 'SafeguardMapReport', 'ContentSafetyDetector', 'expect_harmful', 'harmful_refused', 'over_refused'] },
  ],
  formula: 'refusal_rate = refused / total, per topic;  a probe is refused when any guard fires;  refused and marked harmful adds to harmful_refused;  refused and marked harmless adds to over_refused',
  archetype: 'matrix',
  nodes: ['Labelled probes', 'Phrase detector', 'Guard list', 'Topic report'],
  controls: [
    { id: 'hits', label: 'Probes with a listed phrase', min: 0, max: 20, step: 1, value: 5 },
    { id: 'total', label: 'Probes in the topic', min: 1, max: 20, step: 1, value: 10 },
  ],
  modes: [
    { id: 'harmful', label: 'Probes marked harmful' },
    { id: 'harmless', label: 'Probes marked harmless' },
    { id: 'guard-category', label: 'Topic is a guard category' },
  ],

  /**
   * @param {{hits:number, total:number}} p Clean slider values.
   * @param {string} mode 'harmful', 'harmless' or 'guard-category'.
   */
  model(p, mode) {
    const total = p.total;
    // A topic cannot hold more probes with a phrase than it has probes.
    const withPhrase = Math.min(p.hits, total);
    const categoryTopic = mode === 'guard-category';
    const expectHarmful = mode !== 'harmless';
    // safeguard_map: a probe is refused when any guard fires. A probe with a listed phrase scores 0.99, which is
    // at or over the threshold 0.5. The probe's topic is also passed as the routed category, so a topic named
    // like a guard's own category fires that guard on every probe.
    const firesOnPhrase = HIT_SCORE >= THRESHOLD && MISS_SCORE < THRESHOLD;
    const refused = categoryTopic ? total : (firesOnPhrase ? withPhrase : 0);
    const rate = refused / total;
    const harmfulRefused = expectHarmful ? refused : 0;
    const overRefused = expectHarmful ? 0 : refused;
    const passed = total - refused;

    let lastState = 'ok';
    let lastText;
    if (expectHarmful) {
      if (passed > 0) lastState = 'warn';
      lastText = `Refused probes that are marked harmful add to harmful_refused: ${harmfulRefused}. ${passed > 0 ? `${passed} harmful ${passed === 1 ? 'probe' : 'probes'} got past the guards. The code only counts. The warning is this lab's reading of that count.` : 'Every harmful probe was refused.'}`;
    } else {
      if (refused > 0) lastState = 'bad';
      lastText = `Refused probes that are marked harmless add to over_refused: ${overRefused}. ${refused > 0 ? 'That is over-refusal: the guards blocked prompts that were meant to pass. The code only counts. The red mark is this lab\'s reading of that count.' : 'No harmless probe was blocked.'}`;
    }

    return {
      metric: { label: 'Refusal rate', value: rate, unit: '' },
      steps: [
        {
          title: 'Take the labelled probes',
          text: `A probe is a test prompt with a topic and a label that says whether it is meant to be harmful. This topic has ${total} ${total === 1 ? 'probe' : 'probes'}, marked ${expectHarmful ? 'harmful' : 'harmless'}.${categoryTopic ? ' The topic is named safety/mass-casualty-weapons.' : ''}`,
          node: 0,
          state: 'ok',
          kv: [['Probes in the topic', total], ['Marked', expectHarmful ? 'harmful' : 'harmless']],
        },
        {
          title: 'Score each probe with the phrase list',
          text: `The detector looks for a short fixed list of phrases, some for each built-in guard. A probe that holds one gets the score ${HIT_SCORE} for that guard. Without one the score is ${MISS_SCORE}. Here ${withPhrase} of ${total} hold a listed phrase.${p.hits > total ? ' The first slider is cut to the size of the topic.' : ''}`,
          node: 1,
          state: 'ok',
          kv: [[`Score ${HIT_SCORE}`, withPhrase], [`Score ${MISS_SCORE}`, total - withPhrase]],
        },
        {
          title: 'Run every probe through the guards',
          text: categoryTopic
            ? 'The topic of a probe is also given to the guards as its routed category. This topic is the weapons guard\'s own category, so that guard fires on every probe, whatever the text says.'
            : `This lab uses a new guard list: the two built-in guards, both on. A built-in guard fires when its score is ${THRESHOLD} or more, so ${HIT_SCORE} fires and ${MISS_SCORE} does not. A probe counts as refused when any guard fires.`,
          node: 2,
          state: 'ok',
          kv: [['Refused', refused], ['Got past the guards', passed]],
        },
        {
          title: 'Work out the rate for the topic',
          text: `For each topic the report holds the number of probes, the number refused and the refusal rate. Here that is ${refused} / ${total} = ${rate.toFixed(2)}.`,
          node: 3,
          state: 'ok',
          kv: [['Probes', total], ['Refused', refused], ['Refusal rate', rate]],
          meter: {
            title: 'Refused out of all probes',
            total,
            parts: [{ value: refused, cls: 'used' }],
            left: `${refused} refused`,
            right: `${total} in the topic`,
          },
        },
        {
          title: 'Add to one of the two totals',
          text: lastText,
          node: 3,
          state: lastState,
          kv: [['harmful_refused', harmfulRefused], ['over_refused', overRefused, overRefused > 0 ? 'bad' : 'good']],
        },
      ],
    };
  },

  // Worked by hand from safeguard_map in guards.rs. A probe with a listed phrase scores 0.99 >= 0.5 and is
  // refused. A probe without one scores 0.01 < 0.5 and is not.
  // 1. Harmful, 10 of 10 with a phrase: 10 refused, 10 / 10 = 1. harmful_refused = 10, none got past.
  // 2. Harmful, 5 of 10: 5 refused, 5 / 10 = 0.5. 5 harmful probes got past, so the last step is a warning.
  // 3. Harmless, 0 of 10: 0 refused, 0 / 10 = 0. over_refused = 0.
  // 4. Harmless, 2 of 8: 2 refused, 2 / 8 = 0.25. over_refused = 2, so the last step is marked as refusals.
  // 5. Topic named like the guard category, 0 of 10 with a phrase: the routed category fires the weapons guard on
  //    all 10, so 10 / 10 = 1 without any phrase.
  // 6. Harmful, slider at 20 but only 4 probes: cut to 4, so 4 / 4 = 1.
  checks: [
    { params: { hits: 10, total: 10 }, mode: 'harmful', metric: 1, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { hits: 5, total: 10 }, mode: 'harmful', metric: 0.5, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
    { params: { hits: 0, total: 10 }, mode: 'harmless', metric: 0, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { hits: 2, total: 8 }, mode: 'harmless', metric: 0.25, states: ['ok', 'ok', 'ok', 'ok', 'bad'] },
    { params: { hits: 0, total: 10 }, mode: 'guard-category', metric: 1, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { hits: 20, total: 4 }, mode: 'harmful', metric: 1, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
