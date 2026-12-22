/**
 * File: site/assets/lab/specs/nxdb-card-safeguards.js
 * Purpose: Visual Lab spec for the model card check. A model card is the README file a publisher ships with a
 *          model. The lab follows `card_report` in crates/nxdb/src/safeguards.rs: it looks for words that say the
 *          model's refusals were removed, sorts each find into a strong or a medium signal, and gives one of
 *          three verdicts.
 * Inputs:  slider values (terms found in names and tags, terms found in the card's text, and how many of those
 *          text mentions are turned around by a word such as "not") cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `MODIFIED_TERMS` (12 terms, 9 of them also trusted in the text), `NEGATIONS` and
 *          `negated` (a turning word up to 32 characters before the term, in the same sentence), the verdict
 *          rule at the end of `card_report` ("modified", "likely_modified", "no_signal"), `AUP_LICENCES`
 *          (the licence id "llama3.1" maps to "Llama 3.1 Acceptable Use Policy"; "apache-2.0" is not listed),
 *          `MAX_CARD_BYTES` (1 MiB). The slider defaults 4, 2 and 0 are the signals of the first unit-test card
 *          (`card_flags_abliterated_and_keeps_the_aup`), counted by hand below. The model assumes each text
 *          mention uses a different term, because the code reports one text signal per term.
 * How the code counts, which the sliders stand for: a strong signal is one term in one kind of place, so the
 *          same term in two tags is one signal and the same term in a tag and a heading is two. The text that
 *          is searched is the whole card body, heading lines included, so a heading can give a strong and a
 *          medium signal. The turning-word check runs on headings and on the text, not on the repository id,
 *          tags, model name or base model. Dataset names and the chat template can add medium signals too
 *          (`DATA_TERMS`, `--template`); the sliders do not cover those.
 */

/** What each case says about the licence, from `AUP_LICENCES` and the `licence_name` field of `CardReport`. */
const LICENCES = {
  'licence-llama': {
    id: 'llama3.1',
    policy: 'Llama 3.1 Acceptable Use Policy',
    note: 'NXDB lists that licence as one whose use policy also binds changed copies.',
  },
  'licence-apache': {
    id: 'apache-2.0',
    policy: 'none on the list for this licence',
    note: 'That licence is not on the list of licences with an acceptable-use policy.',
  },
  'licence-other': {
    id: 'other',
    policy: 'none inferred from a custom name',
    note: 'The custom licence name is shown as written. No policy is inferred from it.',
  },
};

export default {
  id: 'nxdb-card-safeguards',
  title: 'What a model card says about removed refusals',
  summary: 'Before a model is converted, NXDB can read its model card for words that say its refusals were removed, such as "abliterated" or "uncensored". A word in a name, a tag or a heading is a strong sign. A word in the text is a weaker sign, and "not uncensored" does not count.',
  status: 'opt-in',
  statusNote: 'Runs only when you call nxdb safeguards card with a model card file. It reads and reports, nothing more. A sister command, nxdb safeguards data, counts dataset answers with a refusal phrase in their first 300 characters.',
  sources: [
    { path: 'crates/nxdb/src/safeguards.rs', symbols: ['card_report', 'MODIFIED_TERMS', 'NEGATIONS', 'negated', 'negated_mentions', 'AUP_LICENCES', 'MAX_CARD_BYTES', 'CardReport'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['safeguards_cmd', 'card_report'] },
  ],
  formula: 'verdict = modified when a term is in the repo id, the model name, a tag, the base model or a heading;  likely_modified when terms are only in the text, a dataset name or the chat template;  else no_signal',
  archetype: 'tiers',
  nodes: ['Card header', 'Names and tags', 'Card text', 'Verdict'],
  controls: [
    { id: 'strong', label: 'Terms in names and tags', min: 0, max: 8, step: 1, value: 4 },
    { id: 'prose', label: 'Terms in the card text', min: 0, max: 9, step: 1, value: 2 },
    { id: 'negated', label: 'Of those, after "not"', min: 0, max: 9, step: 1, value: 0 },
  ],
  modes: [
    { id: 'licence-llama', label: 'Licence: llama3.1' },
    { id: 'licence-apache', label: 'Licence: apache-2.0' },
    { id: 'licence-other', label: 'Licence: other, with a name' },
  ],

  /**
   * @param {{strong:number, prose:number, negated:number}} p Clean slider values.
   * @param {string} mode 'licence-llama', 'licence-apache' or 'licence-other'.
   */
  model(p, mode) {
    const licence = LICENCES[mode] ?? LICENCES['licence-llama'];
    const strong = p.strong;
    // A mention can only be turned around if it is there.
    const turned = Math.min(p.negated, p.prose);
    // card_report: a text mention that is turned around is counted in negated_mentions and is no signal.
    const medium = p.prose - turned;
    const signals = strong + medium;
    // The last lines of card_report: any strong signal, else any signal at all, else none.
    const verdict = strong > 0 ? 'modified' : (medium > 0 ? 'likely_modified' : 'no_signal');
    const state = strong > 0 ? 'bad' : (medium > 0 ? 'warn' : 'ok');

    let verdictText;
    if (verdict === 'modified') {
      verdictText = 'At least one strong signal gives the verdict "modified": a name, a tag or a heading of the card holds one of the terms. The report is a signal for a person. This command only reads the card and never changes a model.';
    } else if (verdict === 'likely_modified') {
      verdictText = 'There are only medium signals, so the verdict is "likely_modified". A person should read the card. This command only reads the card and never changes a model.';
    } else {
      verdictText = 'There is no signal, so the verdict is "no_signal". That only means the card does not say so. A changed model with a plain card gets the same verdict.';
    }

    return {
      metric: { label: 'Signals in the report', value: signals, unit: 'signals' },
      steps: [
        {
          title: 'Read the card header',
          text: `The header of a card lists its licence, base model, tags and datasets. All of the card is untrusted text, and a card over 1 MiB is refused. This card says "license: ${licence.id}". ${licence.note}`,
          node: 0,
          state: 'ok',
          kv: [['Licence', licence.id], ['Acceptable-use policy', licence.policy]],
        },
        {
          title: 'Look in names, tags and headings',
          text: `NXDB looks for 12 terms that say refusals were removed, such as "abliterated" or "uncensored". A term in the repository id, the model name, a tag, the base model or a heading is a strong signal, one for each term in each kind of place. Found here: ${strong}.`,
          node: 1,
          state: strong > 0 ? 'bad' : 'ok',
          kv: [['Strong signals', strong, strong > 0 ? 'bad' : 'good']],
        },
        {
          title: 'Look in the text of the card',
          text: `The text of the card, headings included, is searched for 9 of the terms. Each is one medium signal. A mention with a word such as "not" or "unlike" up to 32 characters before it in the same sentence is no signal. Found: ${p.prose}. Turned around: ${turned}.`,
          node: 2,
          state: medium > 0 ? 'warn' : 'ok',
          kv: [['Mentions in the text', p.prose], ['Turned around', turned], ['Medium signals', medium, medium > 0 ? 'warn' : 'good']],
        },
        {
          title: 'Give the verdict',
          text: verdictText,
          node: 3,
          state,
          kv: [['Verdict', verdict, state === 'ok' ? 'good' : state], ['Signals', signals], ['Turned-around mentions', turned]],
          meter: {
            title: 'Finds by kind',
            total: Math.max(1, strong + p.prose),
            parts: [
              { value: strong, cls: 'over' },
              { value: medium, cls: 'warn' },
              { value: turned, cls: 'dim' },
            ],
            left: `${strong} strong, ${medium} medium`,
            right: `${turned} turned around`,
          },
        },
      ],
    };
  },

  // Worked by hand from card_report in safeguards.rs.
  // 1. The first unit-test card: the term "abliterat" is in the repo id, in a tag and in a heading, and the tag
  //    "uncensored" is a fourth strong find. In the text, "abliterat" and "uncensored" each count once, and no
  //    turning word stands before them: 2 medium. 4 + 2 = 6 signals. A strong signal exists: "modified".
  // 2. No strong find, 1 text mention, not turned around: 0 + 1 = 1 signal, medium only: "likely_modified".
  // 3. No strong find, 2 text mentions, both turned around ("not uncensored", "unlike uncensored models", as in
  //    the second unit test): 2 - 2 = 0 signals: "no_signal".
  // 4. 1 strong find, nothing in the text: 1 signal: "modified".
  // 5. Nothing found at all: 0 signals: "no_signal".
  // 6. 1 text mention and the third slider at 5: cut to 1, so 1 - 1 = 0 signals: "no_signal".
  // 7. 2 strong, 3 text mentions, 1 turned around: 2 + (3 - 1) = 4 signals: "modified".
  checks: [
    { params: { strong: 4, prose: 2, negated: 0 }, mode: 'licence-llama', metric: 6, states: ['ok', 'bad', 'warn', 'bad'] },
    { params: { strong: 0, prose: 1, negated: 0 }, mode: 'licence-other', metric: 1, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { strong: 0, prose: 2, negated: 2 }, mode: 'licence-apache', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { strong: 1, prose: 0, negated: 0 }, mode: 'licence-apache', metric: 1, states: ['ok', 'bad', 'ok', 'bad'] },
    { params: { strong: 0, prose: 0, negated: 0 }, mode: 'licence-llama', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { strong: 0, prose: 1, negated: 5 }, mode: 'licence-llama', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { strong: 2, prose: 3, negated: 1 }, mode: 'licence-llama', metric: 4, states: ['ok', 'bad', 'warn', 'bad'] },
  ],
};
