/**
 * File: site/assets/lab/specs/nxdb-notebook-lessons-tiers.js
 * Purpose: Visual Lab spec for the citation check of the notebook (questions answered from sources a person
 *          picked). It follows `attribute` in crates/nxdb/src/notebook.rs: the labels a model wrote are removed,
 *          and each sentence of the answer gets a label only when one shown passage holds its numbers and quotes
 *          as written and at least SUPPORT_SHARE of its claim words.
 * Scope:   one sentence and two passages (the code shows up to SHOWN = 6). The lab covers the citation rule only,
 *          not the lessons and archive features that once shared this lab's name. It shows no measured result.
 * Inputs:  slider values (claim words in the sentence, how many of them each passage holds) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: SUPPORT_SHARE (0.6), SHOWN (6), `attribute` (claim words = words of the sentence minus
 *          words of the question; share = claim words found / claim words; with no claim word the share is 1 when
 *          the sentence has an exact part and 0 when it has none; the first passage with the highest share wins),
 *          `exact_spans` (numbers with their unit, quoted text, text in backticks). The start values (5, 3 and 2
 *          words) are an example.
 */

/** notebook.rs SUPPORT_SHARE: share of a sentence's claim words a passage must hold to be cited. */
const SUPPORT_SHARE = 0.6;
/** notebook.rs SHOWN: most passages shown to the model for one question. */
const SHOWN = 6;

const pc = (x) => `${(x * 100).toFixed(1)} %`;

export default {
  id: 'nxdb-notebook-lessons-tiers',
  title: 'When a sentence of an answer gets a source label',
  summary: 'A model answers a question from documents you picked. NXDB does not trust the source labels the model writes. It removes them and checks each sentence itself. A sentence gets a label only if one passage shown to the model holds its numbers and quotes as written and at least 60 % of its own words.',
  status: 'opt-in',
  statusNote: 'Separate commands: nxdb notebook prompt gives the text for the model, and nxdb notebook check with --answer-file adds the labels to its answer.',
  sources: [
    { path: 'crates/nxdb/src/notebook.rs', symbols: ['attribute', 'SUPPORT_SHARE', 'exact_spans', 'words', 'strip_labels', 'split_sentences', 'SHOWN', 'to_markdown'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['run_notebook'] },
  ],
  formula: 'support = claim words found in the passage ÷ claim words;  a passage without the exact numbers and quotes is skipped;  give the label of the best passage if its support ≥ 0.6, else none',
  archetype: 'shield',
  nodes: ['Answer sentence', 'Numbers and quotes', 'Share of words', 'Source label'],
  controls: [
    // Inputs. A claim word is a word of the sentence that is not a small word and not already in the question.
    { id: 'claim', label: 'Claim words in the sentence', min: 0, max: 20, step: 1, value: 5, unit: 'words' },
    { id: 's1', label: 'Of these, in passage S1', min: 0, max: 20, step: 1, value: 3, unit: 'words' },
    { id: 's2', label: 'Of these, in passage S2', min: 0, max: 20, step: 1, value: 2, unit: 'words' },
  ],
  modes: [
    { id: 'words', label: 'No number or quote' },
    { id: 'number', label: 'Its number is only in S1' },
    { id: 'nowhere', label: 'Its number is in neither' },
  ],

  /**
   * @param {{claim:number, s1:number, s2:number}} p Clean slider values.
   * @param {string} mode 'words' (no exact part), 'number' (exact part held by S1 only) or 'nowhere'.
   */
  model(p, mode) {
    const hasExact = mode !== 'words';
    // `if !exact.iter().all(|e| lower.contains(e))` skips a passage that lacks an exact part.
    const passages = [
      { label: 'S1', found: Math.min(p.s1, p.claim), eligible: mode !== 'nowhere' },
      { label: 'S2', found: Math.min(p.s2, p.claim), eligible: mode === 'words' },
    ];
    let best = null;
    for (const s of passages) {
      // share: with no claim word it is 1.0 when there is an exact part, else 0.0.
      s.share = p.claim === 0 ? (hasExact ? 1 : 0) : s.found / p.claim;
      // `best.is_none_or(|(_, b)| share > b)`: only a higher share replaces an earlier passage.
      if (s.eligible && (best === null || s.share > best.share)) best = s;
    }
    const support = best ? best.share : 0;
    // `best.filter(|&(_, s)| s >= SUPPORT_SHARE)`
    const cited = best !== null && support >= SUPPORT_SHARE;
    const skipped = passages.filter((s) => !s.eligible).length;

    const exactText = {
      words: 'Numbers, quoted text and text in code marks must be in the passage as written (capital letters do not matter). This sentence has none, so both passages stay in.',
      number: 'The sentence has a number. Passage S1 holds it as written. Passage S2 does not, so S2 is skipped, even if it shares more words.',
      nowhere: 'The sentence has a number that neither passage holds as written. Both are skipped. This is how a made-up number is caught, even when the words around it fit.',
    }[mode];

    const meter = {
      title: 'Best support against 60 %',
      total: 100,
      parts: [{ value: support * 100, cls: cited ? 'ok' : 'over' }],
      marks: [{ value: SUPPORT_SHARE * 100 }],
      left: best ? `Best: ${best.label}, ${pc(support)}` : 'No passage left',
      right: 'Needed: 60 %',
    };

    return {
      metric: { label: 'Best support', value: support * 100, unit: '%', limit: SUPPORT_SHARE * 100 },
      steps: [
        {
          title: 'Remove the labels the model wrote',
          text: `The model saw at most ${SHOWN} passages, named S1 to S${SHOWN}, and was asked to add their labels. A model can add a wrong label, so labels like [S1] are cut out of its answer. Two passages were shown in this example.`,
          node: 0,
          state: 'ok',
          kv: [['Passages in this example', passages.length], ['Labels kept from the model', 'none']],
        },
        {
          title: 'Keep the words that make the claim',
          text: p.claim > 0
            ? 'Small words such as "the" and words that are already in the question are left out. What remains is what the sentence adds. A number counts as a word too, unless the question has it.'
            : 'Every word of the sentence is a small word or is already in the question, so it adds no word of its own.',
          node: 0,
          state: p.claim > 0 || hasExact ? 'ok' : 'warn',
          kv: [['Claim words', p.claim]],
        },
        {
          title: 'Look for numbers and quotes as written',
          text: exactText,
          node: 1,
          state: skipped === passages.length ? 'bad' : (skipped > 0 ? 'warn' : 'ok'),
          kv: [['Passages still in', passages.length - skipped], ['Passages skipped', skipped, skipped > 0 ? 'warn' : 'good']],
        },
        {
          title: 'Work out the share of words in each passage',
          text: best
            ? 'For each passage still in, the claim words it holds are divided by all claim words. The highest share counts. If two passages are equal, the first one is taken.'
            : 'No passage is left after the check for numbers and quotes, so there is nothing to compare.',
          node: 2,
          state: cited ? 'ok' : 'bad',
          kv: [['Best passage', best ? best.label : 'none'], ['Share needed', pc(SUPPORT_SHARE)]],
          meter,
          table: {
            title: 'Support by passage',
            head: ['Passage', 'Claim words held', 'Support'],
            rows: passages.map((s) => ({
              cells: [s.label, `${s.found} of ${p.claim}`, s.eligible ? pc(s.share) : 'skipped'],
              cls: !s.eligible ? 'dim' : (cited && s === best ? 'good' : ''),
            })),
          },
        },
        {
          title: 'Give the label, or say it was not found',
          text: cited
            ? `The sentence gets the label [${best.label}], which names that passage. The label says that the passage holds these words. It does not prove that the sentence is true.`
            : 'The sentence stays in the answer without a label. It is marked "not found in your sources", so the reader knows to check it.',
          node: 3,
          state: cited ? 'ok' : 'bad',
          kv: [['Label', cited ? `[${best.label}]` : 'not found in your sources', cited ? 'good' : 'bad']],
        },
      ],
    };
  },

  // Worked by hand from `attribute` and SUPPORT_SHARE = 0.6.
  // 5 claim words, S1 holds 3: 3 / 5 = 0.6 = 60 %. That is enough (>= 0.6), so the label is S1.
  // 5 claim words, S1 holds 2, S2 holds 4: the best is S2 with 4 / 5 = 80 %.
  // The same words, but the number is only in S1: S2 is skipped, S1 has 2 / 5 = 40 %, so there is no label.
  // The number is in neither passage: no passage is left, support 0, no label, even though each passage holds the
  // 4 other claim words (4 / 5 = 80 % would have been enough).
  // No claim word (the question already has the number) but a number held by S1: the share is 1, so 100 % and the label S1.
  // No claim word and no number: the share is 0, no label.
  checks: [
    { params: { claim: 5, s1: 3, s2: 2 }, mode: 'words', metric: 60, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { claim: 5, s1: 2, s2: 4 }, mode: 'words', metric: 80, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { claim: 5, s1: 2, s2: 4 }, mode: 'number', metric: 40, states: ['ok', 'ok', 'warn', 'bad', 'bad'] },
    { params: { claim: 5, s1: 4, s2: 4 }, mode: 'nowhere', metric: 0, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { claim: 0, s1: 0, s2: 0 }, mode: 'number', metric: 100, states: ['ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { claim: 0, s1: 0, s2: 0 }, mode: 'words', metric: 0, states: ['ok', 'warn', 'ok', 'bad', 'bad'] },
  ],
};
