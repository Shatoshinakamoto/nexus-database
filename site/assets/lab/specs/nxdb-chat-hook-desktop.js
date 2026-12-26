/**
 * File: site/assets/lab/specs/nxdb-chat-hook-desktop.js
 * Purpose: Visual Lab spec for the text a chat program gets from an NXDB store for one chat message. It follows
 *          the relevance floor of `compose` in crates/nxdb/src/compose.rs (`min_overlap`: a passage must hold a
 *          set share of the question's words) and the answer that `chat_answer` in crates/nxdb/src/bin/nxdb.rs
 *          builds for `nxdb compose --chat` (a text block, its numbered sources, or an empty block).
 * Scope:   one passage and one question. The size budget is not modelled: the passage is taken to fit it. The chat program itself and its desktop window are in another repository
 *          (nexus-engine), so this lab stops at the answer NXDB hands over. It shows no measured result.
 * Inputs:  slider values (content words in the question, question words in the passage, share required) cleaned
 *          by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `compose` (need = max(1, ceil(min_overlap x content words)); no floor when min_overlap
 *          is 0 or the question has no content word; a passage is kept when it holds at least `need` of them),
 *          `content_terms` (at most 64 words, STOPWORDS and one-letter words left out), `ComposeCfg` default
 *          min_overlap = 0.0 (the "no-floor" case). The slider starts at 0.5 because that is what the chat program
 *          passes, as docs/commands/nxdb.md says under `--min-overlap`; the command itself has no floor until
 *          the flag is given. 6 question words and 2 shared words are an example.
 */

/** `content_terms`: at most this many content words of a question are used (`.take(64)`). */
const MAX_TERMS = 64;

export default {
  id: 'nxdb-chat-hook-desktop',
  title: 'Leaving out passages that do not fit a chat question',
  summary: 'A chat program can ask an NXDB store for text that helps answer a message. A search can find some passage even when the store knows nothing about the question. The word check leaves out a passage that holds too few of the question\'s words, so the chat gets less text about something else.',
  status: 'opt-in',
  statusNote: 'A separate command: nxdb compose STORE - --chat. The word check is off until --min-overlap is given. The NEXUS chat program, in another repository, passes 0.5 by default (see docs/commands/nxdb.md).',
  sources: [
    { path: 'crates/nxdb/src/compose.rs', symbols: ['compose', 'min_overlap', 'content_terms', 'STOPWORDS', 'dropped_irrelevant', 'render_spans', 'EXACT_BONUS'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['chat_answer', 'MAX_QUESTION_BYTES', 'sources', 'partition_root'] },
    { path: 'docs/commands/nxdb.md', symbols: ['min_overlap'] },
  ],
  formula: 'words needed = share × content words in the question, rounded up, at least 1 (0 when the share is 0 or the question has no content word);  keep the passage if question words in it ≥ words needed',
  archetype: 'shield',
  nodes: ['Chat message', 'Words needed', 'Word check', 'Answer for the chat'],
  controls: [
    // Input. `content_terms` uses at most 64 words.
    { id: 'words', label: 'Content words in question', min: 0, max: MAX_TERMS, step: 1, value: 6, unit: 'words' },
    // Input. Never more than the question has.
    { id: 'shared', label: 'Of these, in the passage', min: 0, max: MAX_TERMS, step: 1, value: 2, unit: 'words' },
    // `--min-overlap`, 0..=1. 0.5 is what the chat program passes; the command's own default is the "no-floor" case.
    { id: 'floor', label: 'Share of words required', min: 0, max: 1, step: 0.05, value: 0.5 },
  ],
  modes: [
    { id: 'some-words', label: 'Passage shares some words' },
    { id: 'as-written', label: 'Passage holds the question' },
    { id: 'no-floor', label: 'No --min-overlap given' },
  ],

  /**
   * @param {{words:number, shared:number, floor:number}} p Clean slider values.
   * @param {string} mode 'some-words', 'as-written' (the passage holds the question word for word) or 'no-floor'.
   */
  model(p, mode) {
    // ComposeCfg::default: min_overlap 0.0 when the flag is not given.
    const floor = mode === 'no-floor' ? 0 : p.floor;
    // A passage that holds the question as written holds all of its content words.
    const held = mode === 'as-written' ? p.words : Math.min(p.shared, p.words);
    // compose: need = ceil(min_overlap * terms.len()).max(1) when min_overlap > 0 and there is a term, else 0.
    const need = floor > 0 && p.words > 0 ? Math.max(1, Math.ceil(floor * p.words)) : 0;
    // compose: keep = need == 0 || terms found in the document >= need. Passages that hold the question are checked too.
    const keep = need === 0 || held >= need;

    const meter = {
      title: 'Question words in passage',
      total: Math.max(1, p.words),
      parts: [
        { value: held, cls: keep ? 'ok' : 'over' },
        { value: p.words - held, cls: 'dim' },
      ],
      marks: need > 0 ? [{ value: need }] : [],
      left: `In the passage: ${held} of ${p.words}`,
      right: need > 0 ? `Needed: ${need}` : 'No check',
    };

    return {
      metric: { label: 'Words a passage needs', value: need, unit: 'words' },
      steps: [
        {
          title: 'Read the chat message',
          text: `The chat program sends the message through standard input, so it never shows in the list of running programs. Small words such as "the" and "what" are left out. Each other word counts once, up to ${MAX_TERMS} words. These are the content words.`,
          node: 0,
          state: 'ok',
          kv: [['Content words', p.words], ['Longest message', '64 KiB']],
        },
        {
          title: 'Work out how many words must match',
          text: need > 0
            ? `The share is ${floor}. That share of ${p.words} content words is rounded up, and at least 1 word is always needed.`
            : (mode === 'no-floor'
              ? 'Without --min-overlap the share is 0, so there is no word check. This is the default of the command.'
              : 'There is nothing to check: the share is 0, or the question has no content word.'),
          node: 1,
          state: 'ok',
          kv: [['Share required', floor === 0 ? '0 (no check)' : String(floor)], ['Words needed', need]],
        },
        {
          title: 'Check the passage',
          text: mode === 'as-written' && need > 0
            ? 'The passage holds the question word for word, so it holds all of its content words and passes. Such a passage is also ranked above the others.'
            : (keep
              ? (need > 0 ? 'The passage holds enough of the question\'s words, so it passes the check.' : 'With no word check every passage found goes on to the next step, whatever it is about.')
              : 'The passage holds too few of the question\'s words. It is left out, however well it ranked against the other passages.'),
          node: 2,
          state: keep ? 'ok' : 'bad',
          kv: [['Question words in it', `${held} of ${p.words}`], ['Decision', keep ? 'Kept' : 'Left out', keep ? 'good' : 'bad']],
          meter,
        },
        {
          title: 'Build the answer for the chat program',
          text: keep
            ? 'Passages that pass are added while they fit the size budget (--budget). Here the passage fits and becomes [1]. The text block starts by saying that it is data, not instructions. Each source comes with a checksum of the file it came from.'
            : 'If no passage is left, the text block is empty and the list of sources too. The chat program then has no text to add to the message.',
          node: 3,
          state: keep ? 'ok' : 'warn',
          kv: [['Text block', keep ? 'heading and passage [1]' : 'empty', keep ? 'good' : 'warn'], ['Sources listed', keep ? 1 : 0]],
        },
      ],
    };
  },

  // Worked by hand from the `need` and `keep` lines in compose.rs.
  // 6 words x 0.5 = 3 needed: a passage with 2 of them is left out, one with 3 is kept.
  // 5 words x 0.5 = 2.5, rounded up to 3. 1 word x 0.05 = 0.05, rounded up to 1.
  // A passage that holds the question as written has all 6 of 6 words, so it passes whatever the second slider says.
  // Without the flag nothing is needed (0), so a passage that shares no word is kept.
  checks: [
    { params: { words: 6, shared: 2, floor: 0.5 }, mode: 'some-words', metric: 3, states: ['ok', 'ok', 'bad', 'warn'] },
    { params: { words: 6, shared: 3, floor: 0.5 }, mode: 'some-words', metric: 3, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { words: 5, shared: 2, floor: 0.5 }, mode: 'some-words', metric: 3, states: ['ok', 'ok', 'bad', 'warn'] },
    { params: { words: 1, shared: 0, floor: 0.05 }, mode: 'some-words', metric: 1, states: ['ok', 'ok', 'bad', 'warn'] },
    { params: { words: 6, shared: 0, floor: 0.5 }, mode: 'as-written', metric: 3, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { words: 6, shared: 0, floor: 0.5 }, mode: 'no-floor', metric: 0, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
