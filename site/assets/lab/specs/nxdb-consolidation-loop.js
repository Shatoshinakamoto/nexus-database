/**
 * File: site/assets/lab/specs/nxdb-consolidation-loop.js
 * Purpose: Visual Lab spec for merging short notes (episodes) into one long-term file under a write budget. It
 *          follows `EpisodicConsolidator::consolidate` in crates/nxdb/src/knowledge.rs: staged episodes are read
 *          in file name order, only confirmed ones count, each has a cost, and one that does not fit in what is
 *          left of the budget is skipped while later ones are still tried.
 * Inputs:  slider values (write budget, number of episodes, length of their text) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: the cost line in `consolidate`, `ep.text.len() as u64 + 64`, and its test
 *          `cost > remaining`. The default budget of 1,024 bytes is the one in the unit test
 *          `consolidation_versioned_docs_and_tool_routing`; the code itself has no default budget. The other
 *          slider defaults are examples.
 * File content size: `Episode` is written as {"id":"ep001","topic":"git","text":"...","confirmed":true}. With a
 *          5 letter id and a 3 letter topic that is 55 bytes plus the text. The list adds 2 brackets and a comma
 *          between entries.
 * Status: library code. No nxdb command calls `EpisodicConsolidator`; its only caller is the unit test. The
 *          lessons feature (lessons.rs) has a `consolidate` of its own, which is other code.
 * Not modelled: a merged file whose content is over 16 MiB (`MAX_CONSOLIDATED`) is refused, and the waiting files stay.
 *          The sliders stay far below.
 * Assumptions of this lab: plain text without characters that JSON writes longer, and no merged file from before.
 */

/** Bytes added to each text in the cost line of `consolidate`. */
const EXTRA = 64;
/** The long first episode of the third case: an example size, not a constant of the code. */
const LONG_TEXT = 5000;
/** Bytes of one episode in the merged file, without its text (see the header). */
const JSON_EXTRA = 55;

export default {
  id: 'nxdb-consolidation-loop',
  title: 'Merging confirmed notes within a write budget',
  summary: 'New notes, called episodes, wait as small separate files. A merge moves the confirmed ones into one long-term file. A budget in bytes limits how much one merge may add, to spare the drive. Notes that are not confirmed, or do not fit in the budget, stay where they are for the next merge.',
  status: 'experimental',
  statusNote: 'Library code only: no nxdb command calls EpisodicConsolidator yet, only a unit test does. The caller passes the budget in. It is not linked to the drive wear ledger (--wear-ledger).',
  sources: [
    { path: 'crates/nxdb/src/knowledge.rs', symbols: ['EpisodicConsolidator', 'consolidate', 'stage', 'Episode', 'ConsolidationReport', 'skipped_unconfirmed', 'skipped_budget', 'bytes_written'] },
  ],
  formula: 'cost = text bytes + 64;  for each episode in name order: not confirmed: skip;  cost > what is left: skip, try the next;  else merge and left = left − cost',
  archetype: 'journal',
  nodes: ['Waiting episodes', 'Confirmed or not', 'Cost of each', 'Write budget', 'Merged file'],
  controls: [
    { id: 'budget', label: 'Write budget for this merge', min: 0, max: 16384, step: 128, value: 1024, unit: 'bytes' },
    { id: 'episodes', label: 'Waiting episodes', min: 1, max: 60, step: 1, value: 10, unit: 'episodes' },
    { id: 'length', label: 'Text of one episode', min: 20, max: 4000, step: 20, value: 100, unit: 'bytes' },
  ],
  modes: [
    { id: 'all', label: 'All confirmed' },
    { id: 'half', label: 'Every second unconfirmed' },
    { id: 'long-first', label: 'First one is 5,000 bytes' },
  ],

  /**
   * @param {{budget:number, episodes:number, length:number}} p Clean slider values.
   * @param {string} mode 'all', 'half' or 'long-first'.
   */
  model(p, mode) {
    // The loop of `consolidate`, one episode at a time, in file name order.
    let left = p.budget;
    let spent = 0;
    let merged = 0;
    let unconfirmed = 0;
    let noRoom = 0;
    let content = 0;
    for (let i = 1; i <= p.episodes; i++) {
      if (mode === 'half' && i % 2 === 0) { unconfirmed += 1; continue; }
      const text = mode === 'long-first' && i === 1 ? LONG_TEXT : p.length;
      const cost = text + EXTRA;
      if (cost > left) { noRoom += 1; continue; }
      left -= cost;
      spent += cost;
      merged += 1;
      content += JSON_EXTRA + text;
    }
    // The merged file holds a JSON list: two brackets, and a comma between entries.
    const fileBytes = merged > 0 ? content + merged + 1 : 0;
    const n = (v) => v.toLocaleString('en-US');
    const confirmed = p.episodes - unconfirmed;
    const budgetState = noRoom === 0 ? 'ok' : (merged > 0 ? 'warn' : 'bad');

    let budgetText;
    if (noRoom === 0) budgetText = `All ${confirmed} confirmed ${confirmed === 1 ? 'episode fits' : 'episodes fit'} in the budget of ${n(p.budget)} bytes.`;
    else if (merged === 0) budgetText = `Not one confirmed episode fits in a budget of ${n(p.budget)} bytes. All of them wait for a later merge.`;
    else budgetText = `The budget of ${n(p.budget)} bytes covers ${merged} of ${confirmed} confirmed episodes. One that costs more than what is left is skipped, and the next one is still tried.`;

    return {
      metric: { label: 'Episodes merged', value: merged, unit: 'episodes' },
      steps: [
        {
          title: 'Read the waiting episodes',
          text: 'Each new episode waits as its own small file. A merge reads these files in the order of their names, so the same files always give the same result.',
          node: 0,
          state: 'ok',
          kv: [['Waiting', p.episodes], ['Order', 'by file name']],
        },
        {
          title: 'Keep only the confirmed ones',
          text: unconfirmed > 0
            ? `${unconfirmed} ${unconfirmed === 1 ? 'episode is' : 'episodes are'} not confirmed. ${unconfirmed === 1 ? 'It stays' : 'They stay'} in the waiting folder, untouched. This way a guess does not turn into long-term memory.`
            : 'Only episodes marked as confirmed may move on. Here every one is confirmed.',
          node: 1,
          state: unconfirmed > 0 ? 'warn' : 'ok',
          kv: [['Confirmed', confirmed, 'good'], ['Not confirmed', unconfirmed, unconfirmed > 0 ? 'warn' : 'good']],
        },
        {
          title: 'Work out the cost of each',
          text: `The cost is the text in bytes plus a flat 64. An episode of ${n(p.length)} bytes costs ${n(p.length + EXTRA)} bytes.${mode === 'long-first' ? ` The first one has ${n(LONG_TEXT)} bytes and costs ${n(LONG_TEXT + EXTRA)}.` : ''}`,
          node: 2,
          state: 'ok',
          kv: [['Text', `${n(p.length)} bytes`], ['Flat extra', '64 bytes'], ['Cost', `${n(p.length + EXTRA)} bytes`, 'hot']],
        },
        {
          title: 'Spend the budget',
          text: budgetText,
          node: 3,
          state: budgetState,
          kv: [['Merged', merged, merged > 0 ? 'good' : 'bad'], ['Skipped: no budget left', noRoom, noRoom > 0 ? 'warn' : 'good'], ['Budget used', `${n(spent)} bytes`], ['Budget left', `${n(left)} bytes`]],
          meter: {
            title: 'Budget used',
            total: Math.max(p.budget, 1),
            parts: [{ value: spent, cls: 'ok' }, { value: left, cls: 'dim' }],
            left: `Used ${n(spent)} bytes`,
            right: `Budget ${n(p.budget)} bytes`,
          },
        },
        {
          title: 'Write the merged file',
          text: merged > 0
            ? 'The merged file is written again whole, old entries included. Then the waiting files of the merged episodes are deleted. The budget counts only the new entries, so a big merged file costs the drive more than the budget says.'
            : 'Nothing was merged, so nothing is written and no waiting file is deleted.',
          node: 4,
          state: merged > 0 ? 'ok' : 'bad',
          kv: [['File', 'consolidated.nxdbp'], ['Counted as written', `${n(spent)} bytes`], ['New content in the file', `${n(fileBytes)} bytes`], ['Still waiting', p.episodes - merged]],
        },
      ],
    };
  },

  // Worked by hand from the loop in consolidate. An episode of 100 bytes costs 100 + 64 = 164.
  // 1. Budget 1,024, 10 episodes: 6 * 164 = 984 fits, a seventh would need 1,148. 6 merged, 4 skipped.
  // 2. Budget 2,048: 10 * 164 = 1,640 fits. All 10 merged.
  // 3. Budget 128: 164 is over 128. None merged.
  // 4. Every second one unconfirmed: 5 confirmed, 5 * 164 = 820 fits in 1,024. 5 merged.
  // 5. First one 5,000 bytes, budget 2,048: 5,064 does not fit and is skipped. The other 9 cost 1,476 and fit.
  // 6. The same with budget 8,192: 5,064 + 1,476 = 6,540 fits. All 10 merged.
  checks: [
    { params: { budget: 1024, episodes: 10, length: 100 }, mode: 'all', metric: 6, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
    { params: { budget: 2048, episodes: 10, length: 100 }, mode: 'all', metric: 10, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { budget: 128, episodes: 10, length: 100 }, mode: 'all', metric: 0, states: ['ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { budget: 1024, episodes: 10, length: 100 }, mode: 'half', metric: 5, states: ['ok', 'warn', 'ok', 'ok', 'ok'] },
    { params: { budget: 2048, episodes: 10, length: 100 }, mode: 'long-first', metric: 9, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
    { params: { budget: 8192, episodes: 10, length: 100 }, mode: 'long-first', metric: 10, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
