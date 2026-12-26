/**
 * File: site/assets/lab/specs/nxdb-bundle-sweep.js
 * Purpose: Visual Lab spec for audit receipts. It follows crates/nxdb/src/sweep_slices.rs: `full_receipt` writes one
 *          chained entry per partition, `verify_chain` and `verify_receipt` check an old receipt, `incremental_plan`
 *          picks the partitions whose root (hash) is new or different, and `next_receipt` carries the others over
 *          with the number of the run in which they were last read.
 * Inputs:  slider values (new partitions, changed partitions, partitions at the last sweep) cleaned by
 *          ../studio-model.js, and the case (read only what changed, full audit, last receipt edited).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every rule: `incremental_plan` rereads a partition unless its name and root both equal the receipt's;
 *          `verify_receipt` answers `root_changed` when a root differs and `missing_partition` when the store has
 *          partitions the receipt does not name; `verify_chain` answers `chain_broken` for an edited entry. The
 *          comment on `incremental_plan` says an unverified receipt must not decide what is skipped, so with an
 *          edited receipt this lab reads everything, as `full_receipt` needs. That choice is the caller's in the
 *          code. The lab's receipt is unsigned: `verify_chain` uses hashes without a key, so a chain that was worked
 *          out again in full passes, unless the receipt was signed (`ReceiptSig`) and trusted keys are given. The run
 *          numbers 1 (last sweep) and 2 (this sweep) and the counts of partitions are examples. Partitions that were
 *          removed since the last sweep are left out of the lab.
 * Status: library code. No nxdb command calls these functions; their only callers are unit tests. The command
 *          `nxdb sweep-slices` uses only `slices_from_index` and `order` (through `Store::sweep_export`). So the
 *          status is "experimental".
 */

/** Example run numbers: the last sweep was run 1, this one is run 2. */
const LAST_RUN = 1;
const THIS_RUN = 2;

/** Writes a whole number with thousands separators, the same on every machine. */
const num = (v) => v.toLocaleString('en-US');
/** Writes a count with its word, in the singular for exactly one. */
const count = (n, word) => `${num(n)} ${word}${n === 1 ? '' : 's'}`;

export default {
  id: 'nxdb-bundle-sweep',
  title: 'Audit receipts: read again only what changed',
  summary: 'An audit sweep reads every partition (file of documents) of a store and writes a receipt that lists each one with its root (one hash that stands for the whole file). The next sweep compares roots and reads only new or changed partitions. The entries form a chain of hashes, so a simple edit to a receipt is noticed.',
  status: 'experimental',
  statusNote: 'Library code only: no nxdb command writes or checks a sweep receipt yet. The command nxdb sweep-slices uses another part of the same file: it lists a store\'s documents, starting with the partitions most likely to answer a question.',
  sources: [
    { path: 'crates/nxdb/src/sweep_slices.rs', symbols: ['full_receipt', 'verify_chain', 'verify_receipt', 'incremental_plan', 'next_receipt', 'IncrementalPlan', 'ReceiptEntry', 'read_root_deep'] },
    { path: 'docs/features/sweep-slices.md', symbols: ['incremental_plan', 'next_receipt'] },
  ],
  formula: 'full audit: read all partitions;  after a receipt that passes its chain check: read those with a new name or a different root = new + changed;  entries in the new receipt = all partitions',
  archetype: 'journal',
  nodes: ['Store now', 'Last receipt', 'Compare roots', 'Read again', 'New receipt'],
  controls: [
    { id: 'added', label: 'New since the last sweep', min: 0, max: 200, step: 1, value: 5, unit: 'partitions' },
    { id: 'changed', label: 'Changed since then', min: 0, max: 200, step: 1, value: 12, unit: 'partitions' },
    { id: 'before', label: 'In the store at last sweep', min: 1, max: 1000, step: 1, value: 100, unit: 'partitions' },
  ],
  modes: [
    { id: 'incremental', label: 'Read only what changed' },
    { id: 'full', label: 'Full audit' },
    { id: 'edited', label: 'Last receipt was edited' },
  ],

  /**
   * @param {{added:number, changed:number, before:number}} p Clean slider values.
   * @param {string} mode 'incremental', 'full' or 'edited'.
   */
  model(p, mode) {
    // Only a partition that existed at the last sweep can have changed since.
    const changed = Math.min(p.changed, p.before);
    const total = p.before + p.added;
    const same = p.before - changed;
    const edited = mode === 'edited';
    // incremental_plan: name and root both equal -> skipped; anything else is read again.
    const reread = mode === 'incremental' ? changed + p.added : total;
    const carried = total - reread;
    // verify_receipt: the chain first, then each old entry's root, then partitions the receipt does not name.
    let answer = 'matches';
    if (edited) answer = 'chain_broken';
    else if (changed > 0) answer = 'root_changed';
    else if (p.added > 0) answer = 'missing_partition';
    const compareState = edited ? 'bad' : (answer === 'matches' ? 'ok' : 'warn');

    let compareText;
    if (edited) compareText = 'The receipt failed its own check, so its roots cannot be trusted for a comparison.';
    else if (answer === 'matches') compareText = 'Every partition has the same name and the same root as in the receipt. The old receipt still describes the store.';
    else compareText = 'The old receipt no longer describes the store as it is now. Reading a root takes only a look at the start of the file, because the root stands for all of its content.';

    let readText;
    if (mode === 'full') readText = 'A full audit skips nothing. Every partition is read again, whether it changed or not.';
    else if (edited) readText = 'A receipt that failed its check must not decide what is skipped. So every partition is read again, as in a full audit.';
    else if (reread === 0) readText = 'No partition is new or changed, so none is read again. Damage inside a file whose root was left alone is not noticed this way. A deep audit, which checks every piece, finds it.';
    else readText = 'Only new and changed partitions are read again. Damage inside a file whose root was left alone is not noticed this way. A deep audit, which checks every piece, finds it.';

    const meter = {
      title: 'Partitions in this sweep',
      total,
      parts: [{ value: reread, cls: edited ? 'warn' : 'used' }, { value: carried, cls: 'ok' }],
      left: `Read ${num(reread)}`,
      right: `Skipped ${num(carried)}`,
    };

    return {
      metric: { label: 'Partitions read again', value: reread, unit: 'partitions' },
      steps: [
        {
          title: 'List the partitions there are now',
          text: `The store had ${count(p.before, 'partition')} at the last sweep. ${num(p.added)} came in since then. Each one has a root in its file.`,
          node: 0,
          state: 'ok',
          kv: [['At the last sweep', num(p.before)], ['New', num(p.added)], ['Now', num(total)]],
        },
        {
          title: 'Check the last receipt itself',
          text: edited
            ? 'Each entry holds a hash (a fingerprint) of its own content and of the entry before it. One entry was edited, so the hashes no longer fit. The answer is chain_broken.'
            : 'Each entry holds a hash (a fingerprint) of its own content and of the entry before it. All of them fit, so no entry was simply edited or dropped. Someone who works out every hash again could still pass. An optional signature on the receipt stops that.',
          node: 1,
          state: edited ? 'bad' : 'ok',
          kv: [['Entries', num(p.before)], ['Chain', edited ? 'chain_broken' : 'fits', edited ? 'bad' : 'good']],
        },
        {
          title: 'Compare the receipt with the store',
          text: compareText,
          node: 2,
          state: compareState,
          kv: [['Same root', edited ? 'not compared' : num(same)], ['Different root', edited ? 'not compared' : num(changed)], ['Not in the receipt', edited ? 'not compared' : num(p.added)], ['Answer', answer, compareState === 'ok' ? 'good' : compareState]],
        },
        {
          title: 'Read the partitions',
          text: readText,
          node: 3,
          state: edited ? 'warn' : 'ok',
          kv: [['Read again', num(reread)], ['Skipped', num(carried)]],
          meter,
        },
        {
          title: 'Write the new receipt',
          text: carried > 0
            ? `The new receipt names ${total === 1 ? 'the one partition' : `all ${num(total)} partitions`}. An entry that was skipped keeps the number of the run that last read it, so anyone can see how old each check is.`
            : (total === 1
              ? 'The new receipt names the one partition, with the number of this run.'
              : `The new receipt names all ${num(total)} partitions, each with the number of this run.`),
          node: 4,
          state: 'ok',
          kv: [['Entries', num(total)]],
          table: {
            title: 'Entries in the new receipt',
            head: ['Last read in', 'Entries'],
            rows: [
              { cells: [`run ${THIS_RUN} (this sweep)`, num(reread)], cls: 'good' },
              { cells: [`run ${LAST_RUN} (last sweep)`, num(carried)], cls: 'dim' },
            ],
          },
        },
      ],
    };
  },

  // Worked by hand from incremental_plan, verify_receipt and next_receipt.
  // 100 partitions, 12 changed, 5 new: 105 now. Read again 12 + 5 = 17, skipped 88. The old receipt answers
  //   root_changed. A full audit reads all 105. With an edited receipt nothing may be skipped, so 105 too.
  // Nothing new or changed: 0 read again, all 100 entries keep their old run number.
  // 5 new, none changed: 5 read again, and the old receipt answers missing_partition.
  // 50 partitions and "200 changed": only 50 can have changed, so 50 are read again.
  checks: [
    { params: { added: 5, changed: 12, before: 100 }, mode: 'incremental', metric: 17, states: ['ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { added: 5, changed: 12, before: 100 }, mode: 'full', metric: 105, states: ['ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { added: 5, changed: 12, before: 100 }, mode: 'edited', metric: 105, states: ['ok', 'bad', 'bad', 'warn', 'ok'] },
    { params: { added: 0, changed: 0, before: 100 }, mode: 'incremental', metric: 0, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { added: 5, changed: 0, before: 100 }, mode: 'incremental', metric: 5, states: ['ok', 'ok', 'warn', 'ok', 'ok'] },
    { params: { added: 0, changed: 200, before: 50 }, mode: 'incremental', metric: 50, states: ['ok', 'ok', 'warn', 'ok', 'ok'] },
  ],
};
