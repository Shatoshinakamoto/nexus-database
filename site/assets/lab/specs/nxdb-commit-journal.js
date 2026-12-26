/**
 * File: site/assets/lab/specs/nxdb-commit-journal.js
 * Purpose: Visual Lab spec for the append-only journals of a store. It follows `append` and `parse` in
 *          crates/nxdb/src/store_journal.rs, `maybe_fold` in store_edit.rs and `fold_due` in
 *          store_research_view.rs: each edit adds one record to the end of a journal file, the records form a
 *          hash chain, and the journal is folded into a new checkpoint once it passes a size limit.
 * Inputs:  slider values (data in one record, size of the checkpoint's word table, edits since the last fold)
 *          cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `HEADER_BYTES` (8 + 8 + 32 = 48), `RECORD_SIGNED` (4 + 4 + 4 + 8 + 32 + 32 = 84) and
 *          `RECORD_HEADER` (84 + 32 = 116) in store_journal.rs; `FOLD_MIN_BYTES` (256 * 1024) in store_edit.rs;
 *          `FOLD_BYTES` (256 << 10) in store_research_view.rs.
 * Fold rules: the edits journal is folded when it holds at least FOLD_MIN_BYTES and more bytes than the word
 *          table of the checkpoint. The research journal is folded at FOLD_BYTES, whatever its checkpoint holds.
 * What the lab shows of a longer series: the first fold only. The size of the merged word table depends on the texts,
 *          so the lab does not guess when the second fold comes.
 * Broken record rule (`parse`): a record whose digest or data hash is wrong stops the open when bytes follow it.
 *          When it is the last record it counts as an append that was cut off, and is left out.
 * Changed byte in the only record: the store opens without that edit (`parse`), but the edit's partition file was
 *          swapped in long ago. Its root is not the one the store now expects, so `open_part` in store.rs does not
 *          read it and a query names it in `partitions_unreadable`. The next edit is refused: `edits_state` reads the
 *          journal without hashing the data, still counts the record, and `begin_edit` sees another number of edits
 *          than the open did.
 * Assumptions of this lab: every record holds the same amount of data. The changed byte is in the first part of
 *          the first record's data (its JSON head, hashed at every open), not in its length fields and not in
 *          its word counts (those are hashed when they are read). The slider defaults are examples, not code
 *          defaults; only the word table default of 0 stands for a real state, a store that was never folded.
 */

const KIB = 1024;
/** `HEADER_BYTES` in store_journal.rs: the journal's own header. */
const FILE_HEADER = 48;
/** `RECORD_HEADER` in store_journal.rs: the fixed part of each record. */
const RECORD_HEADER = 116;
/** `FOLD_MIN_BYTES` in store_edit.rs and `FOLD_BYTES` in store_research_view.rs. */
const FOLD_AT = 256 * KIB;

export default {
  id: 'nxdb-commit-journal',
  title: 'Edits are added to the end of a journal file',
  summary: 'Each change to a store adds one record to the end of a journal file. The change counts once that record is safely on the drive. So an edit does not rewrite the main edits file. When the journal gets big enough, NXDB folds it: it writes one new checkpoint file and starts over.',
  status: 'on',
  statusNote: 'On by default. nxdb store teach, forget and import write to edits.journal. nxdb store research-remember also writes to research.journal. nxdb store compact, when you run it, moves all edits into the main files.',
  sources: [
    { path: 'crates/nxdb/src/store_journal.rs', symbols: ['HEADER_BYTES', 'RECORD_SIGNED', 'RECORD_HEADER', 'append', 'parse', 'seed'] },
    { path: 'crates/nxdb/src/store_edit.rs', symbols: ['FOLD_MIN_BYTES', 'maybe_fold', 'write_checkpoint', 'checkpoint_words_len', 'edits_state', 'begin_edit'] },
    { path: 'crates/nxdb/src/store_research_view.rs', symbols: ['FOLD_BYTES', 'fold_due'] },
  ],
  formula: 'record = 116 bytes + data;  journal = 48 bytes + records;  edits: fold when journal >= 256 KiB and journal > word table of the checkpoint;  research cache: fold when journal >= 256 KiB',
  archetype: 'journal',
  nodes: ['New record', 'Saved to the drive', 'Hash chain', 'Size against limit', 'Checkpoint'],
  controls: [
    { id: 'data', label: 'Data in one record', min: 0.25, max: 64, step: 0.25, value: 2, unit: 'KiB' },
    { id: 'words', label: 'Word table in checkpoint', min: 0, max: 4096, step: 64, value: 0, unit: 'KiB' },
    { id: 'edits', label: 'Edits since the last fold', min: 1, max: 500, step: 1, value: 50, unit: 'edits' },
  ],
  modes: [
    { id: 'edits', label: 'Store edits' },
    { id: 'research', label: 'Research cache' },
    { id: 'changed', label: 'Edits, one byte changed' },
  ],

  /**
   * @param {{data:number, words:number, edits:number}} p Clean slider values.
   * @param {string} mode 'edits', 'research' or 'changed'.
   */
  model(p, mode) {
    const research = mode === 'research';
    const record = RECORD_HEADER + p.data * KIB;
    const table = research ? 0 : p.words * KIB;
    // Smallest number of records that brings the journal to 256 KiB.
    const forSize = Math.ceil((FOLD_AT - FILE_HEADER) / record);
    // maybe_fold: the journal must also be strictly larger than the checkpoint's word table.
    const forTable = table >= FILE_HEADER ? Math.floor((table - FILE_HEADER) / record) + 1 : 1;
    const foldEdit = Math.max(forSize, forTable);
    const folded = p.edits >= foldEdit;
    // Records in the file: the fold runs in the same call as the edit that makes it due, and empties the journal.
    // In the "changed" case the byte changes before that, while the journal still holds these records.
    const records = folded ? (mode === 'changed' ? foldEdit - 1 : foldEdit) : p.edits;
    const size = FILE_HEADER + records * record;
    const limit = Math.max(FOLD_AT, table);
    const changed = mode === 'changed';
    // parse(): a bad record with bytes after it is damage; a bad last record is a cut-off append.
    const damaged = changed && records > 1;
    const cut = changed && records === 1;
    const file = research ? 'research.journal' : 'edits.journal';
    const kib = (b) => `${(b / KIB).toFixed(1)} KiB`;
    const recordsText = `${records} ${records === 1 ? 'record' : 'records'}`;

    let chainText;
    if (damaged) chainText = `One byte near the start of the data of record 1 has changed. Its hash no longer fits, and ${records - 1} more ${records === 2 ? 'record follows' : 'records follow'}. NXDB refuses to open the store instead of guessing.`;
    else if (cut) chainText = 'One byte near the start of the data of the only record has changed. A broken last record looks like one cut off by a crash, so it is left out and the store opens. But the partition file of that edit no longer fits, so it is reported as unreadable.';
    else chainText = `Each record carries a hash made from the hash of the record before it and its own header. The first one starts from the file it builds on. Here ${recordsText} ${records === 1 ? 'is' : 'are'} checked in order ${folded && !changed ? 'before they are merged' : (research ? 'when the cache is opened' : 'when the store is opened')}.`;

    let sizeText;
    if (damaged) sizeText = `The journal holds ${recordsText}, but the store does not open. So there is no next edit, and no size check.`;
    else if (cut) sizeText = 'The next edit is refused, because the journal and the opened store no longer agree on the number of edits. So there is no size check.';
    else if (research) sizeText = `The research journal has one limit: 256 KiB. With ${recordsText} it holds ${kib(size)}.`;
    else sizeText = `Two limits must both be passed: 256 KiB, and the word table in the checkpoint (${p.words} KiB). With ${recordsText} the journal holds ${kib(size)}.`;

    let foldText;
    if (damaged || cut) foldText = 'No fold. The files stay as they are, so you can put back a good copy.';
    else if (folded && !changed) foldText = `Edit ${foldEdit} makes the journal big enough. The records are merged into one new checkpoint file, and the journal is removed. After a crash in between, the old journal is seen as already folded. The next edit starts a new journal.`;
    else foldText = `Not yet. The fold comes with edit ${foldEdit}. Until then an open reads the checkpoint and replays the journal over it.`;
    const foldState = damaged || cut ? 'bad' : (folded && !changed ? 'warn' : 'ok');

    return {
      metric: { label: 'Edits that fill the journal', value: foldEdit, unit: 'edits' },
      steps: [
        {
          title: 'Make one record',
          text: `The record holds only what this edit changed: ${research ? 'the link, its title and the ids of its parts' : 'partitions, ids and word counts'}. A header of 116 bytes in front of it holds the lengths, a number that goes up with every edit, and three hashes.`,
          node: 0,
          state: 'ok',
          kv: [['Header of the record', '116 bytes'], ['Data', `${p.data} KiB`], ['Whole record', `${record.toLocaleString('en-US')} bytes`, 'hot']],
        },
        {
          title: 'Add it and save it to the drive',
          text: `The record is written at the end of ${file} and forced onto the drive. ${research ? 'From then on the page is in the cache.' : 'That is the moment the edit counts. The changed partition files are swapped in after it.'}`,
          node: 1,
          state: 'ok',
          kv: [['File', file], ['Written per edit', kib(record)], ['Journal header, once', '48 bytes']],
        },
        {
          title: 'Check the chain of hashes',
          text: chainText,
          node: 2,
          state: damaged ? 'bad' : (cut ? 'warn' : 'ok'),
          kv: [['Records in the journal', records], ['Result', damaged ? 'store refused' : (cut ? 'last record left out' : 'all records fit'), damaged ? 'bad' : (cut ? 'warn' : 'good')]],
        },
        {
          title: 'Compare the size with the limit',
          text: sizeText,
          node: 3,
          state: foldState,
          kv: [['Journal', kib(size)], ['Limit', research || table <= FOLD_AT ? '256 KiB' : `${p.words} KiB`], ['Fold due at edit', foldEdit, 'hot']],
          meter: {
            title: 'Journal against its limit',
            total: Math.max(limit, size),
            parts: [{ value: size, cls: damaged || cut ? 'over' : (foldState === 'warn' ? 'warn' : 'ok') }],
            marks: [{ value: limit }],
            left: `${recordsText}, ${kib(size)}`,
            right: `Limit ${kib(limit)}`,
          },
        },
        {
          title: 'Fold into a checkpoint',
          text: foldText,
          node: 4,
          state: foldState,
          kv: [['Checkpoint file', research ? 'research.nxdbp' : 'edits.nxdbp'], ['Fold', damaged || cut ? 'not possible' : (folded && !changed ? `done with edit ${foldEdit}` : 'not yet'), foldState === 'ok' ? 'good' : foldState]],
        },
      ],
    };
  },

  // Worked by hand. 256 KiB = 262,144 bytes. A record with 2 KiB of data is 116 + 2,048 = 2,164 bytes.
  // 1. (262,144 - 48) / 2,164 = 121.1, so edit 122 fills the journal. After 50 edits: no fold yet.
  // 2. After 122 edits: the fold is done with edit 122.
  // 3. Word table 1,024 KiB = 1,048,576 bytes: (1,048,576 - 48) / 2,164 = 484.5, so 485 records are the first to
  //    be larger. 485 > 122, so the fold comes with edit 485.
  // 4. The research journal does not look at a word table: 122 again.
  // 5. 64 KiB of data: 65,536 + 116 = 65,652 bytes. 262,096 / 65,652 = 3.99, so edit 4.
  // 6. A changed byte in record 1 with 49 records after it: the store is refused.
  // 7. A changed byte in the only record: it counts as a cut-off append and is left out. The store opens, one
  //    partition is unreadable, and the next edit is refused.
  checks: [
    { params: { data: 2, words: 0, edits: 50 }, mode: 'edits', metric: 122, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { data: 2, words: 0, edits: 122 }, mode: 'edits', metric: 122, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { data: 2, words: 1024, edits: 122 }, mode: 'edits', metric: 485, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { data: 2, words: 1024, edits: 122 }, mode: 'research', metric: 122, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { data: 64, words: 0, edits: 3 }, mode: 'edits', metric: 4, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { data: 2, words: 0, edits: 50 }, mode: 'changed', metric: 122, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { data: 2, words: 0, edits: 1 }, mode: 'changed', metric: 122, states: ['ok', 'ok', 'warn', 'bad', 'bad'] },
  ],
};
