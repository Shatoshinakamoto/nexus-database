/**
 * File: site/assets/lab/specs/nxdb-teach-forget.js
 * Purpose: Visual Lab spec for adding one text to a store (teach) and taking it out again (forget). It follows
 *          `teach_many`, `forget` and `set_part` in crates/nxdb/src/store_edit.rs: the text goes to the topic's
 *          smallest partition file under 64 KiB, that file is written again whole, and after a forget the file
 *          can be back at exactly the bytes it had before.
 * Inputs:  slider values (other text in the partition, size of the text) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant (all in store_edit.rs): `MAX_TEXT_BYTES` (64 * 1024), `MAX_APPEND_BYTES` (64 * 1024;
 *          `teach_many` keeps partitions with bytes < MAX_APPEND_BYTES and takes the smallest). A stored line is
 *          {"id":107,"text":"..."} plus a line end: 6 + 3 + 9 + 2 + 1 = 21 bytes around the text for a three
 *          digit id. 107 is the id in the unit test `teach_then_forget_is_exact_and_survives_reopen`.
 * What "back to the start" means: `set_part` drops the edit entry of a partition whose root is its base root
 *          again. A partition that the teach created has no base root, so its entry and its empty file stay.
 * Assumptions of this lab: plain text without quotes or other characters that JSON writes longer, no source
 *          label, a partition that had no edits before, no archive copies (`text_may_remain_in` is empty). The older
 *          text of the third case was in the store when it was built or last compacted. The slider defaults are
 *          examples, not code defaults.
 * Words after a forget: they are in the journal records of the teach and the forget. A fold adds the two up to
 *          zero and drops them, `compact` removes the files. The words of a text that was there when the store was
 *          built are also in router.nxdbp until `compact` (file header of store_edit.rs).
 * What the main number counts: the texts (`docs/jsonl`) of each partition file written. The file's own index and
 *          sketch, the edit log line and the journal record come on top and are not counted.
 */

const KIB = 1024;
/** `MAX_TEXT_BYTES`: the longest text one teach takes. */
const MAX_TEXT = 64 * KIB;
/** `MAX_APPEND_BYTES`: a partition at or above this size gets no more texts. */
const MAX_APPEND = 64 * KIB;
/** Bytes of the stored line around the text, for a three digit id (see the header). */
const LINE_EXTRA = 21;

export default {
  id: 'nxdb-teach-forget',
  title: 'Add one text to a store, and take it out exactly',
  summary: 'Teach adds one text to a topic. Forget removes one text by its id. Both write the partition (one file of texts) again as a new file, then swap it in. Word counts are whole numbers, so a teach followed by a forget brings the partition and the topic counts back to exactly what they were.',
  status: 'opt-in',
  statusNote: 'Runs only when you ask for it: nxdb store teach, nxdb store forget, or a model connected to nxdb mcp started with --allow-store-write. nxdb store compact, when you run it, folds the edits into the main files.',
  sources: [
    { path: 'crates/nxdb/src/store_edit.rs', symbols: ['teach_many', 'forget', 'set_part', 'MAX_TEXT_BYTES', 'MAX_APPEND_BYTES', 'log_append', 'publish_committed', 'LogEntry'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['store_build_query_cmd', 'store_admin_cmd'] },
    { path: 'crates/nxdb/src/mcp.rs', symbols: ['nxdb_teach', 'nxdb_forget'] },
  ],
  formula: 'refused when text > 64 KiB;  new file when the smallest partition >= 64 KiB;  line = text + 21 bytes;  teach writes other text + line (or the line alone in a new file);  forget writes the rest without that line',
  archetype: 'pipeline',
  nodes: ['Check the text', 'Pick a partition', 'Write and commit', 'Compare and clean up'],
  controls: [
    { id: 'other', label: 'Other text in the partition', min: 1, max: 128, step: 1, value: 20, unit: 'KiB' },
    { id: 'text', label: 'Size of the text', min: 1, max: 80, step: 1, value: 4, unit: 'KiB' },
  ],
  modes: [
    { id: 'teach', label: 'Teach one text' },
    { id: 'undo', label: 'Teach it, then forget it' },
    { id: 'old', label: 'Forget an older text' },
  ],

  /**
   * @param {{other:number, text:number}} p Clean slider values.
   * @param {string} mode 'teach', 'undo' or 'old'.
   */
  model(p, mode) {
    const textBytes = p.text * KIB;
    const other = p.other * KIB;
    // teach_many: "text must be 1 byte to 64 KiB". The same cap means that no larger text can be in the store.
    const fits = textBytes <= MAX_TEXT;
    const line = textBytes + LINE_EXTRA;
    const teaches = mode !== 'old';
    const forgets = mode !== 'teach';
    // teach_many: the smallest partition with bytes < MAX_APPEND_BYTES, else a new partition file.
    const created = teaches && other >= MAX_APPEND;
    const before = created ? 0 : other;
    // Each edit writes the partition's texts once, whole: the teach with the new line, the forget without it.
    const taughtFile = before + line;
    let written = 0;
    if (fits) written = (teaches ? taughtFile : 0) + (forgets ? before : 0);
    const after = forgets ? before : taughtFile;
    const kib = (b) => `${(b / KIB).toFixed(2)} KiB`;
    const bad = !fits;

    let pickText;
    if (bad) pickText = teaches ? 'The text was refused, so no partition is chosen.' : 'No such text can be in the store, so there is no partition to find.';
    else if (!teaches) pickText = `The id index names the partition that holds the text. Next to it there is ${p.other} KiB of other text.`;
    else if (created) pickText = `The topic's smallest partition holds ${p.other} KiB. Only partitions under 64 KiB get more text, so a new partition file is started.`;
    else pickText = `The topic's smallest partition holds ${p.other} KiB, which is under 64 KiB, so the text goes there. The size is checked before the text is added, so a partition can end up over 64 KiB.`;

    let compareText;
    if (bad) compareText = 'Nothing was written, so the store is as it was.';
    else if (mode === 'teach') compareText = 'The partition has a new Merkle root, one fingerprint over the whole file. It is written into the edits, so a file swapped by anything else is refused.';
    else if (mode === 'old') compareText = 'The partition now holds less than before, so it has a new Merkle root (one fingerprint over the whole file). It is written into the edits. The text\'s words have left the word counts.';
    else if (created) compareText = 'The word counts are back at the start. But the partition file is new, so there is no old state to return to. The empty file stays in the store.';
    else compareText = 'The partition has the same bytes and the same Merkle root (one fingerprint over the whole file) as before the teach. The word counts are back too. Its entry in the edits is dropped.';
    const compareState = bad ? 'bad' : (mode === 'undo' && created ? 'warn' : 'ok');

    let leftText;
    if (bad) leftText = 'Nothing is left behind.';
    else if (mode === 'old') leftText = 'The text has left the partition. Its words, without their order, stay in the main index (router.nxdbp) and the edits files until you run nxdb store compact. The edit log keeps the SHA-256 (a fingerprint) of the text for good, never the text.';
    else if (forgets) leftText = 'The text has left the partition. Its words, without their order, can stay in the edits files until you run nxdb store compact. The edit log keeps the SHA-256 (a fingerprint) of the text for good, never the text.';
    else leftText = 'The edit log gets one line: the time, the id, the topic and the SHA-256 (a fingerprint) of the text. It never holds the text. Each line also carries the hash of the line before it.';

    const meter = {
      title: 'Partition against 64 KiB',
      total: Math.max(MAX_APPEND, before + line),
      parts: [{ value: before, cls: 'used' }, { value: fits ? line : 0, cls: forgets ? 'warn' : 'ok' }],
      marks: [{ value: MAX_APPEND }],
      left: `Other ${kib(before)}, text ${fits ? kib(line) : 'refused'}`,
      right: 'Mark: 64 KiB',
    };

    return {
      metric: { label: 'Partition text written', value: written / KIB, unit: 'KiB' },
      steps: [
        {
          title: teaches ? 'Check the text' : 'Name the text to remove',
          text: teaches
            ? `One teach takes a text of 1 byte to 64 KiB. This one has ${p.text} KiB${fits ? '.' : ', so it is refused.'}`
            : `A forget needs the id of the text. The store takes texts up to 64 KiB${fits ? `. This one has ${p.text} KiB.` : `, so a text of ${p.text} KiB cannot be in it.`}`,
          node: 0,
          state: bad ? 'bad' : 'ok',
          kv: [['Text', `${p.text} KiB`, bad ? 'bad' : 'good'], ['Longest text', '64 KiB'], ['Line in the file', fits ? `${line.toLocaleString('en-US')} bytes` : 'none']],
        },
        {
          title: teaches ? 'Pick the partition' : 'Find its partition',
          text: pickText,
          node: 1,
          state: bad ? 'bad' : (created ? 'warn' : 'ok'),
          kv: [['Partition now', created ? 'new file, empty' : kib(other)], ['Limit to add text', 'under 64 KiB']],
          meter,
        },
        {
          title: 'Write the new file, then swap it in',
          text: bad
            ? 'Not reached.'
            : `The partition is written again as a second file. The edit is logged and saved to the drive. Only then does the new file replace the old one. ${mode === 'undo' ? 'This happens twice: for the teach and for the forget.' : 'After a crash in between, the next open finishes the swap.'} The numbers count the texts only.`,
          node: 2,
          state: bad ? 'bad' : 'ok',
          kv: [['Written by the teach', teaches && fits ? kib(taughtFile) : 'none'], ['Written by the forget', forgets && fits ? kib(before) : 'none'], ['Together', kib(written), 'hot']],
        },
        {
          title: 'Compare with the state before',
          text: compareText,
          node: 3,
          state: compareState,
          kv: [['Partition after', bad ? 'unchanged' : kib(after)], ['Same bytes as before', bad ? 'yes' : (mode === 'undo' && !created ? 'yes' : (created ? 'no earlier file' : 'no')), mode === 'undo' && !created ? 'good' : undefined]],
        },
        {
          title: 'What stays behind',
          text: leftText,
          node: 3,
          state: bad ? 'bad' : (forgets ? 'warn' : 'ok'),
          kv: [['Text in the partition', bad || forgets ? 'no' : 'yes'], ['Words in the edits files', bad ? 'no' : (forgets ? 'until store compact at the latest' : 'yes')], ['Lines in the edit log', bad ? 0 : (mode === 'undo' ? 2 : 1)]],
        },
      ],
    };
  },

  // Worked by hand from teach_many and forget. 1 KiB = 1,024 bytes; a 4 KiB text is a line of 4,096 + 21 = 4,117.
  // 1. Teach 4 KiB next to 20 KiB: 20,480 + 4,117 = 24,597 bytes written = 24.0205 KiB.
  // 2. The same, then forget: 24,597 + 20,480 = 45,077 bytes = 44.0205 KiB. Same bytes as before the teach.
  // 3. The smallest partition has 64 KiB: 64 is not under 64, so a new file gets the line: 4,117 bytes = 4.0205 KiB.
  // 4. The same, then forget: 4,117 + 0 = 4.0205 KiB, and an empty new file stays.
  // 5. A 65 KiB text is over 64 KiB: refused, 0.
  // 6. Forget an older 4 KiB text next to 20 KiB: the other 20 KiB are written again = 20 KiB.
  // 7. Teach exactly 64 KiB next to 63 KiB: 64,512 + 65,536 + 21 = 130,069 bytes = 127.0205 KiB.
  checks: [
    { params: { other: 20, text: 4 }, mode: 'teach', metric: 24.0205, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { other: 20, text: 4 }, mode: 'undo', metric: 44.0205, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
    { params: { other: 64, text: 4 }, mode: 'teach', metric: 4.0205, states: ['ok', 'warn', 'ok', 'ok', 'ok'] },
    { params: { other: 64, text: 4 }, mode: 'undo', metric: 4.0205, states: ['ok', 'warn', 'ok', 'warn', 'warn'] },
    { params: { other: 20, text: 65 }, mode: 'teach', metric: 0, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
    { params: { other: 20, text: 4 }, mode: 'old', metric: 20, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
    { params: { other: 63, text: 64 }, mode: 'teach', metric: 127.0205, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
