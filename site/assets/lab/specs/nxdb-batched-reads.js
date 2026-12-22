/**
 * File: site/assets/lab/specs/nxdb-batched-reads.js
 * Purpose: Visual Lab spec for batched reads. It follows `read_batch` in crates/nxdb/src/storage.rs: a batch
 *          of byte-range reads is run with one thread per read, a batch with too many reads is refused as a
 *          whole, and a single read that asks for too many bytes is refused by itself. The lab shows how
 *          many bytes a batch returns under those two caps.
 * Inputs:  slider values (reads in the batch, size of each read) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports. The lab
 *          shows no speed: nothing here is a measurement.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `MAX_BATCH_ITEMS` (4096 reads in one batch), `MAX_BATCH_ITEM_BYTES` (16 << 20 =
 *          16,777,216 bytes = 16 MiB for one read), and `read_batch` (more reads than the cap gives "batch too
 *          large" for every read; a read over the byte cap gives "read length exceeds 16 MiB cap" for that
 *          read only). The start values of the sliders are examples: 4 reads is the batch size of the unit
 *          test `batched_reads_match_exact_offsets_and_enforce_caps`, which also has one read of 16 MiB plus
 *          one byte. The code has no default batch size or read size.
 */

const MIB = 1024 * 1024;
/** `MAX_BATCH_ITEMS` in storage.rs. */
const MAX_ITEMS = 4096;
/** `MAX_BATCH_ITEM_BYTES` in storage.rs: 16 << 20 bytes. */
const MAX_ITEM_BYTES = 16 * MIB;

export default {
  id: 'nxdb-batched-reads',
  title: 'Reading many file ranges in one batch, with caps',
  summary: 'NXDB has a function that reads many byte ranges from its files in one batch. Each read runs on its own thread, so reads on different files or drives can overlap in time. Two caps bound a batch: at most 4,096 reads, and at most 16 MiB for one read. A read over its cap is refused, not cut short.',
  status: 'experimental',
  statusNote: 'A library function, storage::read_batch. So far only its unit test calls it, so no nxdb command reaches it. It uses one thread per read, not the system interfaces io_uring or IoRing, which the plan lists as speculative until measured.',
  sources: [
    { path: 'crates/nxdb/src/storage.rs', symbols: ['read_batch', 'BatchReadReq', 'MAX_BATCH_ITEMS', 'MAX_BATCH_ITEM_BYTES', 'batched_reads_match_exact_offsets_and_enforce_caps'] },
    { path: 'docs/roadmap/NXDB-ARCHITECTURE-PLAN.md', symbols: ['read_batch'] },
  ],
  formula: 'whole batch refused if reads > 4,096;  one read refused if its length > 16 MiB (16,777,216 bytes);  bytes returned = sum of the lengths of the reads that were not refused',
  archetype: 'pipeline',
  nodes: ['Batch of reads', 'One thread per read', 'Size check and read', 'Results in order'],
  controls: [
    { id: 'items', label: 'Reads in the batch', min: 4, max: 4100, step: 4, value: 4 },
    { id: 'sizeMb', label: 'Size of each read', min: 1, max: 20, step: 1, value: 1, unit: 'MiB' },
  ],
  modes: [
    { id: 'same', label: 'All reads the same size' },
    { id: 'one-over', label: 'One read over the cap' },
  ],

  /**
   * @param {{items:number, sizeMb:number}} p Clean slider values.
   * @param {string} mode 'same', or 'one-over' where one read of the batch asks for 16 MiB plus one byte.
   */
  model(p, mode) {
    // read_batch: reqs.len() > MAX_BATCH_ITEMS gives an error for every read and starts no thread.
    const batchRefused = p.items > MAX_ITEMS;
    const oneOver = mode === 'one-over';
    // read_batch: each thread first tests (req.len as u64) > MAX_BATCH_ITEM_BYTES. Exactly 16 MiB passes.
    const sizeOk = p.sizeMb * MIB <= MAX_ITEM_BYTES;
    const regular = oneOver ? p.items - 1 : p.items;
    let accepted = 0;
    if (!batchRefused && sizeOk) accepted = regular;
    const refusedReads = p.items - accepted;
    const bytes = accepted * p.sizeMb * MIB;
    const threads = batchRefused ? 0 : p.items;
    // Step colours: bad = nothing comes back; warn = some reads refused, the rest returned; ok = all returned.
    const sizeState = accepted === 0 ? 'bad' : (refusedReads > 0 ? 'warn' : 'ok');
    const batchState = batchRefused ? 'bad' : 'ok';

    let sizeText = 'Every read asks for no more than 16 MiB, so every thread opens its file, moves to the offset asked and reads exactly the length asked. A read that runs past the end of its file fails by itself.';
    if (batchRefused) sizeText = 'No thread was started, so no size is checked and no file is opened.';
    else if (!sizeOk) sizeText = 'Every read asks for more than 16 MiB. Each thread refuses its own read before it opens the file. Nothing is read and nothing is cut short.';
    else if (oneOver) sizeText = 'One read asks for 16 MiB plus one byte. Its thread refuses it before it opens the file. The other threads open their files, move to the offset asked and read exactly the length asked.';

    let endText = 'The caller gets one result per read, in the order the reads were given. Here every result holds exactly the bytes asked for.';
    if (batchRefused) endText = 'The caller gets one error per read, each saying "batch too large". No file was opened and no bytes come back.';
    else if (accepted === 0) endText = 'The caller gets one error per read, in the order the reads were given. No bytes come back.';
    else if (refusedReads > 0) endText = 'The caller gets one result per read, in the order the reads were given. The refused read is an error at its own place in the list. It does not spoil the other results.';

    return {
      metric: { label: 'Bytes the batch returns', value: bytes / MIB, unit: 'MiB', limit: (MAX_ITEMS * MAX_ITEM_BYTES) / MIB },
      steps: [
        {
          title: 'Count the reads in the batch',
          text: batchRefused
            ? `The batch holds ${p.items} reads. That is more than 4,096, so the whole batch is refused before anything starts.`
            : `The batch holds ${p.items} reads. That is within the cap of 4,096, so the batch goes ahead. Each read names a file, an offset (where to start) and a length.`,
          node: 0,
          state: batchState,
          kv: [['Reads in the batch', String(p.items)], ['Most reads in a batch', '4,096'], ['Batch', batchRefused ? 'refused' : 'accepted', batchRefused ? 'bad' : 'good']],
          meter: {
            title: 'Reads against the batch cap',
            total: Math.max(MAX_ITEMS, p.items),
            parts: [{ value: p.items, cls: batchRefused ? 'over' : 'ok' }],
            marks: [{ value: MAX_ITEMS }],
            left: `Asked ${p.items}`,
            right: 'Cap 4,096',
          },
        },
        {
          title: 'Start one thread for each read',
          text: batchRefused
            ? 'No thread is started for a refused batch.'
            : `One thread, a separate worker inside the program, is started for each of the ${p.items} reads. So reads on different files or drives can run at the same time. The function waits for all of them before it returns.`,
          node: 1,
          state: batchState,
          kv: [['Threads started', String(threads)]],
        },
        {
          title: 'Each thread checks its own read size, then reads',
          text: sizeText,
          node: 2,
          state: sizeState,
          kv: [['Size of each read', `${p.sizeMb} MiB`], ['Most bytes for one read', '16 MiB'], ['Reads that pass', String(accepted)], ['Reads refused', String(refusedReads), refusedReads > 0 ? 'bad' : 'good']],
        },
        {
          title: 'Hand back one result per read, in order',
          text: endText,
          node: 3,
          state: sizeState,
          kv: [['Results with bytes', String(accepted)], ['Results that are errors', String(refusedReads)], ['Bytes returned', `${accepted * p.sizeMb} MiB`], ['Most the caps allow', '65,536 MiB']],
          meter: {
            title: 'Results of the batch',
            total: p.items,
            parts: [{ value: accepted, cls: 'ok' }, { value: refusedReads, cls: 'over' }],
            left: `Returned ${accepted}`,
            right: `Refused ${refusedReads}`,
          },
        },
      ],
    };
  },

  // Worked by hand from read_batch. Caps: 4,096 reads in a batch, 16 MiB (16,777,216 bytes) for one read.
  // 1. 4 reads of 1 MiB: 4 is within 4,096 and 1 MiB is within 16 MiB, so all 4 return: 4 * 1 = 4 MiB.
  // 2. 4 reads, one of them 16 MiB plus one byte (the unit test's shape): that one is refused alone, the
  //    other 3 return 1 MiB each: 3 MiB. Some reads refused, so the last two steps are warnings.
  // 3. 4,096 reads of 16 MiB: both caps are met exactly (the tests are "greater than"): 4,096 * 16 = 65,536 MiB.
  // 4. 4,100 reads: more than 4,096, so the whole batch is refused: 0 MiB.
  // 5. 4 reads of 17 MiB: each is over 16 MiB, so each is refused: 0 MiB, but the batch itself was accepted.
  checks: [
    { params: { items: 4, sizeMb: 1 }, mode: 'same', metric: 4, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { items: 4, sizeMb: 1 }, mode: 'one-over', metric: 3, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { items: 4096, sizeMb: 16 }, mode: 'same', metric: 65536, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { items: 4100, sizeMb: 1 }, mode: 'same', metric: 0, states: ['bad', 'bad', 'bad', 'bad'] },
    { params: { items: 4, sizeMb: 17 }, mode: 'same', metric: 0, states: ['ok', 'ok', 'bad', 'bad'] },
  ],
};
