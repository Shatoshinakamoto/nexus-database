/**
 * File: site/assets/lab/specs/nxdb-memory-layers.js
 * Purpose: Visual Lab spec for a key-and-value table on disk, meant for models that look facts up instead of
 *          keeping them in their weights. It follows `ColdNvmeEngramStore` in
 *          crates/nxdb/src/engram_nvme_table.rs: every record starts on its own 4,096-byte page, a sorted index
 *          follows the records, a file over 512 MiB is refused, and one lookup searches the index and reads one
 *          record. For a key that is not there it reads the two records beside the place where the key would be.
 * Inputs:  slider values (bytes in a record, number of records) cleaned by ../studio-model.js, and the case (key in
 *          the table, key not in the table, record changed on disk).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `PAGE_ALIGN_BYTES` (4096), `INDEX_ENTRY_BYTES` (56 = key 8 + place 8 + length 8 +
 *          SHA-256 32), `MAX_FILE_BYTES` (512 << 20 = 512 MiB), `MAX_RECORDS` (1,000,000), the layout loop in
 *          `save_to_path` (one page for the header, `len.max(1)` rounded up to a page for each record), the 72
 *          header bytes read in `read_and_verify_header` and the binary search in `lookup_on_disk`.
 *          `lookup_on_disk` answers "not found" only after the record below and the record above the place matched
 *          their hashes (`checked_record`). At the start or the end of the table there is only one of them.
 *          The search needs at most floor(log2(records)) + 1 looks, the usual bound for this kind of search. Record
 *          sizes and counts are examples: the code fixes none. All records in this lab have the same size.
 *          The roadmap row for memory layers names another type, `MemoryLookupPartition` in tiers.rs. That one
 *          keeps its rows in memory only and has no size rule. This lab follows the key-and-value file on disk
 *          that has a command. A third path, `Lookup` in lookup.rs, reads rows by number from the tables of an
 *          imported model (`rows.nxdbp`). It is another file format and is not part of this lab.
 */

const MIB = 1024 * 1024;
/** engram_nvme_table.rs `PAGE_ALIGN_BYTES`. */
const PAGE = 4096;
/** engram_nvme_table.rs `INDEX_ENTRY_BYTES`: key 8 + offset 8 + length 8 + SHA-256 32. */
const INDEX_ENTRY = 56;
/** engram_nvme_table.rs `MAX_FILE_BYTES`: 512 << 20. */
const MAX_FILE = 512 * MIB;
/** engram_nvme_table.rs `read_and_verify_header`: 40 bytes of fields + 32 bytes of hash. */
const HEAD_READ = 72;

/** engram_nvme_table.rs `align_up`: the next multiple of 4096. */
const alignUp = (x) => Math.ceil(x / PAGE) * PAGE;
const num = (v) => v.toLocaleString('en-US');
/** Bytes as MiB with two decimals. */
const mib = (b) => `${num(Math.round((b / MIB) * 100) / 100)} MiB`;

export default {
  id: 'nxdb-memory-layers',
  title: 'A key-and-value table on disk for looked-up model memory',
  summary: 'Some model designs look facts up in a table instead of keeping them all in the model. NXDB can keep such a table in one file. Every record starts on its own 4,096-byte page, and a sorted index lets a lookup read one record without loading the file. Each record is checked with a SHA-256 hash.',
  status: 'opt-in',
  statusNote: 'A separate command: nxdb engram put, nxdb engram get and nxdb engram inspect, each with a table file. No model in this repository reads such a file yet.',
  sources: [
    { path: 'crates/nxdb/src/engram_nvme_table.rs', symbols: ['ColdNvmeEngramStore', 'PAGE_ALIGN_BYTES', 'INDEX_ENTRY_BYTES', 'MAX_FILE_BYTES', 'save_to_path', 'read_and_verify_header', 'lookup_on_disk', 'checked_record'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['cmd_engram'] },
  ],
  formula: 'pages per record = record bytes ÷ 4,096, rounded up;  file = 4,096 × (1 + records × pages) + 56 × records, rounded up to 4,096;  refused over 512 MiB',
  archetype: 'tiers',
  nodes: ['Whole pages', 'Sorted index', 'Table file', 'One lookup'],
  controls: [
    { id: 'bytes', label: 'Bytes in each record', min: 64, max: 16384, step: 64, value: 1024, unit: 'bytes' },
    { id: 'records', label: 'Records in the table', min: 1000, max: 200000, step: 1000, value: 10000, unit: 'records' },
  ],
  modes: [
    { id: 'found', label: 'Key is in the table' },
    { id: 'missing', label: 'Key is not in the table' },
    { id: 'damaged', label: 'Record changed on disk' },
  ],

  /**
   * @param {{bytes:number, records:number}} p Clean slider values.
   * @param {string} mode 'found', 'missing' or 'damaged'.
   */
  model(p, mode) {
    // save_to_path: cursor = align_up(cursor + len.max(1)).
    const perRecord = alignUp(Math.max(p.bytes, 1));
    const pages = perRecord / PAGE;
    // Page 0 is the header, then the records, then the index.
    const indexAt = PAGE + p.records * perRecord;
    const indexBytes = p.records * INDEX_ENTRY;
    const file = alignUp(indexAt + indexBytes);
    // save_to_path: refused when total_bytes > MAX_FILE_BYTES, before anything is written.
    const saved = file <= MAX_FILE;
    const payload = p.records * p.bytes;
    const padding = p.records * (perRecord - p.bytes);

    // lookup_on_disk: a half-open binary search needs at most floor(log2(n)) + 1 looks.
    let looks = 0;
    for (let n = p.records; n > 0; n = Math.floor(n / 2)) looks += 1;
    const searchBytes = looks * INDEX_ENTRY;
    // One record when the key is there. Else the last one below the place and the first one above it: at most two.
    const recordsRead = mode === 'missing' ? 2 : 1;
    const read = saved ? HEAD_READ + searchBytes + recordsRead * p.bytes : 0;
    let endState = 'ok';
    if (!saved || mode === 'damaged') endState = 'bad';
    else if (mode === 'missing') endState = 'warn';

    const pagesWord = `${pages} page${pages === 1 ? '' : 's'}`;
    let recordText = 'The record is read and hashed together with its key. The hash matches the one in the index, so the record is handed over.';
    let recordWord = 'Record returned';
    if (!saved) { recordText = 'There is no table to read, because the file was refused.'; recordWord = 'No table'; }
    else if (mode === 'missing') { recordText = 'No index entry has this key. A damaged index could hide it, so the records on both sides of its place are read and checked, too. Both match their hashes. The answer is "not found". It is not an error.'; recordWord = 'Not found'; }
    else if (mode === 'damaged') { recordText = 'A byte of the record changed on disk. Its hash no longer matches the one in the index, so the lookup ends with an error and hands over nothing.'; recordWord = 'Refused, wrong hash'; }

    return {
      metric: { label: 'Table file size', value: file / MIB, unit: 'MiB', limit: MAX_FILE / MIB },
      steps: [
        {
          title: 'Give every record whole pages',
          text: `A page here is 4,096 bytes. Each record starts on a new page, so it can be read on its own. A record of ${num(p.bytes)} bytes takes ${pagesWord}. ${perRecord > p.bytes ? 'The rest of the last page stays empty.' : 'No space is left empty.'}`,
          node: 0,
          state: 'ok',
          kv: [['Record', `${num(p.bytes)} bytes`], ['Pages per record', String(pages)], ['Empty space per record', `${num(perRecord - p.bytes)} bytes`]],
        },
        {
          title: 'Add the sorted index',
          text: 'After the records comes an index, sorted by key. Each entry has 56 bytes: the key (a whole number), where the record is, how long it is and its hash. The first page of the file is a header with its own hash.',
          node: 1,
          state: 'ok',
          kv: [['Records', num(p.records)], ['Index', `${num(indexBytes)} bytes`], ['Header', '4,096 bytes']],
        },
        {
          title: 'Check the file against the cap',
          text: saved
            ? 'A table file may have up to 512 MiB. This one fits. Adding a record with nxdb engram put writes the whole file again under a temporary name and then swaps it in.'
            : 'A table file may have up to 512 MiB. This one would be larger, so it is refused before anything is written. An older table file stays as it was.',
          node: 2,
          state: saved ? 'ok' : 'bad',
          kv: [['Records', mib(payload)], ['Empty space', mib(padding)], ['Index', mib(indexBytes)], ['Result', saved ? 'Fits, file written' : 'Refused', saved ? 'good' : 'bad']],
          meter: {
            title: 'File against the cap',
            total: Math.max(file, MAX_FILE),
            parts: [{ value: payload, cls: 'ok' }, { value: padding, cls: 'dim' }, { value: file - payload - padding, cls: 'accent' }],
            marks: [{ value: MAX_FILE }],
            left: `File ${mib(file)}`,
            right: 'Cap 512 MiB',
          },
        },
        {
          title: 'Search the index for the key',
          text: saved
            ? `The lookup looks at the middle entry, then at the middle of the half that is left, and so on. For ${num(p.records)} records it takes at most ${looks} looks. The rest of the index is not read.`
            : 'There is no table to search, because the file was refused.',
          node: 3,
          state: saved ? 'ok' : 'bad',
          kv: saved
            ? [['Looks, at most', String(looks)], ['Index bytes read, at most', num(searchBytes)]]
            : [['Looks', 'none']],
        },
        {
          title: mode === 'missing' ? 'Check the two records beside the place' : 'Read one record and check it',
          text: recordText,
          node: 3,
          state: endState,
          kv: [['Bytes read, at most', num(read)], ['Result', recordWord, endState === 'ok' ? 'good' : endState]],
        },
      ],
    };
  },

  // Worked by hand from save_to_path and lookup_on_disk.
  // 1. 10,000 records of 1,024 bytes: 1 page each. 4,096 x 10,001 = 40,964,096. Index 560,000. Together 41,524,096,
  //    rounded up to 10,138 pages = 41,525,248 bytes = 39.6016 MiB. Fits.
  // 2. 10,000 records of 4,160 bytes: 2 pages each. 4,096 x 20,001 = 81,924,096 + 560,000 = 82,484,096, rounded up
  //    to 20,138 pages = 82,485,248 bytes = 78.6641 MiB. Fits. The key is not there: "not found". 10,000 records
  //    take at most 14 looks, so at most 72 + 14 x 56 + 2 x 4,160 = 9,176 bytes are read.
  // 3. 130,000 records of 64 bytes: 4,096 x 130,001 = 532,484,096 + 7,280,000 = 539,764,096, rounded up to 131,779
  //    pages = 539,766,784 bytes = 514.7617 MiB. Over 512 MiB (536,870,912 bytes): refused.
  // 4. 129,000 records of 64 bytes: 4,096 x 129,001 = 528,388,096 + 7,224,000 = 535,612,096, rounded up to 130,765
  //    pages = 535,613,440 bytes = 510.8008 MiB. Fits, but the record was changed on disk: refused at the lookup.
  checks: [
    { params: { bytes: 1024, records: 10000 }, mode: 'found', metric: 39.6016, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { bytes: 4160, records: 10000 }, mode: 'missing', metric: 78.6641, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
    { params: { bytes: 64, records: 130000 }, mode: 'found', metric: 514.7617, states: ['ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { bytes: 64, records: 129000 }, mode: 'damaged', metric: 510.8008, states: ['ok', 'ok', 'ok', 'ok', 'bad'] },
  ],
};
