/**
 * File: site/assets/lab/specs/nxdb-serve-snapshot.js
 * Purpose: Visual Lab spec for sharing a store as a read-only snapshot. It follows `fetch_file` in
 *          crates/nxdb/src/snapshot.rs (a file is asked for in byte ranges of at most `MAX_RANGE`, checked as a
 *          whole and only then kept), `open_remote` and `pull` (one question fetches the partitions it needs, a
 *          full copy fetches all), `HttpSource::request` (a busy server is asked again after a wait), and the request
 *          limit of the server in crates/nxdb/src/snapshot_server.rs.
 * Inputs:  slider values (size of a partition, partitions a question needs, partitions in the snapshot) cleaned
 *          by ../studio-model.js, and the case (a question, a question with one changed byte, a full copy).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `MAX_RANGE` (8 << 20 bytes = 8 MiB) in snapshot.rs; `per_ip_per_min` (1,200) in
 *          `ServeCfg::default` and `WINDOW` (60 seconds) in snapshot_server.rs; `BUSY_WAIT` (75 seconds) in snapshot.rs.
 *          The second slider stops at 64
 *          because `snapshot query` in bin/nxdb.rs lets the word-pair sketch pick at most 64 partitions
 *          (`st.query(q, 64, 20, 10, false)`). When none of those holds the words, the store may read up to 32 more
 *          (`DEFAULT_SPAN_READS` in compose.rs); the lab leaves that second try out.
 *          The 20 MiB partition, 3 needed and 200 in total are examples. All partitions have the same size and
 *          none is in the reader's cache yet. Only partition requests are counted: the file list, the router (the
 *          index that picks partitions) and the sketch file need requests of their own. The sketch file is asked for
 *          in the same 8 MiB ranges, so a large one can take many. It is fetched once and then kept in the cache.
 */

/** `MAX_RANGE` in snapshot.rs: 8 << 20 bytes, here in MiB. */
const MAX_RANGE_MIB = 8;
/** `per_ip_per_min` in `ServeCfg::default` (snapshot_server.rs). */
const PER_ADDRESS_PER_MINUTE = 1200;
/** `BUSY_WAIT` in snapshot.rs: how long one request may wait in total for a busy server, in seconds. */
const BUSY_WAIT_S = 75;

/** Writes a whole number with thousands separators, the same on every machine. */
const num = (v) => v.toLocaleString('en-US');
/** Writes a count with its word, in the singular for exactly one. */
const count = (n, word) => `${num(n)} ${word}${n === 1 ? '' : 's'}`;

export default {
  id: 'nxdb-serve-snapshot',
  title: 'Reading a shared store piece by piece, with checks',
  summary: 'A store can be shared as a snapshot: a frozen, read-only copy with a list of its files and their hashes (fingerprints). A reader fetches only the partitions (files of documents) its question needs, in pieces of at most 8 MiB. A file is kept only when it matches the list.',
  status: 'opt-in',
  statusNote: 'Separate commands: nxdb snapshot create makes the copy, nxdb snapshot serve offers it on this machine only (127.0.0.1), nxdb snapshot query or pull reads it. --per-ip-per-min N changes the request limit.',
  sources: [
    { path: 'crates/nxdb/src/snapshot.rs', symbols: ['MAX_RANGE', 'BUSY_WAIT', 'fetch_file', 'fetch_trusted', 'open_remote', 'pull', 'Mirror', 'Trust'] },
    { path: 'crates/nxdb/src/snapshot_server.rs', symbols: ['per_ip_per_min', 'WINDOW', 'serve_range', 'Limiter', 'ServeCfg'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['snapshot_cli'] },
  ],
  formula: 'files = partitions the question needs, or all for a full copy;  range requests = files × ceil(partition size ÷ 8 MiB);  the server refuses request number 1,201 from one address inside one minute, and the reader waits for the next minute',
  archetype: 'tiers',
  nodes: ['File list', 'Files to fetch', 'Byte ranges', 'Check, then keep'],
  controls: [
    { id: 'size', label: 'Size of one partition', min: 1, max: 256, step: 1, value: 20, unit: 'MiB' },
    { id: 'need', label: 'Partitions a question needs', min: 1, max: 64, step: 1, value: 3, unit: 'partitions' },
    { id: 'all', label: 'Partitions in the snapshot', min: 1, max: 2000, step: 1, value: 200, unit: 'partitions' },
  ],
  modes: [
    { id: 'query', label: 'Ask one question' },
    { id: 'changed', label: 'Question, one byte changed' },
    { id: 'pull', label: 'Copy the whole snapshot' },
  ],

  /**
   * @param {{size:number, need:number, all:number}} p Clean slider values.
   * @param {string} mode 'query', 'changed' or 'pull'.
   */
  model(p, mode) {
    const pull = mode === 'pull';
    const files = pull ? p.all : Math.min(p.need, p.all);
    // fetch_file: `len = (bytes - off).min(MAX_RANGE)` until the whole file is read.
    const perFile = Math.ceil(p.size / MAX_RANGE_MIB);
    const last = p.size - (perFile - 1) * MAX_RANGE_MIB;
    const ranges = files * perFile;
    const data = files * p.size;
    // Limiter::take: request number 1,201 of one address inside one window of 60 seconds is refused, with the seconds
    // until the window ends (Retry-After). HttpSource::request waits that long and asks again, so no file is lost.
    const over = ranges > PER_ADDRESS_PER_MINUTE;
    const changed = mode === 'changed';
    // The changed file is read to its end, fails its check and is thrown away. The others are kept.
    const kept = changed ? files - 1 : files;

    const limitState = over ? 'warn' : 'ok';
    const checkState = changed ? 'bad' : 'ok';

    let limitText;
    if (over) limitText = `The server takes ${num(PER_ADDRESS_PER_MINUTE)} requests a minute from one address. If these ${num(ranges)} come faster, it answers with code 429, and the reader waits and asks again. It gives up when one request would wait more than ${BUSY_WAIT_S} seconds in all.${pull ? ' Then the copy leaves nothing behind.' : ''}`;
    else limitText = `The server takes ${num(PER_ADDRESS_PER_MINUTE)} requests a minute from one address. These ${num(ranges)} alone stay within that. Before them, the file list, the router and the sketch file are asked for, and those requests count too.`;

    let checkText;
    if (changed) checkText = `One byte of one file was changed on the way. Its hash no longer matches the list, so the file is deleted and the partition is reported as unreadable. ${files === 1 ? 'No partition is left to answer from.' : `The other ${num(kept)} can still answer.`}`;
    else if (pull) checkText = 'The hash of every file is compared with the list. The new folder appears only when all files have passed, so half a copy never looks like a snapshot. The copy can be served on to others.';
    else checkText = 'The hash of the whole file, and the partition\'s own root hash, are compared with the list. Only a file that matches gets its final name in the cache folder. The next question does not fetch it again.';

    return {
      metric: { label: 'Requests for partitions', value: ranges, unit: 'requests', limit: PER_ADDRESS_PER_MINUTE },
      steps: [
        {
          title: 'Check the file list first',
          text: 'The reader needs a reason to trust the list: a signature by a key you named with --trust, or the list\'s own hash given with --pin-root. Without one of them nothing is fetched.',
          node: 0,
          state: 'ok',
          kv: [['Partitions listed', num(p.all)], ['Trusted by', 'signature or pinned hash', 'good']],
        },
        {
          title: 'Pick the files to fetch',
          text: pull
            ? 'A full copy fetches every listed file, whatever will be asked later.'
            : 'The router and the sketch file are fetched when the snapshot is opened. They say which partitions can hold the answer. Only those are fetched.',
          node: 1,
          state: 'ok',
          kv: [['Partitions to fetch', `${num(files)} of ${num(p.all)}`], ['Partition data to fetch', `${num(data)} MiB`], ['All partitions together', `${num(p.all * p.size)} MiB`]],
          meter: {
            title: 'Fetched and left alone',
            total: p.all * p.size,
            parts: [{ value: data, cls: 'used' }],
            left: `Fetched ${num(data)} MiB`,
            right: `All ${num(p.all * p.size)} MiB`,
          },
        },
        {
          title: 'Ask for byte ranges',
          text: `One request may ask for at most ${MAX_RANGE_MIB} MiB. A file of ${num(p.size)} MiB takes ${count(perFile, 'request')}${perFile > 1 ? `, the last one for ${num(last)} MiB` : ''}. The server answers only for files on the list.`,
          node: 2,
          state: 'ok',
          kv: [['Requests per partition', perFile], ['Partitions', num(files)], ['Requests', num(ranges)]],
        },
        {
          title: 'Stay under the request limit',
          text: limitText,
          node: 2,
          state: limitState,
          kv: [['Requests', num(ranges)], ['Limit per minute', num(PER_ADDRESS_PER_MINUTE)], ['Within the limit', over ? 'no, so it takes more than a minute' : 'yes', over ? 'warn' : 'good']],
          meter: {
            title: 'Requests and the limit',
            total: Math.max(ranges, PER_ADDRESS_PER_MINUTE),
            parts: [{ value: ranges, cls: over ? 'over' : 'ok' }],
            marks: [{ value: PER_ADDRESS_PER_MINUTE }],
            left: count(ranges, 'request'),
            right: `Limit ${num(PER_ADDRESS_PER_MINUTE)}`,
          },
        },
        {
          title: 'Check each file, then keep it',
          text: checkText,
          node: 3,
          state: checkState,
          kv: [['Files that match', num(kept), checkState === 'ok' ? 'good' : 'warn'], ['Refused and deleted', changed ? 1 : 0, changed ? 'bad' : 'good']],
        },
      ],
    };
  },

  // Worked by hand from fetch_file, open_remote, pull, HttpSource::request and ServeCfg::default.
  // 20 MiB in ranges of 8 MiB: 8 + 8 + 4 = 3 requests. A question that needs 3 partitions: 3 x 3 = 9.
  //   With one changed byte the same 9 requests are made, then 1 file is refused.
  // Full copy of 200: 200 x 3 = 600, under 1,200. With 64 MiB: 64 / 8 = 8 requests each, 200 x 8 = 1,600, over
  //   1,200: the reader has to wait (warn), but every file arrives and matches (ok). With 48 MiB: 6 each,
  //   200 x 6 = 1,200, exactly at the limit, which is still allowed.
  // 8 MiB fits one request; a question that needs 5 of only 2 partitions gets 2: 2 x 1 = 2.
  checks: [
    { params: { size: 20, need: 3, all: 200 }, mode: 'query', metric: 9, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 20, need: 3, all: 200 }, mode: 'changed', metric: 9, states: ['ok', 'ok', 'ok', 'ok', 'bad'] },
    { params: { size: 20, need: 3, all: 200 }, mode: 'pull', metric: 600, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 64, need: 3, all: 200 }, mode: 'pull', metric: 1600, states: ['ok', 'ok', 'ok', 'warn', 'ok'] },
    { params: { size: 48, need: 3, all: 200 }, mode: 'pull', metric: 1200, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 8, need: 5, all: 2 }, mode: 'query', metric: 2, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
