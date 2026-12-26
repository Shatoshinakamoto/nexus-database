/**
 * File: site/assets/lab/specs/nxdb-shared-lru-cache.js
 * Purpose: Visual Lab spec for the shared partition cache. It replays a small list of requests through the same
 *          steps as `PartCache::get_or_load` in crates/nxdb/src/cache.rs: count the use (`touch`), look in the
 *          cache, and once the cache is full load a partition only when it was asked for more often than the least
 *          recently used entry. The byte cap pushes out the least recently used entry when needed.
 * Inputs:  slider values (cache cap, parsed size of one partition, number of busy partitions) cleaned by
 *          ../studio-model.js, and the case (which requests are made).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79). The longest
 *          list of requests is 256, so one run is a short loop (CWE-400).
 * Source of every constant: `FREQ_MAX` (15), `aging_period` (10 uses per key of the store) and the "full" test
 *          `used + used / entries > cap` in cache.rs; `Store::set_cache_mb` in store.rs (0 = off, 1 MiB = 1 << 20
 *          bytes); `--cache-mb` in bin/nxdb.rs (0 by default, 0 to 1,048,576). `SNIPPET_CHARS` (200) in cache.rs:
 *          the characters of each text that are kept to show. `Store::reopen` (after another program's edit) starts
 *          with an empty cache. Neither changes which requests of the replay are served from memory.
 *          The lists of requests, the 4 MiB partition and the store of 1,000 partitions are examples made for this
 *          lab, not measurements. All partitions of the lab have the same size. The cap starts at 64 MiB here
 *          because the code's default of 0 (cache off) would show nothing.
 */

/** One MiB in bytes, as in `Store::set_cache_mb` (`<< 20`). */
const MIB = 1048576;
/** `FREQ_MAX` in cache.rs: a use count stops growing here. */
const FREQ_MAX = 15;
/** Partitions in the lab's store. It only sets when all use counts are halved. */
const STORE_PARTITIONS = 1000;
/** `aging_period` in cache.rs: 10 uses per key. 10,000 uses are never reached by the lab's 256 requests at most. */
const AGING_PERIOD = 10 * STORE_PARTITIONS;
/** Example request lists of this lab. */
const REPEAT_ROUNDS = 4;
const SCAN_LENGTH = 40;
const NEWCOMER_ASKS = 6;

/**
 * Builds the example requests of a case as a list of partition numbers.
 * @param {string} mode 'repeat', 'scan' or 'newcomer'.
 * @param {number} hot How many busy partitions there are.
 * @returns {number[]} Partition numbers in the order they are asked for.
 */
function requestList(mode, hot) {
  const out = [];
  const round = () => { for (let k = 0; k < hot; k++) out.push(k); };
  if (mode === 'repeat') {
    for (let r = 0; r < REPEAT_ROUNDS; r++) round();
  } else if (mode === 'scan') {
    round();
    round();
    for (let i = 0; i < SCAN_LENGTH; i++) out.push(hot + i);
    round();
  } else {
    round();
    round();
    for (let i = 0; i < NEWCOMER_ASKS; i++) out.push(hot);
  }
  return out;
}

/**
 * Replays the requests one after the other, as `PartCache::get_or_load` does for one thread.
 * @param {number[]} requests Partition numbers.
 * @param {number} cap Cache cap in bytes (0 = no cache at all).
 * @param {number} size Parsed size of every partition in bytes.
 * @returns {object} The counters of `CacheStats`, the entries left, and one line per request in `log`
 *          (`against` is the use count to beat, only set when the cache was full).
 */
function replay(requests, cap, size) {
  const s = { hits: 0, misses: 0, evictions: 0, tooLarge: 0, bypassed: 0, entries: 0, used: 0, log: [] };
  const freq = new Array(STORE_PARTITIONS).fill(0);
  // A Map keeps insertion order. Removing and adding a key again on a hit keeps the least recently used key first.
  const map = new Map();
  let usesSinceAging = 0;
  for (const key of requests) {
    if (cap === 0) { s.log.push({ how: 'no cache' }); continue; }
    // State::touch: count the use, stop at FREQ_MAX, halve all counts once per aging period.
    freq[key] = Math.min(FREQ_MAX, freq[key] + 1);
    usesSinceAging += 1;
    if (usesSinceAging >= AGING_PERIOD) {
      usesSinceAging = 0;
      for (let i = 0; i < freq.length; i++) freq[i] = Math.floor(freq[i] / 2);
    }
    const oldest = map.size ? map.keys().next().value : null;
    const line = { count: freq[key], against: null, how: '' };
    s.log.push(line);
    if (map.has(key)) {
      map.delete(key);
      map.set(key, size);
      s.hits += 1;
      line.how = 'from memory';
      continue;
    }
    // Admission: when one more average-sized entry would not fit, ties lose.
    if (map.size > 0 && s.used + Math.floor(s.used / map.size) > cap) {
      line.against = freq[oldest];
      if (freq[key] <= freq[oldest]) {
        s.bypassed += 1;
        line.how = 'turned away';
        continue;
      }
    }
    s.misses += 1;
    if (size > cap) {
      s.tooLarge += 1;
      line.how = 'used once';
      continue;
    }
    line.how = 'loaded and kept';
    map.set(key, size);
    s.used += size;
    while (s.used > cap) {
      const k = map.keys().next().value;
      s.used -= map.get(k);
      map.delete(k);
      s.evictions += 1;
    }
  }
  s.entries = map.size;
  return s;
}

/** Writes a size in MiB without a long tail of digits. */
const mib = (v) => `${Number(v.toFixed(2)).toLocaleString('en-US')} MiB`;
/** Writes a count with its word, in the singular for exactly one. */
const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

export default {
  id: 'nxdb-shared-lru-cache',
  title: 'Keeping busy partitions in memory under a size cap',
  summary: 'Agents that share a store often ask for the same partitions (files of documents). NXDB can keep partitions it already checked and read in memory, up to a size cap. Once the cap is reached, another one gets in only if it was asked for more often than the one it would push out.',
  status: 'opt-in',
  statusNote: 'Off by default (size 0). --cache-mb N switches it on, with N in MiB, for nxdb store query, store batch, store concurrency and nxdb mcp. The lab starts at 64 MiB because 0 would show nothing.',
  sources: [
    { path: 'crates/nxdb/src/cache.rs', symbols: ['PartCache', 'get_or_load', 'touch', 'FREQ_MAX', 'aging_period', 'SNIPPET_CHARS', 'snippet_of', 'CacheStats'] },
    { path: 'crates/nxdb/src/store.rs', symbols: ['set_cache_mb', 'cache_stats', 'refresh', 'reopen'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['cache_mb'] },
  ],
  formula: 'full = used + used ÷ entries > cap;  when full, keep a new partition only if its uses > uses of the least recently used one;  a partition over the cap is used once and not kept',
  archetype: 'tiers',
  nodes: ['Requests', 'Memory cache', 'Who gets in', 'Partition files'],
  controls: [
    { id: 'cap', label: 'Cache size cap', min: 0, max: 256, step: 4, value: 64, unit: 'MiB' },
    { id: 'size', label: 'Parsed size of a partition', min: 0.5, max: 16, step: 0.5, value: 4, unit: 'MiB' },
    { id: 'hot', label: 'Busy partitions', min: 1, max: 64, step: 1, value: 20, unit: 'partitions' },
  ],
  modes: [
    { id: 'repeat', label: 'Same ones, again and again' },
    { id: 'scan', label: 'A one-off scan in between' },
    { id: 'newcomer', label: 'One partition gets popular' },
  ],

  /**
   * @param {{cap:number, size:number, hot:number}} p Clean slider values.
   * @param {string} mode 'repeat', 'scan' or 'newcomer'.
   */
  model(p, mode) {
    const cap = p.cap * MIB;
    const size = p.size * MIB;
    const requests = requestList(mode, p.hot);
    const r = replay(requests, cap, size);
    const total = requests.length;
    const off = cap === 0;
    const tooBig = !off && size > cap;
    // Entries that fit: the "full" test above lets one more in while (entries + 1) x size <= cap.
    const fit = off ? 0 : Math.floor(cap / size);
    const fromFiles = total - r.hits;

    const fitState = off || tooBig ? 'bad' : (fit < p.hot ? 'warn' : 'ok');
    const gateState = off || tooBig ? 'bad' : (r.bypassed > 0 || r.evictions > 0 ? 'warn' : 'ok');
    const endState = r.hits === 0 ? 'bad' : (r.bypassed > 0 ? 'warn' : 'ok');

    const asked = {
      repeat: `${count(p.hot, 'busy partition')} asked for in turn, ${REPEAT_ROUNDS} times over.`,
      scan: `${count(p.hot, 'busy partition')} asked for twice. Then a scan asks for ${SCAN_LENGTH} others, once each. Then the busy ones again.`,
      newcomer: `${count(p.hot, 'busy partition')} asked for twice. Then one other partition is asked for ${NEWCOMER_ASKS} times in a row.`,
    }[mode];

    let gateText;
    if (off) gateText = 'The cache is off, so nothing is kept and there is nothing to decide.';
    else if (tooBig) gateText = 'One partition is larger than the whole cap. It is read and used for this request, but not kept.';
    else if (r.bypassed === 0 && r.evictions === 0) gateText = 'There was room for every partition that was asked for. None was turned away and none was pushed out.';
    else if (mode === 'newcomer') gateText = 'The cache is full. The new partition is turned away until its use count is higher than the count of the least recently used entry. Then it is loaded and that entry is pushed out.';
    else gateText = 'The cache is full. A partition that is not in it has to beat the use count of the least recently used entry. A tie is not enough, so it is turned away and pushes nothing out.';

    // The new partition's own requests, in the case where one partition gets popular.
    const table = mode === 'newcomer' && !off ? {
      title: 'The new partition',
      head: ['Request', 'Its uses', 'Uses to beat', 'What happens'],
      rows: r.log.slice(-NEWCOMER_ASKS).map((l, i) => ({
        cells: [String(i + 1), String(l.count), l.against === null ? 'none' : String(l.against), l.how],
        cls: l.how === 'turned away' || l.how === 'used once' ? 'warn' : 'good',
      })),
    } : null;

    return {
      metric: { label: 'Served from memory', value: r.hits, unit: 'requests' },
      steps: [
        {
          title: 'Take the requests',
          text: `${asked} With the cache on, each request adds 1 to that partition's use count, up to ${FREQ_MAX}.`,
          node: 0,
          state: 'ok',
          kv: [['Requests', total], ['Busy partitions', p.hot]],
        },
        {
          title: 'See how many partitions fit',
          text: off
            ? 'The cap is 0, so there is no cache. This is the default. Every request reads its partition from its file.'
            : `A cap of ${mib(p.cap)} holds ${count(fit, 'partition')} of ${mib(p.size)}. ${tooBig ? 'Not even one fits.' : (fit < p.hot ? 'The busy ones do not all fit.' : 'All the busy ones fit.')}`,
          node: 1,
          state: fitState,
          kv: [['Cap', off ? '0 MiB (off)' : mib(p.cap)], ['Partitions that fit', fit], ['Busy ones need', mib(p.hot * p.size)]],
          meter: {
            title: 'Busy partitions and the cap',
            total: Math.max(cap, p.hot * size),
            parts: [{ value: p.hot * size, cls: fitState === 'ok' ? 'ok' : (fitState === 'warn' ? 'warn' : 'over') }],
            marks: [{ value: cap }],
            left: `Needed ${mib(p.hot * p.size)}`,
            right: `Cap ${mib(p.cap)}`,
          },
        },
        {
          title: 'Decide who gets in',
          text: gateText,
          node: 2,
          state: gateState,
          kv: [['Turned away', r.bypassed, r.bypassed ? 'warn' : 'good'], ['Pushed out', r.evictions], ['Too large to keep', r.tooLarge]],
          table,
        },
        {
          title: 'Read the rest from the files',
          text: 'A request that is not served from memory opens the partition file and checks the hash (a fingerprint) of each piece it reads. Only checked data is kept. Of the text to show, only the first 200 characters are kept: a match behind them is shown from the file.',
          node: 3,
          state: endState,
          kv: [['Read from files', fromFiles], ['Loaded and kept', r.misses - r.tooLarge], ['Read but not kept', off ? total : r.bypassed + r.tooLarge]],
        },
        {
          title: 'Count the result',
          text: `${r.hits} of ${count(total, 'request')} came from memory. The answers are the same with and without the cache. Only the work of reading, checking and parsing is saved. When another program edits the store, a running nxdb mcp starts with an empty cache.`,
          node: 1,
          state: endState,
          kv: [['From memory', r.hits, r.hits ? 'good' : 'bad'], ['From files', fromFiles], ['Kept at the end', count(r.entries, 'partition')], ['Memory in use', mib(r.used / MIB)]],
          meter: {
            title: 'Requests',
            total,
            parts: [{ value: r.hits, cls: 'ok' }, { value: fromFiles, cls: 'warn' }],
            left: `Memory ${r.hits}`,
            right: `Files ${fromFiles}`,
          },
        },
      ],
    };
  },

  // Worked by hand from PartCache::get_or_load.
  // Cap 64 MiB, 4 MiB each: 16 fit. 20 busy ones, 4 rounds. Round 1: 0 to 15 are loaded. 16 to 19 have 1 use, the
  //   least recently used entry (0) also has 1, a tie, so they are turned away. Rounds 2 to 4: 16 hits each, and
  //   16 to 19 tie again (2 and 2, 3 and 3, 4 and 4). 3 x 16 = 48 from memory.
  // Cap 80 MiB: 20 x 4 = 80. For the last one: 76 + 76 / 19 = 80, not over 80, so it is loaded. 3 x 20 = 60.
  // Scan, 16 busy ones, cap 64: 16 loaded, 16 hits, 40 scan requests with 1 use against 2 uses (turned away),
  //   16 hits. 32 from memory and nothing pushed out.
  // New partition, 16 busy ones, cap 64: 16 loaded, 16 hits. The new one has 1 use against 2 (turned away), 2
  //   against 2 (tie, turned away), 3 against 2 (loaded, entry 0 pushed out), then 3 hits. 16 + 3 = 19.
  // Cap 0: no cache, 0 from memory. Cap 4 MiB and 16 MiB each: larger than the cap, used once, 0 from memory.
  checks: [
    { params: { cap: 64, size: 4, hot: 20 }, mode: 'repeat', metric: 48, states: ['ok', 'warn', 'warn', 'warn', 'warn'] },
    { params: { cap: 80, size: 4, hot: 20 }, mode: 'repeat', metric: 60, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { cap: 64, size: 4, hot: 16 }, mode: 'scan', metric: 32, states: ['ok', 'ok', 'warn', 'warn', 'warn'] },
    { params: { cap: 64, size: 4, hot: 16 }, mode: 'newcomer', metric: 19, states: ['ok', 'ok', 'warn', 'warn', 'warn'] },
    { params: { cap: 0, size: 4, hot: 20 }, mode: 'repeat', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { cap: 4, size: 16, hot: 20 }, mode: 'repeat', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
  ],
};
