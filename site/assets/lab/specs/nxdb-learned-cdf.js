/**
 * File: site/assets/lab/specs/nxdb-learned-cdf.js
 * Purpose: Visual Lab spec for the learned index. It follows `LearnedCdfIndex` in crates/nxdb/src/tiers.rs:
 *          `build` fits one straight line from the first key to the last and measures the largest miss of that
 *          line over every key (`max_err`); `search_window` turns a key into a guessed place plus or minus that
 *          miss; `exact_pos` runs a binary search inside that window only.
 * Inputs:  slider values (how far the last key sits from the rest, how many keys, which key to look up) cleaned
 *          by ../studio-model.js, and the case (key in the list or not).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79). The largest
 *          list is 2,000 keys, so one run is a short loop (CWE-400).
 * Source of every constant: the code has no tunable constant. `build` uses `slope = (n - 1) / max(last - first, 1)`
 *          and `intercept = -first * slope`, rounds the guess and keeps it inside 0..n-1. A list of 0 or 1 keys
 *          gets `max_err` 1 (not reachable here: the smallest list is 10 keys).
 *          The example keys are made by this lab, in the shape of the unit test in tiers.rs, which uses keys
 *          `i * 17 + 3` for 1,000 keys: first key 3, usual gap 17. The lab then moves the last key away by a
 *          slider so that the keys are no longer evenly spaced. The default (gap 1, 1,000 keys) is the test's list.
 */

/** Gap between example keys, from the unit test's keys `i * 17 + 3` in tiers.rs. */
const KEY_GAP = 17;
/** First example key, from the same unit test. */
const KEY_FIRST = 3;

/** Writes a whole number with thousands separators, the same on every machine. */
const num = (v) => v.toLocaleString('en-US');

/** Rounds half away from zero, as Rust's `f64::round` does in `build` and `search_window`. */
const roundAway = (x) => (x < 0 ? -Math.round(-x) : Math.round(x));

/**
 * The line's guess for a key, as in `build` and `search_window`: round, then keep inside 0..n-1.
 * @param {number} key The key.
 * @param {number} slope Places per key unit.
 * @param {number} intercept Start value of the line.
 * @param {number} n Number of keys (at least 1).
 * @returns {number} A place in 0..n-1.
 */
const guessOf = (key, slope, intercept, n) => Math.min(n - 1, Math.max(0, roundAway(key * slope + intercept)));

/**
 * Makes the example list: evenly spaced keys, with the last key moved away.
 * @param {number} n Number of keys (10 or more).
 * @param {number} gap Gap before the last key, in usual gaps (1 = evenly spaced).
 * @returns {number[]} Sorted keys.
 */
function exampleKeys(n, gap) {
  const keys = [];
  for (let i = 0; i < n - 1; i++) keys.push(KEY_GAP * i + KEY_FIRST);
  keys.push(keys[n - 2] + gap * KEY_GAP);
  return keys;
}

/**
 * Binary search inside [lo, hi), as `exact_pos` does on `keys[lo..hi]`.
 * @returns {number} The place of the key, or -1 when it is not in the window.
 */
function findIn(keys, lo, hi, key) {
  let a = lo;
  let b = hi;
  while (a < b) {
    const mid = (a + b) >> 1;
    if (keys[mid] === key) return mid;
    if (keys[mid] < key) a = mid + 1;
    else b = mid;
  }
  return -1;
}

export default {
  id: 'nxdb-learned-cdf',
  title: 'Learned index: guess a key\'s place with one straight line',
  summary: 'A learned index guesses where a key sits in a sorted list. It draws one straight line from the first key to the last and remembers the largest miss of that line over all keys. A lookup searches only the guessed place plus or minus that miss. Evenly spaced keys give a small window. Uneven keys give a wide one.',
  status: 'experimental',
  statusNote: 'Library code only. The type LearnedCdfIndex exists in tiers.rs with a unit test, but no nxdb command and no store read path calls it. A measurement of 26 December 2026 found a gain only from about 100,000 evenly spread keys.',
  sources: [
    { path: 'crates/nxdb/src/tiers.rs', symbols: ['LearnedCdfIndex', 'build', 'search_window', 'exact_pos', 'max_err', 'slope', 'intercept'] },
  ],
  formula: 'slope = (n - 1) / max(last - first, 1);  guess = round(key × slope - first × slope), kept in 0..n-1;  window = guess - max_err .. guess + max_err, cut to the list;  max_err = largest miss over all keys',
  archetype: 'tiers',
  nodes: ['Sorted keys', 'One straight line', 'Search window', 'Exact place'],
  controls: [
    { id: 'gap', label: 'Gap before the last key', min: 1, max: 1000, step: 1, value: 1, unit: 'x usual' },
    { id: 'n', label: 'Keys in the list', min: 10, max: 2000, step: 10, value: 1000, unit: 'keys' },
    { id: 'pos', label: 'Key to look up', min: 0, max: 100, step: 5, value: 50, unit: '% along' },
  ],
  modes: [
    { id: 'present', label: 'Key is in the list' },
    { id: 'absent', label: 'Key is not in the list' },
  ],

  /**
   * @param {{gap:number, n:number, pos:number}} p Clean slider values.
   * @param {string} mode 'present' or 'absent'.
   */
  model(p, mode) {
    const keys = exampleKeys(p.n, p.gap);
    const n = keys.length;

    // LearnedCdfIndex::build: one line through the first and the last key.
    const first = keys[0];
    const last = keys[n - 1];
    const span = Math.max(last - first, 1);
    const slope = (n - 1) / span;
    const intercept = -first * slope;
    // The largest miss of the line over every key, measured exactly.
    let maxErr = 0;
    for (let i = 0; i < n; i++) maxErr = Math.max(maxErr, Math.abs(guessOf(keys[i], slope, intercept, n) - i));

    // The key to look up: a stored key at the chosen place, or that key plus 1, which is never stored
    // because stored keys are at least 17 apart.
    const place = Math.round((p.pos / 100) * (n - 1));
    const key = mode === 'absent' ? keys[place] + 1 : keys[place];

    // LearnedCdfIndex::search_window.
    const guess = guessOf(key, slope, intercept, n);
    const lo = Math.max(0, guess - maxErr);
    const hi = Math.min(guess + maxErr + 1, n);
    const width = hi - lo;

    // LearnedCdfIndex::exact_pos: binary search inside the window only.
    const found = findIn(keys, lo, hi, key);
    const state = found >= 0 ? 'ok' : 'warn';

    const meter = {
      title: 'Window inside the list',
      total: n,
      parts: [
        { value: lo, cls: 'dim' },
        { value: width, cls: 'accent' },
        { value: n - hi, cls: 'dim' },
      ],
      left: `Places ${num(lo)} to ${num(hi - 1)}`,
      right: `${num(n)} keys`,
    };

    return {
      metric: { label: 'Search window', value: width, unit: 'places' },
      steps: [
        {
          title: 'Start from a sorted list of keys',
          text: `A key is a number the list is sorted by. This example has ${num(n)} keys. They are 17 apart, except the last one, which sits ${num(p.gap)} usual ${p.gap === 1 ? 'gap' : 'gaps'} after the key before it.`,
          node: 0,
          state: 'ok',
          kv: [['Keys', num(n)], ['First key', num(first)], ['Last key', num(last)], ['Gap before the last key', num(p.gap * KEY_GAP)]],
        },
        {
          title: 'Draw one straight line from first key to last',
          text: 'The index keeps two numbers for the line: a slope and a start value. The slope is the number of keys minus one, divided by the distance from the first key to the last. Putting a key into the line gives a guessed place in the list.',
          node: 1,
          state: 'ok',
          kv: [['Distance first to last', num(span)], ['Slope (places per key unit)', slope.toFixed(6)], ['Start value', intercept.toFixed(6)]],
        },
        {
          title: 'Measure the largest miss',
          text: maxErr === 0
            ? 'While it is built, the index puts every key into the line and compares the guess with the key\'s real place. Here the keys are evenly spaced, so the line hits every place and the largest miss is 0.'
            : `While it is built, the index puts every key into the line and compares the guess with the key's real place. The far last key tilts the line, so guesses for the other keys fall short. The largest miss is ${num(maxErr)} places.`,
          node: 1,
          state: 'ok',
          kv: [['Largest miss', `${num(maxErr)} places`, maxErr === 0 ? 'good' : 'hot'], ['Keys compared', num(n)]],
        },
        {
          title: 'Guess the place and open a window around it',
          text: `For key ${num(key)} the line guesses place ${num(guess)}. The window reaches the largest miss to each side and is cut off at the ends of the list. A stored key is always inside its window, because no guess misses by more.`,
          node: 2,
          state: 'ok',
          kv: [['Key looked up', num(key)], ['Guessed place', num(guess)], ['Window', `places ${num(lo)} to ${num(hi - 1)}`], ['Window width', `${num(width)} of ${num(n)} places`, 'hot']],
          meter,
        },
        {
          title: 'Search only inside the window',
          text: found >= 0
            ? `A binary search halves the range at each try. It runs on the ${num(width)} ${width === 1 ? 'place' : 'places'} of the window, not on the whole list, and finds the key at place ${num(found)}.`
            : `A binary search halves the range at each try. It runs on the ${num(width)} ${width === 1 ? 'place' : 'places'} of the window and does not find key ${num(key)} there. A stored key would be in the window, so this key is not in the list.`,
          node: 3,
          state,
          kv: [['Places in the window', num(width)], ['Answer', found >= 0 ? `found at place ${num(found)}` : 'not in the list', found >= 0 ? 'good' : 'warn']],
          meter,
        },
      ],
    };
  },

  // Worked by hand from LearnedCdfIndex::build, search_window and exact_pos.
  // A) Gap 1, 1,000 keys: keys 17i + 3, first 3, last 16,986. slope = 999 / 16,983 = 1/17. The guess for
  //    key 17i + 3 is (17i + 3 - 3) / 17 = i: every guess is exact, max_err = 0. Look up 50%: place
  //    round(0.5 x 999) = 500, key 8,503, guess 500, window 500..500 = 1 place. Found.
  // B) Gap 1,000, 1,000 keys: keys 17i + 3 up to place 998 (16,969), last key 16,969 + 17,000 = 33,969.
  //    slope = 999 / 33,966 = 1/34. The guess for place i (up to 998) is i / 2. The largest miss is at place 998:
  //    guess 499, miss 499. So max_err = 499. Key 8,503 (place 500): guess 250, window from 250 - 499
  //    (cut to 0) to 250 + 499 = 749: 750 places.
  // C) Same list, look up 100%: place 999, key 33,969, guess 999, window 500..999 = 500 places.
  // D) As A but the key is 8,503 + 1 = 8,504: guess round(8,501 / 17) = round(500.06) = 500, window of 1 place
  //    holds 8,503 only: not found.
  // E) Gap 5, 10 keys: keys 3, 20, ..., 139, then 139 + 85 = 224. slope = 9 / 221. Guess for place i (up to 8)
  //    = round(9i / 13): 0, 1, 1, 2, 3, 3, 4, 5, 6 against places 0..8. Largest miss 2. Look up 50%: place
  //    round(4.5) = 5, key 88, guess 3, window 1..5 = 5 places. Found.
  checks: [
    { params: { gap: 1, n: 1000, pos: 50 }, mode: 'present', metric: 1, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { gap: 1000, n: 1000, pos: 50 }, mode: 'present', metric: 750, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { gap: 1000, n: 1000, pos: 100 }, mode: 'present', metric: 500, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { gap: 1, n: 1000, pos: 50 }, mode: 'absent', metric: 1, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
    { params: { gap: 5, n: 10, pos: 50 }, mode: 'present', metric: 5, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
