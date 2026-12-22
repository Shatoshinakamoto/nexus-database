/**
 * File: site/assets/lab/studio-model.js
 * Purpose: The rules for a Visual Lab "spec" and the code that runs one. A spec is one small file per lab
 *          (site/assets/lab/specs/<id>.js) that holds the lab's words, its controls and a `model` function
 *          taken from the real source code. Both lab views (the structure view and the chart view) and the
 *          Node checker (site/tools/check-labs.mjs) use this one file, so they can never disagree about what
 *          a lab says.
 * Inputs:  a spec object (repository-owned code, reviewed like any other source file) and the values of the
 *          lab's sliders (numbers typed or dragged by the reader).
 * Outputs: plain data only: checked numbers, short strings and lists. Nothing here touches the page.
 * Trust boundary: slider values come from the reader. Every value is forced to a finite number inside the
 *          control's own minimum and maximum before the model sees it.
 * Security controls:
 *   - CWE-20 (input validation): control values are clamped and snapped; model output is type checked.
 *   - CWE-79 (cross-site scripting): this file returns text only. The lab engine writes it with textContent.
 *   - CWE-400 (resource use): fixed upper limits on steps, rows, text length and chart samples.
 *   - CWE-754 / fail closed: a model that throws or returns a wrong shape gives one fixed "failed" step.
 *     No error text or stack trace is shown (CWE-209).
 * Dependencies: none. It must stay importable by a browser and by Node without any other file.
 */

/** Lab shapes the structure view can draw, with the exact number of node names each one needs. */
export const ARCHETYPES = Object.freeze({
  tiers: 4, tree: 4, mesh: 6, matrix: 4, journal: 5, shield: 4, wave: 4, pipeline: 4,
});

/** The four honest states a feature can be in, with the words shown to the reader. */
export const STATUSES = Object.freeze({
  on: 'On by default',
  'opt-in': 'Off by default. You switch it on',
  experimental: 'Experimental',
  planned: 'Planned. Not built yet',
});

/** Result of one step: fine, a warning, or refused / over a limit. */
export const STATES = Object.freeze(['ok', 'warn', 'bad']);

/** Shown on every lab so nobody reads a worked example as a benchmark. */
export const HONESTY_NOTE = 'Numbers are worked out in your browser from the formula. They are not measurements.';

/** Fixed limits (CWE-400). The checker and the browser use the same ones. */
export const LIMITS = Object.freeze({
  id: 64, title: 70, summary: 320, statusNote: 240, formula: 240, nodeName: 22,
  controls: 3, modes: 3, label: 28, unit: 12,
  steps: 8, stepTitle: 60, stepText: 260, kv: 8, kvKey: 28, kvValue: 44,
  tableRows: 8, tableCols: 4, cell: 44, sources: 6, symbols: 8, path: 160, samples: 12,
});

const ID_RE = /^[a-z][a-z0-9-]{1,62}[a-z0-9]$/;
const IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
// SECURITY: a source path is repository-relative, forward slashes only, no "..", no leading slash (CWE-22).
const PATH_RE = /^(?!\/)(?!.*\.\.)(?!.*\/\/)[A-Za-z0-9._\-/]{1,160}$/;
const CLS = new Set(['hot', 'good', 'warn', 'bad']);
const METER_CLS = new Set(['used', 'ok', 'warn', 'over', 'dim', 'accent', 'green', 'amber', 'red', 'cyan', 'violet', 'orange']);

const isNum = (v) => typeof v === 'number' && Number.isFinite(v);
const isStr = (v, max) => typeof v === 'string' && v.trim().length > 0 && v.length <= max;

/**
 * Writes a number the same way on every machine (fixed "en-US" grouping, no locale surprises).
 * @param {number} v Any finite number.
 * @returns {string} For example 1234567 becomes "1,234,567" and 0.03125 becomes "0.0313".
 */
export function fmt(v) {
  if (!isNum(v)) return 'n/a';
  const a = Math.abs(v);
  if (a === 0) return '0';
  let digits = 0;
  if (a < 0.01) digits = 5;
  else if (a < 1) digits = 4;
  else if (a < 100) digits = 2;
  else if (a < 1000) digits = 1;
  return v.toLocaleString('en-US', { maximumFractionDigits: digits });
}

/**
 * A unit that is one plain English word in the plural: "slots", "files", "entries". Short units (s, ms), sizes
 * (GiB) and rates (tokens/s) do not match. Anchored, no nested repeats, so it cannot run slowly (CWE-1333).
 */
const PLURAL_RE = /^[a-z]{2,}[a-rt-z]s$/;

/**
 * Writes a number with its unit and uses the singular for exactly one: "1 slot", "2 slots", "0 slots".
 * @param {number} v Any finite number.
 * @param {string} [unit] The unit of a control or of the result; empty for a plain number.
 * @returns {string} For example withUnit(1, 'entries') is "1 entry" and withUnit(1024, 'bytes') is "1,024 bytes".
 */
export function withUnit(v, unit) {
  if (!unit) return fmt(v);
  let u = unit;
  if (v === 1 && PLURAL_RE.test(u)) u = u.endsWith('ies') ? `${u.slice(0, -3)}y` : u.slice(0, -1);
  return `${fmt(v)} ${u}`;
}

/**
 * The sliders of a lab in the player's format. Both views use it, so a value reads the same in both.
 * @param {object} spec A valid spec.
 * @returns {object[]} The spec's controls, each with a `format` function that returns plain text.
 */
export function playerParams(spec) {
  return spec.controls.map((c) => ({ ...c, format: (v) => withUnit(v, c.unit) }));
}

/**
 * Checks a spec against the format. Used by the checker for every lab and by the views before they draw.
 * @param {object} spec The default export of a spec file.
 * @returns {string[]} A list of plain problems. Empty when the spec is well formed.
 * Security: allow-list checks on every field (CWE-20). Does not run the model.
 */
export function validateSpec(spec) {
  const out = [];
  const bad = (m) => out.push(m);
  if (!spec || typeof spec !== 'object') return ['the spec file must export one object'];
  if (!isStr(spec.id, LIMITS.id) || !ID_RE.test(spec.id)) bad('id must be lower-case letters, digits and dashes');
  if (!isStr(spec.title, LIMITS.title)) bad(`title is missing or longer than ${LIMITS.title} characters`);
  if (!isStr(spec.summary, LIMITS.summary)) bad(`summary is missing or longer than ${LIMITS.summary} characters`);
  if (!Object.hasOwn(STATUSES, spec.status)) bad(`status must be one of: ${Object.keys(STATUSES).join(', ')}`);
  if (!isStr(spec.statusNote, LIMITS.statusNote)) bad(`statusNote is missing or longer than ${LIMITS.statusNote} characters`);
  if (!isStr(spec.formula, LIMITS.formula)) bad(`formula is missing or longer than ${LIMITS.formula} characters`);
  if (!Object.hasOwn(ARCHETYPES, spec.archetype)) bad(`archetype must be one of: ${Object.keys(ARCHETYPES).join(', ')}`);
  const want = ARCHETYPES[spec.archetype];
  if (!Array.isArray(spec.nodes) || (want && spec.nodes.length !== want)) bad(`nodes must list exactly ${want ?? '?'} names for this archetype`);
  else for (const n of spec.nodes) if (!isStr(n, LIMITS.nodeName)) bad(`node name "${String(n).slice(0, 30)}" is empty or longer than ${LIMITS.nodeName} characters`);

  if (!Array.isArray(spec.sources) || spec.sources.length < 1 || spec.sources.length > LIMITS.sources) {
    bad(`sources must list 1 to ${LIMITS.sources} files`);
  } else {
    for (const s of spec.sources) {
      if (!s || !isStr(s.path, LIMITS.path) || !PATH_RE.test(s.path)) { bad('a source path must be a repository-relative path'); continue; }
      if (!Array.isArray(s.symbols) || s.symbols.length < 1 || s.symbols.length > LIMITS.symbols) bad(`${s.path}: symbols must list 1 to ${LIMITS.symbols} names`);
      else for (const y of s.symbols) if (typeof y !== 'string' || !IDENT_RE.test(y)) bad(`${s.path}: symbol "${String(y).slice(0, 30)}" must be one plain name`);
    }
  }

  if (!Array.isArray(spec.controls) || spec.controls.length < 1 || spec.controls.length > LIMITS.controls) {
    bad(`controls must list 1 to ${LIMITS.controls} sliders`);
  } else {
    const seen = new Set();
    for (const c of spec.controls) {
      if (!c || typeof c.id !== 'string' || !IDENT_RE.test(c.id) || seen.has(c.id)) { bad('each control needs its own plain id'); continue; }
      seen.add(c.id);
      if (!isStr(c.label, LIMITS.label)) bad(`control ${c.id}: label is missing or longer than ${LIMITS.label} characters`);
      if (![c.min, c.max, c.step, c.value].every(isNum)) { bad(`control ${c.id}: min, max, step and value must be numbers`); continue; }
      if (!(c.max > c.min) || !(c.step > 0) || c.value < c.min || c.value > c.max) bad(`control ${c.id}: needs min < max, step > 0 and a value inside the range`);
      if ((c.max - c.min) / c.step > 4000) bad(`control ${c.id}: more than 4000 slider positions`);
      if (c.unit !== undefined && (typeof c.unit !== 'string' || c.unit.length > LIMITS.unit)) bad(`control ${c.id}: unit is longer than ${LIMITS.unit} characters`);
    }
  }

  if (!Array.isArray(spec.modes) || spec.modes.length < 1 || spec.modes.length > LIMITS.modes) {
    bad(`modes must list 1 to ${LIMITS.modes} cases`);
  } else {
    const seen = new Set();
    for (const m of spec.modes) {
      if (!m || typeof m.id !== 'string' || !ID_RE.test(m.id) || seen.has(m.id)) { bad('each mode needs its own id'); continue; }
      seen.add(m.id);
      if (!isStr(m.label, LIMITS.label)) bad(`mode ${m.id}: label is missing or longer than ${LIMITS.label} characters`);
    }
  }

  if (typeof spec.model !== 'function') bad('model must be a function (p, mode) that returns { metric, steps }');
  if (!Array.isArray(spec.checks) || spec.checks.length < 2) bad('checks must hold at least 2 worked examples');
  return out;
}

/**
 * Forces the reader's slider values into each control's range and onto its step.
 * @param {object} spec A valid spec.
 * @param {object} raw Slider values by control id. Anything that is not a finite number falls back to the default.
 * @returns {object} Clean values by control id.
 * Security: the only place reader input enters a model (CWE-20).
 */
export function cleanParams(spec, raw) {
  const p = {};
  for (const c of spec.controls) {
    const given = raw && typeof raw === 'object' ? raw[c.id] : undefined;
    // SECURITY: only a real number or a numeric string counts. null, '', true or [] would turn into 0 or 1
    // under Number() and slip in as if the reader had chosen them, so they fall back to the default (CWE-20).
    let v = typeof given === 'number' ? given : (typeof given === 'string' && given.trim() !== '' ? Number(given) : NaN);
    if (!Number.isFinite(v)) v = c.value;
    v = Math.min(c.max, Math.max(c.min, v));
    // Snap to the control's own grid so the model only ever sees values the slider can show.
    v = c.min + Math.round((v - c.min) / c.step) * c.step;
    p[c.id] = Number(Math.min(c.max, v).toFixed(6));
  }
  return p;
}

const text = (v, max) => String(v ?? '').slice(0, max);

function cleanKv(rows) {
  const out = [];
  if (!Array.isArray(rows)) return out;
  for (const r of rows.slice(0, LIMITS.kv)) {
    if (!Array.isArray(r) || r.length < 2) continue;
    const value = typeof r[1] === 'number' ? fmt(r[1]) : text(r[1], LIMITS.kvValue);
    out.push(CLS.has(r[2]) ? [text(r[0], LIMITS.kvKey), value, r[2]] : [text(r[0], LIMITS.kvKey), value]);
  }
  return out;
}

function cleanMeter(m) {
  if (!m || typeof m !== 'object' || !isNum(m.total) || m.total <= 0 || !Array.isArray(m.parts)) return null;
  const parts = [];
  for (const part of m.parts.slice(0, 4)) {
    if (part && isNum(part.value) && part.value >= 0) parts.push({ value: part.value, cls: METER_CLS.has(part.cls) ? part.cls : 'used' });
  }
  const marks = [];
  for (const mark of (Array.isArray(m.marks) ? m.marks : []).slice(0, 2)) {
    if (mark && isNum(mark.value)) marks.push({ value: mark.value, cls: 'mark' });
  }
  return { title: text(m.title || 'Budget', LIMITS.label), total: m.total, parts, marks, left: text(m.left, LIMITS.cell), right: text(m.right, LIMITS.cell) };
}

function cleanTable(t) {
  if (!t || typeof t !== 'object' || !Array.isArray(t.rows)) return null;
  const cell = (c) => (typeof c === 'number' ? fmt(c) : text(c, LIMITS.cell));
  const rows = [];
  for (const r of t.rows.slice(0, LIMITS.tableRows)) {
    if (!r || !Array.isArray(r.cells)) continue;
    rows.push({ cells: r.cells.slice(0, LIMITS.tableCols).map(cell), cls: CLS.has(r.cls) || r.cls === 'dim' ? r.cls : '' });
  }
  if (!rows.length) return null;
  const head = Array.isArray(t.head) ? t.head.slice(0, LIMITS.tableCols).map(cell) : null;
  return { title: text(t.title || 'Detail', LIMITS.label), head, rows };
}

/** The one fixed result shown when a model breaks. It names no internals (CWE-209). */
function failed(spec, p, modeId) {
  return {
    ok: false,
    p,
    mode: modeId,
    metric: { label: 'Result', value: 0, unit: '', limit: null },
    steps: [{ title: 'This lab could not run', text: 'The model for this lab returned something the page does not accept, so nothing is shown.', node: 0, state: 'bad', kv: [], meter: null, table: null }],
  };
}

/**
 * Runs a lab's model once and returns checked, display-ready data.
 * @param {object} spec A valid spec.
 * @param {object} rawParams Slider values by control id (untrusted, cleaned here).
 * @param {string} modeId One of the spec's mode ids. An unknown id falls back to the first mode.
 * @returns {{ok:boolean, p:object, mode:string, metric:{label:string,value:number,unit:string,limit:(number|null)}, steps:object[]}}
 * Security: fail closed. Any throw or wrong shape gives the fixed "could not run" result (CWE-754).
 */
export function runModel(spec, rawParams, modeId) {
  const p = cleanParams(spec, rawParams);
  const mode = spec.modes.some((m) => m.id === modeId) ? modeId : spec.modes[0].id;
  let res;
  try {
    // The model gets a frozen copy so it cannot change the caller's values.
    res = spec.model(Object.freeze({ ...p }), mode);
  } catch {
    return failed(spec, p, mode);
  }
  if (!res || typeof res !== 'object' || !res.metric || !Array.isArray(res.steps)) return failed(spec, p, mode);
  const m = res.metric;
  if (!isNum(m.value) || m.value < 0 || !isStr(m.label, LIMITS.label)) return failed(spec, p, mode);
  if (res.steps.length < 2 || res.steps.length > LIMITS.steps) return failed(spec, p, mode);
  const nodes = ARCHETYPES[spec.archetype];
  const steps = [];
  for (const s of res.steps) {
    if (!s || !isStr(s.title, LIMITS.stepTitle) || !isStr(s.text, LIMITS.stepText)) return failed(spec, p, mode);
    if (!Number.isInteger(s.node) || s.node < 0 || s.node >= nodes) return failed(spec, p, mode);
    if (!STATES.includes(s.state)) return failed(spec, p, mode);
    steps.push({ title: s.title, text: s.text, node: s.node, state: s.state, kv: cleanKv(s.kv), meter: cleanMeter(s.meter), table: cleanTable(s.table) });
  }
  return {
    ok: true,
    p,
    mode,
    metric: { label: m.label, value: m.value, unit: text(m.unit, LIMITS.unit), limit: isNum(m.limit) && m.limit > 0 ? m.limit : null },
    steps,
  };
}

/**
 * Works out the lab's main number at evenly spaced positions of its first slider, for the chart view.
 * @param {object} spec A valid spec.
 * @param {object} p Clean slider values (the other sliders keep these values).
 * @param {string} modeId The mode to chart.
 * @returns {{x:number, value:number, state:string}[]} At most LIMITS.samples points, left to right.
 */
export function sampleFirstControl(spec, p, modeId) {
  const c = spec.controls[0];
  const positions = Math.round((c.max - c.min) / c.step);
  const n = Math.min(LIMITS.samples, positions + 1);
  const out = [];
  for (let i = 0; i < n; i++) {
    const x = n === 1 ? c.min : c.min + Math.round((positions * i) / (n - 1)) * c.step;
    const run = runModel(spec, { ...p, [c.id]: x }, modeId);
    out.push({ x: Number(Math.min(c.max, x).toFixed(6)), value: run.metric.value, state: run.ok ? run.steps[run.steps.length - 1].state : 'bad' });
  }
  return out;
}

const STATE_CLS = { ok: 'good', warn: 'warn', bad: 'bad' };

/**
 * Says whether a step's own row only repeats the lab's main number.
 * @param {string[]} row One label and value pair of the step (already cleaned, plain text).
 * @param {{label:string, value:number}} metric The lab's main number.
 * @returns {boolean} True when the label is the same and the value starts with the same number.
 * Security: compares short, already bounded text; builds no markup and uses no regular expression on long input.
 */
function repeatsResult(row, metric) {
  if (String(row[0]).trim().toLowerCase() !== metric.label.trim().toLowerCase()) return false;
  const n = parseFloat(String(row[1]).replaceAll(',', ''));
  // Half of the third decimal: rows are written with a rounded value.
  return Number.isFinite(n) && Math.abs(n - metric.value) <= 0.0005;
}

/**
 * Builds the side panel for one step. Both views show the same panel.
 * @param {object} spec A valid spec.
 * @param {object} run The result of runModel.
 * @param {number} index Which step is showing (0 based).
 * @returns {object[]} Panel sections in the lab engine's format (text only).
 */
export function panelSections(spec, run, index) {
  const i = Math.min(run.steps.length - 1, Math.max(0, index | 0));
  const step = run.steps[i];
  const last = run.steps[run.steps.length - 1];
  const sections = [{
    title: 'This step',
    // The result row comes first. A step may name the same number itself; that row is left out here so that the
    // reader does not see it twice. A row with the same name but another number is kept, because it says something new.
    kv: [
      [run.metric.label, withUnit(run.metric.value, run.metric.unit), STATE_CLS[last.state]],
      ...step.kv.filter((row) => !repeatsResult(row, run.metric)),
    ],
  }];
  if (step.meter) sections.push({ title: step.meter.title, meter: step.meter });
  if (step.table) sections.push({ title: step.table.title, table: { head: step.table.head, rows: step.table.rows, wrap: true } });
  sections.push({ title: 'Formula', formula: spec.formula });
  sections.push({
    title: 'Where this is in the code',
    table: { head: ['File', 'Names'], rows: spec.sources.map((s) => ({ cells: [s.path, s.symbols.join(', ')] })), wrap: true },
  });
  sections.push({ title: 'Status', note: `${STATUSES[spec.status]}. ${spec.statusNote} ${HONESTY_NOTE}` });
  sections.push({
    title: 'Steps',
    log: run.steps.slice(0, i + 1).map((s, n) => ({ text: `${n + 1}. ${s.title}`, cls: n === i && s.state === 'ok' ? 'hot' : STATE_CLS[s.state] })),
  });
  return sections;
}
