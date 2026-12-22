/**
 * File: site/tools/labs.mjs
 * Purpose: Build-time support for Visual Lab specs (site/assets/lab/specs/<id>.js). It loads the specs, writes
 *          the two small scene files each lab needs, gives the site builder the words for each lab page, and
 *          checks every spec: its shape, its worked examples, that every slider and case really changes the
 *          result, and that every source file and name it cites exists in this repository.
 * Used by: site/tools/build.mjs (pages and scene files) and site/tools/check-labs.mjs (the checker command).
 * Inputs:  spec files and source files from this repository only.
 * Outputs: scene wrapper files under site/assets/lab/, and lists of plain problems.
 * Trust boundary: spec files are repository code and are imported and run here, the same trust as the build
 *          itself. Source paths written inside a spec are treated as untrusted text: they must be relative,
 *          free of "..", and resolve inside the repository before anything is read (CWE-22).
 * Security controls:
 *   - CWE-22 path traversal: allow-listed lab ids; cited paths are resolved and confined to the repository.
 *   - CWE-400: cited source files over 4 MiB are not read; at most 400 specs are loaded.
 *   - CWE-829 / CWE-94 hygiene: a spec that imports anything, or names page, network, timer or random APIs,
 *     is refused. This is a lint that keeps specs pure, not a sandbox.
 *   - NIST SI-10 (input validation), SSDF PW.7 (review generated output: wrappers are compared byte for byte).
 * Dependencies: Node standard library only, plus ../assets/lab/studio-model.js (the shared spec rules).
 */

import { readFileSync, writeFileSync, existsSync, readdirSync, statSync, realpathSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  ARCHETYPES, STATUSES, LIMITS, HONESTY_NOTE, validateSpec, cleanParams, runModel, sampleFirstControl,
} from '../assets/lab/studio-model.js';

export { STATUSES, HONESTY_NOTE };

// SECURITY: the only file names accepted as lab ids (CWE-22). Files that start with "_" are engines, not labs.
const SPEC_FILE = /^[a-z][a-z0-9-]{1,62}[a-z0-9]\.js$/;
const MAX_SPECS = 400;
const MAX_SOURCE_BYTES = 4 * 1024 * 1024;

/** The two generic engines that showed made-up numbers. A converted site must not use them any more. */
const LEGACY_IMPORT = /_claude_studio\.js|_gemini_studio\.js/;

/**
 * Things a spec file may not contain. Specs are pure: numbers in, numbers and text out.
 * Each pattern needs code-like punctuation after the word, so plain English in a sentence does not match.
 */
const FORBIDDEN = [
  [/^\s*import\b|\bimport\s*\(/m, 'imports another file'],
  [/\brequire\s*\(/, 'calls require()'],
  [/\b(?:document|window|globalThis|self|navigator|location|localStorage|sessionStorage|process)\.[A-Za-z_$]/, 'touches the page or the process'],
  [/\b(?:fetch|eval|importScripts|setTimeout|setInterval|XMLHttpRequest|WebSocket)\s*\(/, 'calls a network, timer or eval function'],
  [/\bnew\s+Function\b|\bFunction\s*\(/, 'builds code from text'],
  [/\bMath\.random\b|\bcrypto\.[A-Za-z_$]/, 'uses random numbers'],
  [/\bnew\s+Date\b|\bDate\.(?:now|parse|UTC)\b|\bperformance\.[A-Za-z_$]/, 'reads the clock'],
];

/**
 * Lists the lab ids that have a spec file.
 * @param {string} siteDir Absolute path of the site/ folder.
 * @returns {string[]} Sorted ids.
 */
export function listSpecIds(siteDir) {
  const dir = join(siteDir, 'assets/lab/specs');
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((f) => SPEC_FILE.test(f)).map((f) => f.slice(0, -3)).sort().slice(0, MAX_SPECS);
}

/**
 * Imports every spec file.
 * @param {string} siteDir Absolute path of the site/ folder.
 * @returns {Promise<{id:string, file:string, source:string, spec:(object|null), error:(string|null)}[]>}
 * Security: only files whose name passes SPEC_FILE are imported, from one fixed folder (CWE-22).
 */
export async function loadSpecs(siteDir) {
  const out = [];
  for (const id of listSpecIds(siteDir)) {
    const file = join(siteDir, 'assets/lab/specs', `${id}.js`);
    const source = readFileSync(file, 'utf8');
    let spec = null;
    let error = null;
    try {
      spec = (await import(pathToFileURL(file).href)).default ?? null;
      if (!spec) error = 'the file has no default export';
    } catch {
      // The reason is not repeated: it can hold paths, and the file name is enough to find the fault.
      error = 'the file could not be loaded (syntax error?)';
    }
    out.push({ id, file, source, spec, error });
  }
  return out;
}

/**
 * The exact text of a lab's scene file. Scene files are generated so no lab can drift from its spec.
 * @param {'claude'|'gemini'} view Which tab the file is for.
 * @param {string} id Lab id (already checked against SPEC_FILE by the caller).
 * @returns {string} File content.
 */
export function wrapperText(view, id) {
  const claude = view === 'claude';
  const folder = claude ? 'scenes' : 'scenes-gemini';
  const engine = claude ? '_structure_studio.js' : '_chart_studio.js';
  const fn = claude ? 'createStructureScene' : 'createChartScene';
  return `/**
 * File: site/assets/lab/${folder}/${id}.js
 * Purpose: ${claude ? 'Structure' : 'Chart'} view of the "${id}" Visual Lab. Generated by site/tools/labs.mjs from
 *          site/assets/lab/specs/${id}.js. Do not edit by hand: change the spec and rebuild the site.
 * Security: holds no logic and no text of its own. See ${engine} and ../studio-model.js for the controls
 *           (CWE-20 input cleaning, CWE-79 text-only output, fail-closed on a bad spec).
 */
import spec from '../specs/${id}.js';
import { ${fn} } from './${engine}';

export default ${fn}(spec);
`;
}

/**
 * Writes (or refreshes) both scene files for every spec.
 * @param {string} siteDir Absolute path of the site/ folder.
 * @param {(string|null)} [only] When set, only this lab's two files are written. It is matched against the
 *        list of real spec files, so it can never be used as a path (CWE-22).
 * @returns {number} How many files were written or changed.
 */
export function writeWrappers(siteDir, only = null) {
  let changed = 0;
  for (const id of listSpecIds(siteDir)) {
    if (only !== null && id !== only) continue;
    for (const view of ['claude', 'gemini']) {
      const file = join(siteDir, 'assets/lab', view === 'claude' ? 'scenes' : 'scenes-gemini', `${id}.js`);
      const want = wrapperText(view, id);
      if (!existsSync(file) || readFileSync(file, 'utf8') !== want) { writeFileSync(file, want); changed++; }
    }
  }
  return changed;
}

/**
 * The words the site builder needs for one lab page, taken from the spec only.
 * @param {object} spec A valid spec.
 * @param {string} repoUrl Web address of this repository, for example "https://github.com/owner/name".
 * @returns {{title:string, summary:string, status:string, statusLabel:string, statusNote:string, formula:string,
 *            note:string, sources:{path:string, url:string, symbols:string[]}[]}}
 */
export function labPageData(spec, repoUrl) {
  return {
    title: spec.title,
    summary: spec.summary,
    status: spec.status,
    statusLabel: STATUSES[spec.status],
    statusNote: spec.statusNote,
    formula: spec.formula,
    note: HONESTY_NOTE,
    // SECURITY: each path segment is percent-encoded; paths were already limited to safe characters.
    sources: spec.sources.map((s) => ({
      path: s.path,
      url: `${repoUrl}/blob/main/${s.path.split('/').map(encodeURIComponent).join('/')}`,
      symbols: [...s.symbols],
    })),
  };
}

/** Every slider at its lowest, default and highest value, in every combination that includes an end. */
function grid(spec) {
  const points = [Object.fromEntries(spec.controls.map((c) => [c.id, c.value]))];
  const n = spec.controls.length;
  for (let mask = 0; mask < (1 << n); mask++) {
    points.push(Object.fromEntries(spec.controls.map((c, i) => [c.id, (mask >> i) & 1 ? c.max : c.min])));
  }
  for (const c of spec.controls) {
    for (const v of [c.min, c.max]) points.push({ ...points[0], [c.id]: v });
  }
  return points;
}

/** What a run shows, without the slider values themselves. Two runs that print the same thing are equal. */
const shown = (run) => JSON.stringify([run.metric, run.steps]);

/** What a run decides: the main number, each step's state and each bar of a meter. Slider echoes do not count. */
const decided = (run) => JSON.stringify([run.metric.value, run.steps.map((s) => [s.node, s.state, s.meter ? s.meter.parts.map((x) => [x.value, x.cls]) : null])]);

/** Raw model output is checked for text that the page would have to cut short. */
function tooLong(raw) {
  const out = [];
  for (const [i, s] of (raw?.steps ?? []).entries()) {
    for (const r of Array.isArray(s?.kv) ? s.kv : []) {
      if (String(r?.[0] ?? '').length > LIMITS.kvKey) out.push(`step ${i + 1}: the label "${String(r[0]).slice(0, 30)}" is longer than ${LIMITS.kvKey} characters`);
      if (typeof r?.[1] === 'string' && r[1].length > LIMITS.kvValue) out.push(`step ${i + 1}: the value "${r[1].slice(0, 30)}" is longer than ${LIMITS.kvValue} characters`);
    }
    if (Array.isArray(s?.kv) && s.kv.length > LIMITS.kv) out.push(`step ${i + 1}: more than ${LIMITS.kv} rows`);
    for (const side of ['left', 'right']) {
      if (s?.meter && String(s.meter[side] ?? '').length > LIMITS.cell) out.push(`step ${i + 1}: the meter text on the ${side} is longer than ${LIMITS.cell} characters`);
    }
    for (const row of s?.table?.rows ?? []) {
      for (const c of row?.cells ?? []) if (typeof c === 'string' && c.length > LIMITS.cell) out.push(`step ${i + 1}: a table cell is longer than ${LIMITS.cell} characters`);
    }
  }
  return out;
}

/**
 * Confirms a cited source file exists inside the repository and holds each cited name.
 * @param {string} repoDir Absolute path of the repository root.
 * @param {{path:string, symbols:string[]}} src One entry of spec.sources (already shape-checked).
 * @returns {string[]} Problems.
 * Security: the path is resolved and must stay under the repository's real path (CWE-22); large files are
 *           skipped rather than read (CWE-400).
 */
function checkSource(repoDir, src) {
  const root = realpathSync(repoDir);
  const full = resolve(root, src.path);
  // SECURITY: a symlink inside the repository must not lead outside it.
  if (!existsSync(full)) return [`cites ${src.path}, which is not in this repository`];
  const real = realpathSync(full);
  if (real !== root && !real.startsWith(root + sep)) return [`cites ${src.path}, which is outside this repository`];
  const st = statSync(real);
  if (!st.isFile()) return [`cites ${src.path}, which is not a file`];
  if (st.size > MAX_SOURCE_BYTES) return [`cites ${src.path}, which is too large to check`];
  const body = readFileSync(real, 'utf8');
  const out = [];
  for (const name of src.symbols) {
    // Names passed the plain-identifier rule in validateSpec, so they are safe inside a pattern.
    if (!new RegExp(`(?<![A-Za-z0-9_])${name}(?![A-Za-z0-9_])`).test(body)) out.push(`cites the name ${name} in ${src.path}, but that file does not contain it`);
  }
  return out;
}

/**
 * Checks one loaded spec completely.
 * @param {{id:string, source:string, spec:(object|null), error:(string|null)}} entry From loadSpecs.
 * @param {{siteDir:string, repoDir:string, bootText:string}} ctx Folders and the text of assets/lab/boot.js.
 * @returns {string[]} Plain problems. Empty when the lab is sound.
 */
export function checkSpec(entry, ctx) {
  const { id, source, spec, error } = entry;
  if (error) return [error];
  const out = [];
  for (const [pattern, what] of FORBIDDEN) if (pattern.test(source)) out.push(`the spec ${what}; a spec may only do arithmetic on its slider values`);
  const shape = validateSpec(spec);
  if (shape.length) return [...out, ...shape];
  if (spec.id !== id) out.push(`id "${spec.id}" does not match the file name`);

  for (const src of spec.sources) out.push(...checkSource(ctx.repoDir, src));
  if (!ctx.bootText.includes(`'${id}'`)) out.push('is not on the allow-lists in assets/lab/boot.js, so the page cannot load it');
  for (const view of ['claude', 'gemini']) {
    const file = join(ctx.siteDir, 'assets/lab', view === 'claude' ? 'scenes' : 'scenes-gemini', `${id}.js`);
    if (!existsSync(file) || readFileSync(file, 'utf8') !== wrapperText(view, id)) out.push(`the ${view} scene file is missing or out of date (run the site build)`);
  }

  // Run the model everywhere a slider can stop at an end, in every case.
  const points = grid(spec);
  const perMode = new Map();
  let modelOk = true;
  for (const mode of spec.modes) {
    const seen = [];
    for (const point of points) {
      const run = runModel(spec, point, mode.id);
      if (!run.ok) { out.push(`the model fails or returns a wrong shape at ${JSON.stringify(point)} in case "${mode.id}"`); modelOk = false; break; }
      if (shown(run) !== shown(runModel(spec, point, mode.id))) { out.push(`the model gives two different answers for the same input in case "${mode.id}"`); modelOk = false; break; }
      let raw = null;
      try { raw = spec.model(Object.freeze(cleanParams(spec, point)), mode.id); } catch { /* already reported by runModel */ }
      const long = tooLong(raw);
      if (long.length) { out.push(...long.slice(0, 3).map((m) => `case "${mode.id}", ${m}`)); modelOk = false; break; }
      seen.push(run);
    }
    perMode.set(mode.id, seen);
  }
  if (!modelOk) return out;

  // Every slider must change what the lab decides somewhere, or it is decoration.
  for (const c of spec.controls) {
    let moves = false;
    for (const mode of spec.modes) {
      // Hold the other sliders still at each grid point and move only this one.
      for (const others of points) {
        const outcomes = new Set([c.min, c.value, c.max].map((v) => decided(runModel(spec, { ...others, [c.id]: v }, mode.id))));
        if (outcomes.size > 1) { moves = true; break; }
      }
      if (moves) break;
    }
    if (!moves) out.push(`the slider "${c.label}" never changes the result; remove it or make the model use it`);
  }

  // Every case must differ from every other case somewhere.
  const ids = spec.modes.map((m) => m.id);
  for (let a = 0; a < ids.length; a++) {
    for (let b = a + 1; b < ids.length; b++) {
      const ra = perMode.get(ids[a]).map(shown).join('\n');
      const rb = perMode.get(ids[b]).map(shown).join('\n');
      if (ra === rb) out.push(`the cases "${ids[a]}" and "${ids[b]}" always show the same thing`);
    }
  }

  // The chart view plots the main number against the first slider, so that pair must not be flat everywhere.
  const base = cleanParams(spec, {});
  const flat = spec.modes.every((mode) => new Set(sampleFirstControl(spec, base, mode.id).map((s) => s.value)).size < 2);
  if (flat) out.push(`the main number never changes with the first slider "${spec.controls[0].label}", so the chart would be flat; put the slider that changes it first`);

  // Worked examples written by hand from the source code.
  const distinct = new Set();
  for (const [i, chk] of spec.checks.entries()) {
    const at = `check ${i + 1}`;
    if (!chk || typeof chk !== 'object' || !chk.params || typeof chk.params !== 'object') { out.push(`${at}: needs params`); continue; }
    const keys = Object.keys(chk.params).sort().join(',');
    if (keys !== spec.controls.map((c) => c.id).sort().join(',')) { out.push(`${at}: params must give a value for every slider and nothing else`); continue; }
    if (!spec.modes.some((m) => m.id === chk.mode)) { out.push(`${at}: unknown case "${String(chk.mode).slice(0, 30)}"`); continue; }
    if (JSON.stringify(cleanParams(spec, chk.params)) !== JSON.stringify(Object.fromEntries(spec.controls.map((c) => [c.id, chk.params[c.id]])))) { out.push(`${at}: a value is outside its slider's range or off its step`); continue; }
    if (typeof chk.metric !== 'number' || !Number.isFinite(chk.metric)) { out.push(`${at}: needs the expected main number as "metric"`); continue; }
    const run = runModel(spec, chk.params, chk.mode);
    // Hand-worked values are usually rounded, so one part in a thousand is allowed.
    const tolerance = Math.max(Math.abs(chk.metric) * 1e-3, 1e-9);
    if (Math.abs(run.metric.value - chk.metric) > tolerance) out.push(`${at}: expected ${chk.metric} but the model gives ${run.metric.value}`);
    if (chk.states !== undefined) {
      const got = run.steps.map((s) => s.state);
      if (!Array.isArray(chk.states) || JSON.stringify(chk.states) !== JSON.stringify(got)) out.push(`${at}: expected step states ${JSON.stringify(chk.states)} but the model gives ${JSON.stringify(got)}`);
    }
    distinct.add(`${chk.mode}|${JSON.stringify(chk.params)}`);
  }
  if (distinct.size < 2) out.push('needs at least 2 different worked examples');
  return out;
}

/**
 * Checks every lab of one site.
 * @param {{siteDir:string, repoDir:string, strict?:boolean, only?:(string|null)}} opts strict also refuses any
 *        lab that still uses one of the two old generic engines. only limits the checks to one lab id (the
 *        list of converted and old labs is still complete); a lab id that has no spec file is a problem.
 * @returns {Promise<{problems:{lab:string, message:string}[], converted:string[], legacy:string[]}>}
 */
export async function checkLabs({ siteDir, repoDir, strict = false, only = null }) {
  const problems = [];
  const bootFile = join(siteDir, 'assets/lab/boot.js');
  const bootText = existsSync(bootFile) ? readFileSync(bootFile, 'utf8') : '';
  const entries = await loadSpecs(siteDir);
  if (only !== null && !entries.some((e) => e.id === only)) problems.push({ lab: String(only).slice(0, 64), message: 'has no spec file under site/assets/lab/specs/' });
  for (const entry of entries) {
    if (only !== null && entry.id !== only) continue;
    for (const message of checkSpec(entry, { siteDir, repoDir, bootText })) problems.push({ lab: entry.id, message });
  }
  const converted = entries.map((e) => e.id);
  const legacy = [];
  for (const folder of ['scenes', 'scenes-gemini']) {
    const dir = join(siteDir, 'assets/lab', folder);
    if (!existsSync(dir)) continue;
    for (const f of readdirSync(dir).filter((x) => SPEC_FILE.test(x))) {
      if (LEGACY_IMPORT.test(readFileSync(join(dir, f), 'utf8')) && !legacy.includes(f.slice(0, -3))) legacy.push(f.slice(0, -3));
    }
  }
  legacy.sort();
  if (strict) for (const id of legacy) problems.push({ lab: id, message: 'still uses an old generic engine that shows made-up numbers; give it a spec or remove it' });
  return { problems, converted, legacy };
}

/** Kept in one place so a page and the checker agree on the shapes that exist. */
export const ARCHETYPE_NAMES = Object.keys(ARCHETYPES);
