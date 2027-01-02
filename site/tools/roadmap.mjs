/**
 * File: site/tools/roadmap.mjs
 * Purpose: Builds the Roadmap page of the database site from the plan file of this repository, so the page never says
 *          more than the plan does. It reads the tables by their column names: the plan has five kinds of row table,
 *          and only some of them have a "Status" column.
 *          The page also says which built parts are library code that nothing else calls yet. The build looks that up
 *          in the Rust sources each time, so the remark goes away (the build stops) once a part gets a caller.
 * Inputs:  docs/roadmap/NXDB-ARCHITECTURE-PLAN.md and the .rs files under crates/ (reviewed repository files).
 * Outputs: HTML text and counts for site/tools/build.mjs. Writes nothing, opens no network connection.
 * Security: every text taken from the plan is escaped (CWE-79). Texts are cut to a fixed length (CWE-400). The patterns
 *           are anchored or have no nested repeats (CWE-1333). An empty or changed plan stops the build, so the page can
 *           not silently claim that nothing is open (fail closed, CWE-754).
 * Dependencies: Node standard library, plus `esc` and `escAttr` from ecosystem.mjs.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { esc, escAttr } from './ecosystem.mjs';

export const PLAN = 'docs/roadmap/NXDB-ARCHITECTURE-PLAN.md';

/** Status of a row as shown on the page: key -> [label, meaning, class suffix of `.status-*` in assets/site.css]. */
export const ROW_STATUS = {
  done: ['Built', 'The plan marks it as built. That is what the plan says, not a second check of the code.', 'tested'],
  library: ['Built, not used yet', 'Library code with its own unit tests. No nxdb command, server route or other module calls it yet.', 'untested'],
  missed: ['Built, goal missed', 'It was built and measured, and at least one goal of the row was not met or brought no gain.', 'untested'],
  partial: ['Partly', 'Some of it is built or checked. The plan names what is missing.', 'partial'],
  open: ['Open', 'Planned, being studied, or waiting for something. Not built.', 'planned'],
  no: ['Not planned', 'Looked at or measured, and set aside. The plan says why.', 'planned'],
};

/**
 * Where this site knows better than the plan. Each entry must still match the plan row, or the build stops: once the
 * plan is corrected, the entry has to go.
 */
export const CORRECTIONS = {}; // The only entry (NXDB-9b..d, guard routes) went when the plan was corrected on 2026-12-26.

/**
 * The rows that the plan marks "library, nothing calls it yet": plan row -> [names, source file]. Only unit tests
 * use them. The build stops when the plan and this list name different rows, and checkLibraryOnly() stops it
 * when one of the names turns up in another file, so neither the plan nor this list can outlive the truth.
 */
export const LIBRARY_ONLY = {
  'NXDB-4': [['read_batch'], 'storage.rs'],
  'NXDB-63': [['read_parallel'], 'replica.rs'],
  'NXDB-11': [['plan_moe_experts'], 'placement.rs'],
  'NXDB-12..17': [['SsmStateStore', 'load_ternary_tensor', 'OnnxGraphExecutor', 'GraphSpatialExecutor', 'DiffusionStore', 'AudioExecutor', 'JepaLatentStudy'], 'families.rs'],
  'NXDB-28': [['SsmStateStore'], 'families.rs'],
  'NXDB-22': [['SparseFfnSelector'], 'tiers.rs'],
  'NXDB-23': [['MemoryLookupPartition'], 'tiers.rs'],
  'NXDB-9d': [['safeguard_map'], 'guards.rs'],
  'NXDB-9e': [['apply_steering_toggle'], 'self_train.rs'],
  'NXDB-9h': [['ContentSafetyDetector'], 'guards.rs'],
  'NXDB-30': [['EpisodicConsolidator'], 'knowledge.rs'],
  'NXDB-33': [['DocVersionStore'], 'knowledge.rs'],
  'NXDB-62': [['SharedStore'], 'sharing.rs'],
  'NXDB-78': [['attach_evidence'], 'lineage.rs'],
};

/** Rows whose evidence is a small test, not a measurement: plan row -> [test name that must be in the plan row, note]. */
export const SMALL_EVIDENCE = {
  'NXDB-8': ['nxdb8_focal_with_escalation_beats_unassisted_baseline', 'The evidence is a unit test over 100 made-up items that fixes both answers in advance. It checks the counting, not a real model.'],
  'NXDB-21': ['nxdb21_lean_mathlib_categorized_store_query', 'The evidence is a unit test with four short theorems. No store of the whole Lean library has been measured.'],
};

const TEXT_MAX = 230;

/** Turns one table cell of Markdown into short plain text: links keep their label, code marks and bold are dropped. */
export function plain(md, max = TEXT_MAX) {
  let t = String(md).replace(/\[([^\]]{0,200})\]\([^)]{0,300}\)/g, '$1').replace(/\\\|/g, '|').replace(/[`*]/g, '').replace(/\s+/g, ' ').trim();
  // The page speaks about the project, not about the people in it.
  t = t.replace(/\bPheonix's\b/g, "the maintainer's").replace(/\bPheonix\b/g, 'the maintainer');
  if (t.length <= max) return t;
  const cut = t.slice(0, max);
  return `${cut.slice(0, Math.max(cut.lastIndexOf(' '), 1)).replace(/[,;:(]+$/, '')} …`;
}

/** First letter as a capital, unless the text starts with a command name such as `nxdb`. */
const capital = (t) => (/^(?:nxdb|nexus)/.test(t) ? t : t.charAt(0).toUpperCase() + t.slice(1));

/**
 * Reads a status out of the plan's words. Only the first words count, so "done 2026-12-12 (PC check open)" is done and
 * "not planned yet" is not read as planned.
 * @param {string} cell A "Status" cell, or the last words of a row that has no such column.
 * @returns {'done'|'library'|'missed'|'partial'|'open'|'no'}
 */
export function statusOf(cell) {
  const t = plain(cell, 4000).toLowerCase();
  const start = t.slice(0, 400);
  if (/^(not planned|not needed|closed)/.test(t)) return 'no';
  // A row may keep the day it was finished and say behind it that nothing uses the part (NXDB-78).
  if (/^(?:done\b[^|]{0,200}?\. )?library(?:, nothing calls it yet| in this repository)/.test(t)) return 'library';
  // Library code that was measured and gave nothing (NXDB-24): built, and its goal missed.
  if (/^library, measured\b[^.|]{0,80}?\bno gain\b/.test(t)) return 'missed';
  if (/^(partly|partial|harness done|40a and 40b done)/.test(t) || /^done [\d-]+ except/.test(t)) return 'partial';
  if (/^(done|built|passed|study done)/.test(t)) return /(?:goal|targets?) not met|no gain on every shape|\bnegative\b/.test(start.slice(0, 160)) ? 'missed' : 'done';
  if (/^router part tested [\d-]+: negative/.test(t)) return 'missed';
  return 'open';
}

/** In a table without a "Status" column the plan writes the outcome in bold capitals inside a cell. */
function outcomeInText(cells) {
  const m = /\b(PARTLY BUILT|PARTIAL|BUILT|DONE|PASSED)\b[^]{0,200}/.exec(cells.join(' '));
  return m ? m[0] : '';
}

/**
 * Reads every row table of the plan (tables whose first column is "Id" and whose rows start with an NXDB or TWL id).
 * @param {string} md The plan's text.
 * @param {object} corrections Rows where the site knows better (CORRECTIONS; another list only in tests).
 * @returns {{group:string, id:string, text:string, status:string, note:string}[]}
 */
export function parsePlan(md, corrections = CORRECTIONS) {
  const rows = []; let section = ''; let head = null;
  for (const line of String(md).replace(/\r\n/g, '\n').split('\n')) {
    const h = /^#{2,3} (.{1,200})$/.exec(line);
    if (h) { section = plain(h[1]).replace(/^[\d.]+ /, '').replace(/ \([^]*$/, '').replace(/^Rows$/, 'The core database'); head = null; continue; }
    if (!line.startsWith('|')) { head = null; continue; }
    const cells = line.split(/(?<!\\)\|/).slice(1, -1).map((s) => s.trim());
    if (!head) { head = cells.map((c) => c.toLowerCase()); continue; }
    if (/^[-: ]+$/.test(cells[0] || '-') || head[0] !== 'id') continue;
    const id = plain(cells[0], 40);
    if (!/^(?:NXDB|TWL)-[A-Za-z0-9.-]+$/.test(id)) continue;
    const si = head.indexOf('status');
    if (si >= 0 && /^see section/.test(cells[si] || '')) continue; // a pointer to another table, not a row of its own
    const col = ['task', 'idea', 'what nxdb builds', 'check'].map((n) => head.indexOf(n)).find((i) => i > 0) ?? 1;
    // The embodied table names the feature in its "From" column ("EMB-1 screen atlas"); put the name first.
    const from = head[col] === 'what nxdb builds' ? /^(?:EMB-\d+[a-z]? )?([a-z][a-z ,/-]{3,60})$/i.exec(plain(cells[head.indexOf('from')] || '', 200)) : null;
    const raw = `${from ? `${from[1]}: ` : ''}${cells[col] || ''}`;
    const bold = /^\*\*(.{3,160}?)\*\*/.exec(raw);
    const pc = /^NXDB-PC-/.test(id);
    rows.push({
      group: pc ? 'Checks on a Windows PC' : section,
      id,
      // A row of the Windows list starts with the thing to check and goes on with orders to the tester; keep the first part.
      text: capital(plain(pc ? raw.replace(/\*/g, '').split(/: |; | (?:—|-) /)[0] : bold ? bold[1] : raw.replace(/ (?:—|-) \*\*[^]*$/, ''), TEXT_MAX)),
      // "RETESTED <date>, not built" stands after the older words of the row and settles it.
      status: /^not needed\b/.test(cells[col] || '') || /\bRETESTED [\d-]+, not built\b/.test(line) ? 'no' : statusOf(si >= 0 ? cells[si] || '' : outcomeInText(cells)),
      note: '',
      raw: line,
    });
  }
  for (const [id, fix] of Object.entries(corrections)) {
    const row = rows.find((r) => r.id === id);
    if (!row || !row.raw.includes(fix.match)) throw new Error(`roadmap page: the plan row ${id} changed; remove or update its entry in CORRECTIONS`);
    row.status = fix.status; row.note = fix.note;
  }
  for (const [id, [test, note]] of Object.entries(SMALL_EVIDENCE)) {
    const row = rows.find((r) => r.id === id);
    if (!row || !row.raw.includes(test)) throw new Error(`roadmap page: the plan row ${id} changed; remove or update its entry in SMALL_EVIDENCE`);
    row.note = note;
  }
  for (const id of Object.keys(LIBRARY_ONLY)) {
    if (!rows.some((r) => r.id === id && r.status === 'library')) throw new Error(`roadmap page: the plan no longer marks ${id} as a library without a caller; update LIBRARY_ONLY`);
  }
  const extra = rows.find((r) => r.status === 'library' && !Object.hasOwn(LIBRARY_ONLY, r.id));
  if (extra) throw new Error(`roadmap page: the plan marks ${extra.id} as a library without a caller; add its names to LIBRARY_ONLY`);
  for (const r of rows) delete r.raw;
  return rows;
}

/**
 * Takes the unit tests out of a Rust source, because a test is not a caller: every `#[cfg(test)] mod name { ... }` that
 * starts at the left edge, up to its closing brace at the left edge (the form that rustfmt writes). `mod name;` stays.
 * @param {string} text A .rs file. @returns {string} The same text without these modules.
 */
export const withoutTests = (text) => text.replace(/\r\n/g, '\n').replace(/^#\[cfg\(test\)\]\nmod \w{1,60} \{\n[^]*?^\}$/gm, '');

/**
 * Checks the LIBRARY_ONLY list against the Rust sources: each name must exist in its file and, apart from unit tests, in
 * no other .rs file.
 * @param {Map<string,string>} files Path of each .rs file (with /) -> its text.
 * @throws When a name is missing or has a caller in another file.
 */
export function checkLibraryOnly(files) {
  for (const [id, [names, file]] of Object.entries(LIBRARY_ONLY)) {
    for (const name of names) {
      // SECURITY: the names are constants of this file with word characters only, so the pattern is safe (CWE-1333).
      const word = new RegExp(`\\b${name}\\b`);
      const users = [...files].filter(([, text]) => word.test(text) && word.test(withoutTests(text))).map(([path]) => path);
      if (!users.some((p) => basename(p) === file)) throw new Error(`roadmap page: ${name} (${id}) is not in ${file}; update LIBRARY_ONLY`);
      const other = users.filter((p) => basename(p) !== file);
      if (other.length) throw new Error(`roadmap page: ${name} (${id}) is now used in ${other[0]}; take it out of LIBRARY_ONLY`);
    }
  }
}

/** Reads every .rs file under a folder. Links are not followed (CWE-59). */
function rustFiles(dir) {
  const out = new Map();
  for (const e of readdirSync(dir, { withFileTypes: true, recursive: true })) {
    if (e.isFile() && e.name.endsWith('.rs')) { const p = join(e.parentPath, e.name); out.set(p.replace(/\\/g, '/'), readFileSync(p, 'utf8')); }
  }
  return out;
}

const badge = (s) => `<span class="status status-${ROW_STATUS[s][2]}" title="${escAttr(ROW_STATUS[s][1])}">${ROW_STATUS[s][0]}</span>`;

/** Counts of the rows by status, for the home page and the head of the Roadmap page. */
export function countRows(rows) {
  const n = { total: rows.length };
  for (const key of Object.keys(ROW_STATUS)) n[key] = rows.filter((r) => r.status === key).length;
  return n;
}

/** Reads the plan of a repository folder and checks the remarks against its sources. Throws when one does not fit. */
export function loadPlan(repoDir) {
  checkLibraryOnly(rustFiles(join(repoDir, 'crates')));
  const rows = parsePlan(readFileSync(join(repoDir, PLAN), 'utf8'));
  if (rows.length < 50) throw new Error('roadmap page: the plan has too few rows or changed its form');
  return rows;
}

/**
 * The status part of the Roadmap page.
 * @param {object[]} rows The result of loadPlan.
 * @param {string} planUrl Address of the rendered plan on this site, relative to the page.
 * @returns {string} HTML.
 */
export function planHtml(rows, planUrl) {
  const n = countRows(rows);
  const line = (r) => `<tr><td><code>${esc(r.id)}</code></td><td>${esc(r.text)}${r.note ? `<br><small>${esc(r.note)}</small>` : ''}</td><td>${badge(r.status)}</td></tr>`;
  const table = (list) => `<div class="table-wrap"><table class="fields">
  <thead><tr><th>Row</th><th>What it is</th><th>Status in the plan</th></tr></thead>
  <tbody>${list.map(line).join('\n')}</tbody>
</table></div>`;
  const notDone = rows.filter((r) => ['missed', 'partial', 'open'].includes(r.status));
  const groups = [...new Set(rows.map((r) => r.group))];
  return `
<div class="stats">
  <span class="stat"><b>${n.done}</b> rows marked built</span>
  <span class="stat"><b>${n.library}</b> built, not used yet</span>
  <span class="stat"><b>${n.missed}</b> built, goal missed</span>
  <span class="stat"><b>${n.partial}</b> partly done</span>
  <span class="stat"><b>${n.open}</b> open</span>
  <span class="stat"><b>${n.no}</b> not planned</span>
</div>

<h2>Still open, partly done, or built without reaching the goal</h2>
${table(notDone)}

<h2>Built, but nothing uses it yet</h2>
<p>These parts are library code with their own unit tests. No <code>nxdb</code> command, server route or other module calls them.</p>
${table(rows.filter((r) => r.status === 'library'))}

<h2>Marked as built</h2>
<p>A row says what the plan says. The <a href="${escAttr(planUrl)}">full plan</a> has the measurements, the files and the limits of each row.</p>
${groups.map((g) => { const list = rows.filter((r) => r.group === g && r.status === 'done'); return list.length ? `<h3>${esc(g)}</h3>\n${table(list)}` : ''; }).join('\n')}

<h2>Not planned</h2>
${table(rows.filter((r) => r.status === 'no'))}
`;
}
