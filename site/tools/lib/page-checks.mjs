/**
 * File: site/tools/lib/page-checks.mjs
 * Purpose: The rules for the hand-written pages of the documentation site (`site/content/**.page`) and for the drawn
 *          diagrams. The rules exist because earlier pages named commands, routes and numbers that did not exist. Used
 *          by check-pages.mjs (one page while writing), check.mjs (all pages before a merge) and pages.test.mjs.
 * Inputs:  the page files, the repository files they name, site/diagrams/*.failed. All read only.
 * Outputs: lists of problems. This file writes nothing.
 * Security controls:
 *   - CWE-1104 / NIST SP 800-53 SA-11 (honest claims): a page must have an "honest" box, may only name `nxdb` commands
 *     and flags that the program's help text has, and may not use words that promise more than was measured.
 *   - CWE-200: a private repository may not be named, and only loopback or example addresses may appear.
 *   - CWE-798: a long random-looking value after "token", "key" or "Bearer" is refused; examples use placeholders.
 *   - CWE-117: text taken from a mark file is cut and cleaned before it is printed.
 *   - CWE-1333: the patterns have no nested repeats; pages are at most 128 KiB (lib/pages.mjs).
 * Dependencies: Node.js built-in modules, lib/pages.mjs, lib/gen.mjs, ecosystem.mjs.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { hidePrivate } from '../ecosystem.mjs';
import { documentMap, loadPages, makePageRenderer } from './pages.mjs';
import { makeGenerators, usageEntries } from './gen.mjs';

/** Pages without the plain-words and honest-status boxes: lists and tables, not guides. */
const NO_BOXES = new Set(['learn/index.page', 'tutorials/index.page', 'examples/index.page', 'api/index.page', 'learn/credits.page']);

/** Words that promise more than a test can show, and other wording the pages avoid. */
const WORDING = [
  [/[—–]/, 'a long dash (use a comma, a full stop or brackets)'],
  [/\b(guarantee[sd]?|unbreakable|military-grade|bulletproof|state-of-the-art|cutting-edge|revolutionary|seamless(?:ly)?|blazing|world-class|game-?chang\w*|zero mocks)\b/i, 'wording that promises too much'],
  [/\b(certified|compliant)\b/i, 'a compliance claim (needs a formal assessment)'],
  [/\bNXDB-\d+/, 'a plan row id in the text (put it in code marks or leave it out)'],
];

/** The prose of a page: code blocks, code words and link targets removed. */
const strip = (body) => body.replace(/```[\s\S]*?```/g, '').replace(/`[^`\n]*`/g, '').replace(/\]\([^)\s]*\)/g, ']');

/**
 * Commands and flags of the `nxdb` program, from its help text.
 * @param {string} repoDir repository root
 * @returns {{words: Set<string>, flags: Set<string>}} first words after `nxdb`, and every flag
 */
export function knownCommands(repoDir) {
  const src = readFileSync(join(repoDir, 'crates/nxdb/src/bin/nxdb.rs'), 'utf8');
  const words = new Set(); const flags = new Set();
  for (const e of usageEntries(src)) for (const w of e.cmd.split(' ')[1].split('|')) words.add(w);
  // The program reads a few flags that its help text leaves out, so every flag literal in the source counts.
  for (const m of src.matchAll(/"(--[a-z][a-z0-9-]*)"/g)) flags.add(m[1]);
  for (const m of src.slice(src.indexOf('const USAGE'), src.indexOf('";', src.indexOf('const USAGE'))).matchAll(/--[a-z][a-z0-9-]*/g)) flags.add(m[0]);
  // Command families that live in other files keep their own flags there.
  for (const f of readdirSync(join(repoDir, 'crates/nxdb/src')).filter((n) => n.endsWith('.rs'))) {
    for (const m of readFileSync(join(repoDir, 'crates/nxdb/src', f), 'utf8').matchAll(/"(--[a-z][a-z0-9-]*)"/g)) flags.add(m[1]);
    for (const m of readFileSync(join(repoDir, 'crates/nxdb/src', f), 'utf8').matchAll(/^\s*"([a-z][a-z-]*)" => (?:return )?(?:crate::)?[a-z_]*(?:cli|run|cmd)/gm)) words.add(m[1]);
  }
  for (const m of src.matchAll(/^\s*"([a-z][a-z-]*)"(?: \| "([a-z][a-z-]*)")? =>/gm)) { words.add(m[1]); if (m[2]) words.add(m[2]); }
  return { words, flags };
}

/**
 * Problems in the text of one page.
 * @param {{file: string, body: string, meta: object}} page
 * @param {{words: Set<string>, flags: Set<string>}} known
 * @returns {string[]}
 */
export function textProblems(page, known) {
  const bad = []; const { body, meta, file } = page;
  const text = `${meta.title}\n${meta.description}\n${meta.status_note || ''}\n${strip(body)}`;
  for (const [re, why] of WORDING) { const m = re.exec(text); if (m) bad.push(`${why}: "${m[0]}"`); }
  if (hidePrivate(body) !== body) bad.push('names a private repository');
  if (!NO_BOXES.has(file)) {
    if (!/^:::plain/m.test(body)) bad.push('has no ":::plain" box (the subject in plain words)');
    if (!/^:::honest/m.test(body)) bad.push('has no ":::honest" box (what does not work or was not tried)');
    if (file.startsWith('learn/') && !meta.status) bad.push('has no status in its header');
    if (file.startsWith('learn/') && !body.includes('](repo:')) bad.push('links to no source file');
  }
  // Addresses: only this computer, reserved example names and public web links.
  for (const m of body.matchAll(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g)) {
    if (!/^(127\.0\.0\.1|0\.0\.0\.0|192\.0\.2\.\d+|198\.51\.100\.\d+|203\.0\.113\.\d+)$/.test(m[0])) bad.push(`network address ${m[0]} (use 127.0.0.1 or an example address)`);
  }
  // SECURITY: a value that looks like a real secret must not be published (CWE-798).
  const sec = /\b(?:token|secret|password|bearer|api[_-]?key)\b["']?\s*[:= ]\s*["']?([A-Za-z0-9+/_-]{32,})/i.exec(body);
  if (sec && !/PLACEHOLDER|EXAMPLE|PUT-A|YOUR/i.test(sec[1])) bad.push('holds a value that looks like a real token or key');
  // Commands: every `nxdb <word>` and every flag on such a line must exist in the program.
  const code = [...body.matchAll(/```[^\n]*\n([\s\S]*?)```/g)].map((m) => m[1].replace(/\\\n\s*/g, ' ')).join('\n') + '\n' + [...body.matchAll(/`(nxdb [^`\n]+)`/g)].map((m) => m[1]).join('\n');
  for (const line of code.split('\n')) {
    for (const part of line.split(/\s(?:\||&&|;)\s/)) {
      const m = /(?:^|[\s/$(])nxdb(?:\.exe)? ([a-z][a-z-]*)(.*)$/.exec(part); if (!m) continue;
      if (/^\s*#/.test(part)) continue;
      if (!known.words.has(m[1])) { bad.push(`command does not exist: nxdb ${m[1]}`); continue; }
      for (const f of m[2].replace(/"[^"]*"/g, '""').replace(/ #.*$/, '').matchAll(/(?:^|\s)(--[a-z][a-z0-9-]*)/g)) if (!known.flags.has(f[1])) bad.push(`flag does not exist: ${f[1]} (in: nxdb ${m[1]})`);
    }
  }
  const words = strip(body).split(/\s+/).filter((w) => /[a-z]/i.test(w)).length;
  if (words > 2200) bad.push(`${words} words: split the page`);
  return [...new Set(bad)];
}

/**
 * Checks pages: text rules, then a full render, so links, labs, documents, generators and math are checked too.
 * @param {{siteDir: string, repoDir: string, only?: string}} opts `only` is a page such as "learn/branch-router"
 * @returns {{checked: string[], problems: {file: string, msg: string}[]}}
 */
export function checkPages({ siteDir, repoDir, only = '' }) {
  const { pages } = loadPages(join(siteDir, 'content'));
  const problems = []; const known = knownCommands(repoDir); const docs = documentMap(repoDir);
  const byUrl = new Map(pages.map((p) => [p.url, p]));
  for (const l of JSON.parse(readFileSync(join(siteDir, 'tools', 'labs.json'), 'utf8'))) byUrl.set(`lab/${l.slug}.html`, { title: l.title || l.slug });
  for (const n of readdirSync(join(siteDir, 'assets/lab/specs'))) if (n.endsWith('.js')) byUrl.set(`lab/${n.slice(0, -3)}.html`, { title: n.slice(0, -3) });
  const facts = new Proxy({}, { get: () => 0, getOwnPropertyDescriptor: (_t, k) => (/^(labs\.count|docs\.count|bench\.files|tests\.rust|tools\.(store|body)|cli\.commands|build\.(commit|date)|plan\.[a-z_]+)$/.test(String(k)) ? { value: 0, configurable: true, enumerable: true } : undefined) });
  const docTitle = (src) => src;
  const render = makePageRenderer({ repoDir, repoUrl: 'https://github.com/x/y', docs, docTitle, facts, diagrams: new Map(), byUrl, failedDiagrams: new Set(),
    gen: makeGenerators({ repoDir, repoUrl: 'https://github.com/x/y', docs, docTitle, pages, credits: () => '' }) });
  const list = pages.filter((p) => !only || p.file === `${only}.page`);
  if (only && !list.length) problems.push({ file: only, msg: 'no such page' });
  for (const p of list) {
    for (const msg of textProblems(p, known)) problems.push({ file: p.file, msg });
    try {
      const { html } = render(p);
      // Links to other pages and files of this site.
      for (const m of html.matchAll(/(?:href|src)="([^"#?]+)[^"]*"/g)) {
        if (/^(https?:|mailto:)/.test(m[1])) continue;
        const url = join(p.url, '..', m[1]);
        // A new diagram is drawn by the next build; check.mjs then looks for the picture itself.
        if (/^diagrams\/[0-9a-f]{16}-(light|dark)\.svg$/.test(url)) continue;
        if (url.startsWith('reference/') ? [...docs.values(), 'reference/index.html'].includes(url) : byUrl.has(url) || existsSync(join(siteDir, url))) continue;
        problems.push({ file: p.file, msg: `link to a page that does not exist: ${m[1]}` });
      }
    } catch (err) { problems.push({ file: p.file, msg: String(err.message).replace(/^[a-z-]+\/[a-z0-9-]+\.page: /, '') }); }
  }
  return { checked: list.map((p) => p.file), problems };
}

/**
 * Diagrams that could not be drawn. The builder leaves `diagrams/<hash>.failed` beside such a diagram and the page
 * then shows its source text, which is a fault on a public page.
 * @param {string} siteDir site folder
 * @returns {{file: string, msg: string}[]}
 */
export function diagramProblems(siteDir) {
  const dir = join(siteDir, 'diagrams');
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((n) => /^[0-9a-f]{16}\.failed$/.test(n)).sort().map((n) => {
    // SECURITY: two lines, control characters removed, 240 characters (CWE-117).
    const note = readFileSync(join(dir, n), 'utf8').split('\n').slice(0, 2).join(' | ').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 240);
    return { file: `diagrams/${n}`, msg: `this diagram could not be drawn and shows as raw text: ${note}` };
  });
}
