#!/usr/bin/env node
/**
 * File: site/tools/browse.mjs
 * Purpose: Open the pages of this site in a real browser, once at desktop size and once at phone size, and report what
 *          a reader would trip over: errors in the console, files that do not load, a page wider than the screen,
 *          pictures that are missing or have no description, layout marks left in the text, a Visual Lab or
 *          step-by-step picture that does not work, and a search, menu or theme button that does nothing.
 *          `check.mjs` reads the files; this tool looks at the result. It is byte-identical in the four NEXUS
 *          documentation sites.
 *
 * Usage:   node site/tools/browse.mjs [--only <page>[,<page>...]] [--size desktop|phone|both] [--shots <folder>]
 *                                     [--live <engine|database|p2p|ide>] [--json]
 * Exit codes: 0 no problem; 1 at least one problem; 2 wrong usage or no browser found.
 *
 * Inputs:  the built files under site/ (served by serve.mjs on a free loopback port), or with --live the pages in the
 *          site map of one of the four public sites.
 * Outputs: one line per problem and a summary, or one JSON object with --json. With --shots one PNG per view.
 *
 * Trust boundary: the pages are code of this repository (or what was published from it) and run inside the browser's
 *          own sandbox rules with the site's Content-Security-Policy. What a page prints is data: it is shortened and
 *          stripped of control characters before it reaches the terminal.
 *
 * Security controls:
 *   - CWE-918: without --live the browser can resolve no host but 127.0.0.1; with --live it opens only addresses that
 *     start with the public address of the named site in ecosystem.json (a fixed list, https only).
 *   - CWE-829: a request to any other address is reported as a problem, because these sites load nothing from others.
 *     The one exception: a page under examples/apps/ may ask the engine on the reader's own computer (loopback).
 *   - CWE-22: page names must match a fixed pattern; picture names are built from the page name with only letters,
 *     digits and "_" left.
 *   - CWE-117: messages from pages are cut to 200 characters and lose their control characters.
 *   - CWE-400: 4 pages at a time, every page load and every wait has a time limit, and at most 5,000 pages. A public site
 *     (--live) gets one page at a time with a pause, and the tool stops when the host refuses (403 or 429) three times.
 *
 * Dependencies: Node standard library and Playwright. Playwright is a tool of the person who runs this command, found
 *          the same way lib/mermaid.mjs finds it; it is not a dependency of the site and nothing is downloaded.
 */

import { mkdirSync, readdirSync, realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ignored, siteServer } from './serve.mjs';

const TOOLS = dirname(fileURLToPath(import.meta.url));
const SITE = resolve(TOOLS, '..');
const require = createRequire(import.meta.url);

/** A page or folder of the site: "learn/credits.html", "lab/", "index.html". No "..", no absolute path. */
const PAGE = /^[a-z0-9][a-z0-9_-]*(?:\/[a-z0-9][a-z0-9_.-]*)*\/?$|^[a-z0-9][a-z0-9_-]*\.html$/i;
const MAX_PAGES = 5000;
const AT_ONCE = 4;
/** Loading may take this long before a page counts as broken (the first 3D scene compiles its shaders in software). */
const LOAD_MS = 45_000;
const LAB_MS = 25_000;
/** A public site gets one page at a time with this pause before it, because its host refuses a fast row of requests. */
const LIVE_PAUSE_MS = 2_000;
/** After this many refusals in a row the tool stops asking instead of pressing on. */
const LIVE_REFUSALS = 3;

export const USAGE = 'usage: node site/tools/browse.mjs [--only <page>[,<page>...]] [--size desktop|phone|both] [--shots <folder>] [--live engine|database|p2p|ide] [--json]';

/**
 * Read the command line.
 * @param {string[]} argv
 * @returns {{only: string[], sizes: string[], shots: string, live: string, json: boolean}}
 * @throws {Error} on an unknown option, a missing value or a value outside the allow-list (CWE-20)
 */
export function parseArgs(argv) {
  const out = { only: [], sizes: ['desktop', 'phone'], shots: '', live: '', json: false };
  for (let i = 0; i < argv.length; i++) {
    const name = argv[i];
    if (name === '--json') { out.json = true; continue; }
    if (!['--only', '--size', '--shots', '--live'].includes(name)) throw new Error(`unknown option ${tidy(name, 40)}`);
    const value = argv[++i];
    if (!value || value.startsWith('--')) throw new Error(`${name} needs a value`);
    if (name === '--only') {
      out.only = value.split(',').map((s) => s.trim()).filter(Boolean);
      const bad = out.only.find((s) => !PAGE.test(s) || s.includes('..'));
      if (bad !== undefined || !out.only.length) throw new Error(`--only takes pages or folders such as learn/credits.html or lab/, not ${tidy(bad ?? value, 60)}`);
    } else if (name === '--size') {
      if (!['desktop', 'phone', 'both'].includes(value)) throw new Error('--size is desktop, phone or both');
      out.sizes = value === 'both' ? ['desktop', 'phone'] : [value];
    } else if (name === '--shots') out.shots = resolve(value);
    else {
      if (!/^[a-z][a-z0-9]{1,15}$/.test(value)) throw new Error('--live takes engine, database, p2p or ide');
      out.live = value;
    }
  }
  return out;
}

/** Make text from a page safe to print: no control characters, no line breaks, not too long (CWE-117). */
export function tidy(text, max = 200) {
  const s = String(text).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ').trim();
  return s.length > max ? `${s.slice(0, max)}...` : s;
}

/**
 * List the pages of a built site.
 * @param {string} site  absolute path of the site folder
 * @returns {string[]} paths relative to the site, with "/", sorted; build inputs are left out
 */
export function listPages(site) {
  const isPrivate = ignored(site);
  const out = [];
  const walk = (rel) => {
    for (const d of readdirSync(join(site, rel), { withFileTypes: true })) {
      const at = rel ? `${rel}/${d.name}` : d.name;
      if (d.name.startsWith('.') || d.isSymbolicLink() || isPrivate(at)) continue;
      if (d.isDirectory()) walk(at); else if (d.name.endsWith('.html')) out.push(at);
    }
  };
  walk('');
  return out.sort();
}

/** Keep the pages named by --only: a page by its name, a folder by its beginning. */
export function pick(pages, only) {
  if (!only.length) return pages;
  return pages.filter((p) => only.some((o) => p === o || (o.endsWith('/') ? p.startsWith(o) : p.startsWith(`${o}/`) || p === `${o}.html`)));
}

/** Find Playwright and start Chromium. Throws an Error with a plain sentence when there is none. */
async function startBrowser(args, proxy) {
  const names = ['playwright', 'playwright-core'];
  if (process.env.APPDATA) for (const at of [['@playwright', 'mcp', 'node_modules', 'playwright'], ['playwright']]) names.push(join(process.env.APPDATA, 'npm', 'node_modules', ...at));
  let pw = null;
  for (const name of names) { try { pw = require(name); break; } catch { /* try the next place */ } }
  if (!pw) throw new Error('Playwright was not found. Install it once with: npm install --global playwright, then npx playwright install chromium');
  // SwiftShader draws the 3D scenes in software: no graphics card is used, so the screen of this computer is not touched.
  const options = { args: ['--use-angle=swiftshader', '--enable-unsafe-swiftshader', '--ignore-gpu-blocklist', ...args], ...(proxy ? { proxy } : {}) };
  let first;
  for (const extra of [{}, { channel: 'chrome' }, { channel: 'msedge' }]) {
    try { return { browser: await pw.chromium.launch({ ...options, ...extra }), devices: pw.devices }; } catch (err) { first ??= err; }
  }
  throw new Error(`the browser did not start: ${tidy(first.message.split('\n')[0])}`);
}

/** Runs inside the page: what is wrong with the page itself. */
function lookAtPage() {
  const width = document.documentElement.clientWidth;
  const over = document.documentElement.scrollWidth - width;
  const found = [];
  if (over > 0) {
    const wide = [];
    for (const el of document.querySelectorAll('body *')) {
      const box = el.getBoundingClientRect();
      if (box.right <= width + 1 || !box.width) continue;
      let up = el.parentElement; let boxed = false;
      // An element inside a box that scrolls by itself does not widen the page.
      while (up && up !== document.body) { if (/(auto|scroll|hidden|clip)/.test(getComputedStyle(up).overflowX)) { boxed = true; break; } up = up.parentElement; }
      if (!boxed && wide.length < 2) wide.push(`<${el.tagName.toLowerCase()}> ${(el.textContent || '').trim().slice(0, 40)}`);
    }
    found.push(['wide', `the page is ${over} px wider than the screen${wide.length ? `: ${wide.join(' / ')}` : ''}`]);
  }
  for (const img of document.images) {
    const src = (img.getAttribute('src') || '').slice(-80);
    if (img.complete && !img.naturalWidth && img.loading !== 'lazy') found.push(['picture', `the picture ${src} did not load`]);
    if (!img.hasAttribute('alt')) found.push(['picture', `the picture ${src} has no alt text`]);
  }
  const main = document.querySelector('main');
  if (!main) found.push(['page', 'there is no <main> element']);
  const heads = document.querySelectorAll('h1').length;
  if (heads !== 1) found.push(['page', `${heads} main headings (h1) instead of 1`]);
  if (!document.title.trim()) found.push(['page', 'the page has no title']);
  // Marks of the page format that the build should have turned into something. Code blocks may show them on purpose.
  const text = main ? [...main.querySelectorAll('p, li, td, h1, h2, h3, h4')].filter((n) => !n.closest('pre')).map((n) => { const c = n.cloneNode(true); c.querySelectorAll('code, pre').forEach((x) => x.remove()); return c.textContent; }).join('\n') : '';
  for (const mark of new Set((text.match(/^\s*:::+\s*\w+|^\s*```|\$\$|\*\*[A-Za-z][^*\n]{0,40}\*\*|\{\{[a-z_.-]+\}\}/gm) || []).slice(0, 3))) found.push(['marks', `layout mark left in the text: ${mark.trim()}`]);
  return found;
}

/** Runs inside the page: every step of every step-by-step picture (IDE site). */
function lookAtFlows() {
  const found = [];
  for (const panel of document.querySelectorAll('[data-viz-flow]')) {
    const id = panel.getAttribute('data-viz-flow');
    const svg = panel.querySelector('svg.viz-svg');
    if (!svg) { found.push(`${id}: no picture`); continue; }
    for (const group of svg.querySelectorAll('.viz-node-group')) {
      const rect = group.querySelector('rect').getBBox();
      for (const t of group.querySelectorAll('text')) { const b = t.getBBox(); if (b.x + b.width > rect.x + rect.width + 0.5) found.push(`${id}: text runs out of its box: ${t.textContent}`); }
    }
    const buttons = [...panel.querySelectorAll('.viz-stage-btn')]; const seen = new Set();
    const words = () => [...panel.querySelectorAll('[data-viz-steps] > li')].filter((n) => n.getClientRects().length).map((n) => n.textContent).join('|');
    for (const b of buttons) { b.click(); seen.add(words()); if (b.getAttribute('aria-pressed') !== 'true') found.push(`${id}: a step button does nothing`); }
    if (!buttons.length || seen.size !== buttons.length) found.push(`${id}: ${seen.size} different texts for ${buttons.length} steps`);
    if (buttons[0]) buttons[0].click();
  }
  return found.slice(0, 20);
}

/** Runs inside the page: one view of a Visual Lab, in every case and at both ends of every slider. */
async function lookAtLab() {
  const host = document.querySelector('[data-lab-scene]'); const player = host.labPlayer; const found = new Set();
  const cases = player.def && player.def.modes ? player.def.modes.options.map((m) => m.id) : [player.mode];
  const look = async (where) => {
    for (const t of [0, player.total]) {
      player.seek(t); player.frame(true);
      await new Promise((ok) => { requestAnimationFrame(() => ok()); });
      const stage = (host.querySelector('.lab-stage') || host).getBoundingClientRect();
      const labels = [...host.querySelectorAll('.lab-label')].filter((n) => !n.hidden).map((n) => ({ text: n.textContent, box: n.getBoundingClientRect() }));
      labels.forEach(({ text, box }, i) => {
        if (box.left < stage.left - 1 || box.right > stage.right + 1 || box.top < stage.top - 1 || box.bottom > stage.bottom + 1) found.add(`${where}: a label is cut off: ${text}`);
        for (const other of labels.slice(i + 1)) if (box.left < other.box.right - 1 && other.box.left < box.right - 1 && box.top < other.box.bottom - 1 && other.box.top < box.bottom - 1) found.add(`${where}: labels overlap: ${text} / ${other.text}`);
      });
      const panel = host.querySelector('.lab-panel');
      if (panel && /model/i.test(panel.innerText) && /could not|not available|failed to/i.test(panel.innerText)) found.add(`${where}: the panel says that the model failed`);
    }
    const over = document.documentElement.scrollWidth - document.documentElement.clientWidth;
    if (over > 0) found.add(`${where}: the page gets ${over} px wider than the screen`);
  };
  for (const m of cases) { player.mode = m; player.rebuild(); await look(m || 'start'); }
  const start = { ...player.params };
  for (const p of player.def.params || []) for (const v of [p.min, p.max]) { Object.assign(player.params, start, { [p.id]: v }); player.rebuild(); await look(`${p.id} = ${v}`); }
  Object.assign(player.params, start); [player.mode] = cases; player.rebuild(); player.seek(player.total); player.frame(true);
  if (!player.steps || !player.steps.length) found.add('the scene has no steps');
  return [...found].slice(0, 8);
}

/** Use the controls every page shares, once per size: search, menu, theme. */
async function useControls(page, add) {
  const theme = page.locator('[data-theme-toggle]').first();
  if (await theme.count()) {
    const now = () => page.evaluate(() => document.documentElement.dataset.theme || '');
    const before = await now(); await theme.click();
    if (await now() === before) add('controls', 'the theme button changes nothing');
    await theme.click();
  }
  const menu = page.locator('.nav-toggle').first();
  if (await menu.count() && await menu.isVisible()) {
    await menu.click();
    if (!await page.locator('#primary a').first().isVisible()) add('controls', 'the menu button does not open the menu');
    await menu.click();
  }
  const search = page.locator('[data-search-open]').first();
  if (!await search.count()) { add('controls', 'there is no search button'); return; }
  // Look for a page by its own title: it has to be among the answers.
  const entry = await page.evaluate(async () => { const r = await fetch(new URL('assets/search-index.json', document.baseURI)); const all = r.ok ? await r.json() : []; const e = all[Math.floor(all.length / 2)]; return e ? { title: e.t, address: e.u } : null; });
  if (!entry) { add('controls', 'the search index is empty or did not load'); return; }
  await search.click();
  await page.locator('#search-input').fill(entry.title);
  const hit = page.locator('#search-results a').filter({ hasText: entry.title }).first();
  try { await hit.waitFor({ state: 'visible', timeout: 5000 }); } catch { add('controls', `search does not find the page "${entry.title}" by its title`); }
  await page.keyboard.press('Escape');
}

/**
 * Open pages and collect the problems.
 * @param {object} o
 * @param {string} [o.site]     site folder, default this one
 * @param {string[]} [o.only]   pages or folders, default all
 * @param {string[]} [o.sizes]  'desktop', 'phone'
 * @param {string} [o.live]     id of a public site instead of the local files
 * @param {string} [o.shots]    folder for pictures
 * @param {(line: string) => void} [o.note]  called with progress lines
 * @returns {Promise<{pages: number, views: number, labs: number, stopped: string, problems: Array<{page: string, size: string, kind: string, msg: string}>}>}
 */
export async function browse({ site = SITE, only = [], sizes = ['desktop', 'phone'], live = '', shots = '', note = () => {} } = {}) {
  let server = null; let base; let args; let proxy = null;
  if (live) {
    // SECURITY: the address comes from the checked list of the four sites, never from the command line (CWE-918).
    const { loadEcosystem } = await import('./ecosystem.mjs');
    const known = loadEcosystem().sites.find((s) => s.id === live);
    if (!known) throw new Error('--live takes engine, database, p2p or ide');
    base = known.docs; args = [];
    const via = process.env.HTTPS_PROXY || process.env.https_proxy;
    if (via) proxy = { server: via };
  } else {
    server = siteServer(site);
    await new Promise((ok, no) => { server.once('error', no); server.listen(0, '127.0.0.1', ok); });
    base = `http://127.0.0.1:${server.address().port}/`;
    // SECURITY: the browser cannot find any other host, so a page can neither load nor send anything (NIST SC-7).
    args = ['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'];
  }
  const problems = []; let refused = 0; let stopped = ''; let views = 0; let labs = 0; let browser = null; let pages = [];
  try {
    const started = await startBrowser(args, proxy); browser = started.browser;
    if (live) {
      const page = await browser.newPage();
      const answer = await page.request.get(`${base}sitemap.xml`, { timeout: LOAD_MS });
      if (!answer.ok()) throw new Error(`${base}sitemap.xml answered ${answer.status()}`);
      pages = [...(await answer.text()).matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]).filter((u) => u.startsWith(base)).map((u) => { const p = u.slice(base.length); return !p || p.endsWith('/') ? `${p}index.html` : p; });
      await page.close();
    } else pages = listPages(site);
    pages = pick(pages, only).slice(0, MAX_PAGES);
    if (!pages.length) throw new Error('no page has that name');
    if (shots) mkdirSync(shots, { recursive: true });
    for (const size of sizes) {
      const context = await browser.newContext(size === 'phone' ? { ...started.devices['iPhone 13'], deviceScaleFactor: 1 } : { viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
      let next = 0;
      const worker = async () => {
        while (next < pages.length && !stopped) {
          if (live) await new Promise((ok) => { setTimeout(ok, LIVE_PAUSE_MS); });
          const before = problems.length;            // used with --live only, where one page is open at a time
          const name = pages[next++]; const page = await context.newPage(); const said = new Set();
          const add = (kind, msg) => { const line = tidy(msg); if (said.has(line) || said.size > 20) return; said.add(line); problems.push({ page: name, size, kind, msg: line }); };
          // The example apps talk to an engine on the reader's own computer, and here none is running. Nothing else may.
          const ownEngine = (url) => name.startsWith('examples/apps/') && /^http:\/\/(127\.0\.0\.1|localhost):\d{2,5}\//.test(url);
          page.on('console', (m) => { if (m.type() === 'error' && !(ownEngine(m.location().url) && /ERR_CONNECTION_REFUSED/.test(m.text()))) add('console', m.text()); });
          page.on('pageerror', (e) => add('console', e));
          page.on('response', (r) => { if (r.status() >= 400) add('request', `${r.status()} for ${r.url()}`); });
          page.on('request', (r) => { if (!r.url().startsWith(base) && !/^(data|blob|about):/.test(r.url()) && !ownEngine(r.url())) add('outside', `the page asks another address: ${r.url()}`); });
          try {
            const answer = await page.goto(base + name.replace(/(^|\/)index\.html$/, '$1'), { waitUntil: 'load', timeout: LOAD_MS });
            if (live && answer && [403, 429].includes(answer.status())) {
              // The host refused the visit. That says nothing about the page, so the page gets one line and no other check.
              problems.length = before; problems.push({ page: name, size, kind: 'refused', msg: `the host answered ${answer.status()}, the page was not looked at` });
              if (++refused >= LIVE_REFUSALS) stopped = `the host refused ${refused} pages in a row; stopped after ${views + 1} views, wait some minutes and go on with --only`;
              await page.close(); views++; continue;
            }
            refused = 0;
            await page.waitForTimeout(250);          // the shared script and lazy parts get a moment to run
            for (const [kind, msg] of await page.evaluate(lookAtPage)) add(kind, msg);
            for (const msg of await page.evaluate(lookAtFlows)) add('steps', msg);
            const engines = await page.evaluate(() => { const h = document.querySelector('[data-lab-scene]'); if (!h || document.querySelectorAll('[data-lab-scene]').length > 1) return []; h.scrollIntoView({ block: 'center' }); return ['claude', 'gemini']; });
            if (engines.length) labs++;
            for (const engine of engines) {
              try {
                await page.waitForFunction(() => document.querySelector('[data-lab-scene]').dataset.labEngine, null, { timeout: LAB_MS });
                const there = await page.evaluate((e) => { const h = document.querySelector('[data-lab-scene]'); const b = document.querySelector(`.lab-sw-btn[data-engine="${e}"]`); if (b) b.click(); return Boolean(b) || h.dataset.labEngine === e; }, engine);
                if (!there) continue;                 // a lab with one view only
                await page.waitForFunction((e) => { const h = document.querySelector('[data-lab-scene]'); return h.dataset.labEngine === e && h.labPlayer && h.labPlayer.steps && h.labPlayer.steps.length; }, engine, { timeout: LAB_MS });
                for (const msg of await page.evaluate(lookAtLab)) add('lab', `${engine} view, ${msg}`);
              } catch (err) { add('lab', `${engine} view does not run: ${err.message.split('\n')[0]}`); }
            }
            if (name === 'index.html') await useControls(page, add);
            // SECURITY: the picture's name holds only letters, digits and "_" (CWE-22).
            if (shots) await page.screenshot({ path: join(shots, `${name.replace(/\.html$/, '').replace(/[^a-z0-9]+/gi, '_')}.${size}.png`), fullPage: true });
          } catch (err) { add('page', `could not be opened: ${err.message.split('\n')[0]}`); }
          await page.close(); views++;
          if (views % 100 === 0) note(`${views} of ${pages.length * sizes.length} views done`);
        }
      };
      await Promise.all(Array.from({ length: live ? 1 : AT_ONCE }, worker));
      await context.close();
    }
  } finally {
    if (browser) await browser.close();
    if (server) { server.closeAllConnections(); server.close(); }
  }
  problems.sort((a, b) => a.page.localeCompare(b.page) || a.size.localeCompare(b.size));
  return { pages: pages.length, views, labs, stopped, problems };
}

/** Command line. */
async function main() {
  let opt;
  try { opt = parseArgs(process.argv.slice(2)); } catch (err) { console.error(`browse: ${err.message}\n${USAGE}`); process.exitCode = 2; return; }
  let result;
  try { result = await browse({ ...opt, note: (line) => { if (!opt.json) console.error(`browse: ${line}`); } }); } catch (err) { console.error(`browse: ${tidy(err.message)}`); process.exitCode = 2; return; }
  if (opt.json) console.log(JSON.stringify(result, null, 2));
  else {
    for (const p of result.problems) console.log(`${p.page} [${p.size}] ${p.kind}: ${p.msg}`);
    if (result.stopped) console.log(`browse: ${result.stopped}`);
    console.log(`browse: ${result.pages} pages, ${result.views} views (${opt.sizes.join(' and ')}), ${result.labs} of them with a Visual Lab, ${result.problems.length} problem${result.problems.length === 1 ? '' : 's'}`);
  }
  process.exitCode = result.problems.length ? 1 : 0;
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) await main();
