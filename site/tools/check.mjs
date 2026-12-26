#!/usr/bin/env node
/**
 * File: site/tools/check.mjs
 * Purpose: Validates internal links, assets, search index presence, duplicate lab links,
 *          and strict CSP compliance (zero inline scripts, zero inline style attributes,
 *          zero inline event handlers) across the generated NEXUS Database Vercel site.
 *          It also checks the links to the other NEXUS sites against tools/ecosystem.json
 *          (this site keeps the pages it promises, links only to pages the other sites
 *          promise, never links to a private repository) and that vercel.json still sends
 *          the strict Content-Security-Policy.
 *          It also runs the Visual Lab checks from tools/labs.mjs (every lab's model, worked
 *          examples and cited source files), the rules for the hand-written pages and a check that
 *          every diagram was drawn (both from tools/lib/page-checks.mjs).
 * Inputs:  the built files under site/, the page sources and the repository files they name (read only).
 *          Nothing is fetched from the network. Needs `npm ci --ignore-scripts` in site/tools once.
 * Security: read only; the header assertions keep a later edit from quietly loosening the
 *          policy the pages are written for (CWE-693, CWE-1021).
 * Exit codes: 0 no problem; 1 at least one problem.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkEcosystem } from './ecosystem.mjs';
import { checkLabs } from './labs.mjs';
import { checkPages, diagramProblems } from './lib/page-checks.mjs';

const SITE_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const htmlFiles = [];

function walk(dir) {
  for (const name of readdirSync(dir)) {
    if (name === 'tools' || name === 'node_modules' || name === '.vercel') continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walk(p);
    else if (name.endsWith('.html')) htmlFiles.push(p);
  }
}

walk(SITE_DIR);
let errors = 0;
let checkedLinks = 0;

if (!existsSync(join(SITE_DIR, 'assets/search-index.json'))) {
  console.error('Missing assets/search-index.json');
  errors += 1;
}

for (const file of htmlFiles) {
  const html = readFileSync(file, 'utf8');
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) {
    console.error(`CSP error: inline <script> in ${file}`);
    errors += 1;
  }
  if (/<style\b/i.test(html)) {
    console.error(`CSP error: inline <style> tag in ${file}`);
    errors += 1;
  }
  if (/\son[a-z]+\s*=/i.test(html) || /\sstyle\s*=/i.test(html)) {
    console.error(`CSP error: inline event handler or style attribute in ${file}`);
    errors += 1;
  }
  for (const m of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
    const target = m[1];
    if (/^(?:https?:|mailto:|data:|#)/.test(target)) continue;
    const clean = target.split('#')[0].split('?')[0];
    if (!clean) continue;
    let resolved = resolve(dirname(file), clean);
    checkedLinks += 1;
    if (existsSync(resolved) && statSync(resolved).isDirectory()) {
      resolved = join(resolved, 'index.html');
    }
    if (!existsSync(resolved)) {
      console.error(`Broken link/asset in ${file}: ${target} -> ${resolved}`);
      errors += 1;
    }
  }
}

// Verify zero duplicate card links on lab/index.html
const labIdx = join(SITE_DIR, 'lab/index.html');
if (existsSync(labIdx)) {
  const html = readFileSync(labIdx, 'utf8');
  const cardHrefs = [...html.matchAll(/class="card[^"]*"[^>]*href="([^"]+)"/g)].map((m) => m[1]);
  const uniq = new Set(cardHrefs);
  if (cardHrefs.length !== uniq.size) {
    console.error(`Duplicate lab cards on lab/index.html: ${cardHrefs.length} total vs ${uniq.size} unique`);
    errors += 1;
  }
}

// Visual Lab specs: shape, worked examples, live sliders and cases, generated scene files, and every cited
// source file and name present in this repository (see labs.mjs). LAB_STRICT also refuses a lab that has no
// spec: until 2026-12-26 such labs were drawn by two generic engines, which showed made-up numbers.
// SECURITY: a lab that cites code which does not exist, or whose model breaks, fails the build (SSDF PW.7).
const LAB_STRICT = true;
const labs = await checkLabs({ siteDir: SITE_DIR, repoDir: resolve(SITE_DIR, '..'), strict: LAB_STRICT });
for (const p of labs.problems) {
  console.error(`Lab ${p.lab}: ${p.message}`);
  errors += 1;
}

// Hand-written pages: every command, flag, link, constant and quoted measurement must exist (page-checks.mjs).
// SECURITY: this also refuses a private name, a non-example address and a value that looks like a key (CWE-200, CWE-798).
for (const p of checkPages({ siteDir: SITE_DIR, repoDir: resolve(SITE_DIR, '..') }).problems) {
  console.error(`Page ${p.file}: ${p.msg}`);
  errors += 1;
}
// A diagram that could not be drawn shows its source text on the page, so it counts as a fault.
for (const p of diagramProblems(SITE_DIR)) {
  console.error(`Diagram ${p.file}: ${p.msg}`);
  errors += 1;
}

// Links to the other NEXUS sites follow the shared manifest. SECURITY: a bad manifest throws and stops the check.
const eco = checkEcosystem(SITE_DIR, 'database');
for (const p of eco.problems) {
  console.error(`Ecosystem: ${p.file}: ${p.msg}`);
  errors += 1;
}

// Response headers: the pages are written for `script-src 'self'; style-src 'self'; connect-src 'self'`.
{
  const vercel = JSON.parse(readFileSync(join(SITE_DIR, 'vercel.json'), 'utf8'));
  const base = (vercel.headers || []).find((h) => h.source === '/(.*)');
  const csp = base && (base.headers.find((h) => h.key === 'Content-Security-Policy') || {}).value;
  const fail = (msg) => { console.error(`Headers: vercel.json: ${msg}`); errors += 1; };
  if (!csp) fail('no Content-Security-Policy for /(.*)');
  else {
    const dir = (name) => (csp.split(';').map((s) => s.trim()).find((s) => s.startsWith(`${name} `)) || '').slice(name.length + 1).split(/\s+/).filter(Boolean);
    // SECURITY: these assertions keep a later edit from quietly loosening the policy.
    if (dir('script-src').join(' ') !== "'self'") fail(`script-src must be 'self' only, found: ${dir('script-src').join(' ')}`);
    if (dir('style-src').join(' ') !== "'self'") fail(`style-src must be 'self' only, found: ${dir('style-src').join(' ')}`);
    // No page talks to another address. The two old example apps called a local `nxdb serve`, which answers no page
    // of another origin (it sends no CORS headers), so the loopback entries they needed are gone.
    if (dir('connect-src').join(' ') !== "'self'") fail(`connect-src must be 'self' only, found: ${dir('connect-src').join(' ')}`);
    if (!dir('frame-ancestors').includes("'none'")) fail("frame-ancestors must be 'none' for pages");
  }
  // SECURITY: a rule for a sub-folder may only be stricter: today the diagram files are the one place with a rule of
  // their own, and it allows no script and no connection at all (CWE-693).
  for (const h of (vercel.headers || []).filter((x) => x !== base)) {
    const own = (h.headers.find((x) => x.key === 'Content-Security-Policy') || {}).value;
    if (own && !own.startsWith("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")) fail(`${h.source} loosens the Content-Security-Policy`);
    if (h.headers.some((x) => x.key === 'X-Frame-Options' && x.value !== 'DENY')) fail(`${h.source} allows framing`);
  }
}

if (errors > 0) {
  console.error(`FAILED: ${errors} problem(s) found`);
  process.exit(1);
}
console.log(`checked ${htmlFiles.length} pages, ${checkedLinks} internal links/assets: no problems`);
