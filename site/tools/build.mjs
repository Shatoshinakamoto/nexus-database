#!/usr/bin/env node
/**
 * File: site/tools/build.mjs
 * Purpose: Builds the public documentation site of NEXUS Database (`nxdb`) as plain HTML files under site/. The sources
 *          are: pages written by hand (site/content, lib/pages.mjs), the repository's own documents (docs/, README.md,
 *          CLAUDE.md), the Visual Labs (labs.mjs), the plan (roadmap.mjs) and the home page (home.mjs). It also writes
 *          the search index, the site map and the diagram pictures (lib/mermaid.mjs).
 * Inputs:  files of this repository only; `git` for the commit id and date. Nothing is fetched from the network.
 * Outputs: site/<section>/*.html, site/assets/search-index.json, site/sitemap.xml, site/diagrams/*.svg.
 * Security:
 *   - CWE-79: repository Markdown renders with `html: false`; all attributes/titles escaped.
 *   - Strict CSP (`script-src 'self'; style-src 'self'`): zero inline `<script>`, zero
 *     `<style>`, zero `style="..."`, zero inline event handlers; math renders to MathML.
 *   - CWE-200: every page and the search index are written through hidePrivate() (ecosystem.mjs), so the name of a
 *     private repository in a source document does not reach the public site.
 *   - CWE-754 (fail closed): an unknown fact, a broken link in a page, a figure that left its study or a page without a
 *     title stops the build. CWE-78: `git` is started without a shell and with fixed arguments.
 * Dependencies: the pinned packages in site/tools/package.json (`npm ci` in site/tools), build time only.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, posix, relative, resolve } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { loadEcosystem, ecoBar, ecoFooter, ecoHome, ecoCredits, hidePrivate } from './ecosystem.mjs';
import { loadPlan, countRows, planHtml, LIBRARY_ONLY } from './roadmap.mjs';
import { homeHtml, checkMeasured, countRustTests } from './home.mjs';
import { loadSpecs, writeWrappers, labPageData } from './labs.mjs';
import { validateSpec } from '../assets/lab/studio-model.js';
import { esc, escAttr, highlight, makeRenderer, slugify } from './lib/md.mjs';
import { failedDiagrams, renderDiagrams } from './lib/mermaid.mjs';
import { documentMap, loadPages, makePageRenderer } from './lib/pages.mjs';
import { bodyTools, makeGenerators, storeTools, usageEntries } from './lib/gen.mjs';

const TOOLS_DIR = dirname(fileURLToPath(import.meta.url));
const SITE_DIR = resolve(TOOLS_DIR, '..');
const REPO_DIR = resolve(SITE_DIR, '..');
const REPO_URL = 'https://github.com/Shatoshinakamoto/nexus-database';
const SITE_ORIGIN = 'https://nexus-database-docs.vercel.app';

const LABS = JSON.parse(readFileSync(join(TOOLS_DIR, 'labs.json'), 'utf8'));

// Visual Lab specs (site/assets/lab/specs/<id>.js): one file per lab holds its words, its sliders and a model
// taken from the real source code. The two scene files of each lab are generated from it here, and the lab's
// page text below comes from it too, so the page, both views and the checker (check-labs.mjs) cannot disagree.
// SECURITY: only spec files with an allow-listed name are loaded (CWE-22, see labs.mjs); a spec that fails the
// shape rules is ignored here and reported by check-labs.mjs, which check.mjs runs and fails on.
writeWrappers(SITE_DIR);
const LAB_SPECS = new Map();
for (const entry of await loadSpecs(SITE_DIR)) {
  if (entry.spec && validateSpec(entry.spec).length === 0) LAB_SPECS.set(entry.id, labPageData(entry.spec, REPO_URL));
}

let BUILD_COMMIT = 'HEAD';
try {
  BUILD_COMMIT = execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: REPO_DIR, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim() || 'HEAD';
} catch { /* fallback */ }
// The build date is the date of the commit the site is built from, so a rebuild of the same commit gives the same
// pages and the date can never fall behind the content (it used to be a fixed string that went stale).
let BUILD_DATE = 'unknown date';
try {
  const d = execFileSync('git', ['log', '-1', '--format=%cs', 'HEAD'], { cwd: REPO_DIR, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
  // SECURITY: only a plain date is accepted from the command output before it is printed on pages (CWE-20).
  if (/^\d{4}-\d{2}-\d{2}$/.test(d)) BUILD_DATE = d;
} catch { /* keep the fallback */ }

/** The shared list of public NEXUS sites (validated on load); this site's id in it is `database`. */
const ECO = loadEcosystem();
const ECO_ID = 'database';

const SITE_CFG = {
  name: 'NEXUS Database',
  description: 'NEXUS Database (nxdb) keeps documents, language models and the memory of agents in partition files, reads only the files a question needs and checks every block it reads against a hash.',
  repo: REPO_URL,
  nav: [
    { title: 'Learn', url: 'learn/index.html', match: 'learn' },
    { title: 'Tutorials', url: 'tutorials/index.html', match: 'tutorials' },
    { title: 'Examples', url: 'examples/index.html', match: 'examples' },
    { title: 'Visual Lab', url: 'lab/index.html', match: 'lab' },
    { title: 'API', url: 'api/index.html', match: 'api' },
    { title: 'Benchmarks', url: 'benchmarks/index.html', match: 'benchmarks' },
    { title: 'TestHistory', url: 'test-history/index.html', match: 'test-history' },
    { title: 'Reference', url: 'reference/index.html', match: 'reference' },
    { title: 'Roadmap', url: 'roadmap/index.html', match: 'roadmap' },
  ],
};

function stripTags(html) {
  return String(html ?? '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}
function rootOf(url) {
  const depth = url.split('/').length - 1;
  return depth === 0 ? '' : '../'.repeat(depth);
}
function codeBlock(code, lang = 'sh', title = '') {
  const label = title || lang || 'code';
  // Same markup as the NEXUS Engine site, so the shared style sheet and copy button fit (assets/site.css, site.js).
  return `<div class="code" data-lang="${escAttr(lang)}" data-title="${escAttr(label)}">` +
    (title ? `<div class="code-title">${esc(title)}</div>` : '') +
    `<button class="copy" type="button" data-copy aria-label="Copy code">Copy</button>` +
    `<pre><code class="hljs">${highlight(code.trim(), lang)}</code></pre></div>`;
}
function callout(kind, title, bodyHtml) {
  return `<aside class="callout ${escAttr(kind)}"><p class="callout-title">${esc(title)}</p><div class="callout-body">${bodyHtml}</div></aside>`;
}

// Group all 56 Visual Labs into 7 clear domain categories (zero duplicates!)
function classifyLab(l) {
  const s = l.slug;
  if (/physics|windisk|probe|tier-planner|batched-reads|wear-ledger|partition-cache|fast-open/.test(s)) {
    return 'Storage Physics, Tiers & Wear';
  }
  if (/router|sketch|temperature|escalation|lookup-bench/.test(s)) {
    return 'Branch Routing, Sketches & Escalation';
  }
  if (/merkle|ed25519|catalog|commit-journal|teach-forget|compaction|lazy-|flat-remember|research-cache/.test(s)) {
    return 'Partitions, Merkle Integrity & Commit Journal';
  }
  if (/composer|chat-hook|plain-questions|long-doc|dbpedia|oneshot|code-graph/.test(s)) {
    return 'Focal Composer, Retrieval & Benchmarks';
  }
  if (/child-safety|guard|safeguard/.test(s)) {
    return 'Locked Child-Safety & Trainable Guards';
  }
  if (/model-schema|twil|moe-expert|polyglot|triangle|snapshot-server|mcp-server|runtime-http/.test(s)) {
    return 'Model Schema (NXDB-60), TwIL-8B, MCP & HTTP';
  }
  return 'Embodied AI Faculties (NXDB-58.*)';
}

const LAB_GROUP_ORDER = [
  'Storage Physics, Tiers & Wear',
  'Branch Routing, Sketches & Escalation',
  'Partitions, Merkle Integrity & Commit Journal',
  'Focal Composer, Retrieval & Benchmarks',
  'Locked Child-Safety & Trainable Guards',
  'Model Schema (NXDB-60), TwIL-8B, MCP & HTTP',
  'Embodied AI Faculties (NXDB-58.*)',
];

// Deduplicate LABS defensively by slug while preserving order
const seenLabSlugs = new Set();
const UNIQUE_LABS = [];
// A lab that has a spec takes its title, summary and formula from the spec; labs.json only keeps the order.
const labEntry = (l) => {
  const page = LAB_SPECS.get(l.slug) || null;
  return { ...l, ...(page ? { title: page.title, desc: page.summary, formula: page.formula } : {}), page, group: classifyLab(l) };
};
for (const l of LABS) {
  if (seenLabSlugs.has(l.slug)) continue;
  seenLabSlugs.add(l.slug);
  UNIQUE_LABS.push(labEntry(l));
}
// A spec with no row in labs.json is a new lab: it is listed after the others.
for (const slug of LAB_SPECS.keys()) {
  if (!seenLabSlugs.has(slug)) { seenLabSlugs.add(slug); UNIQUE_LABS.push(labEntry({ slug })); }
}

// Every Markdown document of the repository and the address of its page (lib/pages.mjs).
const DOC_URL_MAP = documentMap(REPO_DIR);
const REPO_DOC_SOURCES = [...DOC_URL_MAP.keys()];

// Repository documents: strict (`html: false`, CWE-79), math only where it typesets, bare web addresses become links.
const mdDoc = makeRenderer({ html: false, math: 'tolerant', linkify: true });
const DIAGRAM_DIR = join(SITE_DIR, 'diagrams');
/** Source of every diagram on the site (hash of the source -> source), filled while pages are rendered. */
const DIAGRAMS = new Map();
/** Diagrams that could not be drawn; their pages show the source text and check.mjs fails. */
let FAILED = failedDiagrams(DIAGRAM_DIR);

/**
 * Renders one repository document.
 * @param {string} mdText the document
 * @param {string} srcPath its path in the repository
 * @param {string} pageUrl address of its page on this site
 * @returns {{title:string, description:string, html:string, toc:object[], plain:string, diagrams:string[]}}
 */
function renderRepoMarkdown(mdText, srcPath, pageUrl) {
  const env = {
    root: rootOf(pageUrl), failedDiagrams: FAILED,
    // A link to another document opens its page here; a link to any other file opens it on GitHub.
    resolveLink(href) {
      if (!href || href.startsWith('#')) return { href: href || '#' };
      if (/^(https?:|mailto:)/i.test(href)) return { href, external: true };
      // SECURITY: a document cannot link to another scheme such as javascript: (CWE-79).
      if (/^[a-z][a-z0-9+.-]*:/i.test(href)) return { href: '#' };
      const [pathPart, hashPart] = href.split('#'); const hash = hashPart ? `#${hashPart}` : '';
      const target = posix.normalize(posix.join(posix.dirname(srcPath), pathPart)).replace(/^\.\//, '').replace(/\/$/, '');
      const site = DOC_URL_MAP.get(target) || DOC_URL_MAP.get(posix.join(target, 'README.md')) ||
        (target === 'docs/research/perspectives' ? DOC_URL_MAP.get('docs/research/perspectives/01-ask-inventory.md') : undefined);
      if (site) return { href: (posix.relative(posix.dirname(pageUrl), site) || posix.basename(site)) + hash };
      const clean = target.replace(/^(\.\.\/)+/, '');
      const isDir = existsSync(join(REPO_DIR, clean)) && statSync(join(REPO_DIR, clean)).isDirectory();
      return { href: `${REPO_URL}/${isDir ? 'tree' : 'blob'}/main/${clean}${hash}`, external: true, source: true };
    },
    // Pictures are not copied to the site; the renderer prints their description instead.
    resolveImage: () => null,
  };
  const html = mdDoc.render(mdText, env);
  for (const [h, c] of env.mermaid) DIAGRAMS.set(h, c);
  const h1 = mdText.match(/^#\s+(.+)$/m);
  const title = h1 ? h1[1].replace(/`/g, '').trim() : posix.basename(srcPath, '.md');
  const plain = stripTags(html);
  return { title, description: plain.slice(0, 180) + (plain.length > 180 ? '…' : ''), html, toc: env.toc, plain, diagrams: [...env.mermaid.keys()] };
}

// Collect TOC from hand-authored HTML strings and ensure every h2/h3 has an id
function enrichHandHtml(rawHtml) {
  const toc = [];
  const seen = new Map();
  const html = rawHtml.replace(/<(h[23])(?:\s+id="([^"]+)")?>([\s\S]*?)<\/\1>/gi, (_, tag, existingId, inner) => {
    const level = Number(tag.slice(1));
    const text = stripTags(inner);
    const id = existingId || slugify(text, seen);
    if (existingId) seen.set(existingId, (seen.get(existingId) || 0) + 1);
    toc.push({ level, id, text });
    return `<${tag} id="${escAttr(id)}">${inner}</${tag}>`;
  });
  return { html, toc };
}

// Exact shell frame matching nexus-engine/site/tools/lib/shell.mjs
const ICON = {
  search: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
  theme: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z"/></svg>',
  menu: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>',
};

function renderSidebar(groups, current, root) {
  if (!groups || !groups.length) return '';
  const parts = groups.map((g) => {
    if (!g.items || !g.items.length) {
      return g.url ? `<a class="side-link" href="${escAttr(root + g.url)}"${g.url === current ? ' aria-current="page"' : ''}>${esc(g.title)}</a>` : '';
    }
    const open = g.open !== false && (g.items.some((i) => i.url === current) || groups.length <= 8 || g.open === true);
    const items = g.items.map((i) =>
      `<li><a href="${escAttr(root + i.url)}"${i.url === current ? ' aria-current="page"' : ''}>${esc(i.title)}</a></li>`,
    ).join('');
    return `<details class="side-group"${open ? ' open' : ''}><summary>${esc(g.title)} <span class="count">${g.items.length}</span></summary><ul>${items}</ul></details>`;
  }).join('\n');
  return `<nav class="side" id="side" aria-label="Section">${parts}</nav>`;
}

function renderToc(entries) {
  const list = (entries || []).filter((e) => e.level === 2 || e.level === 3);
  if (list.length < 2) return '';
  const items = list.map((e) => `<li class="toc-l${e.level}"><a href="#${escAttr(e.id)}">${esc(e.text)}</a></li>`).join('');
  return `<nav class="toc" aria-label="On this page"><p class="toc-title">On this page</p><ul>${items}</ul></nav>`;
}

/**
 * Put every table that is not already inside a `.table-wrap` into one, so a wide table scrolls sideways inside
 * its own box on a phone instead of making the whole page wider than the screen.
 * @param {string} html a rendered page body
 * @returns {string} the same body with bare tables wrapped
 * Security: only adds a fixed wrapper element; no page text is interpreted (CWE-79 not affected).
 */
function wrapTables(html) {
  return html.replace(/(<div class="table-wrap">\s*)?<table\b[\s\S]*?<\/table>/g, (m, pre) => (pre ? m : `<div class="table-wrap">${m}</div>`));
}

function renderPage(page, groups) {
  const root = rootOf(page.url);
  const logoImg = `<img src="${escAttr(root)}assets/logo.png" alt="" class="logo-mark" width="28" height="28">`;
  const nav = SITE_CFG.nav.map((n) => {
    const here = page.section === n.match;
    return `<a href="${escAttr(root + n.url)}"${here ? ' aria-current="true"' : ''}>${esc(n.title)}</a>`;
  }).join('');
  const layout = page.layout || 'doc';
  const side = layout === 'wide' ? '' : renderSidebar(groups, page.url, root);
  const tocHtml = layout === 'doc' && page.showToc !== false ? renderToc(page.toc) : '';
  const scripts = ['assets/site.js', ...(page.scripts || [])]
    .map((s) => `<script type="module" src="${escAttr(root + s)}"></script>`).join('\n');
  const crumbs = (page.crumbs || []).map((c) => c.url
    ? `<a href="${escAttr(root + c.url)}">${esc(c.title)}</a>` : `<span>${esc(c.title)}</span>`).join('<span class="sep">/</span>');
  const pager = (page.prev || page.next) ? `<nav class="pager" aria-label="Previous and next page">` +
    (page.prev ? `<a class="pager-prev" href="${escAttr(root + page.prev.url)}"><span>Previous</span>${esc(page.prev.title)}</a>` : '<span></span>') +
    (page.next ? `<a class="pager-next" href="${escAttr(root + page.next.url)}"><span>Next</span>${esc(page.next.title)}</a>` : '<span></span>') +
    `</nav>` : '';
  const source = page.source
    ? `<p class="page-source">Rendered from <a class="src-link" rel="noopener noreferrer" href="${escAttr(SITE_CFG.repo + '/blob/main/' + page.source)}"><code>${esc(page.source)}</code></a> in the repository.</p>`
    : (page.editSource ? `<p class="page-source">Found a mistake? The text of this page is <a class="src-link" rel="noopener noreferrer" href="${escAttr(SITE_CFG.repo + '/blob/main/' + page.editSource)}"><code>${esc(page.editSource)}</code></a>.</p>` : '');
  const fullTitle = page.url === 'index.html' ? `${SITE_CFG.name}: ${page.title}` : `${page.title} · ${SITE_CFG.name}`;

  return `<!doctype html>
<html lang="en" data-theme="dark" data-layout="${escAttr(layout)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(fullTitle)}</title>
<meta name="description" content="${escAttr(page.description || SITE_CFG.description)}">
<meta name="color-scheme" content="dark light">
<meta name="theme-color" content="#0b0f17">
<meta property="og:title" content="${escAttr(page.title)}">
<meta property="og:description" content="${escAttr(page.description || SITE_CFG.description)}">
<meta property="og:type" content="website">
<link rel="icon" href="${root}favicon.png" type="image/png">
<link rel="icon" href="${root}favicon.ico" sizes="any">
<link rel="stylesheet" href="${root}assets/site.css">
<script src="${root}assets/theme.js"></script>
</head>
<body data-root="${escAttr(root)}" data-section="${escAttr(page.section || '')}"${side ? '' : ' data-noside'}${tocHtml ? '' : ' data-notoc'}>
<a class="skip" href="#main">Skip to content</a>
<header class="top">
  <div class="top-in">
    <a class="brand" href="${root}index.html">${logoImg}<span class="brand-name">NEXUS <span>Database</span></span></a>
    <button class="icon-btn nav-toggle" type="button" aria-expanded="false" aria-controls="primary" aria-label="Menu">${ICON.menu}</button>
    <nav class="primary" id="primary" aria-label="Primary">${nav}</nav>
    <div class="top-tools">
      <button class="search-btn" type="button" data-search-open aria-label="Search the site"><span class="search-ico">${ICON.search}</span><span class="search-txt">Search</span><kbd>/</kbd></button>
      <button class="icon-btn" type="button" data-theme-toggle aria-label="Switch between dark and light theme">${ICON.theme}</button>
      <a class="gh" rel="noopener noreferrer" href="${escAttr(SITE_CFG.repo)}">GitHub</a>
    </div>
  </div>
</header>
${ecoBar(ECO, ECO_ID, root)}
<div class="shell">
${side}
<main id="main" class="main">
${side ? '<button class="btn side-toggle" type="button" aria-expanded="false" aria-controls="side">Pages in this section</button>' : ''}
${crumbs ? `<p class="crumbs">${crumbs}</p>` : ''}
<article class="content prose">
${wrapTables(page.html)}
</article>
${source}
${pager}
</main>
${tocHtml}
</div>
<footer class="foot">
  <div class="foot-in">
    <div class="foot-col"><p class="foot-brand">${logoImg} NEXUS Database</p>
      <p>Storage-aware knowledge, model-container, and embodied-memory database (<code>nxdb</code>): Merkle-verified <code>NXDBPRT1</code> partitions, physical-disk wear budgets, and locked child-safety guards. Dual licensed MIT or Apache-2.0.</p>
      <p class="foot-meta">This site is static: no cookies, no third-party origins, and strict Content-Security-Policy. Live browser panels connect only to loopback servers on your own computer. <a href="${root}roadmap/index.html#build">Build details</a>.</p></div>
    <div class="foot-col"><p class="foot-h">Learn</p><a href="${root}learn/index.html">Architecture guides</a><a href="${root}tutorials/index.html">Tutorials</a><a href="${root}examples/index.html">Example apps</a><a href="${root}lab/index.html">Visual Lab (${UNIQUE_LABS.length})</a></div>
    <div class="foot-col"><p class="foot-h">Reference</p><a href="${root}api/index.html">CLI, MCP &amp; HTTP API</a><a href="${root}reference/index.html">Repository docs (${REPO_DOC_SOURCES.length})</a><a href="${root}reference/files/nxdb-partition-format.html">Partition format</a><a href="${root}reference/commands/nxdb.html">nxdb CLI spec</a></div>
    <div class="foot-col"><p class="foot-h">Project</p><a href="${root}benchmarks/index.html">Benchmarks</a><a href="${root}test-history/index.html">TestHistory archive</a><a href="${root}roadmap/index.html">Roadmap &amp; status</a><a href="${root}learn/credits.html">Credits &amp; licences</a></div>
    ${ecoFooter(ECO, ECO_ID)}
  </div>
</footer>
<dialog class="search-dialog" id="search-dialog" aria-label="Search">
  <form method="dialog" class="search-form"><input type="search" id="search-input" placeholder="Search guides, NXDB-* tasks, CLI subcommands, MCP tools, research…" autocomplete="off" spellcheck="false" aria-label="Search query"><button class="btn" value="close">Close</button></form>
  <div class="search-results" id="search-results" role="listbox" aria-label="Results"></div>
  <p class="search-hint">Type at least two letters. Enter opens the first result. Search runs locally in your browser on an index from this site.</p>
</dialog>
${scripts}
</body>
</html>
`;
}

// The rows of the plan, read by column name and with remarks where a part has no caller yet (roadmap.mjs).
const roadmapRows = loadPlan(REPO_DIR);
const PLAN_COUNTS = countRows(roadmapRows);
// Every measured figure of the home page must still stand in the document it comes from, or the build stops here.
checkMeasured(REPO_DIR);

// Count benchmark JSON files under docs/research/data
function countJsonFiles(dir) {
  if (!existsSync(dir)) return 0;
  let n = 0;
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) n += countJsonFiles(p);
    else if (name.endsWith('.json')) n += 1;
  }
  return n;
}
const BENCH_JSON_COUNT = countJsonFiles(join(REPO_DIR, 'docs/research/data'));

// Helper to wire prev/next links within an ordered page list
function linkPrevNext(list) {
  for (let i = 0; i < list.length; i++) {
    if (i > 0) list[i].prev = { title: list[i - 1].title, url: list[i - 1].url };
    if (i < list.length - 1) list[i].next = { title: list[i + 1].title, url: list[i + 1].url };
  }
}

const ALL_PAGES = [];
const SIDEBARS = {};

/* ============================================================================
 * 1. HOME PAGE (text and measured figures: home.mjs)
 * ========================================================================== */
ALL_PAGES.push({
  url: 'index.html',
  title: 'A database for knowledge, models and the memory of agents',
  description: SITE_CFG.description,
  layout: 'wide',
  section: '',
  keywords: 'nxdb nexus database partition hash store compose teach router mcp gguf agent memory wear guard',
  html: homeHtml({
    labs: UNIQUE_LABS.length, docs: REPO_DOC_SOURCES.length, benchFiles: BENCH_JSON_COUNT, rustTests: countRustTests(REPO_DIR),
    plan: PLAN_COUNTS, libraryOnly: Object.keys(LIBRARY_ONLY).length, commit: BUILD_COMMIT, date: BUILD_DATE,
    eco: ecoHome(ECO, ECO_ID, ''), callout, codeBlock,
  }),
});

/* ============================================================================
 * 5. VISUAL LAB SECTION (Index grouped into 7 sections + 56 unique 3D Lab pages)
 * ========================================================================== */
const groupedLabSectionsHtml = LAB_GROUP_ORDER.map((grp) => {
  const items = UNIQUE_LABS.filter((l) => l.group === grp);
  if (!items.length) return '';
  const cards = items.map((l) =>
    `<a class="card card-lab" href="${escAttr(l.slug)}.html"><span class="card-kicker">${esc(grp)}</span><span class="card-title">${esc(l.title)}</span><span class="card-text">${esc(l.desc)}</span></a>`,
  ).join('\n');
  return `<h2>${esc(grp)} (${items.length})</h2>\n<div class="cards">${cards}</div>`;
}).join('\n\n');

const labIndexBody = `
<h1>Visual Lab (${UNIQUE_LABS.length} Interactive 3D Simulations)</h1>
<p>Every scene below runs live in your browser using Three.js and includes a <strong>Visualizer Switcher</strong> so you can compare the <strong>Claude Structural 3D</strong> view against the <strong>Gemini Mathematical 3D</strong> manifold across 8 distinct 3D architectural archetypes (stepped storage tiers, radial router trees, QUIC peer meshes, tensor slab grids, hash-chain journals, rotating torus guard shields, spectral wave arrays, and fork-join DAGs).</p>
${callout('plain', 'Controls in every 3D scene', '<p>Drag to orbit, scroll to zoom, switch between <strong>Normal</strong> and <strong>Pressure / Fault</strong> modes, drag the live numeric sliders, or step frame-by-frame while reading the live SVG telemetry meter, subsystem table, invariant formula, and event log.</p>')}
${groupedLabSectionsHtml}
`;
const labIdxEnriched = enrichHandHtml(labIndexBody);

/**
 * Page body for a lab that has a spec. Every word comes from the spec (escaped here, CWE-79) and every source
 * link points at a file that check-labs.mjs has confirmed exists in this repository.
 * @param {object} l One UNIQUE_LABS entry with a `page` (from labPageData).
 * @returns {string} HTML for the page body.
 */
function specLabBody(l) {
  const pg = l.page;
  const chip = pg.status === 'on' ? 'chip-real' : (pg.status === 'planned' ? 'chip-req' : 'chip-warn');
  const sources = pg.sources.map((src) =>
    `<li><a rel="noopener noreferrer" href="${escAttr(src.url)}"><code>${esc(src.path)}</code></a>: ${src.symbols.map((y) => `<code>${esc(y)}</code>`).join(', ')}</li>`,
  ).join('\n');
  return `
<h1>${esc(pg.title)}</h1>
<p class="lead">${esc(pg.summary)}</p>
<p><span class="chip ${chip}">${esc(pg.statusLabel)}</span> ${esc(pg.statusNote)}</p>
<div class="lab-embed" data-lab-scene="${escAttr(l.slug)}"></div>
${callout('plain', 'How to read this lab', `<p>The <strong>Claude view</strong> walks through the steps one at a time. The <strong>Gemini view</strong> charts the main number across the whole range of the first slider and marks your setting. Move a slider or pick another case and both views work the result out again. ${esc(pg.note)}</p>`)}
<h2>Formula</h2>
${codeBlock(pg.formula, 'text', 'Formula')}
<h2>Where this is in the code</h2>
<p>The model in this lab follows these files. The names after each file are the functions, types or constants it uses.</p>
<ul>
${sources}
</ul>
`;
}

const labScenePages = UNIQUE_LABS.map((l) => {
  const body = l.page ? specLabBody(l) : `
<h1>${esc(l.title)}</h1>
<p class="lead">${esc(l.desc)}</p>
<div class="lab-embed" data-lab-scene="${escAttr(l.slug)}"></div>
${callout('plain', 'What this 3D simulation shows', `<p>${esc(l.desc)} Use the <strong>Visualizer</strong> toggle in the top bar of the stage to switch between <strong>Claude (Structural 3D)</strong> and <strong>Gemini (3D Math Simulation)</strong>, or switch the mode selector to trigger stress, skew, or tamper conditions.</p>`)}
<h2>Core Invariant &amp; Formula</h2>
${codeBlock(l.formula, 'text', 'Mathematical Invariant')}
`;
  const { html, toc } = enrichHandHtml(body);
  return {
    url: `lab/${l.slug}.html`,
    title: l.title,
    description: l.desc,
    section: 'lab',
    layout: 'doc',
    showToc: false,
    group: l.group,
    scripts: ['assets/lab/boot.js'],
    crumbs: [{ title: 'Visual Lab', url: 'lab/index.html' }, { title: l.title }],
    keywords: `${l.slug} ${l.group} ${l.formula} 3d visual lab`,
    html,
    toc,
  };
});
linkPrevNext(labScenePages);

SIDEBARS.lab = [
  { title: `All Visual Labs (${UNIQUE_LABS.length})`, url: 'lab/index.html' },
  ...LAB_GROUP_ORDER.map((grp) => ({
    title: grp,
    open: false,
    items: labScenePages.filter((p) => p.group === grp).map((p) => ({ title: p.title, url: p.url })),
  })),
];

ALL_PAGES.push(
  {
    url: 'lab/index.html',
    title: `Visual Lab (${UNIQUE_LABS.length} Interactive 3D Scenes)`,
    description: `${UNIQUE_LABS.length} dual-engine Three.js 3D simulations covering every NEXUS Database subsystem.`,
    section: 'lab',
    layout: 'doc',
    crumbs: [{ title: 'Visual Lab' }],
    html: labIdxEnriched.html,
    toc: labIdxEnriched.toc,
  },
  ...labScenePages,
);

/* ============================================================================
 * 9. REFERENCE SECTION (Index + ALL 113 Rendered Repository Markdown Docs)
 * ========================================================================== */
function classifyRefDoc(src) {
  if (src === 'README.md' || src === 'CLAUDE.md' || src === 'docs/README.md' || src === 'docs/CHANGELOG.md' || src === 'docs/SECURITY-LOG.md') {
    return 'Overview, Security & Changelog';
  }
  if (src.startsWith('docs/roadmap/')) return 'Architecture & Roadmap Plan';
  if (src.startsWith('docs/features/')) return 'Feature Specifications';
  if (src.startsWith('docs/files/')) return 'On-Disk File Formats';
  if (src.startsWith('docs/commands/')) return 'CLI & Benchmark Commands';
  if (src.startsWith('docs/research/perspectives/')) return '12 Design Perspectives';
  return 'Research & Benchmark Studies';
}

const REF_GROUP_ORDER = [
  'Overview, Security & Changelog',
  'Architecture & Roadmap Plan',
  'Feature Specifications',
  'On-Disk File Formats',
  'CLI & Benchmark Commands',
  'Research & Benchmark Studies',
  '12 Design Perspectives',
];

const renderedRefPages = REPO_DOC_SOURCES.map((src) => {
  const url = DOC_URL_MAP.get(src);
  const group = classifyRefDoc(src);
  return {
    url, section: 'reference', layout: 'doc', group, source: src,
    rerender() {
      const r = renderRepoMarkdown(readFileSync(join(REPO_DIR, src), 'utf8'), src, url);
      return Object.assign(this, { title: r.title, description: r.description, html: r.html, toc: r.toc, plainText: r.plain, diagrams: r.diagrams,
        crumbs: [{ title: 'Reference', url: 'reference/index.html' }, { title: group }, { title: r.title }] });
    },
  }.rerender();
});
linkPrevNext(renderedRefPages);

const refIndexGroupsHtml = REF_GROUP_ORDER.map((grp) => {
  const docs = renderedRefPages.filter((p) => p.group === grp);
  const items = docs.map((d) => {
    const relHref = posix.relative('reference', d.url);
    return `<li><a href="${escAttr(relHref)}"><strong>${esc(d.title)}</strong></a> — <code>${esc(d.source)}</code></li>`;
  }).join('\n');
  return `<h2>${esc(grp)} (${docs.length})</h2>\n<ul>${items}</ul>`;
}).join('\n\n');

const refIndexEnriched = enrichHandHtml(`
<h1>Repository Documentation Reference (${renderedRefPages.length} Documents)</h1>
<p>Every Markdown specification, binary file format, command manual, research benchmark, security log, and perspective study in <code>Shatoshinakamoto/nexus-database</code> is rendered below with full syntax highlighting, internal cross-links, and instant <code>/</code> search indexing.</p>
${refIndexGroupsHtml}
`);

SIDEBARS.reference = [
  { title: `All Documents (${renderedRefPages.length})`, url: 'reference/index.html' },
  ...REF_GROUP_ORDER.map((grp) => ({
    title: grp,
    open: grp === 'Overview, Security & Changelog' || grp === 'Feature Specifications',
    items: renderedRefPages.filter((p) => p.group === grp).map((p) => ({ title: p.title, url: p.url })),
  })),
];

ALL_PAGES.push(
  {
    url: 'reference/index.html',
    title: `Reference Documentation (${renderedRefPages.length} Docs)`,
    description: `All ${renderedRefPages.length} repository Markdown specifications, file formats, CLI manuals, and research reports for NEXUS Database.`,
    section: 'reference',
    layout: 'doc',
    crumbs: [{ title: 'Reference' }],
    html: refIndexEnriched.html,
    toc: refIndexEnriched.toc,
  },
  ...renderedRefPages,
);

/* ============================================================================
 * 10. HAND-WRITTEN PAGES (site/content/<section>/*.page: learn, tutorials, examples, API, benchmarks, test history)
 * ========================================================================== */
const CONTENT = loadPages(join(SITE_DIR, 'content'));
const HAND = CONTENT.pages;
const HAND_BY_URL = new Map(HAND.map((p) => [p.url, p]));
if (HAND_BY_URL.size !== HAND.length) throw new Error('two pages share one address');
const docTitles = new Map(renderedRefPages.map((p) => [p.source, p.title]));
const docTitle = (src) => docTitles.get(src) || src;
const planFacts = Object.fromEntries(Object.entries(PLAN_COUNTS).filter(([, v]) => Number.isInteger(v)).map(([k, v]) => [`plan.${k.toLowerCase()}`, v]));
/** Numbers a page may show as {{name}}; each one is counted here, so none can go stale. */
const FACTS = {
  'labs.count': UNIQUE_LABS.length, 'docs.count': REPO_DOC_SOURCES.length, 'bench.files': BENCH_JSON_COUNT,
  'tests.rust': countRustTests(REPO_DIR), 'plan.library_only': Object.keys(LIBRARY_ONLY).length, ...planFacts,
  'tools.store': storeTools(readFileSync(join(REPO_DIR, 'crates/nxdb/src/mcp.rs'), 'utf8')).length,
  'tools.body': bodyTools(readFileSync(join(REPO_DIR, 'crates/nxdb/src/mcp_body.rs'), 'utf8')).length,
  'cli.commands': usageEntries(readFileSync(join(REPO_DIR, 'crates/nxdb/src/bin/nxdb.rs'), 'utf8')).length,
  'build.commit': BUILD_COMMIT, 'build.date': BUILD_DATE,
};
const handContext = {
  repoDir: REPO_DIR, repoUrl: REPO_URL, docs: DOC_URL_MAP, docTitle, facts: FACTS, diagrams: DIAGRAMS,
  byUrl: new Map([...labScenePages.map((p) => [p.url, p]), ...HAND_BY_URL]), pages: HAND,
  gen: makeGenerators({ repoDir: REPO_DIR, repoUrl: REPO_URL, docs: DOC_URL_MAP, docTitle, pages: HAND, credits: (root) => ecoCredits(ECO, ECO_ID, root) }),
  get failedDiagrams() { return FAILED; },
};
const renderHand = makePageRenderer(handContext);
const plainText = (html) => stripTags(html.replace(/<(svg|math)[\s\S]*?<\/\1>/g, ' ')).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
for (const [section, cfg] of CONTENT.sections) {
  const list = HAND.filter((p) => p.section === section);
  const index = list.find((p) => p.isIndex);
  if (!index) throw new Error(`site/content/${section} needs an index.page`);
  const pages = list.map((p) => ({
    url: p.url, title: p.title, description: p.description, section, layout: 'doc', showToc: p.meta.toc !== 'false', keywords: p.meta.keywords || '',
    editSource: `site/content/${p.file}`,
    crumbs: p.isIndex ? [{ title: cfg.title }] : [{ title: cfg.title, url: index.url }, { title: p.title }],
    rerender() { const r = renderHand(p); Object.assign(this, { html: r.html, toc: r.toc, scripts: r.scripts, diagrams: r.diagrams, plainText: plainText(r.html) }); return this; },
  }).rerender());
  linkPrevNext(pages);
  SIDEBARS[section] = [
    { title: cfg.title, open: true, items: [{ title: 'Overview', url: index.url }] },
    ...cfg.groups.map((g) => ({ title: g, open: true, items: list.filter((p) => !p.isIndex && p.group === g).map((p) => ({ title: p.meta.nav || p.title, url: p.url })) })).filter((g) => g.items.length),
  ];
  ALL_PAGES.push(...pages);
}

/* ============================================================================
 * DIAGRAMS: every Mermaid block becomes two pictures (dark, light). A browser starts only when one is new.
 * ========================================================================== */
{
  const res = await renderDiagrams(DIAGRAMS, DIAGRAM_DIR);
  FAILED = failedDiagrams(DIAGRAM_DIR);
  for (const f of res.failed) console.error(`diagram ${f.hash} could not be drawn: ${f.error}`);
  // A page with a diagram that failed, or that failed before and is fixed now, is rendered again.
  for (const pg of ALL_PAGES) if (pg.diagrams?.length && pg.rerender) pg.rerender();
  console.log(`diagrams: ${DIAGRAMS.size}, drawn now ${res.rendered}, failed ${res.failed.length}`);
}

/* ============================================================================
 * 11. ROADMAP SECTION (rows of docs/roadmap/NXDB-ARCHITECTURE-PLAN.md, read by roadmap.mjs)
 * ========================================================================== */
const PLAN_URL = '../reference/roadmap/NXDB-ARCHITECTURE-PLAN.html';
// The generated idea lists. They are linked without a number: a number would look like finished work.
const IDEA_LISTS = REPO_DOC_SOURCES.filter((f) => /^docs\/roadmap\/UNIVERSAL-(?!SOURCE)[A-Z0-9-]+\.md$/.test(f));
const roadmapBody = `
<h1>Roadmap and status</h1>
<p>This page is made from the <a href="${PLAN_URL}">architecture plan</a> each time the site is built. "Built" means that the plan marks the row as built. Where the code shows less than the plan says, a remark stands under the row.</p>
${planHtml(roadmapRows, PLAN_URL)}

<h2 id="idea-lists">Generated idea lists</h2>
${callout('honest', 'These lists are not finished work', `<p>The repository also holds long lists of ideas that a program wrote by combining topics. An <strong>audit of 2026-12-19</strong> found that "verified" in them only means that the rows were counted, not that anything was built. This page therefore shows no totals of them. What is really built is in the tables above.</p>`)}
<ul>${IDEA_LISTS.map((f) => `<li><a href="../${escAttr(DOC_URL_MAP.get(f))}"><code>${esc(f)}</code></a></li>`).join('\n')}</ul>

<h2 id="build">Site build</h2>
<ul>
  <li>Repository: <a rel="noopener noreferrer" href="${REPO_URL}">${REPO_URL}</a></li>
  <li>Commit: <code>${esc(BUILD_COMMIT)}</code> (${BUILD_DATE})</li>
  <li>Pages: ${ALL_PAGES.length + 1}, with a search index that runs in your browser</li>
  <li>The site loads nothing from other servers and runs no inline script. <code>site/tools/check.mjs</code> checks this before each merge.</li>
</ul>
`;
const roadmapEnriched = enrichHandHtml(roadmapBody);
SIDEBARS.roadmap = [
  {
    title: 'Roadmap',
    open: true,
    items: [
      { title: 'Status of every row', url: 'roadmap/index.html' },
      { title: 'Full plan', url: 'reference/roadmap/NXDB-ARCHITECTURE-PLAN.html' },
      { title: 'Changelog', url: 'reference/CHANGELOG.html' },
      { title: 'Security Log', url: 'reference/SECURITY-LOG.html' },
    ],
  },
];
ALL_PAGES.push({
  url: 'roadmap/index.html',
  title: 'Roadmap & Status',
  description: `What is built, partly built and open in NEXUS Database: ${PLAN_COUNTS.total} rows of the plan with their status.`,
  section: 'roadmap',
  layout: 'doc',
  crumbs: [{ title: 'Roadmap' }],
  html: roadmapEnriched.html,
  toc: roadmapEnriched.toc,
});

/* ============================================================================
 * WRITE OUTPUT FILES, SEARCH INDEX & SITEMAP
 * ========================================================================== */
// Clean legacy site/docs stub directory if left over from the 6-page prototype
if (existsSync(join(SITE_DIR, 'docs'))) {
  rmSync(join(SITE_DIR, 'docs'), { recursive: true, force: true });
}

const SECTION_LABELS = {
  '': 'Overview',
  learn: 'Learn',
  tutorials: 'Tutorial',
  examples: 'Examples',
  lab: 'Visual Lab',
  api: 'API',
  benchmarks: 'Benchmarks',
  'test-history': 'TestHistory',
  reference: 'Reference',
  roadmap: 'Roadmap',
};

const searchIndex = [];

for (const pg of ALL_PAGES) {
  const fullOut = join(SITE_DIR, pg.url);
  mkdirSync(dirname(fullOut), { recursive: true });
  const groups = SIDEBARS[pg.section] || [];
  // SECURITY: every page goes through hidePrivate(), so no source document can put a private name on the site (CWE-200).
  writeFileSync(fullOut, hidePrivate(renderPage(pg, groups)), 'utf8');

  const headings = (pg.toc || []).map((e) => e.text).join(' ');
  const bodyPlain = pg.plainText || stripTags(pg.html);
  searchIndex.push({
    u: pg.url,
    t: pg.title,
    s: SECTION_LABELS[pg.section] || 'Page',
    h: headings.slice(0, 600),
    d: (pg.description || '').slice(0, 320),
    x: bodyPlain.slice(0, 2400),
    k: (pg.keywords || pg.source || '').slice(0, 300),
  });
}

writeFileSync(join(SITE_DIR, 'assets/search-index.json'), hidePrivate(JSON.stringify(searchIndex)), 'utf8');

// Example apps are plain folders under site/examples/apps/, each with its own index.html.
const APPS_DIR = join(SITE_DIR, 'examples', 'apps');
const APPS = existsSync(APPS_DIR) ? readdirSync(APPS_DIR).filter((n) => /^[a-z0-9-]+$/.test(n) && existsSync(join(APPS_DIR, n, 'index.html'))).sort() : [];
// Pages this builder wrote before and does not write any more are removed, so an old address cannot keep old text.
const KEEP = new Set(ALL_PAGES.map((p) => p.url));
for (const section of [...CONTENT.sections.keys(), 'lab', 'reference', 'roadmap']) {
  const dir = join(SITE_DIR, section);
  for (const e of existsSync(dir) ? readdirSync(dir, { withFileTypes: true, recursive: true }) : []) {
    if (!e.isFile() || !e.name.endsWith('.html')) continue;
    const rel = relative(SITE_DIR, join(e.parentPath, e.name)).split('\\').join('/');
    // SECURITY: only .html files below the listed page folders are deleted, never an example app (CWE-73).
    if (!KEEP.has(rel) && !rel.startsWith('examples/apps/') && !rel.startsWith('lab/embed')) { rmSync(join(SITE_DIR, rel)); console.log(`removed old page ${rel}`); }
  }
}
const allUrls = [...ALL_PAGES.map((p) => p.url), ...APPS.map((n) => `examples/apps/${n}/index.html`)];
const sitemapXml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
  allUrls.map((u) => `  <url><loc>${SITE_ORIGIN}/${u === 'index.html' ? '' : u}</loc></url>`).join('\n') +
  `\n</urlset>\n`;
writeFileSync(join(SITE_DIR, 'sitemap.xml'), sitemapXml, 'utf8');

console.log(`built ${ALL_PAGES.length} NEXUS Database portal pages + ${APPS.length} browser app(s) + search-index.json (${searchIndex.length} entries) + sitemap.xml`);
