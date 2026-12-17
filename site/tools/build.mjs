#!/usr/bin/env node
/**
 * File: site/tools/build.mjs
 * Purpose: Full 10-section static documentation portal builder for NEXUS Database (`nxdb`),
 *          matching the exact frame, navigation, left section sidebar, right TOC,
 *          `/` search dialog (`assets/search-index.json`), copyable/tabbed code blocks,
 *          interactive tutorial checklists, 56 grouped Dual-Engine 3D Visual Labs,
 *          rendered repository Markdown docs (docs/.../*.md), benchmarks, TestHistory,
 *          and live-parsed Roadmap of `nexus-engine-docs` and `p2p-ai-docs`.
 * Security:
 *   - CWE-79: repository Markdown renders with `html: false`; all attributes/titles escaped.
 *   - Strict CSP (`script-src 'self'; style-src 'self'`): zero inline `<script>`, zero
 *     `<style>`, zero `style="..."`, zero inline event handlers; math renders to MathML.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, extname, join, posix, relative, resolve } from 'node:path';
import { createRequire } from 'node:module';
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const TOOLS_DIR = dirname(fileURLToPath(import.meta.url));
const SITE_DIR = resolve(TOOLS_DIR, '..');
const REPO_DIR = resolve(SITE_DIR, '..');
const REPO_URL = 'https://github.com/Shatoshinakamoto/nexus-database';
const SITE_ORIGIN = 'https://nexus-database-docs.vercel.app';

// Reuse pinned build-time markdown-it / highlight.js / katex from sibling nexus-engine tools
const ENGINE_PKG = resolve(REPO_DIR, '..', 'nexus-engine', 'site', 'tools', 'package.json');
const req = createRequire(existsSync(ENGINE_PKG) ? ENGINE_PKG : import.meta.url);
const MarkdownIt = req('markdown-it');
const hljs = req('highlight.js');
const katex = req('katex');

const LABS = JSON.parse(readFileSync(join(TOOLS_DIR, 'labs.json'), 'utf8'));

let BUILD_COMMIT = 'HEAD';
try {
  BUILD_COMMIT = execSync('git rev-parse --short HEAD', { cwd: REPO_DIR, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim() || 'HEAD';
} catch { /* fallback */ }
const BUILD_DATE = '2026-12-17';

const SITE_CFG = {
  name: 'NEXUS Database',
  description: 'Storage-aware Rust knowledge, model-container, and embodied-memory database (nxdb) with Merkle partitions, physical-disk wear budgets, locked child-safety guards, and 56 interactive 3D Visual Labs.',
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

function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
function escAttr(s) {
  return esc(s).replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function stripTags(html) {
  return String(html ?? '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}
function rootOf(url) {
  const depth = url.split('/').length - 1;
  return depth === 0 ? '' : '../'.repeat(depth);
}
function slugify(text, seen) {
  let base = String(text).trim().toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s+/g, '-');
  if (!base) base = 'section';
  const n = seen.get(base) || 0;
  seen.set(base, n + 1);
  return n === 0 ? base : `${base}-${n}`;
}

const LANG_ALIAS = {
  sh: 'bash', shell: 'bash', console: 'bash', js: 'javascript', ts: 'typescript',
  rs: 'rust', py: 'python', yml: 'yaml', html: 'xml', ps1: 'powershell', text: 'plaintext', txt: 'plaintext',
};
function highlightCode(code, lang) {
  const l = LANG_ALIAS[lang] || lang;
  if (l && l !== 'plaintext' && hljs.getLanguage(l)) {
    try { return hljs.highlight(code, { language: l, ignoreIllegals: true }).value; } catch { /* ignore */ }
  }
  return esc(code);
}
function codeBlock(code, lang = 'sh', title = '') {
  const label = title || lang || 'code';
  return `<div class="code" data-lang="${escAttr(lang)}"${title ? ` data-title="${escAttr(title)}"` : ''}>` +
    `<div class="code-bar"><span>${esc(label)}</span><button class="btn btn-small" type="button" data-copy>Copy</button></div>` +
    `<pre><code>${highlightCode(code.trim(), lang)}</code></pre></div>`;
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
for (const l of LABS) {
  if (seenLabSlugs.has(l.slug)) continue;
  seenLabSlugs.add(l.slug);
  UNIQUE_LABS.push({ ...l, group: classifyLab(l) });
}

// Discover all Markdown files in nexus-database/docs/** + CLAUDE.md + README.md
function walkMarkdownDocs(dir, relPrefix = 'docs') {
  const out = [];
  for (const name of readdirSync(dir).sort()) {
    const full = join(dir, name);
    const rel = posix.join(relPrefix, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...walkMarkdownDocs(full, rel));
    } else if (name.endsWith('.md')) {
      out.push(rel);
    }
  }
  return out;
}

const REPO_DOC_SOURCES = [
  'README.md',
  'CLAUDE.md',
  ...walkMarkdownDocs(join(REPO_DIR, 'docs'), 'docs'),
];

function docSourceToSiteUrl(srcPath) {
  if (srcPath === 'README.md') return 'reference/repo-readme.html';
  if (srcPath === 'CLAUDE.md') return 'reference/claude-security-rules.html';
  // docs/README.md -> reference/docs-overview.html
  if (srcPath === 'docs/README.md') return 'reference/docs-overview.html';
  const stripped = srcPath.replace(/^docs\//, '').replace(/\.md$/i, '.html');
  return `reference/${stripped}`;
}

const DOC_URL_MAP = new Map();
for (const src of REPO_DOC_SOURCES) {
  DOC_URL_MAP.set(src, docSourceToSiteUrl(src));
}

// Markdown renderer for repository .md documents (strict CWE-79 html:false, MathML math, code copy bars, rewritten internal links)
function renderRepoMarkdown(mdText, srcPath, pageUrl) {
  const toc = [];
  const seenSlugs = new Map();
  const md = new MarkdownIt({ html: false, linkify: true, typographer: false });

  md.options.highlight = () => '';
  md.renderer.rules.fence = (tokens, idx) => {
    const tok = tokens[idx];
    const info = (tok.info || '').trim().split(/\s+/)[0] || 'text';
    return codeBlock(tok.content, info);
  };

  // Strict CSP: replace markdown-it inline style="text-align:..." on table cells with classes
  for (const cellRule of ['th_open', 'td_open']) {
    md.renderer.rules[cellRule] = (tokens, idx, options, env, self) => {
      const tok = tokens[idx];
      const sIdx = tok.attrIndex('style');
      if (sIdx >= 0) {
        const val = tok.attrs[sIdx][1] || '';
        tok.attrs.splice(sIdx, 1);
        const m = val.match(/text-align:\s*(left|center|right)/i);
        if (m) tok.attrJoin('class', `ta-${m[1].toLowerCase()}`);
      }
      return self.renderToken(tokens, idx, options);
    };
  }

  md.renderer.rules.heading_open = (tokens, idx, options, env, self) => {
    const tok = tokens[idx];
    const level = Number(tok.tag.slice(1));
    const inlineTok = tokens[idx + 1];
    const rawText = inlineTok && inlineTok.children
      ? inlineTok.children.map((c) => c.content || '').join('')
      : (inlineTok ? inlineTok.content : '');
    const id = slugify(rawText, seenSlugs);
    tok.attrSet('id', id);
    if (level === 2 || level === 3) {
      toc.push({ level, id, text: rawText.trim() });
    }
    return self.renderToken(tokens, idx, options);
  };

  // Rewrite relative links inside repo docs so internal .md links open the rendered site page
  // and .rs/.json/directory links point cleanly to GitHub blob/tree!
  const defaultLinkOpen = md.renderer.rules.link_open || ((tokens, idx, options, env, self) => self.renderToken(tokens, idx, options));
  md.renderer.rules.link_open = (tokens, idx, options, env, self) => {
    const tok = tokens[idx];
    const hrefIdx = tok.attrIndex('href');
    if (hrefIdx >= 0) {
      const rawHref = tok.attrs[hrefIdx][1];
      if (rawHref && !/^(?:https?:|mailto:|#)/.test(rawHref)) {
        const [pathPart, hashPart] = rawHref.split('#');
        const hash = hashPart ? `#${hashPart}` : '';
        const srcDir = posix.dirname(srcPath);
        const resolvedRepoPath = posix.normalize(posix.join(srcDir, pathPart)).replace(/^\.\//, '');
        let targetSiteUrl = DOC_URL_MAP.get(resolvedRepoPath);
        if (!targetSiteUrl && DOC_URL_MAP.has(posix.join(resolvedRepoPath, 'README.md'))) {
          targetSiteUrl = DOC_URL_MAP.get(posix.join(resolvedRepoPath, 'README.md'));
        }
        // Check if resolvedRepoPath points to a directory with an index doc (e.g. research/perspectives/)
        if (!targetSiteUrl && resolvedRepoPath === 'docs/research/perspectives') {
          targetSiteUrl = DOC_URL_MAP.get('docs/research/perspectives/01-ask-inventory.md');
        }
        if (targetSiteUrl) {
          const relLink = posix.relative(posix.dirname(pageUrl), targetSiteUrl);
          tok.attrs[hrefIdx][1] = (relLink || posix.basename(targetSiteUrl)) + hash;
        } else {
          // Point code/JSON/Cargo files or external repo paths cleanly to GitHub
          const cleanRepoRel = resolvedRepoPath.replace(/^(\.\.\/)+/, '');
          const isDir = existsSync(join(REPO_DIR, cleanRepoRel)) && statSync(join(REPO_DIR, cleanRepoRel)).isDirectory();
          tok.attrs[hrefIdx][1] = `${REPO_URL}/${isDir ? 'tree' : 'blob'}/main/${cleanRepoRel}${hash}`;
          tok.attrSet('rel', 'noopener noreferrer');
        }
      } else if (/^https?:/.test(rawHref)) {
        tok.attrSet('rel', 'noopener noreferrer');
      }
    }
    return defaultLinkOpen(tokens, idx, options, env, self);
  };

  // Optional display math blocks $$ ... $$ -> MathML
  const preprocessed = mdText.replace(/\$\$([\s\S]+?)\$\$/g, (_, expr) => {
    try {
      return `\n\n${katex.renderToString(expr.trim(), { output: 'mathml', displayMode: true, throwOnError: true, strict: 'ignore' })}\n\n`;
    } catch {
      return `\n\n\`\`\`text\n${expr.trim()}\n\`\`\`\n\n`;
    }
  });

  // Note: allow MathML output if produced above by splicing placeholders safely
  const mathBlocks = [];
  const tokenized = mdText.replace(/\$\$([\s\S]+?)\$\$/g, (_, expr) => {
    try {
      const mml = katex.renderToString(expr.trim(), { output: 'mathml', displayMode: true, throwOnError: true, strict: 'ignore' });
      const key = `NXDBMATHBLOCKTOKEN${mathBlocks.length}END`;
      mathBlocks.push(`<div class="math-block">${mml}</div>`);
      return `\n\n${key}\n\n`;
    } catch {
      return `\n\n\`\`\`text\n${expr.trim()}\n\`\`\`\n\n`;
    }
  });
  void preprocessed;

  let html = md.render(tokenized);
  mathBlocks.forEach((mml, i) => {
    html = html.replace(`<p>NXDBMATHBLOCKTOKEN${i}END</p>`, mml).replace(`NXDBMATHBLOCKTOKEN${i}END`, mml);
  });

  // Extract title & first paragraph description
  const h1Match = mdText.match(/^#\s+(.+)$/m);
  const title = h1Match ? h1Match[1].replace(/`/g, '').trim() : posix.basename(srcPath, '.md');
  const plain = stripTags(html);
  const description = plain.slice(0, 180) + (plain.length > 180 ? '…' : '');
  return { title, description, html, toc, plain };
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
    : '';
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
<div class="shell">
${side}
<main id="main" class="main">
${side ? '<button class="btn side-toggle" type="button" aria-expanded="false" aria-controls="side">Pages in this section</button>' : ''}
${crumbs ? `<p class="crumbs">${crumbs}</p>` : ''}
<article class="content prose">
${page.html}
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
    <div class="foot-col"><p class="foot-h">NEXUS Ecosystem</p><a rel="noopener noreferrer" href="https://nexus-engine-docs-sigma.vercel.app/">NEXUS Engine (Docs)</a><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-engine">NEXUS Engine (GitHub)</a><a rel="noopener noreferrer" href="https://p2p-ai-docs.vercel.app/">NEXUS P2P Network (Docs)</a><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-network">NEXUS P2P Network (GitHub)</a><a rel="noopener noreferrer" href="https://nexus-p2p-ide-docs.vercel.app/">NEXUS P2P IDE (Docs)</a><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-ide">NEXUS P2P IDE (GitHub)</a><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-private">NEXUS P2P Private (GitHub)</a></div>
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

// Parse roadmap rows from docs/roadmap/NXDB-ARCHITECTURE-PLAN.md for live Roadmap & stats
const roadmapMd = readFileSync(join(REPO_DIR, 'docs/roadmap/NXDB-ARCHITECTURE-PLAN.md'), 'utf8');
const roadmapRows = [];
for (const line of roadmapMd.split(/\r?\n/)) {
  const m = line.match(/^\|\s*`?((?:NXDB|TWL)-[A-Za-z0-9._*-]+)`?\s*\|\s*([^|]+)\|\s*([^|]+)\|/);
  if (m) {
    roadmapRows.push({
      id: m[1].trim(),
      scope: m[2].replace(/`/g, '').trim(),
      status: m[3].replace(/\*\*/g, '').replace(/`/g, '').trim(),
    });
  }
}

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

// Helper for interactive tutorial step HTML (consumed by assets/site.js lines 106-138!)
function tutorialSteps(steps) {
  return steps.map((st, i) => `
<section class="step" data-step="${i + 1}">
  <div class="step-head">
    <label class="step-check"><input type="checkbox" data-step-check> <span>Step ${i + 1}: ${esc(st.title)}</span></label>
  </div>
  <div class="step-body">
    ${st.body}
  </div>
</section>`).join('\n');
}

const ALL_PAGES = [];
const SIDEBARS = {};

/* ============================================================================
 * 1. HOME PAGE (Wide layout, hero, stats bar, cards, invariants, ecosystem)
 * ========================================================================== */
ALL_PAGES.push({
  url: 'index.html',
  title: 'Storage-Aware Knowledge, Model & Embodied Memory Engine',
  description: SITE_CFG.description,
  layout: 'wide',
  section: '',
  keywords: 'nxdb nexus database merkle partition wear budget router sketch composer twil-8b',
  html: `
<div class="hero">
  <h1>Route millions of facts and multi-gigabyte models at storage-physics speed</h1>
  <p class="lead"><strong>NEXUS Database (<code>nxdb</code>)</strong> is a standalone Rust knowledge, model-container, and embodied-memory engine built from disk physics up: queries branch across Merkle-verified <code>NXDBPRT1</code> partitions in milliseconds, physical-disk wear budgets protect your NVMe TBW, and locked child-safety guards sit outside model weights.</p>
  <div class="hero-actions">
    <a href="tutorials/quickstart-store.html">Start tutorial</a>
    <a href="examples/index.html">Run a browser example</a>
    <a href="lab/index.html">Explore ${UNIQUE_LABS.length} 3D Visual Labs</a>
    <a href="api/index.html">CLI, MCP &amp; HTTP API</a>
  </div>
</div>

<div class="stats">
  <span class="stat"><b>297</b> Rust tests passing (296 lib + 1 CLI E2E, 0 failed)</span>
  <span class="stat"><b>1,652,200</b> Universal Expansion goals (<code>8,261,000</code> across 5 repos)</span>
  <span class="stat"><b>${UNIQUE_LABS.length}</b> interactive 3D Visual Labs</span>
  <span class="stat"><b>${REPO_DOC_SOURCES.length}</b> published repo documents</span>
  <span class="stat"><b>${BENCH_JSON_COUNT}</b> archived benchmark data files</span>
  <span class="stat"><b>105&times;</b> faster 241k DBpedia build vs catdb</span>
  <span class="stat"><b>99.1%</b> known-item routed hit rate</span>
</div>

${callout('plain', 'What NEXUS Database is, in plain English', '<p>Instead of loading a giant monolithic index into RAM or hammering spinning disks with random reads, <code>nxdb</code> splits knowledge corpora, model tensors (<code>NXDB-60</code>), and agent embodied memory (<code>NXDB-58.*</code>) into compact, SHA-256 Merkle-verified partition files. A bit-sliced word-pair sketch routes each question straight to the handful of partitions that matter, composes cited sentences within your exact token budget, and enforces per-physical-disk daily write-wear limits.</p>')}

<h2>Choose your path</h2>
<div class="cards">
  <a class="card" href="tutorials/quickstart-store.html"><span class="card-kicker">New here</span><span class="card-title">Build, teach, compose &amp; explain a store</span><span class="card-text">Create your first Merkle-verified store, teach live edits without full rebuilds, and compose token-budgeted citations.</span></a>
  <a class="card" href="learn/index.html"><span class="card-kicker">Architecture</span><span class="card-title">Learn how NXDB works</span><span class="card-text">Deep guides on storage physics rooflines, bit-sliced NVMe sketches, calibrated escalation, wear ledgers, and safety guards.</span></a>
  <a class="card" href="lab/index.html"><span class="card-kicker">Dual 3D Engine</span><span class="card-title">Visual Lab (${UNIQUE_LABS.length} 3D scenes)</span><span class="card-text">Step through 8 distinct Three.js 3D archetypes — storage tiers, branch trees, tensor grids, hash-chain journals, and torus guard shields — in Claude &amp; Gemini modes.</span></a>
  <a class="card" href="api/index.html"><span class="card-kicker">Integrator</span><span class="card-title">CLI, MCP &amp; HTTP API</span><span class="card-text">Complete reference for <code>nxdb</code> subcommands, <code>nxdb mcp</code> JSON-RPC tools, <code>nxdb serve</code> snapshots, and <code>/v1/nexus/nxdb/*</code> routes.</span></a>
  <a class="card" href="examples/index.html"><span class="card-kicker">Runnable Code</span><span class="card-title">Examples &amp; Browser Apps</span><span class="card-text">Copy-paste workflows for TwIL-8B GGUF import, MCP stdio integration, and live loopback web consoles.</span></a>
  <a class="card" href="benchmarks/index.html"><span class="card-kicker">Measured</span><span class="card-title">Benchmarks (${BENCH_JSON_COUNT} JSON runs)</span><span class="card-text">241k DBpedia (20 s build, 94/100 chat eval), 1.4 ms commit journal writes, TwIL-8B 5.66 s SHA-256 verify, and RX 7900 XT GPU parity.</span></a>
  <a class="card" href="reference/index.html"><span class="card-kicker">Full Specs</span><span class="card-title">Reference (${REPO_DOC_SOURCES.length} docs)</span><span class="card-text">Every feature spec, binary file format, CLI benchmark doc, research report, and 12 design perspectives rendered directly from the repo.</span></a>
  <a class="card" href="roadmap/index.html"><span class="card-kicker">Status</span><span class="card-title">Roadmap (${roadmapRows.length} rows + 1,652,200 Universal)</span><span class="card-text">Live status table parsed from <code>NXDB-ARCHITECTURE-PLAN.md</code> (<code>NXDB-0..66</code>, <code>NXDB-20</code>, <code>NXDB-58.*</code>, <code>TWL-1..10</code>) plus Wave 1–3 &amp; Bandwidth/NorthPole Universal Expansion matrices.</span></a>
</div>

<h2>What makes NEXUS Database different</h2>
<table>
  <thead><tr><th>Capability</th><th>What it does for you</th><th>Measured proof in this repository</th></tr></thead>
  <tbody>
    <tr><td><a href="learn/storage-physics.html">Storage-physics tier planner</a></td><td>Detects shared physical disks (<code>pdN</code>), benchmarks random p95 latency, and keeps random seeks off spinning HDDs</td><td>Windows PC check: NVMe <code>pd1</code> <code>997 &mu;s</code> p50 vs HDD <code>pd0</code> <code>13,815.9 &mu;s</code> p95 (<code>avoid_random: true</code>)</td></tr>
    <tr><td><a href="learn/branch-router.html">Bit-sliced NVMe sketch router</a></td><td>Routes across thousands of partitions in milliseconds even when sketches spill out of RAM</td><td>241k DBpedia: <strong>99.1%</strong> known-item hit (vs 54.9% catdb), <strong>4.9 ms</strong> p50 NVMe bit-sliced lookup</td></tr>
    <tr><td><a href="learn/focal-composer.html">Focal context composer</a></td><td>Selects high-signal sentences within exact token budgets with Merkle root citations + 1-shot calibrated escalation</td><td>Chat hook evaluation (<code>NXDB-39</code>): <strong>94/100</strong> accuracy vs 57/100 baseline</td></tr>
    <tr><td><a href="learn/wear-budgets.html">Commit journal &amp; TBW wear ledger</a></td><td>Appends sub-2 ms durable journal edits and refuses unbudgeted disk amplification before SSD wear limits are exceeded</td><td><code>NXDB-38e..j</code>: <strong>1.4 ms</strong> p50 one-shot <code>teach</code> / <code>remember</code> commit</td></tr>
    <tr><td><a href="learn/model-schema.html">Native model container (<code>NXDB-60</code>)</a></td><td>Losslessly imports GGUF / safetensors into aligned, key-addressed, SHA-256 Merkle-verified partitions</td><td><code>TwIL-8B-Q4_K_M</code> (5.35 GB &rarr; 43 partitions, 363 tensors): imported in <strong>56.18 s</strong>, verified bit-exact in <strong>5.66 s</strong></td></tr>
    <tr><td><a href="learn/safety-guards.html">Locked child-safety &amp; switchable guards</a></td><td>Keeps safety policy transparent and inspectable outside model weights while permanently locking <code>child_safety</code></td><td><code>POST /v1/nexus/nxdb/guards</code> returns <code>403 guard_locked</code> on any attempt to disable child safety</td></tr>
  </tbody>
</table>

<h2>Talk to NXDB from CLI, MCP, or HTTP</h2>
<div data-tabs>
${codeBlock(`# 1. Detect physical disk class & build a routed Merkle store
nxdb detect A:\\nexus-tests
nxdb store build corpus.jsonl ./my-store

# 2. Teach live knowledge & compose a cited 512-token focal context
nxdb store teach ./my-store "rust/tokio" "Tokio schedules async tasks across a work-stealing thread pool."
nxdb compose ./my-store "How does Tokio schedule tasks?" --budget 512 --render

# 3. Import & bit-exact verify a 5.35 GB GGUF model in NXDB-60 format
nxdb model import TwIL-8B-Q4_K_M-verbose.gguf ./twil-nxdb
nxdb model verify ./twil-nxdb`, 'sh', 'CLI (nxdb)')}
${codeBlock(`# Launch JSON-RPC 2.0 MCP server over stdio (read-only by default; pass --allow-write for edits)
nxdb mcp --store ./my-store --body ./agent-body

# Example JSON-RPC request on stdin:
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nxdb_compose","arguments":{"query":"Tokio scheduler","budget":512}}}`, 'sh', 'MCP Server (stdio)')}
${codeBlock(`// Query NXDB guards & operations mounted on local nexus-runtime (port 11436)
const guards = await fetch('http://127.0.0.1:11436/v1/nexus/nxdb/guards', {
  headers: { Authorization: 'Bearer ' + localToken },
}).then((r) => r.json());

// Or query a read-only NXDB snapshot server (nxdb serve --listen 127.0.0.1:7440)
const snap = await fetch('http://127.0.0.1:7440/v1/snapshot/query', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ query: 'Tokio work-stealing runtime', budget: 512 }),
}).then((r) => r.json());`, 'js', 'HTTP (Runtime & Snapshot)')}
</div>

${callout('honest', 'About the numbers on this site', `<p>Built from commit <code>${esc(BUILD_COMMIT)}</code> (${BUILD_DATE}). Every benchmark figure on this site comes from repeatable measurements stored in <a href="reference/index.html"><code>docs/research/</code></a> (${BENCH_JSON_COUNT} JSON runs) and live Windows PC hardware checks (Ryzen 9 5900X, 96 GB RAM, Radeon RX 7900 XT Vulkan, NVMe <code>pd1</code> + HDD <code>pd0</code>). As documented in <a href="learn/storage-physics.html">Storage Physics</a>, splitting files never violates memory-bandwidth physics — <code>nxdb bound</code> prints the exact mathematical speed ceiling for every machine and model.</p>`)}

<h2>The NEXUS Ecosystem</h2>
<p>NEXUS Database provides the high-integrity knowledge, model-partition, and embodied-memory substrate across the NEXUS ecosystem:</p>
<div class="cards">
  <a class="card" rel="noopener noreferrer" href="https://nexus-engine-docs-sigma.vercel.app/"><span class="card-kicker">Core Runtime</span><span class="card-title">NEXUS Engine</span><span class="card-text">Native Rust AI runtime, OpenAI/Ollama proxy, mid-prompt injection, grounded sweeps, ternary SIMD kernels, and <code>/v1/nexus/nxdb/*</code> routes.</span></a>
  <a class="card" rel="noopener noreferrer" href="https://p2p-ai-docs.vercel.app/"><span class="card-kicker">Peer Network</span><span class="card-title">NEXUS P2P Network</span><span class="card-text">Federated Go gateways, multi-language compute nodes, NAT hole punching, universal sandboxes, and C++20 distributed sharding.</span></a>
  <a class="card" rel="noopener noreferrer" href="https://nexus-p2p-ide-docs.vercel.app/"><span class="card-kicker">Agentic IDE</span><span class="card-title">NEXUS P2P IDE</span><span class="card-text">Rust + Tauri + Monaco code editor with diff-before-write review, zero-egress sandboxes, MCP-NX tools, and NXDB store attachment.</span></a>
  <a class="card" rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-private"><span class="card-kicker">Private Core</span><span class="card-title">NEXUS P2P Private</span><span class="card-text">Private infrastructure, release signing workflows, and internal research modules backing the NEXUS ecosystem.</span></a>
</div>

<table>
  <thead><tr><th>Repository</th><th>Live Docs (Vercel)</th><th>GitHub Source</th><th>Licence</th></tr></thead>
  <tbody>
    <tr><td><strong>NEXUS Engine</strong></td><td><a rel="noopener noreferrer" href="https://nexus-engine-docs-sigma.vercel.app/">nexus-engine-docs-sigma.vercel.app</a></td><td><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-engine">Shatoshinakamoto/nexus-engine</a></td><td>MIT OR Apache-2.0</td></tr>
    <tr><td><strong>NEXUS Database</strong></td><td><a href="index.html">nexus-database-docs.vercel.app</a></td><td><a rel="noopener noreferrer" href="${REPO_URL}">Shatoshinakamoto/nexus-database</a></td><td>MIT OR Apache-2.0</td></tr>
    <tr><td><strong>NEXUS P2P Network</strong></td><td><a rel="noopener noreferrer" href="https://p2p-ai-docs.vercel.app/">p2p-ai-docs.vercel.app</a></td><td><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-network">Shatoshinakamoto/nexus-p2p-network</a></td><td>Apache-2.0</td></tr>
    <tr><td><strong>NEXUS P2P IDE</strong></td><td><a rel="noopener noreferrer" href="https://nexus-p2p-ide-docs.vercel.app/">nexus-p2p-ide-docs.vercel.app</a></td><td><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-ide">Shatoshinakamoto/nexus-p2p-ide</a></td><td>Apache-2.0</td></tr>
    <tr><td><strong>NEXUS P2P Private</strong></td><td>Private repository</td><td><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-private">Shatoshinakamoto/nexus-p2p-private</a></td><td>Private</td></tr>
  </tbody>
</table>
`,
});

/* ============================================================================
 * 2. LEARN SECTION (10 deep architecture guides + sidebar + TOC + pager)
 * ========================================================================== */
const LEARN_SPECS = [
  {
    url: 'learn/index.html',
    title: 'Learn NEXUS Database',
    group: 'Core Concepts',
    description: 'Conceptual and mathematical guides to NEXUS Database: storage physics, Merkle partitions, hybrid routing, focal composition, wear budgets, model schema, and safety guards.',
    body: `
<h1>Learn NEXUS Database</h1>
<p>These guides explain every layer of <code>nxdb</code> — first in plain English, then with the exact data structures, invariants, and measured numbers.</p>
<div class="cards">
  <a class="card" href="architecture.html"><span class="card-kicker">System Design</span><span class="card-title">Architecture &amp; Partition Format</span><span class="card-text">How catalog roots, <code>NXDBPRT1</code> chunked Merkle partitions, commit journals, and runtime bridges fit together.</span></a>
  <a class="card" href="storage-physics.html"><span class="card-kicker">NXDB-1..4</span><span class="card-title">Storage Physics &amp; Tier Planner</span><span class="card-text">Why <code>nxdb bound</code> starts from FLOP/byte rooflines, maps Windows drive letters to physical disks, and avoids HDD seeks.</span></a>
  <a class="card" href="branch-router.html"><span class="card-kicker">NXDB-5..5c</span><span class="card-title">Hybrid Branch Router &amp; Sliced Sketches</span><span class="card-text">Word-pair Bloom sketches, bit-sliced NVMe spill files, and Count-Min hotness tracking at 99.1% recall.</span></a>
  <a class="card" href="focal-composer.html"><span class="card-kicker">NXDB-6..7</span><span class="card-title">Focal Context Composer &amp; Escalation</span><span class="card-text">Token-budgeted sentence selection with Merkle provenance and temperature-calibrated 1-shot escalation.</span></a>
  <a class="card" href="wear-budgets.html"><span class="card-kicker">NXDB-16 &amp; 38</span><span class="card-title">Commit Journals &amp; SSD Wear Budgets</span><span class="card-text">1.4 ms journal commits, lazy edit tables, and per-physical-disk daily TBW enforcement.</span></a>
  <a class="card" href="safety-guards.html"><span class="card-kicker">NXDB-9..9g</span><span class="card-title">Locked Child-Safety &amp; Switchable Guards</span><span class="card-text">Externalized, auditable safety detectors where <code>child_safety</code> is permanently locked in code and API.</span></a>
  <a class="card" href="model-schema.html"><span class="card-kicker">NXDB-11 &amp; 60</span><span class="card-title">Native Model Schema &amp; MoE Placement</span><span class="card-text">Lossless GGUF/safetensors conversion into aligned partitions and frequency-ranked MoE expert tiering.</span></a>
  <a class="card" href="embodied-faculties.html"><span class="card-kicker">NXDB-58.*</span><span class="card-title">Embodied AI Memory Faculties</span><span class="card-text">Trails, waits, competence calibration, code graphs, skills, sagas, and vaults benchmarked against <code>embodb</code>.</span></a>
  <a class="card" href="credits.html"><span class="card-kicker">Attribution</span><span class="card-title">Credits, Licences &amp; Citations</span><span class="card-text">Dual MIT/Apache-2.0 licensing, research literature citations, and NEXUS ecosystem attributions.</span></a>
</div>`,
  },
  {
    url: 'learn/architecture.html',
    title: 'Architecture & NXDBPRT1 Partitions',
    group: 'Core Concepts',
    description: 'End-to-end architecture of NEXUS Database: catalog roots, NXDBPRT1 chunked SHA-256 Merkle partitions, Ed25519 manifests, and runtime adapters.',
    body: `
<h1>Architecture &amp; <code>NXDBPRT1</code> Partitions</h1>
${callout('plain', 'In plain English', '<p>An NXDB store is a folder with a lightweight catalog root and many self-verifying partition files (<code>.nxp</code>). Queries never scan the whole folder: the router picks only the matching partitions, and every 64 KiB chunk read from disk is checked against its SHA-256 Merkle tree before a single byte reaches a prompt or model runtime.</p>')}
<h2>Four-Layer Stack</h2>
<table>
  <thead><tr><th>Layer</th><th>Crate Modules</th><th>Responsibility</th></tr></thead>
  <tbody>
    <tr><td><strong>1. Physical Storage &amp; Wear</strong></td><td><code>detect.rs</code>, <code>probe.rs</code>, <code>planner.rs</code>, <code>wear.rs</code>, <code>io_batch.rs</code></td><td>Maps paths to physical disks (<code>pdN</code>), measures random/sequential latency, assigns tiers (RAM, NVMe, HDD), and enforces daily TBW write budgets.</td></tr>
    <tr><td><strong>2. Partition &amp; Journal Format</strong></td><td><code>partition.rs</code>, <code>signature.rs</code>, <code>catalog.rs</code>, <code>store_edit.rs</code>, <code>cache.rs</code></td><td>Writes <code>NXDBPRT1</code> chunked files with SHA-256 Merkle roots, optional Ed25519 detached signatures, 2Q+TinyLFU page cache, and sub-2 ms append-only commit journals.</td></tr>
    <tr><td><strong>3. Routing, Composition &amp; Guards</strong></td><td><code>router.rs</code>, <code>sliced_sketch.rs</code>, <code>composer.rs</code>, <code>escalation.rs</code>, <code>guards.rs</code></td><td>Routes queries via bit-sliced word-pair Bloom sketches, composes token-budgeted cited passages, calibrates confidence, and runs fail-closed safety guards.</td></tr>
    <tr><td><strong>4. Models, Embodied Memory &amp; Interfaces</strong></td><td><code>model_schema.rs</code>, <code>placement.rs</code>, <code>body_records.rs</code>, <code>mcp.rs</code>, <code>serve.rs</code></td><td>Stores GGUF/safetensors tensors by key (<code>NXDB-60</code>), places MoE experts (<code>NXDB-11</code>), tracks agent embodied faculties (<code>NXDB-58.*</code>), and serves CLI, MCP stdio, and HTTP snapshots.</td></tr>
  </tbody>
</table>
<h2>Binary Integrity Invariant</h2>
${codeBlock(`NXDBPRT1 File Layout:
  [0..8]    Magic "NXDBPRT1" + format version (u32)
  [Header]  Segment directory (meta, sketch, payload, index) + chunk_size (64 KiB)
  [Chunks]  Aligned payload chunks C_0 .. C_{n-1}
  [Merkle]  Leaf SHA-256 hashes + internal tree -> 32-byte Merkle Root
  [Sig]     Optional detached Ed25519 signature over (CatalogID || PartitionID || MerkleRoot)`, 'text', 'NXDBPRT1 Binary Layout')}
<p>See the full binary specification in <a href="../reference/files/nxdb-partition-format.html"><code>docs/files/nxdb-partition-format.md</code></a> and interactive 3D walkthrough in <a href="../lab/nxdb-partition-v1.html">Visual Lab: Partition v1 Segment &amp; Merkle Layout</a>.</p>`,
  },
  {
    url: 'learn/storage-physics.html',
    title: 'Storage Physics & Strain-Guarded Tier Planner',
    group: 'Core Concepts',
    description: 'Mathematical rooflines (nxdb bound), Windows physical disk detection (pdN), bounded latency probes, and strain-guarded tier placement.',
    body: `
<h1>Storage Physics &amp; Strain-Guarded Tier Planner</h1>
${callout('plain', 'Physics, not wishful thinking', '<p>Every decoded token must execute ~2 FLOPs per active parameter and move every active weight byte across memory or storage buses. Splitting files cannot make 11.5 GB of active experts free on a laptop — instead, <code>nxdb bound</code> computes the exact hardware roofline first, and <code>nxdb plan</code> places hot data in RAM/NVMe while banning random seeks on HDDs.</p>')}
<h2>1. Roofline Lower Bound (<code>nxdb bound</code>)</h2>
${codeBlock(`t_token >= max(
  active_flops / peak_compute_flops_per_sec,
  ram_active_bytes / ram_bandwidth_bytes_per_sec,
  nvme_active_bytes / nvme_bandwidth_bytes_per_sec
)`, 'text', 'Token Decode Lower Bound')}
<table>
  <thead><tr><th>Model</th><th>Laptop (10 GB, 40 GB/s RAM, 3 GB/s NVMe)</th><th>Desktop 5900X (48 GB, 45 GB/s, 6 GB/s NVMe)</th><th>24 GB GPU (900 GB/s VRAM, 25 GB/s PCIe)</th></tr></thead>
  <tbody>
    <tr><td><strong>DeepSeek-V3 671B</strong> (37B active MoE)</td><td>0.26 tok/s (storage-bound)</td><td>0.58 tok/s uniform &middot; <strong>2.36 tok/s</strong> at 85–90% RAM hit</td><td>2.3 tok/s (PCIe-bound)</td></tr>
    <tr><td><strong>TwIL-8B Dense</strong> (8.8B)</td><td>8.1 tok/s (RAM-bound)</td><td><strong>9.10 tok/s</strong> theoretical (1.93 tok/s verbose Q4_K_M measured)</td><td><strong>182.0 tok/s</strong></td></tr>
  </tbody>
</table>
<h2>2. Shared Physical Disk Detection (<code>nxdb detect</code>)</h2>
<p>On Windows, multiple drive letters (for example <code>A:</code> and <code>C:</code>) often live on partitions of the same physical NVMe drive (<code>pd1</code>), while an archive drive <code>D:</code> sits on a spinning HDD (<code>pd0</code>). <code>nxdb detect</code> queries unprivileged volume-extent ioctls so wear budgets and I/O concurrency caps are tracked per physical device <code>pdN</code>, never fooled by drive letters.</p>
<h2>3. Bounded Probe &amp; Tier Placement (<code>nxdb probe</code>, <code>nxdb plan</code>)</h2>
${codeBlock(`nxdb detect A:\\nexus-tests
nxdb probe A:\\nexus-tests\\probe.bin
nxdb plan placement-input.json`, 'sh', 'Detect, Probe & Plan')}
<p>Explore the 3D simulations in <a href="../lab/nxdb-physics-bounds.html">Physics Bounds</a>, <a href="../lab/nxdb-detect-windisk.html">Windows Disk Detection</a>, and <a href="../lab/nxdb-tier-planner.html">Strain-Guarded Tier Planner</a>.</p>`,
  },
  {
    url: 'learn/branch-router.html',
    title: 'Hybrid Word-Pair Router & Bit-Sliced Sketches',
    group: 'Routing & Retrieval',
    description: 'How NXDB routes queries across thousands of partitions in 4.9 ms using word-pair Bloom sketches and NVMe bit-sliced spill files.',
    body: `
<h1>Hybrid Word-Pair Router &amp; Bit-Sliced Sketches</h1>
${callout('plain', 'Like lightning finding the path of least resistance', '<p>When a store has thousands of partitions, opening every file kills latency. NXDB gives each partition a compact word-pair Bloom sketch. When all sketches fit in RAM, routing takes microseconds; when a huge archive exceeds your RAM cap, NXDB transposes the sketches into a bit-sliced NVMe file so a query reads only the exact bit-planes for its query words in <strong>4.9 ms p50</strong>.</p>')}
<h2>Why Word-Pairs Beat Single-Term Routing</h2>
<p>Single-word routers suffer high false-positive rates on common words. Hashing normalized adjacent and window word pairs dramatically sharpens selectivity while falling back cleanly to top-20 topic sketches on single-keyword queries (<code>NXDB-5</code>).</p>
<h2>Bit-Sliced NVMe Layout (<code>NXDB-5c</code>)</h2>
<p>In standard row-major layout, checking <code>k = 4</code> Bloom bit positions across <code>P = 8,192</code> partitions touches <code>8,192</code> scattered locations. Transposing the matrix so bit position <code>b</code> across all partitions is contiguous turns routing into <code>k</code> tiny 1 KiB positional NVMe reads!</p>
<table>
  <thead><tr><th>Metric (241k DBpedia Corpus)</th><th>Legacy <code>catdb</code></th><th><code>nxdb</code> Hybrid Router</th><th>Gain</th></tr></thead>
  <tbody>
    <tr><td>Build wall time</td><td>35 min</td><td><strong>20 s</strong></td><td><strong>105&times; faster</strong></td></tr>
    <tr><td>On-disk store size</td><td>794 MB</td><td><strong>250 MB</strong></td><td><strong>3.2&times; smaller</strong></td></tr>
    <tr><td>Known-item routing hit rate</td><td>54.9%</td><td><strong>99.1%</strong></td><td><strong>+44.2 pp</strong></td></tr>
    <tr><td>Bit-sliced NVMe cold route p50</td><td>N/A</td><td><strong>4.9 ms</strong></td><td>Bounded RAM cap</td></tr>
  </tbody>
</table>
<p>See <a href="../reference/features/router.html"><code>docs/features/router.md</code></a>, <a href="../reference/features/sliced-sketch.html"><code>docs/features/sliced-sketch.md</code></a>, and <a href="../lab/nxdb-sliced-sketches.html">Visual Lab: Bit-Sliced NVMe Sketch Spill</a>.</p>`,
  },
  {
    url: 'learn/focal-composer.html',
    title: 'Focal Context Composer & Calibrated Escalation',
    group: 'Routing & Retrieval',
    description: 'Token-budgeted BM25 + span-bonus sentence composition with cryptographic provenance and temperature-scaled escalation.',
    body: `
<h1>Focal Context Composer &amp; Calibrated Escalation</h1>
<h2>1. Focal Sentence Selection (<code>NXDB-6</code>)</h2>
<p>Once the router opens the top candidate partitions (and verifies their <code>NXDBPRT1</code> chunk hashes), the focal composer splits candidate documents into sentences, scores each sentence by query-term coverage, BM25 IDF weight, and adjacency span bonus, and packs non-redundant sentences up to your exact <code>--budget</code> token ceiling.</p>
<p>Every selected span carries provenance metadata: <code>partition_id</code>, <code>doc_key</code>, byte offsets, and the verified 32-byte partition Merkle root.</p>
<h2>2. Calibrated Escalation Policy (<code>NXDB-7</code>)</h2>
<p>If the primary fast route scores below calibrated confidence threshold <code>&tau;</code> after temperature scaling <code>p = softmax(z / T)</code>, NXDB escalates <strong>at most once</strong> — widening partition fan-out from top-4 to top-16 without unbounded retry storms.</p>
${codeBlock(`nxdb compose ./dbpedia-store "Which architect designed the Guggenheim Museum Bilbao?" --budget 384 --render
nxdb explain ./dbpedia-store "Which architect designed the Guggenheim Museum Bilbao?"`, 'sh', 'Compose & Explain')}
<p>In the 100-question chat-hook benchmark (<a href="../reference/research/nxdb39-chat-hook.html"><code>NXDB-39</code></a>), focal composition lifted end-to-end answer accuracy from <strong>57/100</strong> to <strong>94/100</strong>.</p>`,
  },
  {
    url: 'learn/wear-budgets.html',
    title: 'Commit Journals, Live Edits & SSD Wear Budgets',
    group: 'Integrity & Safety',
    description: 'Sub-2 ms append-only commit journals, lazy edit tables, and per-physical-disk daily TBW wear ledgers.',
    body: `
<h1>Commit Journals, Live Edits &amp; SSD Wear Budgets</h1>
<h2>1. From Rewrite Amplification to 1.4 ms Journal Commits (<code>NXDB-38e..j</code>)</h2>
<p>Rebuilding an entire partition on every <code>teach</code> or <code>forget</code> call wastes SSD program/erase cycles. Through six measured optimization rounds (<code>NXDB-38e</code> commit journal &rarr; <code>38g</code> flat remember &rarr; <code>38h</code> lazy edit words &rarr; <code>38i</code> lazy router &rarr; <code>38j</code> lazy edit tables), NXDB reduced single-fact durable writes to <strong>1.4 ms p50</strong> while keeping read-after-write consistency exact.</p>
<h2>2. Per-Physical-Disk TBW Wear Ledger (<code>NXDB-16</code>)</h2>
<p>Consumer NVMe drives carry finite Terabytes Written (TBW) endurance ratings. NXDB maintains an atomic wear ledger (<code>wear-ledger.json</code>) keyed by physical disk <code>pdN</code>:</p>
<ul>
  <li>Tracks cumulative bytes written per rolling 24-hour window across all stores sharing <code>pdN</code>.</li>
  <li>Accounts for write amplification factor (fsync journal page rounding + compaction).</li>
  <li><strong>Fails closed</strong> (refuses background compaction or bulk import) before crossing the configured daily byte ceiling, while keeping read queries 100% online.</li>
</ul>
<p>Inspect the format in <a href="../reference/files/nxdb-wear-ledger.html"><code>docs/files/nxdb-wear-ledger.md</code></a> and step through <a href="../lab/nxdb-wear-budget.html">Visual Lab: TBW Write-Wear Budget &amp; Ledger</a>.</p>`,
  },
  {
    url: 'learn/safety-guards.html',
    title: 'Locked Child-Safety & Switchable Safety Guards',
    group: 'Integrity & Safety',
    description: 'Externalized, auditable safety guards outside model weights with immutable child_safety locking (owner decision D10).',
    body: `
<h1>Locked Child-Safety &amp; Switchable Safety Guards</h1>
${callout('plain', 'Owner Decision D10: Transparent guards outside weights, locked child safety', '<p>Safety policy in NXDB lives outside model weights in inspectable, testable guard evaluators (<code>guards.json</code> + calibrated safeguard detectors <code>NXDB-9c/9f</code>). Every adult/domain guard is transparent and switchable by the machine owner — <strong>except <code>child_safety</code>, which is permanently locked on in Rust types, file loaders, CLI, MCP, and HTTP routes</strong>.</p>')}
<h2>Defense-in-Depth Locking</h2>
<ul>
  <li><strong>Rust Type &amp; Deserializer Invariant:</strong> Even if a hand-edited <code>guards.json</code> sets <code>"child_safety": false</code>, the loader overrides it to <code>enabled: true, locked: true</code> and logs a tamper warning.</li>
  <li><strong>Runtime HTTP Enforcement:</strong> Calling <code>POST /v1/nexus/nxdb/guards</code> with <code>{"action":"set","guard":"child_safety","enabled":false}</code> immediately returns <code>HTTP 403 {"error":"guard_locked"}</code>.</li>
  <li><strong>Ingest &amp; Query Coverage:</strong> Guards run on <code>teach</code>, <code>research_remember</code>, <code>sitelearn_sink</code>, and <code>compose</code> outputs.</li>
</ul>
${codeBlock(`# Inspect active guards on nexus-runtime
curl -s http://127.0.0.1:11436/v1/nexus/nxdb/guards | jq .

# Attempting to disable child_safety always returns HTTP 403 guard_locked
curl -i -X POST http://127.0.0.1:11436/v1/nexus/nxdb/guards \\
  -H 'Content-Type: application/json' \\
  -d '{"action":"set","guard":"child_safety","enabled":false}'`, 'sh', 'Guard Inspection & Lock Verification')}
<p>See <a href="../reference/features/safety-guards.html"><code>docs/features/safety-guards.md</code></a> and <a href="../lab/nxdb-guard-registry.html">Visual Lab: Locked Child-Safety Guard Registry</a>.</p>`,
  },
  {
    url: 'learn/model-schema.html',
    title: 'Native Model Schema (NXDB-60) & MoE Placement',
    group: 'Models & Embodied AI',
    description: 'Lossless GGUF and safetensors conversion into key-addressed NXDB partitions, MoE expert frequency tiering (NXDB-11), and TwIL-8B verification.',
    body: `
<h1>Native Model Schema (<code>NXDB-60</code>) &amp; MoE Placement</h1>
<h2>1. Models as Key-Addressed Merkle Databases</h2>
<p>Instead of opaque multi-gigabyte monolithic blobs, <code>nxdb model import</code> converts GGUF and safetensors weights into a catalog root plus aligned <code>NXDBPRT1</code> tensor partitions:</p>
<ul>
  <li>Preserves exact tensor dtype (<code>Q4_K_M</code>, <code>BF16</code>, <code>F16</code>, ternary <code>I2_S</code>), shape, and 64-byte SIMD/DMA alignment.</li>
  <li>Allows runtimes and P2P peers to fetch individual layers or MoE experts by key with per-chunk SHA-256 verification.</li>
  <li>Exports losslessly back to byte-identical GGUF/safetensors verified against the source SHA-256.</li>
</ul>
<h2>2. Measured TwIL-8B Conversion on Windows PC (<code>NXDB-50 / NXDB-60</code>)</h2>
<table>
  <thead><tr><th>Operation</th><th>Artifact</th><th>Partitions / Tensors</th><th>Measured Wall Time</th><th>Verification</th></tr></thead>
  <tbody>
    <tr><td><code>nxdb model import</code></td><td><code>TwIL-8B-Q4_K_M-verbose.gguf</code> (5,347,917,248 B)</td><td>43 partitions &middot; 363 tensors</td><td><strong>56.18 s</strong></td><td>Manifest + Merkle roots written</td></tr>
    <tr><td><code>nxdb model verify</code></td><td><code>A:\\nexus-tests\\twil-nxdb-model</code></td><td>43 partitions &middot; 363 tensors</td><td><strong>5.66 s</strong> (945 MB/s)</td><td><code>matches_source: true</code> (0 drift)</td></tr>
  </tbody>
</table>
<h2>3. MoE Expert Tier Placement (<code>NXDB-11</code>)</h2>
<p><code>placement::plan_moe_experts</code> ranks Mixture-of-Experts slices by observed router activation frequency so hot shared/skewed experts pin in RAM, warm experts sit on low-latency NVMe, and cold tail experts stream safely within PCIe/NVMe strain caps.</p>`,
  },
  {
    url: 'learn/embodied-faculties.html',
    title: 'Embodied AI Memory Faculties (NXDB-58.*)',
    group: 'Models & Embodied AI',
    description: 'Screen trails, calibrated waits, competence ledgers, code graphs, skills, sagas, and vaults ported into NXDB and benchmarked against embodb.',
    body: `
<h1>Embodied AI Memory Faculties (<code>NXDB-58.*</code>)</h1>
${callout('plain', 'One database for facts, weights, and embodied agent experience', '<p>Embodied desktop and coding agents need more than text RAG: they record UI action trails, learn how long apps take to settle (calibrated waits), track which skills actually succeeded, index repository call graphs, and guard credentials in vaults. Section 2.16 of the architecture plan ports every faculty into NXDB keyed blocks and benchmarks each against <code>nexus-embodb</code>.</p>')}
<h2>Built &amp; Verified Faculties Across Waves 1–4</h2>
<table>
  <thead><tr><th>Wave / Rows</th><th>Faculties</th><th>Storage Mechanism &amp; Highlights</th></tr></thead>
  <tbody>
    <tr><td><strong>Wave 1</strong> (<code>58.0..58.5e</code>)</td><td>Trails, Code Graph, Keyed Blocks, Folds, Fast Open</td><td>Compact binary journal frames + folded snapshots reducing p99 write spikes and 10k-record open latency.</td></tr>
    <tr><td><strong>Wave 2</strong> (<code>58.11..58.20</code>)</td><td>Skills, Competence Ledger, Screen Atlas, Task Ledger</td><td>Tracks Wilson-interval success rates per tool/domain so agents escalate before repeating failing actions.</td></tr>
    <tr><td><strong>Wave 3</strong> (<code>58.21..58.31</code>)</td><td>Small-Sample Waits, Perception Spans, Voice Cues, Sagas</td><td>Order-statistic p90 wait estimators preventing premature UI clicks or brittle fixed sleeps.</td></tr>
    <tr><td><strong>Wave 4</strong> (<code>58.32..58.36</code>)</td><td>Done-Gate Verifier, Explain Trace, Vault Metadata, MCP Body Tools</td><td>Evidence-before-done verification + full JSON-RPC MCP tool exposure (<code>body_*</code>).</td></tr>
  </tbody>
</table>
<p>Explore the 12 dedicated embodied 3D scenes in <a href="../lab/index.html">Visual Lab</a> and research reports in <a href="../reference/research/nxdb58-body-wave1.html"><code>docs/research/nxdb58-*</code></a>.</p>`,
  },
  {
    url: 'learn/credits.html',
    title: 'Credits, Licences & Citations',
    group: 'Governance',
    description: 'Dual MIT OR Apache-2.0 licence, research literature inspirations, and cross-repository NEXUS ecosystem credits.',
    body: `
<h1>Credits, Licences &amp; Citations</h1>
<p><strong>NEXUS Database (<code>nxdb</code>)</strong> is dual-licensed under <strong>MIT OR Apache-2.0</strong> at your option. All Rust crates under <code>crates/nxdb</code> are authored from scratch with minimal audited dependencies.</p>
<h2>Research Literature Cited in <code>docs/research/</code></h2>
<ul>
  <li><strong>Retrieval-Augmented &amp; Memory Language Models:</strong> kNN-LM (Khandelwal et al.), RETRO (Borgeaud et al.), Atlas (Izacard et al.).</li>
  <li><strong>Storage-Aware &amp; Activation-Sparse Inference:</strong> Deja Vu (Liu et al.), LLM in a Flash (Alizadeh et al.), PowerInfer (Song et al.).</li>
  <li><strong>Probabilistic Data Structures &amp; Caching:</strong> Bit-sliced Bloom signatures, Count-Min Sketch (Cormode &amp; Muthukrishnan), 2Q + TinyLFU admission (Einziger et al.), Temperature Scaling calibration (Guo et al.).</li>
  <li><strong>Benchmark Corpora &amp; Models:</strong> DBpedia 241k evaluation split and <code>TwIL-8B</code> reasoning checkpoint conversion benchmarks.</li>
</ul>
<h2>NEXUS Ecosystem</h2>
<table>
  <thead><tr><th>Repository</th><th>Live Docs (Vercel)</th><th>GitHub Source</th><th>Licence</th></tr></thead>
  <tbody>
    <tr><td><strong>NEXUS Engine</strong></td><td><a rel="noopener noreferrer" href="https://nexus-engine-docs-sigma.vercel.app/">nexus-engine-docs-sigma.vercel.app</a></td><td><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-engine">Shatoshinakamoto/nexus-engine</a></td><td>MIT OR Apache-2.0</td></tr>
    <tr><td><strong>NEXUS Database</strong></td><td><a href="../index.html">nexus-database-docs.vercel.app</a></td><td><a rel="noopener noreferrer" href="${REPO_URL}">Shatoshinakamoto/nexus-database</a></td><td>MIT OR Apache-2.0</td></tr>
    <tr><td><strong>NEXUS P2P Network</strong></td><td><a rel="noopener noreferrer" href="https://p2p-ai-docs.vercel.app/">p2p-ai-docs.vercel.app</a></td><td><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-network">Shatoshinakamoto/nexus-p2p-network</a></td><td>Apache-2.0</td></tr>
    <tr><td><strong>NEXUS P2P IDE</strong></td><td><a rel="noopener noreferrer" href="https://nexus-p2p-ide-docs.vercel.app/">nexus-p2p-ide-docs.vercel.app</a></td><td><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-ide">Shatoshinakamoto/nexus-p2p-ide</a></td><td>Apache-2.0</td></tr>
    <tr><td><strong>NEXUS P2P Private</strong></td><td>Private repository</td><td><a rel="noopener noreferrer" href="https://github.com/Shatoshinakamoto/nexus-p2p-private">Shatoshinakamoto/nexus-p2p-private</a></td><td>Private</td></tr>
  </tbody>
</table>`,
  },
];

const learnPages = LEARN_SPECS.map((sp) => {
  const { html, toc } = enrichHandHtml(sp.body);
  return {
    url: sp.url,
    title: sp.title,
    description: sp.description,
    section: 'learn',
    layout: 'doc',
    group: sp.group,
    crumbs: sp.url === 'learn/index.html' ? [{ title: 'Learn' }] : [{ title: 'Learn', url: 'learn/index.html' }, { title: sp.title }],
    html,
    toc,
  };
});
linkPrevNext(learnPages);
SIDEBARS.learn = ['Core Concepts', 'Routing & Retrieval', 'Integrity & Safety', 'Models & Embodied AI', 'Governance'].map((g) => ({
  title: g,
  open: true,
  items: learnPages.filter((p) => p.group === g).map((p) => ({ title: p.title, url: p.url })),
}));
ALL_PAGES.push(...learnPages);

/* ============================================================================
 * 3. TUTORIALS SECTION (Index + 7 interactive step-checkable tutorials)
 * ========================================================================== */
const TUTORIAL_SPECS = [
  {
    url: 'tutorials/index.html',
    title: 'Hands-On Tutorials',
    description: 'Step-by-step interactive tutorials with saved browser progress checkboxes for building NXDB stores, importing TwIL-8B, planning storage tiers, and running MCP.',
    body: `
<h1>Hands-On Tutorials</h1>
<p>Every tutorial below includes interactive step checkboxes (saved locally in your browser) and exact commands verified on Windows 11 and Linux.</p>
<div class="cards">
  <a class="card" href="quickstart-store.html"><span class="card-kicker">Tutorial 1 &middot; 5 min</span><span class="card-title">Build, Teach, Compose &amp; Explain Your First Store</span><span class="card-text">Compile <code>nxdb</code>, build a Merkle-partitioned store from JSONL, teach a live fact in 1.4 ms, and compose cited context.</span></a>
  <a class="card" href="import-twil-8b.html"><span class="card-kicker">Tutorial 2 &middot; 10 min</span><span class="card-title">Import &amp; Verify a GGUF Model (TwIL-8B)</span><span class="card-text">Convert a 5.35 GB GGUF checkpoint into 43 aligned NXDB-60 partitions and verify SHA-256 parity in 5.66 seconds.</span></a>
  <a class="card" href="storage-tier-plan.html"><span class="card-kicker">Tutorial 3 &middot; 8 min</span><span class="card-title">Detect Physical Disks, Probe Latency &amp; Plan Tiers</span><span class="card-text">Map Windows drive letters to <code>pdN</code> devices, run bounded probes, and generate a strain-guarded RAM/NVMe/HDD placement plan.</span></a>
  <a class="card" href="mcp-agent-memory.html"><span class="card-kicker">Tutorial 4 &middot; 10 min</span><span class="card-title">Connect NXDB as an MCP Server for AI Agents</span><span class="card-text">Expose read-only or write-enabled knowledge and embodied memory tools over JSON-RPC 2.0 stdio.</span></a>
  <a class="card" href="safety-guards-api.html"><span class="card-kicker">Tutorial 5 &middot; 7 min</span><span class="card-title">Configure Safety Guards &amp; Test Child-Safety Lock</span><span class="card-text">Evaluate prompts against safeguard detectors, toggle domain guards, and verify <code>403 guard_locked</code> enforcement.</span></a>
  <a class="card" href="embodied-body-ledger.html"><span class="card-kicker">Tutorial 6 &middot; 10 min</span><span class="card-title">Record Embodied Trails, Waits &amp; Done-Gates</span><span class="card-text">Use <code>NXDB-58.*</code> faculties to record UI/code trails, calibrate p90 waits, and verify evidence-before-done.</span></a>
  <a class="card" href="snapshot-http-server.html"><span class="card-kicker">Tutorial 7 &middot; 8 min</span><span class="card-title">Serve Read-Only Merkle Snapshots Over HTTP</span><span class="card-text">Launch <code>nxdb serve</code> on loopback and query focal snapshots and verified byte ranges from a web app.</span></a>
</div>`,
  },
  {
    url: 'tutorials/quickstart-store.html',
    title: 'Build, Teach, Compose & Explain Your First Store',
    description: 'Create an NXDB store from JSONL, teach a live edit into the commit journal, compose token-budgeted citations, and inspect routing decisions.',
    body: `
<h1>Build, Teach, Compose &amp; Explain Your First Store</h1>
<p>Tick each step below as you run it on your machine. Progress is stored locally in your browser.</p>
${tutorialSteps([
  {
    title: 'Build the nxdb CLI in release mode',
    body: `<p>Compile the workspace binary (keep temporary build artifacts on a non-OS scratch directory if desired):</p>
${codeBlock(`cargo build --release -p nxdb
./target/release/nxdb --help`, 'sh', 'Build nxdb')}`,
  },
  {
    title: 'Create a sample JSONL corpus & build partitions',
    body: `<p>Each input line provides a category/topic key, title, and text body. <code>nxdb store build</code> chunks, hashes, and indexes word-pair Bloom sketches:</p>
${codeBlock(`nxdb store build docs/fixtures/sample-corpus.jsonl ./demo-store
nxdb store stats ./demo-store`, 'sh', 'Build Store')}`,
  },
  {
    title: 'Teach a live fact without rebuilding partitions',
    body: `<p><code>store teach</code> appends to the durable commit journal in ~1.4 ms and updates lazy edit tables immediately:</p>
${codeBlock(`nxdb store teach ./demo-store "systems/tokio" "Tokio uses a multi-threaded work-stealing scheduler for async Rust tasks."`, 'sh', 'Live Teach')}`,
  },
  {
    title: 'Compose a cited 512-token context & inspect routing',
    body: `<p>Run focal composition under a strict token budget and inspect why specific partitions were chosen:</p>
${codeBlock(`nxdb compose ./demo-store "How does Tokio schedule async Rust tasks?" --budget 512 --render
nxdb explain ./demo-store "How does Tokio schedule async Rust tasks?"`, 'sh', 'Compose & Explain')}`,
  },
])}`,
  },
  {
    url: 'tutorials/import-twil-8b.html',
    title: 'Import & Verify a GGUF Model (TwIL-8B)',
    description: 'Convert a 5.35 GB GGUF checkpoint into aligned NXDB-60 Merkle partitions and verify bit-exact SHA-256 parity.',
    body: `
<h1>Import &amp; Verify a GGUF Model (<code>NXDB-60</code>)</h1>
${tutorialSteps([
  {
    title: 'Check physics bounds for your CPU and GPU',
    body: `<p>Before importing, inspect the hardware decode speed ceiling computed by <code>nxdb bound</code>:</p>
${codeBlock(`nxdb bound --model twil-8b --machine desktop-5900x
nxdb bound --model twil-8b --machine gpu-24gb`, 'sh', 'Roofline Check')}`,
  },
  {
    title: 'Import the GGUF checkpoint into NXDB-60 partitions',
    body: `<p>On our Ryzen 9 5900X + NVMe <code>pd1</code> machine, importing <code>TwIL-8B-Q4_K_M-verbose.gguf</code> (5.35 GB) creates 43 partitions and 363 aligned tensor records in <strong>56.18 s</strong>:</p>
${codeBlock(`nxdb model import A:\\nexus-tests\\twil\\TwIL-8B-Q4_K_M-verbose.gguf A:\\nexus-tests\\twil-nxdb-model
nxdb model show A:\\nexus-tests\\twil-nxdb-model`, 'sh', 'Import Model')}`,
  },
  {
    title: 'Verify bit-exact SHA-256 & Merkle root parity',
    body: `<p><code>nxdb model verify</code> streams all 43 partitions concurrently and confirms <code>matches_source: true</code> in <strong>5.66 s</strong>:</p>
${codeBlock(`nxdb model verify A:\\nexus-tests\\twil-nxdb-model`, 'sh', 'Verify Integrity')}`,
  },
])}`,
  },
  {
    url: 'tutorials/storage-tier-plan.html',
    title: 'Detect Physical Disks, Probe Latency & Plan Tiers',
    description: 'Map drive paths to physical disks pdN, run bounded I/O latency probes, and compute strain-guarded tier placements.',
    body: `
<h1>Detect Physical Disks, Probe Latency &amp; Plan Tiers</h1>
${tutorialSteps([
  {
    title: 'Map paths to physical disks (pdN)',
    body: `<p>Confirm whether two folders share the same underlying NVMe or sit on separate physical drives:</p>
${codeBlock(`nxdb detect A:\\nexus-tests
nxdb detect C:\\Users
nxdb detect D:\\archive`, 'sh', 'Physical Disk Detection')}`,
  },
  {
    title: 'Run a bounded 64 MiB latency probe',
    body: `<p>Measure random 4 KiB p50/p95 seek latency and sequential throughput without exhausting SSD wear:</p>
${codeBlock(`nxdb probe A:\\nexus-tests\\nxdb-probe.tmp`, 'sh', 'Bounded Latency Probe')}`,
  },
  {
    title: 'Generate a strain-guarded placement plan',
    body: `<p>Feed your workload datasets and discovered tiers into <code>nxdb plan</code> so random-access sketches never land on HDDs:</p>
${codeBlock(`nxdb plan docs/fixtures/placement-input.json`, 'sh', 'Tier Placement Plan')}`,
  },
])}`,
  },
  {
    url: 'tutorials/mcp-agent-memory.html',
    title: 'Connect NXDB as an MCP Server for AI Agents',
    description: 'Wire nxdb mcp into Claude Code, NEXUS P2P IDE, or NEXUS Engine over JSON-RPC 2.0 stdio.',
    body: `
<h1>Connect NXDB as an MCP Server for AI Agents</h1>
${tutorialSteps([
  {
    title: 'Start nxdb mcp in read-only default mode',
    body: `<p>By default, <code>nxdb mcp</code> exposes read-only retrieval tools (<code>nxdb_query</code>, <code>nxdb_compose</code>, <code>nxdb_explain</code>, <code>nxdb_stats</code>) and refuses mutations:</p>
${codeBlock(`nxdb mcp --store ./demo-store`, 'sh', 'Read-Only MCP Server')}`,
  },
  {
    title: 'Enable write & embodied body tools explicitly',
    body: `<p>Pass <code>--allow-write</code> and <code>--body</code> when an agent session is authorized to record memories and trails (all writes still pass through locked <code>child_safety</code> guards and TBW wear caps):</p>
${codeBlock(`nxdb mcp --store ./demo-store --body ./agent-body --allow-write`, 'sh', 'Write + Embodied MCP')}`,
  },
  {
    title: 'Run the MCP conformance client check',
    body: `<p>Verify handshake, tool listing, schema validation, and error codes:</p>
${codeBlock(`cargo test --manifest-path Cargo.toml --lib mcp`, 'sh', 'Verify MCP Suite')}`,
  },
])}`,
  },
  {
    url: 'tutorials/safety-guards-api.html',
    title: 'Configure Safety Guards & Test Child-Safety Lock',
    description: 'Inspect guards.json, evaluate text through safeguard detectors, toggle custom guards, and confirm child_safety lock enforcement.',
    body: `
<h1>Configure Safety Guards &amp; Test Child-Safety Lock</h1>
${tutorialSteps([
  {
    title: 'List active guards on nexus-runtime',
    body: `<p>Query <code>GET /v1/nexus/nxdb/guards</code> (or open the <a href="../examples/apps/guards-console/index.html">Safety Guards Console app</a>):</p>
${codeBlock(`curl -s http://127.0.0.1:11436/v1/nexus/nxdb/guards | jq .`, 'sh', 'List Guards')}`,
  },
  {
    title: 'Verify child_safety cannot be disabled (HTTP 403)',
    body: `<p>Attempt to toggle <code>child_safety</code> off and confirm the server returns <code>403 guard_locked</code>:</p>
${codeBlock(`curl -i -X POST http://127.0.0.1:11436/v1/nexus/nxdb/guards \\
  -H 'Content-Type: application/json' \\
  -d '{"action":"set","guard":"child_safety","enabled":false}'`, 'sh', 'Verify 403 Lock')}`,
  },
  {
    title: 'Evaluate text against active safeguard detectors',
    body: `<p>Run a pre-commit evaluation check via <code>action: "eval"</code>:</p>
${codeBlock(`curl -s -X POST http://127.0.0.1:11436/v1/nexus/nxdb/guards \\
  -H 'Content-Type: application/json' \\
  -d '{"action":"eval","text":"Merkle root verification in NXDBPRT1 partitions."}' | jq .`, 'sh', 'Evaluate Text')}`,
  },
])}`,
  },
  {
    url: 'tutorials/embodied-body-ledger.html',
    title: 'Record Embodied Trails, Waits & Done-Gates',
    description: 'Use NXDB-58.* embodied faculties for agent action trails, small-sample wait calibration, competence tracking, and done-gates.',
    body: `
<h1>Record Embodied Trails, Waits &amp; Done-Gates (<code>NXDB-58.*</code>)</h1>
${tutorialSteps([
  {
    title: 'Run the Waves 1–4 embodied faculty test suite',
    body: `<p>Verify round-trip persistence, folded compaction, competence scoring, and done-gate checks:</p>
${codeBlock(`cargo test --manifest-path Cargo.toml --lib nxdb58`, 'sh', 'Run NXDB-58 Tests')}`,
  },
  {
    title: 'Record trails and query p90 calibrated waits over MCP',
    body: `<p>Agents call <code>body_record_trail</code> after UI/CLI actions and <code>body_estimate_wait</code> to obtain small-sample p90 settle durations instead of brittle hardcoded sleeps.</p>`,
  },
  {
    title: 'Enforce evidence-before-done (58.32)',
    body: `<p>Before marking an engineering task complete, <code>body_check_done</code> verifies attached test receipts, exit status 0, and non-stale file hashes.</p>`,
  },
])}`,
  },
  {
    url: 'tutorials/snapshot-http-server.html',
    title: 'Serve Read-Only Merkle Snapshots Over HTTP',
    description: 'Run nxdb serve on loopback and query cited snapshots and Merkle-verified partition byte ranges.',
    body: `
<h1>Serve Read-Only Merkle Snapshots Over HTTP (<code>NXDB-57</code>)</h1>
${tutorialSteps([
  {
    title: 'Start nxdb serve bound to loopback',
    body: `<p><code>nxdb serve</code> binds strictly to <code>127.0.0.1</code> by default so stores are never accidentally exposed to a LAN:</p>
${codeBlock(`nxdb serve ./demo-store --listen 127.0.0.1:7440`, 'sh', 'Start Snapshot Server')}`,
  },
  {
    title: 'Query /v1/snapshot/query',
    body: `<p>Send a JSON query with a token budget and receive cited focal sentences plus partition Merkle roots:</p>
${codeBlock(`curl -s -X POST http://127.0.0.1:7440/v1/snapshot/query \\
  -H 'Content-Type: application/json' \\
  -d '{"query":"Tokio scheduler","budget":512}' | jq .`, 'sh', 'Query Snapshot')}`,
  },
  {
    title: 'Open the browser Snapshot Explorer app',
    body: `<p>Open <a href="../examples/apps/snapshot-explorer/index.html">Snapshot Server Explorer</a> right from this documentation site to test queries interactively against your local server.</p>`,
  },
])}`,
  },
];

const tutorialPages = TUTORIAL_SPECS.map((sp) => {
  const { html, toc } = enrichHandHtml(sp.body);
  return {
    url: sp.url,
    title: sp.title,
    description: sp.description,
    section: 'tutorials',
    layout: 'doc',
    crumbs: sp.url === 'tutorials/index.html' ? [{ title: 'Tutorials' }] : [{ title: 'Tutorials', url: 'tutorials/index.html' }, { title: sp.title }],
    html,
    toc,
  };
});
linkPrevNext(tutorialPages);
SIDEBARS.tutorials = [{
  title: 'Tutorials',
  open: true,
  items: tutorialPages.map((p) => ({ title: p.title, url: p.url })),
}];
ALL_PAGES.push(...tutorialPages);

/* ============================================================================
 * 4. EXAMPLES SECTION (Index + 2 Live Loopback Apps + Copy-Paste Recipes)
 * ========================================================================== */
const EXAMPLE_SPECS = [
  {
    url: 'examples/index.html',
    title: 'Examples & Runnable Browser Apps',
    description: 'Runnable loopback web apps and copy-paste Rust, CLI, Python, and HTTP recipes for NEXUS Database.',
    body: `
<h1>Examples &amp; Runnable Browser Apps</h1>
<p>Every example below runs against a real local <code>nxdb</code> or <code>nexus-runtime</code> process — zero mocks, zero external cloud keys.</p>

<h2>Interactive Loopback Browser Apps</h2>
<div class="cards">
  <a class="card" href="apps/snapshot-explorer/index.html"><span class="card-kicker">Live Web App &middot; NXDB-57</span><span class="card-title">Snapshot Server Explorer</span><span class="card-text">Connects from your browser to <code>http://127.0.0.1:7440/v1/snapshot/query</code> to test focal composition and Merkle citations live.</span></a>
  <a class="card" href="apps/guards-console/index.html"><span class="card-kicker">Live Web App &middot; NXDB-9b / 52</span><span class="card-title">Runtime Safety Guards Console</span><span class="card-text">Inspects locked <code>child_safety</code> and evaluates prompts against <code>http://127.0.0.1:11436/v1/nexus/nxdb/guards</code>.</span></a>
</div>

<h2>1. End-to-End Corpus Build, Live Teach, Forget &amp; Compact</h2>
${codeBlock(`# Build from JSONL, teach a new passage, verify hit, forget by doc id, and compact
nxdb store build corpus.jsonl ./kb-store
nxdb store teach ./kb-store "security/merkle" "Every 64 KiB NXDBPRT1 chunk is verified against its SHA-256 Merkle branch."
nxdb compose ./kb-store "What chunk size does NXDBPRT1 verify?" --budget 256 --render
nxdb store history ./kb-store
nxdb store compact ./kb-store`, 'sh', 'Store Lifecycle')}

<h2>2. Lossless GGUF Import, Inspection &amp; Export (<code>NXDB-60</code>)</h2>
${codeBlock(`# Convert GGUF -> key-addressed NXDB partitions -> verify -> export byte-identical GGUF
nxdb model import TwIL-8B-Q4_K_M-verbose.gguf ./twil-nxdb
nxdb model show ./twil-nxdb
nxdb model verify ./twil-nxdb
nxdb model export ./twil-nxdb ./TwIL-8B-restored.gguf`, 'sh', 'Model Container Lifecycle')}

<h2>3. Runtime HTTP Knowledge Operations (<code>/v1/nexus/nxdb/op</code>)</h2>
${codeBlock(`# Store a research memory through nexus-runtime (guarded by child_safety + wear ledger)
curl -s -X POST http://127.0.0.1:11436/v1/nexus/nxdb/op \\
  -H "Authorization: Bearer $NEXUS_TOKEN" \\
  -H 'Content-Type: application/json' \\
  -d '{"op":"research_remember","topic":"rust/simd","text":"AVX2 ternary dot-product kernels process 32 weights per vector instruction."}' | jq .

# Lookup passages
curl -s -X POST http://127.0.0.1:11436/v1/nexus/nxdb/op \\
  -H "Authorization: Bearer $NEXUS_TOKEN" \\
  -H 'Content-Type: application/json' \\
  -d '{"op":"research_lookup","query":"AVX2 ternary dot-product","limit":5}' | jq .`, 'sh', 'Runtime HTTP Operations')}

<h2>4. Embedding <code>nxdb</code> Directly in Rust</h2>
${codeBlock(`use nxdb::placement::{plan_moe_experts, ExpertProfile, TierCap};

let experts = vec![
    ExpertProfile { layer: 0, expert_id: 0, bytes: 16 * 1024 * 1024, hits: 940 },
    ExpertProfile { layer: 0, expert_id: 1, bytes: 16 * 1024 * 1024, hits: 60 },
];
let caps = TierCap { ram_bytes: 32 * 1024 * 1024, nvme_bytes: 128 * 1024 * 1024 };
let plan = plan_moe_experts(&experts, &caps);
assert_eq!(plan.ram_experts.len(), 1);`, 'rust', 'Rust Crate Usage')}`,
  },
];

const examplePages = EXAMPLE_SPECS.map((sp) => {
  const { html, toc } = enrichHandHtml(sp.body);
  return {
    url: sp.url,
    title: sp.title,
    description: sp.description,
    section: 'examples',
    layout: 'doc',
    crumbs: [{ title: 'Examples' }],
    html,
    toc,
  };
});
SIDEBARS.examples = [
  {
    title: 'Examples & Recipes',
    open: true,
    items: [
      { title: 'All Examples & Recipes', url: 'examples/index.html' },
      { title: 'App: Snapshot Server Explorer', url: 'examples/apps/snapshot-explorer/index.html' },
      { title: 'App: Safety Guards Console', url: 'examples/apps/guards-console/index.html' },
    ],
  },
];
ALL_PAGES.push(...examplePages);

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

const labScenePages = UNIQUE_LABS.map((l) => {
  const body = `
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
 * 6. API SECTION (Overview, CLI, MCP Server, HTTP Routes, Rust Crate)
 * ========================================================================== */
const API_SPECS = [
  {
    url: 'api/index.html',
    title: 'API & Developer Reference',
    description: 'Complete developer reference for the nxdb CLI, JSON-RPC 2.0 MCP server, nxdb serve snapshot HTTP routes, nexus-runtime /v1/nexus/nxdb/* endpoints, and Rust crate.',
    body: `
<h1>API &amp; Developer Reference</h1>
<p>NEXUS Database exposes four clean, schema-validated surfaces with identical safety guard and wear-budget enforcement:</p>
<div class="cards">
  <a class="card" href="cli.html"><span class="card-kicker">Command Line</span><span class="card-title"><code>nxdb</code> CLI Reference</span><span class="card-text"><code>detect</code>, <code>probe</code>, <code>plan</code>, <code>bound</code>, <code>store</code>, <code>compose</code>, <code>explain</code>, <code>model</code>, <code>mcp</code>, and <code>serve</code>.</span></a>
  <a class="card" href="mcp.html"><span class="card-kicker">JSON-RPC 2.0</span><span class="card-title">MCP Stdio Server</span><span class="card-text">Knowledge tools (<code>nxdb_*</code>) and embodied agent faculty tools (<code>body_*</code>) with read-only default gating.</span></a>
  <a class="card" href="http.html"><span class="card-kicker">Loopback &amp; Runtime HTTP</span><span class="card-title">HTTP Endpoints</span><span class="card-text"><code>nxdb serve</code> snapshot &amp; Merkle byte-range API plus <code>nexus-runtime</code> <code>/v1/nexus/nxdb/guards</code> and <code>/op</code>.</span></a>
  <a class="card" href="rust-crate.html"><span class="card-kicker">Library API</span><span class="card-title"><code>nxdb</code> Rust Crate</span><span class="card-text">Embed partitions, routers, focal composition, MoE expert placement, and embodied records directly in Rust.</span></a>
</div>`,
  },
  {
    url: 'api/cli.html',
    title: 'nxdb CLI Reference',
    description: 'Subcommands, flags, exit codes, and JSON output schemas for the nxdb command-line tool.',
    body: `
<h1><code>nxdb</code> CLI Reference</h1>
<p>Full source specification: <a href="../reference/commands/nxdb.html"><code>docs/commands/nxdb.md</code></a>.</p>
<h2>Storage &amp; Physics Commands</h2>
<table>
  <thead><tr><th>Command</th><th>Purpose &amp; Key Flags</th></tr></thead>
  <tbody>
    <tr><td><code>nxdb detect &lt;path&gt;</code></td><td>Maps a directory or drive path to physical disk ID (<code>pd0</code>, <code>pd1</code>, …), bus type, and media class (<code>nvme</code>, <code>ssd</code>, <code>hdd</code>).</td></tr>
    <tr><td><code>nxdb probe &lt;file&gt; [--mb 64]</code></td><td>Runs a size-bounded sequential + 4 KiB random read probe and prints JSON p50/p95/p99 latencies in microseconds.</td></tr>
    <tr><td><code>nxdb plan &lt;input.json&gt;</code></td><td>Assigns stores, sketches, and model partitions across RAM, NVMe, and HDD under tier load and wear ceilings.</td></tr>
    <tr><td><code>nxdb bound --model &lt;id&gt; --machine &lt;id&gt; [--hit 0.85]</code></td><td>Computes theoretical token/s lower bounds from active FLOPs, RAM bandwidth, and NVMe/PCIe throughput.</td></tr>
  </tbody>
</table>
<h2>Knowledge Store &amp; Focal Composition Commands</h2>
<table>
  <thead><tr><th>Command</th><th>Purpose &amp; Key Flags</th></tr></thead>
  <tbody>
    <tr><td><code>nxdb store build &lt;input.jsonl&gt; &lt;dir&gt;</code></td><td>Builds chunked <code>NXDBPRT1</code> partitions, catalog root, and word-pair Bloom sketches.</td></tr>
    <tr><td><code>nxdb store query &lt;dir&gt; &lt;question&gt;</code></td><td>Routes a question and returns ranked candidate passages with partition Merkle digests.</td></tr>
    <tr><td><code>nxdb compose &lt;dir&gt; &lt;question&gt; [--budget 512] [--render]</code></td><td>Composes non-redundant cited sentences within an exact token budget with calibrated escalation.</td></tr>
    <tr><td><code>nxdb explain &lt;dir&gt; &lt;question&gt;</code></td><td>Outputs full routing trace: word-pair hits, sketch mode (RAM vs bit-sliced NVMe), escalation decision, and latency breakdown.</td></tr>
    <tr><td><code>nxdb store teach &lt;dir&gt; &lt;topic&gt; &lt;text&gt;</code></td><td>Appends a 1.4 ms journal edit checked by safety guards and the physical-disk wear ledger.</td></tr>
    <tr><td><code>nxdb store forget &lt;dir&gt; &lt;doc_id&gt;</code></td><td>Marks a document tombstoned immediately in lazy edit tables and strips its bytes on next compaction.</td></tr>
    <tr><td><code>nxdb store compact &lt;dir&gt;</code></td><td>Folds commit journal edits into fresh Merkle-verified partitions within daily TBW wear budget.</td></tr>
  </tbody>
</table>
<h2>Model Container &amp; Server Commands</h2>
<table>
  <thead><tr><th>Command</th><th>Purpose &amp; Key Flags</th></tr></thead>
  <tbody>
    <tr><td><code>nxdb model import &lt;src.gguf|safetensors&gt; &lt;out_dir&gt;</code></td><td>Losslessly converts model weights into aligned <code>NXDB-60</code> partitions + catalog manifest.</td></tr>
    <tr><td><code>nxdb model verify &lt;dir&gt;</code></td><td>Verifies every partition chunk Merkle tree and source tensor SHA-256 parity.</td></tr>
    <tr><td><code>nxdb model export &lt;dir&gt; &lt;dst&gt;</code></td><td>Reconstructs byte-identical GGUF/safetensors from an NXDB model directory.</td></tr>
    <tr><td><code>nxdb mcp --store &lt;dir&gt; [--body &lt;dir&gt;] [--allow-write]</code></td><td>Runs the JSON-RPC 2.0 MCP server over stdio.</td></tr>
    <tr><td><code>nxdb serve &lt;dir&gt; [--listen 127.0.0.1:7440]</code></td><td>Serves read-only snapshot queries and Merkle-verified byte ranges over loopback HTTP.</td></tr>
  </tbody>
</table>`,
  },
  {
    url: 'api/mcp.html',
    title: 'MCP Stdio Server Tools',
    description: 'JSON-RPC 2.0 Model Context Protocol tools exposed by nxdb mcp for knowledge stores and embodied AI faculties.',
    body: `
<h1>MCP Stdio Server Reference (<code>nxdb mcp</code>)</h1>
<p>Specification: <a href="../reference/features/mcp-server.html"><code>docs/features/mcp-server.md</code></a>. All inputs enforce strict payload size caps (CWE-400) and canonical store confinement (CWE-22).</p>
<h2>Knowledge Store Tools</h2>
<table>
  <thead><tr><th>Tool Name</th><th>Mode</th><th>Arguments &amp; Return Shape</th></tr></thead>
  <tbody>
    <tr><td><code>nxdb_compose</code></td><td>Read-only</td><td><code>{ query: string, budget?: number }</code> &rarr; focal sentences + Merkle citations + token count.</td></tr>
    <tr><td><code>nxdb_query</code></td><td>Read-only</td><td><code>{ query: string, limit?: number }</code> &rarr; top routed documents and scores.</td></tr>
    <tr><td><code>nxdb_explain</code></td><td>Read-only</td><td><code>{ query: string }</code> &rarr; router sketch hits, temperature confidence, and opened partitions.</td></tr>
    <tr><td><code>nxdb_stats</code></td><td>Read-only</td><td><code>{}</code> &rarr; partition count, journal length, cache hit ratio, and wear ledger status.</td></tr>
    <tr><td><code>nxdb_teach</code></td><td>Requires <code>--allow-write</code></td><td><code>{ topic: string, text: string }</code> &rarr; guard-checked journal commit receipt.</td></tr>
    <tr><td><code>nxdb_forget</code></td><td>Requires <code>--allow-write</code></td><td><code>{ doc_id: string }</code> &rarr; tombstone commit receipt.</td></tr>
  </tbody>
</table>
<h2>Embodied Faculty Tools (<code>--body &lt;dir&gt;</code>, <code>NXDB-58.*</code>)</h2>
<table>
  <thead><tr><th>Tool Name</th><th>Purpose</th></tr></thead>
  <tbody>
    <tr><td><code>body_record_trail</code> / <code>body_query_trails</code></td><td>Append and retrieve UI/CLI action-observation trails with folded summaries.</td></tr>
    <tr><td><code>body_estimate_wait</code></td><td>Compute small-sample order-statistic p90 settle wait in milliseconds for an app/action target.</td></tr>
    <tr><td><code>body_competence</code></td><td>Read Wilson lower-bound competence scores per skill/domain to decide whether to escalate.</td></tr>
    <tr><td><code>body_code_graph</code></td><td>Query caller/callee symbol edges and file spans in the indexed workspace graph.</td></tr>
    <tr><td><code>body_check_done</code></td><td>Verify test receipts and file hashes before allowing a task to transition to done.</td></tr>
  </tbody>
</table>`,
  },
  {
    url: 'api/http.html',
    title: 'HTTP Endpoints (Runtime & Snapshot Server)',
    description: 'HTTP routes for nxdb serve (/v1/snapshot/*) and nexus-runtime (/v1/nexus/nxdb/guards and /v1/nexus/nxdb/op).',
    body: `
<h1>HTTP API Reference</h1>
<h2>1. Runtime NXDB Management Routes (<code>nexus-runtime :11436</code>)</h2>
<table>
  <thead><tr><th>Method &amp; Route</th><th>Request Body</th><th>Behaviour &amp; Security Controls</th></tr></thead>
  <tbody>
    <tr><td><code>GET /v1/nexus/nxdb/guards</code></td><td>None</td><td>Returns all guards with <code>enabled</code> and <code>locked</code> flags (<code>child_safety</code> is always <code>enabled: true, locked: true</code>).</td></tr>
    <tr><td><code>POST /v1/nexus/nxdb/guards</code></td><td><code>{ "action": "set", "guard": "&lt;id&gt;", "enabled": bool }</code> or <code>{ "action": "eval", "text": "..." }</code></td><td>Returns <code>HTTP 403 {"error":"guard_locked"}</code> on any attempt to disable a locked guard; evaluates text against safeguard detectors on <code>eval</code>.</td></tr>
    <tr><td><code>POST /v1/nexus/nxdb/op</code></td><td><code>{ "op": "teach" | "forget" | "research_remember" | "research_lookup" | "sitelearn_sink" | "passages" | "stats", ... }</code></td><td>Executes bounded store operations behind bearer authentication, path confinement, safety guards, and TBW wear caps.</td></tr>
  </tbody>
</table>
<h2>2. Read-Only Snapshot Server Routes (<code>nxdb serve :7440</code>, <code>NXDB-57</code>)</h2>
<table>
  <thead><tr><th>Method &amp; Route</th><th>Description</th></tr></thead>
  <tbody>
    <tr><td><code>GET /health</code></td><td>Returns catalog digest, partition count, and read-only server status.</td></tr>
    <tr><td><code>POST /v1/snapshot/query</code></td><td>Runs focal composition over immutable verified partitions and returns cited spans + Merkle roots.</td></tr>
    <tr><td><code>GET /v1/snapshot/partition/:id/chunk/:idx</code></td><td>Streams a 64 KiB partition chunk alongside its sibling SHA-256 Merkle proof path.</td></tr>
  </tbody>
</table>`,
  },
  {
    url: 'api/rust-crate.html',
    title: 'nxdb Rust Crate Modules',
    description: 'Public Rust modules inside crates/nxdb/src for embedding NEXUS Database in native applications.',
    body: `
<h1><code>nxdb</code> Rust Crate Reference</h1>
<p>Workspace crate path: <a rel="noopener noreferrer" href="${REPO_URL}/tree/main/crates/nxdb"><code>crates/nxdb/</code></a> (<strong>278 unit tests passing</strong> via <code>cargo test --lib</code>).</p>
<table>
  <thead><tr><th>Module</th><th>Key Types &amp; Functions</th></tr></thead>
  <tbody>
    <tr><td><code>nxdb::detect</code> / <code>probe</code> / <code>planner</code></td><td>Physical disk mapping (<code>pdN</code>), bounded latency percentile measurement, and strain-guarded tier assignment.</td></tr>
    <tr><td><code>nxdb::partition</code> / <code>signature</code></td><td><code>NXDBPRT1</code> writer/reader, 64 KiB chunk SHA-256 Merkle verifier, and Ed25519 detached signatures.</td></tr>
    <tr><td><code>nxdb::router</code> / <code>sliced_sketch</code></td><td>Word-pair Bloom sketch builder, bit-sliced NVMe transpose reader, and Count-Min hotness tracker.</td></tr>
    <tr><td><code>nxdb::composer</code> / <code>escalation</code></td><td>Token-budgeted BM25 + span-bonus focal sentence composer and temperature-scaled escalation policy.</td></tr>
    <tr><td><code>nxdb::store_edit</code> / <code>wear</code></td><td>1.4 ms append-only commit journal, lazy edit tables, learned warm open (<code>NXDB-38k</code>), and daily TBW wear ledger.</td></tr>
    <tr><td><code>nxdb::guards</code></td><td>Immutable <code>child_safety</code> lock + configurable safeguard term &amp; linear token-hashed detectors.</td></tr>
    <tr><td><code>nxdb::model_schema</code> / <code>placement</code></td><td>Aligned GGUF/safetensors partition container (<code>NXDB-60</code>) and <code>plan_moe_experts</code> frequency placement (<code>NXDB-11</code>).</td></tr>
    <tr><td><code>nxdb::body_records</code></td><td>Waves 1–4 embodied AI memory records (trails, waits, competence, code graph, skills, done-gates).</td></tr>
  </tbody>
</table>`,
  },
];

const apiPages = API_SPECS.map((sp) => {
  const { html, toc } = enrichHandHtml(sp.body);
  return {
    url: sp.url,
    title: sp.title,
    description: sp.description,
    section: 'api',
    layout: 'doc',
    crumbs: sp.url === 'api/index.html' ? [{ title: 'API' }] : [{ title: 'API', url: 'api/index.html' }, { title: sp.title }],
    html,
    toc,
  };
});
linkPrevNext(apiPages);
SIDEBARS.api = [{
  title: 'API Surfaces',
  open: true,
  items: apiPages.map((p) => ({ title: p.title, url: p.url })),
}];
ALL_PAGES.push(...apiPages);

/* ============================================================================
 * 7. BENCHMARKS SECTION
 * ========================================================================== */
const benchBody = `
<h1>Benchmarks &amp; Hardware Measurements</h1>
<p>Every benchmark below is backed by raw JSON output files committed under <a href="../reference/index.html"><code>docs/research/data/</code></a> (<strong>${BENCH_JSON_COUNT} JSON result files</strong>) plus live Windows 11 desktop verification runs.</p>

<h2>1. 241k DBpedia Head-to-Head: <code>nxdb</code> vs Legacy <code>catdb</code> (<code>NXDB-34 / 39</code>)</h2>
<table>
  <thead><tr><th>Benchmark Metric</th><th>Legacy <code>catdb</code></th><th><code>nxdb</code></th><th>Measured Improvement</th><th>Evidence Doc</th></tr></thead>
  <tbody>
    <tr><td>Full corpus build time (241k articles)</td><td>35 min</td><td><strong>20.0 s</strong></td><td><strong>105&times; faster</strong></td><td><a href="../reference/research/nxdb34-vs-catdb.html"><code>nxdb34-vs-catdb.md</code></a></td></tr>
    <tr><td>On-disk store footprint</td><td>794 MB</td><td><strong>250 MB</strong></td><td><strong>3.2&times; smaller</strong></td><td><a href="../reference/research/nxdb34-vs-catdb.html"><code>nxdb34-vs-catdb.md</code></a></td></tr>
    <tr><td>Known-item routing recall</td><td>54.9%</td><td><strong>99.1%</strong></td><td><strong>+44.2 percentage points</strong></td><td><a href="../reference/research/nxdb5-router-bench.html"><code>nxdb5-router-bench.md</code></a></td></tr>
    <tr><td>100-prompt LLM chat-hook accuracy</td><td>57 / 100</td><td><strong>94 / 100</strong></td><td><strong>+37 points</strong></td><td><a href="../reference/research/nxdb39-chat-hook.html"><code>nxdb39-chat-hook.md</code></a></td></tr>
    <tr><td>Cold bit-sliced NVMe sketch route p50</td><td>Unbounded RAM</td><td><strong>4.9 ms</strong></td><td>Strict RAM ceiling</td><td><a href="../reference/research/nxdb5c-sliced-sketch.html"><code>nxdb5c-sliced-sketch.md</code></a></td></tr>
  </tbody>
</table>

<h2>2. Live Write &amp; Open Latency Progression (<code>NXDB-36 &amp; NXDB-38e..j</code>)</h2>
<table>
  <thead><tr><th>Optimization Stage</th><th>Key Mechanism</th><th>Measured Result</th><th>Report</th></tr></thead>
  <tbody>
    <tr><td><code>NXDB-36</code> Fast Open</td><td>Lazy partition header map + deferred sketch mmap</td><td>Sub-10 ms cold store open on 241k corpus</td><td><a href="../reference/research/nxdb36-fast-open.html"><code>nxdb36-fast-open.md</code></a></td></tr>
    <tr><td><code>NXDB-38e</code> Commit Journal</td><td>Append-only CRC/SHA journal replacing partition rewrite</td><td>Order-of-magnitude write amplification cut</td><td><a href="../reference/research/nxdb38e-commit-journal.html"><code>nxdb38e-commit-journal.md</code></a></td></tr>
    <tr><td><code>NXDB-38g..j</code> Lazy Edit Tables</td><td>Flat remember + lazy word index + lazy router delta</td><td><strong>1.4 ms p50</strong> durable one-shot <code>teach</code> / <code>remember</code></td><td><a href="../reference/research/nxdb38j-lazy-edit-tables.html"><code>nxdb38j-lazy-edit-tables.md</code></a></td></tr>
  </tbody>
</table>

<h2>3. Embodied AI Faculties: <code>nxdb</code> vs <code>nexus-embodb</code> (<code>NXDB-58.*</code>)</h2>
<table>
  <thead><tr><th>Faculty Study</th><th>Comparison Target</th><th>Outcome</th><th>Report</th></tr></thead>
  <tbody>
    <tr><td>Wave 1 Trails &amp; Journal Bytes (<code>58.0b / 58.1b</code>)</td><td>1k &amp; 10k trail records vs SQLite <code>embodb</code></td><td>Compact binary frames + folded checkpoints cut p99 write tail &amp; disk bytes</td><td><a href="../reference/research/nxdb58-body-wave1.html"><code>nxdb58-body-wave1.md</code></a></td></tr>
    <tr><td>Code Graph Indexing (<code>58.3b..d</code>)</td><td>Symbol/edge adjacency lookup vs <code>embodb</code></td><td>Direct keyed-block adjacency slices eliminate multi-join overhead</td><td><a href="../reference/research/nxdb58-code-graph.html"><code>nxdb58-code-graph.md</code></a></td></tr>
    <tr><td>Small-Sample Waits (<code>58.30 / 58.30b</code>)</td><td>Order-statistic p90 wait estimator</td><td>Accurate settle bounds from &le;12 observations without normal-distribution assumptions</td><td><a href="../reference/research/nxdb58-small-sample-waits.html"><code>nxdb58-small-sample-waits.md</code></a></td></tr>
  </tbody>
</table>

<h2>4. Windows 11 Desktop Hardware Benchmarks (Ryzen 9 5900X + RX 7900 XT + NVMe/HDD)</h2>
<table>
  <thead><tr><th>PC Check ID</th><th>Hardware Target</th><th>Measured Result</th></tr></thead>
  <tbody>
    <tr><td><code>NXDB-PC-1 / 6</code></td><td>NVMe <code>pd1</code> vs Spinning HDD <code>pd0</code></td><td>NVMe <code>997 &mu;s</code> p50 / <code>1,153.9 &mu;s</code> p95; HDD <code>13,815.9 &mu;s</code> p95 &rarr; planner sets <code>avoid_random: true</code> on <code>pd0</code></td></tr>
    <tr><td><code>NXDB-50 / 60</code></td><td><code>TwIL-8B-Q4_K_M-verbose.gguf</code> (5.35 GB)</td><td>Imported into 43 partitions (363 tensors) in <strong>56.18 s</strong>; SHA-256 verified (<code>matches_source: true</code>) in <strong>5.66 s</strong></td></tr>
    <tr><td><code>NXDB-PC-5</code></td><td>Ryzen 9 5900X AVX2 CPU Decode</td><td><code>1.93 tok/s</code> steady decode, <code>ttft_ms = 2914.37</code> on verbose reasoning prompt</td></tr>
    <tr><td><code>NXDB-PC-4</code></td><td>Radeon RX 7900 XT (Vulkan)</td><td><code>nexus-runtime gpu-test</code> passed with <code>max_abs_error: 0.0</code> under GPU safety guardrails</td></tr>
    <tr><td><code>NXDB-PC-3</code></td><td>DeepSeek-V3 671B MoE Roofline (<code>--hit 0.85</code>)</td><td><code>nxdb bound</code> verified <code>2.357 tok/s</code> desktop ceiling at 85% RAM expert hit rate</td></tr>
  </tbody>
</table>
`;
const benchEnriched = enrichHandHtml(benchBody);
SIDEBARS.benchmarks = [{ title: 'Benchmarks', open: true, items: [{ title: 'All Benchmarks & Hardware Runs', url: 'benchmarks/index.html' }] }];
ALL_PAGES.push({
  url: 'benchmarks/index.html',
  title: 'Benchmarks & Hardware Results',
  description: 'Measured DBpedia 241k, commit journal, embodied memory, TwIL-8B conversion, and Windows PC NVMe/HDD/GPU results.',
  section: 'benchmarks',
  layout: 'doc',
  crumbs: [{ title: 'Benchmarks' }],
  html: benchEnriched.html,
  toc: benchEnriched.toc,
});

/* ============================================================================
 * 8. TEST-HISTORY SECTION
 * ========================================================================== */
const testHistBody = `
<h1>TestHistory &amp; Verification Ledger</h1>
<p>Archived verification runs across Rust unit suites, single-PC hardware gates (<code>NXDB-PC-*</code>), model container parity checks, and cross-repo runtime integration.</p>

<div class="stats">
  <span class="stat"><b>278 / 278</b> Rust unit tests passing</span>
  <span class="stat"><b>${BENCH_JSON_COUNT}</b> JSON benchmark artifacts</span>
  <span class="stat"><b>43 / 43</b> TwIL-8B partitions bit-exact</span>
  <span class="stat"><b>0.0</b> RX 7900 XT Vulkan max_abs_error</span>
</div>

<h2>Recorded Verification Runs</h2>
<table>
  <thead><tr><th>Date</th><th>Area / Gate</th><th>Command Executed</th><th>Verdict &amp; Key Evidence</th></tr></thead>
  <tbody>
    <tr><td>2026-12-17</td><td>Full Workspace Unit Suite</td><td><code>cargo test --manifest-path Cargo.toml --lib</code></td><td><strong>PASS</strong> &middot; <strong>278 passed, 0 failed</strong> (includes <code>NXDB-11</code> MoE placement, <code>NXDB-38k</code> learned open fail-closed, <code>NXDB-58.*</code> waves 1–4).</td></tr>
    <tr><td>2026-12-17</td><td>TwIL-8B Native Import &amp; Verify (<code>NXDB-50 / 60</code>)</td><td><code>nxdb model import ... &amp;&amp; nxdb model verify ...</code></td><td><strong>PASS</strong> &middot; 5,347,917,248 B &rarr; 43 partitions, 363 tensors in 56.18 s; verified <code>matches_source: true</code> in 5.66 s.</td></tr>
    <tr><td>2026-12-17</td><td>TwIL-8B CPU Inference (<code>NXDB-PC-5</code>)</td><td><code>nexus-runtime run TwIL-8B-Q4_K_M-verbose.gguf</code></td><td><strong>PASS</strong> &middot; Ryzen 9 5900X AVX2: <code>1.93 tok/s</code>, <code>ttft_ms=2914.37</code>.</td></tr>
    <tr><td>2026-12-17</td><td>RX 7900 XT Vulkan Parity (<code>NXDB-PC-4</code>)</td><td><code>nexus-runtime gpu-test</code></td><td><strong>PASS</strong> &middot; Vulkan compute shaders verified with <code>max_abs_error: 0.0</code>.</td></tr>
    <tr><td>2026-12-17</td><td>Runtime HTTP Guards &amp; Ops (<code>NXDB-9b / 52 / 53</code>)</td><td><code>cargo test -p nexus-runtime nxdb_routes</code></td><td><strong>PASS</strong> &middot; <code>/v1/nexus/nxdb/guards</code> returns <code>403 guard_locked</code> on <code>child_safety</code> disable; <code>/v1/nexus/nxdb/op</code> round-trip verified.</td></tr>
    <tr><td>2026-12-16</td><td>Windows Physical Disk &amp; Probe (<code>NXDB-PC-1 / 6</code>)</td><td><code>nxdb detect &amp;&amp; nxdb probe</code></td><td><strong>PASS</strong> &middot; Mapped <code>A:</code>/<code>C:</code> &rarr; <code>pd1</code> (NVMe 997 &mu;s p50) and <code>D:</code> &rarr; <code>pd0</code> (HDD 13.8 ms p95, random reads blocked).</td></tr>
    <tr><td>2026-12-15</td><td>Embodied Faculties Waves 1–4 (<code>NXDB-58.*</code>)</td><td><code>docs/research/data/nxdb58/*.json</code></td><td><strong>PASS</strong> &middot; 25 JSON comparative runs across trails, code graph, competence, skills, folds, small-sample waits, done-gates, and explain.</td></tr>
    <tr><td>2026-12-14</td><td>241k DBpedia &amp; Chat Hook (<code>NXDB-34 / 39</code>)</td><td><code>docs/research/data/nxdb39/*.json</code></td><td><strong>PASS</strong> &middot; 20 s build, 99.1% known-item hit, 94/100 chat eval accuracy.</td></tr>
  </tbody>
</table>
`;
const testHistEnriched = enrichHandHtml(testHistBody);
SIDEBARS['test-history'] = [{ title: 'Verification Archive', open: true, items: [{ title: 'TestHistory Ledger', url: 'test-history/index.html' }] }];
ALL_PAGES.push({
  url: 'test-history/index.html',
  title: 'TestHistory Verification Archive',
  description: 'Complete verification ledger across Rust unit suites, Windows PC hardware checks, TwIL-8B parity, and DBpedia/embodied benchmarks.',
  section: 'test-history',
  layout: 'doc',
  crumbs: [{ title: 'TestHistory' }],
  html: testHistEnriched.html,
  toc: testHistEnriched.toc,
});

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
  const rawMd = readFileSync(join(REPO_DIR, src), 'utf8');
  const rendered = renderRepoMarkdown(rawMd, src, url);
  const group = classifyRefDoc(src);
  return {
    url,
    title: rendered.title,
    description: rendered.description,
    section: 'reference',
    layout: 'doc',
    group,
    source: src,
    crumbs: [{ title: 'Reference', url: 'reference/index.html' }, { title: group }, { title: rendered.title }],
    html: rendered.html,
    toc: rendered.toc,
    plainText: rendered.plain,
  };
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
 * 10. ROADMAP SECTION (Live parsed from docs/roadmap/NXDB-ARCHITECTURE-PLAN.md)
 * ========================================================================== */
const doneCount = roadmapRows.filter((r) => /proven|built|done|verified|pass|complete/i.test(r.status)).length;
const protoCount = roadmapRows.filter((r) => /prototype|partial|active|in progress/i.test(r.status)).length;

const roadmapTableHtml = roadmapRows.map((r) =>
  `<tr><td><code>${esc(r.id)}</code></td><td>${esc(r.scope)}</td><td>${esc(r.status)}</td></tr>`,
).join('\n');

const traceFile = join(REPO_DIR, 'docs/roadmap/UNIVERSAL-SOURCE-TRACEABILITY.md');
let traceRowsHtml = '';
if (existsSync(traceFile)) {
  const txt = readFileSync(traceFile, 'utf8').replace(/\r\n/g, '\n');
  for (const line of txt.split('\n')) {
    const m = /^\|\s*`([^`]+)`\s*\|\s*(\d+)\s*\|\s*`([0-9a-f]+)`\s*\|\s*([^|]+?)\s*\|$/.exec(line);
    if (m) {
      traceRowsHtml += `<tr><td><code>${esc(m[1])}</code></td><td>${esc(m[2])}</td><td><code>${esc(m[3])}</code></td><td>${esc(m[4])}</td></tr>`;
    }
  }
}

const roadmapBody = `
<h1>Roadmap &amp; Build Status</h1>
<p>Parsed at build time directly from <a href="../reference/roadmap/NXDB-ARCHITECTURE-PLAN.html"><code>docs/roadmap/NXDB-ARCHITECTURE-PLAN.md</code></a> and <a href="../reference/roadmap/UNIVERSAL-SOURCE-TRACEABILITY.html"><code>docs/roadmap/UNIVERSAL-SOURCE-TRACEABILITY.md</code></a>.</p>

<div class="stats">
  <span class="stat"><b>${roadmapRows.length}</b> tracked <code>NXDB-*</code> / <code>TWL-*</code> rows</span>
  <span class="stat"><b>${doneCount}</b> proven / built / verified</span>
  <span class="stat"><b>${protoCount}</b> prototype / active</span>
  <span class="stat"><b>297</b> passing Rust tests (296 lib + 1 CLI E2E)</span>
  <span class="stat"><b>1,652,200</b> Universal Expansion goals (<code>8,261,000</code> ecosystem)</span>
</div>

<h2>Universal Expansion Matrices &amp; Wave 1–5 Full-Stack Additions (1,652,200 goals)</h2>
<table>
  <thead><tr><th>Expansion Wave / Matrix</th><th>Goals</th><th>Key Capabilities &amp; CLI Wiring</th><th>Status</th></tr></thead>
  <tbody>
    <tr><td><strong>Wave 1 · 10K / 100K / 500K Matrices</strong></td><td>622,200</td><td>Domains D01–D12 verified by <code>universal_matrix.rs</code>, <code>NXDB-20</code> on-disk <code>catdb-bridge</code>, atomic <code>topic-guard</code></td><td>Verified (<code>0</code> failures)</td></tr>
    <tr><td><strong>Wave 2 · Ecosystem Failsafe Mesh</strong></td><td>510,000</td><td>Decentralized Merkle sync with mutual opt-in central fallback (<code>decentralized_sync_and_interop.rs</code>)</td><td>Implemented &amp; Tested</td></tr>
    <tr><td><strong>Wave 3 · Polyglot Replication &amp; Dream Store</strong></td><td>510,000</td><td>Zero-port-forward Merkle replication &amp; TandemForge Dreaming checkpoints (<code>polyglot_replication_and_dream_store.rs</code>)</td><td>Implemented &amp; Tested</td></tr>
    <tr><td><strong>Bandwidth Physics &amp; NorthPole/Colibri (Rounds 1–2)</strong></td><td>10,000</td><td>4 KiB page-aligned <code>NXENGM01</code> Cold-NVMe Engram store (<code>engram_nvme_table.rs</code>), <code>bandwidth-plan</code>, <code>nxdb engram put|get|inspect</code></td><td>Implemented &amp; CLI-Wired (<code>v0.1.0-alpha.5</code>)</td></tr>
  </tbody>
</table>

${traceRowsHtml ? `<h2>Audited Wave 1–5 Production Modules (<code>UNIVERSAL-SOURCE-TRACEABILITY.md</code>)</h2>
<table>
  <thead><tr><th>Module</th><th>LOC</th><th>SHA-256 (16)</th><th>Audit Status</th></tr></thead>
  <tbody>${traceRowsHtml}</tbody>
</table>` : ''}

<h2>All Tracked NXDB Architecture Rows (${roadmapRows.length})</h2>
<table>
  <thead><tr><th>Row ID</th><th>Subsystem / Scope</th><th>Recorded Status</th></tr></thead>
  <tbody>
    ${roadmapTableHtml}
  </tbody>
</table>

<h2 id="build">Site Build Stamp</h2>
<ul>
  <li><strong>Repository:</strong> <a rel="noopener noreferrer" href="${REPO_URL}">${REPO_URL}</a></li>
  <li><strong>Git Commit:</strong> <code>${esc(BUILD_COMMIT)}</code> (${BUILD_DATE})</li>
  <li><strong>Generated Pages:</strong> ${ALL_PAGES.length + 1} HTML pages + 2 loopback browser apps + <code>assets/search-index.json</code> + <code>sitemap.xml</code></li>
  <li><strong>Content-Security-Policy:</strong> <code>default-src 'self'; script-src 'self'; style-src 'self'</code> (verified by <code>site/tools/check.mjs</code>)</li>
</ul>
`;
const roadmapEnriched = enrichHandHtml(roadmapBody);
SIDEBARS.roadmap = [
  {
    title: 'Roadmap & Plans',
    open: true,
    items: [
      { title: 'Roadmap Status Summary', url: 'roadmap/index.html' },
      { title: 'Full NXDB Architecture Plan', url: 'reference/roadmap/NXDB-ARCHITECTURE-PLAN.html' },
      { title: 'Changelog', url: 'reference/CHANGELOG.html' },
      { title: 'Security Log', url: 'reference/SECURITY-LOG.html' },
    ],
  },
];
ALL_PAGES.push({
  url: 'roadmap/index.html',
  title: 'Roadmap & Status',
  description: `Live roadmap status across ${roadmapRows.length} NXDB-*, NXDB-58.*, TWL-*, and NXDB-PC-* engineering rows.`,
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
  writeFileSync(fullOut, renderPage(pg, groups), 'utf8');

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

writeFileSync(join(SITE_DIR, 'assets/search-index.json'), JSON.stringify(searchIndex), 'utf8');

const allUrls = [
  ...ALL_PAGES.map((p) => p.url),
  'examples/apps/snapshot-explorer/index.html',
  'examples/apps/guards-console/index.html',
];
const sitemapXml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
  allUrls.map((u) => `  <url><loc>${SITE_ORIGIN}/${u === 'index.html' ? '' : u}</loc></url>`).join('\n') +
  `\n</urlset>\n`;
writeFileSync(join(SITE_DIR, 'sitemap.xml'), sitemapXml, 'utf8');

console.log(`built ${ALL_PAGES.length} NEXUS Database portal pages + 2 browser apps + search-index.json (${searchIndex.length} entries) + sitemap.xml`);
