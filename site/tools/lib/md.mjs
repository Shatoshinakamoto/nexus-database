/**
 * File: site/tools/lib/md.mjs
 * Purpose: Markdown rendering for the NEXUS Database documentation site. One renderer
 *          serves two kinds of source: hand-written site pages (`content/` `.page`
 *          files) and the repository's own documentation (`docs/` `.md` files).
 *
 * Inputs:  Markdown text plus an `env` object that carries the link resolver and
 *          collects the table of contents and the Mermaid diagrams found on the page.
 * Outputs: An HTML string. No file is written here.
 *
 * Trust boundary: every source file comes from this repository (reviewed in pull
 *          requests). Raw HTML is still switched OFF for repository docs so that
 *          text such as `<name>` in a table stays text; it is on only for `.page`
 *          files, which carry inline SVG figures.
 *
 * Security controls:
 *   - CWE-79 (XSS): markdown-it escapes text; repo docs render with `html: false`;
 *     every attribute value this file writes goes through `escAttr`.
 *   - CSP: the output contains no inline `<script>`, no `style=""` attribute and no
 *     event-handler attribute, so the site keeps `script-src 'self'; style-src 'self'`
 *     (checked again by `tools/check.mjs`).
 *   - CWE-1333 (ReDoS): the custom rules scan with indexOf / single-pass loops;
 *     the few regular expressions are anchored and have no nested quantifiers.
 *   - Math is typeset at build time to MathML (KaTeX `output: 'mathml'`), so no
 *     math script or inline style reaches the browser.
 *
 * Dependencies (build time only, pinned in tools/package.json):
 *   markdown-it (CommonMark parser), markdown-it-container (`:::` blocks),
 *   katex (TeX to MathML), highlight.js (code colouring to class names).
 */

import MarkdownIt from 'markdown-it';
import container from 'markdown-it-container';
import katex from 'katex';
import hljs from 'highlight.js';
import { createHash } from 'node:crypto';

/** Escape text for an HTML text node. */
export function esc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/** Escape text for a double-quoted HTML attribute value (CWE-79). */
export function escAttr(s) {
  return esc(s).replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/**
 * GitHub-style heading slug, so `#anchors` written for GitHub keep working.
 * @param {string} text  heading text without markup
 * @param {Map<string, number>} seen  slugs already used on this page (mutated)
 * @returns {string} unique slug
 */
export function slugify(text, seen) {
  let base = text.trim().toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')   // drop punctuation, keep letters, digits, space, _ and -
    .replace(/\s/g, '-');
  if (!base) base = 'section';
  const n = seen.get(base) || 0;
  seen.set(base, n + 1);
  return n === 0 ? base : `${base}-${n}`;
}

/** Languages highlight.js should treat as an alias of another grammar. */
const LANG_ALIAS = { sh: 'bash', shell: 'bash', console: 'bash', js: 'javascript', ts: 'typescript', rs: 'rust',
  py: 'python', yml: 'yaml', html: 'xml', svg: 'xml', jsonc: 'json', ps1: 'powershell', text: 'plaintext', txt: 'plaintext' };

/**
 * Colour a code block at build time. Unknown languages are escaped, not guessed.
 * @returns {string} HTML for the inside of <code>
 */
export function highlight(code, lang) {
  const l = LANG_ALIAS[lang] || lang;
  if (l && l !== 'plaintext' && hljs.getLanguage(l)) {
    try { return hljs.highlight(code, { language: l, ignoreIllegals: true }).value; } catch { /* fall through */ }
  }
  return esc(code);
}

/** Typeset TeX to MathML. A TeX error fails the build (the page author must fix it). */
function tex(src, display) {
  const out = katex.renderToString(src, { output: 'mathml', displayMode: display, throwOnError: true, strict: 'ignore' });
  if (display) return out;
  // A formula inside a sentence cannot break over two lines. A long one gets its own small scroll box, so it does
  // not make the whole page wider than a phone. The length is counted on the visible signs, without the TeX copy.
  const shown = out.replace(/<annotation[\s\S]*?<\/annotation>/g, '').replace(/<[^>]+>/g, '').replace(/&[a-z0-9#]+;/gi, 'x');
  return shown.length > 26 ? `<span class="math-wide">${out}</span>` : out;
}

/**
 * markdown-it plugin: `$inline$` and `$$block$$` math.
 * Inline math must start and end with a non-space character and may not be
 * followed by a digit, which keeps prices such as "$5 and $6" as text.
 */
function mathPlugin(md, tolerant) {
  /**
   * Tolerant mode (repository documents): a `$...$` span is math only when it
   * typesets without error and does not look like a shell variable, so text
   * such as "$HOME" or a price stays text. Returns the MathML or null.
   */
  const tryTex = (src, display) => {
    if (!tolerant) return tex(src, display);
    if (src.length > 400 || /^[A-Z][A-Z0-9_]{2,}[:/=]?$/.test(src)) return null;
    try { return tex(src, display); } catch { return null; }
  };
  md.inline.ruler.after('escape', 'math_inline', (state, silent) => {
    const src = state.src; const start = state.pos;
    if (src.charCodeAt(start) !== 0x24 /* $ */) return false;
    if (src.charCodeAt(start + 1) === 0x24) return false;                 // `$$` is the block rule's
    const first = src.charCodeAt(start + 1);
    if (!first || first === 0x20 || first === 0x0a) return false;         // "$ " is not math
    let end = start + 1;
    for (;;) {
      end = src.indexOf('$', end);
      if (end === -1) return false;
      if (src.charCodeAt(end - 1) === 0x5c /* \ */) { end += 1; continue; }  // escaped \$
      break;
    }
    const last = src.charCodeAt(end - 1);
    if (last === 0x20 || last === 0x0a) return false;
    const after = src.charCodeAt(end + 1);
    if (after >= 0x30 && after <= 0x39) return false;                     // "$5" style
    const body = src.slice(start + 1, end);
    if (body.includes('`')) return false;                                 // a code span, not math
    const html = tryTex(body, false);
    if (html === null) return false;
    if (!silent) {
      const t = state.push('math_inline', 'math', 0);
      t.content = body; t.meta = { html };
    }
    state.pos = end + 1;
    return true;
  });
  md.block.ruler.before('fence', 'math_block', (state, startLine, endLine, silent) => {
    const pos = state.bMarks[startLine] + state.tShift[startLine];
    if (state.src.slice(pos, pos + 2) !== '$$') return false;
    let line = startLine; let found = false; let body = '';
    const firstRest = state.src.slice(pos + 2, state.eMarks[startLine]);
    if (firstRest.trim().endsWith('$$') && firstRest.trim().length > 2) {  // one-line $$ ... $$
      body = firstRest.trim().slice(0, -2); found = true;
    } else {
      body = firstRest;
      while (++line < endLine) {
        const l = state.src.slice(state.bMarks[line] + state.tShift[line], state.eMarks[line]);
        if (l.trim().endsWith('$$')) { body += '\n' + l.trim().slice(0, -2); found = true; break; }
        body += '\n' + l;
      }
    }
    if (!found) return false;
    if (silent) return true;
    const html = tryTex(body.trim(), true);
    const t = state.push('math_block', 'math', 0);
    t.block = true; t.content = body.trim(); t.map = [startLine, line + 1]; t.meta = { html };
    state.line = line + 1;
    return true;
  }, { alt: ['paragraph', 'reference', 'blockquote', 'list'] });
  md.renderer.rules.math_inline = (tokens, i) => tokens[i].meta.html;
  md.renderer.rules.math_block = (tokens, i) => (tokens[i].meta.html === null
    ? `<div class="code" data-lang="tex"><pre><code class="hljs">${esc(tokens[i].content)}</code></pre></div>\n`   // untypesettable: show the source
    : `<div class="math-block" role="math">${tokens[i].meta.html}</div>\n`);
}

/** Parse `key=value key="two words" flag` from a fence info string. */
function parseInfo(info) {
  const out = { _: [] };
  const re = /([\w-]+)=("([^"]*)"|\S+)|(\S+)/g;
  let m;
  while ((m = re.exec(info)) !== null) {
    if (m[1]) out[m[1]] = m[3] !== undefined ? m[3] : m[2];
    else out._.push(m[4]);
  }
  return out;
}

/** Callout kinds: container name -> [CSS class, default label]. */
const CALLOUTS = {
  plain: ['plain', 'In plain English'],
  note: ['note', 'Note'],
  tip: ['tip', 'Tip'],
  warn: ['warn', 'Careful'],
  honest: ['honest', 'Honest status'],
  math: ['formula', 'The math'],
  code: ['source', 'Where this lives in the code'],
  secure: ['secure', 'Security'],
};

/**
 * Build a configured renderer.
 * @param {{html: boolean, math: boolean|'tolerant', linkify?: boolean}} opts  `html` allows raw HTML (site pages only);
 *        `math` turns the `$` rules on: `true` for site pages (a TeX error fails the build),
 *        `'tolerant'` for repository documents (text that is not valid TeX stays text).
 * @returns {{render: (src: string, env: object) => string}}
 */
export function makeRenderer(opts) {
  // `linkify` turns a bare web address in a repository document into a link; site pages write their links out.
  const md = new MarkdownIt({ html: !!opts.html, linkify: !!opts.linkify, typographer: false });
  if (opts.math) md.use(mathPlugin, opts.math === 'tolerant');

  // ----- callouts ------------------------------------------------------------
  for (const [name, [cls, label]] of Object.entries(CALLOUTS)) {
    md.use(container, name, {
      render(tokens, idx) {
        if (tokens[idx].nesting !== 1) return '</div></aside>\n';
        const title = tokens[idx].info.trim().slice(name.length).trim() || label;
        return `<aside class="callout ${cls}"><p class="callout-title">${esc(title)}</p><div class="callout-body">\n`;
      },
    });
  }
  // ----- tabs: a group of fenced blocks shown one at a time -------------------
  md.use(container, 'tabs', {
    render(tokens, idx) {
      return tokens[idx].nesting === 1 ? '<div class="tabs" data-tabs>\n' : '</div>\n';
    },
  });
  // ----- tutorial steps --------------------------------------------------------
  md.use(container, 'step', {
    render(tokens, idx, _o, env) {
      if (tokens[idx].nesting !== 1) return '</div></section>\n';
      env.stepCount = (env.stepCount || 0) + 1;
      const title = tokens[idx].info.trim().slice(4).trim() || `Step ${env.stepCount}`;
      const id = `step-${env.stepCount}`;
      env.toc.push({ level: 3, id, text: `${env.stepCount}. ${title}` });
      return `<section class="step" id="${id}" data-step="${env.stepCount}">` +
        `<h3 class="step-title"><span class="step-num">${env.stepCount}</span>${esc(title)}` +
        `<label class="step-done"><input type="checkbox" data-step-check> done</label></h3><div class="step-body">\n`;
    },
  });
  // ----- generic wrappers --------------------------------------------------------
  for (const name of ['cards', 'grid2', 'grid3', 'figure', 'details', 'wide']) {
    md.use(container, name, {
      render(tokens, idx) {
        const t = tokens[idx];
        const arg = t.info.trim().slice(name.length).trim();
        if (name === 'details') {
          return t.nesting === 1 ? `<details class="fold"><summary>${esc(arg || 'More detail')}</summary><div class="fold-body">\n` : '</div></details>\n';
        }
        if (name === 'figure') {
          if (t.nesting === 1) { return '<figure class="fig">\n'; }
          return '</figure>\n';
        }
        return t.nesting === 1 ? `<div class="${name}">\n` : '</div>\n';
      },
    });
  }
  // figure caption: `:::caption text` is awkward, so a paragraph starting with "Figure:" is styled by CSS instead.

  // ----- headings: ids and the table of contents ----------------------------------
  md.renderer.rules.heading_open = (tokens, idx, _o, env) => {
    const level = Number(tokens[idx].tag.slice(1));
    const inline = tokens[idx + 1];
    const text = inline.children.filter((t) => t.type === 'text' || t.type === 'code_inline' || t.type.startsWith('math')).map((t) => t.content).join('');
    const id = slugify(text, env.slugs);
    if (level === 1 && !env.h1) env.h1 = text;
    if (level === 2 || level === 3) env.toc.push({ level, id, text });
    return `<h${level} id="${escAttr(id)}">`;
  };
  md.renderer.rules.heading_close = (tokens, idx) => {
    const level = tokens[idx].tag.slice(1);
    return `</h${level}>\n`;
  };

  // ----- tables scroll inside their own box, never the page --------------------------
  md.renderer.rules.table_open = () => '<div class="table-wrap"><table>\n';
  // Column alignment: markdown-it writes style="text-align:…", which the strict CSP
  // (style-src 'self') would ignore and the checker refuses. Use a class instead.
  for (const cell of ['th_open', 'td_open']) {
    md.renderer.rules[cell] = (tokens, idx, o, _env, self) => {
      const t = tokens[idx];
      const st = t.attrGet('style');
      if (st) {
        const m = /text-align:\s*(left|right|center)/.exec(st);
        t.attrs = t.attrs.filter((a) => a[0] !== 'style');
        if (m) t.attrSet('class', `ta-${m[1]}`);
      }
      return self.renderToken(tokens, idx, o);
    };
  }
  md.renderer.rules.table_close = () => '</table></div>\n';

  // ----- links: resolved by the caller (site page, GitHub, or external) ---------------
  const defaultLinkOpen = md.renderer.rules.link_open || ((t, i, o, e, self) => self.renderToken(t, i, o));
  md.renderer.rules.link_open = (tokens, idx, o, env, self) => {
    const t = tokens[idx];
    const hi = t.attrIndex('href');
    if (hi >= 0) {
      const res = env.resolveLink(t.attrs[hi][1]);
      t.attrs[hi][1] = res.href;
      if (res.external) { t.attrSet('rel', 'noopener noreferrer'); t.attrSet('class', 'ext'); }
      if (res.source) t.attrSet('class', 'src-link');
    }
    return defaultLinkOpen(tokens, idx, o, env, self);
  };
  md.renderer.rules.image = (tokens, idx, _o, env) => {
    const t = tokens[idx];
    const src = t.attrGet('src') || '';
    const alt = t.content || '';
    const res = env.resolveImage(src);
    if (!res) return `<span class="img-missing">[image: ${esc(alt)}]</span>`;
    return `<img src="${escAttr(res)}" alt="${escAttr(alt)}" loading="lazy" decoding="async">`;
  };

  // ----- fenced blocks: code, diagrams, generated tables, 3D scenes ---------------------
  md.renderer.rules.fence = (tokens, idx, _o, env) => {
    const t = tokens[idx];
    const info = parseInfo(t.info.trim());
    const lang = info._[0] || '';
    const body = t.content;

    if (lang === 'mermaid') {
      const hash = createHash('sha256').update(body).digest('hex').slice(0, 16);
      env.mermaid.set(hash, body);
      const alt = info.alt || 'Diagram';
      if (env.failedDiagrams && env.failedDiagrams.has(hash)) {
        // The diagram source could not be rendered at build time: show it as text rather than a broken image.
        return `<div class="code" data-lang="mermaid" data-title="diagram source"><pre><code class="hljs">${esc(body)}</code></pre></div>\n`;
      }
      // Two pre-rendered images, one per colour theme; CSS shows the matching one.
      // Each image links to the SVG file itself, so a wide diagram can be opened at full size.
      return `<figure class="diagram"><a class="only-dark" href="${env.root}diagrams/${hash}-dark.svg" title="Open the diagram at full size"><img src="${env.root}diagrams/${hash}-dark.svg" alt="${escAttr(alt)}" loading="lazy"></a>` +
        `<a class="only-light" href="${env.root}diagrams/${hash}-light.svg" title="Open the diagram at full size"><img src="${env.root}diagrams/${hash}-light.svg" alt="${escAttr(alt)}" loading="lazy"></a></figure>\n`;
    }
    if (lang === 'gen') {
      // ```gen <name> [args]   -> HTML produced by a build-time generator (tables read from the source code).
      if (!env.gen) throw new Error('md.mjs: a gen block needs env.gen');
      return env.gen(info._[1] || '', info, body, env);
    }
    if (lang === 'lab') {
      // ```lab <scene-id> [height=tall]   -> an embedded 3D scene with its controls
      const scene = info._[1] || '';
      env.needsLab = true;
      env.labScenes.push(scene);
      return `<div class="lab-embed" data-lab-scene="${escAttr(scene)}"${info.autoplay ? ' data-lab-autoplay' : ''}>` +
        `<noscript><p class="muted">This interactive 3D scene needs JavaScript and WebGL.</p></noscript></div>\n`;
    }
    const title = info.title ? `<div class="code-title">${esc(info.title)}</div>` : '';
    const label = info.title || lang || 'text';
    const code = highlight(body.replace(/\n$/, ''), lang);
    return `<div class="code" data-lang="${escAttr(lang || 'text')}" data-title="${escAttr(label)}">${title}` +
      `<button class="copy" type="button" data-copy aria-label="Copy code">Copy</button>` +
      `<pre><code class="hljs">${code}</code></pre></div>\n`;
  };
  md.renderer.rules.code_block = (tokens, idx) =>
    `<div class="code" data-lang="text"><pre><code class="hljs">${esc(tokens[idx].content)}</code></pre></div>\n`;

  return {
    /**
     * @param {string} src Markdown
     * @param {object} env needs resolveLink, resolveImage, root; receives toc, mermaid, flags
     */
    render(src, env) {
      env.toc = env.toc || [];
      env.slugs = env.slugs || new Map();
      env.mermaid = env.mermaid || new Map();
      env.labScenes = env.labScenes || [];
      let html = md.render(src, env);
      // GitHub task-list items -> a visible mark (the box is not interactive).
      html = html.replace(/<li>\s*(<p>)?\[( |x|X)\] /g, (_m, p, c) =>
        `<li class="task ${c === ' ' ? 'todo' : 'done'}">${p || ''}<span class="task-box" aria-hidden="true">${c === ' ' ? '' : '✓'}</span><span class="sr">${c === ' ' ? 'Not done: ' : 'Done: '}</span>`);
      if (!opts.html) {
        // Repository docs use <br/> inside table cells; allow exactly that tag back.
        html = html.replace(/&lt;br\s*\/?&gt;/g, '<br>');
      }
      return html;
    },
  };
}
