/**
 * File: site/tools/lib/gen.mjs
 * Purpose: Generators for the documentation site. A page writes
 *            ```gen cli prefix="nxdb store"
 *            ```
 *          and the build puts the real help text, tool list, constant or measured figure there, read from the Rust
 *          sources and the studies. A page can therefore not keep an old flag or number.
 * Inputs:  Rust sources under crates/, documents under docs/ and example files under site/examples/ of this repository.
 * Outputs: HTML strings. This file writes nothing and opens no network connection.
 * Trust boundary: arguments come from page files reviewed in pull requests; they are still checked, because they select
 *          files to read and text that ends up on a public page.
 * Security controls:
 *   - CWE-22 / CWE-59: a source file must match a fixed pattern below crates/ or docs/ and must be a plain file.
 *   - CWE-79: everything read from a file is escaped before it enters HTML.
 *   - CWE-400: files over MAX_BYTES are refused; every scan is a single pass over the text.
 *   - CWE-754 (fail closed): a name, command or figure that is not found stops the build.
 * Dependencies: Node.js built-in modules, lib/md.mjs.
 */
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { esc, escAttr, highlight, makeRenderer } from './md.mjs';
import { relUrl, statusBadge } from './pages.mjs';

/** Largest file a generator reads (CWE-400). */
export const MAX_BYTES = 4 * 1024 * 1024;

/** Reads one repository file after checking its name and kind. */
function readRepo(repoDir, file) {
  // SECURITY: fixed folders, no "..", no links (CWE-22, CWE-59).
  if (!/^(crates\/[A-Za-z0-9_/-]+\.rs|docs\/[A-Za-z0-9_./-]+\.(md|json|jsonl))$/.test(file) || file.includes('..')) throw new Error(`gen: file not allowed: ${file.slice(0, 120)}`);
  const st = lstatSync(join(repoDir, file));
  if (!st.isFile() || st.size > MAX_BYTES) throw new Error(`gen: not a plain file of at most ${MAX_BYTES} bytes: ${file}`);
  return readFileSync(join(repoDir, file), 'utf8').replace(/\r\n/g, '\n');
}

/**
 * The command lines in the help text of the `nxdb` program.
 * @param {string} src text of crates/nxdb/src/bin/nxdb.rs
 * @returns {{cmd: string, text: string}[]} one entry per command, with its continuation lines
 */
export function usageEntries(src) {
  const start = src.indexOf('const USAGE: &str = "'); const from = start === -1 ? -1 : start + 'const USAGE: &str = "'.length;
  const end = src.indexOf('";', from);
  if (from === -1 || end === -1) throw new Error('gen cli: the help text of nxdb was not found');
  const out = [];
  for (const line of src.slice(from, end).split('\n').slice(1)) {
    const m = /^ {2}(nxdb [a-z0-9|-]+(?: [a-z0-9|-]+)*)/.exec(line);
    if (m) out.push({ cmd: m[1], text: line.slice(2) });
    else if (out.length) out[out.length - 1].text += `\n${line.slice(2)}`;
  }
  if (out.length < 50) throw new Error('gen cli: the help text of nxdb changed its form');
  return out;
}

/** Joins a Rust string literal that is broken over lines with a backslash, and resolves simple escapes. */
const rustString = (s) => s.replace(/\\\n\s*/g, '').replace(/\\(["\\])/g, '$1').replace(/\\n/g, ' ');

/**
 * The tools of the MCP server that work on stores.
 * @param {string} src text of crates/nxdb/src/mcp.rs
 * @returns {{name: string, description: string, write: boolean}[]}
 */
export function storeTools(src) {
  const w = /const WRITE_TOOLS: &\[&str\] = &\[([^\]]+)\]/.exec(src);
  if (!w) throw new Error('gen mcp: WRITE_TOOLS not found');
  const write = new Set([...w[1].matchAll(/"([a-z_]+)"/g)].map((m) => m[1]));
  const out = [];
  for (const m of src.matchAll(/ToolDef \{\s*name: "(nxdb_[a-z_]+)",\s*description:\s*"((?:[^"\\]|\\[\s\S])*)"/g)) {
    out.push({ name: m[1], description: rustString(m[2]), write: write.has(m[1]) });
  }
  if (out.length < 10 || [...write].some((n) => !out.some((t) => t.name === n))) throw new Error('gen mcp: the store tools changed their form');
  return out;
}

/**
 * The tools of the MCP server that work on an agent's body folder.
 * @param {string} src text of crates/nxdb/src/mcp_body.rs
 * @returns {{name: string, faculty: string, description: string, write: boolean}[]}
 */
export function bodyTools(src) {
  const out = [];
  for (const m of src.matchAll(/\bd\("([a-z0-9_]+)", (true|false), "([a-z_]+)",\s*"((?:[^"\\]|\\[\s\S])*)"/g)) {
    out.push({ name: m[1], write: m[2] === 'true', faculty: m[3], description: rustString(m[4]) });
  }
  if (out.length < 30) throw new Error('gen mcp: the body tools changed their form');
  return out;
}

/**
 * The tools that an agent's experience memory adds to the MCP server.
 * @param {string} src text of crates/nxdb/src/mcp_lessons.rs
 * @returns {{name: string, description: string, write: boolean}[]}
 */
export function lessonTools(src) {
  const out = [];
  for (const m of src.matchAll(/\bd\("([a-z0-9_]+)", (true|false),\s*"((?:[^"\\]|\\[\s\S])*)"/g)) out.push({ name: m[1], write: m[2] === 'true', description: rustString(m[3]) });
  if (out.length < 5) throw new Error('gen mcp: the lesson tools changed their form');
  return out;
}

/** A named constant with the comment above it. Returns null when the file has no such constant. */
export function findConst(src, name) {
  const lines = src.split('\n');
  const i = lines.findIndex((l) => new RegExp(`^\\s*(?:pub(?:\\([a-z]+\\))? )?(?:const|static) ${name}: `).test(l));
  if (i === -1) return null;
  let decl = lines[i]; for (let j = i + 1; !decl.trimEnd().endsWith(';') && j < i + 20; j += 1) decl += ` ${lines[j].trim()}`;
  const doc = []; for (let j = i - 1; j >= 0 && /^\s*\/\/[/!]?/.test(lines[j]); j -= 1) doc.unshift(lines[j].replace(/^\s*\/\/[/!]?\s?/, ''));
  return { name, value: decl.slice(decl.indexOf('=') + 1).trim().replace(/;.*$/, ''), doc: doc.join(' ').trim(), line: i + 1 };
}

/**
 * Makes the generator function that lib/md.mjs calls for ```gen blocks.
 * @param {object} ctx `repoDir`, `repoUrl`, `docs` (document -> address), `pages` (all pages of site/content)
 * @returns {(name: string, info: object, body: string, env: object) => string}
 */
export function makeGenerators(ctx) {
  const need = (cond, msg) => { if (!cond) throw new Error(`gen: ${msg}`); };
  const inlineMd = makeRenderer({ html: false, math: false });
  const inline = (s) => inlineMd.render(String(s || ''), { resolveLink: () => ({ href: '#' }), resolveImage: () => null }).replace(/^<p>|<\/p>\s*$/g, '');
  const read = (f) => readRepo(ctx.repoDir, f);
  const srcLink = (f, line) => `<a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${f}${line ? `#L${line}` : ''}`)}"><code>${esc(f)}</code></a>`;
  const table = (head, rows) => `<div class="table-wrap"><table><thead><tr>${head.map((h) => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>\n`;
  const mode = (w, flag) => (w ? `<span class="chip chip-warn">writes: needs ${esc(flag)}</span>` : '<span class="chip chip-real">reads</span>');

  const GENERATORS = {
    /** ```gen pages section=learn group="..." : cards of the pages of one group. */
    pages(info, _b, env) {
      const list = ctx.pages.filter((p) => p.section === info.section && !p.isIndex && (!info.group || p.group === info.group));
      need(list.length, `no pages in section ${info.section}, group ${info.group || 'any'}`);
      return `<div class="cards">${list.map((p) => `<a class="card" href="${escAttr(relUrl(env.pageUrl, p.url))}"><span class="card-title">${esc(p.title)}</span>` +
        `<span class="card-text">${esc(p.description)}</span>${statusBadge(p.status)}</a>`).join('')}</div>\n`;
    },
    /** ```gen cli prefix="nxdb store,nxdb compose" : the real help text of these commands. */
    cli(info) {
      const file = 'crates/nxdb/src/bin/nxdb.rs';
      const all = usageEntries(read(file));
      const prefixes = String(info.prefix || '').split(',').map((s) => s.trim()).filter(Boolean);
      need(prefixes.length, 'cli needs prefix="nxdb ..."');
      const picked = [];
      for (const p of prefixes) {
        const hits = all.filter((e) => e.cmd === p || e.cmd.startsWith(`${p} `) || e.cmd.startsWith(`${p}|`));
        need(hits.length, `no command starts with "${p}"`);
        for (const h of hits) if (!picked.includes(h)) picked.push(h);
      }
      return `<div class="code" data-lang="text" data-title="help text"><div class="code-title">Help text of the program</div><button class="copy" type="button" data-copy aria-label="Copy code">Copy</button>` +
        `<pre><code class="hljs">${highlight(picked.map((e) => e.text).join('\n'), 'plaintext')}</code></pre></div><p class="src-note">Read from ${srcLink(file)} when the site is built.</p>\n`;
    },
    /** ```gen mcp set=store | set=lessons | set=body faculty=atlas,ledger : the tools of the MCP server. */
    mcp(info) {
      const SETS = {
        store: ['crates/nxdb/src/mcp.rs', storeTools, '--allow-store-write'],
        body: ['crates/nxdb/src/mcp_body.rs', bodyTools, '--allow-write'],
        lessons: ['crates/nxdb/src/mcp_lessons.rs', lessonTools, info.flag || '--allow-write'],
      };
      need(Object.hasOwn(SETS, info.set || ''), 'mcp needs set=store, set=body or set=lessons');
      const [file, parse, flag] = SETS[info.set]; const body = info.set === 'body';
      let list = parse(read(file));
      if (info.faculty) { const f = info.faculty.split(','); list = list.filter((t) => f.includes(t.faculty)); }
      need(list.length, `no tools for ${info.faculty}`);
      return table(body ? ['Tool', 'Part', 'Use', 'What it tells the agent'] : ['Tool', 'Use', 'What it tells the agent'], list.map((t) => `<tr><td><code>${esc(t.name)}</code></td>${body ? `<td>${esc(t.faculty.replace(/_/g, ' '))}</td>` : ''}` +
        `<td>${mode(t.write, flag)}</td><td>${esc(t.description)}</td></tr>`)) + `<p class="src-note">Read from ${srcLink(file)} when the site is built.</p>\n`;
    },
    /** ```gen consts names=A,B file=crates/nxdb/src/x.rs : constants with their values. */
    consts(info) {
      const src = read(info.file || ''); const names = String(info.names || '').split(',').map((s) => s.trim());
      return table(['Constant', 'Value in the code', 'Meaning (comment in the source)'], names.map((n) => {
        need(/^[A-Z][A-Z0-9_]{1,60}$/.test(n), `bad constant name ${n}`);
        const c = findConst(src, n); need(c, `constant ${n} not found in ${info.file}`);
        return `<tr><td><a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${info.file}#L${c.line}`)}"><code>${esc(n)}</code></a></td><td><code>${esc(c.value)}</code></td><td>${inline(c.doc)}</td></tr>`;
      }));
    },
    /**
     * ```gen measured head="What|Result" : a table of measured figures. Each body line is
     *   cell | cell | ... || text to find ;; text to find || docs/research/x.md
     * The build stops when a text is no longer in the document, so a corrected study corrects the page.
     */
    measured(info, body, env) {
      const head = String(info.head || '').split('|').map((s) => s.trim()).filter(Boolean);
      need(head.length >= 2, 'measured needs head="A|B"');
      const rows = body.split('\n').filter((l) => l.trim()).map((l) => {
        const parts = l.split('||').map((s) => s.trim());
        need(parts.length === 3, `measured line needs three parts split by ||: ${l.slice(0, 80)}`);
        const cells = parts[0].split('|').map((s) => s.trim()); const doc = parts[2];
        need(cells.length === head.length, `measured line has ${cells.length} cells for ${head.length} columns: ${l.slice(0, 80)}`);
        const finds = parts[1].split(';;').map((s) => s.trim()).filter(Boolean); need(finds.length, `measured line names no text to find: ${l.slice(0, 80)}`);
        const text = read(doc); for (const f of finds) need(text.includes(f), `"${f}" is not in ${doc}; correct the page or the study`);
        need(ctx.docs.has(doc), `document is not on the site: ${doc}`);
        return `<tr>${cells.map((c) => `<td>${inline(c)}</td>`).join('')}<td><a href="${escAttr(relUrl(env.pageUrl, ctx.docs.get(doc)))}">${esc(doc.replace(/^docs\//, '').replace(/\.md$/, ''))}</a></td></tr>`;
      });
      need(rows.length, 'measured has no lines');
      return table([...head, 'Study'], rows);
    },
    /** ```gen source path=site/examples/files/x.py [from=1 to=20] [lang=python] : a real file of the repository. */
    source(info) {
      const path = String(info.path || '');
      // SECURITY: only example files and Rust sources can be shown, never a key, an environment file or a link (CWE-22, CWE-200).
      need(/^(site\/examples\/[a-z0-9_/-]+\.(py|mjs|js|sh|rs|json|jsonl|toml)|crates\/[A-Za-z0-9_/-]+\.rs)$/.test(path), `source file not allowed: ${path.slice(0, 120)}`);
      const st = lstatSync(join(ctx.repoDir, path)); need(st.isFile() && st.size <= MAX_BYTES, `not a plain file: ${path}`);
      const lines = readFileSync(join(ctx.repoDir, path), 'utf8').replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n');
      const from = Number(info.from || 1); const to = Number(info.to || lines.length);
      need(Number.isInteger(from) && Number.isInteger(to) && from >= 1 && from <= to && to <= lines.length, `bad line range for ${path}`);
      const lang = info.lang || path.split('.').pop();
      return `<div class="code" data-lang="${escAttr(lang)}" data-title="${escAttr(path.split('/').pop())}"><div class="code-title">${esc(path.split('/').pop())}</div>` +
        `<button class="copy" type="button" data-copy aria-label="Copy code">Copy</button><pre><code class="hljs">${highlight(lines.slice(from - 1, to).join('\n'), lang)}</code></pre></div>` +
        `<p class="src-note">This is the file ${srcLink(path, info.from ? from : 0)}${info.from ? `, lines ${from} to ${to}` : ''}, read when the site is built.</p>\n`;
    },
    /** ```gen credits : the shared table of the NEXUS projects, their licences and their credits pages. */
    credits(_i, _b, env) { return `${ctx.credits(env.root)}\n`; },
    /** ```gen docs dir=docs/research match=nxdb58- : links to repository documents with their titles. */
    docs(info, _b, env) {
      const dir = String(info.dir || ''); need(/^docs(\/[a-z0-9-]+)*$/.test(dir), 'docs needs dir=docs/...');
      const names = readdirSync(join(ctx.repoDir, dir)).filter((n) => n.endsWith('.md') && (!info.match || n.startsWith(info.match))).sort();
      need(names.length, `no documents in ${dir}`);
      return `<ul class="page-list">${names.map((n) => { const f = `${dir}/${n}`; need(ctx.docs.has(f), `document is not on the site: ${f}`);
        return `<li><a href="${escAttr(relUrl(env.pageUrl, ctx.docs.get(f)))}">${esc(ctx.docTitle(f))}</a> <span class="muted"><code>${esc(f)}</code></span></li>`; }).join('')}</ul>\n`;
    },
  };

  return (name, info, body, env) => {
    // SECURITY: only the generators above can be named, not a property of Object (CWE-1321).
    need(Object.hasOwn(GENERATORS, name), `unknown generator "${String(name).slice(0, 40)}"`);
    return GENERATORS[name](info, body, env);
  };
}
