/**
 * File: site/tools/lib/mermaid.mjs
 * Purpose: Turn every Mermaid diagram found in the documentation into two static
 *          SVG files (dark and light) at build time. The site then shows them
 *          with plain <img> tags, so no diagram library and no inline script or
 *          style ever reaches the reader's browser.
 *
 * Inputs:  Map(hash -> Mermaid source) collected by lib/md.mjs.
 * Outputs: site/diagrams/<hash>-dark.svg and <hash>-light.svg. A diagram whose
 *          files already exist is not rendered again (the hash is the SHA-256 of
 *          its source), so a normal rebuild starts no browser at all.
 *
 * Trust boundary: diagram source comes from this repository. It is rendered in a
 *          headless Chromium with Mermaid's `securityLevel: 'strict'` (no click
 *          handlers, labels are text), and the result is checked before it is
 *          written.
 *
 * Security controls:
 *   - CWE-79: output containing <script>, an event-handler attribute, a
 *     `javascript:` URL or an external reference is rejected, not written.
 *   - CSP: an SVG shown through <img> runs no script and cannot reach the
 *     network; its own <style> block is allowed only for /diagrams/*.svg by the
 *     header rule in site/vercel.json.
 *   - The browser is the pre-installed Playwright Chromium; nothing is downloaded.
 *
 * Dependencies: mermaid (pinned in tools/package.json), Playwright (pre-installed
 *          in the build container; only needed when a diagram is new or changed).
 */

import { existsSync, mkdirSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);

/** Bump when the theme below changes, so every diagram is rendered again. */
const STYLE_VERSION = 'nexus-diagram-style-3';

/** Arial metrics exist on Windows and macOS; Liberation Sans and Arimo match them on Linux. */
const FONT = 'Arial, "Liberation Sans", Arimo, Helvetica, sans-serif';

const THEMES = {
  dark: {
    background: 'transparent', primaryColor: '#17212f', primaryTextColor: '#e8eef7', primaryBorderColor: '#4f8cff',
    secondaryColor: '#1d2a3b', secondaryTextColor: '#e8eef7', secondaryBorderColor: '#3ecf8e',
    tertiaryColor: '#111a26', tertiaryTextColor: '#c9d4e3', tertiaryBorderColor: '#33445c',
    lineColor: '#8fa3bf', textColor: '#e8eef7', mainBkg: '#17212f', nodeBorder: '#4f8cff',
    clusterBkg: '#0f1722', clusterBorder: '#33445c', titleColor: '#e8eef7', edgeLabelBackground: '#0f1722',
    actorBkg: '#17212f', actorBorder: '#4f8cff', actorTextColor: '#e8eef7', actorLineColor: '#5d6f88',
    signalColor: '#c9d4e3', signalTextColor: '#e8eef7', labelBoxBkgColor: '#17212f', labelBoxBorderColor: '#4f8cff',
    labelTextColor: '#e8eef7', loopTextColor: '#e8eef7', noteBkgColor: '#2b2513', noteTextColor: '#f3e3b0', noteBorderColor: '#b9902c',
    activationBkgColor: '#22344d', activationBorderColor: '#4f8cff', sequenceNumberColor: '#0b0f17',
    sectionBkgColor: '#17212f', altSectionBkgColor: '#111a26', gridColor: '#33445c', taskTextColor: '#e8eef7',
    taskTextOutsideColor: '#e8eef7', taskBkgColor: '#2a4a7f', taskBorderColor: '#4f8cff', todayLineColor: '#f0b429',
    pie1: '#4f8cff', pie2: '#3ecf8e', pie3: '#f0b429', pie4: '#e5678c', pie5: '#9d7bff', pie6: '#38bdf8', pie7: '#fb923c',
    pieTitleTextColor: '#e8eef7', pieSectionTextColor: '#0b0f17', pieLegendTextColor: '#e8eef7', pieStrokeColor: '#0b0f17', pieOuterStrokeColor: '#33445c',
    classText: '#e8eef7', labelColor: '#e8eef7', errorBkgColor: '#4a1d27', errorTextColor: '#ffd7df',
    stateBkg: '#17212f', stateLabelColor: '#e8eef7', transitionColor: '#8fa3bf', transitionLabelColor: '#e8eef7',
    compositeBackground: '#0f1722', compositeTitleBackground: '#17212f', compositeBorder: '#33445c', specialStateColor: '#8fa3bf',
  },
  light: {
    background: 'transparent', primaryColor: '#eef4ff', primaryTextColor: '#0f1b2d', primaryBorderColor: '#2f6fe4',
    secondaryColor: '#e9f8f0', secondaryTextColor: '#0f1b2d', secondaryBorderColor: '#1c9a63',
    tertiaryColor: '#f6f8fb', tertiaryTextColor: '#26364d', tertiaryBorderColor: '#b9c5d6',
    lineColor: '#52647d', textColor: '#0f1b2d', mainBkg: '#eef4ff', nodeBorder: '#2f6fe4',
    clusterBkg: '#f6f8fb', clusterBorder: '#b9c5d6', titleColor: '#0f1b2d', edgeLabelBackground: '#ffffff',
    actorBkg: '#eef4ff', actorBorder: '#2f6fe4', actorTextColor: '#0f1b2d', actorLineColor: '#8a9ab0',
    signalColor: '#26364d', signalTextColor: '#0f1b2d', labelBoxBkgColor: '#eef4ff', labelBoxBorderColor: '#2f6fe4',
    labelTextColor: '#0f1b2d', loopTextColor: '#0f1b2d', noteBkgColor: '#fff6d6', noteTextColor: '#4a3b00', noteBorderColor: '#c79a1b',
    activationBkgColor: '#d8e6ff', activationBorderColor: '#2f6fe4', sequenceNumberColor: '#ffffff',
    sectionBkgColor: '#eef4ff', altSectionBkgColor: '#f6f8fb', gridColor: '#b9c5d6', taskTextColor: '#0f1b2d',
    taskTextOutsideColor: '#0f1b2d', taskBkgColor: '#bcd3ff', taskBorderColor: '#2f6fe4', todayLineColor: '#b7791f',
    pie1: '#2f6fe4', pie2: '#1c9a63', pie3: '#c79a1b', pie4: '#c8456c', pie5: '#7a56e0', pie6: '#0e8fc4', pie7: '#d9741f',
    pieTitleTextColor: '#0f1b2d', pieSectionTextColor: '#ffffff', pieLegendTextColor: '#0f1b2d', pieStrokeColor: '#ffffff', pieOuterStrokeColor: '#b9c5d6',
    classText: '#0f1b2d', labelColor: '#0f1b2d', errorBkgColor: '#ffe3e8', errorTextColor: '#7a1027',
    stateBkg: '#eef4ff', stateLabelColor: '#0f1b2d', transitionColor: '#52647d', transitionLabelColor: '#0f1b2d',
    compositeBackground: '#f6f8fb', compositeTitleBackground: '#eef4ff', compositeBorder: '#b9c5d6', specialStateColor: '#52647d',
  },
};

/**
 * Check one SVG string before it is written to disk.
 * SECURITY: an SVG file is opened directly by some readers ("open image in new
 * tab"), where script inside it would run in the site's origin (CWE-79).
 * @returns {string|null} reason for rejection, or null when the SVG is safe
 */
function unsafe(svg) {
  if (/<script[\s>]/i.test(svg)) return 'contains a script element';
  if (/\son[a-z]+\s*=/i.test(svg)) return 'contains an event-handler attribute';
  if (/javascript:/i.test(svg)) return 'contains a javascript: URL';
  if (/(?:href|src)\s*=\s*["']\s*(?:https?:)?\/\//i.test(svg)) return 'references an external resource';
  if (/@import|url\(\s*["']?https?:/i.test(svg)) return 'loads an external style or font';
  return null;
}

/** Give the SVG a fixed intrinsic size (needed for <img>) and drop Mermaid's inline max-width. */
function normalise(svg) {
  const vb = /viewBox="([\d.\s-]+)"/.exec(svg);
  let out = svg;
  if (vb) {
    const [, , w, h] = vb[1].trim().split(/\s+/).map(Number);
    out = out.replace(/<svg([^>]*)>/, (_m, attrs) => {
      const cleaned = attrs.replace(/\swidth="[^"]*"/, '').replace(/\sheight="[^"]*"/, '').replace(/\sstyle="[^"]*"/, '');
      return `<svg${cleaned} width="${Math.ceil(w)}" height="${Math.ceil(h)}">`;
    });
  }
  return out;
}

/**
 * Write the `<` and `>` signs of flowchart labels as Mermaid entities (`#lt;`, `#gt;`).
 *
 * Why: with plain SVG labels Mermaid reads a label as light HTML. A `>` disappears, so "TLS >= 1.2" was drawn as
 * "TLS = 1.2", and "<id>" is dropped as an unknown tag. The picture then says something else than the document.
 * Only text inside quotes, brackets and `|...|` is touched, so the arrows between the boxes stay as they are, and
 * `<br>` stays a line break. Other diagram types draw both signs correctly and are returned unchanged.
 * SECURITY: the change only turns markup characters into text, it never creates markup (CWE-79).
 *
 * @param {string} code  Mermaid source
 * @returns {string} the source to hand to Mermaid; the file name still comes from the hash of the original source
 */
export function keepAngleSigns(code) {
  if (!/^\s*(?:%%[^\n]*\n\s*)*(?:flowchart|graph)\b/.test(code)) return code;
  const text = (t) => t.split(/(<br\s*\/?>)/i).map((part, i) => (i % 2 ? part : part.replace(/</g, '#lt;').replace(/>/g, '#gt;'))).join('');
  // In order: a comment or style line (left alone), |"edge label"|, "any quoted text" (it may run over several
  // lines), |edge label|, and the text of [box], (round) or {choice} without quotes.
  const label = /^[ \t]*(?:%%|style\s|classDef\s|class\s|linkStyle\s|click\s)[^\n]*|\|\s*"[^"]*"\s*\||"[^"]*"|\|[^|"\n]*\||[[({][^[\](){}|"]+[\])}]/gm;
  return code.replace(label, (m) => (/^[ \t]*(?:%%|style\s|classDef\s|class\s|linkStyle\s|click\s)/.test(m) ? m : text(m)));
}

/**
 * Compare the signs a label should show with the signs in the drawn picture.
 * @param {string} prepared  result of keepAngleSigns
 * @param {string} svg       the drawing
 * @returns {string|null} what was lost, or null when nothing was
 */
export function lostAngleSigns(prepared, svg) {
  const drawn = svg.replace(/<style[\s\S]*?<\/style>/g, '').replace(/<[^>]+>/g, '');
  for (const [name, sign] of [['lt', '<'], ['gt', '>']]) {
    const want = prepared.split(`#${name};`).length - 1;
    // A bare > is legal in SVG text, so both spellings count.
    const got = drawn.split(`&${name};`).length - 1 + (sign === '>' ? drawn.split('>').length - 1 : 0);
    if (got < want) return `${want - got} "${sign}" sign(s) of its labels are missing in the drawing`;
  }
  return null;
}

/** Resolve Playwright and launch headless Chromium without downloading binaries. */
async function launchChromium() {
  const candidates = ['playwright', 'playwright-core'];
  if (process.env.APPDATA) {
    candidates.push(join(process.env.APPDATA, 'npm', 'node_modules', '@playwright', 'mcp', 'node_modules', 'playwright'));
    candidates.push(join(process.env.APPDATA, 'npm', 'node_modules', 'playwright'));
  }
  let pw = null;
  for (const mod of candidates) {
    try { pw = require(mod); break; } catch { /* try next */ }
  }
  if (!pw) throw new Error('mermaid.mjs: playwright not found (install playwright or pass --no-diagrams)');
  try {
    return await pw.chromium.launch();
  } catch (err) {
    // Fallback to installed system Chrome/Edge when Playwright bundled Chromium is absent.
    const bins = [
      'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
      'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
      '/usr/bin/chromium',
      '/usr/bin/google-chrome',
    ];
    for (const executablePath of bins) {
      if (existsSync(executablePath)) return await pw.chromium.launch({ executablePath });
    }
    throw err;
  }
}

/**
 * Render the diagrams that have no SVG files yet and remove SVG files no page uses.
 * @param {Map<string,string>} diagrams  hash -> Mermaid source
 * @param {string} outDir                absolute path of site/diagrams
 * @returns {Promise<{rendered:number, cached:number, failed:Array<{hash:string,error:string}>}>}
 */
export async function renderDiagrams(diagrams, outDir) {
  mkdirSync(outDir, { recursive: true });
  const stamp = join(outDir, '.style-version');
  const styleCurrent = existsSync(stamp) && readFileSync(stamp, 'utf8').trim() === STYLE_VERSION;
  const failedMark = (hash) => join(outDir, `${hash}.failed`);
  const todo = [];
  for (const [hash, code] of diagrams) {
    const have = existsSync(join(outDir, `${hash}-dark.svg`)) && existsSync(join(outDir, `${hash}-light.svg`));
    if (!styleCurrent || !have) todo.push([hash, code]);
  }
  const failed = [];
  if (todo.length) {
    const browser = await launchChromium();
    try {
      const page = await browser.newPage({ viewport: { width: 1400, height: 900 } });
      await page.setContent('<!doctype html><html><body><div id="host"></div></body></html>');
      await page.addScriptTag({ path: join(here, '..', 'node_modules', 'mermaid', 'dist', 'mermaid.min.js') });
      for (const theme of ['dark', 'light']) {
        await page.evaluate(([vars, font]) => {
          // eslint-disable-next-line no-undef
          mermaid.initialize({
            startOnLoad: false,
            securityLevel: 'strict',            // SECURITY: no click handlers, no HTML in labels
            theme: 'base',
            themeVariables: { ...vars, fontFamily: font, fontSize: '15px' },
            fontFamily: font,
            htmlLabels: false,                  // labels are SVG <text>, which every browser draws inside <img>
            flowchart: { htmlLabels: false, curve: 'basis', padding: 14, useMaxWidth: false },
            sequence: { useMaxWidth: false, mirrorActors: false },
            gantt: { useMaxWidth: false }, er: { useMaxWidth: false }, state: { useMaxWidth: false },
            class: { useMaxWidth: false, htmlLabels: false }, pie: { useMaxWidth: false },
            markdownAutoWrap: true,
          });
        }, [THEMES[theme], FONT]);
        for (const [hash, code] of todo) {
          let svg;
          try {
            svg = await page.evaluate(async ([id, src]) => {
              // eslint-disable-next-line no-undef
              const r = await mermaid.render(id, src);
              return r.svg;
            }, [`d${hash}${theme}`, keepAngleSigns(code)]);
          } catch (err) {
            if (theme === 'dark') failed.push({ hash, error: String(err && err.message ? err.message : err).split('\n')[0].slice(0, 300) });
            continue;
          }
          const why = unsafe(svg) || lostAngleSigns(keepAngleSigns(code), svg);
          if (why) { if (theme === 'dark') failed.push({ hash, error: `rejected: ${why}` }); continue; }
          writeFileSync(join(outDir, `${hash}-${theme}.svg`), normalise(svg));
        }
      }
    } finally {
      await browser.close();
    }
    writeFileSync(stamp, `${STYLE_VERSION}\n`);
  }
  // The mark keeps the error and the first lines of the diagram, so the author can find the block with a text
  // search. SECURITY: the excerpt is cut to 200 characters and control characters become spaces (CWE-117); the
  // mark is not uploaded to the public site (site/.vercelignore).
  for (const f of failed) {
    const src = String(diagrams.get(f.hash) || '').split('\n').slice(0, 3).join(' / ').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 200);
    writeFileSync(failedMark(f.hash), `${f.error}\nsource starts: ${src}\n`);
  }
  // Remove files of diagrams that no longer exist in any document.
  for (const name of readdirSync(outDir)) {
    const m = /^([0-9a-f]{16})(?:-(?:dark|light)\.svg|\.failed)$/.exec(name);
    if (m && !diagrams.has(m[1])) unlinkSync(join(outDir, name));
    if (m && name.endsWith('.failed') && !failed.some((f) => f.hash === m[1]) && existsSync(join(outDir, `${m[1]}-dark.svg`))) unlinkSync(join(outDir, name));
  }
  return { rendered: todo.length - failed.length, cached: diagrams.size - todo.length, failed };
}

/** Hashes of diagrams that could not be rendered (their pages show the source instead). */
export function failedDiagrams(outDir) {
  if (!existsSync(outDir)) return new Set();
  return new Set(readdirSync(outDir).filter((n) => n.endsWith('.failed')).map((n) => n.slice(0, 16)));
}
