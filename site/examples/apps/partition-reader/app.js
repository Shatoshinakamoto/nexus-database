/*
 * File: site/examples/apps/partition-reader/app.js
 * Purpose: the page around nxdbp.js: opens a file, draws its layout, checks its chunks and shows a segment.
 * Inputs:  a file the reader picks or drops, or sample.nxdbp beside this page.
 * Outputs: text and shapes on this page only. The only request is for the sample file, from this site.
 * Security: every name and byte of the file is untrusted and is written with textContent, never as HTML (CWE-79);
 *           one chunk is in memory at a time (CWE-400); a check can be stopped; the reader's file is never written.
 */
import { openPartition, readChunk, PartitionError } from './nxdbp.js';

const $ = (id) => document.getElementById(id);
const SVG = 'http://www.w3.org/2000/svg';
/** Most squares drawn for one segment. A big model has thousands of chunks (CWE-400). */
const MAX_SQUARES = 200;
/** Most characters shown from one chunk. */
const MAX_SHOWN = 4000;

/** What is open now: the bytes in use, the untouched file, the parsed partition and the squares of each segment. */
let open = null;
/** Set while a check runs, so "Stop" and a newly opened file can end it. */
let running = null;

/** Makes an element with text. SECURITY: textContent only (CWE-79). */
function el(tag, className, text) {
  const n = document.createElement(tag);
  if (className) n.className = className;
  if (text !== undefined) n.textContent = text;
  return n;
}
/** Shows one status line. @param {'good'|'bad'|'warn'|''} kind */
function status(kind, text) { $('status').className = `result${kind ? ` is-${kind}` : ''}`; $('status').textContent = text; }
const count = (n) => n.toLocaleString('en-US');
const plural = (n, word) => `${count(n)} ${word}${n === 1 ? '' : 's'}`;
/** The words for an error: our own message for a refused file, a general one for anything else (CWE-209). */
const words = (e) => (e instanceof PartitionError ? e.message : 'The file could not be read.');

/** Stops a running check, if there is one. */
function stopCheck() { if (running) running.stop = true; running = null; $('stop').disabled = true; $('check').disabled = false; }

/**
 * Opens a file and fills the page. @param {Blob} blob the bytes to read @param {string} name shown to the reader
 * @param {{original?: Blob, changedAt?: number}} extra set when the bytes are a changed copy
 */
async function show(blob, name, extra = {}) {
  stopCheck();
  $('content').textContent = '';
  $('content-title').textContent = 'Content';
  $('content-note').textContent = 'Choose "Show" on a segment. Its first chunk is checked before anything is shown.';
  try {
    const part = await openPartition(blob);
    open = { blob, name, part, original: extra.original ?? blob, changedAt: extra.changedAt, squares: [] };
    facts();
    drawMap(new Set());
    rows();
    $('report').hidden = false;
    $('restore').disabled = extra.changedAt === undefined;
    status('', extra.changedAt === undefined
      ? 'The header, the manifest and all roots are correct. The data itself is not checked yet.'
      : `Byte ${count(extra.changedAt)} is changed in memory. The manifest is still correct, so press "Check every chunk" to find the damage.`);
  } catch (e) {
    open = null;
    $('report').hidden = true;
    status('bad', `${name}: refused. ${words(e)}`);
  }
}

/** The list of facts about the file. */
function facts() {
  const { part, name } = open;
  const list = [['File', name], ['Size', `${count(part.size)} bytes`], ['Manifest', `${count(part.manifestBytes)} bytes of JSON`],
    ['Chunk size', `${count(part.chunkBytes)} bytes`], ['Segments', count(part.segments.length)], ['Partition root', part.root, 'mono'],
    ...part.attrs.map(([k, v]) => [k, v, 'mono'])];
  $('facts').replaceChildren(...list.flatMap(([k, v, c]) => [el('dt', '', k), el('dd', c, v)]));
}

/** Draws the file to scale: one box for the header with the manifest and one for each segment. */
function drawMap(damagedSegments) {
  const { part } = open;
  const svg = $('map');
  svg.setAttribute('viewBox', '0 0 1000 40');
  const box = (from, to, className, title) => {
    const r = document.createElementNS(SVG, 'rect');
    r.setAttribute('x', String((from / part.size) * 1000));
    r.setAttribute('width', String(Math.max(1.5, ((to - from) / part.size) * 1000)));
    r.setAttribute('y', '4'); r.setAttribute('height', '32');
    r.setAttribute('class', className);
    const t = document.createElementNS(SVG, 'title');
    t.textContent = title;
    r.append(t);
    return r;
  };
  svg.replaceChildren(box(0, 24 + part.manifestBytes, 'head', `header and manifest: ${count(24 + part.manifestBytes)} bytes`),
    ...part.segments.map((s, i) => box(s.offset, s.offset + s.stored, damagedSegments.has(i) ? 'bad' : `k${i % 4}`, `${s.name}: ${count(s.stored)} bytes from ${count(s.offset)}`)));
}

/** The table of segments, one row each, with a square per chunk. */
function rows() {
  open.squares = [];
  $('rows').replaceChildren(...open.part.segments.map((s, i) => {
    const tr = el('tr');
    const name = el('td');
    name.append(el('span', 'name', s.name), el('span', 'note small', `${s.kind}, ${count(s.length)} bytes`));
    if (s.attrs.length) name.append(el('span', 'note', s.attrs.map(([k, v]) => `${k}=${v}`).join(', ')));
    const chunks = el('td');
    const grid = el('div', 'chunks');
    const squares = s.chunks.slice(0, MAX_SQUARES).map(() => el('span', 'chunk'));
    grid.append(...squares);
    const note = el('span', 'note', `${plural(s.chunks.length, 'chunk')}, not checked`);
    chunks.append(grid, note);
    open.squares.push({ squares, note });
    const last = el('td');
    const button = el('button', 'btn btn-small', 'Show');
    button.type = 'button';
    button.setAttribute('aria-label', `Show the start of ${s.name}`);
    button.addEventListener('click', () => { void preview(i); });
    last.append(button);
    tr.append(name, el('td', '', s.kind), el('td', '', count(s.length)), chunks, last);
    return tr;
  }));
}

/** Checks every chunk of every segment, one at a time, and marks each square. */
async function checkAll() {
  stopCheck();
  const job = { stop: false };
  running = job;
  $('check').disabled = true;
  $('stop').disabled = false;
  const { blob, part, squares } = open;
  const total = part.segments.reduce((n, s) => n + s.chunks.length, 0);
  let done = 0, size = 0, partly = 0;
  const wrong = [];
  const hurt = new Set();
  try {
    for (const [i, s] of part.segments.entries()) {
      let failed = 0, packed = 0;
      for (let c = 0; c < s.chunks.length; c += 1) {
        const r = await readChunk(blob, part, i, c);
        if (job.stop) return;
        done += 1; size += s.chunks[c].stored;
        if (!r.ok) { failed += 1; hurt.add(i); wrong.push(`chunk ${c} of ${s.name}`); } else if (!r.full) { packed += 1; partly += 1; }
        squares[i].squares[c]?.classList.add(!r.ok ? 'is-bad' : r.full ? 'is-good' : 'is-warn');
        if (done % 16 === 0) status('', `Checked ${count(done)} of ${count(total)} chunks.`);
      }
      squares[i].note.textContent = failed ? `${plural(s.chunks.length, 'chunk')}, ${count(failed)} changed`
        : packed ? `${plural(s.chunks.length, 'chunk')}, ${count(packed)} compressed and not unpacked` : `${plural(s.chunks.length, 'chunk')}, all correct`;
    }
  } catch (e) { status('bad', `The check stopped. ${words(e)}`); stopCheck(); return; }
  stopCheck();
  drawMap(hurt);
  if (wrong.length) status('bad', `Damaged: ${wrong.slice(0, 5).join(', ')}${wrong.length > 5 ? ` and ${count(wrong.length - 5)} more` : ''} ${wrong.length === 1 ? 'does' : 'do'} not match ${wrong.length === 1 ? 'its' : 'their'} SHA-256 hash.`);
  else if (partly) status('warn', `No damage found, but ${plural(partly, 'chunk')} ${partly === 1 ? 'is' : 'are'} compressed with zstd, which this page does not unpack. Run "nxdb verify" on the file for the full check.`);
  else status('good', `All ${plural(total, 'chunk')} (${count(size)} bytes) match their SHA-256 hashes. This shows that the file is undamaged, not who made it.`);
}

/** Shows the start of a segment, after its first chunk passed the check. @param {number} index */
async function preview(index) {
  const { blob, part } = open;
  const s = part.segments[index];
  $('content-title').textContent = `Content of ${s.name}`;
  $('content').textContent = '';
  const note = (t) => { $('content-note').textContent = t; };
  if (!s.chunks.length) return note('This segment is empty.');
  let r;
  try { r = await readChunk(blob, part, index, 0); } catch (e) { return note(words(e)); }
  if (!r.ok) return note('The first chunk does not match its hash, so nothing is shown.');
  if (!r.data) return note('This segment is compressed with zstd, which this page does not unpack. Use "nxdb cat" to read it.');
  let text = null;
  // The last bytes may cut a letter in half, so a streaming decoder is used: it refuses wrong bytes but not a cut end.
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(r.data, { stream: true }); } catch { text = null; }
  if (text !== null && !/[\u0000-\u0008\u000e-\u001f]/.test(text)) {
    note(`Text. ${text.length > MAX_SHOWN ? `The first ${count(MAX_SHOWN)} characters of ${count(s.length)} bytes` : `${count(s.length)} bytes`}, checked.`);
    $('content').textContent = text.slice(0, MAX_SHOWN);
  } else {
    const shown = r.data.subarray(0, 256);
    note(`Not text. The first ${count(shown.length)} of ${count(s.length)} bytes in hexadecimal, checked.`);
    const lines = [];
    for (let i = 0; i < shown.length; i += 16) {
      const line = [...shown.subarray(i, i + 16)];
      lines.push(`${i.toString(16).padStart(4, '0')}  ${line.map((b) => b.toString(16).padStart(2, '0')).join(' ').padEnd(47)}  ${line.map((b) => (b > 31 && b < 127 ? String.fromCharCode(b) : '.')).join('')}`);
    }
    $('content').textContent = lines.join('\n');
  }
  return undefined;
}

/** Changes one byte in the middle of the largest segment, in a copy: slices of the file with one new byte between. */
async function damage() {
  const { original, name, part } = open;
  const target = part.segments.reduce((a, s) => (s.stored > (a?.stored ?? 0) ? s : a), null);
  if (!target) { status('warn', 'The file has no data to change.'); return; }
  const at = target.offset + Math.floor(target.stored / 2);
  const [old] = new Uint8Array(await original.slice(at, at + 1).arrayBuffer());
  await show(new Blob([original.slice(0, at), new Uint8Array([old ^ 1]), original.slice(at + 1)]), name, { original, changedAt: at });
}

$('file').addEventListener('change', (e) => { const f = e.target.files[0]; if (f) void show(f, f.name); e.target.value = ''; });
$('sample').addEventListener('click', async () => {
  try {
    const r = await fetch('./sample.nxdbp');
    if (!r.ok) throw new Error('no sample');
    await show(await r.blob(), 'sample.nxdbp');
  } catch { status('bad', 'The sample could not be loaded.'); }
});
$('check').addEventListener('click', () => { void checkAll(); });
$('stop').addEventListener('click', () => { stopCheck(); status('warn', 'The check was stopped before the end.'); });
$('damage').addEventListener('click', () => { void damage(); });
$('restore').addEventListener('click', () => { void show(open.original, open.name); });
const drop = $('drop');
for (const type of ['dragenter', 'dragover']) drop.addEventListener(type, (e) => { e.preventDefault(); drop.classList.add('is-over'); });
for (const type of ['dragleave', 'drop']) drop.addEventListener(type, (e) => { e.preventDefault(); drop.classList.remove('is-over'); });
drop.addEventListener('drop', (e) => { const f = e.dataTransfer.files[0]; if (f) void show(f, f.name); });
