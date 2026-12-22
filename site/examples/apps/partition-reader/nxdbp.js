/*
 * File: site/examples/apps/partition-reader/nxdbp.js
 * Purpose: Read and check an NXDB partition file (`.nxdbp`) in a web page, with no server and no library.
 *          It follows docs/files/nxdb-partition-format.md and repeats the checks of
 *          crates/nxdb/src/partition.rs (`check_manifest`, `read_range`). Copy this file into your own page.
 * Inputs:  a Blob or File chosen by the reader. UNTRUSTED: it can come from a download or another person.
 * Outputs: the parsed manifest, one result per checked chunk, and bytes that passed their hash.
 * Trust boundary: file bytes -> page. Nothing is sent anywhere: this file makes no network request.
 * Security:
 *   - Every size is checked against a cap before memory is used (CWE-400, NIST SC-5), and every offset must lie
 *     inside the file (CWE-125).
 *   - Field names, segment kinds and names are allow-lists (CWE-20, CWE-1284).
 *   - Bytes are returned only after their SHA-256 matched the manifest (NIST SI-7, CWE-345).
 *   - A matching root proves the file is consistent, not who made it. Signatures are checked by
 *     `nxdb verify --sig`, not here.
 * Dependencies: none. SHA-256 comes from the browser's own Web Crypto (`crypto.subtle`), which a page has on
 *   https and on localhost only.
 */

/** The limits of the format, equal to the constants in crates/nxdb/src/partition.rs. */
export const LIMITS = Object.freeze({
  header: 24,
  manifest: 64 * 1024 * 1024,
  segments: 65536,
  nameBytes: 256,
  attrs: 32,
  attrBytes: 1024,
  minChunk: 64 * 1024,
  maxChunk: 64 * 1024 * 1024,
  align: 4096,
  minAlign: 64,
});
/** Segment kinds a reader accepts; any other word is refused. */
export const KINDS = Object.freeze(['extent', 'postings', 'vectors', 'graph', 'spatial', 'table', 'cache', 'tool', 'meta']);

/** An error that says why a file was refused. `kind` is "format" (not a valid partition) or "integrity" (bytes changed). */
export class PartitionError extends Error {
  /** @param {'format'|'integrity'} kind @param {string} message plain text, never file contents (CWE-209) */
  constructor(kind, message) { super(message); this.name = 'PartitionError'; this.kind = kind; }
}
const bad = (message) => new PartitionError('format', message);
const damaged = (message) => new PartitionError('integrity', message);

const utf8 = new TextEncoder();
const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));
/** Lower-case hex of some bytes. @param {Uint8Array} b */
export const hex = (b) => Array.from(b, (v) => HEX[v]).join('');
/** 32 bytes from 64 lower-case hex digits. Any other spelling is refused, as the Rust reader does. */
function unhex32(s) {
  if (typeof s !== 'string' || !/^[0-9a-f]{64}$/.test(s)) throw bad('A hash in the manifest is not 64 lower-case hex digits.');
  return Uint8Array.from({ length: 32 }, (_, i) => parseInt(s.slice(i * 2, i * 2 + 2), 16));
}

/** SHA-256 over a one-byte domain tag and some parts. The tag keeps a node from passing as a chunk. */
async function sha(tag, ...parts) {
  const out = new Uint8Array(1 + parts.reduce((n, p) => n + p.length, 0));
  out[0] = tag;
  let at = 1;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', out));
}
/** An integer as 8 little-endian bytes. */
function u64le(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), true);
  return b;
}

/** Tree root over the leaves: pairs are hashed with tag 1, an odd one is carried up. @param {Uint8Array[]} leaves */
async function merkleRoot(leaves) {
  if (!leaves.length) return sha(1);
  let level = leaves;
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? sha(1, level[i], level[i + 1]) : level[i]);
    level = await Promise.all(next);
  }
  return level[0];
}

/** Throws unless `o` is a plain object that holds only `allowed` keys and every `required` one. */
function shape(o, allowed, required, what) {
  if (typeof o !== 'object' || o === null || Array.isArray(o)) throw bad(`${what} is not an object.`);
  for (const k of Object.keys(o)) if (!allowed.includes(k)) throw bad(`${what} has a field this reader does not know.`);
  for (const k of required) if (!Object.hasOwn(o, k)) throw bad(`${what} has no "${k}" field.`);
}
/** Throws unless `n` is a whole number from 0 that JavaScript holds exactly. */
function whole(n, what) {
  if (!Number.isSafeInteger(n) || n < 0) throw bad(`${what} is not a whole number this page can hold.`);
  return n;
}
/** Checks an attribute map and returns it as entries sorted by key: the order the hashes use. */
function attributes(o, what) {
  if (o === undefined) return [];
  if (typeof o !== 'object' || o === null || Array.isArray(o)) throw bad(`The attributes of ${what} are not an object.`);
  const entries = Object.keys(o).sort().map((k) => [k, o[k]]);
  if (entries.length > LIMITS.attrs) throw bad(`${what} has more than ${LIMITS.attrs} attributes.`);
  for (const [k, v] of entries) {
    // SECURITY: a control character could forge lines where a value is logged or shown (CWE-117).
    const ok = /^[A-Za-z0-9._-]+$/.test(k) && k.length <= LIMITS.attrBytes && typeof v === 'string'
      && v.isWellFormed() && !/\p{Cc}/u.test(v) && utf8.encode(v).length <= LIMITS.attrBytes;
    if (!ok) throw bad(`An attribute of ${what} is not allowed.`);
  }
  return entries;
}
/** The attribute map as the JSON bytes that go into a hash. Built by hand so the key order is certain. */
const attrBytes = (entries) => utf8.encode(`{${entries.map(([k, v]) => `${JSON.stringify(k)}:${JSON.stringify(v)}`).join(',')}}`);

/** True for a segment name the format allows: no leading slash, no empty, "." or ".." part (CWE-22). */
function validName(name) {
  return typeof name === 'string' && name.length >= 1 && name.length <= LIMITS.nameBytes
    && /^[A-Za-z0-9._/:+-]+$/.test(name) && name.split('/').every((p) => p !== '' && p !== '.' && p !== '..');
}

/** Reads bytes `[from, to)` of the file. Only this range is loaded, so the file can be larger than memory. */
async function bytes(blob, from, to) {
  const b = new Uint8Array(await blob.slice(from, to).arrayBuffer());
  if (b.length !== to - from) throw damaged('The file ends too early.');
  return b;
}

/**
 * Opens a partition: reads the header and the manifest, checks every rule and recomputes both levels of roots.
 * The segment data itself is not read yet: use `checkChunk` or `readChunk` for that.
 * @param {Blob} blob the file
 * @returns {Promise<{size:number, manifestBytes:number, chunkBytes:number, align:number, root:string,
 *   attrs:[string,string][], segments:object[]}>}
 * @throws {PartitionError} on the first rule that fails (fail closed)
 */
export async function openPartition(blob) {
  if (!globalThis.crypto?.subtle) throw bad('This page needs https or localhost: the browser offers SHA-256 only there.');
  if (blob.size < LIMITS.header) throw bad('The file is shorter than the 24-byte header.');
  const head = await bytes(blob, 0, LIMITS.header);
  const view = new DataView(head.buffer);
  if (new TextDecoder('latin1').decode(head.subarray(0, 8)) !== 'NXDBPRT1') throw bad('This is not a partition file: it does not start with NXDBPRT1.');
  if (view.getUint32(8, true) !== 1) throw bad('The file has a format version this page does not know.');
  if (view.getUint32(12, true) !== 0) throw bad('The file sets a flag this page does not know.');
  const length = view.getBigUint64(16, true);
  // SECURITY: the length is checked before any of the manifest is loaded or parsed (CWE-400, CWE-789).
  if (length < 1n || length > BigInt(LIMITS.manifest) || length > BigInt(blob.size - LIMITS.header)) throw bad('The manifest length is not possible for this file.');
  const manifestBytes = Number(length);
  const dataStart = LIMITS.header + manifestBytes;
  let m;
  try {
    m = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await bytes(blob, LIMITS.header, dataStart)));
  } catch { throw bad('The manifest is not valid JSON.'); }

  const top = ['format', 'chunk_bytes', 'segments', 'root', 'attrs'];
  shape(m, top, top.slice(0, 4), 'The manifest');
  if (m.format !== 'nxdb-partition-v1') throw bad('The manifest names a format this page does not know.');
  const chunkBytes = whole(m.chunk_bytes, 'The chunk size');
  if (chunkBytes < LIMITS.minChunk || chunkBytes > LIMITS.maxChunk || !Number.isInteger(Math.log2(chunkBytes))) throw bad('The chunk size is not a power of two from 64 KiB to 64 MiB.');
  if (!Array.isArray(m.segments) || m.segments.length > LIMITS.segments) throw bad('The segment list is missing or too long.');
  const attrs = attributes(m.attrs, 'The partition');
  const alignText = attrs.find(([k]) => k === 'segment_align')?.[1];
  const align = alignText === undefined ? LIMITS.align : [64, 128, 256, 512, 1024, 2048, 4096].find((a) => String(a) === alignText);
  if (!align) throw bad('The segment alignment is not allowed.');

  const segments = [];
  const names = new Set();
  const leaves = [];
  let previousEnd = dataStart;
  for (const s of m.segments) {
    shape(s, ['name', 'kind', 'offset', 'length', 'chunks', 'root', 'attrs', 'frames'], ['name', 'kind', 'offset', 'length', 'chunks', 'root'], 'A segment');
    if (!validName(s.name) || names.has(s.name)) throw bad('A segment name is not allowed or used twice.');
    names.add(s.name);
    if (!KINDS.includes(s.kind)) throw bad('A segment has a kind this page does not know.');
    const segAttrs = attributes(s.attrs, 'a segment');
    const offset = whole(s.offset, 'A segment offset');
    const size = whole(s.length, 'A segment length');
    const count = Math.ceil(size / chunkBytes);
    if (!Array.isArray(s.chunks) || s.chunks.length !== count) throw bad('The number of chunk hashes does not fit the segment length.');
    const codec = segAttrs.find(([k]) => k === 'codec')?.[1];
    const frames = s.frames ?? [];
    if (!Array.isArray(frames)) throw bad('The frame list of a segment is not a list.');
    const chunks = [];
    if (codec === undefined) {
      if (frames.length) throw bad('A segment has compressed frames but names no codec.');
      for (let i = 0; i < count; i += 1) chunks.push({ at: offset + i * chunkBytes, stored: Math.min(chunkBytes, size - i * chunkBytes), zstd: false, frameHash: null });
    } else {
      if (codec !== 'zstd' || frames.length !== count) throw bad('A segment names a codec or a frame list that is not allowed.');
      let at = offset;
      for (const [i, f] of frames.entries()) {
        shape(f, ['n', 'z', 'h'], ['n', 'z', 'h'], 'A compressed frame');
        const raw = Math.min(chunkBytes, size - i * chunkBytes);
        const n = whole(f.n, 'A frame length');
        const fits = f.z === true ? n >= 1 && n <= chunkBytes + chunkBytes / 128 + 1024 : f.z === false && n === raw;
        if (!fits) throw bad('A compressed frame has a size that is not allowed.');
        unhex32(f.h);
        chunks.push({ at, stored: n, zstd: f.z, frameHash: f.h });
        at += n;
      }
    }
    const stored = chunks.reduce((n, c) => n + c.stored, 0);
    // SECURITY: aligned, in order, not overlapping and inside the file, before any of it is read (CWE-125).
    if (offset % align !== 0 || offset < previousEnd || offset + stored > blob.size) throw bad('A segment lies outside the file or overlaps another one.');
    previousEnd = offset + stored;
    const root = await merkleRoot(s.chunks.map(unhex32));
    if (hex(root) !== s.root) throw damaged(`The root of segment "${s.name}" does not match its chunk hashes.`);
    // The kind is hashed as JSON writes it, so with its quotes.
    leaves.push(sha(2, utf8.encode(`"${s.kind}"`), new Uint8Array(1), utf8.encode(s.name), new Uint8Array(1), u64le(size), root, attrBytes(segAttrs)));
    segments.push({ name: s.name, kind: s.kind, offset, length: size, stored, root: s.root, attrs: segAttrs, hashes: s.chunks, chunks });
  }
  const root = await sha(3, await merkleRoot(await Promise.all(leaves)), u64le(chunkBytes), attrBytes(attrs));
  if (hex(root) !== m.root) throw damaged('The partition root does not match its segments.');
  return { size: blob.size, manifestBytes, chunkBytes, align, root: m.root, attrs, segments };
}

/**
 * Reads one chunk and checks it.
 * @param {Blob} blob the file @param {object} part the result of `openPartition`
 * @param {number} segment index in `part.segments` @param {number} chunk index in the segment
 * @returns {Promise<{ok:boolean, full:boolean, data:Uint8Array|null}>} `ok` says that the hash matched. `full` is false
 *   for a zstd chunk: browsers cannot unpack zstd everywhere, so only the stored bytes are compared with the manifest
 *   and `data` stays null. SECURITY: `data` is set only when the chunk's own hash matched (CWE-345).
 */
export async function readChunk(blob, part, segment, chunk) {
  const s = part.segments[segment];
  const c = s.chunks[chunk];
  const stored = await bytes(blob, c.at, c.at + c.stored);
  if (c.frameHash !== null && hex(await sha(4, stored)) !== c.frameHash) return { ok: false, full: true, data: null };
  if (c.zstd) return { ok: true, full: false, data: null };
  const ok = hex(await sha(0, stored)) === s.hashes[chunk];
  return { ok, full: true, data: ok ? stored : null };
}
