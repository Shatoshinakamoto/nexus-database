/*
 * File: site/tools/partition-reader.test.mjs
 * Purpose: Tests of the browser partition reader (site/examples/apps/partition-reader/nxdbp.js) against the sample
 *          file that the real `nxdb pack` command wrote, and against files built here that break one rule each.
 * Run:     node --test site/tools/*.test.mjs
 * Security: covers the refusals a hostile file must meet: wrong sizes, segments outside the file, bad names,
 *          wrong roots and changed bytes (CWE-20, CWE-125, CWE-345, CWE-400). No network, no third-party package.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { openPartition, readChunk, hex, KINDS, LIMITS } from '../examples/apps/partition-reader/nxdbp.js';

const read = (p) => readFileSync(new URL(p, import.meta.url));
const SAMPLE = read('../examples/apps/partition-reader/sample.nxdbp');
const RUST = read('../../crates/nxdb/src/partition.rs').toString('utf8');
const sha = (tag, ...parts) => { const h = createHash('sha256').update(Buffer.from([tag])); for (const p of parts) h.update(p); return h.digest(); };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const tree = (l) => { if (!l.length) return sha(1); while (l.length > 1) l = l.flatMap((x, i) => (i % 2 ? [] : [i + 1 < l.length ? sha(1, x, l[i + 1]) : x])); return l[0]; };

/** Builds a partition the way the format page says. `edit` may change the manifest after the correct roots are in it. */
function build(segments, { attrs = {}, edit = () => {}, chunk = 65536 } = {}) {
  const parts = [];
  let at = 8192;
  const list = segments.map(({ name = 'a/b', kind = 'table', data = Buffer.from('hello'), a = {}, frames }) => {
    const pieces = [];
    for (let i = 0; i < data.length; i += chunk) pieces.push(data.subarray(i, i + chunk));
    const leaves = pieces.map((p) => sha(0, p));
    const s = { name, kind, offset: at, length: data.length, chunks: leaves.map((l) => l.toString('hex')), root: tree(leaves).toString('hex'), attrs: a };
    const stored = frames ? frames.map((f) => f.bytes) : [data];
    if (frames) s.frames = frames.map((f) => ({ n: f.bytes.length, z: f.z, h: sha(4, f.bytes).toString('hex') }));
    parts.push([at, Buffer.concat(stored)]);
    at = Math.ceil((at + Buffer.concat(stored).length) / 4096) * 4096;
    return s;
  });
  const sorted = (o) => JSON.stringify(Object.fromEntries(Object.entries(o).sort()));
  const leaves = list.map((s) => sha(2, `"${s.kind}"`, Buffer.from([0]), s.name, Buffer.from([0]), u64(s.length), Buffer.from(s.root, 'hex'), sorted(s.attrs)));
  const m = { format: 'nxdb-partition-v1', chunk_bytes: chunk, segments: list, root: sha(3, tree(leaves), u64(chunk), sorted(attrs)).toString('hex'), attrs };
  edit(m);
  const json = Buffer.from(JSON.stringify(m));
  const end = parts.length ? Math.max(...parts.map(([o, b]) => o + b.length)) : 24 + json.length;
  const file = Buffer.alloc(end);
  file.write('NXDBPRT1'); file.writeUInt32LE(1, 8); file.writeBigUInt64LE(BigInt(json.length), 16); json.copy(file, 24);
  for (const [o, b] of parts) b.copy(file, o);
  return new Blob([file]);
}
const refused = (blob, kind, message) => assert.rejects(openPartition(blob), (e) => e.name === 'PartitionError' && e.kind === kind && message.test(e.message));

test('the sample from the real nxdb command opens and every chunk matches', async () => {
  const blob = new Blob([SAMPLE]);
  const part = await openPartition(blob);
  assert.deepEqual(part.segments.map((s) => s.name), ['notes/recipe', 'notes/corpus', 'data/numbers', 'site/logo']);
  for (const [i, s] of part.segments.entries()) for (let c = 0; c < s.chunks.length; c += 1) assert.deepEqual([(await readChunk(blob, part, i, c)).ok, i], [true, i]);
  const text = new TextDecoder().decode((await readChunk(blob, part, 0, 0)).data);
  assert.match(text, /^Bread: mix 500 g of flour/);
});

test('one changed byte is found in its own chunk and its data is not returned', async () => {
  const copy = Buffer.from(SAMPLE);
  const good = await openPartition(new Blob([SAMPLE]));
  const at = good.segments[2].offset + 2 * good.chunkBytes + 5;
  copy[at] ^= 1;
  const blob = new Blob([copy]);
  const part = await openPartition(blob);
  const results = await Promise.all([0, 1, 2, 3].map((c) => readChunk(blob, part, 2, c)));
  assert.deepEqual(results.map((r) => r.ok), [true, true, false, true]);
  assert.equal(results[2].data, null);
});

test('the limits and kinds are the ones in partition.rs', () => {
  // A constant is a number or "a << b"; both are read without running any text as code (CWE-95).
  const constant = (name) => {
    const [, base, shift] = new RegExp(`const ${name}: \\w+ = ([\\d_]+)(?: << (\\d+))?;`).exec(RUST);
    return Number(base.replaceAll('_', '')) * 2 ** Number(shift ?? 0);
  };
  assert.equal(LIMITS.manifest, constant('MAX_MANIFEST_BYTES'));
  assert.equal(LIMITS.segments, constant('MAX_SEGMENTS'));
  assert.equal(LIMITS.nameBytes, constant('MAX_NAME_BYTES'));
  assert.equal(LIMITS.attrs, constant('MAX_ATTRS'));
  assert.equal(LIMITS.attrBytes, constant('MAX_ATTR_BYTES'));
  assert.equal(LIMITS.minChunk, constant('MIN_CHUNK'));
  assert.equal(LIMITS.maxChunk, constant('MAX_CHUNK'));
  assert.equal(LIMITS.align, constant('ALIGN'));
  assert.equal(LIMITS.minAlign, constant('MIN_SEGMENT_ALIGN'));
  const kinds = [...RUST.slice(RUST.indexOf('pub enum SegmentKind'), RUST.indexOf('/// One segment')).matchAll(/^ {4}([A-Z][a-z]+),$/gm)].map((m) => m[1].toLowerCase());
  assert.deepEqual([...KINDS], kinds);
});

test('attributes, alignment and an empty file list are read as the format says', async () => {
  const part = await openPartition(build([{ a: { b: '2', a: 'é "x" \\ /' } }], { attrs: { segment_align: '64', z: '1' } }));
  assert.equal(part.align, 64);
  assert.deepEqual(part.segments[0].attrs.map(([k]) => k), ['a', 'b']);
  assert.equal((await openPartition(build([]))).segments.length, 0);
});

test('a compressed segment is compared but reported as not fully checked', async () => {
  const data = Buffer.alloc(65536 + 10, 7);
  const frames = [{ bytes: Buffer.from('stands for a zstd frame'), z: true }, { bytes: data.subarray(65536), z: false }];
  const blob = build([{ data, a: { codec: 'zstd' }, frames }]);
  const part = await openPartition(blob);
  assert.deepEqual(await readChunk(blob, part, 0, 0), { ok: true, full: false, data: null });
  const last = await readChunk(blob, part, 0, 1);
  assert.deepEqual([last.ok, last.full, last.data.length], [true, true, 10]);
  const hurt = Buffer.from(await blob.arrayBuffer());
  hurt[part.segments[0].offset] ^= 1;
  assert.equal((await readChunk(new Blob([hurt]), part, 0, 0)).ok, false);
});

test('a file that breaks one rule is refused', async () => {
  const b = Buffer.from('x');
  await refused(new Blob(['short']), 'format', /shorter/);
  await refused(new Blob([Buffer.alloc(64)]), 'format', /NXDBPRT1/);
  const long = Buffer.from(SAMPLE); long.writeBigUInt64LE(1n << 62n, 16);
  await refused(new Blob([long]), 'format', /manifest length/);
  const flag = Buffer.from(SAMPLE); flag[12] = 1;
  await refused(new Blob([flag]), 'format', /flag/);
  await refused(build([{ data: b, name: '../up' }]), 'format', /name/);
  await refused(build([{ data: b }, { data: b }]), 'format', /name/);
  await refused(build([{ data: b, kind: 'program' }]), 'format', /kind/);
  await refused(build([{ data: b }], { chunk: 1000 }), 'format', /chunk size/);
  await refused(build([{ data: b }], { attrs: { a: 'line\nbreak' } }), 'format', /attribute/);
  await refused(build([{ data: b }], { attrs: { segment_align: '100' } }), 'format', /alignment/);
  await refused(build([{ data: b }], { edit: (m) => { m.extra = 1; } }), 'format', /does not know/);
  await refused(build([{ data: b }], { edit: (m) => { m.segments[0].offset = 1 << 20; } }), 'format', /outside/);
  await refused(build([{ data: b }], { edit: (m) => { m.segments[0].offset = 8193; } }), 'format', /outside/);
  await refused(build([{ data: b }], { edit: (m) => { m.segments[0].offset = 2 ** 60; } }), 'format', /whole number/);
  await refused(build([{ data: b }], { edit: (m) => { m.segments[0].chunks = []; } }), 'format', /number of chunk/);
  await refused(build([{ data: b, a: { codec: 'lz77' } }]), 'format', /codec/);
  await refused(build([{ data: b }], { edit: (m) => { m.segments[0].chunks[0] = hex(new Uint8Array(32)); } }), 'integrity', /root of segment/);
  await refused(build([{ data: b }], { edit: (m) => { m.segments[0].name = 'a/c'; } }), 'integrity', /partition root/);
  await refused(build([{ data: b }], { edit: (m) => { m.attrs = { owner: 'other' }; } }), 'integrity', /partition root/);
});
