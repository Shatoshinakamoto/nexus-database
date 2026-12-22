# Partition reader in the browser

## 1. Overview

`site/examples/apps/partition-reader/` is a web page that opens an NXDB partition file (`.nxdbp`), draws its layout
and checks every chunk against its SHA-256 hash. It replaces two example apps (`guards-console`, `snapshot-explorer`)
that could not work: they called web routes that do not exist, or a `nxdb serve` that answers no page of another
origin.

## 2. How it works

| File | What it does |
|---|---|
| `nxdbp.js` | Reads the header and the manifest, repeats the checks of `check_manifest` in `crates/nxdb/src/partition.rs`, computes both levels of roots, reads and checks one chunk at a time. No library, no request. It can be copied into another page |
| `app.js` | The page: choose or drop a file, draw the layout, run and stop the check, show the start of a segment, change one byte in a copy |
| `index.html`, `style.css` | Structure and style; colours come from the site's own style sheet |
| `sample.nxdbp` | A partition of four small files, written by `nxdb pack` (340,172 bytes, root `35e6d910...611f44`). The numbers file is 0 to 39,999, one number per line, so anyone can make the same bytes |

The format is described in [files/nxdb-partition-format.md](../files/nxdb-partition-format.md). The page about it on the
public site is `site/content/examples/partition-reader.page`.

## 3. How it is secure

Threat model: the file is untrusted (it can come from a download or another person). It must not run script in the
page, use up the browser's memory, or be reported as sound when it is not.

| Control | What it stops | Standard |
|---|---|---|
| Manifest at most 64 MiB, checked against the file size before it is read; 65,536 segments; 32 attributes of 1 KiB; one chunk in memory at a time; at most 200 squares per segment on the page | a hostile header that uses up memory | CWE-400, CWE-789, NIST SC-5 |
| Every segment must be aligned, in order, inside the file and not overlapping; numbers must be whole and exact in JavaScript | reads outside the segment | CWE-125, CWE-190 |
| Allow-lists for fields, kinds, names and attribute keys; no control characters in values | odd input reaching later code or a log | CWE-20, CWE-22, CWE-117, CWE-1284 |
| Bytes are returned only after their own hash matched; a compressed chunk is never reported as fully checked | changed data shown as good | CWE-345, NIST SI-7 |
| Names and content are written with `textContent`; the site policy allows no inline script and connections to this site only | script inside a file name or a document | CWE-79, OWASP A03, ASVS V14.4 |
| Errors are fixed sentences with no file content | information in error text | CWE-209 |

A correct root shows that the file is consistent. It does not show who made it: use `nxdb verify --sig`.

## 4. How to use it

Open `/examples/apps/partition-reader/index.html` on the documentation site, or serve the folder `site/` on localhost.
Choose **Open the sample** or a file of your own, then **Check every chunk**. In your own page:

```js
import { openPartition, readChunk } from './nxdbp.js';
const part = await openPartition(file);          // throws PartitionError when a rule is broken
const first = await readChunk(file, part, 0, 0); // { ok, full, data }
```

To make the sample again, use the command on the example page; the root must be the one above.

## 5. Dependencies

None. SHA-256 comes from the browser's Web Crypto, which exists on `https` and on localhost only. The tests use Node.js
22 without a package.

## 6. Limitations and known risks

- zstd chunks (stores built with `--compress zstd`) are compared with the hash of their stored bytes only, and the page
  says so. That hash is not covered by the partition root. `nxdb verify` does the full check.
- Signatures are not checked.
- A manifest that writes the same field twice, or a whole number as `1.0`, is refused by `nxdb` and accepted here. The
  roots must match in both. `nxdb verify` is the reference.
- Tried in Chromium at 1280 and 390 pixels width on 2026-12-22. Firefox and Safari were not tried.

## 7. Troubleshooting

| Message | Cause | What to do |
|---|---|---|
| This page needs https or localhost | the page was opened from a plain `http` address or from the file system | serve it on localhost |
| It does not start with NXDBPRT1 | another kind of file | choose a file that ends in `.nxdbp` |
| The partition root does not match its segments | the manifest was changed | get the file again; compare with `nxdb verify` |

Tests: `node --test site/tools/partition-reader.test.mjs` (6 tests: the sample, a changed byte, limits and kinds equal to
the Rust source, attributes and alignment, a compressed segment, 19 broken files).
