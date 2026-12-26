# `site/tools/browse.mjs`: open the site in a real browser

Command page. Feature: [features/site-pages.md](../features/site-pages.md). The other checks:
[site-check-pages.md](site-check-pages.md), [site-check-labs.md](site-check-labs.md) and
[site-check-ecosystem.md](site-check-ecosystem.md).

## Purpose

Opens every page of the documentation site in Chromium, once at desktop size (1440 x 900) and once as a phone
(390 x 664, touch), and reports what a reader would trip over. `check.mjs` reads the files of the site; this command looks at
the result. Run it after a change to the layout, the scripts, the Visual Labs or the response headers, and before a
change of many pages is merged.

Required privileges: none. Run it as a normal user. It needs Node.js 22 or newer and Playwright with Chromium. Playwright
is not a dependency of the site; install it once with `npm install --global playwright` and
`npx playwright install chromium`. The command uses an installed Chrome or Edge when Playwright has no browser of its own.

## Synopsis

```text
node site/tools/browse.mjs [--only <page>[,<page>...]] [--size desktop|phone|both] [--shots <folder>]
                           [--live engine|database|p2p|ide] [--json]
```

| Flag | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `--only` | pages or folders of the site, separated by commas: `learn/credits.html`, `lab/` | every page | Opens only these | The value must match a fixed pattern without `..`, so it can never be a path or an address outside the site (CWE-22) |
| `--size` | `desktop`, `phone` or `both` | `both` | Picks the screen size | None |
| `--shots` | a folder; it is created | no pictures | Saves one PNG of the whole page per view | File names are built from the page name with letters, digits and `_` only |
| `--live` | `engine`, `database`, `p2p` or `ide` | off | Opens the pages in the site map of that public site instead of the local files | The address comes from `site/tools/ecosystem.json`, never from the command line (CWE-918). This is the only mode that uses the network. One page at a time with a pause of two seconds, because the host of the sites refuses a fast row of requests. A refused page (403 or 429) is reported as `refused`, not as a fault of the page, and after three refusals in a row the tool stops (CWE-400) |
| `--json` | none | off | Prints `{pages, views, labs, problems: [{page, size, kind, msg}]}` | Messages are cut to 200 characters and lose control characters (CWE-117) |

There are no short forms and no dangerous flags. Environment variables read: `APPDATA` (Windows, to find Playwright) and,
with `--live`, `HTTPS_PROXY`.

| Exit code | Meaning |
|---|---|
| 0 | No problem |
| 1 | At least one problem; one line each |
| 2 | Wrong usage, no such page, or no browser |

## What it reports

| Kind | Meaning |
|---|---|
| `console` | The page wrote an error, or a script stopped |
| `request` | A file the page needs answered with an error |
| `outside` | The page asked another address. These sites load nothing from others (CWE-829). Pages under `examples/apps/` may ask a program on the reader's own computer |
| `wide` | The page is wider than the screen, with the first elements that stick out |
| `picture` | A picture did not load, or has no `alt` text |
| `marks` | A sign of the page format was left in the text, for example `:::plain` or a formula that was not drawn |
| `page` | No `<main>`, no title, not exactly one main heading, or the page could not be opened |
| `lab` | A Visual Lab does not run, or a label is cut off or covers another one. Both views, every case and both ends of every slider are tried |
| `steps` | A step-by-step picture (IDE site) shows the same text for two steps, has a dead button, or text that runs out of its box |
| `refused` | With `--live` only: the host of the site did not answer the visit (403 or 429), so the page was not looked at |
| `controls` | On the home page: search does not find a page by its title, or the menu or theme button does nothing |

It does not judge whether the text is true. That is the job of `check-pages.mjs`, `check-labs.mjs` and of the reader.

## `serve.mjs`: look at the site yourself

```text
node site/tools/serve.mjs [--port 8080] [--host 127.0.0.1]
```

Shows the built site at `http://localhost:8080/` with the headers and redirects of `site/vercel.json`. Like Vercel it
puts the missing slash behind a folder address before it looks at the redirects. `--port` takes 1024 to 65535 (default 8080). `--host` takes only `127.0.0.1` (default) or `localhost`; anything else is refused, so no other computer
can reach it (NIST SC-7). Only `GET` and `HEAD` are answered; dot-files and everything in `site/.vercelignore` are never served
(CWE-22). Exit codes: 0 stopped with Ctrl-C, 1 the port is in use, 2 wrong usage.

## Security notes

- Without `--live` the pages come from `serve.mjs` on a free port of `127.0.0.1`, with the headers of `site/vercel.json`, and
  the browser is started so that it cannot resolve any other host name. A page can neither load nor send anything.
- The 3D scenes are drawn in software (SwiftShader). No graphics card is used, so the display is not touched.
- The browser runs the scripts of this repository. Do not point the command at a checkout you do not trust.
- Every page load has a limit of 45 seconds, every lab view of 25, and 4 pages are open at a time (CWE-400).

## Examples

```sh
# Basic: the page you just changed
node site/tools/browse.mjs --only learn/credits.html

# Common: every page, both sizes (about 3 minutes for 340 pages on 4 cores)
node site/tools/browse.mjs

# Common: all Visual Labs on a phone, with pictures to look at
node site/tools/browse.mjs --only lab/ --size phone --shots /tmp/lab-pictures

# Advanced: the public site after publishing, problems counted by kind
node site/tools/browse.mjs --live database --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const n={};for(const p of JSON.parse(s).problems)n[p.kind]=(n[p.kind]||0)+1;console.log(n)})'
```

Tests: `node --test site/tools/browse.test.mjs`. `browse.mjs`, `serve.mjs` and the test file are identical in the four
repositories that publish a site; change them in all four.
