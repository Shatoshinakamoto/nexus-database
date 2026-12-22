# `site/tools/check-pages.mjs`: check the hand-written pages

Command page. Feature: [features/site-pages.md](../features/site-pages.md).

## Purpose

Checks the pages in `site/content/` without building the site: the header, every link, lab, document and fact, every
generator, every `nxdb` command and flag, and the wording rules. `node site/tools/check.mjs` runs the same rules for
all pages before a merge; this command is for working on one page.

Required privileges: none. It reads the repository, writes nothing and opens no network connection. It needs the
packages of the site builder (`npm ci --ignore-scripts` in `site/tools`, once).

## Synopsis

```text
node site/tools/check-pages.mjs [--only <section>/<id>] [--json]
```

| Flag | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `--only` | `<section>/<id>`, lower-case letters, digits and dashes, for example `learn/architecture` | all pages | Checks one page. An unknown page is a problem | The value must match a fixed pattern, so it can never be a path outside the folder (CWE-22) |
| `--json` | none | off | Prints `{"checked": [...], "problems": [{"file", "msg"}]}` | Messages quote at most the word that was refused |

There are no short forms and no dangerous flags. Environment variables read: none.

| Exit code | Meaning |
|---|---|
| 0 | No problems |
| 1 | At least one problem |
| 2 | Wrong usage |

## What it refuses

| Rule | Why |
|---|---|
| An `nxdb` command or flag that is not in the program | Older pages named commands that never existed |
| A guide without a status, without the boxes `:::plain` and `:::honest`, or without a link to its source file | A reader must see what is tested and where the code is |
| Wording that promises too much, claims of certification, long dashes | The pages describe what was measured |
| A private project name, an address that is not loopback or reserved for examples, a value that looks like a key | CWE-200, CWE-798 |
| More than 2,200 words | Split the page |

## Examples

```sh
# Basic: all pages
node site/tools/check-pages.mjs

# Common: the page you are writing
node site/tools/check-pages.mjs --only tutorials/quickstart-store

# Advanced: a list of files with problems, for a script
node site/tools/check-pages.mjs --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log([...new Set(JSON.parse(s).problems.map(p=>p.file))].join("\n")))'

# The tests of the rules
node --test site/tools/pages.test.mjs
```
