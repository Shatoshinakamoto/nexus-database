# Hand-written pages of the documentation site

## 1. Overview

The guides, tutorials, examples, API pages, results page and tests page of
the public site are text files in `site/content/`. The builder turns them
into HTML.

Until 2026-12-22 this text stood inside the builder's own code. Nobody could check it against the program, and it
showed it: tutorials used commands the program does not have, one guide named a web route that does not exist, both
example apps called addresses that no server answers, and the 56 diagrams of the reference pages appeared as raw text.
Pages now take command help, tool lists, constants and measured figures from the source files while the site is built,
and a checker refuses a page that names something that is not there.

## 2. How it works

```mermaid
flowchart LR
  P["site/content/SECTION/ID.page"] --> L["lib/pages.mjs: header, links, facts"]
  S["crates/**/*.rs"] --> G["lib/gen.mjs: help text, tools, constants"]
  R["docs/research/*.md"] --> G
  G --> L
  D["docs/**/*.md"] --> M["lib/md.mjs: Markdown to HTML"]
  L --> M
  M --> X["lib/mermaid.mjs: diagrams as SVG, one light, one dark"]
  M --> O["site/SECTION/ID.html"]
  X --> O
  P --> C["lib/page-checks.mjs"]
  O --> K["check.mjs"]
  C --> K
```

A page starts with a header between two lines of `---`:

| Header key | Required | Meaning |
|---|---|---|
| `title`, `description` | yes | The title in lists and in the browser tab; one sentence for cards and search results |
| `group` | all but index pages | One of the groups in `site/content/<section>/_section.json` |
| `order` | no | Number, sorts pages inside a group |
| `status` | guides | `tested`, `untested`, `partial` or `planned`. Shown as a badge under the title |
| `status_note` | no | What the badge leaves out, for example what was never run on Windows |
| `lab`, `tutorial`, `ref` | no | Comma-separated labs, tutorials and repository documents, shown as links under the title |
| `kicker`, `nav`, `keywords`, `toc` | no | Small line above the title, short name for menus, extra search words, table of contents on or off |

Any other key stops the build. The body is Markdown with these additions:

| Written as | Gives |
|---|---|
| `:::plain`, `:::honest`, `:::note`, `:::warn` ... `:::` | A box. Every guide needs `plain` (the subject in plain words) and `honest` (what does not work or was not tried) |
| `[text](repo:crates/nxdb/src/wear.rs)` | A link to the file on GitHub. The path must exist |
| `[text](doc:docs/features/router.md)` | A link to that document's page on the site |
| `{{docs.count}}` and other facts | A number counted while building. An unknown name stops the build |
| a code block `gen cli prefix="nxdb store"` | The help text of these commands, from the program's source |
| `gen mcp set=store`, `set=lessons`, `set=body faculty=atlas,ledger` | The tools of the MCP server, with "reads" or "writes" |
| `gen consts names=A,B file=crates/nxdb/src/x.rs` | Constants with their value and comment |
| `gen measured head="What\|Result"` | A table of figures. Each line names its study and a text that must still be in it |
| `gen source path=site/examples/files/x.py` | A real file of the repository, whole or `from=` ... `to=` |
| `gen pages`, `gen docs`, `gen credits` | Cards of the pages of a group, a list of documents, the table of project licences |

Diagrams are drawn once with a headless browser and kept in `site/diagrams/` under the hash of their source, so a
build without a browser reuses them.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Script or markup in a document reaches a reader | Raw HTML in repository documents is shown as text; page text is escaped; the site's policy allows no inline script or style | CWE-79, OWASP ASVS V5.3 |
| A diagram runs script | Diagrams are drawn in advance with Mermaid's strict mode, cleaned, served as pictures under a policy that allows nothing but their own style | CWE-79, CWE-1021 |
| A page or generator reads a file outside its folder | Fixed patterns for every path, no `..`, links in the file system are not followed, size limits | CWE-22, CWE-59, CWE-400 |
| A link leads somewhere harmful | Only `https:`, `mailto:`, `repo:`, `doc:` and relative links | CWE-601 |
| A page keeps a wrong command, constant or figure | Missing names stop the build or the check | CWE-754, NIST SP 800-53 SI-7 |
| A private name, an inner address or a key is published | Text rules in `lib/page-checks.mjs`, and `hidePrivate` over everything the builder writes | CWE-200, CWE-798, NIST SP 800-53 AC-22 |
| Build tools and page sources are published with the site | [`site/.vercelignore`](../configuration/site-vercelignore.md) | CWE-538 |
| A changed package | Exact versions and integrity hashes in `site/tools/package-lock.json`, installed without install scripts | NIST SP 800-161, SLSA |

## 4. How to use it

```sh
cd site/tools && npm ci --ignore-scripts && cd ../..   # once
node site/tools/check-pages.mjs --only learn/architecture   # while writing one page
node site/tools/build.mjs                                   # writes the HTML and draws new diagrams
node site/tools/check.mjs                                   # everything, before a merge
node --test site/tools/*.test.mjs
```

To add a page, create `site/content/<section>/<id>.page`, run the three commands and commit the page together with
the built files. To remove one, delete its file: the next build removes the HTML. Add a redirect in
[`site/vercel.json`](../configuration/site-vercel.md) if people may have linked to it.

## 5. Dependencies

Listed with versions, purpose and check date in
[configuration/site-tools-package.md](../configuration/site-tools-package.md). They run only while building; a reader's
browser loads none of them except the style sheet of the math package.

## 6. Limitations and known risks

- The checker knows whether a command and a flag exist, not whether they fit together. Every command on a page was run
  by hand when the page was written; the build does not run them.
- A generator proves that a figure is still in its study, not that the measurement was right.
- The checks for wording and for keys are pattern lists. They catch the usual mistakes, not every one.
- Drawing a new diagram needs a Chromium browser on the machine that builds.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `Cannot find package 'markdown-it'` | Run `npm ci --ignore-scripts` in `site/tools`. |
| `unknown header line` | A typing mistake in the header of the page. |
| `command does not exist: nxdb ...` | Look at the help text in `crates/nxdb/src/bin/nxdb.rs` and correct the page. |
| `"..." is not in docs/research/...` | The study changed. Read it again and correct the figure on the page. |
| `this diagram could not be drawn and shows as raw text` | Put labels with brackets or slashes in quotes, then build again. |
