# `site/tools/package.json` and `package-lock.json`: packages of the site builder

*Added 2026-12-22. JSON holds no comments, so every key is explained here.*

The builder of the documentation site needs a Markdown reader, a code highlighter, a math renderer and a diagram
renderer. The versions are the same as in the nexus-engine repository, so all NEXUS sites draw a document the same way.
Nothing here is part of the `nxdb` program, and nothing here is sent to a reader's browser except the style sheet and
fonts of the math package, which are copied into `site/vendor/`.

Install, once: `cd site/tools && npm ci --ignore-scripts`. npm reads `package-lock.json` and refuses a package whose
hash differs. To change a version, edit `package.json`, run `npm install --ignore-scripts`, run `npm audit`, build,
look at the pages, and commit both files.

## Keys

| Key | Type | Value here | Required | What it does | Security impact |
|---|---|---|---|---|---|
| `name`, `version`, `description` | string | names the folder | yes | Only for people | None |
| `private` | boolean | `true` | yes | npm refuses to publish the folder | Keep `true` (CWE-200) |
| `type` | string | `module` | yes | The scripts are ES modules | None |
| `license` | string | `(MIT OR Apache-2.0)` | no | The licence of the builder's own code, the same as the repository | None |
| `scripts` | object | `build`, `check`, `test` | no | Short names for `node build.mjs`, `node check.mjs` and `node --test` | No install script is declared (CWE-829) |
| `devDependencies` | object of name to exact version | see below | yes | What `npm ci` installs | Exact versions only, no `^` or `~` (NIST SP 800-161, SSDF PW.4) |

## Packages

| Package | Version | Licence | Purpose |
|---|---|---|---|
| `markdown-it` | 15.0.3 | MIT | Markdown to HTML. Raw HTML is off for repository documents |
| `markdown-it-container` | 4.0.0 | MIT | The `:::plain` boxes |
| `highlight.js` | 11.12.0 | BSD-3-Clause | Colours in code blocks, applied while building |
| `katex` | 0.19.1 | MIT | Formulas, drawn while building |
| `mermaid` | 12.4.0 | MIT | Diagrams, drawn while building in a headless browser |

**Known weaknesses:** `npm audit` on 2026-12-22 reported 0 for the 126 installed packages (it asks the GitHub Advisory
Database through the npm registry). Newer versions existed that day: `highlight.js` 11.13.0, `markdown-it` 15.2.0,
`mermaid` 13.0.0. They were not taken because all sites should move together.

Check again with:

```sh
cd site/tools && npm audit
```

## Secrets

None. The files must never hold a registry token; npm reads tokens from the user's own `.npmrc`, which is not in this
repository.
