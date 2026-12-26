# `site/tools/ecosystem.json`: the list of public NEXUS sites

*Added 2026-12-22. Read by `site/tools/ecosystem.mjs`. Check command:
[`commands/site-check-ecosystem.md`](../commands/site-check-ecosystem.md).*

## What it is

One small JSON file that names every public NEXUS documentation site: its address, its source repository, its
licence and the pages it promises to keep. Each site's builder reads it to write the project bar under the page
header, the "NEXUS projects" row of the footer, the project cards and table on the home page, the repository table
on the credits page and the "Labs on the other NEXUS sites" cards. The check reads it to refuse links to pages a
sister site never promised.

Before this file, each site kept its own hand-written list. They had drifted apart: one site linked to sections
another site did not have, one footer listed a private repository, and one site said its own public repository was
private.

The same four files are kept, byte for byte, in the four repositories that publish a site (`nexus-engine`,
`nexus-database`, `nexus-p2p-network`, `nexus-p2p-ide`): `ecosystem.json`, `ecosystem.mjs`, `ecosystem.test.mjs` and
`check-ecosystem.mjs`, all in `site/tools/`. This repository is the site with id `database`.

## Format

| Key | Type | Allowed values | Required | Meaning |
|---|---|---|---|---|
| `format` | string | `nexus-ecosystem-v1` | yes | Version of this format. Any other value is refused. |
| `updated` | string | a date `YYYY-MM-DD` | yes | When the list was last changed. |
| `sites` | array | 2 to 12 entries | yes | One entry per public site. |
| `sites[].id` | string | lower-case word, 2 to 16 characters, unique | yes | Short name used by the builders and by `--site`. |
| `sites[].name` | string | 1 to 40 characters, no control characters | yes | Full project name shown on cards and tables. |
| `sites[].short` | string | 1 to 20 characters | yes | Name shown in the project bar. |
| `sites[].kicker` | string | 1 to 40 characters | yes | The small line above a card title. |
| `sites[].summary` | string | 1 to 260 characters | yes | One or two sentences on what the project is. Plain text. |
| `sites[].docs` | string | plain `https://` address (no port, query, fragment or credentials) of a host on the allow-list in `ecosystem.mjs`, path `/` | yes | The site's home address. |
| `sites[].repo` | string | `https://github.com/Shatoshinakamoto/<name>` with `<name>` on the public allow-list | yes | The public source repository. |
| `sites[].licence` | string | 1 to 40 characters | yes | Licence as an SPDX expression. |
| `sites[].paths` | object | keys from `lab`, `guides`, `tutorials`, `examples`, `api`, `reference`, `benchmarks`, `tests`, `roadmap`, `gallery`, `credits`; values are relative lower-case paths of at most 120 characters that end in `/` or `.html`, without `..`, `//`, `?` or `#`; `lab` is required | yes | The pages this site promises to keep. A folder ends in `/` and must hold an `index.html`. |

Unknown keys are refused, the file may be at most 64 KB, and every value written into a page is escaped
(CWE-20, CWE-79).

Example entry:

```json
{
  "id": "database",
  "name": "NEXUS Database",
  "short": "Database",
  "kicker": "Storage and knowledge",
  "summary": "The nxdb database in Rust: hash-checked partitions for knowledge and model data, per-drive write-wear budgets, safety guards, and the embodied-memory faculties.",
  "docs": "https://nexus-database-docs.vercel.app/",
  "repo": "https://github.com/Shatoshinakamoto/nexus-database",
  "licence": "MIT OR Apache-2.0",
  "paths": {
    "lab": "lab/",
    "guides": "learn/",
    "tutorials": "tutorials/",
    "examples": "examples/",
    "api": "api/",
    "reference": "reference/",
    "benchmarks": "benchmarks/",
    "tests": "test-history/",
    "roadmap": "roadmap/",
    "credits": "learn/credits.html"
  }
}
```

## Every entry

All four entries were added on 2026-12-22 at the owner's request in the project thread "Update all project sites
and visual labs" (the request: go over how the sites fail to reference each other). Each is there because the
repository is public and has a site on Vercel.

| `id` | Site | Repository | Licence | Promised pages | Added |
|---|---|---|---|---|---|
| `engine` | <https://nexus-engine-docs-sigma.vercel.app/> | <https://github.com/Shatoshinakamoto/nexus-engine> | MIT OR Apache-2.0 | `lab` = `lab/`, `guides` = `learn/`, `tutorials` = `tutorials/`, `examples` = `examples/`, `api` = `api/`, `reference` = `reference/`, `benchmarks` = `benchmarks/`, `tests` = `test-history/`, `roadmap` = `roadmap/`, `credits` = `learn/credits.html` | 2026-12-22 |
| `database` | `https://nexus-database-docs.vercel.app/` (this site) | <https://github.com/Shatoshinakamoto/nexus-database> | MIT OR Apache-2.0 | `lab` = `lab/`, `guides` = `learn/`, `tutorials` = `tutorials/`, `examples` = `examples/`, `api` = `api/`, `reference` = `reference/`, `benchmarks` = `benchmarks/`, `tests` = `test-history/`, `roadmap` = `roadmap/`, `credits` = `learn/credits.html` | 2026-12-22 |
| `p2p` | <https://p2p-ai-docs.vercel.app/> | <https://github.com/Shatoshinakamoto/nexus-p2p-network> | Apache-2.0 | `lab` = `lab/`, `guides` = `learn/`, `tutorials` = `tutorials/`, `examples` = `examples/`, `api` = `api/`, `reference` = `reference/`, `benchmarks` = `benchmarks/`, `tests` = `test-history/`, `roadmap` = `roadmap/`, `credits` = `learn/credits.html` | 2026-12-22 |
| `ide` | <https://nexus-p2p-ide-docs.vercel.app/> | <https://github.com/Shatoshinakamoto/nexus-p2p-ide> | Apache-2.0 | `lab` = `visuals/`, `guides` = `docs/`, `tutorials` = `tutorials/`, `examples` = `examples/`, `roadmap` = `roadmap/`, `credits` = `credits/` | 2026-12-22 |

## The two allow-lists in `ecosystem.mjs`

`DOCS_HOSTS`: the only hosts a `docs` address may use.

| Entry | Why it is there | Requested by | Added |
|---|---|---|---|
| `nexus-engine-docs-sigma.vercel.app` | Vercel address of the NEXUS Engine site | owner (thread above) | 2026-12-22 |
| `nexus-database-docs.vercel.app` | Vercel address of the NEXUS Database site | owner (thread above) | 2026-12-22 |
| `p2p-ai-docs.vercel.app` | Vercel address of the NEXUS P2P Network site | owner (thread above) | 2026-12-22 |
| `nexus-p2p-ide-docs.vercel.app` | Vercel address of the NEXUS P2P IDE site | owner (thread above) | 2026-12-22 |

`PUBLIC_REPOS`: the only repositories of the account `Shatoshinakamoto` that a public page may link to. Checked
against the account's repository list on 2026-12-22: all seven were public.

| Entry | Why it is there | Requested by | Added |
|---|---|---|---|
| `nexus-engine` | Source of the NEXUS Engine site | owner (thread above) | 2026-12-22 |
| `nexus-database` | Source of the NEXUS Database site | owner (thread above) | 2026-12-22 |
| `nexus-p2p-network` | Source of the NEXUS P2P Network site | owner (thread above) | 2026-12-22 |
| `nexus-p2p-ide` | Source of the NEXUS P2P IDE site | owner (thread above) | 2026-12-22 |
| `artex` | Public fork credited and linked from the P2P Network site | already linked before this change | 2026-12-22 |
| `9router-nexus` | Public fork that the engine's router pages credit | already credited before this change | 2026-12-22 |
| `ledger-sqlite` | Public repository linked from an engine roadmap page | already linked before this change | 2026-12-22 |

A link to any other repository of that account fails the check. This is how private repositories stay off the
public sites without being named in public code (CWE-200; allow-list instead of deny-list, CWE-183).

A document of a repository may still link to another repository of the account. When a builder turns such a document into
a reference page, `unlinkUnlisted(html)` keeps the words and takes the link off, unless the repository is on the list. The
builders of the NEXUS Engine and the P2P Network site use it, because they publish the documents of `docs/`. A page
written by hand does not go through it, so a wrong link there still fails the check.

## Names of private repositories in page text

The public repositories mention a private one in their own documents, and those documents are published as reference
pages. `hidePrivate(text)` in `ecosystem.mjs` replaces such a name, a path written inside that repository, and a path
in code marks right after the name with the words `master-service`. Every page and data file goes through it when it is
written, so heading ids and the links to them change together. Links to files on `github.com` are left alone, because a
changed address would be a dead link; they are covered by the allow-list above. The check fails when a name is left
(CWE-200). The documents in the repository itself are not changed.

The pattern covers three spellings of the name. If a private repository gets a new name, add it to `PRIVATE_NAME`
in all four copies and add a case to `ecosystem.test.mjs`.

## How to change it

1. Edit the copy in `nexus-engine/site/tools/`.
2. Copy the four files (`ecosystem.json`, `ecosystem.mjs`, `ecosystem.test.mjs`,
   `check-ecosystem.mjs`) unchanged to `site/tools/` of the other three repositories.
3. In each repository: rebuild (`node site/tools/build.mjs`), then run `node site/tools/check.mjs` and
   `node site/tools/check-ecosystem.mjs --site <id>`.
4. Update the tables on this page in all four repositories.
5. Before a path is removed from `paths`, remove the links to it on the other sites first, or their check fails.

The owner approves a new site, a new host and any addition to `PUBLIC_REPOS`. Before adding a repository, confirm
on GitHub that it is public.

## Risks of getting it wrong

| Mistake | Effect | What stops it |
|---|---|---|
| A wrong host in `docs` | Every page of every site would link to a stranger's site | The host allow-list in `ecosystem.mjs`: the build fails (CWE-601) |
| A private repository in `repo` or in a page link | A dead link that also names internal work | The public allow-list: build and check fail (CWE-200) |
| A promised path that does not exist | Dead links on the other sites | Rule "promises" of the check fails in the repository that broke it |
| The copies drift apart | Sites disagree about each other again | Compare the SHA-256 of the four files across the repositories before a release (see the command page) |
| Markup in a text value | Script or broken layout on every page | Values are escaped on output; the Content-Security-Policy allows no inline script (CWE-79) |

