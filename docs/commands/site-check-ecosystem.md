# `site/tools/check-ecosystem.mjs`: check the links between the NEXUS sites

*Added 2026-12-22. Reads [`site/tools/ecosystem.json`](../files/site-ecosystem.md). The same check also runs inside
`node site/tools/check.mjs`.*

## Purpose

Fails when this site and its sister sites no longer fit together:

| Rule | Fails when |
|---|---|
| promises | a page this site promises in the manifest is missing from `site/` |
| targets | a link to another NEXUS site goes to a page that site did not promise (its home page, a promised page and pages inside a promised folder are allowed), or a page links to this site by its full address instead of a relative link |
| private | a link goes to a repository of the project's GitHub account that is not on the public allow-list |
| names | a published page or data file (`.html`, `.json`) names a private NEXUS repository in its text. The message names the file, not the name |
| live (only with `--live`) | another site answers anything but 200 for a page this site links to, or for a page it promises |

## Synopsis

```text
node site/tools/check-ecosystem.mjs --site <id> [--live] [--json]
```

Privileges: none. Run it as an ordinary user from the repository root. It writes no file.

| Flag | Argument | Default | Allowed values | What it does |
|---|---|---|---|---|
| `--site` | site id | none (required) | `engine`, `database`, `p2p`, `ide`; in this repository use `database` | Which entry of the manifest this repository is. |
| `--live` | none | off | | Also asks the other sites over HTTPS and reports every answer that is not 200. |
| `--json` | none | off | | Prints one JSON object instead of text lines. |

There are no short forms. An unknown flag is ignored.

| Exit code | Meaning |
|---|---|
| 0 | no problem |
| 1 | at least one problem, each printed as `kind<TAB>file<TAB>message`; `kind` is `ecosystem` for the four offline rules and `live` for a network answer |
| 2 | `--site` is missing or not a valid id |

Environment variables: none are read. Output: one line per problem, then a summary line such as
`check-ecosystem: site "database", 295 pages, 2658 links to other NEXUS sites (15 different pages), 0 problems`.
With `--json`: `site`, `pages`, `crossLinks`, `targets`, `live`, `problems[]`.

## Security notes

| Flag | Risk | Control |
|---|---|---|
| (default) | Reads built HTML, which may hold any text | Links are parsed, never run; values in messages are cut to 120 characters |
| `--live` | The only flag that uses the network | Requests go only to `https://` addresses whose host is one of the manifest's site hosts (a fixed allow-list in `ecosystem.mjs`), redirects are not followed, the body is not read, at most 400 addresses, 4 at a time, 10 seconds each (CWE-918, CWE-400). The client name sent is `site-link-check`; no account, token or personal detail is sent |
| `--json` | none | |

There is no flag that turns a rule off. `--live` needs outbound HTTPS, so it is not part of `check.mjs`, which
must work offline.

## Examples

```sh
# Basic: after a build, check this site against the manifest
node site/tools/check-ecosystem.mjs --site database

# Common: after a deployment, confirm the other sites really serve what this site links to
node site/tools/check-ecosystem.mjs --site database --live

# Advanced: machine-readable result, and proof that the shared files match the other repositories
node site/tools/check-ecosystem.mjs --site database --json > ecosystem-check.json
sha256sum site/tools/ecosystem.json site/tools/ecosystem.mjs site/tools/ecosystem.test.mjs site/tools/check-ecosystem.mjs

# Tests of the four rules and of the name rule (no network, writes only to a temporary folder)
node --test site/tools/ecosystem.test.mjs
```

## Troubleshooting

| Message | Fix |
|---|---|
| `this site promises "..." at ..., but that page does not exist` | The page was moved or not built. Rebuild, or change the manifest in all four repositories. |
| `links to a page the ... site does not promise in ecosystem.json` | Link to a promised page instead, or add the page to that site's `paths`. |
| `absolute link to this site itself (use a relative link)` | Use a relative link, so the page also works in a local preview. |
| `links to a repository that is not on the public list` | Remove the link. If the repository is public and should be linked, add it to `PUBLIC_REPOS` (see the manifest page). |
| `names a private repository: write this file through hidePrivate() in the builder` | A builder writes this file without the shared rule. Pass its text through `hidePrivate()` from `ecosystem.mjs`, or remove the name from a page written by hand. |
| `<address> answered 404` | The other site has not deployed that page yet, or its Vercel Root Directory is wrong. |
| `<address> answered unreachable` or `timeout` | No outbound HTTPS from this machine. Run it where the sites can be reached. |

