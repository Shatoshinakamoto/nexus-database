# `site/tools/check-labs.mjs`: check the Visual Lab specs

Command page. Feature: [features/site-visual-lab.md](../features/site-visual-lab.md). File format:
[files/site-lab-specs.md](../files/site-lab-specs.md).

## Purpose

Checks every Visual Lab spec of this site: its shape, its hand-worked examples, that each slider and each case
really changes the result, that the generated scene files are current, and that every cited source file and name
exists in this repository. With `--write` it first rewrites the generated scene files.

`node site/tools/check.mjs` runs the same checks as part of the normal site check, so a broken lab fails the
site check too. This command is for working on labs.

Required privileges: none. Run it as a normal user. It reads the repository. With `--write` it writes only the
generated files `site/assets/lab/scenes/<id>.js` and `site/assets/lab/scenes-gemini/<id>.js`.

## Synopsis

```text
node site/tools/check-labs.mjs [--strict] [--write] [--json] [--only <lab id>]
```

| Flag | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `--strict` | none | off | Also reports every lab that still uses one of the two old generic engines. Use it once a site is fully converted. Cannot be combined with `--only` | None |
| `--write` | none | off | Rewrites the two generated scene files of each spec before checking | Writes only two fixed file names per spec, under `site/assets/lab/`. An old hand-made scene file with the same id is replaced |
| `--json` | none | off | Prints the result as JSON: `problems`, `converted`, `legacy`, `written` | The output holds lab ids and fixed messages, never file contents (CWE-209) |
| `--only` | one lab id: lower-case letters, digits and dashes, 3 to 64 characters | all labs | Checks (and with `--write`, writes) that one lab. A lab id with no spec file is a problem | The value must match the lab id pattern, so it can never be a path (CWE-20, CWE-22) |

There are no short forms. Any other flag, a missing or repeated `--only` value, or `--only` together with
`--strict` prints the usage line and exits with code 2. No flag is dangerous: the command has no network access
and runs no shell command.

Environment variables read: none.

| Exit code | Meaning |
|---|---|
| 0 | No problems |
| 1 | At least one problem was found |
| 2 | Wrong usage |

Output: one line per problem (`lab <id>: <message>`), then one summary line, for example
`check-labs: 1 lab(s) with a spec, 55 still on an old engine, 0 problem(s)`.

## Security notes

- A spec file is repository code. The checker imports and runs it, with the same trust as the site build. Do not
  point this command at a checkout you do not trust.
- Paths cited inside a spec are treated as untrusted text. They must be relative, without `..`, and resolve
  inside the repository before anything is read (CWE-22). Files over 4 MiB are not read (CWE-400).
- Problem messages never repeat file contents or load errors (CWE-209).

## Examples

```bash
# Basic: check every lab of this site
node site/tools/check-labs.mjs

# Common: while writing one lab, write its generated files and check only that lab
node site/tools/check-labs.mjs --write --only nxdb-wear-budget

# Advanced: a fully converted site, machine-readable, old engines refused
node site/tools/check-labs.mjs --strict --json

# The tests of the rules and of this command
node --test site/tools/labs.test.mjs
```

## Troubleshooting

The messages and their fixes are listed in
[features/site-visual-lab.md](../features/site-visual-lab.md#7-troubleshooting).
