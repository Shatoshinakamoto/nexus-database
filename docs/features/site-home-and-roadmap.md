# Home and roadmap pages of the documentation site

## 1. Overview

`site/index.html` and `site/roadmap/index.html` tell a visitor what NEXUS Database does, what was measured, and what is
built, missed or still open.

Before 2026-12-22 both pages were partly typed by hand. They showed totals of the generated idea lists ("1,652,200
goals", "Verified"), a test count from an old run, two timings without a source, a web route that does not exist
(`POST /v1/nexus/nxdb/guards`), and commands that the program does not accept. The status column of the roadmap table
was read from a fixed position, so for several tables it showed another column. Both pages now come from sources that
the build checks.

## 2. How it works

```mermaid
flowchart LR
  P["docs/roadmap/NXDB-ARCHITECTURE-PLAN.md"] --> R["site/tools/roadmap.mjs"]
  C["crates/**/*.rs"] --> R
  D["docs/research/*.md"] --> H["site/tools/home.mjs"]
  C --> H
  R --> B["site/tools/build.mjs"]
  H --> B
  B --> O["index.html and roadmap/index.html"]
```

**Roadmap (`roadmap.mjs`).** `parsePlan` finds every table of the plan whose first column is `Id` and reads the status
from the column with that name. In the Windows list, which has no such column, it looks for the outcome in capitals
(`PASSED`, `PARTIAL`, `BUILT`, `DONE`). `statusOf` looks at the first words only:

| Shown | When |
|---|---|
| Built | the status starts with done, built, passed or study done |
| Built, not used yet | the status starts with "library, nothing calls it yet", or with "done" and a date and then says so in its next sentence (NXDB-78) |
| Built, goal missed | the status starts as for Built, but the cell says that a target was not met or that the result was negative |
| Partly | the status starts with partly or partial, or some parts are named as missing |
| Open | everything else |
| Not planned | not planned, not needed, closed, or "RETESTED <date>, not built" |

Three lists in the file check the plan against the code or add a remark:

- `LIBRARY_ONLY`: the names behind each row marked "library, nothing calls it yet". The build stops when the plan and this list
  name different rows. `checkLibraryOnly` looks each name up in the Rust sources. A unit test that uses the part is not a
  caller, so `withoutTests` takes the `#[cfg(test)] mod … { … }` blocks out first.
- `SMALL_EVIDENCE`: rows whose evidence is a small unit test and not a measurement.
- `CORRECTIONS`: rows where the plan is wrong. It is empty since the plan was corrected on 2026-12-26.

**Home page (`home.mjs`).** Every measured figure stands in `MEASURED` with its document and the exact text that must
be found there. `countRustTests` counts `#[test]` functions; the page says "tests in the source", not "passed".

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Markup in the plan reaches the page | Every value goes through `esc` or `escAttr`; the site allows no inline script | CWE-79, OWASP ASVS V5.3 |
| A page keeps a figure after its source was corrected | A missing text in `MEASURED`, `SMALL_EVIDENCE` or `CORRECTIONS`, or a new caller of a part in `LIBRARY_ONLY`, stops the build | CWE-754 (fail closed), NIST SP 800-53 SI-7 |
| The page claims that nothing is open because the plan changed its form | Fewer than 50 rows stop the build | CWE-754 |
| A very long or hostile line | Fixed text length, patterns without nested repeats | CWE-400, CWE-1333 |
| A real access token in an example | The example uses the words `PUT-A-LONG-RANDOM-TOKEN-HERE`; a test checks it | CWE-798 |
| Internal names reach the page | `hidePrivate` in `ecosystem.mjs` runs over every page and the search index | CWE-200, NIST SP 800-53 AC-22 |

## 4. How to use it

Change the plan or the study, then build and check:

```sh
node site/tools/build.mjs
node site/tools/check.mjs
node --test site/tools/roadmap.test.mjs
```

- To change a figure on the home page, change the text in `home.mjs` and the matching entry in `MEASURED`.
- When a library-only part gets its first command, the build stops and names it. Remove its entry from `LIBRARY_ONLY` and
  change the row of the plan.
- Do not edit the two `index.html` files: the next build replaces them.

## 5. Dependencies

`roadmap.mjs` and `home.mjs` use only the Node.js standard library. The builder that calls them needs the packages in
[configuration/site-tools-package.md](../configuration/site-tools-package.md).

## 6. Limitations and known risks

- The roadmap page is only as true as the plan. Apart from the three lists, a row that is marked done too early shows
  as built.
- The caller check compares names, not calls. A name in a comment of another file counts as a use and stops the build.
- `MEASURED` proves that a figure is still in its document, not that the measurement was right.
- The example commands on the home page were run by hand on 2026-12-22 with a release build in a Linux container. The
  build does not run them.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `home page: "..." is no longer in ...` | The study changed. Correct the sentence on the page and the entry in `MEASURED`. |
| `... is now used in ...; take it out of LIBRARY_ONLY` | Good news: the part has a caller. Remove the name and correct the row of the plan. |
| `the plan no longer marks ... as a library`, `the plan marks ... as a library` | The plan and `LIBRARY_ONLY` differ. Look for a caller in the sources, then change the one that is wrong. |
| `the plan row ... changed` | Read the row again and update or remove its entry in `CORRECTIONS` or `SMALL_EVIDENCE`. |
| `the plan has too few rows or changed its form` | The tables lost their `Id` column, or the file moved. |
