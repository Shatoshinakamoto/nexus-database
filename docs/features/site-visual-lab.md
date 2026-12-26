# Visual Lab: labs that run a model taken from the code

Feature page for the Visual Lab on the public site (`site/lab/`). It covers the lab format introduced on
2026-12-22: one small file per lab, called a spec, that holds the lab's words, its sliders and a model copied
from the real source code. Related pages: [the spec file format](../files/site-lab-specs.md) and
[the checker command](../commands/site-check-labs.md).

## 1. Overview

A lab is an interactive page that explains one part of the project. Until 2026-12-22 most labs on this site were
drawn by two generic engines (`_claude_studio.js` and `_gemini_studio.js`). Those engines animated the same
picture for every lab and filled the side panel with numbers that looked like measurements but came from no
measurement and no code. A reader could not tell a real result from decoration. Both engines were deleted on
2026-12-26, when the last lab had its spec.

The new format fixes that:

- every number a lab shows is worked out in the reader's browser by a short `model` function, and that function
  follows named functions and constants in this repository;
- every lab names the source files it follows, and the page links to them;
- every lab says plainly whether the feature is on by default, off by default, experimental or only planned;
- every lab carries the sentence "Numbers are worked out in your browser from the formula. They are not
  measurements.";
- a checker refuses a lab whose cited file or name does not exist, whose worked examples are wrong, or whose
  slider changes nothing.

Since 2026-12-26 every lab of this site has a spec, and `LAB_STRICT` in `site/tools/check.mjs` is on: a lab without a
spec fails the site check.

## 2. How it works

```mermaid
flowchart LR
  spec["specs/ID.js<br/>words, sliders, model, worked examples"]
  labs["site/tools/labs.mjs<br/>build-time support"]
  wrap["scenes/ID.js and scenes-gemini/ID.js<br/>generated, 3 lines of code each"]
  page["lab/ID.html<br/>title, summary, status, formula, source links"]
  check["check-labs.mjs and check.mjs<br/>fail the build on any problem"]
  boot["boot.js<br/>allow-list of lab ids"]
  model["studio-model.js<br/>clean input, run model, fail closed"]
  views["_structure_studio.js (steps)<br/>_chart_studio.js (chart)"]
  spec --> labs
  labs --> wrap
  labs --> page
  labs --> check
  page --> boot --> wrap --> views
  views --> model
  spec --> model
```

| Part | File | What it does |
|---|---|---|
| Spec | `site/assets/lab/specs/<id>.js` | One lab: title, summary, status, cited sources, formula, 1 to 3 sliders, 1 to 3 cases, the `model` function and at least 2 hand-worked examples. Format: [files/site-lab-specs.md](../files/site-lab-specs.md) |
| Shared rules | `site/assets/lab/studio-model.js` | Checks a spec's shape, cleans slider values, runs the model, limits its output and builds the side panel. Used by the browser and by the checker, so they cannot disagree |
| Steps view ("Claude view") | `site/assets/lab/scenes/_structure_studio.js` | Draws the lab's nodes and walks through the model's steps one at a time |
| Chart view ("Gemini view") | `site/assets/lab/scenes-gemini/_chart_studio.js` | Charts the lab's main number across the whole range of the first slider and marks the reader's setting |
| Build support | `site/tools/labs.mjs` | Loads the specs, writes the two generated scene files of each lab, gives the site builder the page text, and holds every check |
| Checker command | `site/tools/check-labs.mjs` | Runs the checks from the command line. `site/tools/check.mjs` runs the same checks on every site check |
| Tests | `site/tools/labs.test.mjs`, `site/tools/fixtures/example-lab.js` | 14 tests, including hostile and broken specs |

Data flow for one slider move: the reader moves a slider, the view passes the raw value to `runModel`,
`cleanParams` forces it into the slider's range and onto its step, the model gets a frozen copy, and its answer is
type checked and cut to fixed limits before a single character is drawn. Both views show the same side panel.

## 3. How it is secure

Threat model. The site is static and public. The assets are: the reader's browser, the strict
Content-Security-Policy of the site, and the reader's trust that a number on the page comes from the code. The
attacker inputs are slider values (and anything a reader can type into the page), and a careless or hostile change
to a spec file.

| Threat | Control | Where | Standard |
|---|---|---|---|
| A slider value that is not a number, is out of range, or is huge | Only a finite number or numeric string is accepted. It is clamped to the slider's range and snapped to its step. Anything else falls back to the default | `cleanParams` in `studio-model.js` | CWE-20, NIST SI-10, ASVS V5.1 |
| Text from a spec or a model ending up as markup | Every value is written with `textContent`. Page text from a spec is escaped by the builder. The site's policy allows scripts from the same origin only | `core.js`, `build.mjs`, `site/vercel.json` | CWE-79, ASVS V5.3 |
| A model that throws, loops into bad values or returns the wrong shape | One fixed "This lab could not run" result. No error text or stack trace is shown | `runModel` | CWE-754, CWE-209 |
| A model that returns very long text or thousands of rows | Fixed limits on steps, rows, text length and chart samples. The checker reports text that would be cut | `LIMITS`, `tooLong` | CWE-400 |
| A spec that cites a path outside the repository | Paths must be relative, without `..`, and must resolve inside the repository's real path before a byte is read. Files over 4 MiB are not read | `PATH_RE`, `checkSource` | CWE-22, CWE-400 |
| A page asked to load an arbitrary script as a "lab" | The lab id must match a fixed pattern and be on the allow-lists in `boot.js`. Scene files are generated and compared byte for byte | `boot.js`, `wrapperText` | CWE-829, SSDF PW.7 |
| A spec that reaches for the page, the network, the clock or random numbers | The checker refuses a spec that imports anything or names those APIs. This is a lint that keeps specs pure. It is not a sandbox: a spec is repository code and is reviewed like any other source file | `FORBIDDEN` in `labs.mjs` | CWE-94 and CWE-829 hygiene, SSDF PW.4 |
| A lab that claims more than the code does | Cited files and names must exist, hand-worked examples must match, every slider and case must change the result, and the status and the "not measurements" sentence are always shown | `checkSpec`, `HONESTY_NOTE` | SSDF PW.7, NIST SI-10 |
| A hostile value for the checker's `--only` flag | It must be a plain lab id (letters, digits, dashes), so it can never name a path | `check-labs.mjs` | CWE-20, CWE-22 |

Writing a lab to these rules does not make the feature it describes correct or safe. The lab is an explanation.
The tests of the feature itself are the evidence for the feature.

## 4. How to use it

Add a lab:

1. Read the source code of the feature. Note the functions and constants the lab will follow.
2. Write `site/assets/lab/specs/<id>.js` to the format in [files/site-lab-specs.md](../files/site-lab-specs.md).
   Work at least two examples by hand from the source and put them in `checks`.
3. Add its id to `CLAUDE_SCENES` and `GEMINI_SCENES` in `site/assets/lab/boot.js`, and a row with its id and its
   group to `site/tools/labs.json`. The order of that file is the order of the lab list. The build stops at a lab
   that has a spec and no row, or a row and no spec.
4. Check that one lab while you write it:

   ```bash
   node site/tools/check-labs.mjs --write --only <id>
   ```

5. Build and check the whole site, then run the tests:

   ```bash
   node site/tools/build.mjs
   node site/tools/check.mjs
   node --test site/tools/labs.test.mjs
   ```

6. Open `site/lab/<id>.html` through any static file server and try both views at a phone width and a desktop
   width.

Working example: `site/assets/lab/specs/nxdb-wear-budget.js` follows `crates/nxdb/src/wear.rs`.

Remove a lab: delete its spec, its two scene files, its id in both allow-lists in `boot.js` and its row in
`site/tools/labs.json`, then build and check. A lab whose feature has no code in this repository is removed, not
kept as a picture.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Node.js standard library | the Node.js that runs the site build | File access, the test runner | Not a package. No package was added or changed by this feature |
| three.js (already vendored in `site/assets/lab/core.js`) | unchanged by this feature | Drawing both views | Not touched by this change, so not re-checked here |

## 6. Limitations and known risks

- The numbers are worked examples from a formula. They are not measurements and not benchmarks. Every lab says
  so.
- A model is written by hand from the source code. If a constant changes in the source, the lab does not follow
  on its own. The checker catches a cited name that disappears, and a wrong worked example, but not a constant
  whose value changed. Mitigation: name the constant in `sources`, quote it in a comment in the spec, and review
  the lab when the cited file changes.
- A lab holds at most 3 sliders, 3 cases and 8 steps. A feature that needs more is split into two labs.
- The lint that keeps specs pure is not a sandbox.

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `cites X, which is not in this repository` | The path is wrong or the file moved | Correct the path in `sources` |
| `cites the name N in X, but that file does not contain it` | The function or constant was renamed or removed | Re-read the source and update the model and the name |
| `the slider "L" never changes the result` | The model ignores the slider, or its effect never reaches the main number, a step state or a meter | Use the slider in the model or remove it |
| `the cases "a" and "b" always show the same thing` | Two cases run the same code | Make them differ or drop one |
| `the main number never changes with the first slider` | The chart would be flat | Put the slider that changes the main number first |
| `check N: expected E but the model gives G` | The hand-worked example and the model disagree | Work the example again from the source. Fix whichever is wrong |
| `the claude scene file is missing or out of date` | The generated file was edited or not written | Run `node site/tools/check-labs.mjs --write` or the site build |
| `is not on the allow-lists in assets/lab/boot.js` | A new lab id was not added | Add it to both sets in `boot.js` |
| The lab shows "This lab could not run" | The model threw or returned a wrong shape for that setting | Run the checker. It names the setting that fails |
