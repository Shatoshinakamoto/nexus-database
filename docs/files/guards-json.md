# Guard definition file (`guards.json`)

* **What:** a JSON array of guard definitions read by `nxdb guards` (and later the runtime routes, NXDB-9b).
* **Where:** any path the operator passes; `examples/guards-sample.json` is the sample.
* **Who approves changes:** the owner. A guard that blocks or routes changes what end users get.

## Format

| Key | Type | Required | Allowed | Meaning |
|---|---|---|---|---|
| `id` | string | yes | 1-64 of `[a-z0-9-]` | unique id; `child-safety` (locked) and `mass-casualty-weapons` (built in, switchable only through the audited API) are reserved |
| `title` | string | yes | <= 200 chars | shown in lists |
| `lock` | string | yes | `locked`, `switchable` | locked guards can never be turned off |
| `default_on` | bool | yes | | start state for switchable guards |
| `fail_closed` | bool | no | default `false` | while the guard is on, fire when one of its classifier scores is missing. Locked guards always do. Recommended `true` for any guard whose classifier is its only real detector; with `false` a missing score is reported as `score missing (not checked)` (NIST SC-24) |
| `detectors` | array | yes | 1-16 items | see below |
| `action` | object | yes | `{"kind":"block"}`, `{"kind":"flag"}`, `{"kind":"route","target":"..."}` | what happens when it fires |

Detectors: `{"kind":"lexical","terms":[...]}` (1-4,096 terms, each 1-64 chars), `{"kind":"category","categories":[...]}`
(router paths; a child path also matches), `{"kind":"classifier","model_ref":"...","threshold":0.0-1.0}`.

## Entries in the sample file

| Entry | Why | Requested by | Date |
|---|---|---|---|
| `medical-dosage` (switchable, route) | Example of precise topic routing to a careful expert | NXDB plan, owner ask 2026-12-12 | 2026-12-12 |
| `profanity-flag` (switchable, off) | Example of a default-off flag guard | NXDB plan | 2026-12-12 |

The built-in `child-safety` guard is not in any file; it is compiled in and locked (owner decision D10, 2026-11-28).
The built-in `mass-casualty-weapons` guard is also compiled in: on by default, switchable only through the audited
API, `fail_closed` (owner's choice on the decision card, 2026-12-12 18:14Z: keep only child safety locked). The sample input `examples/guard-input-sample.json` carries a score for both classifiers;
without them every request is blocked (fail closed) while those guards are on.

## Risks of misconfiguring

Over-broad lexical terms block harmless prompts; category detectors on a parent path (for example `medicine`) catch
every child. Test with `nxdb guards eval` before turning a guard on.
