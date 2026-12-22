# `.github/workflows/site-live.yml`: publish the site only when it changed

*Added 2026-12-22. The file has a comment on every setting; this page is the reference.*

## Overview

Vercel serves this repository's public site (project `nexus-database-docs`) and makes one deployment for every push to
a branch it watches. The Hobby plan allows 100 deployments a day for the whole account, and a deployment that a
build rule skips still counts. Most pushes to `main` do not touch `site/`. So Vercel watches the branch `site-live`
instead of `main`, and this workflow moves `site-live` to a commit of `main` only when that push changed something
under `site/`. The reasons and the numbers are in [site-vercel.md](site-vercel.md).

## How it works

```mermaid
flowchart LR
  A[push to main] --> B{changed site/ ?}
  B -- no --> C[nothing runs, no deployment]
  B -- yes --> D[site-live workflow]
  D --> E{site-live compared with the commit}
  E -- missing --> F[create site-live at the commit]
  E -- behind the commit --> G[fast-forward site-live]
  E -- same or newer --> H[nothing to do]
  E -- diverged --> I[stop with an error]
  F --> J[Vercel deploys site-live]
  G --> J
```

The job has one step, a shell script that talks to the GitHub REST API with the `gh` command that is installed on
GitHub's runners. It does not check out the repository.

## Location, format and reload

| Question | Answer |
|---|---|
| Where | `.github/workflows/site-live.yml` |
| Format | YAML (GitHub Actions workflow), with comments |
| Precedence | GitHub reads the file from the commit that was pushed to `main`. No other file overrides it. |
| Reload | Merge a change to `main`. It applies from the next run. |
| Secrets | None. The job uses the short-lived token GitHub creates for each run. |
| Privileges | The job runs on a GitHub-hosted runner as the runner's normal user. Its token may write repository contents and nothing else. |

## Keys

| Key | Type | Default (GitHub) | Value here | Required | What it does | Security impact |
|---|---|---|---|---|---|---|
| `name` | string | file name | `site-live` | no | Name shown in the Actions tab. | None. |
| `on.push.branches` | list | all branches | `[main]` | yes | Only pushes to `main` start the workflow. | Work branches cannot publish. |
| `on.push.paths` | list | all paths | `["site/**"]` | yes | Only pushes that changed a file under `site/` start it. | This is what keeps the number of deployments low (CWE-400, NIST SC-5). Do not widen it. |
| `on.workflow_dispatch` | object | not set | `{}` | no | Lets a maintainer start a run by hand from the Actions tab. | Only people with write access can do that. The job still refuses any branch but `main`. |
| `permissions` (top level) | object | repository default | `{}` | yes | Grants nothing to the workflow as a whole. | Least privilege (NIST AC-6). Keep it empty. |
| `concurrency.group` | string | none | `site-live` | no | One run at a time. | Two runs cannot move the branch at once. |
| `concurrency.cancel-in-progress` | boolean | `false` | `false` | no | A newer run waits instead of cancelling the current one. | A branch update is never cut off half way. |
| `jobs.move.if` | expression | none | `github.ref == 'refs/heads/main'` | yes | The job runs only for `main`, also when started by hand. | A run started by hand on another branch does nothing. |
| `jobs.move.runs-on` | string | none | `ubuntu-24.04` | yes | GitHub-hosted runner image. | A fixed image version instead of `latest`. |
| `jobs.move.timeout-minutes` | number | 360 | `5` | no | Stops a stuck run. | Bounded use of runner time (CWE-400). |
| `jobs.move.permissions.contents` | string | repository default | `write` | yes | Lets the job move a branch. | The only permission granted. Do not add others. |
| `steps[0].env.GH_TOKEN` | string | none | the run's own token | yes | Lets `gh` call the API. | Never printed. It expires when the run ends. |
| `steps[0].env.REPO`, `SHA` | string | none | repository name and pushed commit id, from GitHub | yes | The two inputs of the script. | Passed through `env`, not pasted into the script (CWE-78), and checked against a fixed pattern (CWE-20, CWE-22). |
| `steps[0].run` | string | none | the script | yes | Creates `site-live`, moves it forward, or stops. | Refuses anything that is not a fast-forward (`force=false`), so the branch history is never rewritten (CWE-345). |

## How it is secure

Threat model: the workflow holds a token that can write to the repository, so the questions are what can run with
that token and what that token is used for.

- **No code from the repository or from a third party runs.** There is no checkout and no `uses:` step
  (CWE-829, SLSA, NIST SP 800-161). The script is in the workflow file itself, which only people with write access
  to `main` can change.
- **Least privilege.** `permissions: {}` at the top, `contents: write` on the one job (NIST AC-6).
- **Inputs are fixed-shape values from GitHub.** The commit id must be 40 lower-case hex digits and the repository
  name an owner/name pair without `..`. Nothing from a commit message, branch name or file is read
  (CWE-20, CWE-22, CWE-78).
- **Forward only.** The branch is created or fast-forwarded. A diverged branch stops the run with an error
  (CWE-345, NIST CM-3).
- **Fails closed.** If the state of `site-live` cannot be read for any reason other than "not found", nothing is
  written.
- **No secrets, nothing logged but commit ids.**

What it does not protect against: someone with write access to `main` can change the site, as before. Writing these
rules does not make the project compliant with a standard; that needs an assessment.

## How to use it

Nothing to do in normal work: merge a site change to `main` and the site is published.

To publish by hand: repository, Actions, `site-live`, Run workflow, branch `main`.

The Vercel project must use `site-live` as its Production Branch (project Settings, Environments, Production,
Branch Tracking). This is a dashboard setting and is not in the repository.

Test the script without the network:

```sh
node --test site/tools/site-live.test.mjs
```

The test runs the script from the workflow file against a stand-in for `gh` and covers: branch missing, branch
behind, same commit, branch ahead, diverged, a read failure, a malformed answer and malformed inputs.

## Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `gh` (GitHub CLI) | the version preinstalled on the `ubuntu-24.04` runner image | Calls the REST API | Maintained by GitHub with the runner image; not pinned by this repository. No advisory lookup was done for it on 2026-12-22. |
| `bash` | the runner image's | Runs the script | Same as above. |

No package is installed and no action is used.

## Limitations and known risks

- A push made by a workflow token does not start other workflows, so CI does not run on `site-live`. That is
  intended: the same commit was already checked on `main`.
- If `main` is ever rewritten (force-pushed), `site-live` diverges and the workflow stops. Fix: a maintainer moves
  `site-live` by hand after checking the new history.
- The workflow relies on Vercel reacting to the branch update. If Vercel's GitHub app is removed from the
  repository, the branch moves and nothing is deployed.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| The run fails with "site-live is not an ancestor of this commit" | `site-live` holds a commit that is not in `main`. Compare the two branches; if `main` is right, a maintainer resets `site-live` to `main`. |
| The run fails with "could not read site-live" | GitHub's API did not answer. Start the run again. |
| The run fails with "Resource not accessible by integration" | The repository or organisation forbids write tokens for workflows. Allow "Read and write permissions" for this workflow under Settings, Actions, General. |
| The run is green and the site did not change | Check the Vercel project's Production Branch, then the deployment list. See [site-vercel.md](site-vercel.md). |
| No run started after a merge | The push changed nothing under `site/`. Rebuild the site (`node site/tools/build.mjs`) and commit the result. |
