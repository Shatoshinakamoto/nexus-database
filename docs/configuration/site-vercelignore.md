# `site/.vercelignore`: what is not published

*Added 2026-12-22.*

Vercel publishes every file in `site/` unless this file names it. Before it existed, the builder's scripts could be
read at `https://nexus-database-docs.vercel.app/tools/build.mjs`. They hold no secret and are public in the repository,
but a site should publish only what a reader needs (CWE-538, NIST SP 800-53 AC-22).

Location: `site/.vercelignore`, next to `vercel.json`. Format: one pattern per line, like `.gitignore`; `#` starts a
comment. Vercel reads it for each deployment, so a change takes effect with the next one.

| Entry | Why | Added |
|---|---|---|
| `tools` | The builder, its checks, their tests and the installed packages | 2026-12-22, site review |
| `content` | Page sources; the HTML made from them is published | 2026-12-22, site review |
| `diagrams/*.failed` | Marks for diagrams that could not be drawn; they hold error text | 2026-12-22, site review |
| `diagrams/.style-version` | A build aid | 2026-12-22, site review |

**Changing it:** add a line for anything new in `site/` that a reader does not need, and check after publishing that
the address answers "not found". Removing a line publishes the files again, so it needs the owner's approval.

**Risk:** a pattern that is too wide hides a page. `node site/tools/check.mjs` does not read this file, so open the site
after a change. Secrets must never be in `site/` in the first place; this file is not a safe place to rely on.
