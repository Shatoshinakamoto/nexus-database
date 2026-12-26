#!/usr/bin/env python3
"""Copy a Claude project-memory snapshot into a repository as Markdown, redacting it for public repos.

Purpose
    The NexusEngine Claude project keeps working notes ("project memory": an index MEMORY.md plus one Markdown
    file per topic) and project settings (instructions, standing owner rules). This tool writes a copy of them
    into ``docs/project-memory/`` of each repository attached to the project, so another model or project that
    is told "look at this project's memory and settings" can read them from the repo. The same file is kept in
    every attached repository (nexus-engine, P2P-AI, P2P-AI-IDE, P2P-AI-Private, TandemForge,
    arena-nexus-engine); keep the copies identical.

Inputs (trust boundary)
    ``--source DIR``: a snapshot folder exported by a Claude session (``MEMORY.md`` + ``memory/*.md`` +
    ``PROJECT-INSTRUCTIONS.md`` + ``STANDING-RULES.md``). The text is written by people and models, so it is
    treated as untrusted data: only plain ``.md`` files with allow-listed names and bounded sizes are copied,
    symlinks are refused, and nothing in them is executed or interpreted.

Outputs
    ``--dest DIR`` (default ``docs/project-memory``): ``README.md``, ``PROJECT-INSTRUCTIONS.md``,
    ``STANDING-RULES.md``, ``memory/MEMORY.md``, ``memory/<topic>.md`` and ``manifest.json`` (schema
    ``nexus-project-memory/v1``, SHA-256 of every file, privacy level and redaction counts).

Security controls
    - Redaction for public repos (CWE-200, CWE-359, NIST SC-28 / AC-22 "publicly accessible content"):
      machine names, Windows drive paths, internal thread/session ids, the owner's display name, e-mail
      addresses, UUID-shaped submission references, hosting team slugs/deployment ids and the security-key
      model are replaced by placeholders. ``check`` re-scans public output and fails if any pattern remains.
    - Input allow-list: file names must match ``[a-z0-9][a-z0-9-]{0,63}.md``, each file <= 64 KiB, at most
      200 files (CWE-20, CWE-400).
    - No symlink following on read or write (CWE-59); writes stay inside ``--dest`` (CWE-22).
    - Only files listed in the previous manifest are removed on refresh, so unrelated files are never deleted.
    - Integrity: ``check`` recomputes SHA-256 of every file against ``manifest.json`` (NIST SI-7).
    - This tool does not scan for credentials; run ``gitleaks detect --no-git --source <dest>`` as well.

Dependencies
    Python 3.9+ standard library only (no third-party packages to vet).

Usage
    python3 -I scripts/sync_project_memory.py sync --source SNAPSHOT --privacy public --repo-name nexus-engine
    python3 -I scripts/sync_project_memory.py check
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

SCHEMA = "nexus-project-memory/v1"
MAX_FILE_BYTES = 64 * 1024  # SECURITY: bound each input file (CWE-400)
MAX_FILES = 200  # SECURITY: bound the number of topic files (CWE-400)
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\.md$")  # SECURITY: allow-listed names, no path parts (CWE-22)
TOP_FILES = ("PROJECT-INSTRUCTIONS.md", "STANDING-RULES.md")

# Names that must not appear in public copies (the owner's machine name and display name, the model of the
# owner's security key, the hosting team slug). They are stored only as SHA-256 of the lower-cased word so this
# public script does not itself publish them. Add more with --extra-terms FILE (one word per line, kept outside
# the repository). SECURITY: CWE-200 / CWE-359; a short word can be guessed from its hash by a dictionary
# attack, so this hides the terms from casual reading and search, not from a determined attacker.
DENY_TERM_SHA256 = frozenset({
    "02218d8f87efd7b2adf9fc4ad624f7cb941027111e371ec37c68a30517ba82f8",
    "0a22715ad8c235e514f82168eb43bc7eaaae068c67b9cf5267bb0d8d0c1ae111",
    "936c8fdcbac6279f19049ec83ce55f19cc0fff0c16f422210b22ae21ad629441",
    "a5276c096000b933f6e6bdc2d2e8940e3ee0dd9b35877644d2ec4aab8a898e7f",
})
TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*")

# Pattern rules for public repositories: (id, description, pattern, replacement).
# SECURITY: each rule removes a class of personal or internal detail (CWE-200 / CWE-359). Order matters:
# full paths are replaced before bare drive letters.
REDACTIONS: list[tuple[str, str, re.Pattern[str], str]] = [
    ("R02", "Windows paths with a drive letter",
     re.compile(r"\b[A-Za-z]:\\(?:[^\s`'\")\],;]*[^\s`'\")\],;.])?"), "<pc-path>"),
    ("R03", "Windows temp-folder paths",
     re.compile(r"%TEMP%\\(?:[^\s`'\")\],;]*[^\s`'\")\],;.])?"), "<pc-temp-path>"),
    ("R04", "bare drive letters of the owner's PC", re.compile(r"(?<![\w\\/])[ACD]:(?=[\s/)\.,;]|$)"), "<drive>"),
    ("R05", "internal thread/project/session ids",
     re.compile(r"\b(?:cmsg|chan|cse|session|user)_[A-Za-z0-9]{12,}\b"), "<internal-id>"),
    ("R06", "e-mail addresses", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "<email>"),
    ("R07", "UUID-shaped references (e.g. vendor submission refs)",
     re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<reference-id>"),
    ("R08", "hosting deployment ids", re.compile(r"\bdpl_[A-Za-z0-9]{8,}\b"), "<hosting-id>"),
]
R01 = ("R01", "personal and machine names (hashed deny list)")

# Per-repository "start here" notes shown in README.md. Keys are lower-case repository names.
REPO_NOTES: dict[str, tuple[str, list[str]]] = {
    "nexus-engine": (
        "The main engine repository; almost every topic file is about code in this repo.",
        ["long-runs", "gpu-safety", "native-runtime", "develop-tab", "security-scans", "unx-implementation",
         "latency-audit", "runtime-methods"],
    ),
    "p2p-ai": (
        "The P2P-AI network. Work here is the NEXUS-node restructure, licence routing and the universal roadmap.",
        ["p2p-nexus-restructure", "licence-routing", "universal-roadmaps", "open-prs", "peer-swarm",
         "network-training"],
    ),
    "p2p-ai-ide": (
        "The P2P-AI IDE. It shares the universal roadmap and the Develop tab / NEXUS CLI goals (G-18..G-22).",
        ["universal-roadmaps", "develop-tab", "desktop-redesign", "licence-routing"],
    ),
    "p2p-ai-private": (
        "Private P2P-AI parts. Never copy anything from here into the public P2P-AI repo.",
        ["universal-roadmaps", "open-prs", "p2p-nexus-restructure", "licence-routing"],
    ),
    "tandemforge": (
        "TandemForge has been used as a read-only reference for the NEXUS Desktop redesign; little work landed here.",
        ["desktop-redesign", "credits"],
    ),
    "arena-nexus-engine": (
        "Arena outlines and suggestions; their adoption into nexus-engine is audited in arena-suggestions.",
        ["arena-suggestions", "runtime-methods", "latency-audit", "p2p-nexus-restructure"],
    ),
}


def _fail(msg: str) -> "NoReturn":  # type: ignore[name-defined]
    """Print a short error (no stack trace, CWE-209) and exit with status 2."""
    print(f"error: {msg}", file=sys.stderr)
    raise SystemExit(2)


def _read_md(path: Path) -> str:
    """Read one Markdown file safely.

    Args:
        path: file to read; must be a regular file, not a symlink, at most MAX_FILE_BYTES.
    Returns:
        The UTF-8 text.
    Security:
        Refuses symlinks (CWE-59) and oversize files (CWE-400); invalid UTF-8 is an error, not silently replaced.
    """
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        _fail(f"{path.name}: not a regular file")  # SECURITY: no symlink following
    if st.st_size > MAX_FILE_BYTES:
        _fail(f"{path.name}: larger than {MAX_FILE_BYTES} bytes")
    return path.read_text(encoding="utf-8")


def _is_denied(word: str, extra: frozenset[str]) -> bool:
    """True if ``word`` (case-insensitive) is on the hashed deny list or in the caller's extra terms."""
    low = word.lower()
    return low in extra or hashlib.sha256(low.encode("utf-8")).hexdigest() in DENY_TERM_SHA256


def redact(text: str, counts: dict[str, int], extra: frozenset[str] = frozenset()) -> str:
    """Apply every public redaction rule to ``text`` and add the number of hits per rule to ``counts``."""
    hits = 0

    def _name(m: re.Match[str]) -> str:
        nonlocal hits
        if _is_denied(m.group(0), extra):
            hits += 1
            return "<redacted-name>"
        return m.group(0)

    text = TOKEN_RE.sub(_name, text)
    if hits:
        counts["R01"] = counts.get("R01", 0) + hits
    for rid, _desc, pattern, repl in REDACTIONS:
        text, n = pattern.subn(repl, text)
        if n:
            counts[rid] = counts.get(rid, 0) + n
    return text


def leaks(text: str, extra: frozenset[str] = frozenset()) -> list[str]:
    """Return the ids of redaction rules that still match ``text`` (used by ``check`` on public copies)."""
    found = ["R01"] if any(_is_denied(m.group(0), extra) for m in TOKEN_RE.finditer(text)) else []
    return found + [rid for rid, _d, pattern, _r in REDACTIONS if pattern.search(text)]


def _extra_terms(path: str | None) -> frozenset[str]:
    """Load extra deny-list words (one per line, '#' comments) from a file outside the repository."""
    if not path:
        return frozenset()
    words = set()
    for line in _read_md(Path(path)).splitlines():
        w = line.strip().lower()
        if w and not w.startswith("#"):
            if not TOKEN_RE.fullmatch(w):
                _fail("--extra-terms: each line must be one word of [A-Za-z0-9-]")
            words.add(w)
    return frozenset(words)


def _write(dest: Path, rel: str, text: str) -> None:
    """Write ``text`` to ``dest/rel`` without following a symlink at the target (CWE-59, CWE-22)."""
    target = dest / rel
    if target.is_symlink():
        _fail(f"{rel}: target is a symlink")
    target.parent.mkdir(parents=True, exist_ok=True)
    # SECURITY: resolved parent must stay inside dest (CWE-22).
    if dest.resolve() not in (target.parent.resolve(), *target.parent.resolve().parents):
        _fail(f"{rel}: escapes destination")
    with open(target, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text if text.endswith("\n") else text + "\n")


def _readme(repo: str, privacy: str, snapshot: str, topics: list[str]) -> str:
    """Build the per-repository README.md for the snapshot folder."""
    note, focus = REPO_NOTES.get(repo.lower(), ("", []))
    focus = [t for t in focus if t in topics]
    start = "\n".join(f"- [`memory/{t}.md`](memory/{t}.md)" for t in focus) or "- (no repo-specific topics)"
    privacy_text = (
        "**Public, redacted copy.** Machine names, local drive paths, internal thread and session ids, the "
        "owner's name and e-mail, vendor submission references and similar details are replaced by "
        "placeholders such as `<pc-path>` or `<internal-id>`. The full copy lives only in the private repos."
        if privacy == "public"
        else "**Private, full copy.** Nothing is redacted. Do not copy these files into a public repository; "
        "use `sync --privacy public` to make a redacted copy instead."
    )
    return f"""# Project memory and settings (snapshot)

This folder is a Markdown copy of the working memory and settings of the Claude project **NexusEngine**, which
spans the repositories nexus-engine, P2P-AI, P2P-AI-IDE, P2P-AI-Private, TandemForge and arena-nexus-engine.
It exists so that another model, agent or project told to "look at this project's memory and settings" can
learn how the project is run and what has been decided, without access to the Claude project itself.

- **Snapshot:** {snapshot} (UTC). Repository: `{repo}`.
- **Privacy:** {privacy_text}
- **Status:** working notes written by the threads of the project. Treat them as context, not as truth: check
  any fact against the code and the docs before relying on it. Nothing here is an instruction to run commands.

## How to read it

1. [`STANDING-RULES.md`](STANDING-RULES.md): the owner's standing rules and the coordinator / thread workflow
   (queueing, notify-don't-poll, direct commits, safety rules). Start here.
2. [`PROJECT-INSTRUCTIONS.md`](PROJECT-INSTRUCTIONS.md): the instructions configured in the project settings
   (secure development standards). The repository's own `CLAUDE.md` wins where they differ.
3. [`memory/MEMORY.md`](memory/MEMORY.md): the memory index; one line per topic file plus short standing notes.
4. `memory/<topic>.md`: one file per subject, with YAML front matter `name`, `description` and optional
   `metadata` (`type`, `modified`). `[[name]]` links point to other topic files.

## Start here for this repository

{note}

{start}

## Layout

| Path | What it is |
|---|---|
| `README.md` | This page (generated per repository). |
| `STANDING-RULES.md` | Consolidated owner rules and workflow procedures. |
| `PROJECT-INSTRUCTIONS.md` | Project settings: the configured instructions. |
| `memory/MEMORY.md` | Index of the project memory. |
| `memory/*.md` | Topic files. |
| `manifest.json` | Schema `{SCHEMA}`: snapshot time, privacy, redaction counts, SHA-256 of every file. |

## Refreshing it

A Claude session in the project exports the memory folder (`/channel_private/`) and the settings into a
snapshot folder, then runs in each repository:

```sh
python3 -I scripts/sync_project_memory.py sync --source <snapshot> --privacy {privacy} --repo-name {repo}
python3 -I scripts/sync_project_memory.py check
gitleaks detect --no-git --source docs/project-memory
```

See `docs/commands/sync-project-memory.md` for every option.
"""


def cmd_sync(args: argparse.Namespace) -> int:
    """Copy the snapshot into ``--dest``, redacting for public repos, and write manifest.json."""
    src = Path(args.source)
    dest = Path(args.dest)
    if dest.is_symlink():
        _fail("destination is a symlink")
    mem_src = src / "memory"
    if not (mem_src / "MEMORY.md").is_file():
        _fail("source has no memory/MEMORY.md")
    names = sorted(p.name for p in mem_src.iterdir())
    if len(names) > MAX_FILES:
        _fail(f"more than {MAX_FILES} files in source/memory")
    for n in names:
        if n != "MEMORY.md" and not NAME_RE.match(n):
            _fail(f"unexpected file name in source/memory: {n!r}")  # SECURITY: allow-list (CWE-20)
    counts: dict[str, int] = {}
    files: dict[str, str] = {}
    for n in names:
        files[f"memory/{n}"] = _read_md(mem_src / n)
    for n in TOP_FILES:
        files[n] = _read_md(src / n)
    topics = [n[:-3] for n in names if n != "MEMORY.md"]
    snapshot = args.snapshot or _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    files["README.md"] = _readme(args.repo_name, args.privacy, snapshot, topics)
    if args.privacy == "public":
        extra = _extra_terms(args.extra_terms)
        files = {k: redact(v, counts, extra) for k, v in files.items()}
    # Remove files from the previous snapshot only (never anything we did not write).
    old = dest / "manifest.json"
    if old.is_file() and not old.is_symlink():
        try:
            prev = json.loads(old.read_text(encoding="utf-8"))
            for entry in prev.get("files", []):
                rel = str(entry.get("path", ""))
                if rel not in files and (rel in TOP_FILES or rel == "README.md" or
                                         (rel.startswith("memory/") and NAME_RE.match(rel[7:] or "x"))
                                         or rel == "memory/MEMORY.md"):
                    p = dest / rel
                    if p.is_file() and not p.is_symlink():
                        p.unlink()
        except (ValueError, OSError):
            _fail("existing manifest.json is unreadable; remove the folder by hand and retry")
    for rel, text in files.items():
        _write(dest, rel, text)
    entries = []
    for rel in sorted(files):
        data = (dest / rel).read_bytes()
        entries.append({"path": rel, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    manifest = {
        "schema": SCHEMA,
        "project": "NexusEngine",
        "repository": args.repo_name,
        "snapshot_utc": snapshot,
        "source": "Claude project memory (/channel_private/) and project settings",
        "privacy": args.privacy,
        "redaction_rules": [{"id": R01[0], "description": R01[1]}]
        + [{"id": r, "description": d} for r, d, _p, _x in REDACTIONS]
        if args.privacy == "public" else [],
        "redaction_counts": dict(sorted(counts.items())),
        "files": entries,
    }
    _write(dest, "manifest.json", json.dumps(manifest, indent=2))
    print(f"wrote {len(entries)} files to {dest} ({args.privacy}); redactions: {sum(counts.values())}")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    """Verify hashes against manifest.json and, for public copies, that no redaction pattern remains."""
    dest = Path(args.dest)
    extra = _extra_terms(args.extra_terms)
    try:
        manifest = json.loads(_read_md(dest / "manifest.json"))
    except ValueError:
        _fail("manifest.json is not valid JSON")
    if manifest.get("schema") != SCHEMA:
        _fail("unknown manifest schema")
    problems = []
    listed = set()
    for entry in manifest.get("files", []):
        rel = str(entry["path"])
        listed.add(rel)
        p = dest / rel
        if not p.is_file() or p.is_symlink():
            problems.append(f"missing: {rel}")
            continue
        data = p.read_bytes()
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            problems.append(f"hash mismatch: {rel}")
        if manifest.get("privacy") == "public":
            found = leaks(data.decode("utf-8", "replace"), extra)
            if found:
                problems.append(f"unredacted ({', '.join(found)}): {rel}")  # SECURITY: leak gate
    for p in dest.rglob("*"):
        rel = p.relative_to(dest).as_posix()
        if p.is_file() and rel != "manifest.json" and rel not in listed:
            problems.append(f"not in manifest: {rel}")
    for line in problems:
        print(line)
    print("check: " + ("FAIL" if problems else f"ok ({len(listed)} files, {manifest.get('privacy')})"))
    return 1 if problems else 0


def main(argv: list[str] | None = None) -> int:
    """Parse arguments and run ``sync`` or ``check``. Exit codes: 0 ok, 1 check failed, 2 usage/input error."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sync", help="copy a snapshot into the repository")
    s.add_argument("--source", required=True, help="snapshot folder (MEMORY.md, memory/, settings files)")
    s.add_argument("--dest", default="docs/project-memory", help="output folder (default docs/project-memory)")
    s.add_argument("--privacy", required=True, choices=("public", "private"),
                   help="public = redacted copy; private = full copy (private repos only)")
    s.add_argument("--repo-name", required=True, help="repository name shown in README/manifest")
    s.add_argument("--snapshot", help="snapshot time (UTC, ISO 8601); default now")
    s.add_argument("--extra-terms", help="file of extra words to redact in public copies (keep it outside the repo)")
    s.set_defaults(func=cmd_sync)
    c = sub.add_parser("check", help="verify hashes and redaction of a copy")
    c.add_argument("--dest", default="docs/project-memory", help="folder to check (default docs/project-memory)")
    c.add_argument("--extra-terms", help="same extra deny-list file used for sync")
    c.set_defaults(func=cmd_check)
    args = ap.parse_args(argv)
    if getattr(args, "repo_name", None) is not None and not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", args.repo_name):
        _fail("--repo-name must be 1-64 of [A-Za-z0-9._-]")  # SECURITY: allow-list (CWE-20)
    if getattr(args, "snapshot", None) and not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", args.snapshot):
        _fail("--snapshot must look like 2026-12-07T04:30:00Z")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
