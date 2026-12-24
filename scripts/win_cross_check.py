#!/usr/bin/env python3
"""Windows cross-check runner for the whole `nxdb` crate (NXDB-94).

Runs `cargo check --locked -p nxdb --lib --tests --examples --target x86_64-pc-windows-gnu`
so Windows-only API, ACL, and path regressions are caught locally before CI/PC runs.

Security: argument lists only (`shell=False`), target directory validated under repo or temp.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

TARGET_TRIPLE = "x86_64-pc-windows-gnu"


def check_target_installed() -> bool:
    proc = subprocess.run(
        ["rustup", "target", "list", "--installed"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return False
    return TARGET_TRIPLE in {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def build_command(repo_root: Path, offline: bool = False) -> list[str]:
    cmd = [
        "cargo",
        "check",
        "--locked",
        "-p",
        "nxdb",
        "--lib",
        "--tests",
        "--examples",
        "--target",
        TARGET_TRIPLE,
    ]
    if offline:
        cmd.append("--offline")
    _ = repo_root
    return cmd


def validate_target_dir(repo_root: Path, raw_dir: str) -> Path:
    resolved = Path(raw_dir).resolve()
    allowed_roots = [repo_root.resolve(), Path(os.path.abspath(os.environ.get("TEMP") or os.environ.get("TMPDIR") or "/tmp")).resolve()]
    for base in allowed_roots:
        try:
            resolved.relative_to(base)
            return resolved
        except ValueError:
            continue
    raise ValueError(f"target dir must be inside repo or system temp: {resolved}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cross-check nxdb for x86_64-pc-windows-gnu")
    parser.add_argument("--dry-run", action="store_true", help="Print the check command and exit 0")
    parser.add_argument("--offline", action="store_true", help="Pass --offline to cargo check")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable summary")
    parser.add_argument(
        "--target-dir",
        default="",
        help="Optional CARGO_TARGET_DIR inside repo or system temp",
    )
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parent.parent
    target_dir = (
        validate_target_dir(repo_root, args.target_dir)
        if args.target_dir
        else (repo_root / "target" / "wincheck-nxdb").resolve()
    )
    cmd = build_command(repo_root, offline=args.offline)
    installed = check_target_installed()

    if args.dry_run:
        payload = {"target": TARGET_TRIPLE, "installed": installed, "target_dir": str(target_dir), "cmd": cmd}
        print(json.dumps(payload) if args.json else " ".join(cmd))
        return 0

    if not installed:
        msg = f"missing rustup target {TARGET_TRIPLE}; install with: rustup target add {TARGET_TRIPLE}"
        print(json.dumps({"ok": False, "error": msg}) if args.json else msg, file=sys.stderr)
        return 2

    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    proc = subprocess.run(cmd, cwd=str(repo_root), env=env, check=False)
    if args.json:
        print(json.dumps({"ok": proc.returncode == 0, "target": TARGET_TRIPLE, "returncode": proc.returncode}))
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
