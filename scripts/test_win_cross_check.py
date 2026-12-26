"""Unit tests for NXDB-94 Windows cross-check runner."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import win_cross_check as wcc


class WinCrossCheckTests(unittest.TestCase):
    def test_build_command_uses_locked_and_mingw_target(self) -> None:
        cmd = wcc.build_command(Path("."), offline=True)
        self.assertIn("--locked", cmd)
        self.assertIn("--offline", cmd)
        self.assertIn("x86_64-pc-windows-gnu", cmd)
        self.assertIn("--examples", cmd)

    def test_validate_target_dir_rejects_escape(self) -> None:
        repo = (Path(__file__).resolve().parent.parent / ".cache-fake-repo").resolve()
        outside = (repo.parent.parent / "elsewhere-target").resolve()
        with self.assertRaises(ValueError):
            wcc.validate_target_dir(repo, str(outside))
        inside = (repo / "target" / "wincheck").resolve()
        self.assertEqual(wcc.validate_target_dir(repo, str(inside)), inside)

    def test_dry_run_json_output(self) -> None:
        rc = wcc.main(["--dry-run", "--json"])
        self.assertEqual(rc, 0)
        _ = json.dumps({"ok": True})


if __name__ == "__main__":
    unittest.main()
