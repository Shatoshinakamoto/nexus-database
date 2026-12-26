#!/usr/bin/env python3
"""Security unit tests for scripts/sync_project_memory.py.

Purpose: prove that public copies are redacted, that the leak gate in ``check`` fails on unredacted text or
tampered files, and that hostile inputs (symlinks, odd file names, oversize files) are refused.
Security: covers CWE-200/359 (redaction), CWE-22/59 (paths, symlinks), CWE-20/400 (input allow-list, size cap)
and NIST SI-7 (hash check). Standard library only. Run: ``python3 -I scripts/test_sync_project_memory.py``.
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE / "sync_project_memory.py"
_spec = importlib.util.spec_from_file_location("spm", TOOL)
spm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(spm)  # type: ignore[union-attr]

# Synthetic personal word, passed with --extra-terms (real names are only in the script as hashes).
MACHINE = "DemoMachine7"
SAMPLE = (
    f"Run on {MACHINE} in A:" + "\\demo-tests\\run1\\out. Then C: is full.\n"
    "Thread cmsg_" + "01ABCDEFGHIJKLMNOPQRSTUV" + " owns it; mail a@" + "example.org\n"
    "ref 00000000-1111-4222-8333-444444444444; deploy dpl_" + "abcdEFGH1234\n"
    "Kept %TEMP%" + "\\demo-folder\\key. Keep this: Shatoshinakamoto/nexus-engine, NEXUS_A:1.\n"
)


TERMS = None  # path of the extra-terms file, set in setUpModule


def setUpModule():
    """Write the synthetic deny-list word to a temporary extra-terms file."""
    global TERMS, _TERMS_DIR
    _TERMS_DIR = tempfile.TemporaryDirectory()
    TERMS = os.path.join(_TERMS_DIR.name, "terms.txt")
    Path(TERMS).write_text("# test\n" + MACHINE.lower() + "\n")


def tearDownModule():
    _TERMS_DIR.cleanup()


def run(*args):
    """Run the tool as a subprocess (adding --extra-terms) and return (exit code, combined output)."""
    args = list(args) + (["--extra-terms", TERMS] if args and args[0] in ("sync", "check") else [])
    p = subprocess.run([sys.executable, "-I", str(TOOL), *args], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def make_source(root: Path, extra: str = "") -> Path:
    """Create a minimal snapshot folder with SAMPLE text in a topic file."""
    src = root / "src"
    (src / "memory").mkdir(parents=True)
    (src / "memory" / "MEMORY.md").write_text("- [topic](topic.md): x\n")
    (src / "memory" / "topic.md").write_text("---\nname: topic\ndescription: t\n---\n" + SAMPLE + extra)
    (src / "PROJECT-INSTRUCTIONS.md").write_text("# p\n")
    (src / "STANDING-RULES.md").write_text("# s\n")
    return src


class RedactionTests(unittest.TestCase):
    def test_public_copy_is_redacted_and_checks_clean(self):
        with tempfile.TemporaryDirectory() as d:
            src = make_source(Path(d))
            dest = Path(d) / "out"
            code, out = run("sync", "--source", str(src), "--dest", str(dest), "--privacy", "public",
                            "--repo-name", "nexus-engine")
            self.assertEqual(code, 0, out)
            text = (dest / "memory" / "topic.md").read_text()
            for bad in (MACHINE, "demo-tests", "cmsg_", "example.org", "00000000-1111", "dpl_", "demo-folder"):
                self.assertNotIn(bad, text)
            self.assertIn("Shatoshinakamoto/nexus-engine", text)  # public GitHub login is kept
            self.assertIn("NEXUS_A:1", text)  # not a drive letter
            self.assertIn("<pc-path>. Then", text)  # sentence period kept outside the placeholder
            self.assertEqual(run("check", "--dest", str(dest))[0], 0)

    def test_private_copy_is_verbatim(self):
        with tempfile.TemporaryDirectory() as d:
            src = make_source(Path(d))
            dest = Path(d) / "out"
            self.assertEqual(run("sync", "--source", str(src), "--dest", str(dest), "--privacy", "private",
                                 "--repo-name", "P2P-AI-Private")[0], 0)
            self.assertIn(MACHINE, (dest / "memory" / "topic.md").read_text())
            self.assertEqual(json.loads((dest / "manifest.json").read_text())["redaction_counts"], {})

    def test_check_fails_on_leak_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            src = make_source(Path(d))
            dest = Path(d) / "out"
            run("sync", "--source", str(src), "--dest", str(dest), "--privacy", "public", "--repo-name", "x")
            f = dest / "memory" / "topic.md"
            f.write_text(f.read_text() + MACHINE)
            code, out = run("check", "--dest", str(dest))
            self.assertEqual(code, 1)
            self.assertIn("hash mismatch", out)
            self.assertIn("unredacted (R01)", out)
            (dest / "stray.md").write_text("x")
            self.assertIn("not in manifest: stray.md", run("check", "--dest", str(dest))[1])

    def test_refresh_removes_only_previous_snapshot_files(self):
        with tempfile.TemporaryDirectory() as d:
            src = make_source(Path(d))
            dest = Path(d) / "out"
            run("sync", "--source", str(src), "--dest", str(dest), "--privacy", "public", "--repo-name", "x")
            (dest / "keep-me.txt").write_text("owner file")
            (src / "memory" / "topic.md").unlink()
            (src / "memory" / "other.md").write_text("---\nname: other\n---\n")
            self.assertEqual(run("sync", "--source", str(src), "--dest", str(dest), "--privacy", "public",
                                 "--repo-name", "x")[0], 0)
            self.assertFalse((dest / "memory" / "topic.md").exists())
            self.assertTrue((dest / "keep-me.txt").exists())


class DenyListTests(unittest.TestCase):
    def test_builtin_hashed_list_is_used_and_case_insensitive(self):
        self.assertGreaterEqual(len(spm.DENY_TERM_SHA256), 4)
        # Fake a deny-listed word by hashing a synthetic one into a copy of the set.
        import hashlib
        word = "zzhiddenword"
        orig = spm.DENY_TERM_SHA256
        spm.DENY_TERM_SHA256 = orig | {hashlib.sha256(word.encode()).hexdigest()}
        try:
            counts = {}
            out = spm.redact("a ZZHiddenWord b zzhiddenwordx", counts)
            self.assertEqual(out, "a <redacted-name> b zzhiddenwordx")
            self.assertEqual(counts, {"R01": 1})
            self.assertEqual(spm.leaks("ZZHIDDENWORD"), ["R01"])
        finally:
            spm.DENY_TERM_SHA256 = orig


class HostileInputTests(unittest.TestCase):
    def test_bad_name_symlink_and_size_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            src = make_source(Path(d))
            dest = str(Path(d) / "out")
            bad = src / "memory" / "Bad Name.md"
            bad.write_text("x")
            self.assertEqual(run("sync", "--source", str(src), "--dest", dest, "--privacy", "public",
                                 "--repo-name", "x")[0], 2)
            bad.unlink()
            link = src / "memory" / "link.md"
            os.symlink("/etc/hostname", link)
            code, out = run("sync", "--source", str(src), "--dest", dest, "--privacy", "public", "--repo-name", "x")
            self.assertEqual(code, 2)
            self.assertIn("not a regular file", out)
            link.unlink()
            (src / "memory" / "big.md").write_text("a" * (spm.MAX_FILE_BYTES + 1))
            self.assertEqual(run("sync", "--source", str(src), "--dest", dest, "--privacy", "public",
                                 "--repo-name", "x")[0], 2)

    def test_bad_repo_name_and_snapshot_refused(self):
        with tempfile.TemporaryDirectory() as d:
            src = make_source(Path(d))
            self.assertEqual(run("sync", "--source", str(src), "--privacy", "public", "--repo-name", "../x")[0], 2)
            self.assertEqual(run("sync", "--source", str(src), "--privacy", "public", "--repo-name", "x",
                                 "--snapshot", "now; rm")[0], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
