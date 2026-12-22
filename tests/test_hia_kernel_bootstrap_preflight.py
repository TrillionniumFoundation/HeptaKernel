#!/usr/bin/env python3
"""Exercise bootstrap admission with real clean and sparse Git checkouts.

The qualification child is an explicit test double. These checks execute no
HIA compiler and claim no native or guest qualification.
"""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "kernel_bootstrap_under_test", ROOT / "tools/bootstrap_hia_kernel.py"
)
bootstrap = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bootstrap)

QUALIFICATION_DOUBLE = '''from pathlib import Path
import argparse
parser = argparse.ArgumentParser()
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
args.output.mkdir()
(args.output / "qualification-test-double-started").write_text("started\\n")
print("explicit qualification test double")
'''


class KernelBootstrapPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="kernel-bootstrap-preflight-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name).resolve()
        self.root = self.directory / "Hepta"
        self.root.mkdir()
        self.output = self.directory / "output"
        self.lock_path = self.directory / "lock.json"
        self.git("init", "--quiet")
        (self.root / "tools").mkdir()
        (self.root / "tools/qualification.py").write_text(QUALIFICATION_DOUBLE)
        fixture = self.root / "tests/fixtures/hia_kernel_atomic64_observer.c"
        fixture.parent.mkdir(parents=True)
        fixture.write_text("/* Explicit test-only qualification input. */\n")
        self.git("add", ".")
        self.git("-c", "user.name=Bootstrap Test", "-c", "user.email=bootstrap@example.invalid",
                 "commit", "--quiet", "-m", "Record qualification test inputs")
        self.lock = {"commit": self.git("rev-parse", "HEAD"),
                     "qualification_script": "tools/qualification.py"}
        self.lock_path.write_text(json.dumps(self.lock))
        self.assertEqual(self.git("status", "--porcelain", "--untracked-files=all"), "")

    def git(self, *arguments, input_text=None):
        result = subprocess.run(["git", "-C", str(self.root), *arguments],
                                input=input_text, text=True, capture_output=True, check=True)
        return result.stdout.strip()

    def invoke(self):
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith("HEPTA_HIA_")}
        argv = ["bootstrap_hia_kernel.py", "--root", str(self.root),
                "--output", str(self.output)]
        with patch.object(bootstrap, "LOCK", self.lock_path), \
             patch.object(sys, "argv", argv), \
             patch.dict(os.environ, environment, clear=True):
            return bootstrap.main()

    def test_clean_sparse_checkout_refuses_missing_observer_before_child(self):
        self.git("sparse-checkout", "init", "--no-cone")
        self.git("sparse-checkout", "set", "--no-cone", "--stdin", input_text="/tools/\n")
        self.assertEqual(self.git("status", "--porcelain", "--untracked-files=all"), "")
        self.assertFalse((self.root / "tests/fixtures/hia_kernel_atomic64_observer.c").exists())
        with patch.object(bootstrap, "validate_compiler") as validate:
            with self.assertRaises(SystemExit) as raised:
                self.invoke()
            validate.assert_not_called()
        diagnostic = str(raised.exception)
        self.assertIn("tests/fixtures/hia_kernel_atomic64_observer.c", diagnostic)
        self.assertIn("sparse checkout", diagnostic)
        self.assertFalse(self.output.exists(), "the qualification child must not start")

    def test_materialized_observer_preserves_original_child_and_report_flow(self):
        with patch.object(bootstrap, "validate_compiler", return_value={"test_only": True}) as validate:
            self.assertEqual(self.invoke(), 0)
        validate.assert_called_once_with(self.output)
        self.assertEqual((self.output / "qualification-test-double-started").read_text(), "started\n")
        report = json.loads((self.output / "kernel-bootstrap-report.json").read_text())
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["command"], [sys.executable, "-B",
                         str(self.root / "tools/qualification.py"), "--output", str(self.output)])
        self.assertEqual(report["source"]["commit"], self.lock["commit"])
        self.assertEqual(self.git("status", "--porcelain", "--untracked-files=all"), "")

    def test_existing_output_is_preserved(self):
        self.output.mkdir()
        marker = self.output / "retained-evidence"
        marker.write_bytes(b"original bytes\n")
        with patch.object(bootstrap, "validate_compiler") as validate:
            with self.assertRaisesRegex(SystemExit, "previous evidence is retained"):
                self.invoke()
            validate.assert_not_called()
        self.assertEqual(marker.read_bytes(), b"original bytes\n")
        self.assertEqual(sorted(p.name for p in self.output.iterdir()), [marker.name])

    def test_source_commit_requirement_is_unchanged(self):
        self.lock["commit"] = "0" * 40
        self.lock_path.write_text(json.dumps(self.lock))
        with self.assertRaisesRegex(RuntimeError, "does not match the separate kernel lock"):
            self.invoke()
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
