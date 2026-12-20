#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check exact reconstruction and refusal of unrelated accounting gate changes."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_task_accounting_runtime102_integration as subject


class ProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contract = json.loads((ROOT / subject.MANIFEST).read_bytes())

    def assert_refuses_with_updated_current_digest(self, key, raw):
        contract = copy.deepcopy(self.contract[key])
        contract["current"] = subject.identity(raw)
        with self.assertRaises(AssertionError):
            subject.restore_file(raw, contract)

    def test_entire_historical_files_recovered(self):
        for key in ("makefile", "workflow"):
            contract = self.contract[key]
            with self.subTest(key=key):
                restored = subject.restore_file((ROOT / contract["path"]).read_bytes(), contract)
                self.assertEqual(subject.identity(restored), contract["historical"])

    def test_unrelated_make_recipe_change_refused(self):
        raw = (ROOT / "Makefile").read_bytes()
        altered = raw.replace(b"python3", b"python4", 1)
        self.assertNotEqual(raw, altered)
        self.assert_refuses_with_updated_current_digest("makefile", altered)

    def test_missing_duplicate_and_reordered_includes_refused(self):
        raw = (ROOT / "Makefile").read_bytes()
        first = b"include tools/task_getrusage_values_step.mk\n"
        second = b"include tools/task_wait4_rusage_step.mk\n"
        self.assertEqual(raw.count(first + second), 1)
        for altered in (raw.replace(first, b"", 1), raw.replace(first, first * 2, 1),
                        raw.replace(first + second, second + first, 1)):
            with self.subTest(sha256=subject.identity(altered)["sha256"]):
                self.assert_refuses_with_updated_current_digest("makefile", altered)

    def test_original_workflow_timeout_change_refused(self):
        raw = (ROOT / self.contract["workflow"]["path"]).read_bytes()
        altered = raw.replace(b"timeout-minutes: 2\n", b"timeout-minutes: 3\n", 1)
        self.assertNotEqual(raw, altered)
        self.assert_refuses_with_updated_current_digest("workflow", altered)

    def test_removed_original_import_count_refused(self):
        raw = (ROOT / subject.HISTORICAL_CHECKER).read_bytes()
        altered = raw.replace(b"    assert len(imported) == 51\n", b"", 1)
        self.assertNotEqual(raw, altered)
        with self.assertRaises(AssertionError):
            subject.projected_gate(altered)

    def test_only_two_file_reads_adapted(self):
        raw = (ROOT / subject.HISTORICAL_CHECKER).read_bytes()
        projected = subject.projected_gate(raw)
        for before, after in reversed(subject.READ_PROJECTIONS):
            self.assertEqual(projected.count(after), 1)
            projected = projected.replace(after, before, 1)
        self.assertEqual(projected.encode(), raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
