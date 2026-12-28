#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Saved-observation controls; no subject compilation, loading, or execution."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_linux_strscpy_v1_native as subject


class SavedStrscpyControls(unittest.TestCase):
    report = None

    def setUp(self):
        guards = (
            patch.object(subject.C, "CDLL", side_effect=AssertionError("Replay loaded a library")),
            patch.object(subject.native, "build", side_effect=AssertionError("Replay compiled a subject")),
        )
        for guard in guards:
            guard.start()
            self.addCleanup(guard.stop)

    def reject(self, edit):
        report = copy.deepcopy(self.report)
        edit(report)
        with self.assertRaises((ValueError, KeyError)):
            subject.verify_report(report)

    def test_original(self):
        result = subject.verify_report(copy.deepcopy(self.report))
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["saved_observations"], self.report["native_calls"])
        self.assertEqual(result["new_subject_calls"], 0)
        self.assertEqual(result["new_subject_compiles"], 0)
        self.assertEqual(result["new_library_loads"], 0)

    def test_wrong_native_count(self):
        self.reject(lambda row: row.update(native_calls=row["native_calls"] + 1))

    def test_wrong_oracle_count(self):
        self.reject(lambda row: row.update(linux_oracle_calls=row["linux_oracle_calls"] - 1))

    def test_wrong_protected_count(self):
        self.reject(lambda row: row.update(protected_calls=row["protected_calls"] - 1))

    def test_wrong_function_count(self):
        self.reject(lambda row: row["native_calls_by_function"].update(sized_strscpy=1))

    def test_changed_scope(self):
        self.reject(lambda row: row.update(default_runtime_integrated=True))

    def test_unperformed_guest(self):
        self.reject(lambda row: row.update(guest_executions=1))

    def test_missing_guard_check(self):
        self.reject(lambda row: row.update(all_native_roots_and_guards_compared=False))

    def test_changed_linux_config(self):
        self.reject(lambda row: row["linux_reference"].update(byte_path_config="word-at-a-time"))

    def test_missing_control(self):
        self.reject(lambda row: row["controls"].pop())

    def test_undetected_control(self):
        self.reject(lambda row: row["controls"][0].update(detected=False))

    def test_foreign_control_source(self):
        self.reject(lambda row: row["controls"][0].update(source_hex="00"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    SavedStrscpyControls.report = json.loads(args.report.read_bytes())
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SavedStrscpyControls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
