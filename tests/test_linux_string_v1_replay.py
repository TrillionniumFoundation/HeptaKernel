#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject corrupted string qualification reports without executing a subject."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import test_linux_string_v1_native as subject


class SavedStringControls(unittest.TestCase):
    report = None

    def setUp(self):
        self.library_guard = patch.object(subject.C, "CDLL", side_effect=AssertionError("Replay loaded a library"))
        self.compile_guard = patch.object(subject.native, "build", side_effect=AssertionError("Replay compiled a subject"))
        self.library_guard.start()
        self.compile_guard.start()
        self.addCleanup(self.library_guard.stop)
        self.addCleanup(self.compile_guard.stop)

    def reject(self, edit):
        report = copy.deepcopy(self.report)
        edit(report)
        with self.assertRaises((ValueError, KeyError)):
            subject.verify_report(report)

    def test_saved_original(self):
        result = subject.verify_report(copy.deepcopy(self.report))
        self.assertEqual(result["saved_observations"], 81729)
        self.assertEqual(result["linux_oracle_observations"], 81685)
        self.assertEqual(result["protected_observations"], 70)
        self.assertEqual(result["new_subject_calls"], 0)
        self.assertEqual(result["new_subject_compiles"], 0)
        self.assertEqual(result["new_library_loads"], 0)

    def test_negative_native_total(self):
        self.reject(lambda r: r.update(native_calls=-1))

    def test_negative_linux_total(self):
        self.reject(lambda r: r.update(linux_oracle_calls=-1))

    def test_plausible_but_wrong_linux_total(self):
        self.reject(lambda r: r.update(linux_oracle_calls=r["linux_oracle_calls"] - 1))

    def test_inflated_native_operation(self):
        def edit(report):
            report["native_calls_by_function"]["memmove"] += 1
            report["native_calls"] += 1
        self.reject(edit)

    def test_missing_guard_comparison(self):
        self.reject(lambda r: r.update(all_native_roots_and_guards_compared=False))

    def test_changed_loaded_text_flag(self):
        self.reject(lambda r: r.update(all_loaded_text_unchanged=False))

    def test_failed_protection(self):
        self.reject(lambda r: r["protected"].update(status="FAIL"))

    def test_omitted_protected_call(self):
        self.reject(lambda r: r["protected"].update(protected_calls=69))

    def test_missing_protected_process(self):
        self.reject(lambda r: r.pop("protected_process"))

    def test_unperformed_guest_claim(self):
        self.reject(lambda r: r.update(guest_executions=1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    SavedStringControls.report = json.loads(args.report.read_bytes())
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(SavedStringControls))
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
