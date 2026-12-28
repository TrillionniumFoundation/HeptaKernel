#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recheck original substring observations and reject altered execution claims."""
from __future__ import annotations

import argparse
import copy
import gzip
import tempfile
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_linux_substring_v1_native as subject


class SavedSubstringControls(unittest.TestCase):
    report = None

    def setUp(self):
        for guard in (
            patch.object(subject.C, "CDLL", side_effect=AssertionError("Replay loaded a subject")),
            patch.object(subject.native, "build", side_effect=AssertionError("Replay compiled a subject")),
        ):
            guard.start()
            self.addCleanup(guard.stop)

    def reject(self, edit):
        report = copy.deepcopy(self.report)
        edit(report)
        with self.assertRaises((ValueError, KeyError)):
            subject.verify_report(report)

    def test_original(self):
        result = subject.verify_report(copy.deepcopy(self.report))
        self.assertEqual(result, dict(status="PASS", saved_observations=39338,
            linux_oracle_observations=23599, alias_observations=48,
            protected_observations=653, compiled_incorrect_observations=4,
            new_subject_calls=0, new_subject_compiles=0, new_library_loads=0))

    def test_native_count(self):
        self.reject(lambda row: row.update(native_calls=row["native_calls"] + 1))

    def test_oracle_count(self):
        self.reject(lambda row: row.update(linux_oracle_calls=row["linux_oracle_calls"] - 1))

    def test_alias_count(self):
        self.reject(lambda row: row.update(alias_calls=row["alias_calls"] - 1))

    def test_protected_count(self):
        self.reject(lambda row: row.update(protected_calls=row["protected_calls"] - 1))

    def test_missing_root_observation(self):
        self.reject(lambda row: row.update(all_roots_and_guards_compared=False))

    def test_unperformed_guest(self):
        self.reject(lambda row: row.update(guest_executions=1))

    def test_missing_control(self):
        self.reject(lambda row: row["controls"].pop())

    def test_control_entry(self):
        self.reject(lambda row: row["controls"][0].update(entry="strlen"))

    def test_control_native_count(self):
        self.reject(lambda row: row["controls"][0].update(native_calls=2))

    def test_falsely_detected_control(self):
        self.reject(lambda row: row["controls"][0].update(actual_result=row["controls"][0]["expected_result"]))

    def test_corrupt_control_root(self):
        self.reject(lambda row: row["controls"][0].update(complete_roots_hex=["00"]))



    def test_boolean_guest_count(self):
        self.reject(lambda row: row.update(guest_executions=False))

    def test_boolean_control_count(self):
        self.reject(lambda row: row["controls"][0].update(native_calls=True))

    def altered_journal(self, edit):
        report = copy.deepcopy(self.report)
        with tempfile.TemporaryDirectory(prefix="substring-journal-") as tmp:
            destination = Path(tmp) / "journal.gz"
            with gzip.open(report["journal"]["path"], "rt") as source, gzip.open(destination, "wt") as output:
                first = json.loads(next(source)); edit(first)
                output.write(json.dumps(first) + "\n")
                for line in source: output.write(line)
            report["journal"] = subject.native.identity(destination)
            with self.assertRaises(ValueError): subject.verify_report(report)

    def test_rebound_journal_result(self):
        self.altered_journal(lambda row: row.update(result=row["result"] ^ 1))

    def test_rebound_journal_boolean_index(self):
        self.altered_journal(lambda row: row.update(index=False))

    def test_rebound_linux_definition(self):
        report = copy.deepcopy(self.report)
        with tempfile.TemporaryDirectory(prefix="substring-oracle-") as tmp:
            destination = Path(tmp) / "oracle.c"
            original = Path(report["linux_reference"]["extracted"]["path"])
            destination.write_text(original.read_text() + "\n/* altered extraction */\n")
            report["linux_reference"]["extracted"] = subject.native.identity(destination)
            with self.assertRaises(ValueError): subject.verify_report(report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    SavedSubstringControls.report = json.loads(args.report.read_bytes())
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SavedSubstringControls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
