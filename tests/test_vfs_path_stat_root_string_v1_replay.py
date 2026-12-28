#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changes to stat-caller observations, graph bindings and execution scope."""
from __future__ import annotations
import argparse
import copy
import gzip
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_vfs_path_stat_root_string_v1 as subject


class SavedCallerControls(unittest.TestCase):
    report = None

    def setUp(self):
        for guard in (patch.object(subject.C, "CDLL", side_effect=AssertionError("Replay loaded native code")),
                      patch.object(subject.native, "build", side_effect=AssertionError("Replay compiled a subject")),
                      patch.object(subject.original_build, "build", side_effect=AssertionError("Replay compiled the original"))):
            guard.start(); self.addCleanup(guard.stop)

    def test_complete_saved_replay_without_execution(self):
        result = subject.replay(copy.deepcopy(self.report))
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["saved_production_calls"], self.report["host"]["calls"])
        self.assertEqual(result["saved_original_reference_calls"], self.report["host"]["calls"])
        self.assertEqual(result["controls_checked"], 4)
        for key in ("new_subject_calls", "new_subject_compiles", "new_library_loads"):
            self.assertEqual(result[key], 0)

    def test_unperformed_guest_claim(self):
        report = copy.deepcopy(self.report); report["guest_executions"] = 1
        with self.assertRaises(ValueError): subject.replay(report)

    def test_expanded_stack_budget_claim(self):
        report = copy.deepcopy(self.report); report["stack_comparison"]["fixed_stack_bytes"] *= 2
        with self.assertRaises(ValueError): subject.replay(report)

    def test_changed_native_call_graph_binding(self):
        built = json.loads(Path(self.report["build_report"]["path"]).read_bytes())
        built["native_text_binding"]["whole_text_sha256"] = "0" * 64
        with self.assertRaises(ValueError): subject.native.verify(built)

    def test_wrong_compiled_implementation_cannot_qualify_production(self):
        row = self.report["controls"][0]
        built = json.loads(Path(row["build_report"]["path"]).read_bytes())
        with self.assertRaisesRegex(ValueError, "Control graph cannot qualify production"):
            subject.native.verify(built)

    def test_truncated_actual_memory_observation(self):
        with patch.object(subject.gzip, "open", return_value=io.BytesIO(subject.MAGIC)):
            with self.assertRaisesRegex(ValueError, "Saved complete roots differ"):
                subject.replay(copy.deepcopy(self.report))

    def test_changed_actual_return_observation(self):
        with gzip.open(self.report["host"]["journal"]["path"], "rb") as stream:
            first = bytearray(stream.read(65536))
        first[len(subject.MAGIC) + 8] ^= 1
        with patch.object(subject.gzip, "open", return_value=io.BytesIO(first)):
            with self.assertRaisesRegex(ValueError, "Saved complete roots differ"):
                subject.replay(copy.deepcopy(self.report))

    def test_unrelated_original_function_cannot_change(self):
        source = subject.native.SOURCE.read_bytes()
        self.assertEqual(subject.native.author.undo(source), subject.native.ORIGINAL.read_bytes())
        altered = source.replace(b'"value":224', b'"value":223', 1)
        self.assertNotEqual(altered, source)
        with self.assertRaises(ValueError): subject.native.author.undo(altered)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    SavedCallerControls.report = json.loads(args.report.read_bytes())
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(SavedCallerControls))
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
