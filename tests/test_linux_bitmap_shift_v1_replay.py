#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise exact catalog replay and prove saved replay cannot invoke subjects."""
from __future__ import annotations
import argparse
import copy
import gzip
import itertools
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import linux_bitmap_shift_v1_native_cases as cases
import test_linux_bitmap_shift_v1_native as runner
SAVED_REPORT = None


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "trace.jsonl.gz"
        self.expected = list(itertools.islice(cases.expected_records(), 3))

    def write(self, rows):
        with gzip.open(self.path, "wt") as stream:
            for row in rows:
                stream.write(cases.canonical(row) + "\n")

    def refuse(self, rows):
        self.write(rows)
        with self.assertRaises((ValueError, AssertionError)):
            runner.read_exact_records(self.path, iter(self.expected))

    def test_original_small_stream(self):
        self.write(self.expected)
        self.assertEqual(runner.read_exact_records(self.path, iter(self.expected))["records"], 3)

    def test_truncated(self):
        self.refuse(self.expected[:-1])

    def test_extra(self):
        self.refuse(self.expected + [self.expected[-1]])

    def test_duplicate_valid_record(self):
        self.refuse([self.expected[0], self.expected[0], self.expected[2]])

    def test_reordered_valid_results(self):
        self.refuse([self.expected[1], self.expected[0], self.expected[2]])

    def test_same_normalized_shift_is_not_same_raw_carrier(self):
        rows = copy.deepcopy(self.expected)
        rows[1]["raw_shift"] |= 1 << 32
        self.refuse(rows)

    def test_same_normalized_count_is_not_same_raw_carrier(self):
        rows = copy.deepcopy(self.expected)
        rows[1]["raw_nbits"] |= 1 << 32
        self.refuse(rows)

    def test_bool_cannot_replace_zero(self):
        rows = copy.deepcopy(self.expected)
        rows[0]["return_u64"] = False
        self.refuse(rows)

    def test_float_cannot_replace_zero(self):
        rows = copy.deepcopy(self.expected)
        rows[0]["return_u64"] = 0.0
        self.refuse(rows)

    def test_changed_actual_guard(self):
        rows = copy.deepcopy(self.expected)
        rows[0]["destination_root_after"] = "ff" + rows[0]["destination_root_after"][2:]
        self.refuse(rows)

    def test_missing_record_field(self):
        rows = copy.deepcopy(self.expected)
        del rows[0]["source_root_after"]
        self.refuse(rows)

    def test_extra_record_field(self):
        rows = copy.deepcopy(self.expected)
        rows[0]["unobserved"] = 0
        self.refuse(rows)

    def test_duplicate_json_key(self):
        with gzip.open(self.path, "wt") as stream:
            line = cases.canonical(self.expected[0])
            stream.write(line[:-1] + ',"return_u64":0}\n')
            for row in self.expected[1:]:
                stream.write(cases.canonical(row) + "\n")
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            runner.read_exact_records(self.path, iter(self.expected))

    def test_full_original_and_literal_counts(self):
        self.assertEqual(sum(1 for _ in cases.original.selected_cases()), cases.CATALOG_CASES)
        self.assertEqual(sum(1 for _ in cases.literal_cases()), cases.GOLDEN_CASES)
        self.assertEqual(sum(1 for _ in cases.expected_records()), cases.ORDINARY_CALLS)

    def test_generic_left_and_right_have_distinct_tail_semantics(self):
        left = cases.reference.expected(cases.ENTRIES[0], b"\xff" * 4, b"\xa5" * 4, 0, 1)
        right = cases.reference.expected(cases.ENTRIES[2], b"\xff" * 4, b"\xa5" * 4, 0, 1)
        self.assertEqual(left["output"], b"\xff" * 4)
        self.assertEqual(right["output"], b"\x01\x00\x00\x00")
        over_count = cases.reference.expected(cases.ENTRIES[0], b"\x01" + bytes(3), b"\xa5" * 4, 1, 1)
        self.assertEqual(over_count["output"], b"\x02\x00\x00\x00")

    def test_malformed_control_results_are_not_witnesses(self):
        expected = list(cases.control_records("full-width-count"))
        changes = (("return_u64", False), ("return_u64", 0.0),
                   ("return_u64", -1), ("return_u64", 1 << 64),
                   ("source_root_after", expected[0]["source_root_after"].upper()),
                   ("source_root_after", " ".join(expected[0]["source_root_after"][i:i+2]
                       for i in range(0, len(expected[0]["source_root_after"]), 2))),
                   ("destination_root_after", expected[0]["destination_root_after"][:-2]))
        for key, value in changes:
            with self.subTest(key=key, value_type=type(value).__name__):
                actual = copy.deepcopy(expected)
                actual[0][key] = value
                self.write(actual)
                with self.assertRaises((ValueError, AssertionError)):
                    runner.read_exact_records(self.path, iter(expected), mismatches=True)

    def test_actual_control_difference_is_required(self):
        expected = list(cases.control_records("full-width-count"))
        self.write(expected)
        with self.assertRaisesRegex(ValueError, "no saved mismatch"):
            runner.read_exact_records(self.path, iter(expected), mismatches=True)


class BindingTests(unittest.TestCase):
    def setUp(self):
        if SAVED_REPORT is None:
            self.skipTest("Pass --saved to check campaign bindings")
        self.report = copy.deepcopy(SAVED_REPORT)

    def refuse(self, report):
        with self.assertRaises((ValueError, AssertionError)):
            runner.verify_bindings(report)

    def test_empty_required_maps(self):
        for key in ("source_inputs", "module_inputs", "artifacts", "processes"):
            with self.subTest(group=key):
                changed = copy.deepcopy(self.report)
                changed[key] = {}
                self.refuse(changed)

    def test_missing_required_entries(self):
        for group in ("source_inputs", "module_inputs", "artifacts", "processes"):
            with self.subTest(group=group):
                changed = copy.deepcopy(self.report)
                changed[group].pop(next(iter(changed[group])))
                self.refuse(changed)

    def test_foreign_entry_names(self):
        for group in ("source_inputs", "module_inputs", "artifacts", "processes"):
            with self.subTest(group=group):
                changed = copy.deepcopy(self.report)
                key = next(iter(changed[group]))
                changed[group]["foreign-entry"] = changed[group].pop(key)
                self.refuse(changed)

    def test_identity_key_path_binding(self):
        for group in ("source_inputs", "module_inputs", "artifacts"):
            with self.subTest(group=group):
                changed = copy.deepcopy(self.report)
                first, second = list(changed[group])[:2]
                changed[group][first] = copy.deepcopy(changed[group][second])
                self.refuse(changed)

    def test_process_records_and_arguments(self):
        for key in self.report["processes"]:
            with self.subTest(process=key):
                changed = copy.deepcopy(self.report)
                changed["processes"][key]["argv"][5] = "--unrelated-worker"
                self.refuse(changed)

    def test_build_requires_all_eighteen_artifacts(self):
        self.assertEqual(len(runner.BUILD_ARTIFACTS), 18)
        for key in runner.BUILD_ARTIFACTS:
            with self.subTest(artifact=key):
                changed = copy.deepcopy(self.report["build"])
                del changed["artifacts"][key]
                with self.assertRaises((ValueError, AssertionError)):
                    runner.bound_build(changed, Path(changed["output"]), runner.SOURCE)

    def test_build_receipt_cannot_be_removed(self):
        changed = copy.deepcopy(self.report["build"])
        changed["prelink"] = {}
        with self.assertRaises((ValueError, AssertionError)):
            runner.bound_build(changed, Path(changed["output"]), runner.SOURCE)

    def test_deleted_files_and_manifest_cannot_remove_obligations(self):
        changed = copy.deepcopy(self.report["build"])
        old = Path(changed["output"])
        with tempfile.TemporaryDirectory() as temporary:
            new = Path(temporary) / "build"
            shutil.copytree(old, new)
            removed = ("admission/gate-workspace.bin", "admission/gate.hepta", "admission/gate.o",
                       "admission/gate.so", "admission/gate.stderr", "admission/gate.stdout",
                       "link.json", "link.stderr", "link.stdout")
            for name in removed:
                (new / name).unlink()
                del changed["artifacts"][name]
            changed["output"] = str(new)
            changed["prelink"] = {}
            with self.assertRaisesRegex(ValueError, "Build artifacts keys differ"):
                runner.bound_build(changed, new, runner.SOURCE)


def guarded_saved_replay(directory):
    report = json.loads((directory / "report.json").read_bytes())
    decoder = Path(report["build"]["decoder"]["path"]).resolve()
    real_run = subprocess.run
    calls = []
    def only_decoder(argv, *args, **kwargs):
        if not isinstance(argv, (list, tuple)) or Path(argv[0]).resolve() != decoder:
            raise AssertionError("Saved replay attempted execution other than immutable-text decoding")
        calls.append(list(map(str, argv)))
        return real_run(argv, *args, **kwargs)
    with mock.patch.object(runner.native, "build", side_effect=AssertionError("subject build during replay")), \
         mock.patch.object(runner.native, "Loaded", side_effect=AssertionError("subject load during replay")), \
         mock.patch.object(runner.C, "CDLL", side_effect=AssertionError("library load during replay")), \
         mock.patch.object(subprocess, "run", side_effect=only_decoder):
        result = runner.verify(report)
    assert len(calls) == 1 + len(cases.CONTROL_CHANGES)
    return dict(status="PASS", saved_replay=result, decoder_processes=len(calls),
                subject_compilation_blocked=True, subject_library_loading_blocked=True,
                other_subprocesses_blocked=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--saved", type=Path)
    args = parser.parse_args()
    if args.saved:
        SAVED_REPORT = json.loads((args.saved / "report.json").read_bytes())
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(cls)
                               for cls in (ReplayTests, BindingTests))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    summary = dict(status="PASS", tests_run=result.testsRun, tests_skipped=len(result.skipped))
    if args.saved:
        summary["guarded_saved_replay"] = guarded_saved_replay(args.saved.resolve())
    print(cases.canonical(summary))
