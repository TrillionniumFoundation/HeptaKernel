#!/usr/bin/env python3
"""Full signed-data words and unchanged-corpus native observer controls."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_time64_native as native
import linux_ktime_units_native_cases as adapter
import linux_ktime_units_v1_cases as original
import linux_ktime_units_v1_reference as reference


class NativeKtimeControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.subject = native.component("ktime")
        cls.rows = native.validate_cases(cls.subject)

    def observation(self, case):
        result, unchanged = adapter.expected(case)
        self.assertEqual(unchanged, case["args"])
        return {"id": case["id"], "entry": case["entry"], "alignment": 0,
                "arguments": native.encoded_arguments(case["args"]), "result": result, "roots": []}

    def test_every_original_case_retained_once(self):
        originals = original.corpus()
        self.assertEqual(len(self.rows), 1922)
        self.assertEqual([row["id"] for row in self.rows], [row["name"] for row in originals])
        self.assertEqual(len({(row["entry"], row["args"]) for row in self.rows}), 1922)
        self.assertEqual(native.campaign_alignments(self.subject), (0,))
        for case, golden in zip(self.rows, originals, strict=True):
            self.assertEqual((case["entry"], case["args"]), (golden["export"], (golden["input_raw"],)))
            self.assertEqual(adapter.expected(case)[0], golden["expected_raw"])
            self.assertEqual(native.validate_observation(case, 0, self.observation(case), self.subject), 0)

    def test_negative_results_are_complete_time_data(self):
        for value, us, ms in original.literal_boundaries():
            for entry, expected in zip(adapter.EXPORTS, (us, ms), strict=True):
                case = next(row for row in self.rows if row["entry"] == entry and
                            row["args"] == (reference.encode(value),))
                observed = self.observation(case)
                self.assertEqual(observed["result"], reference.encode(expected))
                self.assertEqual(native.validate_observation(case, 0, observed, self.subject), 0)
        case = next(row for row in self.rows if row["entry"] == adapter.EXPORTS[0] and
                    row["args"] == (reference.encode(-1001),))
        self.assertEqual(self.observation(case)["result"], reference.MASK)

    def test_result_truncation_coercion_and_rounding_rejected(self):
        for word in (1 << 63, (1 << 63) - 1, reference.encode(-1001), reference.encode(-999)):
            case = next(row for row in self.rows if row["args"] == (word,) and row["entry"] == adapter.EXPORTS[0])
            expected = adapter.expected(case)[0]
            mutations = {expected ^ (1 << 32), expected ^ (1 << 63), (expected + 1) & reference.MASK}
            if expected > (1 << 32) - 1:
                mutations.add(expected & ((1 << 32) - 1))
            if expected >= 1 << 63:
                mutations.add(reference.decode(expected))
            for value in mutations:
                observed = self.observation(case)
                observed["result"] = value
                with self.subTest(word=word, result=value), self.assertRaises(AssertionError):
                    native.validate_observation(case, 0, observed, self.subject)
        case = next(row for row in self.rows if adapter.expected(row)[0] == 0)
        observed = self.observation(case)
        observed["result"] = False
        with self.assertRaises(AssertionError):
            native.validate_observation(case, 0, observed, self.subject)

    def test_full_input_and_empty_roots_bound(self):
        case = self.rows[0]
        for field in ("arguments", "roots"):
            observed = self.observation(case)
            if field == "arguments":
                observed[field][0]["word"] ^= 1 << 63
            else:
                observed[field] = [{"index": 0}]
            with self.subTest(field=field), self.assertRaises(AssertionError):
                native.validate_observation(case, 0, observed, self.subject)

    def test_changed_original_goldens_rejected(self):
        originals = original.corpus()
        for field, value in (("input_signed", -1), ("divisor", 99), ("expected_raw", 99),
                             ("expected_signed", 99), ("name", "")):
            rows = copy.deepcopy(originals)
            rows[0][field] = value
            with self.subTest(field=field), mock.patch.object(original, "corpus", return_value=rows):
                with self.assertRaises(ValueError):
                    list(adapter.selected_cases())
        with mock.patch.object(original, "corpus", return_value=originals + [originals[0]]):
            with self.assertRaises(ValueError):
                list(adapter.selected_cases())

    def test_exact_abi_and_locked_sources_in_build_closure(self):
        contract = self.subject["contract"]
        self.assertEqual(contract["linux_reference"], {
            "commit": contract["linux_commit"], "lock": contract["linux_source_lock"]})
        self.assertEqual(native.expected_records(self.subject), [[name, 2, [1], 1, 8, 1, 0, 1] for name in adapter.EXPORTS])
        paths = {path.relative_to(native.ROOT).as_posix() for path in native.source_paths(self.subject)}
        lock = json.loads((native.ROOT / contract["linux_source_lock"]).read_bytes())
        self.assertEqual(len(lock["files"]), 9)
        for row in lock["files"]:
            self.assertEqual(row["local_path"], row["path"])
            self.assertIn(row["path"], paths)
        for name in ("tests/linux_ktime_units_native_cases.py", "tests/linux_ktime_units_v1_cases.py",
                     "tests/linux_ktime_units_v1_reference.py", contract["linux_source_lock"]):
            self.assertIn(name, paths)

    def test_changed_upstream_function_refused(self):
        path = native.ROOT / "tests/linux_reference/ktime_units_locked/include/linux/ktime.h"
        reading = Path.read_bytes
        with mock.patch.object(Path, "read_bytes", lambda p: reading(p) + b"\n" if p == path else reading(p)):
            with self.assertRaises(AssertionError):
                native.source_paths(self.subject)


if __name__ == "__main__":
    with native.no_execution():
        unittest.main(verbosity=2)
