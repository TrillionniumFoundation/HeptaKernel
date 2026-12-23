#!/usr/bin/env python3
"""Scalar calendar observation controls without compiling or loading HIA."""
from __future__ import annotations

import copy
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_time64_native as native


class NativeCalendar64Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.subject = native.component("calendar")
        cls.entry = cls.subject["exports"][0]["name"]

    def case(self, *arguments):
        return {"id": "scalar-control", "entry": self.entry,
                "args": tuple(arguments), "output_index": None}

    def observation(self, case):
        result, expected = self.subject["cases"].expected(case)
        self.assertEqual(tuple(expected), case["args"])
        return {"id": case["id"], "entry": case["entry"], "alignment": 0,
                "arguments": native.encoded_arguments(case["args"]),
                "result": result, "roots": []}

    def test_scalar_campaign_has_one_pass_and_no_root_bytes(self):
        self.assertEqual(native.campaign_alignments(self.subject), (0,))
        case = self.case(1970, 1, 1, 0, 0, 0)
        self.assertEqual(native.validate_observation(case, 0, self.observation(case), self.subject), 0)

    def test_existing_buffer_components_keep_both_alignments(self):
        for name in ("values", "arithmetic", "timeval", "predicates"):
            with self.subTest(component=name):
                self.assertEqual(native.campaign_alignments(native.component(name)), (0, 1))

    def test_negative_seconds_are_return_data(self):
        for second, expected in ((38, -22), (59, -1)):
            case = self.case(1969, 12, 31, 23, 59, second)
            observed = self.observation(case)
            self.assertEqual(observed["result"], expected & ((1 << 64) - 1))
            self.assertEqual(native.validate_observation(case, 0, observed, self.subject), 0)

    def test_each_complete_scalar_word_is_bound(self):
        case = self.case(2024, 2, 29, 23, 59, 60)
        baseline = self.observation(case)
        for index in range(6):
            observed = copy.deepcopy(baseline)
            observed["arguments"][index]["word"] ^= 1 << 32
            with self.subTest(index=index), self.assertRaises(AssertionError):
                native.validate_observation(case, 0, observed, self.subject)

    def test_high_word_aliases_retain_original_arguments(self):
        plain = (2000, 2, 29, 24, 0, 0)
        case = self.case(*(value | (0xFEDCBA98 << 32) for value in plain))
        observed = self.observation(case)
        expected, _ = self.subject["cases"].expected(self.case(*plain))
        self.assertEqual(observed["result"], expected)
        native.validate_observation(case, 0, observed, self.subject)
        observed["arguments"] = native.encoded_arguments(plain)
        with self.assertRaises(AssertionError):
            native.validate_observation(case, 0, observed, self.subject)

    def test_invented_roots_and_changed_results_are_refused(self):
        case = self.case(1970, 1, 1, 0, 0, 0)
        for key, value in (("roots", [{"index": 0}]), ("result", 1),
                           ("result", False), ("alignment", 1)):
            observed = self.observation(case)
            observed[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(AssertionError):
                native.validate_observation(case, 0, observed, self.subject)

    def test_scalar_domain_arity_and_output_binding_are_checked(self):
        baseline = self.case(1970, 1, 1, 0, 0, 0)
        variants = []
        for bad in (False, -1, 1 << 64, b"\0"):
            changed = copy.deepcopy(baseline)
            changed["args"] = (bad, *baseline["args"][1:])
            variants.append(changed)
        for count in (5, 7):
            changed = copy.deepcopy(baseline)
            changed["args"] = (baseline["args"] + (0,))[:count]
            variants.append(changed)
        changed = copy.deepcopy(baseline)
        changed["output_index"] = 0
        variants.append(changed)
        for case in variants:
            with self.subTest(case=case), mock.patch.object(
                    self.subject["cases"], "selected_cases", return_value=iter([case])):
                with self.assertRaises(AssertionError):
                    native.validate_cases(self.subject)

    def test_empty_and_duplicate_scalar_corpora_are_refused(self):
        case = self.case(1970, 1, 1, 0, 0, 0)
        for rows in ([], [case, copy.deepcopy(case)]):
            with self.subTest(count=len(rows)), mock.patch.object(
                    self.subject["cases"], "selected_cases", return_value=iter(rows)):
                with self.assertRaises(AssertionError):
                    native.validate_cases(self.subject)


if __name__ == "__main__":
    unittest.main(verbosity=2)
