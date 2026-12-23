#!/usr/bin/env python3
"""Strict bool ABI and complete-return-word observer controls."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_time64_native as native


class NativeJiffies64Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.subject = native.component("jiffies")
        cls.rows = native.validate_cases(cls.subject)

    def observation(self, case):
        result, arguments = self.subject["cases"].expected(case)
        self.assertEqual(arguments, case["args"])
        return {"id": case["id"], "entry": case["entry"], "alignment": 0,
                "arguments": native.encoded_arguments(case["args"]),
                "result": result, "roots": []}

    def rejected_contract(self, change, component="jiffies"):
        subject = native.component(component)
        contract = copy.deepcopy(subject["contract"])
        change(contract)
        altered = json.dumps(contract).encode()
        original = Path.read_bytes

        def reading(path):
            return altered if path == subject["abi"] else original(path)

        with mock.patch.object(Path, "read_bytes", reading):
            with self.assertRaises((AssertionError, KeyError)):
                native.component(component)

    def test_exact_bool_metadata_and_source_signature(self):
        self.assertEqual(len(self.subject["exports"]), 5)
        for record in native.expected_records(self.subject):
            self.assertEqual(record[3], 5)
            self.assertEqual(record[4], 0)
            self.assertEqual(record[7], 1)
        for row in self.subject["exports"]:
            self.assertEqual(row["result"], "bool")
            self.assertEqual(row["canonical_result_values"], [0, 1])
        self.assertEqual(native.campaign_alignments(self.subject), (0,))

    def test_existing_word_results_are_not_reinterpreted_as_bool(self):
        self.rejected_contract(lambda d: d["exports"][0].update(
            result="bool", result_code=5, canonical_result_values=[0, 1]), "values")
        self.rejected_contract(lambda d: d["exports"][0].update(result="u64", result_code=1))

    def test_unknown_or_noninteger_result_codes_are_refused(self):
        for value in (0, 2, 3, 4, 6, 99, True, "5"):
            with self.subTest(code=value):
                self.rejected_contract(lambda d: d["exports"][0].update(result_code=value))

    def test_declared_canonical_bool_values_are_exact(self):
        for value in (None, [], [0], [1, 0], [0, 2], [False, True]):
            with self.subTest(values=value):
                self.rejected_contract(lambda d: d["exports"][0].update(canonical_result_values=value))

    def test_every_original_named_record_is_retained_once(self):
        self.assertEqual(len(self.rows), 7488)
        self.assertEqual(len({row["id"] for row in self.rows}), 7488)
        self.assertEqual(len({(row["entry"], row["args"]) for row in self.rows}), 7456)
        counts = {entry["name"]: 0 for entry in self.subject["exports"]}
        for case in self.rows:
            observed = self.observation(case)
            self.assertEqual(native.validate_observation(case, 0, observed, self.subject), 0)
            counts[case["entry"]] += 1
        self.assertEqual(sorted(counts.values()), [784, 784, 784, 784, 4352])

    def test_complete_return_word_is_checked_without_truth_coercion(self):
        for expected in (0, 1):
            case = next(row for row in self.rows if self.subject["cases"].expected(row)[0] == expected)
            for result in (bool(expected), 2, 3, expected | (1 << 32), expected | (1 << 63), (1 << 64) - 1):
                observed = self.observation(case)
                observed["result"] = result
                with self.subTest(result=result), self.assertRaises(AssertionError):
                    native.validate_observation(case, 0, observed, self.subject)

    def test_complete_arguments_and_empty_root_set_are_bound(self):
        case = next(row for row in self.rows if len(row["args"]) == 3)
        for index in range(3):
            observed = self.observation(case)
            observed["arguments"][index]["word"] ^= 1 << 63
            with self.subTest(index=index), self.assertRaises(AssertionError):
                native.validate_observation(case, 0, observed, self.subject)
        observed = self.observation(case)
        observed["roots"] = [{"index": 0}]
        with self.assertRaises(AssertionError):
            native.validate_observation(case, 0, observed, self.subject)

    def test_noncanonical_model_result_is_rejected_before_execution(self):
        case = self.rows[0]
        for value in (-1, 2, True, 1 << 64):
            with self.subTest(value=value), mock.patch.object(
                    self.subject["cases"], "expected", return_value=(value, case["args"])):
                with self.assertRaises(AssertionError):
                    native.validate_cases(self.subject)

    def test_locked_jiffies_headers_are_in_frozen_input_set(self):
        paths = {path.relative_to(native.ROOT).as_posix() for path in native.source_paths(self.subject)}
        for name in ("include/linux/jiffies.h", "include/linux/typecheck.h",
                     "include/uapi/asm-generic/int-ll64.h"):
            self.assertIn("tests/linux_reference/jiffies64_locked/" + name, paths)
        self.assertIn("tests/linux_jiffies64_v1_reference.py", paths)
        self.assertIn("tests/linux_jiffies64_v1_cases.py", paths)

    def test_changed_upstream_header_is_refused(self):
        target = native.ROOT / "tests/linux_reference/jiffies64_locked/include/linux/jiffies.h"
        original = Path.read_bytes

        def reading(path):
            raw = original(path)
            return raw + b"\n" if path == target else raw

        with mock.patch.object(Path, "read_bytes", reading), self.assertRaises(AssertionError):
            native.source_paths(self.subject)


if __name__ == "__main__":
    with native.no_execution():
        unittest.main(verbosity=2)
