#!/usr/bin/env python3
"""Independent value and shape obligations for the two Linux time predicates."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_time64_predicates_v1_cases as cases
import linux_time64_predicates_v1_reference as reference


class Unreadable:
    def __init__(self, length):
        self.length = length

    def __len__(self):
        return self.length

    def __bytes__(self):
        raise AssertionError("shape refusal read a buffer")


class PredicateModels(unittest.TestCase):
    def test_epoch_requires_both_raw_fields_zero(self):
        self.assertEqual(reference.is_epoch(reference.pair(0, 0)), 1)
        for field in range(2):
            for bit in range(64):
                words = [0, 0]
                words[field] = 1 << bit
                self.assertEqual(reference.is_epoch(reference.pair(*words)), 0)

    def test_equal_accepts_negative_and_noncanonical_fields(self):
        for value in ((-1, -1), (0, 1000000000), (reference.S64_MIN, reference.S64_MAX),
                      (reference.S64_MAX, reference.S64_MIN)):
            lhs = reference.pair(*value)
            self.assertEqual(reference.equal(lhs, bytearray(lhs)), 1)
            self.assertEqual(reference.equal(lhs, reference.pair(0, 0)), 0)

    def test_every_field_bit_affects_equality(self):
        original = reference.pair(0xA55A1234FEDC5678, 0xCAFE99881234ABCD)
        for offset in range(16):
            for bit in range(8):
                changed = bytearray(original)
                changed[offset] ^= 1 << bit
                self.assertEqual(reference.equal(original, changed), 0)
                self.assertEqual(reference.equal(changed, original), 0)

    def test_all_lengths_precede_any_input_read(self):
        for length in cases.INVALID_LENGTHS:
            self.assertEqual(reference.is_epoch(Unreadable(length)), reference.EINVAL)
            self.assertEqual(reference.equal(Unreadable(length), Unreadable(16)), reference.EINVAL)
            self.assertEqual(reference.equal(Unreadable(16), Unreadable(length)), reference.EINVAL)

    def test_same_storage_is_allowed_for_readonly_inputs(self):
        value = reference.pair(-22, -75)
        before = bytes(value)
        self.assertEqual(reference.equal(value, value), 1)
        self.assertEqual(bytes(value), before)

    def test_corpus_has_unique_ids_and_unique_argument_vectors(self):
        rows = list(cases.selected_cases())
        self.assertEqual(len(rows), len({row["id"] for row in rows}))
        self.assertEqual(len(rows), len({(row["entry"], tuple(bytes(x) for x in row["args"])) for row in rows}))
        self.assertEqual({row["entry"] for row in rows}, set(reference.EXPORTS))

    def test_all_model_calls_preserve_every_input(self):
        for case in cases.selected_cases():
            before = tuple(bytes(value) for value in case["args"])
            result, after = cases.expected(case)
            self.assertEqual(tuple(bytes(value) for value in after), before)
            self.assertEqual(tuple(bytes(value) for value in case["args"]), before)
            self.assertIn(result, (0, 1, reference.EINVAL))
            self.assertIsNone(case["output_index"])

    def test_equal_is_reflexive_symmetric_and_matches_raw_fields(self):
        for case in cases.selected_cases():
            if case["entry"] != reference.EQUAL or any(len(value) != 16 for value in case["args"]):
                continue
            lhs, rhs = case["args"]
            self.assertEqual(reference.equal(lhs, rhs), reference.equal(rhs, lhs))
            self.assertEqual(reference.equal(lhs, lhs), 1)
            self.assertEqual(reference.equal(lhs, rhs), int(bytes(lhs) == bytes(rhs)))

    def test_shape_refusals_are_distinct_from_boolean_results(self):
        summary = cases.corpus_summary()
        for row in summary["exports"].values():
            self.assertGreater(row["true"], 0)
            self.assertGreater(row["false"], 0)
            self.assertGreater(row["shape_errors"], 0)
            self.assertEqual(row["vectors"], row["true"] + row["false"] + row["shape_errors"])


if __name__ == "__main__":
    print(json.dumps(cases.corpus_summary(), sort_keys=True), flush=True)
    unittest.main(verbosity=2)
