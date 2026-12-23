#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure Python ring-model/property controls; no producer or native calls."""
from __future__ import annotations

import itertools
import json
from pathlib import Path
import random
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_jiffies64_v1_reference as reference
import linux_jiffies64_v1_cases as fixtures


def signed_cast(value: int, bits: int) -> int:
    modulus = 2 ** bits
    wrapped = value % modulus
    return wrapped if wrapped < modulus // 2 else wrapped - modulus


def direct_linux(operation: str, arguments: tuple[int, ...], bits: int = 64) -> bool:
    """Independent transcription of the pinned C macro casts and comparisons."""
    a, b, *tail = arguments
    if operation == "time_after64":
        return signed_cast(b - a, bits) < 0
    if operation == "time_before64":
        return signed_cast(a - b, bits) < 0
    if operation == "time_after_eq64":
        return signed_cast(a - b, bits) >= 0
    if operation == "time_before_eq64":
        return signed_cast(b - a, bits) >= 0
    if operation == "time_in_range64":
        c, = tail
        return signed_cast(a - b, bits) >= 0 and signed_cast(c - a, bits) >= 0
    raise AssertionError(operation)


class ModelControls(unittest.TestCase):
    def test_all_full_width_goldens_match_original_cast_semantics(self):
        rows = fixtures.cases()
        self.assertEqual(len(rows), 7488)
        for row in rows:
            self.assertIs(row["expected"], direct_linux(row["operation"],
                                                       tuple(row["arguments"])), row["name"])

    def test_hand_written_wrap_and_equality(self):
        maximum, half = reference.MAX, reference.HALF
        expected = [
            ((0, 0), (False, False, True, True)),
            ((0, maximum), (True, False, True, False)),
            ((maximum, 0), (False, True, False, True)),
            ((1, 0), (True, False, True, False)),
            ((0, 1), (False, True, False, True)),
            ((0, half), (True, True, False, False)),
            ((half, 0), (True, True, False, False)),
        ]
        for (a, b), answers in expected:
            self.assertEqual(tuple(reference.relations(a, b).values()), answers)

    def test_exhaustive_eight_bit_pairs(self):
        for a in range(256):
            for b in range(256):
                values = reference.relations(a, b, bits=8)
                for operation, actual in values.items():
                    self.assertIs(actual, direct_linux(operation, (a, b), 8))
                self.assertIs(values["time_after_eq64"], not values["time_before64"])
                self.assertIs(values["time_before_eq64"], not values["time_after64"])

    def test_exhaustive_four_bit_ranges(self):
        for a, b, c in itertools.product(range(16), repeat=3):
            actual = reference.in_range(a, b, c, bits=4)
            self.assertIs(actual, direct_linux("time_in_range64", (a, b, c), 4))
            span = (c - b) % 16
            if span < 8:
                self.assertIs(actual, (a - b) % 16 <= span)

    def test_full_width_translation_and_duality(self):
        rng = random.Random(0x5452414E534C4154)
        for _ in range(2048):
            a, b, c, shift = (rng.getrandbits(64) for _ in range(4))
            for operation in reference.OPERATIONS:
                arguments = (a, b, c) if operation == "time_in_range64" else (a, b)
                shifted = tuple((item + shift) % reference.MODULUS for item in arguments)
                self.assertIs(reference.evaluate(operation, *arguments),
                              reference.evaluate(operation, *shifted))
            self.assertIs(reference.time_after64(a, b), reference.time_before64(b, a))
            self.assertIs(reference.time_after_eq64(a, b), reference.time_before_eq64(b, a))

    def test_chronology_only_within_a_strict_half_period_window(self):
        rng = random.Random(0x57494E444F57)
        for _ in range(1024):
            origin = rng.getrandbits(64)
            offsets = sorted(rng.sample(range(1 << 62), 3))
            a, b, c = ((origin + offset) % reference.MODULUS for offset in offsets)
            self.assertTrue(reference.time_before64(a, b))
            self.assertTrue(reference.time_before64(b, c))
            self.assertTrue(reference.time_before64(a, c))

    def test_forward_intervals_shorter_than_half_a_circle(self):
        rng = random.Random(0x494E54455256414C)
        for _ in range(1024):
            b = rng.getrandbits(64)
            span = rng.randrange(reference.HALF)
            c = (b + span) % reference.MODULUS
            probes = (b, c, (b - 1) % reference.MODULUS,
                      (c + 1) % reference.MODULUS, rng.getrandbits(64))
            for a in probes:
                self.assertIs(reference.time_in_range64(a, b, c),
                              (a - b) % reference.MODULUS <= span)

    def test_antipodal_and_long_range_semantics_are_not_total_order(self):
        for a in fixtures.BOUNDARIES:
            opposite = (a + reference.HALF) % reference.MODULUS
            self.assertTrue(reference.time_after64(a, opposite))
            self.assertTrue(reference.time_after64(opposite, a))
            self.assertTrue(reference.time_before64(a, opposite))
            self.assertFalse(reference.time_after_eq64(a, opposite))
            self.assertFalse(reference.time_before_eq64(a, opposite))
            self.assertFalse(reference.time_in_range64(a, a, opposite))
            self.assertFalse(reference.time_in_range64(opposite, a, opposite))
        self.assertFalse(reference.time_in_range64(0, 0, reference.HALF + 1))
        self.assertTrue(reference.time_in_range64(2, 0, reference.HALF + 1))

    def test_zero_extent_contains_only_its_exact_point(self):
        for b in fixtures.BOUNDARIES:
            for a in fixtures.BOUNDARIES:
                self.assertIs(reference.time_in_range64(a, b, b), a == b)

    def test_input_domain_is_a_model_contract_not_errno(self):
        for value in (-1, 1 << 64, True, False, 1.0, "1", None):
            with self.assertRaises(ValueError):
                reference.time_after64(value, 0)
        for bits in (0, 1, 65, True, 2.0):
            with self.assertRaises(ValueError):
                reference.relations(0, 0, bits=bits)
        for operation, arguments in (("unknown", (0, 0)), ("time_after64", (0,)),
                                     ("time_in_range64", (0, 0))):
            with self.assertRaises(ValueError):
                reference.evaluate(operation, *arguments)

    def test_fixture_inventory_is_deterministic_and_full_width(self):
        first = fixtures.cases()
        self.assertEqual(first, fixtures.cases())
        self.assertEqual(len(first), len({row["name"] for row in first}))
        self.assertTrue(any(value > (1 << 32) for row in first for value in row["arguments"]))
        self.assertEqual({row["operation"] for row in first}, set(reference.OPERATIONS))

    def test_truth_values_are_canonical_booleans(self):
        for row in fixtures.cases():
            self.assertIs(type(row["expected"]), bool)


def main() -> None:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ModelControls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({"schema":"heptakernel.linux-jiffies64-model-controls.v1",
                      "status":"PASS" if result.wasSuccessful() else "FAIL",
                      "tests":result.testsRun,"fixtures":fixtures.summary(),
                      "compiler_executions":0,"native_executions":0,"guest_executions":0},
                     sort_keys=True), flush=True)
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
