"""Pure integer properties for the two selected Linux ktime conversion leaves."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_ktime_units_v1_cases as cases
import linux_ktime_units_v1_reference as reference

SCOPE = {"model_only": True, "native_calls": 0, "compilations": 0}
ROWS = cases.corpus()


class KtimeModels(unittest.TestCase):
    def test_handwritten_boundaries(self):
        for value, us, ms in cases.literal_boundaries():
            self.assertEqual(reference.quotient_signed(value, 1000), us)
            self.assertEqual(reference.quotient_signed(value, 1000000), ms)

    def test_corpus_complete_raw_words_and_both_leaves(self):
        self.assertEqual(len(ROWS), len({row["name"] for row in ROWS}))
        words = {row["input_raw"] for row in ROWS}
        self.assertEqual(len(ROWS), 2 * len(words))
        self.assertTrue({0, 1, (1 << 63), reference.MASK}.issubset(words))
        for row in ROWS:
            self.assertEqual(reference.expected(row["export"], row["input_raw"]), row["expected_raw"])
            self.assertEqual(reference.decode(row["expected_raw"]), row["expected_signed"])

    def test_signed_quotient_remainder_law(self):
        for row in ROWS:
            value, divisor, quotient = row["input_signed"], row["divisor"], row["expected_signed"]
            remainder = value - quotient * divisor
            self.assertLess(abs(remainder), divisor)
            self.assertTrue(remainder == 0 or (remainder < 0) == (value < 0))
            self.assertLessEqual(abs(quotient) * divisor, abs(value))
            self.assertLess(abs(value), (abs(quotient) + 1) * divisor)

    def test_signed_monotonicity(self):
        for divisor in (1000, 1000000):
            rows = sorted((r for r in ROWS if r["divisor"] == divisor), key=lambda r: r["input_signed"])
            self.assertEqual([r["expected_signed"] for r in rows], sorted(r["expected_signed"] for r in rows))

    def test_microseconds_then_milliseconds(self):
        for row in ROWS:
            value = row["input_signed"]
            us = reference.quotient_signed(value, 1000)
            self.assertEqual(reference.quotient_signed(us, 1000), reference.quotient_signed(value, 1000000))

    def test_odd_symmetry_only_where_negation_representable(self):
        for row in ROWS:
            value = row["input_signed"]
            if value != reference.S64_MIN:
                self.assertEqual(reference.quotient_signed(-value, row["divisor"]), -row["expected_signed"])

    def test_reject_nonwords_and_unknown_exports(self):
        for value in (-1, 1 << 64, True, False, 1.0, "1", None):
            with self.assertRaises(ValueError):
                reference.expected("native_linux_ktime_to_us_v1", value)
        with self.assertRaises(ValueError):
            reference.expected("clock_gettime", 0)
        with self.assertRaises(ValueError):
            reference.quotient_signed(reference.S64_MIN - 1, 1000)
        with self.assertRaises(ValueError):
            reference.quotient_signed(0, 0)

    def test_floor_unsigned_and_low32_substitutions_are_wrong(self):
        self.assertNotEqual((-1) // 1000, reference.quotient_signed(-1, 1000))
        self.assertNotEqual(reference.MASK // 1000, reference.expected("native_linux_ktime_to_us_v1", reference.MASK))
        word = (1 << 40) + 1000
        self.assertNotEqual(reference.expected("native_linux_ktime_to_us_v1", word),
                            reference.expected("native_linux_ktime_to_us_v1", word & ((1 << 32) - 1)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
