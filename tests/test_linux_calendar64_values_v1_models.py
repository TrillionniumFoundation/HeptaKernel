"""Oracle checks independent of the HIA source, author, and native compiler."""
from __future__ import annotations

import calendar
from collections import Counter
import ctypes
import datetime
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_calendar64_values_v1_cases as cases
import linux_calendar64_values_v1_reference as reference

EPOCH = datetime.datetime(1970, 1, 1)


def scalar(args):
    return reference.signed(reference.evaluate(reference.MKTIME64, *args))


def datetime_seconds(args):
    value = datetime.datetime(*(ctypes.c_uint32(word).value for word in args))
    delta = value - EPOCH
    return delta.days * 86400 + delta.seconds


class Calendar64Models(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.corpus = list(cases.selected_cases())

    def test_scalar_api_preserves_all_six_raw_words(self):
        for case in self.corpus:
            before = tuple(case["args"])
            raw, after = cases.expected(case)
            self.assertEqual(case["entry"], reference.MKTIME64)
            self.assertIsNone(case["output_index"])
            self.assertEqual(len(before), 6)
            self.assertEqual(before, after)
            self.assertEqual(case["args"], before)
            self.assertTrue(all(type(value) is int and 0 <= value <= reference.U64_MAX for value in before))
            self.assertTrue(0 <= raw <= reference.U64_MAX)

    def test_vectors_are_unique_and_deterministic(self):
        self.assertEqual(self.corpus, list(cases.selected_cases()))
        self.assertEqual(len(self.corpus), 429)
        self.assertEqual(len(self.corpus), len({case["id"] for case in self.corpus}))
        self.assertEqual(len(self.corpus), len({case["args"] for case in self.corpus}))
        self.assertEqual(reference.EXPORTS, (reference.MKTIME64,))
        encoded = json.dumps(self.corpus, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(hashlib.sha256(encoded).hexdigest(),
                         "bf97d374887e54d635acf37288a4f3dbb8fe3986193ad219a33000daa210c618")

    def test_named_epoch_and_word_boundaries(self):
        expected = {
            "epoch": 0, "epoch-plus-one": 1, "epoch-minus-one": -1,
            "time-data-minus-22": -22, "time-data-minus-75": -75,
            "signed32-min-minus-one": -(1 << 31) - 1,
            "signed32-min": -(1 << 31), "signed32-max": (1 << 31) - 1,
            "signed32-max-plus-one": 1 << 31, "unsigned32-max": (1 << 32) - 1,
            "unsigned32-max-plus-one": 1 << 32,
            "first-normal-date": -62135596800, "last-normal-date": 253402300799,
        }
        named = {case["id"].split("/", 1)[1]: case for case in self.corpus if case["id"].startswith("named/")}
        self.assertEqual(set(named), set(expected))
        for name, seconds in expected.items():
            self.assertEqual(scalar(named[name]["args"]), seconds, name)

    def test_minus22_and_minus75_are_time_data(self):
        for args, seconds in ((cases.MINUS_22_ARGS, -22), (cases.MINUS_75_ARGS, -75)):
            self.assertEqual(reference.evaluate(reference.MKTIME64, *args), seconds + (1 << 64))
        summary = cases.corpus_summary()
        row = summary["exports"][reference.MKTIME64]
        self.assertEqual(row["encoded_minus_22_data"], 2)
        self.assertEqual(row["encoded_minus_75_data"], 2)
        self.assertFalse({"successes", "shape_errors", "statuses", "errno"}.intersection(row))

    def test_all_valid_normal_inputs_match_datetime_and_calendar(self):
        compared = 0
        for case in self.corpus:
            low = tuple(ctypes.c_uint32(word).value for word in case["args"])
            try:
                seconds = datetime_seconds(case["args"])
            except (ValueError, OverflowError):
                continue
            self.assertEqual(scalar(case["args"]), seconds, case["id"])
            self.assertEqual(calendar.timegm(low + (0, 0, 0)), seconds, case["id"])
            compared += 1
        self.assertEqual(compared, 178)

    def test_supported_midnight_and_second60_extensions(self):
        selected = [case for case in self.corpus if case["id"].startswith("extension/")]
        self.assertEqual(len(selected), 8)
        for case in selected:
            year, month, day, hour, minute, second = case["args"]
            normalized = datetime.datetime(year, month, day) + datetime.timedelta(hours=hour, minutes=minute, seconds=second)
            difference = normalized - EPOCH
            self.assertEqual(scalar(case["args"]), difference.days * 86400 + difference.seconds, case["id"])

    def test_leap_rule_4_100_400(self):
        for year in cases.NORMAL_YEARS:
            february = scalar((year, 2, 28, 0, 0, 0))
            march = scalar((year, 3, 1, 0, 0, 0))
            self.assertEqual(march - february, (2 if calendar.isleap(year) else 1) * 86400)

    def test_unsigned_year_zero_is_not_claimed_as_normal_gregorian(self):
        self.assertGreater(scalar((0, 1, 1, 0, 0, 0)), scalar((9999, 12, 31, 23, 59, 59)))
        self.assertEqual(scalar((0, 3, 1, 0, 0, 0)), -62162035200)
        with self.assertRaises(ValueError):
            datetime_seconds((0, 1, 1, 0, 0, 0))

    def test_month_signed32_branch_boundaries(self):
        expected = {0: -2, 1: -1, 2: 0, 3: 1, 0x80000001: 0x7FFFFFFF,
                    0x80000002: -(1 << 31), 0x80000003: -(1 << 31) + 1,
                    reference.U32_MAX: -3}
        months = {case["args"][1] for case in self.corpus}
        for month, converted in expected.items():
            shifted = ctypes.c_uint32(month - 2).value
            self.assertIn(month, months)
            self.assertEqual(reference.signed32(shifted), converted)
            self.assertEqual(ctypes.c_int32(shifted).value, converted)

    def test_high32_aliases_retain_distinct_full_inputs(self):
        selected = [case for case in self.corpus if case["id"].startswith("high32-alias/")]
        self.assertEqual(len(selected), 24)
        for case in selected:
            low = tuple(ctypes.c_uint32(word).value for word in case["args"])
            self.assertNotEqual(low, case["args"])
            self.assertEqual(scalar(low), scalar(case["args"]), case["id"])
        for position in range(6):
            self.assertEqual(sum(case["id"].startswith(f"high32-alias/one-{position}-") for case in selected), 3)

    def test_calendar_sum_wrap_has_explicit_adjacent_witnesses(self):
        for year, month in ((1970, 1), (2000, 3), (0, 1), (reference.U32_MAX, 3)):
            selected = [case for case in self.corpus if case["id"].startswith(f"calendar-sum-wrap/{year}-{month}-")]
            by_day = sorted(selected, key=lambda case: case["args"][2])
            self.assertEqual(len(by_day), 3)
            values = [scalar(case["args"]) for case in by_day]
            self.assertEqual(values[1] - values[0], (1 - (1 << 32)) * 86400)
            self.assertEqual(values[2] - values[1], 86400)

    def test_year365_product_wrap_has_adjacent_witnesses(self):
        for multiplier in (1, 2, 182, 364):
            threshold = (multiplier * (1 << 32) + 364) // 365
            before = scalar((threshold - 1, 3, 1, 0, 0, 0))
            after = scalar((threshold, 3, 1, 0, 0, 0))
            ordinary_days = 365 + int(calendar.isleap(threshold))
            self.assertEqual(after - before, (ordinary_days - (1 << 32)) * 86400)

    def test_month367_product_wrap_has_adjacent_witnesses(self):
        for multiplier in (1, 2, 183, 366):
            rows = [case for case in self.corpus if case["id"].startswith(f"month-product-wrap/{multiplier}-")]
            self.assertEqual(len(rows), 3)
            values = [scalar(case["args"]) for case in rows]
            self.assertLess(values[1] - values[0], -(1 << 28) * 86400)
            self.assertIn(values[2] - values[1], (30 * 86400, 31 * 86400))

    def test_signed64_safety_bound_and_untruncated_higher_units(self):
        self.assertGreaterEqual(reference.MIN_RESULT_BOUND, reference.S64_MIN)
        self.assertLess(reference.MAX_RESULT_BOUND, reference.S64_MAX)
        for case in self.corpus:
            self.assertTrue(reference.MIN_RESULT_BOUND <= scalar(case["args"]) <= reference.MAX_RESULT_BOUND)
        self.assertEqual(scalar((1970, 1, 1, reference.U32_MAX, 0, 0)), reference.U32_MAX * 3600)
        self.assertEqual(scalar((1970, 1, 1, 0, reference.U32_MAX, 0)), reference.U32_MAX * 60)
        self.assertEqual(scalar((1970, 1, 1, 0, 0, reference.U32_MAX)), reference.U32_MAX)

    def test_complete_raw_domain_is_valid_but_python_nonwords_are_rejected(self):
        for bad in (-1, 1 << 64, 1.0, "1", None, True):
            for position in range(6):
                args = [1970, 1, 1, 0, 0, 0]
                args[position] = bad
                with self.assertRaises(ValueError):
                    reference.evaluate(reference.MKTIME64, *args)
        for count in (0, 5, 7):
            with self.assertRaises(ValueError):
                reference.evaluate(reference.MKTIME64, *([0] * count))
        with self.assertRaises(ValueError):
            reference.evaluate("unknown", 1970, 1, 1, 0, 0, 0)

    def test_summary_counts_time_values_without_status_buckets(self):
        summary = cases.corpus_summary()
        row = summary["exports"][reference.MKTIME64]
        self.assertEqual(summary["vectors"], len(self.corpus))
        self.assertEqual(summary["unique_argument_vectors"], len(self.corpus))
        self.assertEqual(row["vectors"], row["negative_seconds"] + row["zero_seconds"] + row["positive_seconds"])
        groups = Counter(case["id"].split("/", 1)[0] for case in self.corpus)
        self.assertEqual(summary["groups"], dict(groups))
        self.assertEqual(groups["random-normal"], cases.RANDOM_NORMAL_VECTORS)
        self.assertEqual(groups["random-u32"], cases.RANDOM_U32_VECTORS)
        self.assertEqual(groups["random-u64"], cases.RANDOM_U64_VECTORS)
        self.assertEqual(summary["vectors_with_high32_arguments"], 91)


if __name__ == "__main__":
    unittest.main()
