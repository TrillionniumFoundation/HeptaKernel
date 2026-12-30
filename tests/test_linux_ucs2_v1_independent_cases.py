#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Model-only checks for the independent native UCS-2 case contract."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_ucs2_v1_independent_cases as independent
import linux_ucs2_v1_cases as scalar
import linux_ucs2_compare_v1_cases as compare


class IndependentUcs2Cases(unittest.TestCase):
    def test_complete_nonzero_domain_and_comparison_sign(self):
        rows = independent.extra_cases()
        self.assertEqual(len(rows), 7)
        self.assertEqual({row["export"] for row in rows}, set(independent.EXPORTS))
        expected_returns = (65535, 65535, 131070, 194431, 194431, 1, independent.MASK64)
        for row, code in zip(rows, expected_returns, strict=True):
            result = independent.expected(row)
            self.assertEqual(result["return_code"], code, row["id"])
            self.assertEqual(result["original_entries"], 1)
            self.assertEqual(result["first_after_hex"], row["first_hex"])
            if row["export"] != independent.AS_UTF8:
                self.assertEqual(result["second_after_hex"], row["second_hex"])

    def test_conversion_all_units_and_complete_enclosing_destination(self):
        row = next(row for row in independent.extra_cases() if row["export"] == independent.AS_UTF8)
        before = bytes.fromhex(row["second_hex"])
        result = independent.expected(row)
        after = bytes.fromhex(result["second_after_hex"])
        start, count = row["second_offset"], result["return_code"]
        self.assertEqual(after[:start], before[:start])
        self.assertEqual(after[start + count], 0)
        self.assertEqual(after[start + count + 1:], before[start + count + 1:])
        decoded = after[start:start + count].decode("utf-8", "surrogatepass")
        self.assertEqual(tuple(map(ord, decoded)), tuple(range(1, 65536)))
        self.assertEqual(len(result["ordered_stores"]), count + 1)
        self.assertEqual(result["ordered_stores"][0]["allocation_offset"], start)
        self.assertEqual(result["ordered_stores"][-1]["allocation_offset"], start + count)

    def test_alias_known_results_and_each_high_count_bit(self):
        specs = independent.extra_alias_specs()
        self.assertEqual(len(specs), 220)
        self.assertEqual(len({row["name"] for row in specs}), 220)
        high_counts = set()
        parities = set()
        for spec in specs:
            row = independent.alias_case(spec)
            result = independent.expected(row)
            self.assertEqual(result["return_code"], int(spec["return_decimal"]), spec["name"])
            self.assertEqual(result["pairs_inspected"], int(spec["pairs_decimal"]))
            self.assertEqual(result["first_after_hex"], spec["backend_hex"])
            self.assertEqual(result["second_after_hex"], spec["backend_hex"])
            parities.add((row["first_offset"] & 1, row["second_offset"] & 1))
            if spec["name"].startswith("byte-overlap-full-count-bit"):
                high_counts.add(row["raw_count"])
                self.assertEqual(result["return_code"], 1)
        self.assertEqual(high_counts, {1 << bit for bit in range(32, 64)})
        self.assertEqual(parities, {(0, 0), (0, 1), (1, 0), (1, 1)})

    def test_agreement_with_frozen_independent_source_models(self):
        common = ("return_code", "first_after_hex", "second_after_hex", "original_entries")
        for module in (scalar, compare):
            for row in (*module.cases(), *module.controls()):
                before = dict(row)
                expected, observed = module.expected(row), independent.expected(row)
                for key in common:
                    self.assertEqual(observed[key], expected[key], (row["id"], key))
                metric = "pairs_inspected" if module is compare else "units_scanned"
                self.assertEqual(observed[metric], expected[metric], row["id"])
                if module is scalar:
                    self.assertEqual(observed["ordered_stores"], expected["ordered_stores"], row["id"])
                self.assertEqual(row, before)
        for spec in compare.alias_specs():
            row = compare.alias_case(spec)
            self.assertEqual(independent.expected(row)["return_code"], int(spec["return_decimal"]))

    def test_required_prescan_failure_preserves_every_destination_byte(self):
        row = independent._case("prescan-refusal", independent.AS_UTF8,
            independent.unit_bytes([2048]), b"\x91\xa7\xa7\xa7\x82", 3,
            b=1, m=3)
        result = independent.expected(row)
        self.assertEqual(result["return_code"], independent.BAD_SHAPE)
        self.assertEqual(result["original_entries"], 0)
        self.assertEqual(result["ordered_stores"], [])
        self.assertEqual(result["second_after_hex"], row["second_hex"])
        row["first_length"] = 1
        row["raw_maxlength"] = 0
        result = independent.expected(row)
        self.assertEqual(result["return_code"], independent.BAD_SHAPE)
        self.assertEqual(result["units_scanned"], 0)
        self.assertEqual(result["second_after_hex"], row["second_hex"])


if __name__ == "__main__":
    unittest.main()
