# SPDX-License-Identifier: LGPL-2.0-or-later
"""New timeconv source/model contracts; never native or original-C evidence."""
from __future__ import annotations

import argparse
import copy
import datetime
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))
import author_linux_timeconv_v1 as author
import linux_timeconv_v1_cases as catalog
import linux_timeconv_v1_text as text_vm

VM_COUNTS = {"calls": 0, "steps": 0, "stores": 0}


def decoded_fields(raw, offset):
    return {name: int.from_bytes(raw[offset + at:offset + at + width], "little", signed=True)
            for name, at, width in catalog.FIELDS}


def independent_first_day(year):
    previous = year - 1
    return 365 * previous + previous // 4 - previous // 100 + previous // 400 - 719162


def independent_month_lengths(year):
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    return (31, 28 + int(leap), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


class TimeconvSourceModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "src/linux_timeconv_v1.hepta").read_text()
        cls.program = text_vm.Program(cls.source)
        cls.ordinary = list(catalog.cases())

    def observe(self, row, program=None):
        observed = (self.program if program is None else program).observe(row)
        VM_COUNTS["calls"] += 1
        VM_COUNTS["steps"] += observed["source_vm_steps"]
        VM_COUNTS["stores"] += len(observed["source_vm_stores"])
        self.assertEqual(observed["kind"], "PYTHON_SOURCE_VM_ONLY")
        self.assertEqual(observed["C_target_calls"], 0)
        self.assertEqual(observed["HIA_native_calls"], 0)
        self.assertEqual(observed["compiler_processes"], 0)
        self.assertEqual(observed["guest_executions"], 0)
        return observed

    def assert_vm_model(self, row, program=None, expected=None):
        expected = catalog.model(row) if expected is None else expected
        observed = self.observe(row, program)
        self.assertIs(type(observed["return_u64"]), int)
        self.assertEqual(observed["return_u64"], expected["return_u64"], row["id"])
        self.assertEqual(observed["roots_after_hex"], expected["roots_after_hex"], row["id"])
        return observed

    def test_known_calendar_outputs_including_year_zero(self):
        # Exact seconds are independent fixed witnesses, not made by civil_days.
        known = (
            (0, 1970, 1, 1, 0, 0, 0, 4, 0),
            (-1, 1969, 12, 31, 23, 59, 59, 3, 364),
            (-86400, 1969, 12, 31, 0, 0, 0, 3, 364),
            (951782400, 2000, 2, 29, 0, 0, 0, 2, 59),
            (-2203891200, 1900, 3, 1, 0, 0, 0, 4, 59),
            (-62167219200, 0, 1, 1, 0, 0, 0, 6, 0),
            (-62135596800, 1, 1, 1, 0, 0, 0, 1, 0),
            (-59011459200, 100, 1, 1, 0, 0, 0, 5, 0),
            (-49544438400, 400, 1, 1, 0, 0, 0, 6, 0),
        )
        for seconds, year, month, day, hour, minute, second, weekday, yday in known:
            expected = dict(zip(
                ("tm_year", "tm_mon", "tm_mday", "tm_hour", "tm_min", "tm_sec", "tm_wday", "tm_yday"),
                (year - 1900, month - 1, day, hour, minute, second, weekday, yday),
            ))
            self.assertEqual(catalog.calendar_fields(seconds, 0), expected, seconds)

    def test_every_day_of_a_complete_gregorian_400_year_cycle(self):
        first = datetime.date(1600, 1, 1)
        epoch = datetime.date(1970, 1, 1)
        for index in range(146097):
            date = first + datetime.timedelta(days=index)
            seconds = (date - epoch).days * 86400
            observed = catalog.calendar_fields(seconds, 0)
            self.assertEqual(
                (observed["tm_year"] + 1900, observed["tm_mon"] + 1, observed["tm_mday"]),
                (date.year, date.month, date.day),
            )
            self.assertEqual(observed["tm_wday"], (date.weekday() + 1) % 7)
            self.assertEqual(observed["tm_yday"], (date - datetime.date(date.year, 1, 1)).days)


    def test_every_planned_date_against_january_based_ordinal_bounds(self):
        for row in self.ordinary:
            outcome = catalog.model(row)
            if not outcome["admitted"]:
                continue
            fields = outcome["calendar_fields"]
            seconds = catalog.signed64(row["raw_seconds"])
            offset = catalog.signed32(row["raw_offset"])
            days, remainder = divmod(seconds + offset, 86400)
            year = fields["tm_year"] + 1900
            month_lengths = independent_month_lengths(year)
            self.assertLessEqual(independent_first_day(year), days, row["id"])
            self.assertLess(days, independent_first_day(year + 1), row["id"])
            self.assertEqual(fields["tm_yday"], days - independent_first_day(year), row["id"])
            self.assertEqual(fields["tm_yday"],
                             sum(month_lengths[:fields["tm_mon"]]) + fields["tm_mday"] - 1,
                             row["id"])
            self.assertTrue(0 <= fields["tm_mon"] < 12, row["id"])
            self.assertTrue(1 <= fields["tm_mday"] <= month_lengths[fields["tm_mon"]], row["id"])
            self.assertEqual(3600 * fields["tm_hour"] + 60 * fields["tm_min"] + fields["tm_sec"],
                             remainder, row["id"])
            self.assertEqual(fields["tm_wday"], (days + 4) % 7, row["id"])

    def test_complete_u64_carriers_and_wide_years_remain_visible(self):
        negative = catalog.model(catalog.case("minimum", -(1 << 63), -(1 << 31)))
        positive = catalog.model(catalog.case("maximum", (1 << 63) - 1, (1 << 31) - 1))
        self.assertLess(negative["calendar_fields"]["tm_year"], -(1 << 31))
        self.assertGreater(positive["calendar_fields"]["tm_year"], (1 << 31) - 1)
        for result in (negative, positive):
            actual = bytes.fromhex(result["roots_after_hex"][0])
            self.assertEqual(int.from_bytes(actual[24:32], "little", signed=True),
                             result["calendar_fields"]["tm_year"])
        self.assertEqual(catalog.signed64(1 << 63), -(1 << 63))
        self.assertEqual(catalog.signed64(catalog.MASK), -1)

    def test_high_offset_words_only_change_the_recorded_raw_argument(self):
        for low in (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF):
            baseline = catalog.case("base", -86401, low)
            expected = catalog.model(baseline)
            for high in (1, 0x80000000, 0xFFFFFFFF):
                row = catalog.case("high", -86401, (high << 32) | low)
                outcome = catalog.model(row)
                self.assertNotEqual(row["raw_offset"], baseline["raw_offset"])
                self.assertEqual(outcome["roots_after_hex"], expected["roots_after_hex"])
                self.assertEqual(outcome["original_c_scalar_args"], expected["original_c_scalar_args"])

    def test_full_owner_atomic_refusal(self):
        refused = 0
        for row in self.ordinary + list(catalog.protected_cases()):
            result = catalog.model(row)
            if result["admitted"]:
                continue
            refused += 1
            self.assertEqual(result["return_u64"], catalog.BAD)
            self.assertEqual(result["roots_after_hex"], row["roots_hex"])
            self.assertEqual(result["original_c_roots_after_hex"], row["roots_hex"])
            self.assertFalse(result["original_c_admitted"])
            self.assertIsNone(result["original_c_scalar_args"])
            self.assertIsNone(result["original_c_return"])
        self.assertEqual(refused, 61)

    def test_only_eight_fields_change_not_padding_or_root_tail(self):
        for row in self.ordinary:
            outcome = catalog.model(row)
            if not outcome["admitted"]:
                continue
            before = bytes.fromhex(row["roots_hex"][0])
            after = bytes.fromhex(outcome["roots_after_hex"][0])
            start = row["views"][0]["offset"]
            allowed = {start + at + j for _, at, size in catalog.FIELDS for j in range(size)}
            self.assertEqual(len(allowed), 36)
            self.assertEqual(len(before), len(after))
            self.assertTrue(all(a == b or i in allowed
                                for i, (a, b) in enumerate(zip(before, after, strict=True))), row["id"])
            self.assertEqual(after[start + 20:start + 24], before[start + 20:start + 24])
            self.assertEqual(decoded_fields(after, start), outcome["calendar_fields"])
            self.assertIsNone(outcome["original_c_return"])

    def test_null_pointer_catalog_is_metadata_only_and_always_refuses(self):
        rows = list(catalog.raw_pointer_cases())
        self.assertEqual(len(rows), 24)
        for row in rows:
            self.assertNotIn("roots_hex", row)
            outcome = catalog.model(row)
            self.assertEqual(outcome["return_u64"], catalog.BAD)
            self.assertFalse(outcome["original_c_admitted"])
            self.assertIsNone(outcome["roots_after_hex"])
        bad = copy.deepcopy(rows[0])
        bad["lengths"] = [40]
        with self.assertRaises(ValueError):
            catalog.model(bad)

    def test_exact_integer_types_and_real_view_bounds(self):
        for field in catalog.SCALAR_FIELDS:
            for bad in (True, False, 0.0, -1, 1 << 64):
                row = catalog.case("malformed")
                row[field] = bad
                with self.assertRaises(ValueError):
                    catalog.model(row)
        for mutation in ({"root": False}, {"offset": -1}, {"length": 1000}):
            row = catalog.case("bad-view")
            row["views"][0].update(mutation)
            with self.assertRaises(ValueError):
                catalog.model(row)
        self.assertTrue(catalog.admission((1 << 63) - 1))
        self.assertFalse(catalog.admission(1 << 63))
        self.assertFalse(catalog.admission(39))


    def test_retained_history_has_separate_synthetic_padding_on_both_sides(self):
        rows = list(catalog.persistent_cases())
        self.assertEqual(len(rows), 12)
        h_roots = list(rows[0]["roots_hex"])
        c_bytes = bytearray.fromhex(h_roots[0])
        c_bytes[23:27] = bytes.fromhex("d1d2d3d4")
        c_roots = [bytes(c_bytes).hex()]
        differences, transitions, assignments, refusals = 0, 0, 0, 0
        for step, row in enumerate(rows):
            h_roots = catalog.updated_roots(h_roots, row["caller_updates"])
            c_roots = catalog.updated_roots(c_roots, row["caller_updates"])
            assignments += len(row["caller_updates"])
            self.assertEqual(row["retained_step"], step)
            self.assertEqual(row["roots_hex"], h_roots)
            h_row, c_row = copy.deepcopy(row), copy.deepcopy(row)
            h_row["roots_hex"], c_row["roots_hex"] = h_roots, c_roots
            h_model, c_model = catalog.model(h_row), catalog.model(c_row)
            self.assertEqual(h_model["calendar_fields"], c_model["calendar_fields"])
            refusals += not h_model["admitted"]
            h_roots, c_roots = h_model["roots_after_hex"], c_model["original_c_roots_after_hex"]
            differences += h_roots != c_roots
            transitions += step != 0
        self.assertEqual(transitions, 11)
        self.assertEqual(assignments, 6)
        self.assertEqual(refusals, 2)
        self.assertGreater(differences, 0)

    def test_source_cfg_abi_and_every_returning_control(self):
        abi = json.loads((ROOT / "compatibility/native-linux-timeconv-v1-abi.json").read_text())
        self.assertEqual(abi, author.abi())
        self.assertEqual(self.source, author.source())
        self.assertEqual(hashlib.sha256(self.source.encode()).hexdigest(), abi["source_identity"]["sha256"])
        self.assertEqual(abi["exports"][0]["parameter_codes"], [7, 1, 1])
        self.assertEqual(abi["exports"][0]["scalar_register_words"], 4)
        self.assertEqual(abi["c_reference"]["result"], "void")
        self.assertEqual(abi["output"]["preserved_padding"], [[20, 24]])
        correct_shape = author.structure(self.source)
        self.assertEqual((correct_shape["functions"], correct_shape["blocks"]), (9, 38))
        variants = list(catalog.variants(self.source))
        self.assertEqual(len(variants), 11)
        self.assertEqual(len({source for _, source, _ in variants}), 11)
        for name, source, witness in variants:
            shape = author.structure(source)
            self.assertEqual((shape["functions"], shape["blocks"]), (9, 38), name)
            correct = catalog.model(witness)
            wrong = catalog.incorrect_outcome(name, witness)
            self.assertNotEqual((correct["return_u64"], correct["roots_after_hex"]),
                                (wrong["return_u64"], wrong["roots_after_hex"]), name)
            for field in ("original_c_admitted", "original_c_return",
                          "original_c_scalar_args", "original_c_roots_after_hex"):
                self.assertEqual(wrong[field], correct[field], (name, field))

    def test_complete_ordered_plan_has_no_silent_case_deduplication(self):
        ordinary = self.ordinary
        protected = list(catalog.protected_cases())
        raw = list(catalog.raw_pointer_cases())
        retained = list(catalog.persistent_cases())
        variants = list(catalog.variants(self.source))
        self.assertEqual((len(ordinary), len(protected), len(raw), len(retained), len(variants)),
                         (10875, 35, 24, 12, 11))
        rows = ordinary + protected + raw + retained + [row for _, _, row in variants]
        self.assertEqual(len(rows), 10957)
        self.assertEqual(len({row["id"] for row in rows}), len(rows))
        self.assertEqual(sum(catalog.model(row)["original_c_admitted"] for row in rows), 10870)
        self.assertEqual(len({row["raw_offset"] for row in ordinary if row["id"].startswith("offset-high32-")}), 18)
        for path in catalog.source_paths():
            self.assertTrue(path.is_file(), str(path))

    def test_source_vm_known_dates_and_extreme_signed_carry_boundaries(self):
        pairs = (
            (-(1 << 63), -(1 << 31)), (-(1 << 63), 0), (-(1 << 63), (1 << 31) - 1),
            ((1 << 63) - 1, -(1 << 31)), ((1 << 63) - 1, 0), ((1 << 63) - 1, (1 << 31) - 1),
            (-86401, -1), (-86400, 0), (-86399, -1), (-1, 0), (0, 0),
            (0, -1), (0, -(1 << 31)), (0, (1 << 31) - 1), (86400, -1),
            (-11 * 86400, 0), (-18 * 86400, 0), (-25 * 86400, 0),
            (-62167219200, 0), (-62135596800, 0), (-59011459200, 0),
            (-49544438400, 0), (-2203891200, 0), (951782400, 0),
        )
        for index, (seconds, offset) in enumerate(pairs):
            row = catalog.case("source-vm-edge-%02d" % index, seconds, offset,
                               view_offset=index % 8)
            actual = self.assert_vm_model(row)
            self.assertEqual(len(actual["source_vm_stores"]), 36)

    def test_source_vm_uses_low32_offset_for_every_high_word(self):
        for low in (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
            for high in (1, 0xFFFFFFFF):
                row = catalog.case("source-vm-offset-%08x-%08x" % (high, low),
                                   -86401, (high << 32) | low)
                self.assert_vm_model(row)

    def test_source_vm_all_alignment_phases_preserve_padding(self):
        for phase in range(8):
            row = catalog.case("source-vm-phase-%d" % phase, (1 << 63) - 1,
                               0xFFFFFFFF80000000, length=48, view_offset=phase)
            actual = self.assert_vm_model(row)
            before = bytes.fromhex(row["roots_hex"][0])
            after = bytes.fromhex(actual["roots_after_hex"][0])
            self.assertEqual(before[phase + 20:phase + 24], after[phase + 20:phase + 24])
            self.assertEqual(before[phase + 40:], after[phase + 40:])


    def test_source_vm_guard_shapes_and_null_metadata(self):
        for row in list(catalog.protected_cases()) + list(catalog.raw_pointer_cases()):
            observed = self.assert_vm_model(row)
            if not catalog.model(row)["admitted"]:
                self.assertEqual(observed["source_vm_stores"], [])

    def test_all_returning_wrong_source_witnesses_in_the_source_vm(self):
        for name, source, witness in catalog.variants(self.source):
            observed = self.assert_vm_model(
                witness, text_vm.Program(source), catalog.incorrect_outcome(name, witness),
            )
            if name == "status-plus-u32":
                self.assertEqual(observed["return_u64"], 4294967296)
                self.assertNotEqual(observed["return_u64"], 0)
            if name == "rejects-exact40":
                self.assertEqual(observed["source_vm_stores"], [])
                self.assertTrue(catalog.model(witness)["original_c_admitted"])

    def test_source_vm_retained_owner_continuity(self):
        previous = None
        for row in catalog.persistent_cases():
            before = (list(row["roots_hex"]) if previous is None else
                      catalog.updated_roots(previous, row["caller_updates"]))
            self.assertEqual(before, row["roots_hex"])
            actual_row = copy.deepcopy(row)
            actual_row["roots_hex"] = before
            observed = self.assert_vm_model(actual_row)
            previous = observed["roots_after_hex"]

    def test_source_vm_fuel_types_and_checked_shifts_fail_closed(self):
        row = catalog.case("source-vm-invalid")
        with self.assertRaisesRegex(text_vm.SourceError, "fuel"):
            self.program.observe(row, fuel=1)
        malformed = self.source.replace(
            '  minimum:usize = const() {"value":40}',
            '  minimum:usize = const() {"value":true}', 1,
        )
        with self.assertRaises(text_vm.SourceError):
            text_vm.Program(malformed).observe(row)
        malformed = self.source.replace(
            '  shift_0:u64 = const() {"value":0}',
            '  shift_0:u64 = const() {"value":64}', 1,
        )
        with self.assertRaisesRegex(text_vm.SourceError, "shift"):
            text_vm.Program(malformed).observe(row)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TimeconvSourceModelTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = {
        "schema": "heptakernel.native-linux-timeconv-v1-source-model-tests.v1",
        "status": "PASS" if result.wasSuccessful() else "FAIL",
        "scope": "NEW_PYTHON_MODEL_AND_TYPED_HIA_SOURCE_VM_ONLY",
        "tests": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "source_vm_completed_observations": VM_COUNTS["calls"],
        "source_vm_completed_observation_steps": VM_COUNTS["steps"],
        "source_vm_completed_observation_byte_stores": VM_COUNTS["stores"],
        "negative_vm_fuel_type_shift_checks_are_tests_not_native": True,
        "original_C_target_calls": 0, "native_HIA_target_calls": 0,
        "compiler_processes": 0, "decoder_processes": 0, "guest_executions": 0,
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
    }
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
