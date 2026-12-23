"""Pure model/geometry controls; this file never loads native code."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

import linux_time64_values_v1_reference as values
import linux_time64_arithmetic_v1_reference as arithmetic
import linux_time64_readonly_alias_reference as reference
import linux_time64_readonly_alias_cases as cases

MINIMUM, MAXIMUM, BILLION = -(1 << 63), (1 << 63) - 1, 1_000_000_000


def fields(raw):
    return (int.from_bytes(raw[:8], "little", signed=True),
            int.from_bytes(raw[8:16], "little", signed=True))


def encoded(sec, nsec):
    return sec.to_bytes(8, "little", signed=True) + nsec.to_bytes(8, "little", signed=True)


def output(record):
    view = record["geometry"]["views"][2]
    start = view["allocation_offset"]
    return record["groups_after"][1][start:start + view["length"]]


class ReadonlyAliasModels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = list(cases.selected_cases())
        cls.outcomes = [reference.expected(row) for row in cls.rows]

    def test_pinned_models_and_abi_shapes(self):
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(len(reference.check_pins(root)), 5)
        for relative in reference.input_paths():
            self.assertTrue((root / relative).read_bytes())
        contracts = {}
        for name in ("values", "arithmetic"):
            document = json.loads((root / "compatibility" /
                                   f"native-linux-time64-{name}-v1-abi.json").read_bytes())
            for record in document["exports"]:
                contracts[record["name"]] = record
        for entry in reference.ENTRIES:
            contract = contracts[entry]
            self.assertEqual(contract["parameter_codes"], [6, 6, 7])
            self.assertEqual(contract["scalar_register_words"], 6)
            self.assertEqual(contract["effect_mask"], 14)
            self.assertEqual(contract["metadata_contract"], 1)
            self.assertEqual(contract["result_code"], 1)

    def test_unique_cases_and_actual_stimuli(self):
        self.assertEqual(len(self.rows), 1728)
        self.assertEqual(len({row["id"] for row in self.rows}), len(self.rows))
        keys = []
        for row in self.rows:
            keys.append((row["entry"],
                         tuple((g["base_alignment"], g["prefix"], g["payload"], g["suffix"])
                               for g in row["groups"]),
                         tuple((v["group"], v["offset"], v["length"], v["access"])
                               for v in row["views"])))
        self.assertEqual(len(set(keys)), len(keys))
        self.assertEqual({row["entry"] for row in self.rows}, set(reference.ENTRIES))

    def test_python_views_share_one_readonly_physical_root(self):
        for row in self.rows:
            roots, views = reference.materialize(row)
            self.assertIs(views[0].obj, roots[0])
            self.assertIs(views[1].obj, roots[0])
            self.assertIs(views[2].obj, roots[1])
            self.assertTrue(views[0].readonly and views[1].readonly)
            self.assertFalse(views[2].readonly)
            self.assertIsNot(views[0].obj, views[2].obj)
            if len(views[0]):
                with self.assertRaises(TypeError):
                    views[0][0] = 0

    def test_every_view_address_relation_not_just_base_alignment(self):
        observed = set()
        for row in self.rows:
            info = reference.geometry(row)
            words = reference.bindings(row, (0x10000, 0x20000))
            self.assertEqual(len(words), 6)
            for index, view in enumerate(info["views"]):
                base = 0x10000 if view["group"] == 0 else 0x20000
                self.assertEqual(words[2 * index], base + view["allocation_offset"])
                self.assertEqual(words[2 * index + 1], row["views"][index]["length"])
                self.assertEqual(words[2 * index] % 8,
                                 view["address_mod8_if_allocation_aligned8"])
            self.assertEqual(words[2] - words[0], row["nominal_delta"])
            self.assertGreaterEqual(words[4], 0x20000)
            observed.add((row["groups"][0]["base_alignment"],
                          info["views"][0]["address_mod8_if_allocation_aligned8"],
                          info["views"][1]["address_mod8_if_allocation_aligned8"],
                          info["rhs_minus_lhs"]))
        self.assertIn((1, 1, 0, 7), observed)
        self.assertIn((0, 0, 7, 15), observed)
        self.assertIn((1, 2, 1, -1), observed)
        self.assertIn((0, 0, 0, 8), observed)

    def test_complete_physical_roots_guards_and_output_outside_view(self):
        for row, record in zip(self.rows, self.outcomes):
            before, after = record["groups_before"], record["groups_after"]
            self.assertEqual(before[0], after[0])
            self.assertEqual(len(before), 2)
            for index, group in enumerate(row["groups"]):
                self.assertEqual(before[index][:len(group["prefix"])], group["prefix"])
                self.assertEqual(after[index][:len(group["prefix"])], group["prefix"])
                self.assertEqual(before[index][-32:], group["suffix"])
                self.assertEqual(after[index][-32:], group["suffix"])
            view = record["geometry"]["views"][2]
            begin, end = view["allocation_offset"], view["allocation_offset"] + view["length"]
            self.assertEqual(before[1][:begin], after[1][:begin])
            self.assertEqual(before[1][end:], after[1][end:])
            if record["return_u64"] in (values.EINVAL, arithmetic.EOVERFLOW):
                self.assertEqual(before, after)

    def test_exact_alias_compare_and_subtract_independent_facts(self):
        checked = {values.COMPARE: 0, arithmetic.SUB: 0}
        for row, record in zip(self.rows, self.outcomes):
            if row["entry"] not in checked or row["tag"] == "shape":
                continue
            if not record["geometry"]["same_logical_view"]:
                continue
            checked[row["entry"]] += 1
            _, args = reference.materialize(row)
            sec, nsec = fields(args[0])
            if row["entry"] == values.COMPARE:
                if 0 <= nsec < BILLION:
                    self.assertEqual(record["return_u64"], 0)
                    self.assertEqual(output(record), bytes(8))
                else:
                    self.assertEqual(record["return_u64"], values.EINVAL)
            else:
                self.assertEqual(record["return_u64"], 0)
                self.assertEqual(output(record), bytes(16))
        self.assertEqual(checked, {values.COMPARE: 20, arithmetic.SUB: 20})

    def test_exact_alias_additions_from_doubling_not_model_outputs(self):
        checked = 0
        for row, record in zip(self.rows, self.outcomes):
            if row["tag"] == "shape" or row["entry"] not in (values.ADD_SAFE, arithmetic.ADD):
                continue
            if not record["geometry"]["same_logical_view"]:
                continue
            checked += 1
            _, args = reference.materialize(row)
            sec, nsec = fields(args[0])
            if row["entry"] == values.ADD_SAFE:
                if sec < 0 or not 0 <= nsec < BILLION:
                    self.assertEqual(record["return_u64"], values.EINVAL)
                    continue
                seconds = 2 * sec + (2 * nsec) // BILLION
                nanos = (2 * nsec) % BILLION
                if seconds > MAXIMUM:
                    seconds, nanos = MAXIMUM, 0
            else:
                if not (MINIMUM <= 2 * sec <= MAXIMUM and
                        MINIMUM <= 2 * nsec <= MAXIMUM):
                    self.assertEqual(record["return_u64"], arithmetic.EOVERFLOW)
                    continue
                seconds = 2 * sec + (2 * nsec) // BILLION
                nanos = (2 * nsec) % BILLION
                if not MINIMUM <= seconds <= MAXIMUM:
                    self.assertEqual(record["return_u64"], arithmetic.EOVERFLOW)
                    continue
            self.assertEqual(record["return_u64"], 0)
            self.assertEqual(output(record), encoded(seconds, nanos))
        self.assertEqual(checked, 40)

    def test_partial_overlap_success_at_every_offset_and_orientation(self):
        coverage = set()
        for row, record in zip(self.rows, self.outcomes):
            if row["tag"] not in ("zero", "canonical-sparse", "nsec-carry"):
                continue
            delta = row["nominal_delta"]
            self.assertEqual(record["return_u64"], 0)
            self.assertEqual(record["geometry"]["readonly_overlap_bytes"], 16 - abs(delta))
            coverage.add((row["entry"], delta, row["groups"][0]["base_alignment"]))
        required = {(entry, delta, alignment)
                    for entry in reference.ENTRIES
                    for delta in (0, 1, -1, 7, -7, 8, -8, 15, -15)
                    for alignment in (0, 1)}
        self.assertEqual(coverage, required)

    def test_maximum_seconds_plus_one_ns_not_saturated(self):
        selected = [(row, record) for row, record in zip(self.rows, self.outcomes)
                    if row["tag"] == "maximum-second-plus-one-ns"
                    and row["entry"] in (values.ADD_SAFE, arithmetic.ADD)]
        self.assertEqual(len(selected), 8)
        for row, record in selected:
            self.assertEqual(record["geometry"]["readonly_overlap_bytes"], 8)
            self.assertEqual(record["return_u64"], 0)
            self.assertEqual(output(record), encoded(MAXIMUM, 1))

    def test_noncanonical_full_word_and_both_overflow_categories(self):
        expected_failures = {
            ("add-normalization-high", arithmetic.ADD),
            ("add-normalization-low", arithmetic.ADD),
            ("sub-normalization-high", arithmetic.SUB),
            ("sub-normalization-low", arithmetic.SUB),
            ("sub-field-seconds", arithmetic.SUB),
            ("sub-field-nanoseconds", arithmetic.SUB),
        }
        seen = set()
        noncanonical_successes = 0
        for row, record in zip(self.rows, self.outcomes):
            if (row["tag"], row["entry"]) in expected_failures and row["nominal_delta"] == 8:
                self.assertEqual(record["return_u64"], arithmetic.EOVERFLOW)
                seen.add((row["tag"], row["entry"]))
            if row["tag"] == "negative-nsec" and row["nominal_delta"] == 0:
                if row["entry"] in (values.COMPARE, values.ADD_SAFE):
                    self.assertEqual(record["return_u64"], values.EINVAL)
                else:
                    self.assertEqual(record["return_u64"], 0)
                    noncanonical_successes += 1
            if row["tag"] == "nsec-max" and row["nominal_delta"] == 0 and row["entry"] == arithmetic.ADD:
                self.assertEqual(record["return_u64"], arithmetic.EOVERFLOW)
            if row["tag"] == "sec-max" and row["nominal_delta"] == 0 and row["entry"] == arithmetic.ADD:
                self.assertEqual(record["return_u64"], arithmetic.EOVERFLOW)
        self.assertEqual(seen, expected_failures)
        self.assertEqual(noncanonical_successes, 4)

    def test_shape_errors_preserve_all_bytes_before_content_checks(self):
        selected = [(row, record) for row, record in zip(self.rows, self.outcomes)
                    if row["tag"] == "shape"]
        self.assertEqual(len(selected), 864)
        for row, record in selected:
            self.assertEqual(record["return_u64"], values.EINVAL)
            self.assertEqual(record["groups_before"], record["groups_after"])
            self.assertNotEqual(tuple(v["length"] for v in row["views"]),
                                (16, 16, reference.OUTPUT_BYTES[row["entry"]]))
        # Zero-length refusal views remain actual zero length; no hidden byte.
        zero = [row for row, _ in selected if any(v["length"] == 0 for v in row["views"])]
        self.assertTrue(zero)
        for row in zero:
            _, args = reference.materialize(row)
            self.assertEqual(tuple(map(len, args)), tuple(v["length"] for v in row["views"]))

    def test_harness_geometry_rejections_are_not_subject_errno(self):
        base = self.rows[0]
        malformed = []
        row = copy.deepcopy(base); row["groups"][0]["mutable"] = True; malformed.append(row)
        row = copy.deepcopy(base); row["views"][2]["group"] = 0; malformed.append(row)
        row = copy.deepcopy(base); row["views"][0]["offset"] = -1; malformed.append(row)
        row = copy.deepcopy(base); row["views"][1]["length"] = 65; malformed.append(row)
        row = copy.deepcopy(base); row["views"][0]["length"] = True; malformed.append(row)
        row = copy.deepcopy(base); row["groups"][1]["prefix"] = bytes(31); malformed.append(row)
        row = copy.deepcopy(base); row["entry"] = "unknown"; malformed.append(row)
        for row in malformed:
            with self.assertRaises(ValueError):
                reference.expected(row)
        for addresses in ((0x10000, 0x10008), (0x10001, 0x20000),
                          ((1 << 64) - 8, 0x20000), (True, 0x20000)):
            with self.assertRaises(ValueError):
                reference.bindings(base, addresses)

    def test_wire_records_exact_uint64_and_no_case_mutation(self):
        for row in self.rows:
            prior = copy.deepcopy(row)
            record = reference.wire_record(row)
            restored = json.loads(json.dumps(record, sort_keys=True))
            self.assertIs(type(restored["return_u64"]), int)
            self.assertEqual(restored["return_u64"], record["return_u64"])
            self.assertEqual(tuple(bytes.fromhex(raw) for raw in restored["before_hex"]),
                             reference.expected(row)["groups_before"])
            self.assertEqual(tuple(bytes.fromhex(raw) for raw in restored["after_hex"]),
                             reference.expected(row)["groups_after"])
            self.assertEqual(record["execution_kind"], "pure_integer_model_only")
            self.assertEqual(record["return_u64"], reference.expected(row)["return_u64"])
            self.assertEqual(row, prior)
            if record["return_u64"] == values.EINVAL:
                self.assertEqual(record["return_u64"], 18446744073709551594)


if __name__ == "__main__":
    unittest.main(verbosity=2)
