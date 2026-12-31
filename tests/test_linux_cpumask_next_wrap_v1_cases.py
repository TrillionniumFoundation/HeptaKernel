#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source/model contracts only.  No compiler, ctypes, decoder, VM or target."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_cpumask_next_wrap_v1_cases as cases


class CpumaskNextWrapCaseContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Deliberately delayed until tests run; module import generates no cases.
        cls.catalog = cases.cases()

    def row(self, capacity, bits, n, **kwargs):
        return cases.make_case("fixture", capacity,
                               cases.mask_for_bits(capacity, bits),
                               cases.raw_for_signed(n), **kwargs)

    def test_exact_raw_domain_and_signed_low32(self):
        for raw, signed in (
            (0, 0), (cases.U32, -1), (cases.U64, -1),
            (0x80000000, cases.INT_MIN), (0x1234567880000000, cases.INT_MIN),
            (0xFFFFFFFF7FFFFFFF, cases.INT_MAX), (0x1234567800000005, 5),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(cases.normalized_cursor(raw), signed)
        for invalid in (True, False, 1.0, -1, cases.U64 + 1, "1"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    cases.normalized_cursor(invalid)

    def test_offset_zero_preserves_original_early_return(self):
        row = self.row(65, (70,), -1)
        detail = cases.classification(row)
        self.assertEqual(detail["expected_u64"], 65)
        self.assertTrue(detail["c_defined"])
        self.assertEqual(detail["offset_u64"], 0)
        self.assertEqual(detail["reason"], "empty_from_zero")
        self.assertEqual([(r["phase"], r["word_index"]) for r in detail["semantic_word_reads"]],
                         [("first", 0), ("first", 1)])

    def test_first_scan_uses_logical_65_limit(self):
        tail_only = self.row(65, (70,), 63)
        self.assertEqual(cases.model(tail_only), 65)
        self.assertTrue(cases.c_admissible(tail_only))
        self.assertEqual(cases.model(self.row(65, (64, 70), 63)), 64)
        self.assertEqual(cases.classification(tail_only)["first_result_u64"], 65)

    def test_fallback_uses_offset_and_original_word_clamp(self):
        cases_to_check = (
            (70, (70,), 70, "found_wrap"),
            (126, (127,), 65, "empty_after_wrap"),
            (127, (127,), 127, "found_wrap"),
        )
        for n, bits, expected, reason in cases_to_check:
            with self.subTest(n=n):
                row = self.row(65, bits, n)
                detail = cases.classification(row)
                self.assertEqual(detail["expected_u64"], expected)
                self.assertEqual(detail["reason"], reason)
                self.assertTrue(detail["c_defined"])
                self.assertEqual([(r["phase"], r["word_index"])
                                  for r in detail["semantic_word_reads"]],
                                 [("wrap", 0), ("wrap", 1)])

    def test_negative_cursor_preserves_defined_early_hits(self):
        for n in (-2, -3, cases.INT_MIN, cases.INT_MIN + 1):
            with self.subTest(n=n):
                first = cases.classification(self.row(65, (0, 127), n))
                last = cases.classification(self.row(65, (127,), n))
                self.assertTrue(first["c_defined"])
                self.assertTrue(last["c_defined"])
                self.assertEqual(first["expected_u64"], 0)
                self.assertEqual(last["expected_u64"], 127)
                self.assertEqual([r["word_index"] for r in first["semantic_word_reads"]], [0])
                self.assertEqual([r["word_index"] for r in last["semantic_word_reads"]], [0, 1])

    def test_empty_physical_boundary_and_refused_next_word(self):
        for capacity in cases.CONFIGS:
            physical = cases.physical_bytes(capacity) * 8
            for n, expected, defined in (
                (physical - 1, capacity, True),
                (physical, cases.MASK_EXHAUSTED, False),
                (-2, cases.MASK_EXHAUSTED, False),
            ):
                with self.subTest(capacity=capacity, n=n):
                    detail = cases.classification(self.row(capacity, (), n))
                    self.assertEqual(detail["expected_u64"], expected)
                    self.assertIs(detail["c_defined"], defined)
                    if not defined:
                        self.assertEqual(detail["blocked_word_index"], physical // 64)
                        self.assertEqual(len(detail["semantic_word_reads"]), physical // 64)

    def test_suffix_cannot_extend_original_C_object(self):
        suffix = "0100000000000000"
        for capacity in cases.CONFIGS:
            physical = cases.physical_bytes(capacity) * 8
            row = self.row(capacity, (), physical, suffix_hex=suffix)
            detail = cases.classification(row)
            self.assertEqual(row["captured_length"], cases.physical_bytes(capacity) + 8)
            self.assertEqual(detail["expected_u64"], cases.MASK_EXHAUSTED)
            self.assertFalse(detail["c_defined"])
            self.assertEqual(detail["blocked_word_index"], physical // 64)
            safe = self.row(capacity, (physical - 1,), -2, suffix_hex=suffix)
            self.assertEqual(cases.model(safe), physical - 1)
            self.assertTrue(cases.c_admissible(safe))

    def test_INT_MAX_is_refused_before_any_data_read(self):
        for capacity in cases.CONFIGS:
            for high in (0, 1, 0x80000000, cases.U32):
                row = cases.make_case(
                    "max", capacity, cases.mask_for_bits(capacity, (0,)),
                    cases.raw_for_signed(cases.INT_MAX, high),
                )
                detail = cases.classification(row)
                self.assertEqual(detail["expected_u64"], cases.C_INT_OVERFLOW)
                self.assertFalse(detail["c_defined"])
                self.assertIsNone(detail["offset_u64"])
                self.assertEqual(detail["semantic_word_reads"], [])

    def test_shape_refusal_precedes_INT_MAX_and_all_reads(self):
        for capacity in cases.CONFIGS:
            extent = cases.physical_bytes(capacity)
            for captured in (0, 1, extent - 1, cases.MAX_VIEW + 1, cases.U64):
                with self.subTest(capacity=capacity, captured=captured):
                    row = self.row(capacity, (0,), cases.INT_MAX,
                                   captured_length=captured)
                    detail = cases.classification(row)
                    self.assertEqual(detail["expected_u64"], cases.BAD_VIEW)
                    self.assertFalse(detail["c_defined"])
                    self.assertIsNone(detail["normalized_n"])
                    self.assertEqual(detail["semantic_word_reads"], [])

    def test_fixture_geometry_and_metadata_types_are_strict(self):
        base = self.row(64, (0,), 0)
        invalid_inputs = (
            ("raw_n", True), ("raw_n", 0.0),
            ("captured_length", False), ("captured_length", 8.0),
            ("capacity", 64.0), ("mask_hex", "01"), ("mask_hex", "01 " * 8),
            ("mask_hex", "AB" * 8), ("suffix_hex", "GG"),
        )
        for key, value in invalid_inputs:
            with self.subTest(key=key, value=value):
                row = dict(base)
                row[key] = value
                with self.assertRaises(ValueError):
                    cases.classification(row)
        row = dict(base, captured_length=9)
        with self.assertRaises(ValueError):
            cases.classification(row)  # no ninth byte of complete owner retained
        for key, value in (("c_defined", 1), ("expected_u64", 0.0),
                           ("expected_u64", base["expected_u64"] + 1),
                           ("reason", "fabricated"), ("unexpected", 0)):
            row = dict(base)
            row[key] = value
            with self.subTest(key=key, value=value):
                with self.assertRaises(ValueError):
                    cases.validate_case(row)

    def test_every_physical_singleton_has_a_defined_hit_witness(self):
        represented = {capacity: set() for capacity in cases.CONFIGS}
        hit_witnesses = {capacity: set() for capacity in cases.CONFIGS}
        for row in self.catalog:
            if "singleton" not in row["tags"]:
                continue
            word = int.from_bytes(bytes.fromhex(row["mask_hex"]), "little")
            self.assertGreater(word, 0)
            self.assertEqual(word & (word - 1), 0)
            bit = word.bit_length() - 1
            represented[row["capacity"]].add(bit)
            if (row["c_defined"] and row["reason"].startswith("found")
                    and row["expected_u64"] == bit):
                hit_witnesses[row["capacity"]].add(bit)
        for capacity in cases.CONFIGS:
            expected = set(range(cases.physical_bytes(capacity) * 8))
            self.assertEqual(represented[capacity], expected)
            self.assertEqual(hit_witnesses[capacity], expected)

    def test_high32_aliases_keep_distinct_raw_observations(self):
        groups = {}
        raw_values = set()
        for row in self.catalog:
            if "high32-alias" not in row["tags"]:
                continue
            key = row["capacity"], row["mask_hex"], row["raw_n"] & cases.U32
            groups.setdefault(key, []).append(row)
            raw_values.add(row["raw_n"])
        self.assertIn(cases.U64, raw_values)
        self.assertTrue(groups)
        for rows in groups.values():
            self.assertEqual(len({row["raw_n"] for row in rows}), 5)
            self.assertEqual(len({(row["c_defined"], row["expected_u64"], row["reason"])
                                  for row in rows}), 1)

    def test_catalog_is_finite_deterministic_and_canonical(self):
        fresh = cases.cases()
        self.assertEqual(self.catalog, fresh)
        self.assertLessEqual(len(fresh), cases.MAX_CATALOG_ROWS)
        self.assertEqual(len(fresh), len({row["id"] for row in fresh}))
        for row in fresh:
            cases.validate_case(row)
            self.assertEqual(len(bytes.fromhex(row["mask_hex"])),
                             cases.physical_bytes(row["capacity"]))
        document = json.loads(cases.catalog_json())
        self.assertEqual(document["case_count"], len(fresh))
        self.assertEqual(document["cases"], fresh)
        self.assertFalse(document["model_outputs_may_supply_stream_carry"])
        self.assertFalse(document["model_trace_is_actual_observation"])
        self.assertEqual(document["native_calls"], 0)
        self.assertEqual(document["compiler_calls"], 0)
        self.assertEqual(document["full_linux_acceptance"], "HOLD")

    def test_all_incorrect_variants_have_explicit_witnesses(self):
        witnesses = cases.control_witnesses()
        self.assertEqual(set(witnesses), set(cases.variants()) - {"correct"})
        by_id = {row["id"]: row for row in self.catalog}
        for name, witness in witnesses.items():
            row = witness["case"]
            self.assertEqual(by_id[row["id"]], row)
            self.assertTrue(row["c_defined"])
            self.assertNotEqual(witness["wrong_expected_u64"], row["expected_u64"])
            self.assertTrue(witness["requires_actual_incorrect_target_observation"])
        wide = witnesses["upper_result"]
        self.assertGreater(wide["wrong_expected_u64"], cases.U32)
        self.assertEqual(wide["wrong_expected_u64"] & cases.U32,
                         wide["case"]["expected_u64"])

    def test_stream_protocol_uses_separate_actual_full_returns(self):
        seed = cases.stream_seeds()[0]
        h0 = cases.materialize_stream_step(seed, 0, side="hia")
        c0 = cases.materialize_stream_step(seed, 0, side="c")
        self.assertEqual(h0["raw_n"], seed["initial_raw_n"])
        self.assertEqual(c0["raw_n"], seed["initial_raw_n"])
        wide_hia = 0xABCDEF0100000005
        # Synthetic protocol fixture, deliberately not claimed as target output.
        hp = cases.carry_record(seed, 0, wide_hia, "hia")
        cp = cases.carry_record(seed, 0, 1, "c")
        h1 = cases.materialize_stream_step(seed, 1, side="hia", previous=hp)
        c1 = cases.materialize_stream_step(seed, 1, side="c", previous=cp)
        self.assertEqual(h1["raw_n"], wide_hia)
        self.assertEqual(c1["raw_n"], 1)
        self.assertNotEqual(h1["raw_n"], c1["raw_n"])
        self.assertEqual(hp["actual_return_u64"], wide_hia)
        cases.validate_case(h1)
        cases.validate_case(c1)
        for current in cases.stream_seeds():
            for side in ("hia", "c"):
                row = cases.materialize_stream_step(current, 0, side=side)
                self.assertTrue(row["c_defined"])
                self.assertEqual(row["raw_n"], current["initial_raw_n"])

    def test_stream_rejects_missing_cross_side_cross_session_or_stale_carry(self):
        seed, other = cases.stream_seeds()[:2]
        prior = cases.carry_record(seed, 0, 0, "hia")
        bad = []
        for key, value in (
            ("side", "c"), ("stream_id", other["id"]),
            ("step_index", 1), ("step_index", False),
            ("actual_return_u64", False), ("actual_return_u64", 0.0),
        ):
            changed = dict(prior)
            changed[key] = value
            bad.append(changed)
        bad.extend((None, dict(prior, extra=1)))
        for previous in bad:
            with self.subTest(previous=previous):
                with self.assertRaises(ValueError):
                    cases.materialize_stream_step(seed, 1, side="hia", previous=previous)
        with self.assertRaises(ValueError):
            cases.materialize_stream_step(seed, 0, side="hia", previous=prior)
        with self.assertRaises(ValueError):
            cases.carry_record(seed, 0, 1 << 32, "c")
        self.assertEqual(cases.carry_record(seed, 0, cases.U64, "hia")["actual_return_u64"],
                         cases.U64)

    def test_override_retains_raw_input_and_never_supplies_carry(self):
        row = self.row(64, (5,), -1)
        before = copy.deepcopy(row)
        raw = 0x76543210FFFFFFFE
        detail = cases.classification(row, raw_n_override=raw)
        self.assertEqual(row, before)
        self.assertEqual(detail["raw_n"], raw)
        self.assertEqual(detail["normalized_n"], -2)
        self.assertEqual(detail["expected_u64"], 5)
        with self.assertRaises(ValueError):
            cases.model(row, raw_n_override=True)
        with self.assertRaises(ValueError):
            cases.model(dict(row, raw_n=False), raw_n_override=raw)

    def test_source_ABI_agrees_on_refusals_and_physical_arguments(self):
        path = ROOT / "compatibility/native-linux-cpumask-next-wrap-v1-abi.json"
        abi = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(abi["physical_argument_words"], [3, 3])
        self.assertEqual(abi["minimum_capture_bytes"], [8, 16])
        self.assertEqual(abi["maximum_capture_bytes"], cases.MAX_VIEW)
        self.assertEqual(abi["refusal_u64"], {
            "bad_view": cases.BAD_VIEW,
            "c_int_overflow": cases.C_INT_OVERFLOW,
            "original_physical_mask_exhausted": cases.MASK_EXHAUSTED,
        })
        self.assertEqual(set(abi["exports"]), set(cases.ENTRIES.values()))
        self.assertEqual(abi["original_C_result"], "unsigned int32")
        self.assertFalse(abi["view_extension_for_out_of_bounds_C"])


if __name__ == "__main__":
    unittest.main()
