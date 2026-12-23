#!/usr/bin/env python3
"""Pure-data rejection controls. Synthetic addresses are never native evidence."""
from __future__ import annotations

import contextlib
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_time64_native_alias as alias


def synthetic(case, index):
    expected = alias.reference.expected(case)
    return alias.observation(case, index, (0x100000, 0x200000), expected["groups_before"],
                             expected["groups_after"], expected["return_u64"])


def journal_for(observations):
    rows = []
    for index, observed in enumerate(observations):
        base = {"token": index, "kind": "subject", "phase": "run:" + observed["family"]}
        rows.append({**base, "event": "attempted", "details": alias.prestate(observed)})
        rows.append({**base, "event": "returned", "details": {"return_u64": observed["return_u64"]}})
    return rows


class NativeReadonlyAliasControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with alias.native.no_execution():
            cls.rows = alias.selected_cases()
            cls.observations = [synthetic(case, index) for index, case in enumerate(cls.rows)]
            cls.models = [alias.reference.wire_record(case) for case in cls.rows]
            cls.journal = journal_for(cls.observations)

    def setUp(self):
        self.barriers = contextlib.ExitStack()
        self.addCleanup(self.barriers.close)
        self.barriers.enter_context(alias.native.no_execution())
        for module, attribute in ((alias.native, "build"), (alias.native, "loaded_exports"),
                                  (alias.native, "run_command"), (alias.native.linking, "gate_call"),
                                  (alias.ctypes, "CDLL"), (alias.ctypes, "create_string_buffer"),
                                  (alias.subprocess, "run"), (alias.subprocess, "Popen")):
            self.barriers.enter_context(mock.patch.object(module, attribute,
                side_effect=AssertionError("pure-data control attempted execution: " + attribute)))

    def index(self, predicate):
        return next(index for index, case in enumerate(self.rows) if predicate(case, self.observations[index]))

    def reject(self, observed, index=0):
        with self.assertRaises((AssertionError, ValueError)):
            alias.validate_observation(self.rows[index], index, observed)

    def check_set(self, observations=None, journal=None, models=None):
        return alias.validate_observations(self.rows, self.observations if observations is None else observations,
                                          self.journal if journal is None else journal,
                                          self.models if models is None else models)

    def test_all_1728_complete_oracle_observations_pass_without_execution(self):
        result = self.check_set()
        self.assertEqual(result["verified_subject_calls"], 1728)
        self.assertEqual(result["complete_before_after_root_bytes_compared"], 898560)
        self.assertEqual([row["calls"] for row in result["calls_by_export"].values()], [432] * 4)
        self.assertEqual(sum(row["successes"] for row in result["calls_by_export"].values()), 524)
        self.assertEqual(sum(row["EINVAL"] for row in result["calls_by_export"].values()), 1114)
        self.assertEqual(sum(row["EOVERFLOW"] for row in result["calls_by_export"].values()), 90)

    def test_json_roundtrip_preserves_exact_observation_data(self):
        for index in (0, 431, 863, 864, 1295, 1727):
            alias.validate_observation(self.rows[index], index,
                                       json.loads(json.dumps(self.observations[index])))

    def test_exact_and_partial_aliases_have_one_input_root(self):
        relations = set()
        for case, observed in zip(self.rows, self.observations):
            left, right, output = observed["views"]
            self.assertEqual((left["group"], right["group"], output["group"]), (0, 0, 1))
            self.assertEqual(right["address"] - left["address"], case["nominal_delta"])
            relations.add((left["address_mod8"], right["address_mod8"], case["nominal_delta"]))
        self.assertIn((1, 0, 7), relations)
        self.assertIn((0, 0, 8), relations)
        self.assertIn((2, 1, -1), relations)

    def test_wrong_identity_result_and_scalar_type_are_rejected(self):
        for key, value in (("id", "invented"), ("entry", "invented"), ("family", "timeval"),
                           ("case_index", 1), ("case_index", False), ("tag", "invented"),
                           ("return_u64", 17), ("return_u64", False), ("return_u64", -1),
                           ("return_u64", 1 << 64), ("nominal_delta", 1)):
            observed = copy.deepcopy(self.observations[0])
            observed[key] = value
            with self.subTest(key=key, value=value):
                self.reject(observed)

    def test_every_pointer_and_length_word_is_bound(self):
        for argument in range(6):
            for value in (-1, True, 1 << 64, self.observations[0]["scalar_arguments"][argument] + 1):
                observed = copy.deepcopy(self.observations[0])
                observed["scalar_arguments"][argument] = value
                with self.subTest(argument=argument, value=value):
                    self.reject(observed)

    def test_wrong_view_mapping_length_access_and_alignment_are_rejected(self):
        for index in range(3):
            for key, value in (("group", 1 if index < 2 else 0), ("group_id", "invented"),
                               ("length", 999), ("payload_offset", 63), ("allocation_offset", 0),
                               ("argument_index", 9), ("access", "write" if index < 2 else "read"),
                               ("address", 0), ("address_mod8", 7),
                               ("address_mod8_if_allocation_aligned8", 7)):
                observed = copy.deepcopy(self.observations[0])
                observed["views"][index][key] = value
                with self.subTest(index=index, key=key):
                    self.reject(observed)

    def test_consistently_changed_shape_still_differs_from_published_case(self):
        observed = copy.deepcopy(self.observations[0])
        observed["views"][0]["length"] = 15
        observed["scalar_arguments"][1] = 15
        self.reject(observed)

    def test_reversed_partial_alias_mapping_cannot_keep_the_case_identity(self):
        index = self.index(lambda case, _: case["nominal_delta"] == 7)
        observed = copy.deepcopy(self.observations[index])
        observed["scalar_arguments"][0], observed["scalar_arguments"][2] = (
            observed["scalar_arguments"][2], observed["scalar_arguments"][0])
        observed["views"][0], observed["views"][1] = observed["views"][1], observed["views"][0]
        self.reject(observed, index)

    def test_missing_extra_duplicate_and_reordered_roots_are_rejected(self):
        for action in (lambda roots: roots.pop(), lambda roots: roots.pop(0),
                       lambda roots: roots.append(copy.deepcopy(roots[0])),
                       lambda roots: roots.__setitem__(1, copy.deepcopy(roots[0])),
                       lambda roots: roots.reverse()):
            observed = copy.deepcopy(self.observations[0])
            action(observed["roots"])
            self.reject(observed)

    def test_shared_or_partially_overlapping_output_allocation_is_rejected(self):
        for displacement in (0, 8, 120, -8):
            observed = copy.deepcopy(self.observations[0])
            observed["roots"][1]["allocation_address"] = observed["roots"][0]["allocation_address"] + displacement
            self.reject(observed)

    def test_zero_unaligned_overflow_and_boolean_root_bases_are_rejected(self):
        for index in range(2):
            for address in (0, True, -8, 0x100001, (1 << 64) - 8, 1 << 64):
                observed = copy.deepcopy(self.observations[0])
                observed["roots"][index]["allocation_address"] = address
                with self.subTest(index=index, address=address):
                    self.reject(observed)

    def test_root_lengths_ownership_alignment_and_payload_base_are_bound(self):
        for index in range(2):
            for key in ("allocation_bytes", "payload_address", "base_alignment", "prefix_bytes",
                        "payload_bytes", "suffix_bytes", "index"):
                observed = copy.deepcopy(self.observations[0])
                observed["roots"][index][key] += 1
                with self.subTest(index=index, key=key):
                    self.reject(observed)
            observed = copy.deepcopy(self.observations[0])
            observed["roots"][index]["mutable"] = not observed["roots"][index]["mutable"]
            self.reject(observed)

    def test_every_physical_byte_before_and_after_is_compared(self):
        original = self.observations[0]
        for root_index in range(2):
            for field in ("before_hex", "after_hex"):
                raw = bytes.fromhex(original["roots"][root_index][field])
                for offset in range(len(raw)):
                    observed = copy.deepcopy(original)
                    altered = bytearray(raw)
                    altered[offset] ^= 1
                    observed["roots"][root_index][field] = altered.hex()
                    with self.subTest(root=root_index, field=field, offset=offset):
                        self.reject(observed)

    def test_truncated_or_extra_physical_bytes_are_rejected(self):
        for root_index in range(2):
            for field in ("before_hex", "after_hex"):
                for extend in (False, True):
                    observed = copy.deepcopy(self.observations[0])
                    raw = observed["roots"][root_index][field]
                    observed["roots"][root_index][field] = raw + "00" if extend else raw[:-2]
                    self.reject(observed)

    def test_einval_and_eoverflow_preserve_both_whole_roots(self):
        for result in (alias.reference.values.EINVAL, alias.reference.arithmetic.EOVERFLOW):
            index = self.index(lambda case, observed: observed["return_u64"] == result)
            for root in self.observations[index]["roots"]:
                self.assertEqual(root["before_hex"], root["after_hex"])
            for root_index in range(2):
                observed = copy.deepcopy(self.observations[index])
                altered = bytearray.fromhex(observed["roots"][root_index]["after_hex"])
                altered[observed["views"][2 if root_index else 0]["allocation_offset"]] ^= 1
                observed["roots"][root_index]["after_hex"] = altered.hex()
                self.reject(observed, index)

    def test_bad_shape_views_are_resident_and_zero_lengths_are_retained(self):
        seen = set()
        for case, observed in zip(self.rows, self.observations):
            if case["tag"] != "shape":
                continue
            for index, view in enumerate(observed["views"]):
                root = observed["roots"][view["group"]]
                self.assertLessEqual(view["payload_offset"] + view["length"], root["payload_bytes"])
                self.assertEqual(observed["scalar_arguments"][2 * index + 1], view["length"])
                seen.add(view["length"])
        self.assertTrue({0, 15, 17, 32}.issubset(seen))

    def test_negative_comparison_output_data_is_separate_from_return_status(self):
        index = self.index(lambda case, observed: case["entry"] == alias.reference.values.COMPARE and
                           case["tag"] == "data-minus-errno" and observed["return_u64"] == 0 and
                           int.from_bytes(bytes.fromhex(observed["roots"][1]["after_hex"])
                               [observed["views"][2]["allocation_offset"]:observed["views"][2]["allocation_offset"] + 8],
                               "little", signed=True) == -1)
        observed = copy.deepcopy(self.observations[index])
        observed["return_u64"] = alias.reference.values.EINVAL
        self.reject(observed, index)

    def test_omitted_duplicated_and_reordered_observations_are_rejected(self):
        for changed in (self.observations[:-1], self.observations + self.observations[:1],
                        [self.observations[1], self.observations[1], *self.observations[2:]],
                        [self.observations[1], self.observations[0], *self.observations[2:]]):
            with self.assertRaises(AssertionError):
                self.check_set(observations=changed)

    def test_omitted_duplicated_and_altered_frozen_cases_are_rejected(self):
        for changed in (self.models[:-1], self.models + self.models[:1],
                        [self.models[1], self.models[1], *self.models[2:]]):
            with self.assertRaises(AssertionError):
                self.check_set(models=changed)
        changed = copy.deepcopy(self.models)
        changed[0]["views"][0]["length"] = 15
        with self.assertRaises(AssertionError):
            self.check_set(models=changed)

    def test_attempt_and_return_journal_omissions_duplicates_and_reordering_are_rejected(self):
        for changed in (self.journal[:-1], self.journal[:-2], self.journal + self.journal[:2],
                        [self.journal[1], self.journal[0], *self.journal[2:]],
                        [*self.journal[:2], *self.journal[:2], *self.journal[4:]]):
            with self.assertRaises(AssertionError):
                self.check_set(journal=changed)

    def test_journal_binds_complete_before_state_and_return(self):
        mutations = ((0, lambda row: row["details"]["scalar_arguments"].__setitem__(1, 15)),
                     (0, lambda row: row["details"]["roots"][0].__setitem__("before_hex", "00")),
                     (1, lambda row: row["details"].__setitem__("return_u64", 17)),
                     (0, lambda row: row.__setitem__("phase", "run:timeval")),
                     (1, lambda row: row.__setitem__("event", "raised")))
        for index, mutate in mutations:
            changed = copy.deepcopy(self.journal)
            mutate(changed[index])
            with self.subTest(index=index), self.assertRaises(AssertionError):
                self.check_set(journal=changed)

    def test_published_case_corpus_omissions_duplicates_and_empty_are_rejected(self):
        original = list(alias.cases.selected_cases())
        for changed in ([], original[:-1], original + original[:1],
                        [original[1], original[1], *original[2:]]):
            with mock.patch.object(alias.cases, "selected_cases", return_value=iter(changed)):
                with self.assertRaises(AssertionError):
                    alias.selected_cases()

    def test_saved_replay_uses_execution_barrier(self):
        for event in ("subprocess.Popen", "ctypes.dlopen", "ctypes.call_function", "os.system",
                      "os.fork", "os.forkpty", "os.posix_spawn", "os.exec", "os.spawn"):
            with self.subTest(event=event), self.assertRaises(AssertionError):
                sys.audit(event)

    def test_event_counts_distinguish_attempted_returned_and_raised(self):
        rows = [{"kind": "subject", "event": "attempted"}, {"kind": "subject", "event": "returned"},
                {"kind": "subject", "event": "attempted"}, {"kind": "subject", "event": "raised"}]
        count = alias.event_counts(rows)
        self.assertEqual((count["subject_attempted"], count["subject_returned"], count["subject_raised"]), (2, 1, 1))
        self.assertEqual(count["library_load_attempted"], 0)
        self.assertEqual(count["subject_compiler_attempted"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
