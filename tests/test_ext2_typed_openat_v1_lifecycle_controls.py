#!/usr/bin/env python3
"""Synthetic lifecycle evidence controls; no subject calls or load credit."""
from __future__ import annotations

import argparse
import contextlib
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import ext2_typed_openat_v1_lifecycle as life

NATIVE_REPORT = None


def flip(raw, offset):
    changed = bytearray(raw)
    changed[offset] ^= 1
    return bytes(changed)


def synthetic_allocations(roots):
    return [dict(root=name, address=hex(0x10000000 * (index + 1)), bytes=len(raw),
                 guard_bytes=life.host.GUARD_BYTES)
            for index, (name, raw) in enumerate(zip(life.ROOT_NAMES, roots, strict=True))]


class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        life.host.private_temporary_directory()
        cls.temporary = tempfile.TemporaryDirectory(prefix="openat-lifecycle-controls-")
        cls.output = Path(cls.temporary.name)
        cls.store = life.host.Store(cls.output, create=True)
        cls.report = dict(output=str(cls.output), synthetic=True, new_native_calls=0, status="SYNTHETIC_CONTROL",
                          calls=dict(attempted=life.EXPECTED_CALLS, returned=life.EXPECTED_CALLS,
                                     entries=life.EXPECTED_ENTRIES), flows=[])
        observations, journal, sequence = [], [], 0
        for spec in life.specs():
            roots = life.initial_buffers(spec)
            allocation = synthetic_allocations(roots)
            for row in life.trace(spec):
                sequence += 1
                observed = life.observation_header(row, sequence, allocation, cls.store)
                observed.update(actual_result=str(row["expected_result"]),
                                after=[cls.store.put(raw) for raw in row["expected_after"]],
                                guards_before=life.guards_for(row["flow"]),
                                guards_after=life.guards_for(row["flow"]), complete_text_checked=True,
                                descriptors_after=row["descriptors_after"])
                observations.append(observed)
                journal += [life.event("begin", row, sequence),
                            life.event("return", row, sequence, row["expected_result"])]
                if sequence == 3:
                    cls.row, cls.observed = row, observed
            cls.report["flows"].append(life.flow_receipt(spec, allocation, row["expected_after"], life.STEPS_PER_FLOW))
        cls.observations, cls.journal = observations, journal
        cls.save_lines("observations.jsonl", observations)
        cls.save_lines("calls.jsonl", journal)
        life.host.save(cls.output / "call-progress.json", dict(status="RETURNED", calls=cls.report["calls"], pending=None))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    @classmethod
    def save_lines(cls, filename, rows):
        (cls.output / filename).write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))

    @contextlib.contextmanager
    def changed_lines(self, filename, rows):
        path = self.output / filename
        before = path.read_bytes()
        try:
            self.save_lines(filename, rows)
            yield
        finally:
            path.write_bytes(before)

    def replay(self, report=None):
        with mock.patch.object(life.host.ctypes, "CDLL", side_effect=AssertionError("Native load forbidden")), \
                mock.patch.object(life.host.ctypes, "string_at", side_effect=AssertionError("Native read forbidden")), \
                mock.patch.object(life.host, "Buffer", side_effect=AssertionError("Native buffer forbidden")), \
                mock.patch.object(life.host.Store, "put", side_effect=AssertionError("Replay write forbidden")):
            return life.replay_observations(self.report if report is None else report)

    def saved(self, observed=None, *, allocation=None, previous=None):
        return life.verify_saved_observation(self.observed if observed is None else observed,
            self.row, 3, self.store, allocation, previous)

    def test_exact_corpus_and_three_export_abi(self):
        summary = life.model_summary()
        self.assertEqual((summary["flows"], summary["steps_per_flow"], summary["cases"]), (3, 35, 105))
        self.assertEqual(summary["entries"], life.EXPECTED_ENTRIES)
        self.assertEqual(life.PARAMETER_CODES, {life.INIT: [6, 7, 7], life.OPENAT: [6, 7, 6], life.DISPATCH: [6, 7, 7]})
        self.assertEqual(summary["native_calls"], 0)

    def test_no_model_initialized_or_opened_live_setup(self):
        with mock.patch.object(life.owner, "initialized", side_effect=AssertionError("Model init forbidden")), \
                mock.patch.object(life.cases, "fresh", side_effect=AssertionError("Model fresh forbidden")), \
                mock.patch.object(life.owner, "directory_context", side_effect=AssertionError("Model directory setup forbidden")), \
                mock.patch.object(life.reference.regular, "regular_context", side_effect=AssertionError("Model regular setup forbidden")):
            self.assertEqual(sum(1 for spec in life.specs() for _row in life.trace(spec)), 105)

    def test_initial_owner_is_unbound_and_has_no_live_descriptor(self):
        for spec in life.specs():
            raw = life.initial_buffers(spec)[1]
            self.assertFalse(life.dispatch.bound(raw))
            self.assertFalse(any(row["live"] for row in life.descriptors(raw)))
            self.assertEqual(raw[life.owner.HEADER:life.owner.STATE], bytes(life.owner.STATE - life.owner.HEADER))

    def test_logical_read_goldens_and_shared_cursor(self):
        rows = {row["name"]: row for row in life.trace(life.specs()[0])}
        first = rows["read-file-prefix"]
        alias = rows["read-shared-cursor"]
        data = life.cases.nodes_for_tree()[5]["data"]
        self.assertEqual(first["expected_after"][3][:7], data[:7])
        self.assertEqual(alias["expected_after"][3][:5], data[7:12])
        self.assertEqual(alias["descriptors_after"][1]["cursor"], 12)
        self.assertEqual(alias["descriptors_after"][2]["cursor"], 12)
        pread = rows["pread-preserves-cursor"]
        self.assertEqual(pread["inputs"][1], pread["expected_after"][1])
        self.assertEqual(pread["expected_after"][3][:4], data[1:5])
        self.assertEqual(rows["reopen-reuses-fd-and-ofd"]["descriptors_after"][1]["cursor"], 0)

    def test_whole_owner_reset_and_undocumented_patches_rejected(self):
        before = self.row["before"]
        original = self.row["patches"]
        for patch in ((1, 0, before[1]), (1, 128, b"\0" * 8), (1, life.owner.STATE, b"\0" * 8),
                      (0, 0, b"\0"), (3, 0, b"\0")):
            with self.subTest(patch=patch[:2]), self.assertRaises(AssertionError):
                life.apply_patches(before, (*original, patch), self.row["exported"])

    def test_live_patch_cannot_repair_state_drift(self):
        buffers = [life.host.Buffer(name, raw) for name, raw in
                   zip(life.allocation_names(self.row["flow"]), self.row["before"], strict=True)]
        offset = life.host.GUARD_BYTES + life.owner.ROWS
        buffers[1].storage[offset] = bytes([buffers[1].storage.raw[offset] ^ 1])
        before = tuple(buffer.body() for buffer in buffers)
        with mock.patch.object(life.ctypes, "memmove", side_effect=AssertionError("No repair writes")), self.assertRaises(AssertionError):
            life.patch_live(buffers, self.row)
        self.assertEqual(tuple(buffer.body() for buffer in buffers), before)

    def test_live_patches_touch_only_declared_fields(self):
        buffers = [life.host.Buffer(name, raw) for name, raw in
                   zip(life.allocation_names(self.row["flow"]), self.row["before"], strict=True)]
        allocation = life.allocations_for(buffers, self.row["flow"])
        life.patch_live(buffers, self.row)
        self.assertEqual(tuple(buffer.body() for buffer in buffers), self.row["inputs"])
        self.assertEqual(life.allocations_for(buffers, self.row["flow"]), allocation)
        self.assertEqual([buffer.guards().hex() for buffer in buffers], life.guards_for(self.row["flow"]))

    def test_correct_complete_saved_observation(self):
        result, after = self.saved()
        self.assertEqual((result, after), (self.row["expected_result"], self.row["expected_after"]))

    def test_wrong_result_and_non_u64_rejected(self):
        for value in (-1, 1 << 64, True, "1", self.row["expected_result"] + 1):
            with self.subTest(value=value), self.assertRaises(AssertionError):
                life.verify_observation(self.row, value, self.row["expected_after"],
                                        life.guards_for(self.row["flow"]), life.guards_for(self.row["flow"]))

    def test_all_root_prefixes_and_suffixes_compared(self):
        for index, raw in enumerate(self.row["expected_after"]):
            for at in (0, len(raw) - 1):
                with self.subTest(root=index, at=at), self.assertRaises(AssertionError):
                    changed = list(self.row["expected_after"])
                    changed[index] = flip(raw, at)
                    life.verify_observation(self.row, self.row["expected_result"], changed,
                                            life.guards_for(self.row["flow"]), life.guards_for(self.row["flow"]))

    def test_every_guard_end_compared(self):
        for index in range(4):
            for at in (0, -1):
                bad = life.guards_for(self.row["flow"])
                bad[index] = flip(bytes.fromhex(bad[index]), at).hex()
                with self.subTest(root=index, end=at), self.assertRaises(AssertionError):
                    life.verify_observation(self.row, self.row["expected_result"], self.row["expected_after"],
                                            life.guards_for(self.row["flow"]), bad)

    def test_aliasing_roots_and_address_bounds_rejected(self):
        for value in (self.observed["allocations"][0]["address"], "0x0", "0xffffffffffffffff"):
            bad = copy.deepcopy(self.observed["allocations"])
            bad[1]["address"] = value
            with self.subTest(address=value), self.assertRaises(AssertionError):
                life.verify_allocations(bad, self.row["before"])

    def test_saved_owner_discontinuity_rejected(self):
        previous = list(self.row["before"])
        previous[1] = flip(previous[1], life.owner.ROWS)
        with self.assertRaisesRegex(AssertionError, "continuity"):
            self.saved(previous=tuple(previous))

    def test_saved_allocation_replacement_rejected(self):
        previous = copy.deepcopy(self.observed["allocations"])
        previous[1]["address"] = hex(int(previous[1]["address"], 16) + 4096)
        with self.assertRaisesRegex(AssertionError, "allocations changed"):
            self.saved(allocation=previous)

    def test_saved_caller_patch_and_argument_tamper_rejected(self):
        changes = (("caller_patches", []), ("root_indices", [0, 1, 3]), ("arguments", []),
                   ("allocation_ids", ["changed"]), ("state_origin", "model-reset"),
                   ("exported", life.DISPATCH), ("fact", {}), ("complete_text_checked", False))
        for key, value in changes:
            bad = copy.deepcopy(self.observed)
            bad[key] = value
            with self.subTest(key=key), self.assertRaises(AssertionError):
                self.saved(bad)

    def test_saved_descriptor_claims_checked(self):
        bad = copy.deepcopy(self.observed)
        bad["descriptors_after"][1]["inode"] = 6
        with self.assertRaises(AssertionError):
            self.saved(bad)

    def test_replay_has_zero_execution_and_zero_store_writes(self):
        result = self.replay()
        self.assertEqual((result["new_native_calls"], result["new_library_loads"]), (0, 0))
        self.assertEqual(result["retained_allocation_flows"], 3)
        self.assertEqual(self.report["new_native_calls"], 0)

    def test_missing_final_step_rejected(self):
        with self.changed_lines("observations.jsonl", self.observations[:-1]), self.assertRaises(AssertionError):
            self.replay()

    def test_empty_or_extra_observations_rejected(self):
        for rows in ([], self.observations + [self.observations[-1]]):
            with self.subTest(length=len(rows)), self.changed_lines("observations.jsonl", rows), self.assertRaises(AssertionError):
                self.replay()

    def test_missing_return_event_rejected(self):
        with self.changed_lines("calls.jsonl", self.journal[:-1]), self.assertRaises(AssertionError):
            self.replay()

    def test_journal_export_tamper_rejected(self):
        journal = copy.deepcopy(self.journal)
        journal[4]["exported"] = life.INIT
        with self.changed_lines("calls.jsonl", journal), self.assertRaises(AssertionError):
            self.replay()

    def test_forged_call_total_rejected(self):
        report = copy.deepcopy(self.report)
        report["calls"]["returned"] += 1
        with self.assertRaises(AssertionError):
            self.replay(report)

    def test_forged_continuity_receipt_rejected(self):
        report = copy.deepcopy(self.report)
        report["flows"][0]["caller_owner_resets"] = 1
        with self.assertRaises(AssertionError):
            self.replay(report)

    def test_synthetic_records_are_not_native_reports(self):
        report = dict(self.report, schema=life.SCHEMA, mode="native", status="PASS")
        with self.assertRaises(AssertionError):
            life.verify_original(report)


class NativeReceiptControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if NATIVE_REPORT is None:
            raise unittest.SkipTest("Optional actual native report not supplied")
        cls.report = life.host.read_json(NATIVE_REPORT)
        life.verify_original(cls.report)
        cls.output = Path(cls.report["output"])
        cls.graph = life.host.read_json(cls.report["graph_report"]["path"])

    def test_actual_saved_receipt(self):
        life.verify_loaded_binding(self.graph, self.output)
        life.host.verify_artifacts(self.report)

    def test_function_addresses_inode_base_and_mapping_mutations(self):
        original = life.host.read_json(self.output / "loaded-library.json")
        for field, value in (("function_addresses", {}), ("memfd_inode", original["memfd_inode"] + 1),
                             ("load_base", "0x1"), ("loaded_text_base", "0x1"), ("mapped_text", []),
                             ("called_exports", [life.OPENAT]), ("actual_seals", 0), ("abi", {})):
            bad = copy.deepcopy(original)
            bad[field] = value
            with self.subTest(field=field), mock.patch.object(life.host, "read_json", return_value=bad), self.assertRaises(AssertionError):
                life.verify_loaded_binding(self.graph, self.output)

    def test_native_credit_and_qualification_tamper_rejected(self):
        for field, value in (("new_native_calls", 0), ("new_library_loads", 2),
                             ("full_linux_acceptance", "PASS"), ("qualification", {}),
                             ("synthetic", True), ("native_call_count_bounds", [0, 105])):
            bad = copy.deepcopy(self.report)
            bad[field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                life.verify_original(bad)

    def test_missing_or_incompatible_export_rejected(self):
        bad = copy.deepcopy(self.graph)
        bad["binding"]["composition"]["exports"].remove(life.INIT)
        with self.assertRaises(AssertionError):
            life.validate_abi(bad)
        with mock.patch.dict(life.PARAMETER_CODES, {life.INIT: [6, 6, 7]}), self.assertRaises(AssertionError):
            life.validate_abi(self.graph)


def main():
    global NATIVE_REPORT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-report")
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    NATIVE_REPORT = Path(args.native_report).resolve() if args.native_report else None
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Controls)
    if NATIVE_REPORT is not None:
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(NativeReceiptControls))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps(dict(status="PASS" if result.wasSuccessful() else "FAIL", tests=result.testsRun,
                          skipped=len(result.skipped), new_native_calls=0, new_library_loads=0,
                          new_hia_compiles=0, synthetic_controls_only=True), sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
