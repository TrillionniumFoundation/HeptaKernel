#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Owned adapter controls; original user assemblers execute no native HIA or guest."""
from __future__ import annotations
import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_fault_controls_owned_support as owned
import disk_init_fault_controls_matrix_support as roles
import test_guest_disk_init_fault_controls_owned as runner
import disk_init_runtime_support as support
import test_disk_init_owned_fstat_runtime as fstat
import test_disk_init_owned_pio_runtime as pio
import test_disk_init_owned_stat_runtime as stat
import test_disk_init_owned_open_runtime as opening

OBSERVERS = dict(fstat=fstat, pio=pio, stat=stat, path=stat, open=opening)
MATRIX = types.SimpleNamespace(support=support, candidate=types.SimpleNamespace(sha=support.sha),
    json_value=lambda value: json.loads(json.dumps(value, sort_keys=True)))


def built():
    return dict(schema=roles.RUNTIME_SCHEMA, status="BUILT", runtime_qualified=False,
        default_profile_changed=False, full_linux_acceptance="HOLD", native_linked_object_count=102,
        guest_executions=0, privileged_host_calls=0, original101_verifier_completed=True,
        executable={"image": {"path": "/candidate/kernel.elf", "bytes": 17, "sha256": "candidate"}})


def report_one():
    case = owned.cases(["owned-fstat-pc-a"])[0]
    observed = dict(status="PASS", actual_syscalls=36, completed_returns=36, full_linux_acceptance="HOLD",
        all_anonymous_pages_released=True, initial_six_frames_retained=True,
        all_transferred_physical_pages_observed_in_full=True, original_integer_registers_preserved=True,
        expected_physical_addresses_from_loader_and_requests=True,
        native_allocation_results_or_pte_bytes_used_as_expected=False, fault_recovery_qualified=False,
        general_usercopy_or_linux_compatibility_qualified=False, actual_supervisor_page_faults=0,
        native_copied_bytes=887, errno_returns=10, complete_return_register_bytes_compared=5760,
        complete_initial_user_frame_bytes_compared=24576, complete_anonymous_physical_bytes_compared=16384)
    result = dict(status="PASS", observations=observed, disk_unchanged=True,
        external_qmp_quit=True, guest_memory_or_register_mutation=False)
    rows = [dict(case=case, result=result)]
    return dict(runtime_image=built()["executable"]["image"], full_linux_acceptance="HOLD",
        candidate_native_objects=102, privileged_host_calls=0, original_observer_bodies_reused=True,
        runtime_qualified=False, default_profile_changed=False, prior_guest_credit_transferred=False,
        historical_reports_rewritten=False, validator_functions_replaced=False, original_consumer_main_executed=False,
        full_runtime_consumer_matrix_qualified=False, general_usercopy_or_linux_compatibility_qualified=False,
        supervisor_fault_recovery_qualified=False, initial_six_frame_release_qualified=False, scheduler_or_smp_qualified=False,
        selected_cases=[case["name"]], results=rows, full_owned20_matrix_qualified=False,
        boots=1, actual_syscalls=36, completed_returns=36, native_copied_bytes=887, errno_returns=10,
        complete_return_register_bytes_compared=5760, complete_initial_user_frame_bytes_compared=24576,
        complete_anonymous_physical_bytes_compared=16384, group_results=owned.group_contracts(rows))


class ScopeControls(unittest.TestCase):
    def test_five_original_targets_and_independent_plan_counts(self):
        expected = dict(fstat={"a": 36, "b": 34}, pio={"a": 38, "b": 37},
            stat={"a": 36, "b": 37}, path={"c": 33, "d": 28}, open={"a": 29, "b": 27})
        self.assertEqual(owned.CALLS, expected)
        self.assertEqual(sum(2 * sum(values.values()) for values in expected.values()), 670)
        self.assertEqual(len(owned.cases()), 20)
        for group, variants in expected.items():
            self.assertEqual({variant: len(OBSERVERS[group].oracle.plan(variant)) for variant in variants}, variants)
        inventory = owned.workflow_inventory()
        self.assertEqual(inventory["target_count"], 83)
        self.assertEqual(inventory["selected_targets"], ["test-disk-init-owned-" + name + "-runtime"
            for name in ("fstat", "pio", "stat", "path", "open")])

    def test_owned_path_is_distinct_original_cd_campaign(self):
        for group in owned.GROUPS:
            rows = [row for row in owned.cases() if row["group"] == group]
            self.assertEqual([row["variant"] for row in rows], list("cdcd" if group == "path" else "abab"))
            self.assertEqual([row["ram_mib"] for row in rows], [64, 32, 64, 32])
            self.assertEqual([row["block_size"] for row in rows], [1024, 4096, 1024, 4096])
            self.assertEqual([row["module_bytes"] for row in rows], [0, 1024, 0, 1024])
            self.assertTrue(all(row["readonly"] is False for row in rows))

    def test_subset_cannot_promote_or_claim_initial_frame_release(self):
        value = report_one()
        self.assertEqual(len(owned.scope(value, built())), 1)
        for key in ("full_owned20_matrix_qualified", "runtime_qualified", "default_profile_changed",
                    "full_runtime_consumer_matrix_qualified", "supervisor_fault_recovery_qualified",
                    "initial_six_frame_release_qualified", "scheduler_or_smp_qualified"):
            changed = copy.deepcopy(value)
            changed[key] = True
            with self.subTest(key=key), self.assertRaises(ValueError):
                owned.scope(changed, built())
        for key, bad in (("actual_syscalls", 35), ("actual_supervisor_page_faults", True),
                         ("initial_six_frames_retained", False), ("all_anonymous_pages_released", False),
                         ("native_allocation_results_or_pte_bytes_used_as_expected", True)):
            changed = copy.deepcopy(value)
            changed["results"][0]["result"]["observations"][key] = bad
            with self.subTest(key=key), self.assertRaises(ValueError):
                owned.scope(changed, built())

    def test_exact_selection_and_no_abbreviated_report_paths(self):
        for names in ([], ["unknown"], ["owned-fstat-pc-a", "owned-fstat-pc-a"]):
            with self.assertRaises(ValueError):
                owned.cases(names)
        with self.assertRaises(ValueError):
            owned.selected_cases(groups=["path"], names=["owned-fstat-pc-a"])
        selected, rows = owned.selected_cases(groups=["path"])
        self.assertEqual(selected, [row["name"] for row in rows])
        self.assertEqual(len(rows), 4)
        for args in (["--runtime-r", "/runtime/report.json"], ["--smoke", "--group", "open"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runner.parser().parse_args(args)

    def test_owned_path_recipe_cannot_be_relabelled_stat(self):
        with tempfile.TemporaryDirectory() as temporary:
            makefile = Path(temporary) / "runtime.mk"
            makefile.write_text(owned.MAKEFILE.read_text().replace("--owned-paths", "", 1))
            with self.assertRaisesRegex(ValueError, "recipe"):
                owned.workflow_inventory(makefile=makefile)

    def test_other_open_candidate_is_refused(self):
        self.assertEqual(owned.open_profile(opening)["profile"], "frozen-open")
        changed = types.SimpleNamespace(oracle=types.SimpleNamespace(selected=lambda: True))
        with self.assertRaisesRegex(ValueError, "another open candidate"):
            owned.open_profile(changed)

    def test_prediction_cannot_drop_freed_pages_or_use_native_results(self):
        case = owned.cases(["owned-fstat-pc-a"])[0]
        loader = dict(rows=[[0, 0x4000000, 1, 1]], modules=[])
        initial = dict(metadata=b"retained independent metadata")
        frames = [0x1000000 + 4096 * i for i in range(6)]
        claimed = dict(physical_pages=frames)
        pages = [0x1006000, 0x1008000]
        expected = dict(vm=types.SimpleNamespace(contents={page: bytes(4096) for page in pages}))
        observer = types.SimpleNamespace(predictions=lambda *_: (loader, initial, claimed, expected))
        machine = dict(owned_fstat_page_prediction=dict(initial_frames=frames, anonymous_frames=pages,
            actual_loader_rows=loader["rows"], actual_loader_modules=[], original_metadata_sha256=support.sha(initial["metadata"]),
            from_requests_and_independent_allocator=True, from_native_reply_or_page_tables=False,
            includes_freed_pages_with_retained_contents=True),
            user_memory_dump_prediction=dict(physical_pages=frames, bytes=24576,
                from_actual_loader_records_and_independent_allocator=True, from_native_claim_receipt=False),
            dumps={"owned-fstat-anonymous-%08x" % page: {} for page in pages})
        result = dict(machine=machine, fixture={})
        image = dict(physical_binding=dict(symbols={}))
        self.assertEqual(owned.prediction_binding(case, result, image, observer, MATRIX)["complete_anonymous_frames"], 2)
        for change in (lambda m: m["owned_fstat_page_prediction"].update(anonymous_frames=pages[:1]),
                       lambda m: m["owned_fstat_page_prediction"].update(from_native_reply_or_page_tables=True),
                       lambda m: m["owned_fstat_page_prediction"].update(includes_freed_pages_with_retained_contents=False),
                       lambda m: m["user_memory_dump_prediction"].update(from_native_claim_receipt=True),
                       lambda m: m["dumps"].pop("owned-fstat-anonymous-01008000")):
            altered = copy.deepcopy(result)
            change(altered["machine"])
            with self.subTest(change=change), self.assertRaises(ValueError):
                owned.prediction_binding(case, altered, image, observer, MATRIX)


class StimulusControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="owned20-stimulus-controls-")
        cls.fixtures = {}
        for case in owned.cases():
            if case["board"] != "pc":
                continue
            directory = Path(cls.temporary.name) / case["name"]
            directory.mkdir()
            observer = OBSERVERS[case["group"]]
            program = observer.oracle.user_program(directory / "program", 0, case["variant"])
            module = None
            if case["module_bytes"]:
                (directory / "module.bin").write_bytes(bytes(case["module_bytes"]))
                module = roles.identity(directory / "module.bin")
            fixture = dict(program=program, block_size=case["block_size"], missing_second=False)
            cls.fixtures[case["name"]] = (directory, case, fixture, module, observer)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_all_ten_original_user_programs_and_linked_path_inputs(self):
        self.assertEqual(len(self.fixtures), 10)
        for values in self.fixtures.values():
            with self.subTest(case=values[1]["name"]):
                binding = owned.stimulus_binding(*values, MATRIX)
                self.assertEqual(binding["syscall_goal"], len(values[2]["program"]["plan"]))
                self.assertEqual(binding["linked_syscall_table_bytes"], binding["syscall_goal"] * 64)

    def test_path_action_or_variant_changes_are_refused(self):
        values = self.fixtures["owned-open-pc-b"]
        for change in (lambda p: p["plan"][1].update(action=0), lambda p: p.update(variant="a"),
                       lambda p: p.update(actual_syscall_goal=26)):
            fixture = copy.deepcopy(values[2])
            change(fixture["program"])
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "workload"):
                owned.stimulus_binding(values[0], values[1], fixture, values[3], values[4], MATRIX)

    def test_mutated_linked_table_is_refused_after_receipt_refresh(self):
        directory, case, fixture, module, observer = self.fixtures["owned-fstat-pc-a"]
        program = copy.deepcopy(fixture["program"])
        linked = Path(program["linked"]["path"])
        original = linked.read_bytes()
        parsed = support.elf(original)
        offset = parsed["sections"][".text"]["offset"] + parsed["symbols"]["user_plan"]["value"] - program["entry"]
        changed = bytearray(original)
        changed[offset] ^= 1
        record = directory / "program/program.json"
        saved = record.read_bytes()
        try:
            linked.write_bytes(changed)
            program["linked"] = roles.identity(linked)
            record.write_text(json.dumps(program))
            with self.assertRaisesRegex(ValueError, "linked owned syscall table"):
                owned.stimulus_binding(directory, case, dict(fixture, program=program), module, observer, MATRIX)
        finally:
            linked.write_bytes(original)
            record.write_bytes(saved)

    def test_pathname_slot_is_refused_after_receipt_refresh(self):
        directory, case, fixture, module, observer = self.fixtures["owned-open-pc-b"]
        program = copy.deepcopy(fixture["program"])
        path = Path(program["pathname_inputs"]["path"])
        original = path.read_bytes()
        self.assertGreater(len(original), 0)
        record = directory / "program/program.json"
        saved = record.read_bytes()
        try:
            path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            program["pathname_inputs"] = roles.identity(path)
            record.write_text(json.dumps(program))
            with self.assertRaisesRegex(ValueError, "pathname slots"):
                owned.stimulus_binding(directory, case, dict(fixture, program=program), module, observer, MATRIX)
        finally:
            path.write_bytes(original)
            record.write_bytes(saved)


if __name__ == "__main__":
    unittest.main(verbosity=2)
