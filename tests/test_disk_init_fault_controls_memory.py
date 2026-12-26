#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Runtime102 memory adapter controls; no HIA compilation or QEMU execution."""
from __future__ import annotations
import contextlib
import copy
import hashlib
import importlib
import io
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_fault_controls_memory_support as memory
import disk_init_fault_controls_matrix_support as roles
import test_guest_disk_init_fault_controls_memory as runner


def built():
    return dict(schema=roles.RUNTIME_SCHEMA, status="BUILT", runtime_qualified=False,
        default_profile_changed=False, full_linux_acceptance="HOLD", native_linked_object_count=102,
        guest_executions=0, privileged_host_calls=0, original101_verifier_completed=True,
        executable={"image": {"path": "/candidate/kernel.elf", "bytes": 17, "sha256": "candidate"}})


def scope_report(names=None):
    rows = []
    # Independent test expectations; never take expected totals from the adapter.
    goals = {"stop": {"ud2": 0, "int3-dpl0": 0}, "anon": {"a": 34, "b": 32},
             "mprotect": {"a": 34, "b": 36}, "permission-fault": {"write-ro": 2, "read-none": 2}}
    for case in memory.cases(names):
        count = goals[case["group"]][case["variant"]]
        fault = case["group"] in ("stop", "permission-fault")
        observation = dict(actual_syscalls=count, completed_returns=count,
                           native_stop_report=dict(native_calls=int(fault)))
        if case["group"] == "stop":
            observation.update(hardware_exception=dict(delivered_exception_count=1),
                               delivered_vector=case["fault"]["vector"], hardware_error=case["fault"]["error"])
        elif case["group"] == "permission-fault":
            observation.update(delivered_page_faults=1, fault_vector=14, fault_error=case["fault"]["error"],
                               total_retained_owners=9, forbidden_memory_instruction_completed=False)
        rows.append(dict(case=case, result=dict(observations=observation)))
    groups = {group: sum(row["case"]["group"] == group for row in rows) for group in memory.GROUPS}
    total = sum(row["result"]["observations"]["actual_syscalls"] for row in rows)
    faults = groups["stop"] + groups["permission-fault"]
    return dict(runtime_image=built()["executable"]["image"], default_profile_changed=False,
        runtime_qualified=False, full_linux_acceptance="HOLD", full_runtime_consumer_matrix_qualified=False,
        prior_guest_credit_transferred=False, validator_functions_replaced=False,
        historical_reports_rewritten=False, privileged_host_calls=0, candidate_native_objects=102,
        original_observer_bodies_reused=True, original_consumer_main_executed=False,
        general_fault_recovery_qualified=False, initial_six_frame_release_qualified=False,
        scheduler_or_smp_qualified=False, internal_native_calls_directly_traced=False,
        selected_cases=names, results=rows, boots=len(rows), actual_syscalls=total, completed_returns=total,
        delivered_exceptions=faults, native_stop_report_calls=faults, case_groups=groups,
        full_memory16_matrix_qualified=len(rows) == 16)


class ScopeControls(unittest.TestCase):
    def test_closed_matrix_counts_and_current_workflow_targets(self):
        value = scope_report()
        self.assertEqual((value["boots"], value["actual_syscalls"], value["completed_returns"],
                          value["delivered_exceptions"]), (16, 280, 280, 8))
        self.assertEqual(value["case_groups"], dict(stop=4, anon=4, mprotect=4, **{"permission-fault": 4}))
        self.assertEqual(len(memory.scope(value, built())), 16)
        current = memory.workflow_inventory()
        self.assertEqual(current["target_count"], 83)
        self.assertEqual(current["selected_targets"], ["test-disk-init-stop-paths", "test-disk-init-anon-runtime",
            "test-disk-init-mprotect-runtime", "test-disk-init-mprotect-faults"])

    def test_matrix_preserves_original_ram_modules_disks_and_case_ordinals(self):
        for group in memory.GROUPS:
            rows = [row for row in memory.cases() if row["group"] == group]
            self.assertEqual([row["ordinal"] for row in rows], [0, 1, 2, 3])
            self.assertEqual([row["board"] for row in rows], ["pc", "pc", "q35", "q35"])
            if group in ("anon", "mprotect"):
                self.assertEqual([row["ram_mib"] for row in rows], [64, 32, 64, 32])
                self.assertEqual([row["module_bytes"] for row in rows], [0, 1024, 0, 1024])
                self.assertTrue(all(row["readonly"] is False for row in rows))
            else:
                self.assertEqual([row["block_size"] for row in rows], [1024, 1024, 4096, 4096])
                self.assertTrue(all(row["readonly"] is True for row in rows))

    def test_subset_and_aggregate_promotion_refused(self):
        value = scope_report(["stop-pc-ud2"])
        memory.scope(value, built())
        value["full_memory16_matrix_qualified"] = True
        with self.assertRaisesRegex(ValueError, "promoted"):
            memory.scope(value, built())
        for key in ("runtime_qualified", "default_profile_changed", "full_runtime_consumer_matrix_qualified",
                    "prior_guest_credit_transferred", "validator_functions_replaced", "historical_reports_rewritten",
                    "general_fault_recovery_qualified", "initial_six_frame_release_qualified", "scheduler_or_smp_qualified",
                    "internal_native_calls_directly_traced", "original_consumer_main_executed"):
            value = scope_report()
            value[key] = True
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "scope"):
                memory.scope(value, built())

    def test_case_images_counts_and_fault_semantics_cannot_be_relabelled(self):
        mutations = [lambda v: v["results"].reverse(),
                     lambda v: v.update(runtime_image={"path": "/original101/kernel.elf"}),
                     lambda v: v.update(actual_syscalls=281), lambda v: v.update(boots=True),
                     lambda v: v.update(delivered_exceptions=4),
                     lambda v: v["results"][0]["result"]["observations"].update(hardware_error=1),
                     lambda v: v["results"][-1]["result"]["observations"].update(total_retained_owners=6),
                     lambda v: v["results"][-1]["result"]["observations"].update(forbidden_memory_instruction_completed=True)]
        for change in mutations:
            value = scope_report()
            change(value)
            with self.subTest(change=change), self.assertRaises(ValueError):
                memory.scope(value, built())

    def test_selections_are_exact_and_mutually_exclusive(self):
        self.assertEqual(memory.selected_cases(smoke=True)[0], ["stop-pc-ud2"])
        self.assertEqual(len(memory.selected_cases(groups=["anon", "mprotect"])[1]), 8)
        for args in (dict(names=[]), dict(groups=[]), dict(groups=["stop", "stop"]),
                     dict(names=["unknown"]), dict(groups=["unknown"]),
                     dict(names=["stop-pc-ud2"], smoke=True)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                memory.selected_cases(**args)
        for args in (["--runtime-r", "/candidate/report.json"], ["--smoke", "--group", "stop"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runner.parser().parse_args(args)

    def test_workflow_missing_duplicate_or_rebound_recipe_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            workflow, makefile = Path(folder) / "workflow.yml", Path(folder) / "runtime.mk"
            original = memory.WORKFLOW.read_text()
            makefile.write_bytes(memory.MAKEFILE.read_bytes())
            for changed in (original.replace('"test-disk-init-stop-paths",', "", 1),
                            original.replace('requested_runtime_targets=[',
                                             'requested_runtime_targets=["test-disk-init-stop-paths",', 1)):
                workflow.write_text(changed)
                with self.assertRaises(ValueError):
                    memory.workflow_inventory(workflow, makefile)
            workflow.write_text(original)
            makefile.write_text(memory.MAKEFILE.read_text().replace("tests/test_disk_init_stop_paths.py", "tests/wrong.py"))
            with self.assertRaisesRegex(ValueError, "recipe"):
                memory.workflow_inventory(workflow, makefile)


class SourceRoles(unittest.TestCase):
    def test_retained_observer_bytes_and_import_root_both_bound(self):
        with tempfile.TemporaryDirectory() as folder:
            reviewed, retained = (Path(folder) / name for name in ("reviewed", "retained"))
            name = "_fault_memory_unit_source"
            for root in (reviewed, retained):
                (root / "tests").mkdir(parents=True)
                (root / "tests" / (name + ".py")).write_text("VALUE = 1\n")
            with mock.patch.object(memory, "ROOT", reviewed):
                try:
                    module = memory.bind_module(name, retained)
                    self.assertEqual(module.VALUE, 1)
                    (retained / "tests" / (name + ".py")).write_text("VALUE = 2\n")
                    with self.assertRaisesRegex(ValueError, "reviewed"):
                        memory.bind_module(name, retained)
                    (retained / "tests" / (name + ".py")).write_text("VALUE = 1\n")
                    with mock.patch.dict(sys.modules, {name: types.SimpleNamespace(
                            __file__=str(reviewed / "tests" / (name + ".py")))}):
                        with self.assertRaisesRegex(ValueError, "another source role"):
                            memory.bind_module(name, retained)
                finally:
                    sys.modules.pop(name, None)


class OriginalStimulusControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="runtime102-memory-stimulus-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name)
        cls.observers = {group: importlib.import_module(name) for group, (_, name) in memory.CONSUMERS.items()}
        cls.matrix = types.SimpleNamespace(support=cls.observers["stop"].support,
            candidate=types.SimpleNamespace(sha=lambda raw: hashlib.sha256(raw).hexdigest()))
        cls.rows = {}
        frozen = time.monotonic_ns()
        for case in memory.cases():
            if case["board"] != "pc":
                continue
            directory = cls.root / case["name"]
            directory.mkdir()
            module = cls.observers[case["group"]]
            if case["fault"] is not None:
                program = module.user_program(directory / "program", frozen, case["fault"], case["ordinal"])
            else:
                program = module.user_program(directory / "program", frozen, case["variant"])
            initrd = None
            if case["module_bytes"]:
                path = directory / "module.bin"
                path.write_bytes(bytes(case["module_bytes"]))
                initrd = roles.identity(path)
            fixture = dict(program=program, block_size=case["block_size"], missing_second=False)
            cls.rows[case["name"]] = (directory, case, fixture, initrd)

    def test_actual_original_user_program_generators_bind_all_four_campaigns(self):
        self.assertEqual(len(self.rows), 8)
        for name, row in self.rows.items():
            with self.subTest(case=name):
                observed = memory.stimulus_binding(*row, self.observers, self.matrix)
                self.assertTrue(observed["complete_loaded_user_text_bound"])

    def test_different_plan_or_fault_ordinal_cannot_reuse_saved_program(self):
        directory, case, fixture, module = self.rows["anon-pc-a"]
        fixture = copy.deepcopy(fixture)
        fixture["program"]["plan"][0]["rsi"] ^= 4096
        with self.assertRaisesRegex(ValueError, "syscall table"):
            memory.stimulus_binding(directory, case, fixture, module, self.observers, self.matrix)
        directory, case, fixture, module = self.rows["stop-pc-int3-dpl0"]
        changed = dict(case, ordinal=0)
        with self.assertRaisesRegex(ValueError, "ordinal"):
            memory.stimulus_binding(directory, changed, fixture, module, self.observers, self.matrix)

    def test_live_permission_fault_cannot_be_relabelled_read_none(self):
        directory, case, fixture, module = self.rows["permission-fault-pc-write-ro"]
        changed = dict(case, fault=dict(memory.PERMISSION_CASES[1]))
        with self.assertRaisesRegex(ValueError, "fault case"):
            memory.stimulus_binding(directory, changed, fixture, module, self.observers, self.matrix)

    def test_same_length_linked_text_change_fails_with_recomputed_file_receipt(self):
        directory, case, fixture, module = self.rows["mprotect-pc-a"]
        fixture = copy.deepcopy(fixture)
        program = fixture["program"]
        original = Path(program["linked"]["path"]).read_bytes()
        parsed = self.matrix.support.elf(original)
        changed = bytearray(original)
        changed[parsed["sections"][".text"]["offset"]] ^= 1
        alternate = self.root / "mutated-linked.elf"
        alternate.write_bytes(changed)
        program["linked"] = roles.identity(alternate)
        with self.assertRaisesRegex(ValueError, "user ELF"):
            memory.stimulus_binding(directory, case, fixture, module, self.observers, self.matrix)


if __name__ == "__main__":
    unittest.main(verbosity=2)
