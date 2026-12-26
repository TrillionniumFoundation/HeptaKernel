#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite source, fixture and replay-scope controls; no guest credit is created."""
from __future__ import annotations
import contextlib
import copy
import io
from pathlib import Path
import struct
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_fault_controls_vfs_support as vfs
import disk_init_fault_controls_matrix_support as roles
import test_guest_disk_init_fault_controls_vfs as runner
import disk_init_runtime_support as support
import test_disk_init_path_stat_runtime as pathname
import test_disk_init_newfstatat_runtime as newstat
import test_disk_init_usercopy_runtime as usercopy
import test_disk_init_large_directories as large

OBSERVERS = {"path-stat": pathname, "newfstatat": newstat, "usercopy": usercopy, "large-directory": large}
MATRIX = types.SimpleNamespace(support=support, candidate=types.SimpleNamespace(sha=support.sha))


def built():
    return dict(schema=roles.RUNTIME_SCHEMA, status="BUILT", runtime_qualified=False,
        default_profile_changed=False, full_linux_acceptance="HOLD", native_linked_object_count=102,
        guest_executions=0, privileged_host_calls=0, original101_verifier_completed=True,
        executable={"image": {"path": "/candidate/kernel.elf", "bytes": 17, "sha256": "candidate"}})


def scope_report(names=None):
    results = []
    counts = {"large-directory": (66, 66), "path-stat": (30, 29),
              "newfstatat": (47, 47), "usercopy": (29, 29)}
    for case in vfs.cases(names):
        group, variant = case["group"], case["variant"]
        calls = counts[group][variant == "b"]
        exits = int(group in ("path-stat", "newfstatat") and variant == "b")
        observed = dict(status="PASS", actual_syscalls=calls, completed_returns=calls - exits,
            terminal_calls=exits, terminal_returns=0, fixed_resident_cwd_calls=1, absolute_root_path_calls=0,
            actual_supervisor_page_faults=0, all_anonymous_pages_released=True, initial_six_frames_retained=True)
        results.append(dict(case=case, result=dict(observations=observed)))
    return dict(runtime_image=built()["executable"]["image"], full_linux_acceptance="HOLD",
        candidate_native_objects=102, privileged_host_calls=0, original_observer_bodies_reused=True,
        default_profile_changed=False, runtime_qualified=False, full_runtime_consumer_matrix_qualified=False,
        original_consumer_main_executed=False, validator_functions_replaced=False,
        prior_guest_credit_transferred=False, historical_reports_rewritten=False, root_paths=False,
        fixture_only=False, general_usercopy_qualified=False, scheduler_or_smp_qualified=False,
        selected_cases=names, results=results, boots=len(results), full_vfs14_matrix_qualified=len(results) == 14,
        case_groups={g: sum(r["case"]["group"] == g for r in results) for g in vfs.GROUPS},
        **{key: sum(r["result"]["observations"][key] for r in results)
           for key in ("actual_syscalls", "completed_returns", "terminal_calls")})


class ScopeControls(unittest.TestCase):
    def test_exact_campaign_and_original_plan_counts(self):
        value = scope_report()
        self.assertEqual((value["boots"], value["actual_syscalls"], value["completed_returns"], value["terminal_calls"]),
                         (14, 554, 550, 4))
        self.assertEqual(value["case_groups"], {"large-directory": 2, "path-stat": 4, "newfstatat": 4, "usercopy": 4})
        self.assertEqual(len(vfs.scope(value, built())), 14)
        for module, lengths in ((pathname, (30, 29)), (newstat, (47, 47)), (usercopy.oracle, (29, 29))):
            self.assertEqual(tuple(len(module.plan(v)) for v in ("a", "b")), lengths)
        self.assertEqual(newstat.pure_preflight()["all_slash_root_path_scope"], False)

    def test_scope_and_execution_corruption_refused(self):
        mutations = [lambda r: r.update(runtime_qualified=True), lambda r: r.update(default_profile_changed=True),
            lambda r: r.update(full_runtime_consumer_matrix_qualified=True), lambda r: r.update(root_paths=True),
            lambda r: r.update(fixture_only=True), lambda r: r.update(general_usercopy_qualified=True),
            lambda r: r.update(scheduler_or_smp_qualified=True), lambda r: r.update(boots=True),
            lambda r: r["results"].reverse(),
            lambda r: r["results"][0]["result"]["observations"].update(actual_syscalls=65),
            lambda r: r["results"][3]["result"]["observations"].update(terminal_returns=1),
            lambda r: r["results"][6]["result"]["observations"].update(absolute_root_path_calls=1),
            lambda r: r["results"][-1]["result"]["observations"].update(actual_supervisor_page_faults=1)]
        for change in mutations:
            value = scope_report()
            change(value)
            with self.subTest(change=change), self.assertRaises(ValueError):
                vfs.scope(value, built())

    def test_exact_selection_and_subset_cannot_be_promoted(self):
        names, rows = vfs.selected_cases(groups=["path-stat"])
        self.assertEqual(len(rows), 4)
        value = scope_report(names)
        vfs.scope(value, built())
        value["full_vfs14_matrix_qualified"] = True
        with self.assertRaisesRegex(ValueError, "promoted"):
            vfs.scope(value, built())
        for args in (dict(names=[]), dict(names=["absent"]), dict(groups=["absent"]),
                     dict(groups=["path-stat", "path-stat"]), dict(names=names, groups=["path-stat"])):
            with self.subTest(args=args), self.assertRaises(ValueError):
                vfs.selected_cases(**args)
        for args in (["--runtime-r", "/candidate/report.json"], ["--group", "usercopy", "--case", names[0]]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runner.parser().parse_args(args)

    def test_workflow_recipes_and_root_path_profile_are_bound(self):
        current = vfs.workflow_inventory()
        self.assertEqual(current["target_count"], 83)
        self.assertEqual(len(current["selected_targets"]), 4)
        with tempfile.TemporaryDirectory() as folder:
            workflow, makefile = Path(folder) / "workflow.yml", Path(folder) / "runtime.mk"
            workflow.write_bytes(vfs.WORKFLOW.read_bytes())
            for text in (vfs.MAKEFILE.read_text().replace("tests/test_disk_init_newfstatat_runtime.py", "tests/wrong.py"),
                         vfs.MAKEFILE.read_text().replace("tests/test_disk_init_newfstatat_runtime.py", "tests/test_disk_init_newfstatat_runtime.py --root-paths")):
                makefile.write_text(text)
                with self.assertRaises(ValueError):
                    vfs.workflow_inventory(workflow, makefile)


class ArtifactControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="runtime102-vfs-controls-")
        cls.root = Path(cls.temporary.name)
        cls.rows = []
        for case in vfs.cases():
            if case["board"] != "pc":
                continue
            directory = cls.root / case["name"]
            directory.mkdir()
            group, variant = case["group"], case["variant"]
            if group == "large-directory":
                program = support.user_program(directory / "program", 0, "a")
                fixture = large.make_large_directory(directory / "disk", program, 0)
            else:
                if group == "usercopy":
                    program = usercopy.oracle.user_program(directory / "program", 0, variant)
                else:
                    observer = OBSERVERS[group]
                    program = support.user_program(directory / "program", 0, variant,
                        plan=observer.plan(variant), observe_stat_numbers=(4, 5, 6, 262) if group == "newfstatat" else (4, 5, 6))
                    if group == "newfstatat":
                        program["all_slash_root_path_scope"] = False
                fixture = dict(program=program, block_size=case["block_size"], missing_second=False)
            module = None
            if case["module_bytes"]:
                path = directory / "module.bin"
                path.write_bytes(bytes(case["module_bytes"]))
                module = roles.identity(path)
            cls.rows.append((directory, case, fixture, module))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_all_seven_original_user_programs_bind(self):
        self.assertEqual(len(self.rows), 7)
        for directory, case, fixture, module in self.rows:
            with self.subTest(case=case["name"]):
                binding = vfs.stimulus_binding(directory, case, fixture, module, OBSERVERS, MATRIX)
                self.assertTrue(binding["complete_loaded_user_text_bound"])

    def test_changed_plan_and_loaded_bytes_refused(self):
        for directory, case, fixture, module in self.rows:
            path = directory / "program/syscall-plan.bin"
            before = path.read_bytes()
            try:
                path.write_bytes(bytes([before[0] ^ 1]) + before[1:])
                with self.subTest(case=case["name"]), self.assertRaisesRegex(ValueError, "plan"):
                    vfs.stimulus_binding(directory, case, fixture, module, OBSERVERS, MATRIX)
            finally:
                path.write_bytes(before)
        directory, case, fixture, module = self.rows[-1]
        program = fixture["program"]
        path = Path(program["path"])
        before = path.read_bytes()
        copied = copy.deepcopy(fixture)
        try:
            changed = bytearray(before)
            changed[program["entry_offset"]] ^= 1
            path.write_bytes(changed)
            copied["program"].update(roles.identity(path))
            with self.assertRaisesRegex(ValueError, "Loaded VFS"):
                vfs.stimulus_binding(directory, case, copied, module, OBSERVERS, MATRIX)
        finally:
            path.write_bytes(before)

    def test_large_directory_full_entries_and_double_indirect_blocks(self):
        fixture = self.rows[0][2]
        binding = vfs.large_directory_binding(fixture, large)
        self.assertEqual(binding["required_directory_blocks"], [268, 269])
        self.assertTrue(binding["complete_root_entries_preserved"])
        path = Path(fixture["image"])
        before = path.read_bytes()
        copied = copy.deepcopy(fixture)
        try:
            changed = bytearray(before)
            at = copied["large_directory"]["moved_entries"][1]["target_physical_block"] * 1024
            struct.pack_into("<I", changed, at, 0)
            path.write_bytes(changed)
            copied["image_sha256"] = copied["large_directory"]["image_sha256"] = support.sha(changed)
            with self.assertRaisesRegex(ValueError, "Active root entries"):
                vfs.large_directory_binding(copied, large)
        finally:
            path.write_bytes(before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
