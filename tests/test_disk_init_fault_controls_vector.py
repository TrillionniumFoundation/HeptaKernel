#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Vector/ioctl adapter controls; no native HIA, Linux or QEMU execution credit."""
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
import disk_init_fault_controls_vector_support as vector
import disk_init_fault_controls_matrix_support as roles
import test_guest_disk_init_fault_controls_vector as runner
import disk_init_runtime_support as support
import test_disk_init_owned_iovec_runtime as iovec
import test_disk_init_owned_piov_runtime as piov
import test_disk_init_owned_piov2_runtime as piov2
import test_disk_init_owned_fionread_runtime as fionread
import test_disk_init_ioctl_cloexec_runtime as cloexec

OBSERVERS = dict(iovec=iovec, piov=piov, piov2=piov2, fionread=fionread, cloexec=cloexec)
MATRIX = types.SimpleNamespace(support=support, candidate=types.SimpleNamespace(sha=support.sha),
    json_value=lambda value: json.loads(json.dumps(value, sort_keys=True)))


def built():
    return dict(schema=roles.RUNTIME_SCHEMA, status="BUILT", runtime_qualified=False,
        default_profile_changed=False, full_linux_acceptance="HOLD", native_linked_object_count=102,
        guest_executions=0, privileged_host_calls=0, original101_verifier_completed=True,
        executable={"image": {"path": "/candidate/kernel.elf", "bytes": 17, "sha256": "candidate"}})


def report_one():
    case = vector.cases(["iovec-pc-a"])[0]
    observed = dict(status="PASS", actual_syscalls=32, completed_returns=32, full_linux_acceptance="HOLD",
        all_anonymous_pages_released=True, initial_six_frames_retained=True,
        all_transferred_physical_pages_observed_in_full=True, original_integer_registers_preserved=True,
        expected_physical_addresses_from_loader_and_requests=True, native_allocation_results_or_pte_bytes_used_as_expected=False,
        fault_recovery_qualified=False, general_usercopy_or_linux_compatibility_qualified=False,
        actual_supervisor_page_faults=0, complete_vector_scratch_bytes_compared=40960,
        complete_outer_context_suffix_compared=True, independent_word_import_oracle_agrees_with_byte_scratch_oracle=True,
        original_native_scalar_provider_objects_reused=True, native_copied_bytes=1, errno_returns=1,
        complete_return_register_bytes_compared=5120, complete_initial_user_frame_bytes_compared=24576,
        complete_anonymous_physical_bytes_compared=16384)
    rows = [dict(case=case, result=dict(status="PASS", observations=observed, disk_unchanged=True,
        external_qmp_quit=True, guest_memory_or_register_mutation=False))]
    return dict(runtime_image=built()["executable"]["image"], full_linux_acceptance="HOLD", candidate_native_objects=102,
        privileged_host_calls=0, original_observer_bodies_reused=True, runtime_qualified=False, default_profile_changed=False,
        prior_guest_credit_transferred=False, historical_reports_rewritten=False, validator_functions_replaced=False,
        original_consumer_main_executed=False, full_runtime_consumer_matrix_qualified=False,
        general_usercopy_or_linux_compatibility_qualified=False, general_ioctl_or_execve_qualified=False,
        supervisor_fault_recovery_qualified=False, initial_six_frame_release_qualified=False, scheduler_or_smp_qualified=False,
        selected_cases=[case["name"]], results=rows, full_vector40_matrix_qualified=False, boots=1,
        actual_syscalls=32, completed_returns=32, native_copied_bytes=1, errno_returns=1,
        complete_return_register_bytes_compared=5120, complete_initial_user_frame_bytes_compared=24576,
        complete_anonymous_physical_bytes_compared=16384, group_results=vector.group_contracts(rows))


class ScopeControls(unittest.TestCase):
    def test_independent_original_counts_and_workflow_targets(self):
        expected = dict(iovec=(32, 26, 23, 31), piov=(28, 29, 25, 30), piov2=(33, 31, 25, 34),
                        fionread=(35, 35, 40, 27), cloexec=(43, 43, 43, 43))
        self.assertEqual(len(vector.cases()), 40)
        self.assertEqual(sum(2 * sum(counts) for counts in expected.values()), 1312)
        for group, counts in expected.items():
            self.assertEqual(tuple(vector.CALLS[group].values()), counts)
            self.assertEqual(tuple(len(OBSERVERS[group].oracle.plan(v)) for v in "abcd"), counts)
        inventory = vector.workflow_inventory()
        self.assertEqual(inventory["target_count"], 83)
        self.assertEqual(len(inventory["selected_targets"]), 5)
        self.assertIn("test-disk-init-ioctl-cloexec-runtime", inventory["selected_targets"])

    def test_vector_and_ioctl_original_ram_policies_are_distinct(self):
        for group in vector.GROUPS:
            rows = [row for row in vector.cases() if row["group"] == group and row["board"] == "pc"]
            expected = [64, 32, 64, 32] if group in ("fionread", "cloexec") else [64, 32, 32, 32]
            self.assertEqual([row["ram_mib"] for row in rows], expected)
            self.assertEqual([row["module_bytes"] for row in rows], [0 if ram == 64 else 1024 for ram in expected])
            self.assertEqual([row["block_size"] for row in rows], [1024 if ram == 64 else 4096 for ram in expected])
            self.assertTrue(all(row["readonly"] is False for row in rows))

    def test_subset_or_partial_scratch_cannot_promote(self):
        original = report_one()
        self.assertEqual(len(vector.scope(original, built())), 1)
        for key in ("full_vector40_matrix_qualified", "runtime_qualified", "default_profile_changed",
                    "general_ioctl_or_execve_qualified", "initial_six_frame_release_qualified"):
            changed = copy.deepcopy(original)
            changed[key] = True
            with self.subTest(key=key), self.assertRaises(ValueError):
                vector.scope(changed, built())
        for key, value in (("complete_vector_scratch_bytes_compared", 32768),
                           ("complete_outer_context_suffix_compared", False),
                           ("actual_supervisor_page_faults", True), ("original_native_scalar_provider_objects_reused", False)):
            changed = copy.deepcopy(original)
            changed["results"][0]["result"]["observations"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                vector.scope(changed, built())

    def test_linux_reference_requirement_and_exact_cli(self):
        for args in (["--linux-reference-r", "/linux/report.json"], ["--smoke", "--group", "cloexec"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runner.parser().parse_args(args)
        for selected in ([], ["unknown"], ["iovec-pc-a", "iovec-pc-a"]):
            with self.assertRaises(ValueError):
                vector.cases(selected)
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "runtime.mk"
            text = vector.MAKEFILE.read_text()
            start = text.index("test-disk-init-ioctl-cloexec-runtime:")
            text = text[:start] + text[start:].replace("--linux-reference-report", "--wrong-reference", 1)
            target.write_text(text)
            with self.assertRaisesRegex(ValueError, "recipe"):
                vector.workflow_inventory(makefile=target)

    def test_host_only_or_incomplete_linux_reference_refused(self):
        base = dict(schema="heptakernel.linux-owned-cloexec-reference.v1", status="PASS",
            campaigns=dict(host={}, pc={}, q35={}), development_host_only=False,
            native_hia_calls=0, heptakernel_guest_executions=0)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.json"
            for change in (lambda r: r.update(development_host_only=True), lambda r: r["campaigns"].pop("q35"),
                           lambda r: r.update(status="DEVELOPMENT_OBSERVED"), lambda r: r.update(native_hia_calls=1)):
                value = copy.deepcopy(base)
                change(value)
                path.write_text(json.dumps(value))
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, "host/PC/Q35"):
                    vector.read_reference(path, types.SimpleNamespace())


class ScratchReplayControls(unittest.TestCase):
    def test_distinct_real_receipts_compare_all_scratch_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            original, replay = Path(temporary) / "original", Path(temporary) / "replay"
            original.mkdir(); replay.mkdir()
            filename = "expected-piov-scratch.bin"
            (original / filename).write_bytes(bytes(40960))
            (replay / filename).write_bytes(bytes(40960))
            saved = dict(status="PASS", count=7, expected_vector_scratch=roles.identity(original / filename))
            actual = dict(status="PASS", count=7, expected_vector_scratch=roles.identity(replay / filename))
            vector.compare_observations(original, replay, "piov", saved, actual)
            self.assertNotEqual(saved["expected_vector_scratch"]["path"], actual["expected_vector_scratch"]["path"])
            changed = copy.deepcopy(actual)
            changed["expected_vector_scratch"] = saved["expected_vector_scratch"]
            with self.assertRaisesRegex(ValueError, "receipt roles"):
                vector.compare_observations(original, replay, "piov", saved, changed)
            changed = dict(actual, count=8)
            with self.assertRaisesRegex(ValueError, "observation differs"):
                vector.compare_observations(original, replay, "piov", saved, changed)
            payload = bytearray((replay / filename).read_bytes()); payload[-1] = 1
            (replay / filename).write_bytes(payload)
            changed = dict(actual, expected_vector_scratch=roles.identity(replay / filename))
            with self.assertRaisesRegex(ValueError, "receipt roles"):
                vector.compare_observations(original, replay, "piov", saved, changed)


class StimulusControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="vector40-stimulus-controls-")
        cls.fixtures = {}
        for case in vector.cases():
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
            cls.fixtures[case["name"]] = (directory, case, dict(program=program,
                block_size=case["block_size"], missing_second=False), module, observer)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_all_twenty_original_user_programs_and_seed_tables(self):
        self.assertEqual(len(self.fixtures), 20)
        for values in self.fixtures.values():
            with self.subTest(case=values[1]["name"]):
                result = vector.stimulus_binding(*values, MATRIX)
                self.assertEqual(result["syscall_goal"], len(values[2]["program"]["plan"]))
                if values[1]["group"] in ("piov", "piov2"):
                    self.assertTrue(result["seed_table"]["actual_rip_relative_seed_pointer_bound"])
                    self.assertGreater(result["seed_table"]["seed_records"], 0)

    def test_seed_actions_and_rwf_arguments_cannot_change(self):
        values = self.fixtures["piov2-pc-a"]
        for change in (lambda p: p["plan"][3].update(action=0), lambda p: p["plan"][4].update(r9=0),
                       lambda p: p.update(actual_syscall_goal=32), lambda p: p.update(variant="b")):
            fixture = copy.deepcopy(values[2])
            change(fixture["program"])
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "workload"):
                vector.stimulus_binding(values[0], values[1], fixture, values[3], values[4], MATRIX)

    def test_actual_seed_pointer_and_literal_bytes_are_required(self):
        _, case, fixture, _, observer = self.fixtures["piov-pc-a"]
        program = fixture["program"]
        parsed = support.elf(Path(program["linked"]["path"]).read_bytes())
        code = parsed["sections"][".text"]["data"]
        offset = parsed["symbols"]["user_plan"]["value"] - program["entry"]
        seeds = vector.encoded_stimulus(case, observer)[3]
        vector.bind_seed_table(code, offset, seeds)
        literal = code.index(seeds)
        changed = bytearray(code); changed[literal + len(seeds) - 1] ^= 1
        with self.assertRaisesRegex(ValueError, "seed pointer"):
            vector.bind_seed_table(changed, offset, seeds)
        pointer = code.index(b"\x48\x8d\x35")
        changed = bytearray(code); changed[pointer + 3] ^= 1
        with self.assertRaisesRegex(ValueError, "seed pointer"):
            vector.bind_seed_table(changed, offset, seeds)


if __name__ == "__main__":
    unittest.main(verbosity=2)
