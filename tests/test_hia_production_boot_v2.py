#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Entry-layer controls; these fixtures execute no HIA or guest kernels."""
from __future__ import annotations
import copy
import json
import os
import shlex
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import ensure_hia_production_boot_v2 as entry


class ProductionEntryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-production-v2-driver-")
        self.base = Path(self.temporary.name)
        self.root = self.base / "source"
        for name in (*entry.OWN, entry.BUILDER):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture source: " + name + "\n")
        self.patches = [patch.object(entry, "ROOT", self.root), patch.object(entry.pipeline, "ROOT", self.root)]
        for change in self.patches:
            change.start()
        self.original = self.base / "original104"
        self.original.mkdir()
        for name in ("kernel.elf", "kernel32.elf", "baseline.json", "component.json", "replay.json"):
            (self.original / name).write_bytes(("fixture " + name).encode())
        self.composition = self.original / "report.json"
        self.built = dict(schema=entry.BUILD_SCHEMA, status="BUILT", output=str(self.original),
            native_linked_object_count=104, inventory_extension={"current_native_objects":104},
            executable={"sealed_inputs":{"objects":104},
                "linked":entry.identity(self.original / "kernel.elf"),
                "image":entry.identity(self.original / "kernel32.elf")},
            runtime_qualified=False, default_runtime_installed=False, guest_executions=0,
            hia_compiler_invocations=0, new_native_calls=0, full_linux_acceptance="HOLD",
            baseline_report=entry.identity(self.original / "baseline.json"),
            component_report=entry.identity(self.original / "component.json"),
            component_saved_replay=entry.identity(self.original / "replay.json"))
        entry.save(self.composition, self.built)

    def tearDown(self):
        for change in reversed(self.patches):
            change.stop()
        self.temporary.cleanup()

    def execute_fixture(self, output, report, spec):
        # Simulate only the original CLI receipt. No compiled fixture is loaded.
        out, err = (output / (spec["stage"] + "." + stream) for stream in ("stdout", "stderr"))
        out.write_text('{"status":"BUILT","native_objects":104}\n')
        err.write_bytes(b"")
        row = dict(spec, cwd=str(self.root), environment=entry.pipeline.stage_environment(output),
                   exit=0, pid=123, start_new_session=True, process_group_stopped=True,
                   error=None, cleanup_error=None, timed_out=False,
                   stdout=entry.identity(out), stderr=entry.identity(err))
        report["commands"].append(row)
        entry.save(output / "report.json", report)
        return row

    def adopted(self):
        with patch.object(entry.pipeline, "execute", self.execute_fixture):
            result = entry.ensure(self.base / "entry", adopt_build_report=self.composition)
        return result

    def test_adoption_binds_original104_and_exact_original_verifier(self):
        result = self.adopted()
        self.assertEqual(result["native_objects"], 104)
        self.assertEqual(result["kernel"], {k:self.built["executable"][k] for k in ("linked", "image")})
        self.assertEqual(len(result["commands"]), 1)
        self.assertEqual(result["commands"][0]["argv"][-2:], ["--verify-only", str(self.composition)])
        self.assertEqual(result["commands"][0]["timeout_seconds"], 7200)
        self.assertFalse(result["runtime_qualified"])
        self.assertEqual(result["new_guest_executions"], 0)
        self.assertEqual(entry.check_report(Path(result["output"]) / "report.json"), result)

    def test_wrong_images_or_counts_cannot_be_selected(self):
        for key, value in (("native_linked_object_count",103), ("status","RUNNING"),
                           ("guest_executions",24), ("runtime_qualified",True),
                           ("default_runtime_installed",True), ("full_linux_acceptance","PASS")):
            with self.subTest(key=key):
                bad = copy.deepcopy(self.built); bad[key] = value
                entry.save(self.composition, bad)
                with self.assertRaises(AssertionError):
                    entry.selected_image(self.composition)
        entry.save(self.composition, self.built)
        (self.original / "kernel.elf").write_bytes(b"changed bytes")
        with self.assertRaises(AssertionError):
            entry.selected_image(self.composition)

    def test_adoption_refuses_composition_changed_during_original_verification(self):
        verified = entry.identity(self.composition)
        def replace_after_verification(output, report, spec):
            row = self.execute_fixture(output, report, spec)
            (self.original / "kernel.elf").write_bytes(b"unverified replacement kernel")
            changed = copy.deepcopy(self.built)
            changed["executable"]["linked"] = entry.identity(self.original / "kernel.elf")
            entry.save(self.composition, changed)
            return row
        with patch.object(entry.pipeline, "execute", replace_after_verification):
            with self.assertRaisesRegex(AssertionError, "changed during verification"):
                entry.ensure(self.base / "entry", adopt_build_report=self.composition)
        failed = entry.read(self.base / "entry/report.json")
        self.assertEqual(failed["status"], "FAIL")
        self.assertNotEqual(entry.identity(self.composition), verified)
        self.assertNotIn("kernel", failed)
        self.assertEqual(len(failed["commands"]), 1)

    def test_changed_entry_source_invalidates_saved_selection(self):
        result = self.adopted()
        (self.root / "Makefile").write_text("changed default entry\n")
        with self.assertRaises(AssertionError):
            entry.check_report(Path(result["output"]) / "report.json")

    def test_changed_verifier_invocation_is_rejected(self):
        result = self.adopted()
        result["commands"][0]["argv"][-1] = str(self.base / "another-report.json")
        entry.save(Path(result["output"]) / "report.json", result)
        with self.assertRaises(AssertionError):
            entry.check_report(Path(result["output"]) / "report.json")

    def test_replay_gets_fresh_retained_output_and_preserves_build_report(self):
        result = self.adopted(); path = Path(result["output"]) / "report.json"
        before = path.read_bytes()
        with patch.object(entry.pipeline, "execute", self.execute_fixture):
            replay = entry.verify(path, self.base / "readback")
        self.assertEqual(replay["status"], "PASS")
        self.assertEqual(replay["new_guest_executions"], 0)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(replay["kernel"], result["kernel"])
        with self.assertRaises(AssertionError):
            entry.verify(path, self.base / "readback")

    def test_failed_directory_and_mutually_exclusive_reuse_are_preserved(self):
        failed = self.base / "failed"; failed.mkdir()
        (failed / "report.json").write_text('{"status":"FAIL"}')
        with self.assertRaises((AssertionError, KeyError)):
            entry.ensure(failed)
        self.assertEqual((failed / "report.json").read_text(), '{"status":"FAIL"}')
        with self.assertRaises(AssertionError):
            entry.ensure(self.base / "conflict", toolchain_report=self.composition, adopt_build_report=self.composition)
        self.assertFalse((self.base / "conflict").exists())

    def fake_plans(self, names):
        return [dict(stage=name) for name in names]

    def test_fresh_sequence_contains_all_build_gates_and_no_guest_stage(self):
        names = list(entry.BUILD_STAGES[:5]) + ["execution103", "replay103"] + list(entry.BUILD_STAGES[5:]) + ["execution104", "replay104"]
        with patch.object(entry.pipeline, "plans", return_value=iter(self.fake_plans(names))):
            specs = list(entry.build_specifications(self.base / "fresh"))
        self.assertEqual([s["stage"] for s in specs], ["build-baseline102", *entry.BUILD_STAGES])
        self.assertEqual(specs[0]["timeout_seconds"], 14400)

    def test_missing_reordered_or_unknown_original_stage_is_rejected(self):
        for names in (entry.BUILD_STAGES[:-1], tuple(reversed(entry.BUILD_STAGES)), (*entry.BUILD_STAGES, "unknown")):
            with self.subTest(names=names), patch.object(entry.pipeline, "plans", return_value=iter(self.fake_plans(names))):
                with self.assertRaises(AssertionError):
                    list(entry.build_specifications(self.base / "fresh"))

    def test_relative_toolchain_input_has_one_canonical_recorded_path(self):
        relative = Path(os.path.relpath(self.composition, Path.cwd()))
        captured = []
        def plans(output, options):
            captured.append(options)
            return iter(self.fake_plans(entry.BUILD_STAGES))
        with patch.object(entry.pipeline, "plans", side_effect=plans):
            specs = list(entry.build_specifications(self.base / "fresh", relative))
        self.assertEqual(specs[0]["argv"][-2:], ["--toolchain-report", str(self.composition)])
        self.assertEqual(captured[0]["toolchain_report"], str(self.composition))

    def root_make_dry_run(self, goals, variables):
        environment = dict(os.environ)
        for key in ("MAKEFLAGS", "MFLAGS", "MAKEFILES", "GNUMAKEFLAGS"):
            environment.pop(key, None)
        result = subprocess.run(["make", "--no-print-directory", "-n", *goals, *variables],
                                cwd=ROOT, env=environment, capture_output=True,
                                text=True, check=True)
        self.assertEqual(result.stderr, "")
        return shlex.split(result.stdout.replace("\\\n", " "))

    def test_explicit_runtime104_make_selects_exact_adoption(self):
        destination = self.base / "default104-dry-run"
        arguments = self.root_make_dry_run(["production-kernel-v2"], [
            "HIA_PRODUCTION_V2_PYTHON=/usr/bin/python3",
            "HIA_PRODUCTION_V2_OUTPUT=" + str(destination),
            "HIA_PRODUCTION_V2_TOOLCHAIN_REPORT=",
            "HIA_PRODUCTION_V2_ADOPT_BUILD_REPORT=" + str(self.composition)])
        self.assertEqual(arguments, ["/usr/bin/python3", "-I", "-S", "-B",
            "tools/ensure_hia_production_boot_v2.py", "--output", str(destination),
            "--adopt-build-report", str(self.composition)])
        self.assertFalse(destination.exists())

    def test_explicit_legacy_make_still_selects_exact_runtime102_entry(self):
        destination = self.base / "legacy102-dry-run"
        composition = self.base / "original102" / "report.json"
        arguments = self.root_make_dry_run(["production-kernel"], [
            "PYTHON=/usr/bin/python3", "HIA_PRODUCTION_OUTPUT=" + str(destination),
            "HIA_PRODUCTION_TOOLCHAIN_REPORT=",
            "HIA_PRODUCTION_ADOPT_BUILD_REPORT=" + str(composition)])
        self.assertEqual(arguments, ["/usr/bin/python3", "-I", "-S", "-B",
            "tools/ensure_hia_production_boot_v1.py", "--output", str(destination),
            "--adopt-build-report", str(composition)])
        self.assertFalse(destination.exists())

    def test_make_guest_target_keeps_complete_matrix_and_original_aggregator(self):
        result = subprocess.run(["make", "-n", "-f", "tools/hia_production_boot_v2.mk", "test-production-kernel-v2"],
                                cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertIn("--suite all", result.stdout)
        self.assertIn("--aggregate", result.stdout)
        self.assertIn("tools/run_disk_init_memory_commit_runtime_v1.py", result.stdout)
        self.assertIn("tests/test_disk_init_memory_commit_runtime_binding_v1.py", result.stdout)


if __name__ == "__main__":
    unittest.main()
