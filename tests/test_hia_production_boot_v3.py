#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small entry controls and actual Make/CLI transport; no HIA or guest execution."""
from __future__ import annotations
import copy
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import ensure_hia_production_boot_v3 as entry

VERIFIER_FIXTURE = '''import argparse,hashlib,json,pathlib
p=argparse.ArgumentParser();p.add_argument("--verify-only",required=True);a=p.parse_args()
path=pathlib.Path(a.verify_only);r=json.loads(path.read_bytes())
assert r["schema"]=="heptakernel.disk-init-user-entry-runtime-build.v1"
assert r["status"]=="BUILT" and r["native_linked_object_count"]==105
for row in [r["executable"][k] for k in ("linked","image")]+list(r["source_inputs"].values()):
 raw=pathlib.Path(row["path"]).read_bytes()
 assert len(raw)==row["bytes"] and hashlib.sha256(raw).hexdigest()==row["sha256"]
print(json.dumps(dict(status="BUILT",native_linked_object_count=105,fixture_only=True)))
'''

RUNNER_FIXTURE = '''import argparse,json,pathlib,sys
p=argparse.ArgumentParser()
p.add_argument("--check-sources",action="store_true");p.add_argument("--aggregate",action="store_true")
for n in ("build-report","qemu","qemu-binary","suite","output","execution"):p.add_argument("--"+n)
a=p.parse_args()
if a.check_sources:
 print(json.dumps(dict(status="SOURCE_CHECK_FIXTURE_ONLY")));raise SystemExit(0)
assert a.build_report and a.output
if a.aggregate:
 assert a.execution and not a.qemu and not a.qemu_binary and not a.suite
 before=json.loads(pathlib.Path(a.execution).read_bytes())
 assert before["stage"]=="execution" and before["build_report"]==a.build_report
else:
 assert a.suite=="all" and a.qemu and a.qemu_binary and not a.execution
out=pathlib.Path(a.output);out.mkdir(parents=True,exist_ok=False)
r=dict(stage="aggregate" if a.aggregate else "execution",build_report=a.build_report,
 argv=sys.argv[1:],fixture_only=True,new_guest_executions=0)
(out/"report.json").write_text(json.dumps(r));print(json.dumps(r))
'''


class ProductionEntryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-production-v3-fixture-")
        self.base = Path(self.temporary.name)
        self.root = self.base / "source with spaces"
        for name in set(entry.OWN):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture source: " + name + "\n")
        # Orchestration code is real. The subordinate CLI is an explicit
        # metadata fixture, never a replacement in the project checkout.
        for name in ("tools/ensure_hia_production_boot_v3.py", "tools/ensure_hia_production_boot_v2.py",
                     "tools/qualify_hia_cold_memory_runtime_v1.py", "tools/runtime_build_processes.py",
                     "tools/hia_production_boot_v3.mk"):
            (self.root / name).write_bytes((ROOT / name).read_bytes())
        (self.root / entry.BUILDER).write_text(VERIFIER_FIXTURE)
        self.patches = [patch.object(entry, "ROOT", self.root),
                        patch.object(entry.previous, "ROOT", self.root),
                        patch.object(entry.pipeline, "ROOT", self.root)]
        for change in self.patches: change.start()
        self.original = self.base / "original105 with spaces"
        self.original.mkdir()
        for name in ("kernel.elf", "kernel32.elf", "baseline.json", "component.json", "native.json", "replay.json"):
            (self.original / name).write_bytes(("fixture " + name).encode())
        source = self.root / "src/ancestor.hepta"
        source.parent.mkdir(); source.write_text("unchanged ancestor source\n")
        self.composition = self.original / "report.json"
        self.built = dict(schema=entry.BUILD_SCHEMA, status="BUILT", output=str(self.original),
            native_linked_object_count=105,
            inventory_extension=dict(current_native_objects=105, original_native_objects=104,
                added_native_objects=1, appended_export="native_disk_init_user_entry_state"),
            executable=dict(sealed_inputs=dict(objects=105),
                linked=entry.identity(self.original / "kernel.elf"),
                image=entry.identity(self.original / "kernel32.elf")),
            runtime_qualified=False, default_runtime_installed=False, guest_executions=0,
            hia_compiler_invocations=0, new_native_calls=0, full_linux_acceptance="HOLD",
            baseline_report=entry.identity(self.original / "baseline.json"),
            component_report=entry.identity(self.original / "component.json"),
            component_native_report=entry.identity(self.original / "native.json"),
            component_replay_evidence=entry.identity(self.original / "replay.json"),
            source_inputs={"src/ancestor.hepta":entry.identity(source)})
        entry.save(self.composition, self.built)

    def tearDown(self):
        for change in reversed(self.patches): change.stop()
        self.temporary.cleanup()

    def adopted(self, name="entry"):
        return entry.ensure(self.base / name, adopt_build_report=self.composition)

    def test_adoption_executes_exact_original105_cli_and_binds_both_images(self):
        original = self.composition.read_bytes()
        result = self.adopted()
        self.assertEqual(result["native_objects"], 105)
        self.assertEqual(result["kernel"], {k:self.built["executable"][k] for k in ("linked", "image")})
        self.assertEqual(result["source_inputs"]["Makefile"], entry.identity(self.root / "Makefile"))
        self.assertEqual(len(result["commands"]), 1)
        command = result["commands"][0]
        self.assertEqual(command["argv"], [str(entry.pipeline.PYTHON), "-I", "-S", "-B",
            str(self.root / entry.BUILDER), "--verify-only", str(self.composition)])
        self.assertEqual(command["timeout_seconds"], 7200)
        self.assertTrue(command["process_group_stopped"])
        self.assertFalse(result["runtime_qualified"])
        self.assertEqual(result["new_guest_executions"], 0)
        self.assertEqual(self.composition.read_bytes(), original)
        self.assertEqual(entry.check_report(Path(result["output"]) / "report.json"), result)

    def test_wrong_scope_counts_and_changed_images_are_rejected(self):
        for key, value in (("schema", entry.previous.BUILD_SCHEMA), ("native_linked_object_count",104),
                           ("status","RUNNING"), ("guest_executions",24), ("runtime_qualified",True),
                           ("default_runtime_installed",True), ("full_linux_acceptance","PASS")):
            with self.subTest(key=key):
                bad = copy.deepcopy(self.built); bad[key] = value
                entry.save(self.composition, bad)
                with self.assertRaises(AssertionError): entry.selected_image(self.composition)
        entry.save(self.composition, self.built)
        for name in ("kernel.elf", "kernel32.elf"):
            path = self.original / name; original = path.read_bytes()
            path.write_bytes(b"unverified image replacement")
            with self.subTest(image=name), self.assertRaises(AssertionError):
                entry.selected_image(self.composition)
            path.write_bytes(original)

    def test_composition_replacement_during_verification_is_not_published(self):
        execute = entry.pipeline.execute
        def replace(output, report, spec):
            row = execute(output, report, spec)
            (self.original / "kernel.elf").write_bytes(b"replacement after verifier")
            changed = copy.deepcopy(self.built)
            changed["executable"]["linked"] = entry.identity(self.original / "kernel.elf")
            entry.save(self.composition, changed)
            return row
        with patch.object(entry.pipeline, "execute", replace):
            with self.assertRaisesRegex(AssertionError, "changed during verification"): self.adopted()
        failed = entry.read(self.base / "entry/report.json")
        self.assertEqual(failed["status"], "FAIL")
        self.assertNotIn("kernel", failed)
        self.assertEqual(len(failed["commands"]), 1)

    def test_image_replacement_without_report_update_is_rejected(self):
        execute = entry.pipeline.execute
        def replace(output, report, spec):
            row = execute(output, report, spec)
            (self.original / "kernel32.elf").write_bytes(b"unrecorded replacement")
            return row
        with patch.object(entry.pipeline, "execute", replace), self.assertRaises(AssertionError): self.adopted()
        self.assertEqual(entry.read(self.base / "entry/report.json")["status"], "FAIL")

    def test_changed_makefile_invalidates_old_entry_and_allows_fresh_adoption(self):
        original = self.composition.read_bytes(); first = self.adopted()
        (self.root / "Makefile").write_text("new explicit default selection\n")
        with self.assertRaises(AssertionError): entry.check_report(Path(first["output"]) / "report.json")
        second = self.adopted("new-current-entry")
        self.assertEqual(second["kernel"], first["kernel"])
        self.assertNotEqual(second["source_inputs"]["Makefile"], first["source_inputs"]["Makefile"])
        self.assertEqual(self.composition.read_bytes(), original)
        self.assertFalse(second["ancestor_entry_revalidation_required"])

    def test_changed_entry_source_during_verification_is_rejected(self):
        execute = entry.pipeline.execute
        def replace(output, report, spec):
            row = execute(output, report, spec)
            (self.root / "tools/hia_production_boot_v3.mk").write_text("changed invocation\n")
            return row
        with patch.object(entry.pipeline, "execute", replace):
            with self.assertRaisesRegex(AssertionError, "entry inputs changed"): self.adopted()
        self.assertEqual(entry.read(self.base / "entry/report.json")["status"], "FAIL")

    def test_changed_ancestor_source_is_rejected_by_subordinate_cli(self):
        (self.root / "src/ancestor.hepta").write_text("changed ancestor source\n")
        with self.assertRaises(AssertionError): self.adopted()
        failed = entry.read(self.base / "entry/report.json")
        self.assertEqual(failed["status"], "FAIL")
        self.assertNotEqual(failed["commands"][0]["exit"], 0)
        self.assertTrue(failed["commands"][0]["process_group_stopped"])
        self.assertNotIn("kernel", failed)

    def test_changed_verifier_command_or_log_is_rejected(self):
        result = self.adopted(); path = Path(result["output"]) / "report.json"
        changed = copy.deepcopy(result)
        changed["commands"][0]["argv"][-1] = str(self.base / "another-report.json")
        entry.save(path, changed)
        with self.assertRaises(AssertionError): entry.check_report(path)
        entry.save(path, result)
        Path(result["commands"][0]["stdout"]["path"]).write_text("changed saved output\n")
        with self.assertRaises(AssertionError): entry.check_report(path)

    def test_readback_retains_new_outputs_and_preserves_entry_report(self):
        result = self.adopted(); path = Path(result["output"]) / "report.json"
        original = path.read_bytes(); replay = entry.verify(path, self.base / "readback")
        self.assertEqual(replay["status"], "PASS")
        self.assertEqual(replay["kernel"], result["kernel"])
        self.assertEqual(replay["new_guest_executions"], 0)
        self.assertEqual(path.read_bytes(), original)
        with self.assertRaises(AssertionError): entry.verify(path, self.base / "readback")

    def test_failed_output_and_mutually_exclusive_reuse_are_preserved(self):
        failed = self.base / "failed"; failed.mkdir()
        (failed / "report.json").write_text('{"status":"FAIL"}')
        with self.assertRaises((AssertionError, KeyError)): entry.ensure(failed)
        self.assertEqual((failed / "report.json").read_text(), '{"status":"FAIL"}')
        with self.assertRaises(AssertionError):
            entry.ensure(self.base / "conflict", toolchain_report=self.composition, adopt_build_report=self.composition)
        self.assertFalse((self.base / "conflict").exists())

    def test_fresh_plan_is_lazy_and_preserves_all_original_gates(self):
        inputs = dict(baseline104_report=self.built["baseline_report"])
        roles = {"--core-compiler":"/fixture/core", "--disjoint-compiler-dir":"/fixture/disjoint"}
        relative = Path(os.path.relpath(self.composition, Path.cwd()))
        with patch.object(entry, "fresh_inputs", return_value=(inputs, roles)) as selected:
            iterator = entry.build_specifications(self.base / "fresh", relative)
            first = next(iterator)
            selected.assert_not_called()
            specs = [first, *iterator]
            selected.assert_called_once_with(self.base / "fresh", self.composition)
        self.assertEqual(tuple(row["stage"] for row in specs), entry.BUILD_STAGES)
        self.assertEqual(first["argv"][-2:], ["--toolchain-report", str(self.composition)])
        self.assertEqual(first["script"], "tools/ensure_hia_production_boot_v2.py")
        self.assertEqual(specs[1]["script"], "tests/test_disk_init_user_entry_v1.py")
        self.assertIn("--disjoint-compiler-dir", specs[1]["argv"])
        self.assertEqual(specs[2]["argv"][-2], "--verify-only")
        self.assertEqual(specs[3]["script"], entry.SAVED_CONTROLS)
        self.assertEqual(specs[4]["script"], entry.BUILDER)
        self.assertEqual(specs[4]["timeout_seconds"], 7200)
        self.assertTrue(all("qemu" not in " ".join(row["argv"]).lower() for row in specs))

    def run_make(self, target, **variables):
        values = dict(HIA_PRODUCTION_V3_OUTPUT=str(self.base / "make entry"),
                      HIA_PRODUCTION_V3_ADOPT_BUILD_REPORT=str(self.composition),
                      HIA_PRODUCTION_V3_PYTHON=str(entry.pipeline.PYTHON))
        values.update(variables)
        result = subprocess.run(["make", "--no-print-directory", "-f", "tools/hia_production_boot_v3.mk", target,
            *(name + "=" + value for name, value in values.items())], cwd=self.root,
            capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def test_actual_make_build_and_verify_invoke_new_cli(self):
        original = self.composition.read_bytes()
        self.run_make("build-production-kernel-v3")
        output = self.base / "make entry"
        built = entry.read(output / "report.json")
        self.assertEqual(built["schema"], entry.SCHEMA)
        self.assertEqual(built["status"], "BUILT")
        self.assertEqual(built["native_objects"], 105)
        self.assertEqual(built["commands"][0]["script"], entry.BUILDER)
        self.run_make("verify-production-kernel-v3")
        receipts = list((output / "readbacks").glob("*/report.json"))
        self.assertEqual(len(receipts), 1)
        self.assertEqual(entry.read(receipts[0])["status"], "PASS")
        self.assertEqual(self.composition.read_bytes(), original)

    def test_actual_make_guest_target_invokes_all_then_saved_aggregate(self):
        (self.root / entry.RUNNER).write_text(RUNNER_FIXTURE)
        self.run_make("test-production-kernel-v3", QEMU="/usr/bin/true", QEMU_BINARY="/usr/bin/true")
        output = self.base / "make entry"
        executed = entry.read(output / "execution/report.json")
        aggregated = entry.read(output / "aggregate/report.json")
        self.assertTrue(executed["fixture_only"] and aggregated["fixture_only"])
        self.assertEqual(executed["stage"], "execution")
        self.assertEqual(aggregated["stage"], "aggregate")
        self.assertEqual(executed["argv"][executed["argv"].index("--suite") + 1], "all")
        self.assertEqual(aggregated["argv"][aggregated["argv"].index("--execution") + 1],
                         str(output / "execution/report.json"))
        self.assertEqual(executed["build_report"], str(self.composition))
        self.assertEqual(aggregated["build_report"], str(self.composition))
        self.assertEqual(executed["new_guest_executions"], aggregated["new_guest_executions"])
        self.assertEqual(executed["new_guest_executions"], 0)


if __name__ == "__main__": unittest.main()
