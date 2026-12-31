#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded transport controls using metadata fixtures, never HIA or guests."""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("runtime104_campaign", ROOT / "tools/qualify_disk_init_memory_commit_runtime_v1.py")
campaign = importlib.util.module_from_spec(spec)
spec.loader.exec_module(campaign)
pipeline = campaign.pipeline

FIXTURE = r'''# Explicit orchestration fixture; no kernel or guest is executed.
import hashlib,json,os,sys
from pathlib import Path
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def save(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,sort_keys=True)+"\n")
def option(flag):return sys.argv[sys.argv.index(flag)+1]
name=Path(__file__).name
print("METADATA FIXTURE ONLY",name,flush=True)
if os.environ.get("HIA_CAMPAIGN_FIXTURE_FAIL")==name:raise SystemExit(7)
if name=="build_disk_init_memory_commit_runtime_v1.py":
    path=Path(option("--verify-only"));built=json.loads(path.read_text())
    assert built["unit_fixture_only"] is True
    if os.environ.get("HIA_CAMPAIGN_FIXTURE_CHANGE_IMAGE"):
        Path(built["executable"]["image"]["path"]).write_bytes(b"replaced fixture")
elif name=="test_disk_init_memory_commit_runtime_binding_v1.py":
    save(option("--output"),dict(unit_fixture_only=True,status="PASS",
        schema="heptakernel.production-memory-commit-runtime-binding-controls.v1",
        original_images=[identity(option("--linked")),identity(option("--image"))]))
elif name=="test_disk_init_memory_commit_runtime_data_v1.py":
    save(option("--output"),dict(unit_fixture_only=True,status="PASS",
        schema="heptakernel.production-memory-commit-runtime-data-controls.v1"))
else:
    assert name=="run_disk_init_memory_commit_runtime_v1.py"
    path=Path(option("--build-report"));built=json.loads(path.read_text())
    aggregate="--aggregate" in sys.argv
    schema="heptakernel.disk-init-memory-commit-runtime-qualification.v1"
    common=dict(unit_fixture_only=True,schema=schema+".aggregate" if aggregate else schema,
        status="PASS",build_report=identity(path),runtime_image=built["executable"]["image"],
        native_linked_object_count=104,runtime_qualified=True,
        complete_production_matrix_qualified=True,counts=dict(boots=24,complete_24_case_matrix=True),
        all_captured_cases_semantically_replayed=True,default_runtime_installed=False,
        full_linux_acceptance="HOLD",new_guest_executions=0 if aggregate else 24)
    if aggregate:
        common.update(qualified_observed_guest_boots=24,execution_reports=[identity(option("--execution"))])
    else:
        assert option("--suite")=="all" and "--smoke" not in sys.argv
        common.update(development_filtered=False,selected_suites=["runtime","anon","mprotect","usercopy"])
    save(Path(option("--output"))/"report.json",common)
'''


class CampaignTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="runtime104-campaign-metadata-tests-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / "repository with spaces"
        self.root.mkdir()
        for module in (campaign, pipeline):
            handle = patch.object(module, "ROOT", self.root)
            handle.start(); self.addCleanup(handle.stop)
        for name in campaign.OWN:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("# explicit metadata fixture source\n")
        for name in (campaign.BUILDER, campaign.BINDINGS, campaign.DATA, campaign.RUNNER):
            (self.root / name).write_text(FIXTURE)
        self.output = self.base / "campaign output"
        self.linked, self.image = self.base / "linked fixture", self.base / "image fixture"
        self.linked.write_bytes(b"metadata only, not ELF64")
        self.image.write_bytes(b"metadata only, not ELF32")
        self.build = self.base / "raw build report.json"
        pipeline.save(self.build, dict(unit_fixture_only=True, schema=campaign.BUILD_SCHEMA,
            status="BUILT", native_linked_object_count=104, runtime_qualified=False, guest_executions=0,
            executable={key: pipeline.identity(path) for key, path in (("linked", self.linked), ("image", self.image))}))
        self.qemu = self.base / "unused qemu fixture"
        self.qemu.write_bytes(b"not an executable")
        self.fs_tool = self.base / "unused filesystem fixture"
        self.fs_tool.write_bytes(b"not an executable")
        handle = patch.dict(os.environ, {name: str(self.fs_tool) for name in ("MKE2FS", "DEBUGFS", "E2FSCK")})
        handle.start(); self.addCleanup(handle.stop)
        self.args = argparse.Namespace(build_report=self.build, qemu=self.qemu, qemu_binary=self.qemu, output=self.output)
        self.options = {key: str(getattr(self.args, key)) for key in ("build_report", "qemu", "qemu_binary")}

    def test_exact_five_original_commands_with_full_suite_and_saved_replay(self):
        selected = campaign.selection(self.build)
        rows = campaign.plans(self.output, self.options, selected)
        self.assertEqual([row["stage"] for row in rows],
            ["verify-runtime104", "binding-controls104", "data-controls104", "execution104", "replay104"])
        self.assertEqual([row["script"] for row in rows],
            [campaign.BUILDER, campaign.BINDINGS, campaign.DATA, campaign.RUNNER, campaign.RUNNER])
        self.assertEqual([row["timeout_seconds"] for row in rows], [7200, 1800, 1800, 7200, 7200])
        self.assertEqual(rows[0]["argv"][5:], ["--verify-only", str(self.build)])
        self.assertEqual(rows[1]["argv"][5:], ["--linked", str(self.linked), "--image", str(self.image),
            "--output", str(self.output / "binding-controls.json")])
        self.assertEqual(rows[3]["argv"][5:], ["--build-report", str(self.build), "--qemu", str(self.qemu),
            "--qemu-binary", str(self.qemu), "--suite", "all", "--output", str(self.output / "execution104")])
        self.assertEqual(rows[4]["argv"][5:], ["--aggregate", "--build-report", str(self.build), "--execution",
            str(self.output / "execution104/report.json"), "--output", str(self.output / "replay104")])
        for row in rows:
            self.assertEqual(row["argv"][1:4], ["-I", "-S", "-B"])
            self.assertNotIn("--smoke", row["argv"])

    def test_only_original_built104_and_exact_images_are_selected(self):
        original = pipeline.read(self.build)
        for field, value in (("schema", "wrong"), ("status", "BUILDING"),
                             ("native_linked_object_count", 103), ("runtime_qualified", True),
                             ("guest_executions", 1)):
            with self.subTest(field=field):
                changed = dict(original); changed[field] = value; pipeline.save(self.build, changed)
                with self.assertRaises(AssertionError): campaign.selection(self.build)
        pipeline.save(self.build, original)
        self.image.write_bytes(b"changed image")
        with self.assertRaises(AssertionError): campaign.selection(self.build)

    def test_real_subprocess_transport_uses_private_output_and_keeps_original_inputs(self):
        before = self.build.read_bytes(), self.linked.read_bytes(), self.image.read_bytes()
        report = campaign.run(self.args)
        self.assertEqual(report["status"], "PASS")
        self.assertFalse(report["kernel_rebuilt"])
        self.assertEqual(len(report["commands"]), 5)
        self.assertEqual(before, (self.build.read_bytes(), self.linked.read_bytes(), self.image.read_bytes()))
        self.assertEqual((self.output / "temporary").stat().st_mode & 0o777, 0o700)
        for row in report["commands"]:
            self.assertEqual(row["environment"], dict(TMPDIR=str(self.output / "temporary"), LANG="C", LC_ALL="C"))
            self.assertEqual(row["exit"], 0)
            self.assertTrue(row["process_group_stopped"])
            self.assertIn(b"METADATA FIXTURE ONLY", pipeline.checked(row["stdout"]).read_bytes())
        for key in ("execution", "replay"):
            self.assertTrue(pipeline.read(report["original_reports"][key]["path"])["unit_fixture_only"])

    def test_original_failure_stops_later_stages_and_preserves_failed_output(self):
        with patch.dict(os.environ, HIA_CAMPAIGN_FIXTURE_FAIL=Path(campaign.BUILDER).name):
            with self.assertRaises(AssertionError): campaign.run(self.args)
        report = pipeline.read(self.output / "report.json")
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(len(report["commands"]), 1)
        self.assertEqual(report["commands"][0]["exit"], 7)
        self.assertFalse((self.output / "binding-controls.json").exists())
        saved = (self.output / "report.json").read_bytes()
        with self.assertRaises(AssertionError): campaign.run(self.args)
        self.assertEqual((self.output / "report.json").read_bytes(), saved)

    def test_post_verifier_image_replacement_stops_before_controls_or_guests(self):
        with patch.dict(os.environ, HIA_CAMPAIGN_FIXTURE_CHANGE_IMAGE="1"):
            with self.assertRaises(AssertionError): campaign.run(self.args)
        report = pipeline.read(self.output / "report.json")
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(len(report["commands"]), 1)
        self.assertFalse((self.output / "binding-controls.json").exists())

    def test_result_receipts_reject_changed_selection_filtered_cases_and_false_scope(self):
        report = campaign.run(self.args)
        selected = report["selection"]
        path = self.output / "replay104/report.json"
        original = pipeline.read(path)
        changes = [("build_report", dict(selected["build_report"], sha256="0" * 64)),
                   ("runtime_image", dict(selected["images"]["image"], sha256="0" * 64)),
                   ("complete_production_matrix_qualified", False), ("runtime_qualified", False),
                   ("new_guest_executions", 1), ("default_runtime_installed", True),
                   ("counts", dict(boots=23, complete_24_case_matrix=False)),
                   ("execution_reports", [])]
        for key, value in changes:
            with self.subTest(key=key):
                changed = copy.deepcopy(original); changed[key] = value; pipeline.save(path, changed)
                with self.assertRaises(AssertionError): campaign.original_results(self.output, selected)
        pipeline.save(path, original)

    def test_recorded_commands_and_raw_logs_are_bound(self):
        report = campaign.run(self.args)
        changed = copy.deepcopy(report)
        changed["commands"][3]["argv"].append("--smoke")
        with self.assertRaises(AssertionError): campaign.check_commands(self.output, changed)
        Path(report["commands"][0]["stdout"]["path"]).write_bytes(b"replaced raw stream")
        with self.assertRaises(AssertionError): campaign.check_commands(self.output, report)


if __name__ == "__main__":
    unittest.main()
