#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test pipeline ordering, refusal and process receipts without HIA or guests."""
from __future__ import annotations
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("cold_pipeline", ROOT / "tools/qualify_hia_cold_memory_runtime_v1.py")
pipeline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pipeline)

SCRIPTS = (
    "tools/ensure_hia_production_boot_v1.py", "tools/restore_hia_production_runtime_toolchains_v1.py",
    *(prefix + stem + suffix for stem in ("paging_config", "memory_commit") for prefix, suffix in (
        ("tests/test_disk_init_", "_v1.py"), ("tools/build_disk_init_", "_runtime_v1.py"),
        ("tests/test_disk_init_", "_runtime_binding_v1.py"),
        ("tests/test_disk_init_", "_runtime_data_v1.py"),
        ("tools/run_disk_init_", "_runtime_v1.py"))),
)


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-cold-pipeline-unit-")
        self.base = Path(self.temporary.name)
        self.root = self.base / "repo"
        self.root.mkdir()
        self.patch = patch.object(pipeline, "ROOT", self.root)
        self.patch.start()
        for name in SCRIPTS:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("# unit-test plan input; never a HIA or guest producer\n")
        self.output = self.base / "pipeline"
        self.output.mkdir()
        self.img = self.base / "kernel-image"
        self.img.write_bytes(b"unit fixture only")
        self.elf = self.base / "kernel-elf"
        self.elf.write_bytes(b"unit fixture only ELF")
        self.original = self.base / "memory-admit.json"
        pipeline.save(self.original, {"unit_only": True})
        b101 = self.base / "baseline101.json"
        pipeline.save(b101, {"native": {"memory_admit_report": pipeline.identity(self.original)}})
        b102 = self.base / "baseline102.json"
        pipeline.save(b102, {"unit_only": True})
        entry = self.base / "entry.json"
        pipeline.save(entry, dict(schema="heptakernel.production-kernel-entry.v1", status="BUILT",
            native_objects=102, composition_report=pipeline.identity(b102), baseline_report=pipeline.identity(b101)))
        tools = self.base / "tools/report.json"
        tools.parent.mkdir()
        names = ["core-compiler", "disjoint-compiler-dir", *["profile-" + str(i) for i in range(11)]]
        argv = [item for name in names for item in ("--" + name, str(self.base / name))]
        pipeline.save(tools, dict(runtime_builder_argv=argv))
        self.options = dict(target="memory", baseline_entry_report=str(entry),
            toolchain_report=str(tools), qemu=str(self.base / "qemu"), qemu_binary=str(self.base / "qemu-binary"))
        for kind, (number, stem) in pipeline.KINDS.items():
            location = self.output / ("runtime" + str(number))
            location.mkdir()
            pipeline.save(location / "report.json", dict(status="BUILT", native_linked_object_count=number,
                executable=dict(image=pipeline.identity(self.img), linked=pipeline.identity(self.elf))))

    def tearDown(self):
        self.patch.stop()
        self.temporary.cleanup()

    def plans(self):
        return list(pipeline.plans(self.output, self.options))

    def make_qualification(self):
        for kind, (number, stem) in pipeline.KINDS.items():
            build = self.output / ("runtime" + str(number) + "/report.json")
            execution_path = self.output / ("execution" + str(number) + "/report.json")
            replay_path = self.output / ("replay" + str(number) + "/report.json")
            execution_path.parent.mkdir()
            replay_path.parent.mkdir()
            base = "heptakernel.disk-init-" + stem.replace("_", "-") + "-runtime-qualification.v1"
            rows = [dict(suite="unit-fixture", case=dict(name=str(i))) for i in range(24)]
            # These records test aggregation refusal; no original verifier is run.
            common = dict(status="PASS", build_report=pipeline.identity(build),
                runtime_image=pipeline.identity(self.img), complete_production_matrix_qualified=True,
                runtime_qualified=True, full_linux_acceptance="HOLD", native_linked_object_count=number,
                counts=dict(boots=24, complete_24_case_matrix=True), results=rows,
                all_captured_cases_semantically_replayed=True, default_runtime_installed=False)
            pipeline.save(execution_path, dict(common, schema=base, development_filtered=False,
                selected_suites=["runtime", "anon", "mprotect", "usercopy"], new_guest_executions=24))
            pipeline.save(replay_path, dict(common, schema=base + ".aggregate", new_guest_executions=0,
                qualified_observed_guest_boots=24, execution_reports=[pipeline.identity(execution_path)]))

    def test_plan_keeps_all_original_gates_and_full_matrices(self):
        rows = self.plans()
        self.assertEqual(len(rows), 16)
        self.assertEqual([row["stage"] for row in rows[:2]], ["verify-baseline102", "verify-toolchains"])
        self.assertLess([r["stage"] for r in rows].index("replay103"), [r["stage"] for r in rows].index("memory-component"))
        for row in rows:
            self.assertNotIn("--smoke", row["argv"])
            self.assertEqual(row["argv"][1:4], ["-I", "-S", "-B"])
            if row["stage"].startswith("execution"):
                index = row["argv"].index("--suite")
                self.assertEqual(row["argv"][index + 1], "all")
        memory = next(row for row in rows if row["stage"] == "memory-component")
        index = memory["argv"].index("--original-report")
        self.assertEqual(memory["argv"][index + 1], str(self.original))

    def test_component_adoption_skips_only_native_and_its_replay(self):
        for kind in ("paging", "memory"):
            self.options[kind + "_component_report"] = str(self.base / (kind + ".json"))
            self.options[kind + "_component_replay_report"] = str(self.base / (kind + "-replay.json"))
        rows = self.plans()
        self.assertEqual(len(rows), 12)
        self.assertFalse(any(row["stage"].endswith("component") for row in rows))
        self.assertEqual(sum(row["stage"].startswith("compose-runtime") for row in rows), 2)
        self.assertEqual(sum(row["stage"].startswith("execution") for row in rows), 2)

    def test_deep_verification_deadlines_preserve_component_limits(self):
        budgets = {row["stage"]:row["timeout_seconds"] for row in self.plans()}
        for stage in ("verify-baseline102", "compose-runtime103", "compose-runtime104",
                      "execution103", "execution104", "replay103", "replay104"):
            self.assertEqual(budgets[stage], 7200)
        self.assertEqual(budgets["verify-toolchains"], 600)
        for kind in ("paging", "memory"):
            self.assertEqual(budgets[kind+"-component"], 1800)
            self.assertEqual(budgets[kind+"-component-replay"], 300)
        for number in (103, 104):
            self.assertEqual(budgets["binding-controls"+str(number)], 1800)
            self.assertEqual(budgets["data-controls"+str(number)], 300)

    def test_half_adoption_is_refused(self):
        self.options["paging_component_report"] = "/unit-only/adopted.json"
        with self.assertRaises(AssertionError):
            self.plans()

    def test_paging_is_a_complete_independent_target(self):
        self.options["target"] = "paging"
        rows = self.plans()
        self.assertEqual(len(rows), 9)
        self.assertEqual(rows[-1]["stage"], "replay103")
        self.assertFalse(any("104" in row["stage"] for row in rows))

    def test_changed_final_image_is_refused_before_controls_or_guests(self):
        self.img.write_bytes(b"changed fixture")
        with self.assertRaises(AssertionError):
            self.plans()

    def test_duplicate_or_incomplete_case_records_are_rejected(self):
        self.make_qualification()
        self.assertEqual(len(pipeline.qualification(self.output, self.options)), 2)
        target = self.output / "replay103/report.json"
        original = pipeline.read(target)
        for rows in (original["results"][:-1], original["results"][:-1] + original["results"][:1]):
            changed = copy.deepcopy(original)
            changed["results"] = rows
            pipeline.save(target, changed)
            with self.assertRaises(AssertionError):
                pipeline.qualification(self.output, self.options)

    def test_smoke_flags_cannot_gain_complete_matrix_credit(self):
        self.make_qualification()
        path = self.output / "execution103/report.json"
        execution = pipeline.read(path)
        execution["development_filtered"] = True
        pipeline.save(path, execution)
        replay_path = self.output / "replay103/report.json"
        replay = pipeline.read(replay_path)
        replay["execution_reports"] = [pipeline.identity(path)]
        pipeline.save(replay_path, replay)
        with self.assertRaises(AssertionError):
            pipeline.qualification(self.output, self.options)

    def test_nonzero_stage_preserves_diagnostics_and_stops(self):
        output = pipeline.fresh(self.base / "failed-stage")
        script = self.root / "tests/stage.py"
        script.write_text("import sys\nprint('partial diagnostic', flush=True)\nsys.exit(7)\n")
        report = dict(commands=[])
        with self.assertRaises(AssertionError):
            pipeline.execute(output, report, pipeline.specification("probe", "tests/stage.py", [], 5))
        self.assertEqual(len(report["commands"]), 1)
        command = report["commands"][0]
        self.assertEqual(command["exit"], 7)
        self.assertTrue(command["process_group_stopped"])
        self.assertEqual(Path(command["stdout"]["path"]).read_text(), "partial diagnostic\n")
        self.assertEqual(pipeline.read(output / "report.json")["commands"], report["commands"])

    def test_successful_stage_has_exact_recorded_argv(self):
        output = pipeline.fresh(self.base / "passed-stage")
        script = self.root / "tests/stage.py"
        script.write_text("import sys\nprint(sys.argv[1])\n")
        report = dict(commands=[])
        spec = pipeline.specification("probe", "tests/stage.py", ["argument with spaces"], 5)
        command = pipeline.execute(output, report, spec)
        self.assertEqual(command["argv"], spec["argv"])
        self.assertEqual(command["exit"], 0)
        self.assertEqual(Path(command["stdout"]["path"]).read_text(), "argument with spaces\n")

    def test_child_receives_and_records_c_locale_despite_localized_parent(self):
        output = pipeline.fresh(self.base / "locale-stage")
        script = self.root / "tests/stage.py"
        script.write_text("import json, os\nprint(json.dumps({key: os.environ.get(key) "
                          "for key in ('LANG', 'LC_ALL', 'TMPDIR')}))\n")
        report = dict(commands=[])
        with patch.dict(pipeline.os.environ, {"LANG": "zh_CN.UTF-8", "LC_ALL": "zh_CN.UTF-8"}):
            command = pipeline.execute(output, report,
                pipeline.specification("locale", "tests/stage.py", [], 5))
            self.assertEqual(pipeline.os.environ["LC_ALL"], "zh_CN.UTF-8")
        observed = pipeline.read(command["stdout"]["path"])
        expected = dict(LANG="C", LC_ALL="C", TMPDIR=str(output / "temporary"))
        self.assertEqual(observed, expected)
        self.assertEqual(command["environment"], expected)
        self.assertEqual(pipeline.read(output / "report.json")["commands"][0]["environment"], expected)

    def test_existing_and_in_checkout_outputs_are_refused(self):
        with self.assertRaises(AssertionError):
            pipeline.fresh(self.output)
        with self.assertRaises(AssertionError):
            pipeline.fresh(self.root / "generated")
        self.assertFalse((self.root / "generated").exists())

    def test_duplicate_json_keys_are_rejected(self):
        path = self.base / "duplicate.json"
        path.write_text('{"status":"FAIL","status":"PASS"}')
        with self.assertRaises(AssertionError):
            pipeline.read(path)


if __name__ == "__main__":
    unittest.main()
