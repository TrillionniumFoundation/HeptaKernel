#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test orchestration refusal and process plumbing without HIA or guests.

Synthetic dictionaries test only wrapper metadata checks; they cannot pass
the unchanged original producer or semantic replay readers.
"""
from __future__ import annotations
import argparse
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import qualify_disk_init_umask_runtime109_v1 as pipeline

SCRIPTS = (pipeline.BUILDER, pipeline.RUNNER,
    "tools/build_disk_init_user_entry_runtime_v1.py", "tools/restore_hia_production_runtime_toolchains_v1.py",
    "tools/restore_hia_qualified_qemu_v1.py", "tests/disk_init_fs_umask_boot_v1_build_support.py",
    "tests/test_disk_init_fs_umask_boot_v1.py", "tests/disk_init_umask_frame_v1_build.py",
    "tests/fs_umask_frame_v1_build_support.py", "tests/test_fs_umask_frame_v1.py")


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-umask-pipeline-unit-")
        self.base = Path(self.temporary.name)
        self.root = self.base / "checkout"
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patch.object(pipeline, "ROOT", self.root))
        self.stack.enter_context(patch.object(pipeline.process, "ROOT", self.root))
        for name in set(SCRIPTS) | set(pipeline.OWN):
            self.write(self.root / name, b"# Unit-only placeholder; no HIA or guest execution.\n")
        self.output = self.base / "campaign"
        original = self.base / "baseline/guest32.elf"
        self.write(original, b"unit-only original image, not executable")
        self.baseline_path = self.base / "baseline/report.json"
        source = "tools/build_disk_init_user_entry_runtime_v1.py"
        self.json(self.baseline_path, dict(schema="heptakernel.disk-init-user-entry-runtime-build.v1",
            status="BUILT", native_linked_object_count=105, runtime_qualified=False, full_linux_acceptance="HOLD",
            tools=dict(python=pipeline.identity(pipeline.process.PYTHON)),
            source_inputs={source: pipeline.identity(self.root / source)}, executable=dict(image=pipeline.identity(original))))
        tools = self.base / "toolchains/report.json"
        flags = ["--core-compiler", *["--" + name + "-compiler-dir" for name in pipeline.PROFILES[1:]]]
        argv = [item for flag, name in zip(flags, pipeline.PROFILES, strict=True)
                for item in (flag, str(self.base / "toolchains/profiles" / name))]
        self.json(tools, dict(schema="heptakernel.production-runtime-toolchain-restoration.v1", status="PASS",
            output=str(tools.parent), profile_order=list(pipeline.PROFILES), runtime_builder_argv=argv))
        qemu = self.base / "qemu"
        qpaths = dict(qemu=qemu / "runtime/run-qemu", qemu_binary=qemu / "runtime/usr/bin/qemu-system-x86_64")
        for path in qpaths.values():
            self.write(path, b"unit-only QEMU placeholder, not executable")
        self.json(qemu / "report.json", dict(schema="heptakernel.hia-qualified-qemu-restoration.v1",
            status="RESTORED_QUALIFIED", output=str(qemu), **{key: dict(pipeline.identity(path), mode=0o644) for key, path in qpaths.items()}))
        self.options = dict.fromkeys(pipeline.INPUTS)
        self.options.update(baseline_report=str(self.baseline_path), toolchain_report=str(tools), qemu_restoration=str(qemu))

    def tearDown(self):
        self.stack.close()
        self.temporary.cleanup()

    def write(self, path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def json(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        pipeline.save(path, value)

    def make_records(self):
        for path in pipeline.component_paths(self.output, self.options).values():
            self.json(path, dict(unit_metadata_only=True))
        image, linked = self.output / "build/guest32.elf", self.output / "build/guest.elf"
        self.write(image, b"unit-only 109 image, not executable")
        self.write(linked, b"unit-only linked image, not executable")
        build_path = self.output / "build/report.json"
        self.json(build_path, dict(schema=pipeline.BUILD_SCHEMA, status="BUILT", native_linked_object_count=109,
            runtime_qualified=False, full_linux_acceptance="HOLD", hia_compiler_invocations=0, new_native_calls=0, guest_executions=0,
            inputs=dict(baseline=pipeline.identity(self.baseline_path),
                **{name: pipeline.identity(path) for name, path in pipeline.component_paths(self.output, self.options).items()}),
            executable=dict(image=pipeline.identity(image), linked=pipeline.identity(linked))))
        common = dict(status="PASS", build_report=pipeline.identity(build_path), runtime_image=pipeline.identity(image),
            unconnected_report=pipeline.identity(self.baseline_path),
            unconnected_image=pipeline.read(self.baseline_path)["executable"]["image"], native_linked_object_count=109,
            runtime_qualified=True, complete_production_matrix_qualified=True, bounded_singleton_umask_qualified=True,
            default_runtime_installed=False, full_linux_acceptance="HOLD", execution_clock={"unit_metadata_only": True})
        calls = [16] * 4 + list(range(1, 16))
        masks = [9] * 4 + [1, 1, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 7, 7]
        results = [dict(case=dict(name="metadata-only-" + str(i)), observations=dict(actual_syscalls=n,
            completed_returns=n, umask_calls=m)) for i, (n, m) in enumerate(zip(calls, masks, strict=True))]
        execution_path = self.output / "guest/report.json"
        self.json(execution_path, dict(common, schema=pipeline.GUEST_SCHEMA, development_filtered=False,
            new_guest_executions=45, retained_case_count=24, positive_and_retained_boots=43, separate_original_bridge_controls=2,
            umask_results=results, unconnected_controls=[dict(case=dict(name="unit-control-" + str(i))) for i in range(2)],
            umask_totals=dict(actual_syscalls=184, completed_returns=184, umask_calls=104),
            retained_execution=dict(build_report=common["build_report"], runtime_image=common["runtime_image"],
                complete_24_case_matrix=True, new_guest_executions=24, counts=dict(boots=24)),
            all_captured_cases_semantically_replayed=True, current_execution_clock_bound=True,
            historical_timestamps_compared_across_clock_domains=False,
            qemu_restoration_report=pipeline.identity(Path(self.options["qemu_restoration"]) / "report.json"),
            prefix_transition_observation=dict(complete_prefix_matrix=True, observed_prefixes=16)))
        semantic = self.output / "guest-replay/semantic-replay.json"
        self.json(semantic, dict(unit_metadata_only=True))
        self.json(self.output / "guest-replay/report.json", dict(common, schema=pipeline.GUEST_SCHEMA + ".aggregate",
            execution=pipeline.identity(execution_path), saved_execution_clock_reused=True,
            original_observer_functions_unchanged=True, every_captured_case_semantically_replayed=True,
            recorded_guest_executions=45, retained_cases=24, umask_cases=19, negative_controls=2,
            positive_and_retained_boots=43, new_guest_executions=0, new_native_subject_calls=0, new_hia_compiler_invocations=0,
            semantic_replay=pipeline.identity(semantic)))

    def replace_execution(self, value):
        path = self.output / "guest/report.json"
        self.json(path, value)
        replay_path = self.output / "guest-replay/report.json"
        replay = pipeline.read(replay_path)
        replay["execution"] = pipeline.identity(path)
        self.json(replay_path, replay)

    def test_fresh_plan_uses_original_producers_and_full_campaign(self):
        rows = pipeline.plans(self.output, self.options)
        self.assertEqual([r["stage"] for r in rows], ["guest-source-check", "baseline105-readback", "toolchain-readback",
            "qemu-readback", "initializer-build", "initializer-native", "route-build", "frame-build", "frame-native",
            "build109", "build109-readback", "guest109", "guest109-replay"])
        for row in rows:
            self.assertEqual(row["argv"][1:4], ["-I", "-S", "-B"])
            self.assertNotIn("--smoke", row["argv"])
            self.assertNotIn("--suite", row["argv"])
            self.assertEqual(row["argv"][4], row["script_identity"]["path"])
            self.assertTrue(Path(row["argv"][4]).is_relative_to(self.root))
            for argument in row["argv"][5:]:
                if Path(argument).is_absolute():
                    self.assertTrue(Path(argument).is_relative_to(self.base), argument)
        compose = next(r for r in rows if r["stage"] == "build109")["argv"]
        self.assertEqual(compose[compose.index("--baseline-report") + 1], str(self.baseline_path))
        for name, path in pipeline.component_paths(self.output, self.options).items():
            self.assertEqual(compose[compose.index("--" + name.replace("_", "-") + "-report") + 1], str(path))
        self.assertIn("--qemu-restoration", rows[-2]["argv"])
        self.assertIn("--replay", rows[-1]["argv"])

    def test_all_four_adopted_reports_keep_composition_and_guest_gates(self):
        for name in pipeline.COMPONENTS:
            self.options[name + "_report"] = str(self.base / "adopted" / (name + ".json"))
        rows = pipeline.plans(self.output, self.options)
        self.assertEqual(len(rows), 8)
        self.assertEqual([r["stage"] for r in rows[-4:]], ["build109", "build109-readback", "guest109", "guest109-replay"])

    def test_every_partial_adoption_is_refused(self):
        for mask in range(1, 15):
            options = dict(self.options)
            for i, name in enumerate(pipeline.COMPONENTS):
                if mask & (1 << i):
                    options[name + "_report"] = str(self.base / (name + ".json"))
            with self.subTest(mask=mask), self.assertRaises(AssertionError):
                pipeline.plans(self.output, options)

    def test_foreign_checkout_or_changed_baseline_source_is_refused(self):
        original = pipeline.baseline_contract(self.options)
        changed = copy.deepcopy(original)
        row = next(iter(changed["source_inputs"].values()))
        row["path"] = str(self.base / "other-checkout/identical-source.py")
        self.json(self.baseline_path, changed)
        with self.assertRaisesRegex(AssertionError, "canonical source root"):
            pipeline.baseline_contract(self.options)
        self.json(self.baseline_path, original)
        source = Path(next(iter(original["source_inputs"].values()))["path"])
        source.write_bytes(b"changed source")
        with self.assertRaises(AssertionError):
            pipeline.baseline_contract(self.options)

    def test_incomplete_toolchains_and_changed_qemu_are_refused(self):
        path = Path(self.options["toolchain_report"])
        tools = pipeline.read(path)
        tools["runtime_builder_argv"] = tools["runtime_builder_argv"][:-2]
        self.json(path, tools)
        with self.assertRaises(AssertionError):
            pipeline.plans(self.output, self.options)
        qemu = Path(self.options["qemu_restoration"]) / "runtime/run-qemu"
        qemu.write_bytes(b"changed launcher")
        with self.assertRaises(AssertionError):
            pipeline.input_identities(self.options)

    def test_partial_counts_smoke_and_duplicate_cases_cannot_qualify(self):
        self.make_records()
        self.assertEqual(pipeline.qualification(self.output, self.options)["counts"]["guest_boots"], 45)
        original = pipeline.read(self.output / "guest/report.json")
        mutations = [lambda r: r.update(new_guest_executions=44), lambda r: r.update(retained_case_count=23),
            lambda r: r.update(development_filtered=True), lambda r: r["umask_totals"].update(umask_calls=103),
            lambda r: r["umask_totals"].update(actual_syscalls=183),
            lambda r: r["umask_results"][0]["observations"].update(completed_returns=15),
            lambda r: r["unconnected_controls"].pop(),
            lambda r: r["umask_results"].__setitem__(-1, copy.deepcopy(r["umask_results"][0])),
            lambda r: r["prefix_transition_observation"].update(observed_prefixes=15),
            lambda r: r["retained_execution"].update(complete_24_case_matrix=False),
            lambda r: r.update(unconnected_image=r["runtime_image"])]
        for i, mutate in enumerate(mutations):
            with self.subTest(mutation=i):
                value = copy.deepcopy(original)
                mutate(value)
                self.replace_execution(value)
                with self.assertRaises(AssertionError):
                    pipeline.qualification(self.output, self.options)

    def test_saved_replay_must_bind_the_execution_and_execute_nothing(self):
        self.make_records()
        path = self.output / "guest-replay/report.json"
        original = pipeline.read(path)
        for field, value in (("new_guest_executions", 1), ("new_native_subject_calls", 1), ("new_hia_compiler_invocations", 1),
                             ("recorded_guest_executions", 44), ("negative_controls", 1), ("execution", {})):
            with self.subTest(field=field):
                self.json(path, dict(original, **{field: value}))
                with self.assertRaises(AssertionError):
                    pipeline.qualification(self.output, self.options)

    def test_verification_plan_contains_only_original_readers_and_replay(self):
        rows = pipeline.verification_plan(self.base / "readback", dict(output=str(self.output), options=self.options))
        self.assertEqual(len(rows), 4)
        for row in rows:
            self.assertTrue("--verify-only" in row["argv"] or "--replay" in row["argv"])
            self.assertNotIn("--qemu", row["argv"])
            self.assertNotIn("--core-compiler", row["argv"])

    def test_existing_or_overlapping_outputs_are_refused(self):
        self.output.mkdir()
        for path in (self.output, self.root / "output", self.baseline_path.parent / "output",
                     Path(self.options["qemu_restoration"]) / "output"):
            with self.subTest(path=path), self.assertRaises(AssertionError):
                pipeline.fresh_output(path, self.options)

    def test_failed_stage_retains_real_logs_and_private_tool_search_path(self):
        script = self.root / pipeline.RUNNER
        script.write_text("import json, os, sys\nprint(json.dumps({k:os.environ.get(k) for k in ('PATH','LC_ALL','TMPDIR')}), flush=True)\n"
                          "print('intentional unit-stage failure', file=sys.stderr, flush=True)\nsys.exit(7)\n")
        args = argparse.Namespace(**{k: Path(v) if v else None for k, v in self.options.items()}, output=self.output)
        tool_path = str(self.base / "private-ext2/bin")
        with patch.dict(os.environ, {"PATH": tool_path, "LC_ALL": "zh_CN.UTF-8"}), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(AssertionError):
                pipeline.run(args)
        recorded = pipeline.read(self.output / "report.json")
        self.assertEqual(recorded["status"], "FAIL")
        self.assertFalse(recorded["runtime_qualified"])
        self.assertEqual(len(recorded["commands"]), 1)
        command = recorded["commands"][0]
        self.assertEqual(command["exit"], 7)
        self.assertTrue(command["process_group_stopped"])
        self.assertEqual(pipeline.read(command["stdout"]["path"]),
                         dict(PATH=tool_path, LC_ALL="C", TMPDIR=str(self.output / "temporary")))
        self.assertIn("intentional unit-stage failure", Path(command["stderr"]["path"]).read_text())


class CLITests(unittest.TestCase):
    def test_hosted_workflow_uses_one_fresh_checkout_and_preserves_failures(self):
        """Parse the JSON-compatible YAML and compile, but never execute, CI jobs."""
        name = ".github/workflows/hia-umask-runtime109-fresh-v1.yml"
        workflow = json.loads((ROOT / name).read_bytes())
        paths = workflow["on"]["push"]["paths"]
        self.assertIn(name, paths)
        self.assertIn("tools/qualify_disk_init_umask_runtime109_v1.py", paths)
        self.assertIn("tests/test_disk_init_umask_runtime109_pipeline_v1.py", paths)
        self.assertEqual(len(paths), len(set(paths)))
        for path in paths:
            self.assertTrue((ROOT / path).is_file(), path)
            self.assertFalse(any(marker in path for marker in ("*", "?", "[")), path)
        self.assertEqual(workflow["permissions"], dict(contents="read"))
        self.assertIn("workflow_dispatch", workflow["on"])
        self.assertFalse(workflow["concurrency"]["cancel-in-progress"])
        self.assertEqual(len(workflow["jobs"]), 1)
        job = next(iter(workflow["jobs"].values()))
        self.assertEqual(job["defaults"]["run"], dict(shell="bash"))
        self.assertTrue(job["container"].startswith("debian@sha256:"))
        steps = job["steps"]
        by_id = {row["id"]: row for row in steps if "id" in row}
        checkout = [row for row in steps if row.get("uses", "").startswith("actions/checkout@")]
        self.assertEqual(len(checkout), 1)
        self.assertEqual(checkout[0]["with"]["ref"], "${{ github.sha }}")
        self.assertFalse(checkout[0]["with"]["persist-credentials"])
        self.assertNotIn("path", checkout[0]["with"])
        production = (ROOT / ".github/workflows/hia-production-kernel-entry-v3.yml").read_text()
        for row in steps:
            if "uses" in row:
                self.assertIn(row["uses"], production)
        self.assertIn('tools/ensure_hia_production_boot_v3.py --output "$root/entry"', by_id["fresh105"]["run"])
        self.assertIn('--toolchain-report "$root/toolchains/report.json"', by_id["fresh105"]["run"])
        command = by_id["runtime109"]["run"]
        self.assertIn("tools/qualify_disk_init_umask_runtime109_v1.py", command)
        for flag, value in (("baseline-report", "entry/runtime105/report.json"),
                            ("toolchain-report", "toolchains/report.json"),
                            ("qemu-restoration", "qemu"), ("output", "runtime109")):
            self.assertIn('--' + flag + ' "$root/' + value + '"', command)
        python_blocks = 0
        for row in steps:
            if "run" not in row:
                self.assertIn("always()", row.get("if", "") if "upload-artifact@" in row["uses"] else "always()")
                continue
            script = row["run"]
            with self.subTest(step=row["name"]):
                result = subprocess.run(["/bin/bash", "-n"], input=script.encode(), capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertNotIn("/__w/", script)
                self.assertNotIn("--adopt-build-report", script)
                self.assertNotIn("--smoke", script)
                self.assertNotIn("api.github.com", script)
                for code in re.findall(r"<<'PYCODE'[^\n]*\n(.*?)\nPYCODE(?:\n|$)", script, re.S):
                    compile(code, row["name"], "exec")
                    python_blocks += 1
        self.assertEqual(python_blocks, 3)
        self.assertIn("archive_umask_runtime109_ci_v1.py --freeze", by_id["source_freeze"]["run"])
        self.assertIn("archive_umask_runtime109_ci_v1.py", by_id["pack_evidence"]["run"])
        self.assertIn("always()", by_id["pack_evidence"]["if"])
        self.assertIn("always()", by_id["final_resources"]["if"])
        for key in ("source_freeze", "toolchains", "qemu", "fresh105", "runtime109"):
            self.assertIn(".stdout", by_id[key]["run"])
            self.assertIn(".stderr", by_id[key]["run"])
            self.assertIn(".exitcode", by_id[key]["run"])
            self.assertIn(".resources.txt", by_id[key]["run"])

    def test_cli_help_rejections_and_optimized_python(self):
        script = ROOT / "tools/qualify_disk_init_umask_runtime109_v1.py"
        commands = [(0, ["--help"]), (2, []), (2, ["--smoke"]),
            (2, ["--verify-only", "/unit/report.json", "--verification-output", "/unit/readback", "--baseline-report", "/unit/base.json"]),
            (2, ["--baseline-report", "/unit/base.json", "--toolchain-report", "/unit/tools/report.json",
                 "--qemu-restoration", "/unit/qemu", "--output", "/unit/output", "--route-report", "/unit/route.json"])]
        for expected, args in commands:
            with self.subTest(args=args):
                result = subprocess.run([sys.executable, "-I", "-S", "-B", str(script), *args], capture_output=True, timeout=10)
                self.assertEqual(result.returncode, expected, result.stderr.decode())
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-O", str(script), "--help"], capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"requires assertions", result.stderr)


if __name__ == "__main__":
    unittest.main()
