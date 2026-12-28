#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual file-drift controls for the recorded-tools guard; no subjects may run."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

MODULE = Path(__file__).resolve().parents[1] / "tools/guard_disk_init_bitmap_memory_guest_tools.py"
spec = importlib.util.spec_from_file_location("bitmap_recorded_tools_guard", MODULE)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class RecordedToolsControls(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="bitmap-recorded-tools-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.patch = mock.patch.object(guard, "ROOT", self.root)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        for name, raw in ((guard.RUNNER, b"# isolated runner fixture\n"),
                          ("src/subject.hepta", b"isolated source fixture\n")):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        catalog = [guard.RUNNER, guard.CATALOG, "src/subject.hepta"]
        (self.root / guard.CATALOG).write_text(json.dumps(catalog))
        self.tools = {}
        for name in guard.TOOLS:
            path = self.root / ("host-" + name)
            path.write_bytes(("isolated host tool " + name).encode())
            self.tools[name] = guard.identity(path)
        self.compilers = {}
        for name in guard.COMPILERS:
            path = self.root / ("compiler-" + name)
            path.write_bytes(("isolated compiler " + name).encode())
            self.compilers[name] = guard.identity(path)
        qemu = self.root / "qemu"
        qemu.write_bytes(b"isolated QEMU identity")
        self.build = self.root / "built/report.json"
        self.build.parent.mkdir()
        self.execution = self.root / "execution.json"
        self.output = self.root / "replay.json"
        self.receipt = self.root / "guard.json"
        built = dict(schema=guard.BUILD_SCHEMA, status="BUILT", output=str(self.build.parent),
                     default_runtime_installed=False, full_linux_acceptance="HOLD",
                     guest_executions=0, tools=self.tools, compilers=self.compilers,
                     source_inputs={name: guard.identity(self.root / name) for name in catalog})
        self.build.write_text(json.dumps(built))
        self.execution.write_text(json.dumps(dict(
            schema=guard.BUILD_SCHEMA + "-execution", status="PASS",
            default_runtime_installed=False, full_linux_acceptance="HOLD",
            totals=guard.TOTALS, build=guard.identity(self.build), qemu=guard.identity(qemu))))
        guard.prepare("replay", self.execution)  # Every mutation starts from an admissible fixture.

    def change_build(self, change, refresh_link=True):
        row = guard.load(self.build)
        change(row)
        self.build.write_text(json.dumps(row))
        if refresh_link:
            row = guard.load(self.execution)
            row["build"] = guard.identity(self.build)
            self.execution.write_text(json.dumps(row))

    def flip(self, path):
        path = Path(path)
        raw = bytearray(path.read_bytes())
        raw[-1] ^= 1
        path.write_bytes(raw)

    def refused_before_launch(self, text):
        with mock.patch.object(guard.subprocess, "run",
                               side_effect=AssertionError("unexpected original runner launch")) as launch:
            with self.assertRaisesRegex((AssertionError, KeyError), text):
                guard.run("replay", self.execution, self.output, self.receipt)
            self.assertEqual(launch.call_count, 0)
        receipt = guard.load(self.receipt)
        self.assertEqual(receipt["status"], "FAIL")
        self.assertIs(receipt["child_started"], False)
        self.assertFalse(self.output.exists())
        self.assertFalse(Path(str(self.receipt) + ".stdout").exists())

    def test_execute_objdump_changed_bytes(self):
        self.flip(self.tools["objdump"]["path"])
        with mock.patch.object(guard.shutil, "which", return_value=str(self.root / "qemu")):
            with mock.patch.object(guard.subprocess, "run") as launch:
                with self.assertRaisesRegex(AssertionError, "host tools/objdump.*path/size/SHA"):
                    guard.run("execute", self.build, self.output, self.receipt)
                self.assertEqual(launch.call_count, 0)
        self.assertIs(guard.load(self.receipt)["child_started"], False)

    def test_execute_report_path_binding(self):
        changed = self.root / "renamed-build.json"
        changed.write_bytes(self.build.read_bytes())
        with mock.patch.object(guard.shutil, "which", return_value=str(self.root / "qemu")):
            with mock.patch.object(guard.subprocess, "run") as launch:
                with self.assertRaisesRegex(AssertionError, "canonical build report path"):
                    guard.run("execute", changed, self.output, self.receipt)
                self.assertEqual(launch.call_count, 0)
        self.assertIs(guard.load(self.receipt)["child_started"], False)

    def test_objdump_changed_bytes(self):
        self.flip(self.tools["objdump"]["path"])
        self.refused_before_launch("host tools/objdump.*path/size/SHA")

    def test_objdump_missing_entry(self):
        self.change_build(lambda row: row["tools"].pop("objdump"))
        self.refused_before_launch("host tools.*complete inventory")

    def test_host_tool_missing_name(self):
        self.change_build(lambda row: row["tools"].pop("cc"))
        self.refused_before_launch("host tools.*complete inventory")

    def test_host_tool_extra_name(self):
        self.change_build(lambda row: row["tools"].__setitem__("optional", row["tools"]["nm"]))
        self.refused_before_launch("host tools.*complete inventory")

    def test_objdump_changed_size(self):
        self.change_build(lambda row: row["tools"]["objdump"].__setitem__("bytes", 1))
        self.refused_before_launch("host tools/objdump.*path/size/SHA")

    def test_objdump_noncanonical_path(self):
        alias = self.root / "decoder-alias"
        alias.symlink_to(self.tools["objdump"]["path"])
        self.change_build(lambda row: row["tools"]["objdump"].__setitem__("path", str(alias)))
        self.refused_before_launch("noncanonical path")

    def test_compiler_changed_bytes(self):
        self.flip(self.compilers["views"]["path"])
        self.refused_before_launch("compilers/views.*path/size/SHA")

    def test_compiler_missing_name(self):
        self.change_build(lambda row: row["compilers"].pop("core"))
        self.refused_before_launch("compilers.*complete inventory")

    def test_runner_changed_bytes(self):
        self.flip(self.root / guard.RUNNER)
        self.refused_before_launch("runner.*path/size/SHA")

    def test_report_changed_bytes(self):
        self.build.write_bytes(self.build.read_bytes() + b"\n")
        self.refused_before_launch("saved build report.*path/size/SHA")

    def test_report_changed_between_preflights(self):
        original = guard.prepare
        calls = []
        def change_after_first(*args):
            result = original(*args)
            calls.append(1)
            if len(calls) == 1:
                self.execution.write_bytes(self.execution.read_bytes() + b"\n")
            return result
        with mock.patch.object(guard, "prepare", side_effect=change_after_first):
            self.refused_before_launch("prelaunch report drift")
        self.assertEqual(len(calls), 2)

    def test_identity_boolean_size(self):
        self.change_build(lambda row: row["tools"]["objdump"].__setitem__("bytes", True))
        self.refused_before_launch("host tools/objdump.*identity types")

    def test_duplicate_report_field(self):
        self.execution.write_text('{"status":"PASS","status":"PASS"}')
        self.refused_before_launch("duplicate JSON field")

    def successful_result(self):
        return dict(status="PASS", totals=guard.TOTALS, **guard.ZERO,
                    refusal_controls=dict(status="PASS", detected=17, **guard.ZERO,
                        controls={name: "REJECTED" for name in guard.CONTROLS}))

    def test_post_run_objdump_changed_bytes(self):
        def fake_return(*args, **kwargs):
            self.output.write_text(json.dumps(self.successful_result()))
            self.flip(self.tools["objdump"]["path"])
            return type("Result", (), {"returncode": 0})()
        with mock.patch.object(guard.subprocess, "run", side_effect=fake_return):
            with self.assertRaisesRegex(AssertionError, "host tools/objdump.*path/size/SHA"):
                guard.run("replay", self.execution, self.output, self.receipt)
        row = guard.load(self.receipt)
        self.assertEqual(row["status"], "FAIL")
        self.assertIsNotNone(row["before"])
        self.assertIsNone(row["after"])
        self.assertEqual(row["command"]["returncode"], 0)

    def test_failed_child_preserves_post_readback(self):
        with mock.patch.object(guard.subprocess, "run",
                               return_value=type("Result", (), {"returncode": 7})()):
            with self.assertRaisesRegex(AssertionError, "original runner failed"):
                guard.run("replay", self.execution, self.output, self.receipt)
        row = guard.load(self.receipt)
        self.assertEqual(row["status"], "FAIL")
        self.assertEqual(row["before"], row["after"])
        self.assertEqual(row["command"]["returncode"], 7)
        self.assertEqual(set(row["before"]["tools"]), guard.TOOLS)
        self.assertEqual(set(row["before"]["compilers"]), guard.COMPILERS)

    def test_incomplete_original_controls_rejected(self):
        row = self.successful_result()
        row["refusal_controls"]["controls"].pop("physical-content")
        self.output.write_text(json.dumps(row))
        with self.assertRaisesRegex(AssertionError, "complete original replay control inventory"):
            guard.result_summary("replay", self.output)

    def test_lossless_large_integer_loading(self):
        path = self.root / "u64.json"
        path.write_text('{"maximum":18446744073709551615,"high":18446744069414584320}')
        self.assertEqual(guard.load(path), dict(maximum=18446744073709551615,
                                                high=18446744069414584320))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    blocked = []
    def audit(event, arguments):
        if event in ("subprocess.Popen", "os.system", "ctypes.dlopen",
                     "os.exec", "os.posix_spawn"):
            blocked.append(event)
            raise AssertionError("external/native execution forbidden in guard controls")
    sys.addaudithook(audit)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(RecordedToolsControls)
    names = [test.id().rsplit(".", 1)[-1] for test in suite]
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    row = dict(schema=guard.SCHEMA + "-controls",
               status="PASS" if result.wasSuccessful() and not blocked else "FAIL",
               tests=result.testsRun, controls=names, failures=len(result.failures),
               errors=len(result.errors), blocked_execution_attempts=blocked,
               fixture_scope="isolated files; original runner subprocesses mocked",
               guard=guard.identity(MODULE.resolve()),
               test=guard.identity(Path(__file__).resolve()), **guard.ZERO)
    if args.report:
        require_path = args.report.resolve()
        if require_path.exists():
            raise AssertionError("fresh control receipt required")
        require_path.parent.mkdir(parents=True, exist_ok=True)
        guard.save(require_path, row)
    print(json.dumps(row, sort_keys=True))
    return 0 if row["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
