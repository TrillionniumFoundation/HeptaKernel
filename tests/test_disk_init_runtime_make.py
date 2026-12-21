"""Offline Make routing and admission tests; no native or guest qualification."""
from __future__ import annotations

from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
MAKEFILE = ROOT / "tools/disk_init_runtime.mk"
sys.path.insert(0, str(ROOT / "tools"))
import ensure_disk_init_runtime as runtime_cache


def record_make_invocation():
    """Record recipes, run real component lookup, and mock heavy verification."""
    arguments = sys.argv[2:]
    if arguments[:1] == ["-B"]:
        arguments = arguments[1:]

    def record(kind, command):
        with Path(os.environ["HEPTA_RUNTIME_MAKE_LOG"]).open("a") as stream:
            stream.write(json.dumps(dict(kind=kind, arguments=command)) + "\n")

    record("python", arguments)
    if arguments[0] == "-c":
        return subprocess.run([sys.executable, "-B", *arguments], check=False).returncode
    if arguments[0] == "tools/ensure_disk_init_runtime.py":
        if "--runtime-report" not in arguments:
            return 0
        selected = Path(arguments[arguments.index("--runtime-report") + 1]).resolve()

        def verify(command, **options):
            expected = [sys.executable, "-B", str(runtime_cache.BUILDER),
                        "--verify-only", str(selected)]
            if command != expected:
                raise AssertionError(f"unexpected native command in routing test: {command}")
            record("mock-verifier", command)
            return subprocess.CompletedProcess(
                command, int(os.environ.get("HEPTA_RUNTIME_VERIFY_EXIT", "0")))

        with mock.patch.object(sys, "argv", arguments), \
             mock.patch.object(runtime_cache.subprocess, "run", side_effect=verify), \
             mock.patch.object(runtime_cache, "ensure", side_effect=AssertionError("unexpected cache build")):
            return runtime_cache.main()
    if arguments[0].startswith("tests/"):
        return 0
    raise AssertionError(f"unexpected recipe in routing test: {arguments}")


class ReportFixtureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hepta-runtime-make-unit-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.cache = self.root / "managed cache"
        self.saved_output = self.root / "standalone runtime"
        self.unused_cache = self.root / "absent cache"
        self.cache.mkdir()
        self.saved_output.mkdir()
        self.saved = self.saved_output / "finalized report.json"
        self.original = self.saved_output / "report.json"
        self.original.write_text(json.dumps(dict(status="FAIL", runtime_qualified=False)))
        self.source = MAKEFILE.read_text()
        self.roles = re.findall(r"\$\(call disk_init_component_report,([\w.]+)\)", self.source)
        self.write_report(self.cache / "report.json", "cache")
        self.write_report(self.saved, "saved")

    def write_report(self, path, label, **overrides):
        native = {}
        for role in self.roles:
            component = native
            parts = role.split(".")
            for part in parts[:-1]:
                component = component.setdefault(part, {})
            component[parts[-1]] = dict(path=str(self.root / (label + " native receipts") / (role + ".json")))
        report = dict(status="BUILT", runtime_qualified=False, native=native)
        report.update(overrides)
        path.write_text(json.dumps(report))

    def snapshot(self):
        result = {}
        for directory in (self.cache, self.saved_output, self.unused_cache):
            result[str(directory)] = directory.exists()
            if directory.exists():
                for path in directory.rglob("*"):
                    metadata = path.stat()
                    result[str(path)] = (metadata.st_ino, metadata.st_mtime_ns,
                                         path.read_bytes() if path.is_file() else None)
        return result


class RuntimeMakeRoutingTests(ReportFixtureTests):
    def setUp(self):
        super().setUp()
        self.log = self.root / "commands.jsonl"
        recipes = re.findall(
            r"^([a-z][a-z0-9-]*): disk-init-runtime\n((?:\t[^\n]*\n|\n)+)",
            self.source, re.MULTILINE)
        self.targets = [target for target, recipe in recipes
                        if "--runtime-report" in recipe or "$(call disk_init_component_report," in recipe]
        self.runtime_consumers = sum(recipe.count("--runtime-report") for target, recipe in recipes)

    def run_make(self, targets, variables=(), verify_exit=0):
        self.log.unlink(missing_ok=True)
        environment = os.environ.copy()
        for name in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "DISK_INIT_RUNTIME_REPORT"):
            environment.pop(name, None)
        environment.update(HEPTA_RUNTIME_MAKE_LOG=str(self.log),
                           HEPTA_RUNTIME_VERIFY_EXIT=str(verify_exit))
        recorder = shlex.join([sys.executable, "-B", str(Path(__file__).resolve()), "--record-make"])
        completed = subprocess.run(
            ["make", "-rR", "--no-print-directory", "-j4", "-f", str(MAKEFILE),
             "PYTHON=" + recorder, "DISK_INIT_RUNTIME_OUTPUT=" + str(self.cache),
             *variables, *targets], cwd=ROOT, env=environment, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
        events = [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []
        return completed, events

    def assert_routing(self, events, selected, label):
        recipes = [event["arguments"] for event in events if event["kind"] == "python"]
        consumers = [arguments for arguments in recipes if arguments[0].startswith("tests/")]
        runtime = [arguments for arguments in consumers if "--runtime-report" in arguments]
        self.assertGreater(self.runtime_consumers, 60)
        self.assertEqual(len(runtime), self.runtime_consumers)
        for arguments in runtime:
            self.assertEqual(arguments[arguments.index("--runtime-report") + 1], str(selected))
        lookups = [arguments for arguments in recipes if arguments[0] == "-c"]
        self.assertEqual(Counter(arguments[-1] for arguments in lookups), Counter(self.roles))
        for arguments in lookups:
            self.assertEqual(arguments[-2], str(selected))
        expected = Counter(str(self.root / (label + " native receipts") / (role + ".json"))
                           for role in self.roles)
        observed = Counter(argument for arguments in consumers for argument in arguments if argument in expected)
        self.assertEqual(observed, expected)
        return [arguments for arguments in recipes if arguments[0] == "tools/ensure_disk_init_runtime.py"]

    def test_default_routes_every_consumer_and_nested_component_to_managed_report(self):
        before = self.snapshot()
        completed, events = self.run_make(self.targets)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        ensures = self.assert_routing(events, self.cache / "report.json", "cache")
        self.assertEqual(len(ensures), 1)
        self.assertEqual(ensures[0][-2:], ["--output", str(self.cache)])
        self.assertNotIn("--runtime-report", ensures[0])
        self.assertFalse(any(event["kind"] == "mock-verifier" for event in events))
        self.assertEqual(self.snapshot(), before)

    def test_explicit_path_with_spaces_routes_every_consumer_and_nested_component(self):
        before = self.snapshot()
        completed, events = self.run_make(
            self.targets, ["DISK_INIT_RUNTIME_REPORT=" + str(self.saved),
                           "DISK_INIT_RUNTIME_OUTPUT=" + str(self.unused_cache)])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        ensures = self.assert_routing(events, self.saved, "saved")
        self.assertEqual(ensures, [["tools/ensure_disk_init_runtime.py", "--runtime-report", str(self.saved)]])
        self.assertEqual([event["kind"] for event in events[:2]], ["python", "mock-verifier"])
        self.assertEqual(sum(event["kind"] == "mock-verifier" for event in events), 1)
        self.assertEqual(self.snapshot(), before)

    def test_relative_saved_report_path_is_shared_with_nested_lookup(self):
        selected = os.path.relpath(self.saved, ROOT)
        completed, events = self.run_make(
            ["test-disk-init-boot-stack", "test-disk-init-ioctl-cloexec-caller"],
            ["DISK_INIT_RUNTIME_REPORT=" + selected])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        for event in events:
            arguments = event["arguments"]
            if "--runtime-report" in arguments:
                self.assertEqual(arguments[arguments.index("--runtime-report") + 1], selected)
            if arguments[0] == "-c":
                self.assertEqual(arguments[-2], selected)
        verification = next(event for event in events if event["kind"] == "mock-verifier")
        self.assertEqual(verification["arguments"][-1], str(self.saved))

    def test_empty_explicit_selection_preserves_default_routing(self):
        completed, events = self.run_make(["test-disk-init-boot-stack"], ["DISK_INIT_RUNTIME_REPORT="])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(events[0]["arguments"][-2:], ["--output", str(self.cache)])
        arguments = events[1]["arguments"]
        self.assertEqual(arguments[arguments.index("--runtime-report") + 1], str(self.cache / "report.json"))

    def test_missing_unfinished_failed_and_stale_reports_stop_make_without_mutation(self):
        for status, verify_exit in (("BUILDING", 0), ("FAIL", 0), ("missing", 0), ("BUILT", 23)):
            with self.subTest(status=status):
                self.write_report(self.saved, "saved", status=status)
                if status == "missing":
                    self.saved.unlink()
                before = self.snapshot()
                completed, events = self.run_make(
                    ["test-disk-init-boot-stack", "test-disk-init-ioctl-cloexec-caller"],
                    ["DISK_INIT_RUNTIME_REPORT=" + str(self.saved),
                     "DISK_INIT_RUNTIME_OUTPUT=" + str(self.unused_cache)], verify_exit=verify_exit)
                self.assertNotEqual(completed.returncode, 0)
                recipes = [event["arguments"] for event in events if event["kind"] == "python"]
                self.assertEqual(recipes, [["tools/ensure_disk_init_runtime.py", "--runtime-report", str(self.saved)]])
                self.assertEqual(sum(event["kind"] == "mock-verifier" for event in events), int(status == "BUILT"))
                self.assertEqual(self.snapshot(), before)

    def test_explicit_report_refuses_cache_qualification_before_any_recipe(self):
        before = self.snapshot()
        completed, events = self.run_make(["test-disk-init-runtime-cache"],
                                           ["DISK_INIT_RUNTIME_REPORT=" + str(self.saved)])
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("requires a managed cache; unset DISK_INIT_RUNTIME_REPORT", completed.stderr)
        self.assertEqual(events, [])
        self.assertEqual(self.snapshot(), before)

    def test_default_cache_qualification_retains_managed_cache_arguments(self):
        completed, events = self.run_make(["test-disk-init-runtime-cache"])
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["arguments"][-2:], ["--output", str(self.cache)])
        arguments = events[1]["arguments"]
        self.assertEqual(arguments[0], "tests/test_disk_init_build_cache.py")
        self.assertEqual(arguments[arguments.index("--runtime-cache") + 1], str(self.cache))


class RuntimeReportSelectionTests(ReportFixtureTests):
    def invoke(self, arguments):
        self.stdout = io.StringIO()
        self.stderr = io.StringIO()
        with mock.patch.object(sys, "argv", [str(runtime_cache.__file__), *arguments]), \
             redirect_stdout(self.stdout), redirect_stderr(self.stderr):
            return runtime_cache.main()

    def test_saved_report_runs_full_builder_verify_only_without_cache_resolution(self):
        before = self.snapshot()
        with mock.patch.object(runtime_cache, "ensure") as ensure, \
             mock.patch.object(runtime_cache, "resolve_arguments") as resolve, \
             mock.patch.object(runtime_cache.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as verify:
            self.assertEqual(self.invoke(["--runtime-report", str(self.saved)]), 0)
        verify.assert_called_once_with(
            [sys.executable, "-B", str(runtime_cache.BUILDER), "--verify-only", str(self.saved)],
            cwd=ROOT, stdin=subprocess.DEVNULL, timeout=1800, check=False)
        ensure.assert_not_called()
        resolve.assert_not_called()
        self.assertEqual(self.snapshot(), before)

    def test_strict_built_and_exact_false_admission_precedes_verification(self):
        cases = [dict(status=status, runtime_qualified=False) for status in ("BUILDING", "FAIL", "PASS", None)]
        cases.extend(dict(status="BUILT", runtime_qualified=value) for value in (True, 0, 1, None, "False"))
        cases.extend((dict(status="BUILT"), dict(runtime_qualified=False)))
        for report in cases:
            with self.subTest(report=report):
                self.saved.write_text(json.dumps(report))
                before = self.snapshot()
                with mock.patch.object(runtime_cache, "ensure") as ensure, \
                     mock.patch.object(runtime_cache.subprocess, "run") as verify:
                    self.assertEqual(self.invoke(["--runtime-report", str(self.saved)]), 1)
                ensure.assert_not_called()
                verify.assert_not_called()
                self.assertIn("BUILT, runtime-unqualified", self.stderr.getvalue())
                self.assertEqual(self.snapshot(), before)

    def test_missing_or_malformed_report_never_builds_or_writes(self):
        for contents in (None, "{broken json"):
            with self.subTest(contents=contents):
                if contents is None:
                    self.saved.unlink()
                else:
                    self.saved.write_text(contents)
                before = self.snapshot()
                with mock.patch.object(runtime_cache, "ensure") as ensure, \
                     mock.patch.object(runtime_cache.subprocess, "run") as verify:
                    self.assertEqual(self.invoke(["--runtime-report", str(self.saved)]), 1)
                ensure.assert_not_called()
                verify.assert_not_called()
                self.assertEqual(self.snapshot(), before)

    def test_verification_failure_timeout_and_launch_error_never_fall_back_or_write(self):
        outcomes = (subprocess.CompletedProcess([], 19), subprocess.CompletedProcess([], -9),
                    subprocess.TimeoutExpired("mock-verifier", 1800), OSError("mock verifier launch failure"))
        for outcome in outcomes:
            with self.subTest(outcome=outcome):
                before = self.snapshot()
                options = dict(side_effect=outcome) if isinstance(outcome, Exception) else dict(return_value=outcome)
                with mock.patch.object(runtime_cache, "ensure") as ensure, \
                     mock.patch.object(runtime_cache.subprocess, "run", **options) as verify:
                    self.assertEqual(self.invoke(["--runtime-report", str(self.saved)]), 1)
                ensure.assert_not_called()
                self.assertEqual(verify.call_count, 1)
                self.assertEqual(verify.call_args.args[0][-2:], ["--verify-only", str(self.saved)])
                self.assertNotIn("Verified saved runtime", self.stdout.getvalue())
                self.assertEqual(self.snapshot(), before)

    def test_explicit_report_rejects_forced_rebuild_output_and_compiler_arguments(self):
        for incompatible in (["--force-rebuild"], ["--output", str(self.unused_cache)],
                             ["--core-compiler", "unavailable-compiler"]):
            with self.subTest(incompatible=incompatible):
                before = self.snapshot()
                with mock.patch.object(runtime_cache, "ensure") as ensure, \
                     mock.patch.object(runtime_cache.subprocess, "run") as verify:
                    with self.assertRaises(SystemExit) as failure:
                        self.invoke(["--runtime-report", str(self.saved), *incompatible])
                self.assertEqual(failure.exception.code, 2)
                ensure.assert_not_called()
                verify.assert_not_called()
                self.assertEqual(self.snapshot(), before)

    def test_default_cli_retains_all_compiler_requirements_and_force_rebuild(self):
        arguments = [value for name in runtime_cache.COMPILER_ARGUMENTS
                     for value in ("--" + name.replace("_", "-"), "fixture " + name)]
        with mock.patch.object(runtime_cache, "ensure") as ensure, \
             mock.patch.object(runtime_cache, "verify_saved_report") as verify:
            self.assertEqual(self.invoke([*arguments, "--output", str(self.cache), "--force-rebuild"]), 0)
            self.assertEqual(ensure.call_count, 1)
            parsed = ensure.call_args.args[0]
            self.assertEqual(parsed.output, str(self.cache))
            self.assertTrue(parsed.force_rebuild)
            self.assertIsNone(parsed.runtime_report)
            for name in runtime_cache.COMPILER_ARGUMENTS:
                self.assertEqual(getattr(parsed, name), "fixture " + name)
            ensure.reset_mock()
            with self.assertRaises(SystemExit) as failure:
                self.invoke([*arguments[:-2], "--output", str(self.cache)])
            self.assertEqual(failure.exception.code, 2)
            ensure.assert_not_called()
            verify.assert_not_called()

    def test_optimized_python_refuses_saved_report_before_any_verifier_or_cache_work(self):
        for flags, optimize in ((["-O"], ""), (["-OO"], ""), ([], "1"), ([], "2")):
            with self.subTest(flags=flags, optimize=optimize):
                before = self.snapshot()
                environment = os.environ.copy()
                environment["PYTHONOPTIMIZE"] = optimize
                completed = subprocess.run(
                    [sys.executable, "-B", *flags, str(runtime_cache.__file__), "--runtime-report", str(self.saved)],
                    cwd=ROOT, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, timeout=30, check=False)
                self.assertEqual(completed.returncode, 1)
                self.assertIn("requires Python assertions", completed.stderr)
                self.assertEqual(self.snapshot(), before)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--record-make"]:
        raise SystemExit(record_make_invocation())
    unittest.main()
