#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fast qualification-boundary regressions; fixtures are not guest evidence.

Load the exact pure validator bodies without importing the complete historical
kernel builder closure. This suite starts no QEMU, HIA compiler or native subject.
The one child interpreter tests that saved replay denies process/native loading.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import inspect
import importlib.util
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

if sys.flags.optimize or not __debug__:
    raise SystemExit("Qualification regressions require assertions")

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "tools/run_disk_init_uname_runtime107_v1.py"
OBSERVER = ROOT / "tests/disk_init_uname_runtime107_guest_observer_v1.py"
ORIGINAL_OBSERVER = ROOT / "tests/disk_init_user_entry_runtime_observer_v1.py"
UNAME = ROOT / "tests/test_disk_init_uname_owned_runtime_v1.py"
CLOCK_TEST = ROOT / "tests/test_disk_init_uname_runtime107_clock_v1.py"
clock_spec = importlib.util.spec_from_file_location("runtime107_clock_fixture_helpers", CLOCK_TEST)
clock_helpers = importlib.util.module_from_spec(clock_spec)
clock_spec.loader.exec_module(clock_helpers)


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def literal(path, name):
    matches = [node for node in ast.parse(path.read_text()).body
               if isinstance(node, ast.Assign)
               and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    assert len(matches) == 1
    return ast.literal_eval(matches[0].value)


def load_functions(path, names, namespace):
    nodes = [node for node in ast.parse(path.read_text()).body
             if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in nodes} == set(names)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)
    return namespace


def capsule():
    originals = load_functions(UNAME, ["cases"], {})
    extension = load_functions(OBSERVER, ["unconnected_cases"], {})
    provider_schema = literal(ROOT / "tools/disk_init_uname_runtime107_provider_v1.py", "SCHEMA")
    scope = dict(__file__=str(RUNNER), __name__="runtime107_qualification_unit_capsule",
        ROOT=ROOT, Path=Path, ast=ast, inspect=inspect, math=math, os=os, sys=sys, json=json,
        identity=identity, sha=lambda raw: hashlib.sha256(raw).hexdigest(),
        SCHEMA=literal(RUNNER, "SCHEMA"), CAMPAIGN_SCHEMA=literal(RUNNER, "CAMPAIGN_SCHEMA"),
        provider=clock_helpers.load_provider_clock(),
        UNAME=SimpleNamespace(cases=originals["cases"]),
        early=SimpleNamespace(unconnected_cases=extension["unconnected_cases"]),
        support=SimpleNamespace(cpu_registers=lambda text: dict(rip=int(text.strip().split("=")[1]), cpl=3)))
    load_functions(RUNNER, [
        "unique_json_pairs", "finite_json_float", "reject_json_constant", "json_loads",
        "canonical_json", "save", "selected_cases", "campaign_claims",
        "campaign_journal_binding", "verify_machine", "verify_uname_machine",
        "uname_transport_derivation", "runner_derivation", "retained_child_environment", "campaign_safe_output",
    ], scope)
    assert scope["provider"].SCHEMA == provider_schema
    return SimpleNamespace(**scope)


C = capsule()
TOTAL_FIELDS = ("actual_syscalls", "completed_returns", "uname_calls", "owned_uname_calls",
    "successful_uname_calls", "native_copied_bytes", "actual_positive_transfers",
    "partial_uname_transfers", "noncontiguous_two_segment_transfers")


def claim_fixture(smoke=False):
    """Metadata-only fixture: never supplied to the execution/aggregate commands."""
    positives, controls = C.selected_cases(smoke)
    image = dict(path="/unit/runtime107.elf", bytes=107, sha256="7" * 64)
    baseline = dict(path="/unit/runtime105.elf", bytes=105, sha256="5" * 64)
    build = dict(path="/unit/build107.json", bytes=1070, sha256="b" * 64)
    old = dict(path="/unit/build105.json", bytes=1050, sha256="c" * 64)
    observed = dict(status="PASS", actual_syscalls=22, completed_returns=22, uname_calls=11,
        owned_uname_calls=10, successful_uname_calls=4, native_copied_bytes=1560,
        actual_positive_transfers=4, partial_uname_transfers=2,
        noncontiguous_two_segment_transfers=1)
    report = dict(schema=C.CAMPAIGN_SCHEMA, status="PASS", provider_schema=C.provider.SCHEMA,
        native_linked_object_count=107, full_linux_acceptance="HOLD",
        development_filtered=smoke, retained_case_count=4 if smoke else 24,
        complete_production_matrix_qualified=not smoke, bounded_owned_uname_qualified=not smoke,
        runtime_qualified=not smoke, new_guest_executions=5 if smoke else 30,
        positive_and_retained_boots=(4 if smoke else 24) + len(positives),
        separate_original_bridge_controls=len(controls), newly_executed_hia_compilers=0,
        privileged_host_executions=0, runtime_image=image, unconnected_image=baseline,
        build_report=build, unconnected_report=old,
        retained_execution=dict(schema=C.SCHEMA, runtime_image=image, build_report=build,
            complete_24_case_matrix=not smoke, new_guest_executions=4 if smoke else 24),
        uname_results=[dict(case=case, status="PASS", runtime_image=image, build_report=build,
            observations=copy.deepcopy(observed)) for case in positives],
        unconnected_controls=[dict(case=case, status="DETECTED", runtime_image=baseline,
            build_report=old, observations=dict(status="DETECTED", positive_qualification_credit=False,
            all_uname_results=-38, actual_syscalls=22, completed_returns=22, uname_calls=11))
            for case in controls])
    for field in ("default_runtime_installed", "old_guest_credit_transferred",
        "original_validator_functions_replaced", "original_module_globals_modified",
        "guest_memory_or_registers_modified", "live_guest_mutation"):
        report[field] = False
    report["uname_totals"] = {field: sum(row["observations"][field] for row in report["uname_results"])
                              for field in TOTAL_FIELDS}
    return report


class QualificationClaims(unittest.TestCase):
    def test_complete_matrix_metadata_is_accepted(self):
        C.campaign_claims(claim_fixture())
        self.assertEqual(sum(len(C.selected_cases(False)[i]) for i in (0, 1)), 6)

    def test_smoke_remains_unqualified(self):
        report = claim_fixture(True)
        C.campaign_claims(report)
        self.assertFalse(report["runtime_qualified"])
        for field in ("runtime_qualified", "bounded_owned_uname_qualified",
                      "complete_production_matrix_qualified"):
            bad = copy.deepcopy(report)
            bad[field] = True
            with self.subTest(field=field), self.assertRaises(AssertionError):
                C.campaign_claims(bad)

    def test_legacy_or_failed_evidence_is_refused(self):
        changes = (
            ("schema", "heptakernel.disk-init-uname-owned-runtime.v1"),
            ("provider_schema", "heptakernel.disk-init-user-entry-runtime-provider.v1"),
            ("native_linked_object_count", 103), ("status", "FAIL"),
            ("development_filtered", 0))
        for key, value in changes:
            bad = claim_fixture()
            bad[key] = value
            with self.subTest(key=key), self.assertRaises(AssertionError):
                C.campaign_claims(bad)

    def test_missing_duplicate_and_reordered_positive_cases_are_refused(self):
        for kind in ("missing", "duplicate", "reordered"):
            bad = claim_fixture()
            rows = bad["uname_results"]
            if kind == "missing":
                rows.pop()
            elif kind == "duplicate":
                rows[3] = copy.deepcopy(rows[0])
            else:
                rows.reverse()
            with self.subTest(kind=kind), self.assertRaises(AssertionError):
                C.campaign_claims(bad)

    def test_both_unconnected_boards_are_required(self):
        for kind in ("missing", "duplicate", "positive-kind"):
            bad = claim_fixture()
            rows = bad["unconnected_controls"]
            if kind == "missing":
                rows.pop()
            elif kind == "duplicate":
                rows[1] = copy.deepcopy(rows[0])
            else:
                rows[0]["case"]["kind"] = "positive"
            with self.subTest(kind=kind), self.assertRaises(AssertionError):
                C.campaign_claims(bad)

    def test_new_image_and_real_predecessor_are_separate(self):
        for kind in ("retained-old", "positive-old", "control-new", "control-foreign-report"):
            bad = claim_fixture()
            if kind == "retained-old":
                bad["retained_execution"]["runtime_image"] = bad["unconnected_image"]
            elif kind == "positive-old":
                bad["uname_results"][0]["runtime_image"] = bad["unconnected_image"]
            elif kind == "control-new":
                bad["unconnected_controls"][0]["runtime_image"] = bad["runtime_image"]
            else:
                bad["unconnected_controls"][0]["build_report"] = bad["build_report"]
            with self.subTest(kind=kind), self.assertRaises(AssertionError):
                C.campaign_claims(bad)

    def test_unconnected_control_cannot_gain_positive_credit(self):
        for key, value in (("status", "PASS"), ("positive_qualification_credit", True),
                           ("all_uname_results", 0), ("uname_calls", 10),
                           ("actual_syscalls", 21), ("completed_returns", 21)):
            bad = claim_fixture()
            bad["unconnected_controls"][0]["observations"][key] = value
            with self.subTest(key=key), self.assertRaises(AssertionError):
                C.campaign_claims(bad)

    def test_inflated_or_incomplete_counts_are_refused(self):
        for field in ("retained_case_count", "new_guest_executions",
                      "positive_and_retained_boots", "separate_original_bridge_controls"):
            bad = claim_fixture()
            bad[field] += 1
            with self.subTest(field=field), self.assertRaises(AssertionError):
                C.campaign_claims(bad)
        for field in TOTAL_FIELDS:
            bad = claim_fixture()
            bad["uname_totals"][field] += 1
            with self.subTest(total=field), self.assertRaises(AssertionError):
                C.campaign_claims(bad)

    def test_qualification_cannot_expand_scope(self):
        for field in ("default_runtime_installed", "old_guest_credit_transferred",
                      "original_validator_functions_replaced", "original_module_globals_modified",
                      "guest_memory_or_registers_modified", "live_guest_mutation"):
            bad = claim_fixture()
            bad[field] = True
            with self.subTest(field=field), self.assertRaises(AssertionError):
                C.campaign_claims(bad)
        bad = claim_fixture()
        bad["full_linux_acceptance"] = "PASS"
        with self.assertRaises(AssertionError):
            C.campaign_claims(bad)


class SourceAndReadback(unittest.TestCase):
    def test_complete_retained_source_inverse_and_readonly_transport(self):
        before = {path: identity(path) for path in (RUNNER, OBSERVER, ORIGINAL_OBSERVER, UNAME)}
        result = C.runner_derivation()
        self.assertTrue(result["complete_retained_runner_inverse"])
        self.assertTrue(result["readonly_uname_transport"]["exact_source_inverse"])
        self.assertEqual(result["new_guest_executions"], 0)
        self.assertEqual(before, {path: identity(path) for path in before})

    def test_complete_three_observer_bodies_are_retained(self):
        self.assertEqual(identity(ORIGINAL_OBSERVER)["sha256"],
                         "25cbab3ff7533a558917f051b6d19dbd50c932933c9bd7aeee8392ace287ae16")
        self.assertEqual(identity(UNAME)["sha256"],
                         "2c9da5331f9a2a4376910f190e4e2da5ffe5afa22c7935cb7d95afe9e18ecfc3")
        def body(path, name):
            text = path.read_text()
            nodes = [node for node in ast.parse(text).body
                     if isinstance(node, ast.FunctionDef) and node.name == name]
            self.assertEqual(len(nodes), 1)
            return ast.get_source_segment(text, nodes[0])
        for name in ("observe", "memory_commit_observation", "user_entry_observation"):
            old = body(ORIGINAL_OBSERVER, name)
            if name != "observe":
                self.assertEqual(old.count('view["native_linked_object_count"]==105'), 1)
                old = old.replace('view["native_linked_object_count"]==105',
                                  'view["native_linked_object_count"]==107')
            self.assertEqual(body(OBSERVER, name), old)

    def test_saved_json_rejects_duplicate_keys_and_nonfinite_values(self):
        for raw in ('{"schema":"old","schema":"new"}', '{"value":NaN}',
                    '{"value":Infinity}', '{"value":1e9999}'):
            with self.subTest(raw=raw), self.assertRaises((AssertionError, ValueError)):
                C.json_loads(raw)

    def test_saved_replay_blocks_new_process_and_native_loading(self):
        text = RUNNER.read_text()
        node = next(node for node in ast.parse(text).body
                    if isinstance(node, ast.FunctionDef) and node.name == "deny_subject_execution")
        source = ast.get_source_segment(text, node)
        script = "import sys, subprocess, ctypes, os\n" + source + "\ndeny_subject_execution()\n"
        script += """
blocked = []
for label, operation in (
    ("process", lambda: subprocess.Popen([sys.executable, "-c", "raise SystemExit(99)"])),
    ("native", lambda: ctypes.CDLL(None)),
    ("shell", lambda: os.system("exit 99"))):
    try:
        operation()
    except AssertionError as error:
        assert "Saved production replay forbids new execution:" in str(error)
        blocked.append(label)
    else:
        raise AssertionError("execution escaped replay audit: " + label)
assert blocked == ["process", "native", "shell"]
print("process/native/shell refused before execution")
"""
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", script],
                                capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stdout, b"process/native/shell refused before execution\n")
        self.assertEqual(result.stderr, b"")


class ChildJournal(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="runtime107-journal-unit-")
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)
        child = self.root / "retained"
        child.mkdir()
        self.recorded = dict(schema=C.SCHEMA, status="PASS", runtime_qualified=True,
            complete_production_matrix_qualified=True, new_guest_executions=24,
            counts=dict(boots=24, complete_24_case_matrix=True))
        C.save(child / "report.json", self.recorded)
        self.stdout = self.root / "retained-runner.stdout"
        self.stderr = self.root / "retained-runner.stderr"
        C.save(self.stdout, self.recorded)
        self.stderr.write_bytes(b"")
        self.report = dict(output=str(self.root), development_filtered=False,
            build_report=dict(path="/unit/build107.json"),
            execution_clock=dict(path=str(self.root / "execution-clock.json")),
            tools=dict(python=dict(path=str(Path(sys.executable).resolve())),
                       qemu=dict(path="/unit/run-qemu"), qemu_binary=dict(path="/unit/qemu")),
            retained_execution=dict(report=identity(child / "report.json")))
        self.report["tools"].update({name: dict(path=str(self.root / name))
                                     for name in ("mke2fs", "debugfs", "e2fsck")})
        self.report["retained_library_environment"] = {}
        environment = C.retained_child_environment(self.root, self.report["tools"], {})
        self.report["retained_child_environment"] = environment
        row = dict(command=[self.report["tools"]["python"]["path"], "-I", "-S", "-B", str(RUNNER),
            "--retained", "--build-report", "/unit/build107.json",
            "--execution-clock", str(self.root / "execution-clock.json"), "--qemu", "/unit/run-qemu",
            "--qemu-binary", "/unit/qemu", "--output", str(child), "--suite", "all"],
            cwd=str(ROOT), environment=environment,
            timeout_seconds=14400, exit_code=0, timed_out=False, elapsed_seconds=0.25,
            stdout=identity(self.stdout), stderr=identity(self.stderr))
        self.report["retained_processes"] = [row]
        self.write()

    def write(self):
        C.save(self.root / "retained-runner.json", self.report["retained_processes"][0])

    def test_exact_child_journal_is_accepted(self):
        result = C.campaign_journal_binding(self.report)
        self.assertTrue(result["exact_child_command_bound"])
        self.assertTrue(result["saved_child_output_bound"])

    def test_forged_command_environment_and_exit_are_refused(self):
        mutations = (
            ("command", lambda row: row["command"].append("--smoke")),
            ("cwd", lambda row: row.update(cwd="/unit/other")),
            ("environment", lambda row: row["environment"].update(PYTHONPATH="/unit/injected")),
            ("timeout", lambda row: row.update(timeout_seconds=1)),
            ("exit-bool", lambda row: row.update(exit_code=False)),
            ("timeout-claim", lambda row: row.update(timed_out=True)),
            ("negative-time", lambda row: row.update(elapsed_seconds=-1)),
        )
        original = copy.deepcopy(self.report)
        for name, mutate in mutations:
            self.report = copy.deepcopy(original)
            mutate(self.report["retained_processes"][0])
            self.write()
            with self.subTest(name=name), self.assertRaises(AssertionError):
                C.campaign_journal_binding(self.report)

    def test_stdout_cannot_relabel_child_even_with_updated_hash(self):
        self.recorded["schema"] = "legacy103"
        C.save(self.stdout, self.recorded)
        self.report["retained_processes"][0]["stdout"] = identity(self.stdout)
        self.write()
        with self.assertRaises(AssertionError):
            C.campaign_journal_binding(self.report)

    def test_duplicate_child_or_nonempty_stderr_is_refused(self):
        self.report["retained_processes"].append(copy.deepcopy(self.report["retained_processes"][0]))
        with self.assertRaises(AssertionError):
            C.campaign_journal_binding(self.report)
        self.report["retained_processes"].pop()
        self.stderr.write_bytes(b"Traceback: incomplete workload\n")
        self.report["retained_processes"][0]["stderr"] = identity(self.stderr)
        self.write()
        with self.assertRaises(AssertionError):
            C.campaign_journal_binding(self.report)


class ActualInvocationShape(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="runtime107-qemu-shape-unit-")
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)
        self.qemu = self.root / "run-qemu"
        self.qemu.write_bytes(b"not executable: identity fixture only\n")
        self.cpu = self.root / "cpu.txt"
        self.cpu.write_text("rip=123\n")
        self.view, _ = clock_helpers.fixture_views(self.root, C.provider, completed=10)
        self.image = self.view["executable"]["image"]
        self.case = dict(name="pc-a", board="pc", ram_mib=64)
        disk = str(self.root / "ext2.img")
        argv = [str(self.qemu), "-machine", "pc", "-accel", "tcg", "-cpu", "qemu64", "-smp", "1",
            "-m", "64M", "-nodefaults", "-no-user-config", "-display", "none", "-serial", "none",
            "-no-reboot", "-kernel", self.image["path"],
            "-blockdev", json.dumps(dict(driver="file", filename=disk,
                **{"node-name": "ext2-file", "read-only": True, "auto-read-only": False})),
            "-blockdev", json.dumps(dict(driver="raw", file="ext2-file",
                **{"node-name": "ext2", "read-only": True, "auto-read-only": False})),
            "-device", "virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=pci.0,addr=4",
            "-chardev", "file,id=debug,path=" + str(self.root / "debug.log"),
            "-device", "isa-debugcon,iobase=0xe9,chardev=debug",
            "-chardev", "socket,id=qmp,fd=9", "-mon", "chardev=qmp,mode=control",
            "-d", "int", "-D", str(self.root / "hardware.log")]
        self.machine = dict(image=self.image, readonly_media=True, returncode=0,
            started_monotonic_ns=30, stopped_monotonic_ns=40, finished_monotonic_ns=50,
            timeout_seconds=300, cpu_registers_snapshot=identity(self.cpu),
            cpu=dict(rip=123, cpl=3), command=argv, dumps={})
        self.result = dict(machine=self.machine, fixture=dict(image=disk), program=dict(created_monotonic_ns=20))
        self.entry = dict(suite="uname", case=self.case, case_report=dict(path=str(self.root / "report.json")),
                          qemu=identity(self.qemu))
        self.write()

    def write(self):
        C.save(self.root / "machine.json", self.machine)
        C.save(self.root / "launch.json", self.machine)

    def test_exact_readonly_command_is_accepted(self):
        C.verify_uname_machine(self.entry, self.result, self.view)

    def test_writable_disk_or_injected_qemu_argument_is_refused(self):
        original = copy.deepcopy(self.machine)
        for kind in ("write-claim", "write-argument", "extra-argument", "foreign-image"):
            self.machine.clear()
            self.machine.update(copy.deepcopy(original))
            if kind == "write-claim":
                self.machine["readonly_media"] = False
            elif kind == "write-argument":
                at = self.machine["command"].index("-blockdev") + 1
                disk = json.loads(self.machine["command"][at])
                disk["read-only"] = False
                self.machine["command"][at] = json.dumps(disk)
            elif kind == "extra-argument":
                self.machine["command"] += ["-smp", "2"]
            else:
                self.machine["image"] = dict(self.image, path="/unit/runtime103.elf")
            self.write()
            with self.subTest(kind=kind), self.assertRaises(AssertionError):
                C.verify_uname_machine(self.entry, self.result, self.view)

    def test_program_must_follow_image_freeze_and_precede_qemu(self):
        for timestamp in (10, 9, 30, 31):
            self.result["program"]["created_monotonic_ns"] = timestamp
            with self.subTest(timestamp=timestamp), self.assertRaises(AssertionError):
                C.verify_uname_machine(self.entry, self.result, self.view)


class ChildEnvironmentAndOutput(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="runtime107-input-boundaries-unit-")
        self.root = Path(self.temp.name).resolve()
        self.addCleanup(self.temp.cleanup)

    def test_exact_child_environment_exposes_private_tools_and_writable_temp(self):
        tools_root = self.root / "private-tools"
        tools_root.mkdir()
        tools = {}
        for name in ("mke2fs", "debugfs", "e2fsck"):
            path = tools_root / name
            path.write_text("#!/bin/sh\nprintf '%s\\n' '" + name + "-private-tool'\n")
            path.chmod(0o755)
            tools[name] = identity(path)
        output = self.root / "output"
        output.mkdir()
        libraries = self.root / "private-libraries"
        libraries.mkdir()
        environment = C.retained_child_environment(output, tools, {"LD_LIBRARY_PATH": str(libraries)})
        Path(environment["TMPDIR"]).mkdir()
        script = r"""
import json, os, pathlib, subprocess, tempfile
assert set(os.environ) <= {"PATH", "LC_ALL", "LANG", "TMPDIR", "MKE2FS", "DEBUGFS", "E2FSCK", "LD_LIBRARY_PATH"}
for key in ("MKE2FS", "DEBUGFS", "E2FSCK"):
    path = pathlib.Path(os.environ[key])
    assert path.is_absolute() and path.parent.name == "private-tools"
    result = subprocess.run([str(path)], capture_output=True, check=True)
    assert result.stdout == (key.lower() + "-private-tool\n").encode() and not result.stderr
with tempfile.TemporaryDirectory() as temporary:
    assert pathlib.Path(temporary).parent == pathlib.Path(os.environ["TMPDIR"])
    pathlib.Path(temporary, "writable").write_bytes(b"actual child temporary file")
assert pathlib.Path(os.environ["LD_LIBRARY_PATH"]).name == "private-libraries"
print("private fixture tools and explicit temporary directory verified")
"""
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", script],
                                cwd=self.root, env=environment, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stdout, b"private fixture tools and explicit temporary directory verified\n")
        self.assertEqual(result.stderr, b"")
        self.assertNotIn(str(tools_root), environment["PATH"])

    def test_unbound_libraries_relative_tools_and_ambient_paths_are_refused(self):
        output = self.root / "output"
        tools = {name: dict(path=str(self.root / name)) for name in ("mke2fs", "debugfs", "e2fsck")}
        for value in ({"PYTHONPATH": "/injected"}, {"LD_LIBRARY_PATH": "."},
                      {"LD_LIBRARY_PATH": ""}, {"LD_LIBRARY_PATH": str(self.root) + ":"}):
            with self.subTest(environment=value), self.assertRaises(AssertionError):
                C.retained_child_environment(output, tools, value)
        tools["mke2fs"]["path"] = "relative/mke2fs"
        with self.assertRaises(AssertionError):
            C.retained_child_environment(output, tools, {})

    def reports(self):
        source_root = self.root / "foreign-source-root"
        source = source_root / "tools" / "source.py"
        source.parent.mkdir(parents=True)
        source.write_text("value = 107\n")
        oldest = self.root / "oldest-evidence"
        oldest.mkdir()
        C.save(oldest / "legacy-build.json", dict(output=str(oldest), source_inputs={"tools/source.py": identity(source)}))
        baseline = self.root / "baseline105"
        baseline.mkdir()
        C.save(baseline / "report.json", dict(output=str(baseline),
            baseline_report=identity(oldest / "legacy-build.json"),
            source_inputs={"tools/source.py": identity(source)}))
        current = self.root / "current107"
        current.mkdir()
        C.save(current / "report.json", dict(output=str(current),
            inputs=dict(baseline=identity(baseline / "report.json")),
            source_inputs={str(source): identity(source)}))
        return dict(source_report=identity(current / "report.json")), dict(source_report=identity(baseline / "report.json")), source_root

    def test_fresh_sibling_output_is_accepted_without_writing(self):
        current, baseline, _ = self.reports()
        output = self.root / "fresh-output"
        self.assertEqual(C.campaign_safe_output(output, current, baseline), output)
        self.assertFalse(output.exists())

    def test_build_baseline_ancestor_source_and_execution_overlaps_are_refused(self):
        current, baseline, source = self.reports()
        execution = self.root / "prior-execution"
        execution.mkdir()
        C.save(execution / "report.json", dict(output=str(execution), source_inputs={}))
        execution_receipt = dict(source_report=identity(execution / "report.json"))
        for output in (self.root, self.root / "current107" / "new",
                       self.root / "baseline105" / "new", self.root / "oldest-evidence" / "new",
                       source / "new", execution / "replay", ROOT / "new"):
            with self.subTest(output=str(output)), self.assertRaises(AssertionError):
                C.campaign_safe_output(output, current, baseline, execution_receipt)
            self.assertFalse(output.name in ("new", "replay") and output.exists())

    def test_missing_output_existing_output_and_broken_source_keys_are_refused(self):
        current, baseline, source = self.reports()
        with self.assertRaises(AssertionError):
            C.campaign_safe_output(None, current, baseline)
        existing = self.root / "existing"
        existing.mkdir()
        with self.assertRaises(AssertionError):
            C.campaign_safe_output(existing, current, baseline)
        raw = dict(source_inputs={"/not/the/recorded/source.py": identity(source / "tools" / "source.py")})
        with self.assertRaises(AssertionError):
            C.campaign_safe_output(self.root / "fresh", current, baseline, raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
