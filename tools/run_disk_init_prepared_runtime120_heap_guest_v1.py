#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run all 34 original heap/scalar cases against newly admitted fresh120 images."""
from __future__ import annotations
import argparse
import inspect
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Fresh prepared heap execution requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
def _load_source_provider():
    """Bootstrap the new provider from .py, without consulting import caches."""
    import hashlib as _hashlib
    import stat as _stat
    import types as _types
    name = "disk_init_prepared_runtime120_heap_provider_v1"
    path = ROOT / "tools" / (name + ".py")
    existing = sys.modules.get(name)
    if existing is not None:
        assert Path(existing.__file__) == path
        existing.SOURCE_IMPORTS.verify_loaded()
        assert name in existing.SOURCE_IMPORTS.loaded
        return existing
    assert path == path.resolve(strict=True)
    before = path.stat()
    assert _stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    raw = path.read_bytes()
    row = dict(path=str(path), bytes=len(raw), sha256=_hashlib.sha256(raw).hexdigest(),
               mode=_stat.S_IMODE(before.st_mode))
    after = path.stat()
    assert len(raw) == before.st_size
    assert all(getattr(before, key) == getattr(after, key) for key in
               ("st_dev", "st_ino", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns"))
    module = _types.ModuleType(name)
    module.__file__, module.__package__, module.__cached__ = str(path), "", None
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True, optimize=0), module.__dict__)
        assert module.identity(path, mode=True) == row
        module.SOURCE_IMPORTS.record(name, row)
    except BaseException:
        del sys.modules[name]
        raise
    return module

provider = _load_source_provider()
import run_disk_init_prepared_heap_guest_v1 as original_heap
from disk_init_prepared_heap_replay_contract_v1 import canonical_json

SCHEMA = "heptakernel.prepared-runtime120-fresh-heap-campaign.v1"
support = original_heap.support
identity = provider.identity
read = provider.read_json
save = support.write_json
SOURCE_FUNCTIONS = (original_heap.cases, original_heap.run_case, original_heap.inspect_case,
                    original_heap.observer.observe, original_heap.programs.make,
                    original_heap.programs.verify, original_heap.oracle.expected)
FUNCTION_OBJECTS = tuple((function, function.__code__, function.__globals__)
                         for function in SOURCE_FUNCTIONS)
SYSTEM_TOOLS = ("as", "ld", "objdump", "mke2fs", "debugfs", "e2fsck")

class ExecutionGuard:
    """Record allowed launch requests; no original function or global is replaced."""
    def __init__(self):
        self.allowed = {}
        self.sources = None
        self.image = None
        self.events = []
        self.installed = False
        self.metadata = None
        self.pending_spawn = None

    def audit(self, event, arguments):
        if event == "ctypes.dlopen":
            assert arguments[0] is None, "controller cannot load a subject native library"
        elif event in ("ctypes.dlsym", "ctypes.call_function"):
            raise AssertionError("controller cannot resolve or call a subject native function")
        elif event in ("os.system", "os.exec", "os.spawn", "os.fork", "os.forkpty"):
            raise AssertionError("unrecorded controller execution: " + event)
        elif event == "os.posix_spawn":
            caller = sys._getframe(1)
            assert caller.f_code is subprocess.Popen._posix_spawn.__code__, "direct posix_spawn is forbidden"
            executable, argv = arguments[:2]
            command = [os.fsdecode(value) for value in argv]
            key = (str(Path(os.fsdecode(executable)).resolve(strict=True)), command)
            assert self.pending_spawn == key, "unapproved direct posix_spawn"
            self.pending_spawn = None
        elif event == "subprocess.Popen":
            executable, argv, cwd, environment = arguments
            assert isinstance(executable, (str, bytes, os.PathLike))
            executable = os.fsdecode(executable)
            path = Path(executable)
            if not path.is_absolute():
                selected = shutil.which(executable, path=None if environment is None else environment.get("PATH", os.defpath))
                assert selected is not None, "launch executable is not resolvable"
                path = Path(selected)
            path = path.resolve(strict=True)
            assert str(path) in self.allowed, ("unapproved controller executable", str(path))
            expected, role = self.allowed[str(path)]
            assert identity(path) == expected
            assert type(argv) in (list, tuple) and all(isinstance(value, (str, bytes, os.PathLike)) for value in argv)
            command = [os.fsdecode(value) for value in argv]
            directory = None if cwd is None else os.fsdecode(cwd)
            if role == "metadata-data-worker":
                assert self.metadata is not None
                assert command == self.metadata["argv"] and directory == self.metadata["cwd"]
                assert environment is None, "metadata worker environment was overridden"
                assert identity(Path(self.metadata["reader"]["path"])) == self.metadata["reader"]
                assert len(self.events) == self.metadata["event_index"], "duplicate metadata worker"
            elif role == "qemu":
                if command[1:] == ["--version"]:
                    role = "qemu-version"
                else:
                    assert command.count("-kernel") == 1
                    assert command[command.index("-kernel") + 1] == self.image
                    role = "fresh120-guest"
            self.events.append(dict(executable=expected, role=role, argv=command, cwd=directory))
            self.pending_spawn = (str(path), command)
        elif event == "open":
            raw, mode, flags = arguments
            if not isinstance(raw, (str, bytes, os.PathLike)):
                return
            path = Path(os.fsdecode(raw)).absolute()
            resolved = path.resolve(strict=False)
            if path == ROOT or path.is_relative_to(ROOT) or resolved == ROOT or resolved.is_relative_to(ROOT):
                assert resolved == path, "symlinked repository source access"
                assert not flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND), \
                    "repository sources are immutable during qualification"
                if self.sources is not None:
                    assert str(path) in self.sources, ("unbound repository source read", str(path))

    def install(self):
        assert not self.installed and self.sources is None, "install the guard before configuring inputs"
        sys.addaudithook(self.audit)
        self.installed = True
        return self

    def call_data_reader(self, callback, command):
        """Temporarily allow one exact source-bound isolated metadata interpreter."""
        assert self.metadata is None
        previous = self.allowed
        self.metadata = dict(command, event_index=len(self.events))
        self.allowed = {command["executable"]["path"]: (command["executable"], "metadata-data-worker")}
        start = len(self.events)
        try:
            value = callback()
            assert len(self.events) == start + 1
            assert self.events[-1]["role"] == "metadata-data-worker"
            return value
        finally:
            self.allowed = previous
            self.metadata = None
            self.pending_spawn = None

    def configure(self, source_rows, tools=None, runtime=None, image=None):
        if self.installed:
            provider.SOURCE_IMPORTS.bind(source_rows)
        self.sources = {row["path"] for row in source_rows.values()}
        if tools is None:
            self.allowed = {}
            return
        assert runtime is not None and image is not None
        allowed = {row["path"]: (row, "fixture-" + name) for name, row in tools.items() if name in SYSTEM_TOOLS}
        wrapper = Path(runtime) / "run-qemu"
        loader = Path(original_heap.retained.qemu_reader.loader_argv(Path(runtime))[0]).resolve(strict=True)
        for path, role in ((wrapper, "qemu"), (loader, "qemu-loader")):
            row = identity(path)
            assert row["path"] not in allowed
            allowed[row["path"]] = (row, role)
        self.allowed = allowed
        self.image = image

    def snapshot(self):
        counts = {}
        for row in self.events:
            counts[row["role"]] = counts.get(row["role"], 0) + 1
        return dict(schema=SCHEMA + ".controller-execution",
            policy="fixed fixture tools, qualified QEMU and exact read-only metadata worker",
            observed_process_launch_requests=len(self.events), processes_by_role=counts, events=list(self.events),
            hia_compiler_launches=0, native_subject_libraries_loaded=0,
            repository_source_writes_allowed=False)

def function_binding():
    assert tuple((function, function.__code__, function.__globals__) for function in SOURCE_FUNCTIONS) == FUNCTION_OBJECTS
    assert SOURCE_FUNCTIONS == (original_heap.cases, original_heap.run_case, original_heap.inspect_case,
        original_heap.observer.observe, original_heap.programs.make, original_heap.programs.verify, original_heap.oracle.expected)
    return dict(original_heap_sources=provider.original_source_binding(),
        functions={function.__module__ + "." + function.__name__:
            support.sha(inspect.getsource(function).encode()) for function in SOURCE_FUNCTIONS},
        original_function_objects_replaced=False, original_module_globals_replaced=False,
        original_observer_derivation=original_heap.author.check())

def cases():
    rows = original_heap.cases("full")
    assert len(rows) == 34
    assert {row["board"] for row in rows} == {"pc", "q35"}
    assert len({row["scenario"] for row in rows}) == 17
    assert len({row["name"] for row in rows}) == 34
    return rows

def totals(results):
    assert [row["case"] for row in results] == cases()
    for row in results:
        assert row["status"] == "PASS" and row["guest_executions"] == 1
        assert row["program_created_after_freeze"] is True
        assert row["disk_unchanged"] is True and row["backing_disk_bytes_compared"] == support.IMAGE_BYTES
        assert row["disk_after_sha256"] == row["disk_before_sha256"]
    returned = sum(row["observations"]["completed_returns"] for row in results)
    heap_bytes = sum(row["observations"]["prepared_state"]["heap_frames"]["complete_bytes_compared"] for row in results)
    assert returned == 172 and heap_bytes == 196608
    return dict(guest_executions=34, completed_returns=172, complete_heap_page_bytes_compared=196608,
                scenario_count=17, board_count=2)

def safe_output(path, protected):
    path = Path(path)
    assert path.is_absolute() and not os.path.lexists(path)
    assert path.parent == path.parent.resolve(strict=True)
    for root in (ROOT, *(Path(value).resolve(strict=True) for value in protected)):
        assert not path.is_relative_to(root) and not root.is_relative_to(path)
    return path

def authority_scope(report):
    for field in ("old_prepared_guest_credit_inherited", "old_runtime109_qualification_inherited",
                  "remote_original_build_reader_reexecuted", "default_runtime_integrated",
                  "historical_runtime120_full_build_replay_claimed"):
        assert report[field] is False, ("unsupported authority credit", field)
    assert report["full_linux_acceptance"] == "HOLD"

def verify_inputs(report):
    authority_scope(report)
    assert report["schema"] == SCHEMA and report["mode"] == "full"
    assert report["cases"] == cases()
    assert report["function_binding"] == function_binding()
    verify_source_inputs(report)
    assert identity(Path(report["build_report"]["path"])) == report["build_report"]
    assert identity(Path(report["saved_admission"]["path"])) == report["saved_admission"]
    provider.verify_view(report["view"], Path(report["build_report"]["path"]),
        Path(report["saved_admission"]["path"]))
    for row in report["tools"].values():
        assert identity(Path(row["path"])) == row
    for field in ("old_prepared_guest_credit_inherited", "old_runtime109_qualification_inherited",
                  "remote_original_build_reader_reexecuted", "default_runtime_integrated",
                  "historical_runtime120_full_build_replay_claimed"):
        assert report[field] is False
    assert report["full_linux_acceptance"] == "HOLD"

def inspect_case(result, report, output=None):
    assert result["case"] in cases() and result["case"]["kind"] == "positive"
    assert result["machine"]["image"] == report["view"]["executable"]["image"]
    assert result["fixture"]["program"]["created_monotonic_ns"] > report["frozen_monotonic_ns"]
    assert result["machine"]["started_monotonic_ns"] > result["fixture"]["program"]["created_monotonic_ns"]
    return original_heap.inspect_case(result, report, output)

def source_snapshot_is_unchanged(report):
    provider.verify_sources(Path(report["output"]), report["source_inputs"])
    assert function_binding() == report["function_binding"]

def verify_source_inputs(report):
    """Run the complete frozen-source preflight from either a cold or warm entry."""
    rows = prepare_source_inputs(Path(report["build_report"]["path"]),
                                 Path(report["qemu_qualification"]["runtime"]))
    assert rows == report["source_inputs"]
    provider.verify_import_receipt(report["repository_python_imports"], rows)
    provider.verify_sources(Path(report["output"]), rows)
    original_heap.retained.verify_qemu(report["qemu_qualification"])
    assert provider.source_inputs(Path(report["build_report"]["path"])) == rows


def prepare_source_inputs(build_path, runtime):
    """Finish the qualified QEMU reader's lazy imports before freezing sources.

    These imports and qemu_inputs perform only file/metadata checks. The saved
    admission reader, handoff reader and retained ext2 qualifier must expose their
    complete source/data closure before freeze or a cold saved comparison.
    """
    provider.importlib.import_module("check_saved_disk_init_prepared_runtime120_v1")
    provider.importlib.import_module("test_disk_boot_memory")
    original_heap.retained.qemu_inputs(Path(runtime))
    rows = provider.source_inputs(Path(build_path))
    assert provider.source_inputs(Path(build_path)) == rows
    return rows

def run(args):
    build_path, saved_path = Path(args.build_report).resolve(strict=True), Path(args.saved_admission).resolve(strict=True)
    runtime = Path(args.qemu_runtime).resolve(strict=True)
    output = safe_output(Path(args.output).absolute(), (*provider.protected_inputs(build_path, saved_path), runtime))
    output.mkdir(mode=0o700)
    guard = ExecutionGuard().install()
    report = dict(schema=SCHEMA, status="RUNNING", output=str(output), mode="full",
        build_report=identity(build_path), saved_admission=identity(saved_path),
        cases=cases(), results=[], guest_executions=0,
        old_prepared_guest_credit_inherited=False, old_runtime109_qualification_inherited=False,
        remote_original_build_reader_reexecuted=False, historical_runtime120_full_build_replay_claimed=False,
        default_runtime_integrated=False, full_linux_acceptance="HOLD",
        fresh_prepared_heap_scalar_qualified=False, heap_cpl3_load_store_qualified=False,
        heap_backed_scalar_usercopy_qualified=False)
    def persist():
        report["controller_execution"] = guard.snapshot()
        report["repository_python_imports"] = provider.SOURCE_IMPORTS.receipt()
        save(output / "report.json", report)
    persist()
    try:
        report["view"] = provider.build_view(build_path, saved_path, guard)
        report["function_binding"] = function_binding()
        report["source_inputs"] = prepare_source_inputs(build_path, runtime)
        provider.freeze_sources(output, report["source_inputs"])
        report["tools"] = {name: identity(Path(shutil.which(name)).resolve(strict=True)) for name in SYSTEM_TOOLS}
        report["tools"]["python"] = identity(Path(sys.executable).resolve(strict=True))
        guard.configure(report["source_inputs"], report["tools"], runtime, report["view"]["executable"]["image"]["path"])
        report["qemu_qualification"] = original_heap.retained.qualify_qemu(runtime, output / "qemu-qualification")
        report["frozen_monotonic_ns"] = time.monotonic_ns()
        persist()
        for case in report["cases"]:
            verify_inputs(report)
            result = original_heap.run_case(output / case["name"], case, report)
            assert result["machine"]["started_monotonic_ns"] > result["fixture"]["program"]["created_monotonic_ns"] > report["frozen_monotonic_ns"]
            report["results"].append(result)
            report["guest_executions"] = len(report["results"])
            persist()
            print(json.dumps(dict(case=case["name"], status="PASS",
                completed_returns=result["observations"]["completed_returns"]), sort_keys=True), flush=True)
        verify_inputs(report)
        assert provider.build_view(build_path, saved_path, guard) == report["view"]
        result = totals(report["results"])
        verify_controller(guard.snapshot(), report, expected_metadata=2)
        assert guard.snapshot()["processes_by_role"].get("fresh120-guest") == 34
        report.update(status="PASS", **result, fresh_prepared_heap_scalar_qualified=True,
            heap_cpl3_load_store_qualified=True, heap_backed_scalar_usercopy_qualified=True,
            qualified_scope="fresh120 complete 17-scenario heap/scalar matrix on PC and Q35",
            controller_hia_compiler_invocations=0, controller_native_subject_calls=0,
            original_complete_observer_used=True, metadata_python_launch_requests=2,
            full_admission_data_readbacks=2)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), fresh_prepared_heap_scalar_qualified=False,
            heap_cpl3_load_store_qualified=False, heap_backed_scalar_usercopy_qualified=False)
        (output / "failure.txt").write_text(traceback.format_exc())
        raise
    finally:
        persist()
    return report

def verify_controller(snapshot, report, *, expected_metadata):
    assert snapshot["schema"] == SCHEMA + ".controller-execution"
    assert snapshot["policy"] == "fixed fixture tools, qualified QEMU and exact read-only metadata worker"
    assert snapshot["repository_source_writes_allowed"] is False
    for key in ("hia_compiler_launches", "native_subject_libraries_loaded"):
        assert type(snapshot[key]) is int and snapshot[key] == 0
    runtime = Path(report["qemu_qualification"]["runtime"])
    wrapper = identity(runtime / "run-qemu")
    loader_argv = [str(value) for value in original_heap.retained.qemu_reader.loader_argv(runtime)]
    loader = identity(Path(loader_argv[0]).resolve(strict=True))
    metadata = provider.readback_command(Path(report["build_report"]["path"]),
                                        Path(report["saved_admission"]["path"]))
    allowed = {"fixture-" + name: row for name, row in report["tools"].items() if name in SYSTEM_TOOLS}
    allowed.update({"fresh120-guest": wrapper, "qemu-version": wrapper,
                    "qemu-loader": loader, "metadata-data-worker": metadata["executable"]})
    counts, guest_commands = {}, []
    for row in snapshot["events"]:
        assert set(row) == {"executable", "role", "argv", "cwd"}
        assert row["role"] in allowed and row["executable"] == allowed[row["role"]]
        assert identity(Path(row["executable"]["path"])) == row["executable"]
        assert type(row["argv"]) is list and row["argv"] and all(type(v) is str for v in row["argv"])
        assert row["cwd"] is None or type(row["cwd"]) is str
        if row["role"] == "metadata-data-worker":
            assert row["argv"] == metadata["argv"] and row["cwd"] == metadata["cwd"]
        elif row["role"] == "qemu-loader":
            assert row["argv"] == loader_argv
        elif row["role"] == "qemu-version":
            assert row["argv"] == [wrapper["path"], "--version"]
        elif row["role"] == "fresh120-guest":
            guest_commands.append(row["argv"])
        else:
            selected = shutil.which(row["argv"][0])
            assert selected is not None and Path(selected).resolve(strict=True) == Path(row["executable"]["path"])
        counts[row["role"]] = counts.get(row["role"], 0) + 1
    assert snapshot["observed_process_launch_requests"] == len(snapshot["events"])
    assert snapshot["processes_by_role"] == counts
    assert counts.get("metadata-data-worker") == expected_metadata
    assert counts.get("qemu-loader") == counts.get("qemu-version") == 1
    assert guest_commands == [result["machine"]["command"] for result in report["results"]]
    assert len(guest_commands) == 34

def verify_replay_controller(guard, *, expected_metadata):
    snapshot = guard.snapshot()
    assert snapshot["processes_by_role"] == {"metadata-data-worker": expected_metadata}
    assert snapshot["observed_process_launch_requests"] == expected_metadata
    assert all(row["role"] == "metadata-data-worker" for row in snapshot["events"])
    return snapshot

def read_saved(path, output, guard=None):
    path = Path(path).resolve(strict=True)
    original_identity = identity(path)
    report = read(path)
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    assert path == Path(report["output"]) / "report.json"
    output = safe_output(Path(output).absolute(), (
        Path(report["output"]), *provider.protected_inputs(
            Path(report["build_report"]["path"]), Path(report["saved_admission"]["path"])),
        Path(report["qemu_qualification"]["runtime"])))
    output.mkdir(mode=0o700)
    guard = guard if guard is not None else ExecutionGuard().install()
    assert not guard.events
    guard.configure(report["source_inputs"])
    verify_inputs(report)
    assert provider.build_view(Path(report["build_report"]["path"]),
        Path(report["saved_admission"]["path"]), guard) == report["view"]
    verify_controller(report["controller_execution"], report, expected_metadata=2)
    expected = totals(report["results"])
    for key, value in expected.items():
        assert type(report[key]) is int and report[key] == value
    for key in ("fresh_prepared_heap_scalar_qualified", "heap_cpl3_load_store_qualified",
                "heap_backed_scalar_usercopy_qualified", "original_complete_observer_used"):
        assert report[key] is True
    for key in ("controller_hia_compiler_invocations", "controller_native_subject_calls"):
        assert type(report[key]) is int and report[key] == 0
    assert report["metadata_python_launch_requests"] == report["full_admission_data_readbacks"] == 2
    total_returns, total_heap_bytes = 0, 0
    for result in report["results"]:
        destination = output / result["case"]["name"]
        destination.mkdir()
        observed = inspect_case(result, report, destination)
        assert canonical_json(observed) == canonical_json(result["observations"])
        total_returns += observed["completed_returns"]
        total_heap_bytes += observed["prepared_state"]["heap_frames"]["complete_bytes_compared"]
    assert total_returns == 172 and total_heap_bytes == 196608
    verify_inputs(report)
    assert provider.build_view(Path(report["build_report"]["path"]),
        Path(report["saved_admission"]["path"]), guard) == report["view"]
    assert identity(path) == original_identity
    controller = verify_replay_controller(guard, expected_metadata=2)
    return dict(schema=SCHEMA + ".saved-replay", status="SAVED_REPLAY_PASS",
        original_report=original_identity, replayed_guests=34, completed_returns=172,
        complete_heap_page_bytes_compared=196608,
        new_guest_executions=0, new_hia_compiler_invocations=0,
        new_native_subject_calls=0, new_native_gate_calls=0,
        metadata_python_launch_requests=2, full_admission_data_readbacks=2,
        controller_execution=controller, original_complete_observer_used=True,
        fresh_prepared_heap_scalar_qualified=True, heap_cpl3_load_store_qualified=True,
        heap_backed_scalar_usercopy_qualified=True,
        old_prepared_guest_credit_inherited=False, default_runtime_integrated=False,
        remote_original_build_reader_reexecuted=False,
        historical_runtime120_full_build_replay_claimed=False, full_linux_acceptance="HOLD")

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report", type=Path)
    parser.add_argument("--saved-admission", type=Path)
    parser.add_argument("--qemu-runtime", type=Path)
    parser.add_argument("--mode", choices=("full",), default="full")
    parser.add_argument("--read-saved", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.read_saved:
        assert args.build_report is args.saved_admission is args.qemu_runtime is None
        args.output = safe_output(args.output.absolute(), (args.read_saved.resolve(strict=True).parent,))
        args.output.mkdir(mode=0o700)
        result = read_saved(args.read_saved, args.output / "observations")
        save(args.output / "report.json", result)
    else:
        assert all((args.build_report, args.saved_admission, args.qemu_runtime))
        result = run(args)
    print(json.dumps({key: result[key] for key in
        ("schema", "status", "completed_returns", "full_linux_acceptance")}, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
