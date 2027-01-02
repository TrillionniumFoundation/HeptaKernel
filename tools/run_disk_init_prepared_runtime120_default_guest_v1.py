#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the unchanged complete 24 default workloads on admitted fresh120."""
from __future__ import annotations
import argparse
import inspect
import json
import secrets
import struct
from pathlib import Path
import shutil
import sys
import time
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Fresh shared-VM qualification requires assertions")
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
import run_disk_init_prepared_runtime120_heap_guest_v1 as common
import run_disk_init_prepared_shared_vm_guest_v1 as original
import check_disk_init_prepared_shared_vm_guest_saved_v1 as original_saved
import run_disk_init_user_entry_runtime_v1 as retained
import disk_init_prepared_runtime120_default_observer_v1 as observer
import disk_init_prepared_runtime120_default_observer_helpers_v1 as helpers
import disk_init_prepared_runtime120_default_reference_v1 as oracle
import disk_init_prepared_runtime120_default_usercopy_reference_v1 as usercopy_reference
import author_disk_init_prepared_runtime120_default_observer_v1 as author
from disk_init_prepared_heap_replay_contract_v1 import canonical_json

SCHEMA = "heptakernel.prepared-runtime120-default-matrix.v1"
identity, read, save = provider.identity, provider.read_json, original.save
SOURCE_FILES = tuple(ROOT / name for name in (
    "tools/run_disk_init_prepared_runtime120_default_guest_v1.py",
    "tools/check_saved_disk_init_prepared_runtime120_default_v1.py",
    "tools/author_disk_init_prepared_runtime120_default_observer_v1.py",
    "tests/disk_init_prepared_runtime120_default_vm_reference_v1.py",
    "tests/disk_init_prepared_runtime120_default_reference_v1.py",
    "tests/disk_init_prepared_runtime120_default_usercopy_reference_v1.py",
    "tests/disk_init_prepared_runtime120_default_observer_helpers_v1.py",
    "tests/disk_init_prepared_runtime120_default_observer_v1.py",
    "tests/test_disk_init_prepared_runtime120_default_vm_reference_v1.py",
    "tests/test_disk_init_prepared_runtime120_default_usercopy_reference_v1.py",
    "tests/test_disk_init_prepared_runtime120_default_observer_v1.py",
    "tests/test_disk_init_prepared_runtime120_default_campaign_v1.py"))
ORIGINAL_PINS = dict(retained.PINS)
ORIGINAL_PIN_FILES = tuple(ROOT / name for name in ORIGINAL_PINS)
ORIGINAL_FUNCTIONS = (
    retained.cases, retained.total_keys, original.machine_custody,
    original_saved.qmp_journal, original.support.user_program, original.support.make_disk,
    original.support.run_machine, original.support.expected_calls,
    *(m.run_case for m in retained.MODULES.values()),
    *(m.main for m in retained.MODULES.values()),
    retained.anon.user_program, retained.mprotect.user_program,
    retained.usercopy.oracle.user_program, retained.anon.expected,
    retained.mprotect.expected, retained.usercopy.oracle.expected)
FUNCTION_OBJECTS = tuple((function, function.__code__, function.__globals__)
                         for function in ORIGINAL_FUNCTIONS)
SCOPE_FALSE = ("old_prepared_guest_credit_inherited", "old_runtime109_qualification_inherited",
    "remote_original_build_reader_reexecuted", "historical_runtime120_full_build_replay_claimed",
    "default_runtime_integrated", "old_runtime105_guest_credit_inherited",
    "legacy_runtime109_matrix_qualified", "complete_linux_rewrite_qualified")
SUITES = ("runtime", "anon", "mprotect", "usercopy")

def source_binding():
    assert tuple((function, function.__code__, function.__globals__)
                 for function in ORIGINAL_FUNCTIONS) == FUNCTION_OBJECTS
    current = (retained.cases, retained.total_keys, original.machine_custody,
        original_saved.qmp_journal, original.support.user_program, original.support.make_disk,
        original.support.run_machine, original.support.expected_calls,
        *(m.run_case for m in retained.MODULES.values()),
        *(m.main for m in retained.MODULES.values()),
        retained.anon.user_program, retained.mprotect.user_program,
        retained.usercopy.oracle.user_program, retained.anon.expected,
        retained.mprotect.expected, retained.usercopy.oracle.expected)
    assert current == ORIGINAL_FUNCTIONS
    rows = {}
    for name, wanted in ORIGINAL_PINS.items():
        row = identity(ROOT / name, mode=True)
        assert row["sha256"] == wanted, ("retained default source changed", name)
        rows[name] = row
    return dict(original_sources=rows, original_schedule_source=identity(Path(retained.__file__), mode=True),
        functions={function.__module__ + "." + function.__name__:
            original.sha(inspect.getsource(function).encode()) for function in ORIGINAL_FUNCTIONS},
        observer_derivation=author.check(),
        original_function_objects_replaced=False, original_module_globals_replaced=False,
        unchanged_original_workload_schedules=True)

def cases():
    rows = [dict(suite=suite, **case) for suite in SUITES for case in retained.cases(suite)]
    assert len(rows) == 24
    assert len({(row["suite"], row["name"]) for row in rows}) == 24
    assert {suite:sum(row["suite"] == suite for row in rows) for suite in SUITES} == {
        "runtime":12, "anon":4, "mprotect":4, "usercopy":4}
    assert sum(row["kind"] == "positive" for row in rows) == 16
    assert sum(row["kind"] != "positive" for row in rows) == 8
    return rows

def case_key(case):
    assert case in cases()
    return case["suite"] + "/" + case["name"]

def observe_case(output, view, fixture, machine, case, module):
    function = getattr(observer, "observe_" + case["suite"])
    if case["suite"] == "runtime":
        return function(output, view, fixture, machine, case["kind"], module)
    return function(output, view, fixture, machine, module)

def original_program(output, case, frozen):
    if case["suite"] == "runtime":
        return original.support.user_program(output, frozen, case["variant"],
            bad_magic=case["kind"] == "bad-elf", elf_kind=3 if case["kind"] == "bad-layout" else 2)
    module = retained.MODULES[case["suite"]]
    function = module.oracle.user_program if case["suite"] == "usercopy" else module.user_program
    return function(output, frozen, case["variant"])

def program_plan(case):
    if case["suite"] == "runtime":
        return original.support.stimulus(case["variant"])
    module = retained.MODULES[case["suite"]]
    return (module.oracle if case["suite"] == "usercopy" else module).plan(case["variant"])

def program_plan_bytes(case, rows):
    if case["suite"] == "runtime":
        return original.support.syscall_plan_bytes(rows)
    fields = ("nr", "rdi", "rsi", "rdx", "r10", "r8", "r9", "action")
    return b"".join(original.support.words(*(row[name] for name in fields)) for row in rows)

def expected_returns(case):
    if case["kind"] != "positive":
        return 0
    if case["suite"] == "runtime":
        return 66 if case["variant"] == "a" else 88
    return len(program_plan(case))

def run_case(output, case, report):
    output.mkdir(parents=True, exist_ok=False)
    result = dict(case=case, status="FAIL", guest_executions=0)
    try:
        frozen = report["frozen_monotonic_ns"]
        program = original_program(output / "program", case, frozen)
        fixture = original.support.make_disk(output / "disk", program, case["block_size"],
            frozen, missing_second=case["kind"] == "missing-second")
        module = None
        if case.get("module_bytes", 0):
            module = output / "module.bin"
            module.write_bytes(secrets.token_bytes(case["module_bytes"]))
        disk = Path(fixture["image"]).read_bytes()
        result.update(fixture=fixture, module=identity(module) if module else None,
            disk_before_sha256=original.sha(disk),
            program_created_after_freeze=program["created_monotonic_ns"] > frozen)
        save(output / "report.json", result)
        result["guest_executions"] = 1
        machine = original.support.run_machine(output, case["board"], case["ram_mib"],
            Path(report["qemu_qualification"]["runtime"]) / "run-qemu", report["view"], fixture,
            module=module, timeout=480, readonly=True,
            frame_dumper=helpers.dump_frames(fixture, case["suite"], case["kind"] == "positive"))
        result["machine"] = machine
        save(output / "report.json", result)
        original.machine_custody(machine, fixture, case, report["view"])
        observed = observe_case(output, report["view"], fixture, machine, case, module)
        assert Path(fixture["image"]).read_bytes() == disk
        result.update(status="PASS", observations=observed, disk_unchanged=True,
            disk_after_sha256=original.sha(disk), backing_disk_bytes_compared=len(disk))
    except BaseException as error:
        result["error"] = repr(error)
        (output / "failure.txt").write_text(traceback.format_exc())
        raise
    finally:
        save(output / "report.json", result)
    return result

def authority_scope(report):
    for key in SCOPE_FALSE:
        assert report[key] is False, ("unsupported qualification credit", key)
    assert report["full_linux_acceptance"] == "HOLD"

def prepare_sources(build_path, runtime):
    for path in SOURCE_FILES:
        assert path.is_file() and path == path.resolve(strict=True)
    rows = common.prepare_source_inputs(build_path, runtime)
    assert {path.relative_to(ROOT).as_posix() for path in SOURCE_FILES} <= set(rows)
    assert set(ORIGINAL_PINS) <= set(rows)
    return rows

def verify_inputs(report):
    authority_scope(report)
    assert report["schema"] == SCHEMA and report["mode"] == "full"
    assert canonical_json(report["cases"]) == canonical_json(cases())
    assert report["source_binding"] == source_binding()
    build_path, saved_path = Path(report["build_report"]["path"]), Path(report["saved_admission"]["path"])
    assert identity(build_path) == report["build_report"] and identity(saved_path) == report["saved_admission"]
    common.verify_source_inputs(report)
    assert {path.relative_to(ROOT).as_posix() for path in SOURCE_FILES} <= set(report["source_inputs"])
    assert set(ORIGINAL_PINS) <= set(report["source_inputs"])
    provider.verify_view(report["view"], build_path, saved_path)
    for row in report["tools"].values():
        assert identity(Path(row["path"])) == row

def case_directory(report, case):
    assert case in cases()
    folder = Path(report["output"]) / case_key(case)
    assert folder.is_absolute() and folder == folder.resolve(strict=True) and folder.is_dir()
    return folder

def prediction_inputs(machine, folder, symbols):
    """Bind the four original pre-stop inputs used to predict initial user pages."""
    directory = folder / "user-memory-prediction"
    report_path = directory / "prediction.json"
    if not report_path.exists():
        assert machine.get("stopped_reason") != "user-owned-pause-loop", \
            "a live-user capture requires the original prediction inputs"
        return [], None
    assert machine.get("stopped_reason") == "user-owned-pause-loop"
    assert symbols is not None and report_path == report_path.resolve(strict=True)
    before = identity(report_path)
    prediction = read(report_path)
    assert prediction["from_actual_loader_records_and_independent_allocator"] is True
    assert prediction["from_native_claim_receipt"] is False
    assert prediction["physical_frame_contents_used_for_prediction"] is False
    expected = {
        "low-memory": (0, 1048576),
        "extra-metadata": (symbols["__kernel_end"], 0x5df000 - symbols["__kernel_end"]),
        "boot-request": (symbols["boot_request"], 32),
        "boot-work": (symbols["boot_work"], 16384)}
    assert set(prediction["inputs"]) == set(expected)
    raw, rows = {}, []
    for name, (address, size) in expected.items():
        row = prediction["inputs"][name]
        assert type(row["address"]) is int and row["address"] == address
        assert type(row["bytes"]) is int and row["bytes"] == size > 0
        path = directory / (name + ".bin")
        assert row["file"]["path"] == str(path) and identity(path) == row["file"]
        raw[name] = path.read_bytes()
        assert len(raw[name]) == size and identity(path) == row["file"]
        rows.append(row)
    pages = original.support.pmm_observer.predict_user_pages(
        raw["low-memory"], raw["extra-metadata"], raw["boot-request"], raw["boot-work"], symbols)
    assert type(pages) is list and len(pages) == 6 and len(set(pages)) == 6
    assert all(type(page) is int and page > 0 and page % 4096 == 0 for page in pages)
    assert prediction["physical_pages"] == pages
    assert machine["user_memory_dump_prediction"]["physical_pages"] == pages
    assert identity(report_path) == before
    return rows, dict(report=before, inputs=prediction["inputs"],
                     physical_pages=pages, original_independent_allocator_replayed=True)


def verify_qmp_capture(machine, folder, symbols=None):
    proof = original_saved.qmp_journal(machine, folder)
    rows = [json.loads(raw, object_pairs_hook=provider.pairs)
            for raw in (folder / "qmp.jsonl").read_bytes().splitlines()]
    requests = [row["value"] for row in rows if row["kind"] == "request"]
    assert requests[0]["execute"] == "qmp_capabilities"
    assert sum(row["execute"] == "qmp_capabilities" for row in requests) == 1
    assert sum(row["execute"] == "quit" for row in requests) == 1
    actual = [row["arguments"]["command-line"] for row in requests
              if row["execute"] == "human-monitor-command"
              and row["arguments"]["command-line"].startswith("pmemsave ")]
    extra_rows, prediction = prediction_inputs(machine, folder, symbols)
    all_dumps = [*machine["dumps"].values(), *extra_rows]
    expected = [f'pmemsave 0x{row["address"]:x} {row["bytes"]} "{row["file"]["path"]}"'
                for row in all_dumps]
    assert len(actual) == len(expected) and sorted(actual) == sorted(expected), \
        "QMP dump commands and captured dump ranges must correspond one to one"
    replies = {row["value"]["id"]: row["value"]["return"] for row in rows
               if row["kind"] == "response" and "return" in row["value"]}
    for dump in extra_rows:
        command = f'pmemsave 0x{dump["address"]:x} {dump["bytes"]} "{dump["file"]["path"]}"'
        matches = [row["id"] for row in requests if row["execute"] == "human-monitor-command"
                   and row["arguments"]["command-line"] == command]
        assert len(matches) == 1 and replies[matches[0]] == dump["monitor_response"]
    return dict(proof, exact_dump_command_set=True, one_capabilities_and_one_quit=True,
                prediction_inputs=prediction, prediction_dump_commands=len(extra_rows))


def verify_fixture_payloads(fixture, folder):
    """Bind the original init input and independently dumped disk files."""
    folder = Path(folder)
    program = fixture["program"]
    program_path = Path(program["path"])
    assert program_path.is_relative_to(folder / "program")
    assert "/bin/init" in fixture["files"]
    for name, row in fixture["files"].items():
        payload = Path(row["payload_path"])
        assert payload == payload.resolve(strict=True), ("canonical fixture payload", name)
        if name == "/bin/init":
            assert payload == program_path, "init payload is the exact authored program"
            assert (row["size"], row["sha256"]) == (program["bytes"], program["sha256"])
        else:
            assert payload.is_relative_to(folder / "disk"), ("disk payload directory", name)
        raw = payload.read_bytes()
        assert len(raw) == row["size"] and original.sha(raw) == row["sha256"]


def case_evidence(result, report):
    case, fixture, machine = result["case"], result["fixture"], result["machine"]
    folder = case_directory(report, case)
    assert result["status"] == "PASS" and type(result["guest_executions"]) is int and result["guest_executions"] == 1
    assert canonical_json(read(folder / "report.json")) == canonical_json(result)
    assert canonical_json(read(folder / "machine.json")) == canonical_json(machine)
    program = fixture["program"]
    assert program["plan"] == program_plan(case)
    goal = 66 if case["variant"] == "a" else 88
    if case["suite"] != "runtime":
        goal = len(program["plan"])
    assert type(program["actual_syscall_goal"]) is int and program["actual_syscall_goal"] == goal
    assert type(report["frozen_monotonic_ns"]) is int and report["frozen_monotonic_ns"] > 0
    assert report["frozen_monotonic_ns"] < program["created_monotonic_ns"] < machine["started_monotonic_ns"]
    assert result["program_created_after_freeze"] is True
    assert canonical_json(read(folder / "program/program.json")) == canonical_json(program)
    for name in ("source", "object", "linked"):
        assert identity(Path(program[name]["path"])) == program[name]
        assert Path(program[name]["path"]).is_relative_to(folder / "program")
    plan_path = folder / "program/syscall-plan.bin"
    assert plan_path.read_bytes() == program_plan_bytes(case, program["plan"])
    if "syscall_plan" in program:
        assert identity(plan_path) == program["syscall_plan"]
    program_path = Path(program["path"])
    assert program_path.is_relative_to(folder / "program")
    program_bytes = program_path.read_bytes()
    assert len(program_bytes) == program["bytes"] and original.sha(program_bytes) == program["sha256"]
    assert program["variant"] == case["variant"]
    assert program["bad_magic"] is (case["kind"] == "bad-elf")
    assert program["elf_kind"] == (3 if case["kind"] == "bad-layout" else 2)
    disk = Path(fixture["image"])
    assert disk.is_relative_to(folder / "disk")
    disk_bytes = disk.read_bytes()
    assert original.sha(disk_bytes) == fixture["image_sha256"] == result["disk_before_sha256"] == result["disk_after_sha256"]
    assert result["disk_unchanged"] is True
    assert result["backing_disk_bytes_compared"] == len(disk_bytes) == original.support.IMAGE_BYTES
    verify_fixture_payloads(fixture, folder)
    if result["module"] is not None:
        assert case.get("module_bytes", 0) > 0 and result["module"]["bytes"] == case["module_bytes"]
        assert Path(result["module"]["path"]) == folder / "module.bin"
        assert identity(Path(result["module"]["path"])) == result["module"]
    else:
        assert case.get("module_bytes", 0) == 0
    original.machine_custody(machine, fixture, case, report["view"])
    argv = machine["command"]
    sockets = [value for value in argv if value.startswith("socket,id=qmp,fd=")]
    assert len(sockets) == 1 and sockets[0].removeprefix("socket,id=qmp,fd=").isdigit()
    bus = "pci.0" if case["board"] == "pc" else "pcie.0"
    expected = [str(Path(report["qemu_qualification"]["runtime"]) / "run-qemu"),
        "-machine", case["board"], "-accel", "tcg", "-cpu", "qemu64", "-smp", "1",
        "-m", str(case["ram_mib"]) + "M", "-nodefaults", "-no-user-config", "-display", "none",
        "-serial", "none", "-no-reboot", "-kernel", report["view"]["executable"]["image"]["path"],
        "-blockdev", json.dumps(dict(driver="file", filename=fixture["image"],
            **{"node-name":"ext2-file", "read-only":True, "auto-read-only":False})),
        "-blockdev", json.dumps(dict(driver="raw", file="ext2-file",
            **{"node-name":"ext2", "read-only":True, "auto-read-only":False})),
        "-device", "virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=" + bus + ",addr=4",
        "-chardev", "file,id=debug,path=" + str(folder / "debug.log"),
        "-device", "isa-debugcon,iobase=0xe9,chardev=debug", "-chardev", sockets[0],
        "-mon", "chardev=qmp,mode=control", "-d", "int", "-D", str(folder / "hardware.log")]
    if result["module"] is not None:
        expected += ["-initrd", result["module"]["path"]]
    assert argv == expected, ("exact complete read-only QEMU argv", case_key(case))
    assert machine["timeout_seconds"] == 480
    for row in machine["dumps"].values():
        assert Path(row["file"]["path"]).is_relative_to(folder)
        assert identity(Path(row["file"]["path"])) == row["file"]
    for key in ("cpu_registers_snapshot", "pic_registers_snapshot"):
        assert Path(machine[key]["path"]).is_relative_to(folder)
    launch = read(folder / "launch.json")
    assert launch == {key:({} if key == "dumps" else machine[key]) for key in
        ("command", "readonly_media", "image", "started_monotonic_ns", "timeout_seconds", "termination_method", "dumps")}
    logs = {name:identity(folder / name) for name in
        ("debug.log", "hardware.log", "qmp.jsonl", "cpu-registers.txt", "pic-registers.txt", "qemu.stdout", "qemu.stderr")}
    assert logs["cpu-registers.txt"] == machine["cpu_registers_snapshot"]
    assert logs["pic-registers.txt"] == machine["pic_registers_snapshot"]
    journal = verify_qmp_capture(machine, folder, report["view"]["physical_binding"]["symbols"])
    assert machine["user_memory_dump_prediction"]["suite"] == case["suite"]
    return dict(case_report=identity(folder / "report.json"), machine_report=identity(folder / "machine.json"),
        launch_report=identity(folder / "launch.json"), logs=logs, qmp=journal,
        original_case_bytes_unchanged=True, original_program_sources_and_plan_bound=True,
        complete_original_schedule_preserved=True, fixture_read_only=True)

def copy_logs(evidence, destination):
    assert destination.is_absolute() and destination.is_dir() and not destination.is_symlink()
    for name, row in evidence["logs"].items():
        source = Path(row["path"])
        assert identity(source) == row
        target = destination / name
        with target.open("xb") as stream:
            stream.write(source.read_bytes())
        actual = identity(target)
        assert (actual["bytes"], actual["sha256"]) == (row["bytes"], row["sha256"])

def inspect_case(result, report, output):
    evidence = case_evidence(result, report)
    assert evidence == report["case_evidence"][case_key(result["case"])]
    copy_logs(evidence, output)
    module = None if result["module"] is None else Path(result["module"]["path"])
    observed = observe_case(output, report["view"], result["fixture"], result["machine"], result["case"], module)
    assert canonical_json(observed) == canonical_json(result["observations"])
    assert case_evidence(result, report) == evidence
    return observed

def totals(results):
    assert canonical_json([row["case"] for row in results]) == canonical_json(cases())
    counts = dict(guest_executions=24, positive_guests=16, refusal_guests=8, completed_returns=0)
    suites = {}
    for row in results:
        assert row["status"] == "PASS" and type(row["guest_executions"]) is int and row["guest_executions"] == 1
        observed, case = row["observations"], row["case"]
        returned = observed["completed_returns"]
        assert type(returned) is int and returned == expected_returns(case)
        assert observed["actual_syscalls"] == returned
        counts["completed_returns"] += returned
        suite = suites.setdefault(case["suite"], dict(guests=0, completed_returns=0))
        suite["guests"] += 1
        suite["completed_returns"] += returned
    assert suites == {"runtime":{"guests":12,"completed_returns":308},
        "anon":{"guests":4,"completed_returns":132}, "mprotect":{"guests":4,"completed_returns":140},
        "usercopy":{"guests":4,"completed_returns":116}}
    assert counts["completed_returns"] == 696
    return counts

def verify_controller(snapshot, report, expected_metadata=2):
    assert snapshot["schema"] == common.SCHEMA + ".controller-execution"
    assert snapshot["policy"] == "fixed fixture tools, qualified QEMU and exact read-only metadata worker"
    assert snapshot["repository_source_writes_allowed"] is False
    for key in ("hia_compiler_launches", "native_subject_libraries_loaded"):
        assert type(snapshot[key]) is int and snapshot[key] == 0
    runtime = Path(report["qemu_qualification"]["runtime"])
    wrapper = identity(runtime / "run-qemu")
    loader_argv = [str(value) for value in original.qemu_reader.loader_argv(runtime)]
    loader = identity(Path(loader_argv[0]).resolve(strict=True))
    metadata = provider.readback_command(Path(report["build_report"]["path"]),
                                        Path(report["saved_admission"]["path"]))
    allowed = {"fixture-" + name: row for name, row in report["tools"].items()
               if name in common.SYSTEM_TOOLS}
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
            executable = shutil.which(row["argv"][0])
            assert executable is not None
            assert Path(executable).resolve(strict=True) == Path(row["executable"]["path"])
        counts[row["role"]] = counts.get(row["role"], 0) + 1
    assert snapshot["observed_process_launch_requests"] == len(snapshot["events"])
    assert snapshot["processes_by_role"] == counts
    assert counts.get("metadata-data-worker") == expected_metadata == 2
    assert counts.get("qemu-loader") == counts.get("qemu-version") == 1
    assert guest_commands == [result["machine"]["command"] for result in report["results"]]
    assert len(guest_commands) == 24
    roles = [row["role"] for row in snapshot["events"]]
    assert roles[0] == roles[-1] == "metadata-data-worker"
    assert roles.index("qemu-loader") < roles.index("qemu-version") < roles.index("fresh120-guest")

def run(args):
    build_path = Path(args.build_report).resolve(strict=True)
    saved_path = Path(args.saved_admission).resolve(strict=True)
    runtime = Path(args.qemu_runtime).resolve(strict=True)
    output = common.safe_output(Path(args.output).absolute(),
        (*provider.protected_inputs(build_path, saved_path), runtime))
    output.mkdir(mode=0o700)
    guard = common.ExecutionGuard().install()
    report = dict(schema=SCHEMA, status="RUNNING", output=str(output), mode="full",
        build_report=identity(build_path), saved_admission=identity(saved_path),
        cases=cases(), results=[], case_evidence={}, guest_executions=None,
        completed_guest_observations=0, guest_launch_requests=0,
        prepared_campaign_complete=False, fresh_prepared_default_matrix_qualified=False,
        full_linux_acceptance="HOLD", **{key: False for key in SCOPE_FALSE})
    def persist():
        report["controller_execution"] = guard.snapshot()
        report["repository_python_imports"] = provider.SOURCE_IMPORTS.receipt()
        report["guest_launch_requests"] = report["controller_execution"]["processes_by_role"].get("fresh120-guest", 0)
        report["completed_guest_observations"] = len(report["results"])
        save(output / "report.json", report)
    persist()
    try:
        report["view"] = provider.build_view(build_path, saved_path, guard)
        report["source_binding"] = source_binding()
        report["source_inputs"] = prepare_sources(build_path, runtime)
        provider.freeze_sources(output, report["source_inputs"])
        report["tools"] = {name: identity(Path(shutil.which(name)).resolve(strict=True))
                           for name in common.SYSTEM_TOOLS}
        report["tools"]["python"] = identity(Path(sys.executable).resolve(strict=True))
        guard.configure(report["source_inputs"], report["tools"], runtime,
                        report["view"]["executable"]["image"]["path"])
        report["qemu_qualification"] = original.qualify_qemu(runtime, output / "qemu-qualification")
        report["frozen_monotonic_ns"] = time.monotonic_ns()
        persist()
        for case in report["cases"]:
            verify_inputs(report)
            result = run_case(output / case_key(case), case, report)
            evidence = case_evidence(result, report)
            report["results"].append(result)
            report["case_evidence"][case_key(case)] = evidence
            report["completed_guest_observations"] = len(report["results"])
            persist()
            print(json.dumps(dict(case=case_key(case), status="PASS",
                completed_returns=result["observations"]["completed_returns"]), sort_keys=True), flush=True)
        verify_inputs(report)
        assert provider.build_view(build_path, saved_path, guard) == report["view"]
        counts = totals(report["results"])
        assert set(report["case_evidence"]) == {case_key(case) for case in cases()}
        verify_controller(guard.snapshot(), report)
        report.update(status="PASS", **counts, prepared_campaign_complete=True,
            fresh_prepared_default_matrix_qualified=True, inverse_checked_complete_default_observers_used=True,
            qualified_scope="fresh120 unchanged complete 24-case runtime, anonymous, mprotect and usercopy matrix",
            controller_hia_compiler_invocations=0, controller_native_subject_calls=0,
            metadata_python_launch_requests=2, full_admission_data_readbacks=2)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), prepared_campaign_complete=False,
                      fresh_prepared_default_matrix_qualified=False)
        (output / "failure.txt").write_text(traceback.format_exc())
        raise
    finally:
        persist()
    return report

def read_saved(path, output, guard=None):
    path = Path(path).resolve(strict=True)
    original_identity = identity(path)
    report = read(path)
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    assert path == Path(report["output"]) / "report.json"
    output = common.safe_output(Path(output).absolute(), (
        Path(report["output"]), *provider.protected_inputs(
            Path(report["build_report"]["path"]), Path(report["saved_admission"]["path"])),
        Path(report["qemu_qualification"]["runtime"])))
    output.mkdir(mode=0o700)
    guard = guard if guard is not None else common.ExecutionGuard().install()
    assert not guard.events
    guard.configure(report["source_inputs"])
    verify_inputs(report)
    assert provider.build_view(Path(report["build_report"]["path"]),
        Path(report["saved_admission"]["path"]), guard) == report["view"]
    verify_controller(report["controller_execution"], report)
    counts = totals(report["results"])
    for key, value in counts.items():
        assert type(report[key]) is int and report[key] == value
    for key in ("prepared_campaign_complete", "fresh_prepared_default_matrix_qualified", "inverse_checked_complete_default_observers_used"):
        assert report[key] is True
    for key in ("controller_hia_compiler_invocations", "controller_native_subject_calls"):
        assert type(report[key]) is int and report[key] == 0
    assert report["metadata_python_launch_requests"] == report["full_admission_data_readbacks"] == 2
    assert report["guest_launch_requests"] == report["completed_guest_observations"] == 24
    assert set(report["case_evidence"]) == {case_key(case) for case in cases()}
    observations = []
    for result in report["results"]:
        destination = output / case_key(result["case"])
        destination.mkdir(parents=True)
        observed = inspect_case(result, report, destination)
        observations.append(dict(case=case_key(result["case"]), status="PASS",
            completed_returns=observed["completed_returns"],
            qmp=report["case_evidence"][case_key(result["case"])]["qmp"]))
    assert sum(row["completed_returns"] for row in observations) == 696
    verify_inputs(report)
    assert provider.build_view(Path(report["build_report"]["path"]),
        Path(report["saved_admission"]["path"]), guard) == report["view"]
    assert identity(path) == original_identity
    controller = common.verify_replay_controller(guard, expected_metadata=2)
    return dict(schema=SCHEMA + ".saved-replay", status="SAVED_REPLAY_PASS",
        original_report=original_identity, observations=observations,
        replayed_guests=24, positive_guests=16, refusal_guests=8, completed_returns=696,
        new_guest_executions=0, new_hia_compiler_invocations=0,
        new_native_subject_calls=0, new_native_gate_calls=0,
        metadata_python_launch_requests=2, full_admission_data_readbacks=2,
        controller_execution=controller, inverse_checked_complete_default_observers_used=True,
        prepared_campaign_complete=True, fresh_prepared_default_matrix_qualified=True,
        full_linux_acceptance="HOLD", **{key: False for key in SCOPE_FALSE})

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
        args.output = common.safe_output(args.output.absolute(), (args.read_saved.resolve(strict=True).parent,))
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
