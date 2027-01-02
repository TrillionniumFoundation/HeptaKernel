#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the complete prepared shared-VM 35-case matrix on admitted fresh120."""
from __future__ import annotations
import argparse
import inspect
import json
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
from disk_init_prepared_heap_replay_contract_v1 import canonical_json

SCHEMA = "heptakernel.prepared-runtime120-fresh-shared-vm-campaign.v1"
identity, read, save = provider.identity, provider.read_json, original.save
SOURCE_FILES = tuple(ROOT / name for name in (
    "tools/run_disk_init_prepared_runtime120_shared_vm_guest_v1.py",
    "tools/check_saved_disk_init_prepared_runtime120_shared_vm_v1.py",
    "tests/test_disk_init_prepared_runtime120_shared_vm_v1.py"))
ORIGINAL_PINS = {
    "tests/disk_init_prepared_shared_vm_guest_observer_helpers_v1.py": [
        8761,
        "17faaed2ae151ddcd83fb586cd516e795bb3a0f94877d065ddb078914d5d6fe0"
    ],
    "tests/disk_init_prepared_shared_vm_guest_observer_v1.py": [
        36280,
        "da1779ff8f27e895f226acc30257b6e655bab0db194eef5972c77cd3ce6c9315"
    ],
    "tests/disk_init_prepared_shared_vm_guest_reference_v1.py": [
        16603,
        "901b86587bf0aba62bf4ec1b49e881b3e7f0f643450aa2e135c1b584b4ca086f"
    ],
    "tools/author_disk_init_prepared_shared_vm_guest_observer_v1.py": [
        7321,
        "2aac14b75b91c893e468525a3aedb21a2572e70d1332e308093633ffe5811d92"
    ],
    "tools/check_disk_init_prepared_shared_vm_guest_saved_v1.py": [
        11471,
        "67aa5176344f4e96e3b19698c0180be617fe0bbab04ae830261b29aa87f26315"
    ],
    "tools/run_disk_init_prepared_shared_vm_guest_v1.py": [
        13264,
        "223350c1e81560ad08801c72c0bd369e9d5e6d6b3a8bd4e2de383add2677db6d"
    ]
}
ORIGINAL_FUNCTIONS = (
    original.cases, original.run_case, original.machine_custody, original.observer.observe,
    original.oracle.plan, original.oracle.expected, original.helpers.dump_frames,
    original_saved.qmp_journal, original_saved.controls)
FUNCTION_OBJECTS = tuple((function, function.__code__, function.__globals__)
                         for function in ORIGINAL_FUNCTIONS)
SCOPE_FALSE = ("old_prepared_guest_credit_inherited", "old_runtime109_qualification_inherited",
    "remote_original_build_reader_reexecuted", "historical_runtime120_full_build_replay_claimed",
    "default_runtime_integrated", "heap_cpl3_load_store_qualified",
    "heap_backed_scalar_usercopy_qualified", "legacy_runtime105_matrix_qualified",
    "legacy_runtime109_matrix_qualified")

def source_binding():
    assert ORIGINAL_FUNCTIONS == (
        original.cases, original.run_case, original.machine_custody, original.observer.observe,
        original.oracle.plan, original.oracle.expected, original.helpers.dump_frames,
        original_saved.qmp_journal, original_saved.controls)
    assert tuple((function, function.__code__, function.__globals__)
                 for function in ORIGINAL_FUNCTIONS) == FUNCTION_OBJECTS
    rows = {}
    for name, wanted in ORIGINAL_PINS.items():
        row = identity(ROOT / name, mode=True)
        assert (row["bytes"], row["sha256"]) == tuple(wanted), ("original shared-VM source changed", name)
        rows[name] = row
    assert original is common.original_heap.retained
    return dict(original_sources=rows,
        functions={function.__module__ + "." + function.__name__:
            original.sha(inspect.getsource(function).encode()) for function in ORIGINAL_FUNCTIONS},
        observer_derivation=original.author.check(),
        original_function_objects_replaced=False, original_module_globals_replaced=False)

def cases():
    rows = original.cases()
    assert len(rows) == 35 and len({row["name"] for row in rows}) == 35
    assert sum(row["kind"] == "positive" for row in rows) == 27
    assert sum(row["kind"] != "positive" for row in rows) == 8
    assert sum(row["prefix"] for row in rows if row["kind"] == "positive") == 372
    return rows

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
    root = Path(report["output"])
    folder = root / case["name"]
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


def case_evidence(result, report):
    """Bind the unmodified case report, exact read-only QMP exchange and raw files."""
    case, fixture, machine = result["case"], result["fixture"], result["machine"]
    folder = case_directory(report, case)
    assert result["status"] == "PASS" and type(result["guest_executions"]) is int and result["guest_executions"] == 1
    assert canonical_json(read(folder / "report.json")) == canonical_json(result)
    assert canonical_json(read(folder / "machine.json")) == canonical_json(machine)
    program = fixture["program"]
    assert program["plan"] == original.oracle.plan(case["variant"], case["prefix"])
    assert type(program["actual_syscall_goal"]) is int and program["actual_syscall_goal"] == case["prefix"]
    assert type(report["frozen_monotonic_ns"]) is int and report["frozen_monotonic_ns"] > 0
    assert report["frozen_monotonic_ns"] < program["created_monotonic_ns"] < machine["started_monotonic_ns"]
    assert result["program_created_after_freeze"] is True
    for name in ("source", "object", "linked"):
        assert identity(Path(program[name]["path"])) == program[name]
    program_path = Path(program["path"])
    assert program_path.is_relative_to(folder)
    program_bytes = program_path.read_bytes()
    assert len(program_bytes) == program["bytes"] and original.sha(program_bytes) == program["sha256"]
    assert (folder / "program/syscall-plan.bin").read_bytes() == original.support.syscall_plan_bytes(program["plan"])
    disk = Path(fixture["image"])
    assert disk.is_relative_to(folder)
    disk_bytes = disk.read_bytes()
    assert original.sha(disk_bytes) == fixture["image_sha256"] == result["disk_before_sha256"] == result["disk_after_sha256"]
    assert result["disk_unchanged"] is True
    assert result["backing_disk_bytes_compared"] == len(disk_bytes) == original.support.IMAGE_BYTES
    if result["module"] is not None:
        assert case["module_bytes"] > 0 and result["module"]["bytes"] == case["module_bytes"]
        assert Path(result["module"]["path"]) == folder / "module.bin"
        assert identity(Path(result["module"]["path"])) == result["module"]
        assert machine["command"].count("-initrd") == 1
        assert machine["command"][machine["command"].index("-initrd") + 1] == result["module"]["path"]
    else:
        assert case["module_bytes"] == 0 and "-initrd" not in machine["command"]
    original.machine_custody(machine, fixture, case, report["view"])
    assert machine["command"][0] == str(Path(report["qemu_qualification"]["runtime"]) / "run-qemu")
    for row in machine["dumps"].values():
        assert Path(row["file"]["path"]).is_relative_to(folder)
        assert identity(Path(row["file"]["path"])) == row["file"]
    for key in ("cpu_registers_snapshot", "pic_registers_snapshot"):
        assert Path(machine[key]["path"]).is_relative_to(folder)
    launch = read(folder / "launch.json")
    assert launch == {key: ({} if key == "dumps" else machine[key]) for key in
        ("command", "readonly_media", "image", "started_monotonic_ns", "timeout_seconds", "termination_method", "dumps")}
    logs = {name: identity(folder / name) for name in
            ("debug.log", "hardware.log", "qmp.jsonl", "cpu-registers.txt", "pic-registers.txt",
             "qemu.stdout", "qemu.stderr")}
    assert logs["cpu-registers.txt"] == machine["cpu_registers_snapshot"]
    assert logs["pic-registers.txt"] == machine["pic_registers_snapshot"]
    journal = verify_qmp_capture(machine, folder, report["view"]["physical_binding"]["symbols"])
    return dict(case_report=identity(folder / "report.json"), machine_report=identity(folder / "machine.json"),
        launch_report=identity(folder / "launch.json"),
        logs=logs, qmp=journal, original_case_bytes_unchanged=True,
        original_program_sources_and_plan_bound=True, fixture_read_only=True)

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
    assert evidence == report["case_evidence"][result["case"]["name"]]
    copy_logs(evidence, output)
    module = None if result["module"] is None else result["module"]["path"]
    observed = original.observer.observe(output, report["view"], result["fixture"],
        result["machine"], result["case"]["kind"], module)
    assert canonical_json(observed) == canonical_json(result["observations"])
    assert case_evidence(result, report) == evidence
    return observed

def totals(results):
    assert canonical_json([row["case"] for row in results]) == canonical_json(cases())
    counts = dict(guest_executions=35, positive_guests=27, refusal_guests=8, completed_returns=0)
    for row in results:
        assert row["status"] == "PASS" and type(row["guest_executions"]) is int and row["guest_executions"] == 1
        returned = row["observations"]["completed_returns"]
        assert type(returned) is int
        assert returned == (row["case"]["prefix"] if row["case"]["kind"] == "positive" else 0)
        counts["completed_returns"] += returned
    assert counts["completed_returns"] == 372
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
    assert len(guest_commands) == 35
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
        prepared_campaign_complete=False, fresh_prepared_shared_vm_qualified=False,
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
            result = original.run_case(output / case["name"], case, report)
            evidence = case_evidence(result, report)
            report["results"].append(result)
            report["case_evidence"][case["name"]] = evidence
            report["completed_guest_observations"] = len(report["results"])
            persist()
            print(json.dumps(dict(case=case["name"], status="PASS",
                completed_returns=result["observations"]["completed_returns"]), sort_keys=True), flush=True)
        verify_inputs(report)
        assert provider.build_view(build_path, saved_path, guard) == report["view"]
        counts = totals(report["results"])
        assert set(report["case_evidence"]) == {case["name"] for case in cases()}
        verify_controller(guard.snapshot(), report)
        report.update(status="PASS", **counts, prepared_campaign_complete=True,
            fresh_prepared_shared_vm_qualified=True, original_complete_observer_used=True,
            qualified_scope="fresh120 complete 35-case prepared shared-VM interleaved/prefix/refusal matrix",
            controller_hia_compiler_invocations=0, controller_native_subject_calls=0,
            metadata_python_launch_requests=2, full_admission_data_readbacks=2)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), prepared_campaign_complete=False,
                      fresh_prepared_shared_vm_qualified=False)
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
    for key in ("prepared_campaign_complete", "fresh_prepared_shared_vm_qualified", "original_complete_observer_used"):
        assert report[key] is True
    for key in ("controller_hia_compiler_invocations", "controller_native_subject_calls"):
        assert type(report[key]) is int and report[key] == 0
    assert report["metadata_python_launch_requests"] == report["full_admission_data_readbacks"] == 2
    assert report["guest_launch_requests"] == report["completed_guest_observations"] == 35
    assert set(report["case_evidence"]) == {case["name"] for case in cases()}
    observations = []
    for result in report["results"]:
        destination = output / result["case"]["name"]
        destination.mkdir()
        observed = inspect_case(result, report, destination)
        observations.append(dict(case=result["case"]["name"], status="PASS",
            completed_returns=observed["completed_returns"],
            qmp=report["case_evidence"][result["case"]["name"]]["qmp"]))
    assert sum(row["completed_returns"] for row in observations) == 372
    verify_inputs(report)
    assert provider.build_view(Path(report["build_report"]["path"]),
        Path(report["saved_admission"]["path"]), guard) == report["view"]
    assert identity(path) == original_identity
    controller = common.verify_replay_controller(guard, expected_metadata=2)
    return dict(schema=SCHEMA + ".saved-replay", status="SAVED_REPLAY_PASS",
        original_report=original_identity, observations=observations,
        replayed_guests=35, positive_guests=27, refusal_guests=8, completed_returns=372,
        new_guest_executions=0, new_hia_compiler_invocations=0,
        new_native_subject_calls=0, new_native_gate_calls=0,
        metadata_python_launch_requests=2, full_admission_data_readbacks=2,
        controller_execution=controller, original_complete_observer_used=True,
        prepared_campaign_complete=True, fresh_prepared_shared_vm_qualified=True,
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
