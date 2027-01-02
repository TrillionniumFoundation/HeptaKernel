#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify one fresh120 production-entry candidate through all three matrices.

This file imports no repository modules. Every established builder, admission
reader and campaign runs in its own isolated Python process, preserving its
original source closure. The repository default is selected only by Makefile.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback
import uuid

if sys.flags.optimize or not __debug__:
    raise SystemExit("Production entry qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.production-kernel-entry.v4"
BUILD_SCHEMA = "heptakernel.prepared-runtime120-fresh-build.v1"
ADMISSION_SCHEMA = "heptakernel.prepared-runtime120-saved-admission.v1"
BUILD = "tools/build_disk_init_prepared_runtime120_v1.py"
ADMISSION = "tools/check_saved_disk_init_prepared_runtime120_v1.py"
RESTORERS = {
    "toolchains": "tools/restore_hia_production_runtime_toolchains_v1.py",
    "panoncall": "tools/restore_hia_panoncall_compiler_v1.py",
    "qemu": "tools/restore_hia_qualified_qemu_v1.py",
}
MATRICES = {
    "heap": dict(
        runner="tools/run_disk_init_prepared_runtime120_heap_guest_v1.py",
        checker="tools/check_saved_disk_init_prepared_runtime120_heap_v1.py",
        schema="heptakernel.prepared-runtime120-fresh-heap-campaign.v1",
        saved_schema="heptakernel.prepared-runtime120-fresh-heap-saved.v1",
        guests=34, returns=172, controls=16, rejected=16, allowed_ad=0,
        semantic=12, qualified="fresh_prepared_heap_scalar_qualified"),
    "shared_vm": dict(
        runner="tools/run_disk_init_prepared_runtime120_shared_vm_guest_v1.py",
        checker="tools/check_saved_disk_init_prepared_runtime120_shared_vm_v1.py",
        schema="heptakernel.prepared-runtime120-fresh-shared-vm-campaign.v1",
        saved_schema="heptakernel.prepared-runtime120-fresh-shared-vm-saved.v1",
        guests=35, returns=372, controls=19, rejected=17, allowed_ad=2,
        semantic=19, qualified="fresh_prepared_shared_vm_qualified"),
    "default": dict(
        runner="tools/run_disk_init_prepared_runtime120_default_guest_v1.py",
        checker="tools/check_saved_disk_init_prepared_runtime120_default_v1.py",
        schema="heptakernel.prepared-runtime120-default-matrix.v1",
        saved_schema="heptakernel.prepared-runtime120-default-saved.v1",
        guests=24, returns=696, controls=36, rejected=35, allowed_ad=1,
        semantic=36, qualified="fresh_prepared_default_matrix_qualified"),
}
KEYS = ("build", "admission", *MATRICES)
ZERO_FIELDS = ("new_hia_compiler_invocations", "new_native_gate_calls",
               "new_native_subject_calls", "new_guest_executions")
OWN = tuple(sorted({
    "Makefile", "tools/ensure_hia_production_boot_v4.py",
    "tools/hia_production_boot_v4.mk", "tests/test_hia_production_boot_v4.py",
    BUILD, ADMISSION, *RESTORERS.values(),
    *(m[k] for m in MATRICES.values() for k in ("runner", "checker")),
}))
ADMISSION_COUNTS = dict(subject_compiler_invocations=120, ordinary_gate_compiler_invocations=4,
    hia_compiler_invocations=124, native_gate_calls=4, runtime_subject_calls=0,
    guest_executions=0, privileged_objects_in_ordinary_gates=0)
BUILD_COUNTS = dict(subject_compiler_invocations=240, ordinary_gate_compiler_invocations=4,
    hia_compiler_invocations=244, actual_native_gate_calls=4, runtime_subject_calls=0,
    guest_executions=0)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def equal(left, right, message):
    require(encoded(left) == encoded(right), message)


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "Duplicate JSON key: " + key)
        result[key] = value
    return result


def loads(raw):
    def nonfinite(value):
        raise AssertionError("Nonfinite JSON value: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)


def safe_relative(name):
    require(type(name) is str, "Relative path must be text")
    path = Path(name)
    require(bool(path.parts) and not path.is_absolute() and ".." not in path.parts and
            path.as_posix() == name and name != ".", "Noncanonical relative path")
    return path


def identity(path, *, mode=False):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=True), "Noncanonical input path")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                "Expected one ordinary file with one link")
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, k) == getattr(after, k) for k in fields), "Input changed during read")
    row = dict(path=str(path), bytes=before.st_size, sha256=digest)
    if mode:
        row["mode"] = stat.S_IMODE(before.st_mode)
    return row


def checked(row, expected=None):
    require(type(row) is dict and set(row) in (
        {"path", "bytes", "sha256"}, {"path", "bytes", "sha256", "mode"}),
        "Malformed byte identity")
    require(type(row["bytes"]) is int and row["bytes"] >= 0 and
            type(row["path"]) is str and type(row["sha256"]) is str and
            re.fullmatch(r"[0-9a-f]{64}", row["sha256"]), "Malformed identity fields")
    if "mode" in row:
        require(type(row["mode"]) is int and 0 <= row["mode"] <= 0o777,
                "Unexpected source file mode")
    path = Path(row["path"])
    if expected is not None:
        require(path == Path(expected), "Input escaped its assigned role")
    equal(identity(path, mode="mode" in row), row, "Input identity changed: " + str(path))
    return path


def read(path):
    before = identity(path)
    result = loads(Path(path).read_bytes())
    equal(identity(path), before, "JSON changed during read")
    require(type(result) is dict, "Report must be an object")
    return result


def save_new(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    path = Path(path)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as f:
        f.write(raw)
    return identity(path)


def safe_output(path, protected=()):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=False), "Noncanonical output")
    require(not os.path.lexists(path), "Output already exists")
    for original in (ROOT, *(Path(p) for p in protected)):
        require(path != original and path not in original.parents and original not in path.parents,
                "Output overlaps an input tree")
    require(path.parent.is_dir() and path.parent == path.parent.resolve(strict=True),
            "Output parent must already exist")
    return path


def tree(root):
    root = Path(root)
    require(root.is_absolute() and root == root.resolve(strict=True), "Noncanonical evidence tree")
    files, directories = {}, {}
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        safe_relative(name)
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            directories[name] = stat.S_IMODE(info.st_mode)
        else:
            require(stat.S_ISREG(info.st_mode), "Link or special file in evidence")
            if name != "report.json":
                files[name] = identity(path, mode=True)
    return dict(files=files, directories=directories)


def integers(report, values):
    for key, value in values.items():
        require(type(report[key]) is int and report[key] == value, "Wrong integer field: " + key)


def flags(report, wanted):
    for key, value in wanted.items():
        require(type(report[key]) is bool and report[key] is value, "Wrong scope flag: " + key)


def execution_journal(report, metadata, guests):
    journal = report["controller_execution"]
    integers(journal, dict(hia_compiler_launches=0, native_subject_libraries_loaded=0))
    flags(journal, dict(repository_source_writes_allowed=False))
    events = journal["events"]
    require(type(events) is list and all(type(row) is dict and
        set(row) == {"argv", "cwd", "executable", "role"} for row in events),
        "Incomplete controller event journal")
    observed = dict(Counter(row["role"] for row in events))
    equal(observed, journal["processes_by_role"], "Process role counts differ from events")
    integers(journal, dict(observed_process_launch_requests=len(events)))
    require(observed.get("metadata-data-worker") == metadata, "Metadata worker count differs")
    require(observed.get("fresh120-guest", 0) == guests, "Guest launch count differs")
    allowed = {"metadata-data-worker"} if guests == 0 else {
        "metadata-data-worker", "fresh120-guest", "qemu-loader", "qemu-version",
        "fixture-as", "fixture-ld", "fixture-objdump", "fixture-mke2fs",
        "fixture-debugfs", "fixture-e2fsck"}
    require(set(observed) <= allowed, "Unexpected process role")
    if guests:
        require(observed.get("qemu-loader") == observed.get("qemu-version") == 1,
                "Qualified QEMU process witnesses missing")
    integers(report, dict(metadata_python_launch_requests=metadata,
                          full_admission_data_readbacks=metadata))
    return observed

def validate_bundle(bundle):
    """Structural cross-binding; complete admission/replays remain mandatory."""
    require(set(bundle) == set(KEYS), "All five component reports are required")
    b, a = bundle["build"]["report"], bundle["admission"]["report"]
    bid, aid = bundle["build"]["identity"], bundle["admission"]["identity"]
    require(b["schema"] == BUILD_SCHEMA and b["status"] == "BUILT", "Fresh120 build required")
    require(a["schema"] == ADMISSION_SCHEMA and a["status"] == "PASS", "Complete saved admission required")
    integers(b, {**BUILD_COUNTS, "native_linked_object_count": 120,
        "ordinary_objects": 93, "closed_terminal_objects": 19, "special_objects": 8,
        "ordinary_native_gate_calls": 4, "privileged_objects_in_ordinary_gates": 0})
    flags(b, dict(all_inputs_reread=True, whole_original_text_bound=True,
        original_outer_stack_budgets_unchanged=True, ordinary_admission_completed=True,
        default_runtime_adopted=False, runtime_qualified=False,
        historical_full_build_reader_reexecuted=False, old_images_used_as_compile_inputs=False))
    equal(a["original_build_report"], bid, "Saved admission belongs to another build")
    equal(a["execution_counts"], ADMISSION_COUNTS, "Saved admission did not record 124 HIA / 4 gates")
    equal(a["executable"], b["executable"], "Saved admission executable differs")
    flags(a, dict(source_based_recompilation=True, actual_native_gate_reexecution=True,
        complete_original_commands_and_artifacts_read=True,
        complete_original_strong_proofs_reexecuted=True, default_runtime_adopted=False,
        runtime_qualified=False, original_build_reports_rewritten=False,
        original_source_files_modified=False, historical_full_build_reader_reexecuted=False))
    exe = b["executable"]
    inventory = exe["native_inventory"]
    require(type(inventory) is dict and set(inventory) == {
        "selected_object_count", "object_paths", "object_sha256"}, "Malformed native inventory")
    integers(inventory, dict(selected_object_count=120))
    require(type(inventory["object_paths"]) is list and type(inventory["object_sha256"]) is list and
        len(inventory["object_paths"]) == len(inventory["object_sha256"]) == 120 and
        len(set(inventory["object_paths"])) == 120, "Incomplete native inventory")
    flags(exe["executable_binding"], dict(all_native_bytes_bound=True, actual_pt_load_bytes_checked=True))
    require(set(b["image_proofs"]) >= {
        "prepared_boot_binding", "prepared_memory_binding", "user_entry_binding",
        "observer_allocated_bytes_binding", "outer_stack_proof"}, "Strong image proofs absent")
    reference_view = None
    runtime = runtime_files = None
    for name, spec in MATRICES.items():
        row = bundle[name]["report"]
        require(row["schema"] == spec["schema"] and row["status"] == "PASS" and
                row["mode"] == "full", "Complete successful matrix required: " + name)
        integers(row, dict(guest_executions=spec["guests"], completed_returns=spec["returns"],
            controller_hia_compiler_invocations=0, controller_native_subject_calls=0))
        require(len(row["cases"]) == len(row["results"]) == spec["guests"], "Incomplete matrix cases")
        flags(row, {spec["qualified"]: True, "default_runtime_integrated": False,
            "old_prepared_guest_credit_inherited": False,
            "old_runtime109_qualification_inherited": False,
            "historical_runtime120_full_build_replay_claimed": False,
            "remote_original_build_reader_reexecuted": False})
        equal(row["build_report"], bid, "Matrix belongs to another build: " + name)
        equal(row["saved_admission"], aid, "Matrix belongs to another saved admission: " + name)
        view = row["view"]
        equal(view["fresh_build_report"], bid, "Provider build identity differs")
        equal(view["fresh_saved_admission"], aid, "Provider admission identity differs")
        equal(view["executable"], exe, "Provider complete executable differs")
        equal(view["physical_binding"], a["physical_binding"], "Provider physical binding differs")
        equal(view["recorded_build_counts"], BUILD_COUNTS, "Provider build accounting differs")
        equal(view["recorded_saved_admission_counts"], ADMISSION_COUNTS, "Provider admission accounting differs")
        equal(view["current_admission_readback_counts"], {key: 0 for key in ZERO_FIELDS},
              "Provider current readback accounting differs")
        flags(view, dict(fresh_build_images_used=True, historical_build_report_used=False,
                         original_report_bytes_unchanged=True, old_prepared_guest_credit_inherited=False))
        if reference_view is None:
            reference_view = view
        else:
            equal(view, reference_view, "Matrices do not use the identical admitted provider view")
        execution_journal(row, 2, spec["guests"])
        q = row["qemu_qualification"]
        if runtime is None:
            runtime, runtime_files = q["runtime"], q["runtime_files"]
        else:
            require(q["runtime"] == runtime, "Matrices used different QEMU roots")
            equal(q["runtime_files"], runtime_files, "Matrices used different complete QEMU bytes")
        if name == "heap":
            integers(row, dict(scenario_count=17, board_count=2, complete_heap_page_bytes_compared=196608))
            flags(row, dict(heap_cpl3_load_store_qualified=True,
                heap_backed_scalar_usercopy_qualified=True, original_complete_observer_used=True))
        else:
            positive, refusal = (27, 8) if name == "shared_vm" else (16, 8)
            integers(row, dict(positive_guests=positive, refusal_guests=refusal,
                guest_launch_requests=spec["guests"], completed_guest_observations=spec["guests"]))
            flags(row, dict(prepared_campaign_complete=True))
            if name == "default":
                flags(row, dict(inverse_checked_complete_default_observers_used=True,
                    complete_linux_rewrite_qualified=False, old_runtime105_guest_credit_inherited=False))
        require(row["full_linux_acceptance"] == "HOLD", "Matrix exceeded its bounded scope")
    require(b["full_linux_acceptance"] == a["full_linux_acceptance"] == "HOLD", "Unbounded acceptance claim")
    return dict(native_objects=120, observed_guests=93, completed_returns=1240,
        recorded_hia_compiler_invocations=368, recorded_native_gate_calls=8,
        complete_heap_page_bytes_compared=196608, selected_image=exe["image"],
        selected_linked_image=exe["linked"], qemu_runtime=runtime)


def validate_saved(name, saved, original):
    spec = MATRICES[name]
    require(saved["schema"] == spec["saved_schema"] and saved["status"] == "SAVED_REPLAY_PASS",
            "Original saved checker did not pass")
    equal(saved["original_report"], original, "Saved checker read a different campaign")
    integers(saved, {**{key: 0 for key in ZERO_FIELDS}, "replayed_guests": spec["guests"],
        "completed_returns": spec["returns"], "rejected_controls": spec["rejected"]})
    flags(saved, {spec["qualified"]: True, "original_report_unchanged": True,
        "default_runtime_integrated": False, "old_prepared_guest_credit_inherited": False,
        "remote_original_build_reader_reexecuted": False,
        "historical_runtime120_full_build_replay_claimed": False})
    execution_journal(saved, 3, 0)
    replay = saved["saved_replay"]
    require(replay["status"] == "SAVED_REPLAY_PASS", "Complete saved observation did not pass")
    equal(replay["original_report"], original, "Nested replay belongs to another report")
    integers(replay, {**{key: 0 for key in ZERO_FIELDS}, "replayed_guests": spec["guests"],
        "completed_returns": spec["returns"]})
    execution_journal(replay, 2, 0)
    if name == "heap":
        rows = saved["controls"]
        integers(saved, dict(complete_heap_page_bytes_compared=196608, semantic_comparisons_reached=12))
        flags(saved, dict(all_original_dumps_unchanged=True, original_complete_observer_used=True,
            heap_cpl3_load_store_qualified=True, heap_backed_scalar_usercopy_qualified=True))
        require(len(rows) == 16 and len({row["name"] for row in rows}) == 16, "Heap controls incomplete")
        require(all(row["status"] == "REJECTED" for row in rows), "Heap corruption accepted")
        require(sum(row["semantic_comparison_reached"] is True for row in rows) == 12,
                "Heap controls missed semantic comparison")
        for row in rows:
            require(type(row["semantic_comparison_reached"]) is bool, "Unknown semantic entry")
            integers(row, dict(new_guest_executions=0,
                original_observer_entries=int(row["semantic_comparison_reached"])))
    else:
        controls = saved["control_observations"]
        require(controls["status"] == "CONTROLS_PASS", "Saved control matrix failed")
        integers(saved, dict(accepted_hardware_ad_controls=spec["allowed_ad"], semantic_controls=spec["controls"]))
        integers(controls, dict(rejected_controls=spec["rejected"],
            accepted_hardware_ad_controls=spec["allowed_ad"], semantic_controls=spec["controls"],
            new_guest_executions=0))
        rows = controls["controls"]
        require(len(rows) == spec["controls"] and len({row["name"] for row in rows}) == len(rows),
                "Saved controls incomplete")
        require(all(type(row["accepted"]) is bool and
            row["accepted"] is row["expected_accepted"] for row in rows), "Control result is not exact")
        require(sum(row["accepted"] for row in rows) == spec["allowed_ad"], "Wrong allowed A/D controls")
        flags(saved, dict(all_original_case_evidence_unchanged=True, prepared_campaign_complete=True))
        if name == "default":
            flags(controls, dict(every_control_entered_its_complete_observer_once=True,
                                 original_functions_and_globals_replaced=False))
            require(all(row["complete_observer_entries"] == [row["name"]] for row in rows),
                    "Default control bypassed the complete observer")
        else:
            flags(controls, dict(original_control_function_used=True,
                original_function_objects_replaced=False, original_module_globals_replaced=False))
            require(controls["original_observer_entries"] == [row["name"] for row in rows],
                    "Shared control bypassed original observer")
    require(saved["full_linux_acceptance"] == replay["full_linux_acceptance"] == "HOLD",
            "Saved replay exceeded its bounded scope")
    return dict(replayed_guests=spec["guests"], completed_returns=spec["returns"],
        controls=spec["controls"], rejected=spec["rejected"], accepted_hardware_ad=spec["allowed_ad"],
        semantic_entries=spec["semantic"], metadata_python_launch_requests=3)


def load_bundle(paths):
    require(set(paths) == set(KEYS), "Partial adoption is forbidden")
    bundle = {}
    for name in KEYS:
        path = Path(paths[name])
        row = read(path)
        require(path == Path(row["output"]) / "report.json", "Report is outside its declared output")
        bundle[name] = dict(identity=identity(path), report=row)
    validate_bundle(bundle)
    return bundle


def merge_sources(reports, own=True):
    result = {name: identity(ROOT / name, mode=True) for name in OWN} if own else {}
    for report in reports:
        require(type(report["source_inputs"]) is dict and report["source_inputs"], "Empty source closure")
        for name, original in report["source_inputs"].items():
            path = ROOT / safe_relative(name)
            checked(original, path)
            observed = identity(path, mode=True)
            if name in result:
                equal(result[name], observed, "Inconsistent shared source identity")
            result[name] = observed
    return dict(sorted(result.items()))


def check_sources(rows):
    for name, row in rows.items():
        checked(row, ROOT / safe_relative(name))


def complete_source_inputs(bundle, mode, output):
    require(mode in ("FRESH", "ADOPT", "READBACK"), "Unknown source-closure mode")
    reports = [bundle[key]["report"] for key in KEYS]
    if mode == "FRESH":
        for name in RESTORERS:
            reports.append(read(Path(output) / name / "report.json"))
    return merge_sources(reports)


def verify_source_closure(report, bundle):
    expected = complete_source_inputs(bundle, report["mode"], Path(report["output"]))
    equal(report["source_inputs"], expected, "Complete entry source closure differs")
    return expected


def verify_default_selection(recorded):
    equal(recorded, selected_target(), "Repository default selection changed")


def admission_readback(value, bundle):
    require(value["schema"] == ADMISSION_SCHEMA + ".readback" and value["status"] == "PASS",
            "Saved admission data readback failed")
    equal(value["admission_report"], bundle["admission"]["identity"], "Wrong admission was read back")
    equal(value["original_build_report"], bundle["build"]["identity"], "Wrong build was read back")
    equal(value["recorded_execution_counts"], ADMISSION_COUNTS, "Historical admission counts changed")
    integers(value, {key: 0 for key in ZERO_FIELDS})
    return dict(metadata_python_launch_requests=1, **{key: 0 for key in ZERO_FIELDS})

def stage_plan(output, adopted=None):
    output = Path(output)
    require(output.is_absolute(), "Plan needs an absolute output")
    if adopted is not None:
        require(set(adopted) == set(KEYS), "All five adoption inputs are mandatory")
        paths = {key: str(Path(adopted[key])) for key in KEYS}
        require(all(Path(path).is_absolute() for path in paths.values()), "Adoption paths must be absolute")
    else:
        paths = dict(build=str(output / "fresh" / "report.json"),
                     admission=str(output / "admission" / "report.json"))
        paths.update({name: str(output / (name + "-full") / "report.json") for name in MATRICES})
    steps = []
    def add(name, script, arguments, role, report=None):
        require(script in OWN, "Unbound entry command")
        steps.append(dict(name=name, script=script, arguments=[str(x) for x in arguments],
                          role=role, report=None if report is None else str(report)))
    if adopted is None:
        for name, script in RESTORERS.items():
            add("restore-" + name, script, ["--output", output / name], "restore", output / name / "report.json")
        add("build-fresh120", BUILD, ["--profile-root", output / "toolchains" / "profiles",
            "--panoncall-compiler-dir", output / "panoncall" / "released",
            "--output", output / "fresh"], "compile", paths["build"])
        add("saved-admission", ADMISSION, ["--report", paths["build"],
            "--output", output / "admission"], "admit", paths["admission"])
    add("admission-readback", ADMISSION, ["--verify-only", paths["admission"]], "data")
    for name, spec in MATRICES.items():
        if adopted is None:
            add(name + "-full", spec["runner"], [
                "--mode", "full", "--build-report", paths["build"],
                "--saved-admission", paths["admission"],
                "--qemu-runtime", output / "qemu" / "runtime", "--output", output / (name + "-full")],
                "guest", paths[name])
        add(name + "-saved", spec["checker"], ["--report", paths[name],
            "--output", output / (name + "-saved")], "replay", output / (name + "-saved") / "report.json")
    if adopted is None:
        for name, script in RESTORERS.items():
            add("verify-" + name, script, ["--verify-only", output / name], "data")
    require(len({row["name"] for row in steps}) == len(steps), "Repeated stage")
    return dict(component_paths=paths, stages=steps)


class Dispatcher:
    """Only this outer process is restricted; child tools retain their own gates."""
    def __init__(self, output, stages, source_inputs):
        self.output, self.stages, self.source_inputs = Path(output), stages, source_inputs
        self.python = identity(Path(sys.executable).resolve(), mode=True)
        self.requests, self.commands = [], []
        self.expected = None
        self.environment = {k: v for k, v in os.environ.items()
                            if not k.startswith(("PYTHON", "LD_"))}
        self.removed_keys = sorted(k for k in os.environ if k.startswith(("PYTHON", "LD_")))
        self.environment.update(LC_ALL="C", LANG="C", TMPDIR=str(self.output / "tmp"))
        (self.output / "tmp").mkdir(mode=0o700)
        (self.output / "commands").mkdir(mode=0o700)
        sys.addaudithook(self.audit)

    def audit(self, event, args):
        if event == "subprocess.Popen":
            require(self.expected is not None, "Unexpected outer process launch")
            executable, argv, cwd, env = args
            expected = self.expected
            require(executable == self.python["path"], "Unexpected outer executable")
            equal(list(argv), expected, "Outer argv is not the fixed isolated stage")
            require(cwd == str(ROOT) and env == self.environment, "Outer process environment differs")
            self.requests.append(dict(argv=list(argv), executable=executable, cwd=cwd))
            require(len(self.requests) == len(self.commands) + 1, "Repeated launch for one stage")
        elif event in {"os.system", "os.exec", "os.posix_spawn", "os.fork", "os.forkpty",
                       "os.spawn", "ctypes.dlopen", "ctypes.dlsym", "ctypes.call_function"}:
            raise AssertionError("Outer entry cannot directly execute native code: " + event)
        elif event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
            mode, flags_ = args[1], args[2]
            writing = (isinstance(mode, str) and any(x in mode for x in "wax+")) or (
                type(flags_) is int and flags_ & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            if writing:
                path = Path(os.fsdecode(args[0])).absolute().resolve(strict=False)
                require(path != ROOT and ROOT not in path.parents, "Entry cannot write repository sources")

    def run(self, spec):
        require(len(self.commands) < len(self.stages) and
                spec == self.stages[len(self.commands)], "Wrong or repeated stage order")
        check_sources(self.source_inputs)
        checked(self.python)
        source = identity(ROOT / spec["script"], mode=True)
        argv = [self.python["path"], "-I", "-S", "-B", str(ROOT / spec["script"]), *spec["arguments"]]
        folder = self.output / "commands"
        stdout, stderr = folder / (spec["name"] + ".stdout"), folder / (spec["name"] + ".stderr")
        receipt = dict(schema=SCHEMA + ".command", stage=spec, argv=argv, cwd=str(ROOT),
            interpreter=self.python, source=source, environment_policy="remove PYTHON* and LD_*; fixed locale and private TMPDIR",
            environment={k: self.environment[k] for k in ("LC_ALL", "LANG", "TMPDIR")},
            removed_environment_keys=self.removed_keys, timeout_seconds=3600,
            started_monotonic_ns=time.monotonic_ns(), completed=False, returncode=None, timed_out=False)
        try:
            self.expected = argv
            with stdout.open("xb") as out, stderr.open("xb") as err:
                process = subprocess.run(argv, cwd=str(ROOT), env=self.environment,
                    stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=3600, check=False)
            receipt.update(completed=True, returncode=process.returncode)
            require(process.returncode == 0, "Entry stage failed: " + spec["name"])
        except subprocess.TimeoutExpired:
            receipt["timed_out"] = True
            raise
        finally:
            self.expected = None
            receipt["finished_monotonic_ns"] = time.monotonic_ns()
            receipt["stdout"], receipt["stderr"] = identity(stdout), identity(stderr)
            receipt["outer_launch_requests"] = len(self.requests) - len(self.commands)
            row = save_new(folder / (spec["name"] + ".command.json"), receipt)
            self.commands.append(row)
        equal(identity(ROOT / spec["script"], mode=True), source, "Stage source changed")
        checked(self.python)
        check_sources(self.source_inputs)
        return receipt


def validated_readback_command(receipt, bundle):
    value = loads(checked(receipt["stdout"]).read_bytes())
    return admission_readback(value, bundle)


def check_commands(report):
    plan = stage_plan(Path(report["output"]),
        None if report["mode"] == "FRESH" else {key: row["path"] for key, row in report["component_reports"].items()})
    require(len(report["commands"]) == len(plan["stages"]), "Incomplete outer command history")
    for index, (row, spec) in enumerate(zip(report["commands"], plan["stages"], strict=True)):
        path = checked(row, Path(report["output"]) / "commands" / (spec["name"] + ".command.json"))
        value = read(path)
        require(value["schema"] == SCHEMA + ".command", "Original outer receipt schema differs")
        equal(value["stage"], spec, "Original outer stage contract changed")
        expected_argv = [report["interpreter"]["path"], "-I", "-S", "-B", str(ROOT / spec["script"]), *spec["arguments"]]
        equal(value["argv"], expected_argv, "Original outer command differs")
        require(value["cwd"] == str(ROOT), "Original stage source root differs")
        equal(value["interpreter"], report["interpreter"], "Original stage interpreter differs")
        checked(value["source"], ROOT / spec["script"])
        equal(value["source"], report["source_inputs"][spec["script"]], "Command source differs from entry closure")
        equal(value["environment"], dict(LC_ALL="C", LANG="C", TMPDIR=str(Path(report["output"]) / "tmp")),
              "Original private environment differs")
        require(value["environment_policy"] == "remove PYTHON* and LD_*; fixed locale and private TMPDIR",
                "Original environment policy differs")
        require(value["completed"] is True and value["timed_out"] is False, "Incomplete outer stage")
        integers(value, dict(returncode=0, outer_launch_requests=1, timeout_seconds=3600))
        require(type(value["started_monotonic_ns"]) is int and
            type(value["finished_monotonic_ns"]) is int and
            value["started_monotonic_ns"] < value["finished_monotonic_ns"], "Invalid command clock")
        checked(value["stdout"], Path(report["output"]) / "commands" / (spec["name"] + ".stdout"))
        checked(value["stderr"], Path(report["output"]) / "commands" / (spec["name"] + ".stderr"))
        expected_request = dict(argv=expected_argv, executable=report["interpreter"]["path"], cwd=str(ROOT))
        equal(report["outer_process_launch_requests"][index], expected_request, "Missing process launch witness")
    require(len(report["outer_process_launch_requests"]) == len(plan["stages"]), "Outer launch count differs")
    return plan


def selected_target():
    text = (ROOT / "Makefile").read_text()
    goals = re.findall(r"^all\s*:\s*([^#\n]+)", text, re.MULTILINE)
    require(len(goals) == 1, "Cannot determine repository default all target")
    targets = goals[0].split()
    return dict(makefile=identity(ROOT / "Makefile"), all_dependencies=targets,
        v4_is_repository_default=targets == ["production-kernel-v4"])


def execution_counts(mode, bundle, saved, stages):
    require(mode in ("FRESH", "ADOPT", "READBACK"), "Unknown entry mode")
    summaries = {name: validate_saved(name, saved[name], bundle[name]["identity"]) for name in MATRICES}
    fresh = mode == "FRESH"
    return dict(
        new_hia_compiler_invocations=(bundle["build"]["report"]["hia_compiler_invocations"] +
            bundle["admission"]["report"]["execution_counts"]["hia_compiler_invocations"]) if fresh else 0,
        new_native_gate_calls=(bundle["build"]["report"]["actual_native_gate_calls"] +
            bundle["admission"]["report"]["execution_counts"]["native_gate_calls"]) if fresh else 0,
        new_host_native_subject_calls=0,
        new_guest_executions=sum(bundle[name]["report"]["guest_executions"] for name in MATRICES) if fresh else 0,
        new_completed_guest_returns=sum(bundle[name]["report"]["completed_returns"] for name in MATRICES) if fresh else 0,
        metadata_python_launch_requests=1 + sum(row["metadata_python_launch_requests"] for row in summaries.values()) +
            (sum(bundle[name]["report"]["metadata_python_launch_requests"] for name in MATRICES) if fresh else 0),
        new_saved_case_replays=sum(row["replayed_guests"] for row in summaries.values()),
        new_saved_controls=sum(row["controls"] for row in summaries.values()),
        new_rejected_controls=sum(row["rejected"] for row in summaries.values()),
        new_allowed_hardware_ad_controls=sum(row["accepted_hardware_ad"] for row in summaries.values()),
        saved_controls_reaching_semantic_comparison=sum(row["semantic_entries"] for row in summaries.values()),
        outer_isolated_python_launch_requests=len(stages),
        descendant_processes_accounted_by="complete original child command and controller journals",
        metadata_interpreter_library_initializations=None,
        metadata_interpreter_library_initializations_measured=False,
        metadata_interpreter_library_policy="not aggregated by entry; standard-library initialization is not a HIA or subject invocation")

def protected_inputs(bundle):
    paths = [Path(row["report"]["output"]) for row in bundle.values()]
    b = bundle["build"]["report"]
    paths.extend((Path(b["profile_root"]), Path(b["panoncall_compiler_dir"])))
    paths.extend(Path(bundle[name]["report"]["qemu_qualification"]["runtime"]) for name in MATRICES)
    return tuple(paths)


def selected_images(report, summary):
    equal(report["selected_image"], summary["selected_image"], "Entry selected boot image differs")
    equal(report["selected_linked_image"], summary["selected_linked_image"], "Entry selected ELF64 differs")


def verify_entry_record(path):
    before = identity(path)
    report = read(path)
    require(report["schema"] == SCHEMA and report["status"] == "QUALIFIED",
            "Existing entry is incomplete or failed")
    require(Path(path) == Path(report["output"]) / "report.json", "Existing entry root differs")
    require(report["mode"] in ("FRESH", "ADOPT", "READBACK"), "Unknown entry history")
    require(report["full_linux_acceptance"] == "HOLD", "Existing entry has an unbounded claim")
    flags(report, dict(bounded_runtime_qualified=True, repository_sources_written=False,
        original_reports_rewritten=False, installed_to_system=False,
        default_adoption_ready=False, fresh120_umask_19_qualified=False, fresh120_umask_45_qualified=False))
    checked(report["interpreter"])
    check_sources(report["source_inputs"])
    check_commands(report)
    equal(tree(Path(report["output"])), report["artifacts"], "Existing entry evidence tree changed")
    paths = {key: str(checked(row)) for key, row in report["component_reports"].items()}
    bundle = load_bundle(paths)
    verify_source_closure(report, bundle)
    summary = validate_bundle(bundle)
    equal(summary, report["recorded_qualification"], "Existing entry selection differs")
    selected_images(report, summary)
    if report["mode"] == "READBACK":
        require(report["prior_entry"] is not None, "Readback ancestry is missing")
        checked(report["prior_entry"])
    else:
        require(report["prior_entry"] is None, "Fresh/adopt entry cannot invent readback ancestry")
    saved = {}
    for name in MATRICES:
        p = checked(report["saved_check_reports"][name],
                    Path(report["output"]) / (name + "-saved") / "report.json")
        saved[name] = read(p)
    counts = execution_counts(report["mode"], bundle, saved, report["commands"])
    equal(counts, report["execution_counts"], "Existing entry execution accounting differs")
    verify_default_selection(report["default_selection"])
    readback_receipt = read(Path(report["output"]) / "commands" / "admission-readback.command.json")
    validated_readback_command(readback_receipt, bundle)
    equal(identity(path), before, "Existing entry report changed")
    return before, bundle


def execute(output, adopted=None, previous=None):
    mode = "READBACK" if previous is not None else ("ADOPT" if adopted is not None else "FRESH")
    old_identity = old_tree = None
    if previous is not None:
        old_identity, bundle = verify_entry_record(previous)
        adopted = {key: row["identity"]["path"] for key, row in bundle.items()}
        old_tree = tree(Path(previous).parent)
    elif adopted is not None:
        bundle = load_bundle(adopted)
    else:
        bundle = None
    protected = () if bundle is None else protected_inputs(bundle)
    if previous is not None:
        protected = (*protected, Path(previous).parent)
    output = safe_output(Path(output), protected)
    sources = ({name: identity(ROOT / name, mode=True) for name in OWN} if bundle is None else
               merge_sources([row["report"] for row in bundle.values()]))
    initial_reports = None if bundle is None else {key: row["identity"] for key, row in bundle.items()}
    plan = stage_plan(output, adopted)
    output.mkdir(mode=0o700)
    save_new(output / "intent.json", dict(schema=SCHEMA + ".intent", mode=mode, plan=plan,
        source_inputs=sources, prior_entry=old_identity, scope="bounded fresh120 entry candidate"))
    result = dict(schema=SCHEMA, status="FAIL", output=str(output), mode=mode,
        bounded_runtime_qualified=False, repository_sources_written=False,
        original_reports_rewritten=False, installed_to_system=False,
        full_linux_acceptance="HOLD", prior_entry=old_identity,
        default_adoption_ready=False, fresh120_umask_19_qualified=False, fresh120_umask_45_qualified=False,
        execution_counts=None, failure_count_policy="unknown until all required child journals are validated")
    dispatcher = None
    try:
        dispatcher = Dispatcher(output, plan["stages"], sources)
        readback_command = None
        for spec in plan["stages"]:
            receipt = dispatcher.run(spec)
            if spec["name"] == "admission-readback":
                readback_command = receipt
        bundle = load_bundle(plan["component_paths"])
        if initial_reports is not None:
            equal({key: row["identity"] for key, row in bundle.items()}, initial_reports,
                  "Original component report changed during replay")
        summary = validate_bundle(bundle)
        validated_readback_command(readback_command, bundle)
        saved, saved_identities = {}, {}
        for name in MATRICES:
            p = output / (name + "-saved") / "report.json"
            saved[name], saved_identities[name] = read(p), identity(p)
            validate_saved(name, saved[name], bundle[name]["identity"])
        complete_sources = complete_source_inputs(bundle, mode, output)
        check_sources(sources)
        check_sources(complete_sources)
        if previous is not None:
            equal(identity(previous), old_identity, "Original entry receipt changed")
            equal(tree(Path(previous).parent), old_tree, "Original entry evidence changed during readback")
        result.update(status="QUALIFIED", bounded_runtime_qualified=True,
            component_reports={key: row["identity"] for key, row in bundle.items()},
            saved_check_reports=saved_identities, recorded_qualification=summary,
            selected_image=summary["selected_image"], selected_linked_image=summary["selected_linked_image"],
            source_inputs=complete_sources, default_selection=selected_target(),
            execution_counts=execution_counts(mode, bundle, saved, dispatcher.commands),
            qualification_policy="same complete admitted executable; original isolated saved checks for 34+35+24",
            saved_control_policy="16 heap refusals; 17 shared refusals plus 2 allowed A/D; 35 default refusals plus 1 allowed A/D")
    except BaseException as error:
        result["error"] = repr(error)
        with (output / "failure.txt").open("x") as stream:
            stream.write(traceback.format_exc())
        raise
    finally:
        if dispatcher is not None:
            result.update(interpreter=dispatcher.python, commands=dispatcher.commands,
                          outer_process_launch_requests=dispatcher.requests)
        result["artifacts"] = tree(output)
        save_new(output / "report.json", result)
    return result

def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Fresh evidence directory outside every protected input")
    parser.add_argument("--verify-only", type=Path, help="Original v4 entry report; performs all original saved checks")
    parser.add_argument("--plan-only", action="store_true", help="Print fixed argv only; execute nothing")
    for name in KEYS:
        parser.add_argument("--adopt-" + name.replace("_", "-") + "-report", type=Path)
    args = parser.parse_args(argv)
    values = {name: getattr(args, "adopt_" + name + "_report") for name in KEYS}
    supplied = [value is not None for value in values.values()]
    require(not any(supplied) or all(supplied), "Supply all five adoption reports together")
    require(not (args.verify_only and any(supplied)), "Readback cannot replace original component inputs")
    if args.verify_only is None:
        require(args.output is not None, "A fresh output is required")
    elif args.output is None:
        parent = args.verify_only.absolute().parent
        args.output = parent.parent / (parent.name + "-readback-" + uuid.uuid4().hex)
    adopted = ({name: value.absolute() for name, value in values.items()} if all(supplied) else None)
    return args, adopted


def main(argv=None):
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "Run with Python -I -S -B")
    args, adopted = arguments(argv)
    output = args.output.absolute()
    previous = None if args.verify_only is None else args.verify_only.absolute()
    if args.plan_only:
        require(previous is None, "Plan-only does not read an existing qualified entry")
        print(json.dumps(dict(schema=SCHEMA + ".plan", status="PLAN_ONLY",
            execution_performed=False, **stage_plan(output, adopted)), sort_keys=True))
        return
    if previous is None and os.path.lexists(output):
        previous = output / "report.json"
        if adopted is not None:
            recorded = read(previous)
            equal({key: str(value) for key, value in adopted.items()},
                  {key: row["path"] for key, row in recorded["component_reports"].items()},
                  "Existing output cannot replace its adoption inputs")
            adopted = None
        output = output.parent / (output.name + "-readback-" + uuid.uuid4().hex)
    report = execute(output, adopted, previous)
    print(json.dumps(dict(schema=SCHEMA, status=report["status"], report=identity(output / "report.json"),
        selected_image=report["selected_image"], default_selection=report["default_selection"],
        execution_counts=report["execution_counts"]), sort_keys=True))


if __name__ == "__main__":
    main()
