#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One bounded model-only stream; export mode only reads saved finite data."""
from __future__ import annotations
import argparse
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import sys
import time
import traceback
import types

REPO = "TrillionniumFoundation/HeptaKernel"
REF = "refs/heads/codex/hia-shared-vm-8180"
SOURCE = "tools/validate_ordinary32_model_stream_once.py"
REQUEST = "validation/ordinary32-model-data-ci-8180/request.json"
SCENE = "heptakernel-ordinary32-model-data-8180-01"
ROLES = {
    "runner_source": "tools/validate_ordinary32_model_stream_once.py",
    "binder_source": "tools/bind_ordinary32_models.py",
    "closure_plan": "validation/ordinary32-model-source-closure-8180/dependency-plan.json",
    "emitter_source": "tools/ordinary32_preserved_cases.py",
    "summary_source": "tools/ordinary32_model_stream_summary.py",
    "model_native_io": "tests/test_guest_io_native.py",
    "model_frame_constants": "tests/test_x86_vfs_syscall_frame.py",
    "model_open_model": "tests/test_guest_open_native.py",
    "model_pio_model": "tests/test_guest_open_pio_native.py",
    "model_seek_model": "tests/test_guest_open_seek_native.py",
    "model_truncate_model": "tests/test_guest_open_truncate_native.py",
    "model_replace_model": "tests/test_guest_open_replace_native.py",
    "model_otrunc_model": "tests/test_guest_open_otrunc_native.py",
    "model_duplicate_model": "tests/vfs_dupfd_model.py",
    "model_open_expectation": "tests/test_x86_vfs_open_syscalls.py",
    "model_close_range_model": "tests/vfs_close_range_support.py",
    "model_model_api": "tests/vfs_unified_dispatch_support.py",
    "model_host": "tests/ext2_vfs_host_support.py",
    "model_raw": "tests/usercopy_syscall_support.py",
    "model_sequence": "tests/test_ext2_vfs_bridge.py",
    "model_truncate_api": "tests/test_x86_vfs_truncate_syscalls.py",
    "model_path_model": "tests/test_x86_vfs_path_stat.py",
    "model_component": "tests/test_x86_vfs_newfstatat.py",
    "model_qualify_process": "tests/disk_init_process_host_support.py",
    "model_qualify_frame_fstat": "tests/disk_init_fstat_support.py",
    "model_qualify_frame_path_stat": "tests/disk_init_path_stat_support.py",
    "model_qualify_frame_newfstatat": "tests/disk_init_newfstatat_support.py"
}
LIMITS = {
    "cpu_seconds": 120,
    "address_space_bytes": 536870912,
    "file_bytes": 8388608,
    "wall_seconds": 120,
    "work_seconds": 105,
    "retention_seconds": 15,
    "output_files": 16,
    "output_bytes": 16777216,
    "request_bytes": 65536,
    "json_report_bytes": 2097152,
    "chunk_bytes": 12288,
    "export_total_raw_bytes": 4194304,
    "python_tool_max_bytes": 67108864,
    "max_cases": 8192,
    "max_root_bytes": 402653184,
    "max_wire_bytes": 419430400
}
EXPORTS = ("ci-report.json", "models.stdout", "models.stderr",
           "binding-receipt.json", "binding-readback.json", "stream-summary.json",
           "emitter-report.json", "emitter-counters.json",
           "execution-start.json", "execution-terminal.json")
OPTIONAL_EXPORTS = ("first-failure.txt", "ci-failure.json")
ALLOWED_OUTPUTS = frozenset(EXPORTS + OPTIONAL_EXPORTS)
KEYS = ("bytes", "sha256", "git_blob")


def need(value, message):
    if not value:
        raise ValueError(message)

def identity(raw):
    need(type(raw) is bytes, "whole identity bytes")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") +
                                     b"\0" + raw).hexdigest()}

def exact(row):
    return {key: row[key] for key in KEYS}

def json_data(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    def nonfinite(value):
        raise ValueError("nonfinite JSON: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)

def relative(name):
    need(type(name) is str and len(name) <= 512 and
         re.fullmatch(r"[A-Za-z0-9._/-]+", name) is not None and
         not name.startswith("/") and
         all(x not in ("", ".", "..") for x in name.split("/")), "relative path")
    return name

def root(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path and
         path.is_dir() and not path.is_symlink(), "canonical directory")
    return path

def under(directory, name):
    path = directory
    for part in relative(name).split("/"):
        path = path / part
        need(not path.is_symlink(), "no input symlink")
    need(path.resolve(strict=True) == path, "canonical input")
    return path

def stable(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_size,
            st.st_mtime_ns, st.st_ctime_ns)

def read_file(path, cap=8388608):
    path = Path(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink() and
         0 <= before.st_size <= cap, "bounded regular read: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        need(stable(os.fstat(fd)) == stable(before), "stable opened input")
        parts, length = [], 0
        while True:
            block = os.read(fd, min(65536, cap + 1 - length))
            if not block:
                break
            parts.append(block)
            length += len(block)
            need(length <= cap, "whole read exceeds cap")
        after = os.fstat(fd)
    finally:
        os.close(fd)
    need(stable(before) == stable(after) == stable(path.lstat()), "stable whole read")
    raw = b"".join(parts)
    need(len(raw) == before.st_size, "complete physical length")
    return raw, {"mode": stat.S_IMODE(before.st_mode), **identity(raw)}

def write_file(scene, name, raw):
    need(name in ALLOWED_OUTPUTS and type(raw) is bytes and
         len(raw) <= LIMITS["file_bytes"], "fixed bounded output")
    path = scene / relative(name)
    need(path.parent == scene, "wrapper writes scene-root files only")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            need(count > 0, "complete write")
            view = view[count:]
        need(os.fstat(fd).st_nlink == 1, "single output link")
    finally:
        os.close(fd)
    saved, row = read_file(path)
    need(saved == raw and row["mode"] == 0o600, "complete0600 readback")
    return row

def write_json(scene, name, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    need(len(raw) <= LIMITS["json_report_bytes"], "bounded complete JSON receipt")
    return write_file(scene, name, raw)


def error_info(exc, stage):
    message = str(exc)
    raw = message.encode("utf-8", "backslashreplace")
    return {"stage": stage[:64], "type": type(exc).__name__[:64],
            "message": message[:256], "message_identity": identity(raw),
            "message_excerpt_limited": len(message) > 256}


def context(repo, scene):
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86_64")
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and
         not sys.flags.optimize and __debug__, "isolated -I -S -B Python with assertions")
    need(os.environ.get("GITHUB_REPOSITORY") == REPO and
         os.environ.get("GITHUB_REF") == REF and
         os.environ.get("GITHUB_EVENT_NAME") == "push" and
         os.environ.get("GITHUB_RUN_ATTEMPT") == "1", "first push attempt only")
    for key, pattern in (("GITHUB_SHA", r"[0-9a-f]{40}"), ("GITHUB_RUN_ID", r"[0-9]+")):
        need(re.fullmatch(pattern, os.environ.get(key, "")) is not None, "GitHub identity")
    temp = root(Path(os.environ["RUNNER_TEMP"]))
    need(scene == temp / SCENE and scene != repo and repo not in scene.parents,
         "one fixed scene outside repository")
    return {"repository": REPO, "ref": REF, "event": "push",
            "run_id": os.environ["GITHUB_RUN_ID"], "run_attempt": 1,
            "head_sha": os.environ["GITHUB_SHA"],
            "scope": "GitHub env; ROOT joins original server run/job/head records."}

def reread(repo, rows, inputs):
    result = {}
    for role, row in rows.items():
        path = Path(row["path"]) if role == "python_executable" else under(repo, row["path"])
        raw, observed = read_file(path, row["bytes"])
        need(raw == inputs[role] and observed ==
             {key: row[key] for key in ("mode", *KEYS)}, "input changed: " + role)
        result[role] = {"path": row["path"], **observed}
    return result

def inventory(scene):
    root(scene)
    need(stat.S_IMODE(scene.stat().st_mode) == 0o700, "private scene")
    rows, total = {}, 0
    for parent, directories, files in os.walk(scene, followlinks=False):
        need(Path(parent) == scene and not directories, "finite flat receipt scene only")
        for name in files:
            need(name in ALLOWED_OUTPUTS and name not in rows, "fixed unique saved output")
            path = scene / name
            need(path.lstat().st_nlink == 1, "no hard-linked output")
            raw, row = read_file(path)
            need(row["mode"] == 0o600, "all output files0600")
            rows[name] = row
            total += row["bytes"]
            need(len(rows) <= LIMITS["output_files"] and total <= LIMITS["output_bytes"],
                 "bounded whole receipt tree")
    return {"files": rows, "file_count": len(rows), "bytes": total,
            "case_root_archives_written": 0}


def limits():
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_AS, (536870912, 536870912))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8388608, 8388608))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    hard_deadline = time.monotonic() + LIMITS["wall_seconds"]
    # Kernel default termination is not a Python exception and cannot be
    # swallowed by the restorer's or exporter's exception handlers.
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, max(0.001, hard_deadline - time.monotonic()))
    return hard_deadline

def work_time(hard_deadline):
    need(time.monotonic() < hard_deadline - LIMITS["retention_seconds"],
         "work window exhausted; preserve first result")

def preservation_time(hard_deadline):
    remaining = min(LIMITS["retention_seconds"], hard_deadline - time.monotonic())
    if remaining <= 0:
        os._exit(124)
    signal.setitimer(signal.ITIMER_REAL, remaining)

def guard_execution(attempts):
    blocked = {"subprocess.Popen", "os.system", "os.posix_spawn",
               "os.fork", "os.forkpty", "os.exec", "ctypes.dlopen", "ctypes.dlsym",
               "socket.connect", "socket.bind", "socket.getaddrinfo"}
    def guard(event, args):
        if event in blocked:
            if len(attempts) < 128:
                attempts.append(event)
            raise RuntimeError("data-only execution event rejected: " + event)
    sys.addaudithook(guard)

def new_stream(scene, name):
    need(name in ("models.stdout", "models.stderr"), "fixed model text stream")
    fd = os.open(scene / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    os.fchmod(fd, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8", errors="strict", newline="\n")

def admit(repo):
    raw, observed = read_file(under(repo, REQUEST), LIMITS["request_bytes"])
    wanted = {"bytes": int(os.environ["ORDINARY32_MODEL_REQUEST_BYTES"]),
              "sha256": os.environ["ORDINARY32_MODEL_REQUEST_SHA256"],
              "git_blob": os.environ["ORDINARY32_MODEL_REQUEST_GIT_BLOB"]}
    need(observed["mode"] == 0o644 and exact(observed) == wanted,
         "workflow-pinned whole request and0644 mode")
    request = json_data(raw)
    need(request.get("schema") == "heptakernel.ordinary32-model-data-request.v1"
         and request.get("component") == "ordinary32-model-data"
         and request.get("limits") == LIMITS and request.get("ref") == REF
         and request.get("repository") == REPO and request.get("run_attempt") == 1
         and request.get("model_emitter_invocations") == 1
         and request.get("case_root_archives_written") == 0,
         "fixed bounded model request")
    need(type(request.get("inputs")) is dict and set(request["inputs"]) == set(ROLES),
         "twenty-seven exact selected roles")
    rows = {"request": {"path": REQUEST, **observed}}
    inputs = {"request": raw}
    for role, name in ROLES.items():
        fixed = request["inputs"][role]
        need(type(fixed) is dict and set(fixed) == {"path", "mode", *KEYS}
             and fixed["path"] == name and fixed["mode"] == 0o644
             and type(fixed["bytes"]) is int and 0 < fixed["bytes"] <= LIMITS["file_bytes"]
             and re.fullmatch(r"[0-9a-f]{64}", fixed["sha256"]) is not None
             and re.fullmatch(r"[0-9a-f]{40}", fixed["git_blob"]) is not None,
             "exact fixed role: " + role)
        raw, observed = read_file(under(repo, name), fixed["bytes"])
        need(observed["mode"] == 0o644 and exact(observed) == exact(fixed),
             "whole fixed input: " + role)
        rows[role] = {"path": name, **observed}
        inputs[role] = raw
    need(Path(__file__).resolve(strict=True) == under(repo, SOURCE), "selected controller")
    plan = json_data(inputs["closure_plan"])
    need(plan.get("schema") == "heptakernel.ordinary32-model-source-closure-plan.v1"
         and plan.get("status") == "READ_ONLY_SOURCE_CLOSURE_PLAN"
         and len(plan["modules"]) == 22
         and plan["counts"]["source_files"] == 22
         and plan["counts"]["source_bytes"] == 349033,
         "whole original closure plan")
    planned = set()
    for module in plan["modules"]:
        role = "model_" + module["role"]
        fixed = module["source"]
        need(role in ROLES and role not in planned and fixed["path"] == ROLES[role]
             and fixed["mode"] == "100644" and exact(fixed) == exact(rows[role]),
             "plan source joins independently pinned input")
        planned.add(role)
    need(planned == {role for role in ROLES if role.startswith("model_")},
         "complete twenty-two model source set")
    python = Path(sys.executable).resolve(strict=True)
    raw, observed = read_file(python, LIMITS["python_tool_max_bytes"])
    need(observed["mode"] & 0o111, "actual Python executable")
    rows["python_executable"] = {
        "path": str(python), "invoked_path": sys.executable, **observed,
        "version": sys.version, "implementation": sys.implementation.name,
        "scope": "Whole executable only; interpreter libraries and runner SDK not sealed."}
    inputs["python_executable"] = raw
    return request, rows, inputs


def load_verified_module(repo, role, inputs, owned, context_record, compilation_attempts):
    need(role in ("binder_source", "emitter_source", "summary_source"), "fixed module role")
    name = "_ordinary32_stream_ci_" + context_record["run_id"] + "_" + role
    need(name not in sys.modules and name not in owned, "fresh private controller module")
    module = types.ModuleType(name)
    module.__file__ = str(under(repo, ROLES[role]))
    module.__package__ = ""
    owned[name] = module
    sys.modules[name] = module
    compilation_attempts.append(role)
    code = compile(inputs[role], module.__file__, "exec", dont_inherit=True, optimize=0)
    exec(code, module.__dict__)
    return module


def cleanup_modules(owned):
    errors = []
    for name, module in owned.items():
        if sys.modules.get(name) is module:
            del sys.modules[name]
        else:
            errors.append(name)
    need(not errors and all(name not in sys.modules for name in owned),
         "owned controller module identity and cleanup")
    return {"modules": list(owned), "all_owned_modules_removed": True}


def validate_model_outputs(emitter_report, summary):
    need(type(emitter_report) is dict and type(summary) is dict,
         "two complete model-only reports")
    need(emitter_report.get("schema") == "heptakernel.ordinary32-preserved-model-stream.v1"
         and emitter_report.get("status") == "MODEL_ONLY_EXPECTATIONS"
         and emitter_report.get("model_binding_status") == "MODELS_NOT_BOUND"
         and emitter_report.get("callback_side_effects_verified") is False,
         "original emitter fields remain unmodified historical source declarations")
    need(summary.get("schema") == "heptakernel.ordinary32-model-stream-summary.v1"
         and summary.get("status") == "COMPLETE_MODEL_EXPECTATION_STREAM_ONLY"
         and summary.get("whole_case_bytes_hashed") is True
         and summary.get("case_root_archives_written") == 0,
         "complete independent streamed format summary")
    need(type(summary.get("cases")) is int and 0 < summary["cases"] <= LIMITS["max_cases"]
         and summary["expected_before_after_root_bytes"] == 2 * (160 + 4096 + 13712) * summary["cases"]
         and summary["wire_bytes"] <= LIMITS["max_wire_bytes"]
         and re.fullmatch(r"[0-9a-f]{64}", summary["wire_sha256"]) is not None,
         "bounded entire six-root stream accounting")
    for key in ("cases", "wire_bytes", "expected_before_after_root_bytes", "wire_sha256"):
        need(emitter_report[key] == summary[key], "independent whole stream agrees: " + key)
    need(emitter_report["max_cases"] == summary["max_cases"] == LIMITS["max_cases"]
         and emitter_report["max_expected_root_bytes"] == summary["max_root_bytes"] == LIMITS["max_root_bytes"]
         and emitter_report["max_wire_bytes"] == summary["max_wire_bytes"] == LIMITS["max_wire_bytes"],
         "fixed emitter and summary limits")
    for key in ("native_results_used_as_expectations", "emitter_loads_native_image",
                "native_execution_observed", "real_VFS_32_objects_qualified", "runtime_qualified"):
        need(emitter_report.get(key) is False, "original model-only scope: " + key)
    for key in ("native_calls", "gate_calls", "guest_calls"):
        need(type(summary.get(key)) is int and summary[key] == 0, "summary zero subjects: " + key)
    need(summary.get("native_qualified") is False and summary.get("runtime_qualified") is False
         and emitter_report.get("full_linux_acceptance") == "HOLD", "no native qualification")
    need(type(emitter_report.get("model_counters")) is dict, "unchanged complete helper counters")


def binding_inputs(receipt, repo, rows):
    need(type(receipt.get("inputs")) is list and len(receipt["inputs"]) == 24,
         "complete binder input receipt")
    expected = {"plan": rows["closure_plan"], "binder": rows["binder_source"]}
    expected.update({role[6:]: row for role, row in rows.items() if role.startswith("model_")})
    seen = set()
    for item in receipt["inputs"]:
        key = item["key"]
        need(key in expected and key not in seen and item["mode"] == 0o644 and
             item["path"] == str(under(repo, expected[key]["path"])) and
             exact(item) == exact(expected[key]), "binder input joins controller whole identity")
        seen.add(key)
    need(seen == set(expected), "all24 binder inputs accounted for")
    return receipt["inputs"]


def validate_binding_receipt(receipt, repo, rows, closed=False):
    need(type(receipt) is dict and
         receipt.get("schema") == "heptakernel.ordinary32-model-binding.v1" and
         receipt.get("status") == "MODELS_BOUND_DATA_ONLY" and
         receipt.get("lifecycle") == ("CLOSED" if closed else "ACTIVE") and
         "first_failure" not in receipt, "successful exact binder lifecycle")
    binding_inputs(receipt, repo, rows)
    for key, wanted in (("original_source_files", 22), ("original_source_bytes", 349033),
                        ("private_module_count", 22), ("selected_top_level_function_definitions", 63),
                        ("selected_class_definitions", 9), ("selected_complete_assignment_groups", 43),
                        ("original_frozen_dataclass_definitions", 1)):
        need(type(receipt.get(key)) is int and receipt[key] == wanted,
             "complete binder count: " + key)
    for key in ("all_original_sources_verified_before_definition_execution",
                "all_selected_AST_and_global_closures_checked_before_definition_execution",
                "declaration_data_evaluated", "eight_role_interfaces_bound",
                "caller_callbacks_and_model_runs_not_evidenced_by_binding"):
        need(receipt.get(key) is True, "binder assertion: " + key)
    for key in ("model_functions_invoked_by_binder", "model_instances_created_by_binder",
                "original_project_module_imports", "subject_library_loads_by_binder", "compiler_subject_calls_by_binder",
                "native_subject_calls_by_binder", "guest_boots_by_binder", "original_imports_executed"):
        need(type(receipt.get(key)) is int and receipt[key] == 0, "binder declaration-only scope: " + key)
    need(receipt.get("runtime_qualified") is False and receipt.get("full_linux_acceptance") == "HOLD"
         and receipt.get("original_module_names_registered") is False, "binder has no runtime qualification")
    modules = receipt["module_receipts"]
    need(type(modules) is list and len(modules) == 22 and
         [row["role"] for row in modules] == receipt["binding_order"],
         "whole ordered module binding receipts")
    names = []
    for module in modules:
        original = rows["model_" + module["role"]]
        need(module["source"]["path"] == original["path"] and
             exact(module["source"]) == exact(original) and
             module["whole_source_parsed"] is True and
             module["original_AST_nodes_unchanged"] is True and
             module["imports_in_selected_unit"] == 0,
             "original whole source and selected AST receipt")
        names.append(module["private_module"])
    need(len(set(names)) == 22, "distinct private module identities")
    oracle = receipt["oracle"]
    need(exact(oracle["source"]) == exact(rows["model_component"]) and
         oracle["source"]["path"] == str(under(repo, ROLES["model_component"])) and
         oracle["original_oracle_function_unchanged"] is True and
         oracle["selected_source_substitution"] is False and
         oracle["actual_disk_identity_rechecked_at_binding_exit"] is closed,
         "complete pinned source oracle lifecycle")
    set_bytes = json.dumps(receipt["inputs"], sort_keys=True, ensure_ascii=False,
                           separators=(",", ":"), allow_nan=False).encode("utf-8")
    input_set_sha256 = hashlib.sha256(set_bytes).hexdigest()
    phases = ["post_binding", "caller", "pre_cleanup"] if closed else ["post_binding"]
    events = receipt["input_readbacks"]
    need(type(events) is list and len(events) == len(phases), "exact binder verification events")
    for sequence, (event, phase) in enumerate(zip(events, phases)):
        need(event.get("status") == "INPUTS_UNCHANGED" and event.get("phase") == phase and
             event.get("sequence") == sequence and event.get("input_files") == 24 and
             event.get("model_source_files") == 22 and event.get("model_source_bytes") == 349033 and
             event.get("all_sources_reread_to_EOF") is True and
             event.get("private_module_identities_unchanged") is True and
             event.get("whole_input_set_sha256") == input_set_sha256,
             "complete ordered binder readback event")
    if closed:
        cleanup = receipt["module_cleanup"]
        need(cleanup["status"] == "PRIVATE_MODULES_REMOVED" and cleanup["owned_modules"] == 22 and
             len(cleanup["removed"]) == 22 and set(cleanup["removed"]) == set(names) and
             cleanup["identity_mismatches"] == [] and cleanup["remaining_names"] == [] and
             cleanup["unrelated_module_entries_modified"] is False, "all22 private model modules cleaned")
    json.dumps(receipt, allow_nan=False)
    return receipt


def validate_binding_readback(result, receipt, repo, rows):
    expected = binding_inputs(receipt, repo, rows)
    need(type(result) is dict and
         result.get("schema") == "heptakernel.ordinary32-model-input-readback.v1" and
         result.get("status") == "INPUTS_UNCHANGED" and result.get("phase") == "caller" and
         result.get("sequence") == 1 and result.get("input_files") == 24 and
         result.get("model_source_files") == 22 and result.get("model_source_bytes") == 349033 and
         result.get("all_sources_reread_to_EOF") is True and
         result.get("private_module_identities_unchanged") is True and
         result.get("whole_inputs") == expected, "complete independent24-file binder readback")
    encoded = json.dumps(expected, sort_keys=True, ensure_ascii=False,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
    need(result.get("whole_input_set_sha256") == hashlib.sha256(encoded).hexdigest(),
         "independently computed complete binder input-set digest")


def fail_marker(scene, first, calls):
    marker = {"schema": "heptakernel.ordinary32-model-data-ci-failure.v1",
              "status": "FAIL_MODEL_DATA_ONLY", "first_failure": first,
              "model_emitter_invocations": calls, "ci_report_valid_for_handoff": False,
              "requires_successful_original_job_terminal": True, "subject_calls": 0}
    raw = (json.dumps(marker, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    need(len(raw) <= 8192, "bounded independent failure marker")
    path = scene / "ci-failure.json"
    if path.exists() or path.is_symlink():
        read_file(path, 8192)
        return
    write_file(scene, "ci-failure.json", raw)


def remember_failure(report, retained, exc, stage):
    item = error_info(exc, stage)
    report["status"] = "FAIL_MODEL_DATA_ONLY"
    if report["first_failure"] is None:
        report["first_failure"] = item
        retained["first_trace"] = traceback.format_exc().encode("utf-8", "backslashreplace")
    else:
        report.setdefault("secondary_failures", []).append(item)


def model_once(repo, scene, ctx, rows, inputs, report, retained, hard_deadline):
    owned, owner = {}, None
    stage = "load-reviewed-sources"
    with new_stream(scene, "models.stdout") as stdout, new_stream(scene, "models.stderr") as stderr:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                binder = load_verified_module(repo, "binder_source", inputs, owned, ctx,
                                              report["controller_source_compile_attempts"])
                emitter = load_verified_module(repo, "emitter_source", inputs, owned, ctx,
                                              report["controller_source_compile_attempts"])
                summarizer = load_verified_module(repo, "summary_source", inputs, owned, ctx,
                                              report["controller_source_compile_attempts"])
                report["controller_source_modules_initialized"] = 3
                work_time(hard_deadline)
                stage = "bind-exact-model-closure"
                report["binder_invocations"] = 1
                owner = binder.bind_models(repo)
                with owner as binding:
                    retained["binding_receipt"] = validate_binding_receipt(binding.receipt, repo, rows)
                    report["actual_binding_status"] = retained["binding_receipt"]["status"]
                    models = binding.models
                    need(type(models) is dict and set(models) == set(emitter.MODEL_ROLES),
                         "fresh exact eight-role model map")
                    stream = summarizer.SummaryStream()
                    report["summary_stream_instances"] = 1
                    work_time(hard_deadline)
                    try:
                        stage = "one-model-emitter-call"
                        report["model_emitter_invocations"] = 1
                        retained["emitter_report"] = emitter.emit_expected_cases(models, stream)
                        work_time(hard_deadline)
                        stage = "finish-complete-stream"
                        report["summary_finish_invocations"] = 1
                        retained["stream_summary"] = stream.finish(retained["emitter_report"])
                        validate_model_outputs(retained["emitter_report"], retained["stream_summary"])
                        report["emitter_historical_binding_field_preserved"] = True
                        work_time(hard_deadline)
                        stage = "explicit-binder-input-readback"
                        retained["binding_readback"] = binding.verify_inputs()
                        validate_binding_readback(retained["binding_readback"],
                                                  retained["binding_receipt"], repo, rows)
                    except BaseException as exc:
                        # Record the first model error before __exit__ can report
                        # another cleanup/readback error.
                        remember_failure(report, retained, exc, stage)
                        raise
                    stage = "binder-exit-and-readback"
                retained["binding_receipt"] = validate_binding_receipt(owner.receipt, repo, rows, closed=True)
                report["binder_context_completed"] = True
            except BaseException as exc:
                remember_failure(report, retained, exc, stage)
                traceback.print_exc()
            finally:
                if owner is not None:
                    try:
                        final_receipt = owner.receipt
                        if report["binder_context_completed"]:
                            validate_binding_receipt(final_receipt, repo, rows, closed=True)
                        retained["binding_receipt"] = final_receipt
                    except BaseException as exc:
                        remember_failure(report, retained, exc, "retain-binding-receipt")
                try:
                    report["controller_module_cleanup"] = cleanup_modules(owned)
                except BaseException as exc:
                    remember_failure(report, retained, exc, "controller-module-cleanup")
    return report["first_failure"] is None


def execute(repo, scene):
    ctx = context(repo, scene)
    need(not scene.exists() and not scene.is_symlink(), "one fresh model-data scene")
    os.mkdir(scene, 0o700)
    scene.chmod(0o700)
    report = {"schema": "heptakernel.ordinary32-model-data-ci.v1",
              "status": "INCOMPLETE_MODEL_DATA_ONLY", "context": ctx,
              "binder_invocations": 0, "model_emitter_invocations": 0,
              "summary_stream_instances": 0, "summary_finish_invocations": 0,
              "controller_source_modules_initialized": 0, "controller_source_compile_attempts": [],
              "binder_context_completed": False,
              "subject_calls": 0, "hia_compiler_calls": 0, "external_compiler_calls": 0,
              "linker_calls": 0,
              "native_calls": 0, "gate_calls": 0, "guest_calls": 0,
              "compare_adapter_calls": 0, "case_root_archives_written": 0,
              "runtime_qualified": False, "native_qualified": False,
              "full_linux_acceptance": "HOLD", "default_changed": False,
              "automatic_retry": False, "first_failure": None,
              "requires_successful_original_job_terminal": True,
              "emitter_historical_binding_field_preserved": False,
              "limits": LIMITS, "output_inventory_excludes_final_ci_report": True}
    inputs, rows = None, None
    attempts, retained, stage = [], {}, "admit"
    hard_deadline = limits()
    try:
        request, rows, inputs = admit(repo)
        report["inputs_before"] = rows
        work_time(hard_deadline)
        guard_execution(attempts)
        stage = "model-data-once"
        write_json(scene, "execution-start.json", {
            "schema": "heptakernel.ordinary32-model-data-start.v1", "context": ctx,
            "request": exact(rows["request"]),
            "source_inputs": {key: exact(rows[key]) for key in ROLES},
            "planned_model_emitter_invocations": 1, "subject_calls": 0,
            "case_root_archives_written": 0})
        completed = model_once(repo, scene, ctx, rows, inputs, report, retained, hard_deadline)
        report["model_operation_exit"] = 0 if completed else 1
        write_json(scene, "execution-terminal.json", {
            "schema": "heptakernel.ordinary32-model-data-terminal.v1", "context": ctx,
            "exit": report["model_operation_exit"],
            "binder_invocations": report["binder_invocations"],
            "model_emitter_invocations": report["model_emitter_invocations"],
            "summary_finish_invocations": report["summary_finish_invocations"],
            "first_failure": report["first_failure"], "execution_guard_events": attempts,
            "subject_calls": 0, "requires_successful_original_job_terminal": True})
        need(completed and report["binder_context_completed"]
             and report["binder_invocations"] == report["model_emitter_invocations"] ==
             report["summary_stream_instances"] == report["summary_finish_invocations"] == 1,
             "one complete source-bound model operation")
        work_time(hard_deadline)
        need(not attempts, "no forbidden execution event attempted")
        report["status"] = "PASS_MODEL_DATA_ONLY"
    except BaseException as exc:
        remember_failure(report, retained, exc, stage)
    finally:
        preservation_time(hard_deadline)
        report["execution_guard_events"] = attempts
        for key, name in (("binding_receipt", "binding-receipt.json"),
                          ("binding_readback", "binding-readback.json"),
                          ("stream_summary", "stream-summary.json"),
                          ("emitter_report", "emitter-report.json")):
            if key in retained:
                try:
                    report.setdefault("saved_receipts", {})[name] = write_json(scene, name, retained[key])
                except BaseException as exc:
                    remember_failure(report, retained, exc, "retain-" + key)
        if "emitter_report" in retained:
            try:
                report.setdefault("saved_receipts", {})["emitter-counters.json"] = write_json(
                    scene, "emitter-counters.json", retained["emitter_report"]["model_counters"])
            except BaseException as exc:
                remember_failure(report, retained, exc, "retain-original-counters")
        if inputs is not None and rows is not None:
            try:
                report["inputs_after"] = reread(repo, rows, inputs)
                report["complete_inputs_reread_unchanged"] = True
            except BaseException as exc:
                remember_failure(report, retained, exc, "whole-input-reread")
        if "first_trace" in retained:
            try:
                report["first_trace"] = write_file(scene, "first-failure.txt", retained["first_trace"])
            except BaseException as exc:
                report["trace_retention_error"] = error_info(exc, "retain-first-trace")
        try:
            report["output_inventory"] = inventory(scene)
            if report["status"] == "PASS_MODEL_DATA_ONLY":
                need(set(report["output_inventory"]["files"]) == set(EXPORTS) - {"ci-report.json"},
                     "every required complete model receipt and stream retained")
                need(report.get("complete_inputs_reread_unchanged") is True,
                     "all selected inputs rechecked")
        except BaseException as exc:
            remember_failure(report, retained, exc, "whole-output-inventory")
            if not (scene / "first-failure.txt").exists():
                try:
                    report["first_trace"] = write_file(scene, "first-failure.txt", retained["first_trace"])
                except BaseException as trace_exc:
                    report["trace_retention_error"] = error_info(trace_exc, "retain-inventory-trace")
        try:
            if report["status"] != "PASS_MODEL_DATA_ONLY":
                fail_marker(scene, report["first_failure"], report["model_emitter_invocations"])
                try:
                    report["output_inventory_after_failure_marker"] = inventory(scene)
                except BaseException as inv_exc:
                    report["failure_inventory_error"] = error_info(inv_exc, "failure-inventory")
            write_json(scene, "ci-report.json", report)
        except BaseException as exc:
            first = report["first_failure"] or error_info(exc, "ci-report-retention")
            try:
                fail_marker(scene, first, report["model_emitter_invocations"])
            finally:
                raise
    print(json.dumps({"status": report["status"],
                      "model_emitter_invocations": report["model_emitter_invocations"],
                      "report": "ci-report.json", "subject_calls": 0}, sort_keys=True), flush=True)
    return 0 if report["status"] == "PASS_MODEL_DATA_ONLY" else 1


def emit(tag, value):
    print("O32-MODEL-" + tag + " " +
          json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False), flush=True)


def export_saved(repo, scene):
    ctx = context(repo, scene)
    root(scene)
    hard_deadline = limits()
    request, rows, inputs = admit(repo)
    selected, missing, total = [], [], 0
    optional = tuple(name for name in OPTIONAL_EXPORTS
                     if (scene / name).exists() or (scene / name).is_symlink())
    names = EXPORTS + optional
    observed_inventory = inventory(scene)
    # Admit every entire selected file before producing any file frame.
    for name in names:
        work_time(hard_deadline)
        try:
            cap = LIMITS["json_report_bytes"] if name.endswith(".json") else LIMITS["file_bytes"]
            raw, row = read_file(under(scene, name), cap)
            need(row["mode"] == 0o600, "complete saved output0600")
            selected.append((name, raw, row, cap))
            total += len(raw)
        except Exception as exc:
            missing.append({"path": name, **error_info(exc, "export-read")})
    need(total <= LIMITS["export_total_raw_bytes"], "all selected raw exports at most4MiB")
    emit("SESSION", {"context": ctx, "request": exact(rows["request"]),
                     "runner_source": exact(rows["runner_source"]),
                     "mode": "READ_EXISTING_SAVED_OUTPUTS_ONLY",
                     "binder_invocations": 0, "model_emitter_invocations": 0,
                     "prechecked_files": len(selected), "prechecked_raw_bytes": total,
                     "required_paths": list(EXPORTS), "optional_paths_present": list(optional),
                     "saved_output_inventory": observed_inventory})
    for item in missing:
        emit("MISSING", item)
    exported = []
    for name, raw, row, cap in selected:
        work_time(hard_deadline)
        parts = (len(raw) + LIMITS["chunk_bytes"] - 1) // LIMITS["chunk_bytes"]
        descriptor = {"path": name, **exact(row), "parts": parts, "chunk_bytes": LIMITS["chunk_bytes"]}
        emit("BEGIN", descriptor)
        for ordinal, offset in enumerate(range(0, len(raw), LIMITS["chunk_bytes"])):
            part = raw[offset:offset + LIMITS["chunk_bytes"]]
            encoded = base64.b64encode(part).decode("ascii")
            need(base64.b64decode(encoded, validate=True) == part, "canonical whole base64")
            emit("PART", {"path": name, "ordinal": ordinal, "offset": offset,
                          "bytes": len(part), "base64": encoded})
        emit("END", descriptor)
        current, current_id = read_file(under(scene, name), cap)
        need(current == raw and current_id == row, "saved output unchanged during export")
        exported.append(descriptor)
    reread(repo, rows, inputs)
    need(inventory(scene) == observed_inventory, "complete saved scene unchanged during export")
    failures = [name for name in ("ci-failure.json",)
                if (scene / name).exists() or (scene / name).is_symlink()]
    emit("SESSION-END", {"context": ctx, "files": exported, "missing": missing,
                         "complete": len(exported) == len(names) and not missing,
                         "failure_markers": failures,
                         "binder_invocations": 0, "model_emitter_invocations": 0,
                         "subject_calls": 0, "native_qualified": False,
                         "scope": "Whole saved data only; original server run/job terminal, input binding and complete log transport are required separately."})
    return 1 if missing or failures else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--scene", type=Path, required=True)
    parser.add_argument("--export-only", action="store_true")
    args = parser.parse_args()
    repo = root(args.repo)
    need(args.scene.is_absolute(), "absolute scene")
    scene = root(args.scene.parent) / args.scene.name
    return export_saved(repo, scene) if args.export_only else execute(repo, scene)

if __name__ == "__main__":
    raise SystemExit(main())
