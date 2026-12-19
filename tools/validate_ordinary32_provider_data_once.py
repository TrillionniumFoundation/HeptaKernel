#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One data-only ordinary32 recovery; export mode only reads saved outputs."""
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
import runpy
import signal
import stat
import sys
import time
import traceback

REPO = "TrillionniumFoundation/HeptaKernel"
REF = "refs/heads/codex/hia-shared-vm-8180"
SOURCE = "tools/validate_ordinary32_provider_data_once.py"
REQUEST = "validation/ordinary32-provider-data-ci-8180/request.json"
RESTORER = "tools/restore_ordinary32_providers.py"
SCENE = "heptakernel-ordinary32-provider-data-8180-01"
ROLES = {
    "runner_source": SOURCE, "restorer_source": RESTORER,
    "archive": "validation/native-disk-init-runtime-20261211/cache-evidence.tar.xz",
    "index": "validation/native-disk-init-runtime-20261211/cache-artifact-index.json",
    "dependencies": "validation/ordinary32-provider-recovery-8180/recovery-dependencies.json",
}
LIMITS = {"cpu_seconds": 120, "address_space_bytes": 536870912,
          "file_bytes": 8388608, "wall_seconds": 120, "work_seconds": 105,
          "retention_seconds": 15,
          "output_files": 64, "output_bytes": 16777216, "request_bytes": 65536,
          "restore_report_bytes": 2097152, "chunk_bytes": 12288,
          "export_total_raw_bytes": 4194304, "python_tool_max_bytes": 67108864}
EXPORTS = ("ci-report.json", "restorer.stdout", "restorer.stderr",
           "recovery/restore-report.json",
           "recovery/restored/runtime-build/native/disk-exec/ordinary-admission/gate.o",
           "recovery/restored/runtime-build/native/disk-exec/ordinary-admission/gate.so")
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
    need(type(raw) is bytes and len(raw) <= LIMITS["file_bytes"], "bounded output")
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
    return write_file(scene, name,
        (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode())


def context(repo, scene):
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86_64")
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


def admit(repo):
    raw, observed = read_file(under(repo, REQUEST), LIMITS["request_bytes"])
    wanted = {"bytes": int(os.environ["ORDINARY32_REQUEST_BYTES"]),
              "sha256": os.environ["ORDINARY32_REQUEST_SHA256"],
              "git_blob": os.environ["ORDINARY32_REQUEST_GIT_BLOB"]}
    need(observed["mode"] == 0o644 and exact(observed) == wanted,
         "workflow-pinned whole request and0644 mode")
    request = json_data(raw)
    need(request.get("schema") == "heptakernel.ordinary32-provider-data-request.v1"
         and request.get("component") == "ordinary32-provider-data"
         and request.get("limits") == LIMITS and request.get("ref") == REF
         and request.get("repository") == REPO and request.get("run_attempt") == 1
         and request.get("restorer_invocations") == 1, "fixed request contract")
    need(set(request["inputs"]) == set(ROLES), "five exact selected roles")
    rows = {"request": {"path": REQUEST, **observed}}
    inputs = {"request": raw}
    for role, name in ROLES.items():
        fixed = request["inputs"][role]
        need(set(fixed) == {"path", "mode", *KEYS} and fixed["path"] == name
             and fixed["mode"] == 0o644 and type(fixed["bytes"]) is int
             and 0 <= fixed["bytes"] <= LIMITS["file_bytes"]
             and re.fullmatch(r"[0-9a-f]{64}", fixed["sha256"]) is not None
             and re.fullmatch(r"[0-9a-f]{40}", fixed["git_blob"]) is not None,
             "exact fixed role: " + role)
        raw, observed = read_file(under(repo, name), fixed["bytes"])
        need(observed["mode"] == 0o644 and exact(observed) == exact(fixed),
             "whole fixed input: " + role)
        rows[role] = {"path": name, **observed}
        inputs[role] = raw
    need(Path(__file__).resolve(strict=True) == under(repo, SOURCE), "selected wrapper")
    python = Path(sys.executable).resolve(strict=True)
    raw, observed = read_file(python, LIMITS["python_tool_max_bytes"])
    need(observed["mode"] & 0o111, "actual Python executable")
    rows["python_executable"] = {
        "path": str(python), "invoked_path": sys.executable, **observed,
        "scope": "Whole executable only; interpreter libraries and runner SDK not sealed."}
    inputs["python_executable"] = raw
    return request, rows, inputs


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
        for name in directories:
            mode = (Path(parent) / name).lstat().st_mode
            need(stat.S_ISDIR(mode) and stat.S_IMODE(mode) == 0o700, "private real directory")
        for name in files:
            path = Path(parent) / name
            need(path.lstat().st_nlink == 1, "no hard-linked output")
            raw, row = read_file(path)
            need(row["mode"] == 0o600, "all output files0600")
            name = relative(path.relative_to(scene).as_posix())
            need(name not in rows, "unique output")
            rows[name] = row
            total += row["bytes"]
            need(len(rows) <= LIMITS["output_files"] and total <= LIMITS["output_bytes"],
                 "bounded whole output tree")
    return {"files": rows, "file_count": len(rows), "bytes": total}


def validate_recovery(scene, inputs):
    failure = scene / "recovery/restore-failure.json"
    need(not failure.exists() and not failure.is_symlink(), "no recovery failure marker")
    raw, report_id = read_file(under(scene, "recovery/restore-report.json"),
                               LIMITS["restore_report_bytes"])
    need(report_id["mode"] == 0o600, "saved recovery report0600")
    report = json_data(raw)
    need(report.get("schema") == "heptakernel.ordinary32-provider-restoration.v1"
         and report.get("status") == "DATA_ONLY_RESTORED"
         and report.get("restored_files") == 33 and report.get("restored_bytes") == 1437200
         and report.get("copy_mode") == "0600" and report.get("mode") == 0o600
         and report.get("requires_successful_process_exit") is True
         and report.get("handoff_failure_marker") == "restore-failure.json",
         "exact data-only report requiring zero process terminal")
    for key in ("subject_calls", "compiler_calls", "linker_calls", "native_calls",
                "gate_calls", "guest_calls", "new_executable_copies"):
        need(type(report.get(key)) is int and report[key] == 0, "no execution: " + key)
    for key in ("runtime_qualified", "default_changed", "candidate_index26_restored",
                "old_execution_replayed", "scene_continuity_claim"):
        need(report.get(key) is False, "data-only boundary: " + key)
    for key in ("all_original_members_verified",
                "all_members_verified_before_first_restore_write",
                "complete_selected_readback", "complete_inputs_reread_unchanged",
                "all_copies_are_data"):
        need(report.get(key) is True, "complete assertion: " + key)
    dependency, index = json_data(inputs["dependencies"]), json_data(inputs["index"])
    observed = report["archive_verification"]["all_regular_files"]
    need(type(observed) is dict and len(observed) == 1583 and
         set(observed) == {row["path"] for row in index["members"]},
         "complete1583 original report inventory")
    for row in index["members"]:
        found = observed[row["path"]]
        need(found["bytes"] == row["bytes"] and found["sha256"] == row["sha256"]
             and found["original_mode"] == row["mode"], "all indexed members bound")
    proof = report["archive_verification"]
    need(proof["archive"] == identity(inputs["archive"]) and
         proof["regular_files"] == 1583 and proof["regular_bytes"] == 52818184,
         "whole archive report binding")
    wanted = set()
    for label in ("providers", "gates"):
        observed, fixed = report[label], dependency["mandatory_selection"][label]
        need(type(observed) is list and len(observed) == len(fixed), "complete selection")
        for actual, original in zip(observed, fixed):
            need(actual["role"] == original["role"] and
                 actual["archive_member"] == original["archive_member"] and
                 actual["relative_path"] == "restored/" + original["archive_member"] and
                 actual["original_mode"] == original["mode"] and
                 actual["copy_mode"] == "0600" and actual["mode"] == 0o600,
                 "exact ordered selection")
            if label == "providers":
                need(actual["index"] == original["index"], "provider index")
            path = "recovery/" + actual["relative_path"]
            need(path not in wanted, "unique selected copy")
            wanted.add(path)
            raw, actual_id = read_file(under(scene, path))
            need(actual_id["mode"] == 0o600 and exact(actual_id) == exact(actual) and
                 actual_id["bytes"] == original["bytes"] and
                 actual_id["sha256"] == original["sha256"], "whole copy bound twice")
    actual_paths = set()
    for parent, directories, files in os.walk(scene / "recovery/restored", followlinks=False):
        for name in files:
            actual_paths.add((Path(parent) / name).relative_to(scene).as_posix())
    need(actual_paths == wanted and len(actual_paths) == 33, "exact33 physical copies")
    return {"report": report_id, "original_regular_files": 1583,
            "original_regular_bytes": 52818184, "restored_files": 33,
            "restored_bytes": 1437200, "provider_indices":
            [row["index"] for row in report["providers"]],
            "all33_copies_independently_reread": True,
            "qualification": "DATA_ONLY; ELF/typed graph/native/guest unqualified"}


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
               "os.fork", "os.forkpty", "os.exec", "ctypes.dlopen", "ctypes.dlsym"}
    def guard(event, args):
        if event in blocked:
            attempts.append(event)
            raise RuntimeError("data-only execution event rejected: " + event)
    sys.addaudithook(guard)


def new_stream(scene, name):
    fd = os.open(scene / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    os.fchmod(fd, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8", errors="strict", newline="\n")


def fail_marker(scene, first, calls):
    # Independent of ci-report.json: a success-shaped partial report is not a handoff.
    marker = {"schema": "heptakernel.ordinary32-provider-data-ci-failure.v1",
              "status": "FAIL_DATA_ONLY", "first_failure": first,
              "restorer_invocations": calls, "ci_report_valid_for_handoff": False,
              "requires_successful_original_job_terminal": True, "subject_calls": 0}
    path = scene / "ci-failure.json"
    if path.exists() or path.is_symlink():
        read_file(path)
        return
    write_json(scene, "ci-failure.json", marker)


def execute(repo, scene):
    ctx = context(repo, scene)
    need(not scene.exists() and not scene.is_symlink(), "one fresh scene")
    os.mkdir(scene, 0o700)
    scene.chmod(0o700)
    report = {"schema": "heptakernel.ordinary32-provider-data-ci.v1",
              "status": "INCOMPLETE_DATA_ONLY", "context": ctx,
              "restorer_invocations": 0, "subject_calls": 0, "compiler_calls": 0,
              "linker_calls": 0, "native_calls": 0, "gate_calls": 0, "guest_calls": 0,
              "runtime_qualified": False, "default_changed": False,
              "automatic_retry": False, "first_failure": None,
              "requires_successful_original_job_terminal": True,
              "limits": LIMITS, "output_inventory_excludes_final_ci_report": True,
              "output_inventory_precedes_final_receipts": True}
    inputs, rows = None, None
    attempts, stage = [], "admit"
    hard_deadline = limits()
    try:
        request, rows, inputs = admit(repo)
        work_time(hard_deadline)
        report["inputs_before"] = rows
        guard_execution(attempts)
        stage = "restorer-invocation"
        write_json(scene, "execution-start.json", {
            "schema": "heptakernel.ordinary32-data-start.v1", "context": ctx,
            "request": exact(rows["request"]), "restorer": exact(rows["restorer_source"]),
            "restorer_invocation": 1, "subject_calls": 0})
        old_argv = sys.argv
        code, error = None, None
        with new_stream(scene, "restorer.stdout") as stdout, new_stream(scene, "restorer.stderr") as stderr:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                sys.argv = [str(repo / RESTORER), "--repo", str(repo),
                            "--output", str(scene / "recovery")]
                report["restorer_invocations"] = 1
                try:
                    runpy.run_path(str(repo / RESTORER), run_name="__main__")
                    code = 0
                except SystemExit as exc:
                    code = exc.code if type(exc.code) is int else 0 if exc.code is None else 1
                except BaseException as exc:
                    code = 1
                    error = {"type": type(exc).__name__, "message": str(exc)}
                    traceback.print_exc()
                finally:
                    sys.argv = old_argv
        report["restorer_exit"] = code
        write_json(scene, "execution-terminal.json", {
            "schema": "heptakernel.ordinary32-data-terminal.v1", "context": ctx,
            "restorer_invocations": 1, "exit": code, "uncaught": error,
            "execution_guard_events": attempts})
        need(code == 0 and error is None, "first restorer execution failed")
        work_time(hard_deadline)
        stage = "verify-saved-data"
        report["recovery"] = validate_recovery(scene, inputs)
        work_time(hard_deadline)
        need(not attempts, "no forbidden execution event attempted")
        report["status"] = "PASS_DATA_ONLY"
    except BaseException as exc:
        report["status"] = "FAIL_DATA_ONLY"
        report["first_failure"] = {"stage": stage, "type": type(exc).__name__, "message": str(exc)}
        try:
            report["first_trace"] = write_file(
                scene, "first-failure.txt", traceback.format_exc().encode("utf-8"))
        except BaseException as trace_exc:
            report["trace_retention_error"] = type(trace_exc).__name__ + ": " + str(trace_exc)
    finally:
        preservation_time(hard_deadline)
        report["execution_guard_events"] = attempts
        errors = []
        if inputs is not None and rows is not None:
            try:
                report["inputs_after"] = reread(repo, rows, inputs)
                report["complete_inputs_reread_unchanged"] = True
            except BaseException as exc:
                errors.append({"stage": "input-reread", "type": type(exc).__name__, "message": str(exc)})
        try:
            report["output_inventory"] = inventory(scene)
        except BaseException as exc:
            errors.append({"stage": "whole-output-inventory", "type": type(exc).__name__, "message": str(exc)})
        if errors:
            report["status"] = "FAIL_DATA_ONLY"
            report["postcheck_errors"] = errors
            if report["first_failure"] is None:
                report["first_failure"] = errors[0]
        try:
            if report["status"] != "PASS_DATA_ONLY":
                fail_marker(scene, report["first_failure"], report["restorer_invocations"])
                try:
                    report["output_inventory_after_failure_marker"] = inventory(scene)
                except BaseException as inv_exc:
                    report["failure_inventory_error"] = type(inv_exc).__name__ + ": " + str(inv_exc)
            write_json(scene, "ci-report.json", report)
        except BaseException as exc:
            first = report["first_failure"] or {
                "stage": "ci-report-retention", "type": type(exc).__name__, "message": str(exc)}
            try:
                fail_marker(scene, first, report["restorer_invocations"])
            finally:
                raise
    print(json.dumps({"status": report["status"], "restorer_invocations": report["restorer_invocations"],
                      "report": "ci-report.json", "subject_calls": 0}, sort_keys=True), flush=True)
    return 0 if report["status"] == "PASS_DATA_ONLY" else 1


def emit(tag, value):
    print("O32-DATA-" + tag + " " +
          json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False), flush=True)


def export_saved(repo, scene):
    ctx = context(repo, scene)
    root(scene)
    hard_deadline = limits()
    request, rows, inputs = admit(repo)
    selected, missing, total = [], [], 0
    gate_rows = json_data(inputs["dependencies"])["mandatory_selection"]["gates"]
    gate_id = {"recovery/restored/" + row["archive_member"]: row for row in gate_rows}
    # Read and check the complete selected set before printing any file frame.
    for name in EXPORTS:
        work_time(hard_deadline)
        try:
            cap = LIMITS["restore_report_bytes"] if name == "recovery/restore-report.json" else LIMITS["file_bytes"]
            if name in gate_id:
                cap = gate_id[name]["bytes"]
            raw, row = read_file(under(scene, name), cap)
            need(row["mode"] == 0o600, "saved output0600")
            if name in gate_id:
                need(row["bytes"] == gate_id[name]["bytes"] and
                     row["sha256"] == gate_id[name]["sha256"], "fixed original gate data")
            selected.append((name, raw, row, cap))
            total += len(raw)
        except Exception as exc:
            missing.append({"path": name, "type": type(exc).__name__, "message": str(exc)})
    need(total <= LIMITS["export_total_raw_bytes"], "all selected raw exports at most4MiB")
    emit("SESSION", {"context": ctx, "request": exact(rows["request"]),
                     "runner_source": exact(rows["runner_source"]),
                     "mode": "READ_EXISTING_SAVED_OUTPUTS_ONLY", "restorer_invocations": 0,
                     "prechecked_files": len(selected), "prechecked_raw_bytes": total})
    for item in missing:
        emit("MISSING", item)
    exported = []
    for name, raw, row, cap in selected:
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
    failures = [name for name in ("ci-failure.json", "recovery/restore-failure.json")
                if (scene / name).exists() or (scene / name).is_symlink()]
    emit("SESSION-END", {"context": ctx, "files": exported, "missing": missing,
                         "complete": len(exported) == len(EXPORTS) and not missing,
                         "failure_markers": failures, "restorer_invocations": 0,
                         "subject_calls": 0,
                         "scope": "Whole saved bytes only; server run/job terminal and API log completeness must be joined separately."})
    return 1 if missing else 0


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
