#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Append seven fixed source files only after the original context proofs exist.

SOURCE ONLY candidate. This program does not reconcile or retry an UNKNOWN job.
It does not import any project module, qualify a stack, or call a target.
The operator must supply the three identities of the actual prior reports.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import math
import os
import re
import signal
import stat
import sys
import time
import traceback
from pathlib import Path

SCHEMA = "heptakernel.poll-zero-dispatch-context-support-append.v1"
BASE = Path("/tmp/heptakernel-0095-poll0-dispatch-context-r1")
ROOT = BASE / "worktree"
OLD_SOURCE = Path("/tmp/heptakernel-0095-poll0-dispatch-desktop-native-r1/worktree")
OLD_OUTPUT = OLD_SOURCE.parent / "native-build-r1"
OUTPUT = Path("/tmp/heptakernel-0095-poll0-dispatch-support-append-r1")
OLD_MANIFEST = BASE / "input-manifest.json"
NEW_MANIFEST = BASE / "continuation-source-manifest-r1.json"
MATERIALIZATION = BASE / "materialization-report.json"
ADMISSION_OUTER = BASE / "admission-r1/report.json"
ADMISSION = BASE / "admission-r1/context-admission/report.json"
ADMISSION_JOURNAL = BASE / "admission-r1/execution-events.jsonl"
OLD_MANIFEST_PIN = {
    "bytes": 377431,
    "sha256": "2b4444656e75c8d988c2a0b2e26feb7b066f77714a1fd0ecb0fb68f6800a1d8e",
    "git_blob": "261f02c303bbf09060585c36c381a7c111e3e9db", "mode": 0o644}
NEW_MANIFEST_PIN = {
    "bytes": 389283,
    "sha256": "3c0b47a65998b6257a1e2a551c5c8a417571fc0e576f72f6c045bf4cfa328bd3",
    "git_blob": "4d6c1d7dfe09692eddf79da4404795e5bbab74e0", "mode": 0o644}
PAYLOAD_PIN = {
    "bytes": 687703,
    "sha256": "c9a5faf6f99526f84acc5797b679061828ba3046cbf7574ced946bbcd268af84",
    "git_blob": "68c7ff0aaf4545998a4e1315c0955db98131ca79"}
MATERIALIZER_PIN = {
    "bytes": 6921,
    "sha256": "5bc41783a86435ef35ea5da0d4a281c4f08ecd61be0219f7f0432ac77767014f",
    "git_blob": "943e4da812814104394047ca25766a817dceb978"}
COPY_ORIGINS = {
    "diagnostic": "/tmp/heptakernel-0095-poll0-dispatch-desktop-native-r1/stack-diagnostic-r1/report.json",
    "runtime104_extract": "/tmp/heptakernel-0095-runtime104-stack-readonly-r1/exact-stack-and-binding-extract.json"}
SIGNALS = (signal.SIGINT, signal.SIGTERM)
MAX_FILE = 64 * 1024 * 1024

def need(condition, message):
    if condition is not True:
        raise ValueError(message)

def exact(a, b):
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(exact(a[k], b[k]) for k in a)
    if type(a) in (list, tuple):
        return len(a) == len(b) and all(exact(x, y) for x, y in zip(a, b))
    return a == b

def integer(value, name, minimum=0):
    need(type(value) is int and value >= minimum, name + ": exact integer required")
    return value

def strict(raw):
    def pairs(items):
        result = {}
        for name, value in items:
            need(name not in result, "Duplicate JSON member")
            result[name] = value
        return result
    def reject(value):
        raise ValueError("Nonfinite JSON number: " + value)
    result = json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)
    def finite(value):
        if type(value) is float:
            need(math.isfinite(value), "Nonfinite JSON float")
        elif type(value) is dict:
            for child in value.values():
                finite(child)
        elif type(value) is list:
            for child in value:
                finite(child)
    finite(result)
    return result

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def canonical(value):
    path = Path(value)
    need(path.is_absolute() and str(path) == os.path.normpath(str(path)),
         "Canonical absolute path required")
    need(not any(part.startswith(".hepta-") or part in (".", "..") for part in path.parts),
         "Reserved or relative path")
    need(path.resolve(strict=False) == path, "Symlink or noncanonical path")
    for parent in reversed(path.parents):
        value = parent.lstat()
        need(stat.S_ISDIR(value.st_mode) and not stat.S_ISLNK(value.st_mode),
             "Ordinary directory parent required")
    return path

def endpoint(value):
    return {"device": str(value.st_dev), "inode": str(value.st_ino),
            "mode": value.st_mode, "bytes": value.st_size,
            "mtime_ns": str(value.st_mtime_ns), "ctime_ns": str(value.st_ctime_ns),
            "links": value.st_nlink}

def read(path):
    path = canonical(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not stat.S_ISLNK(before.st_mode),
         "Ordinary regular file required: " + str(path))
    need(before.st_nlink == 1 and 0 <= before.st_size <= MAX_FILE,
         "Single-link bounded file required: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        need(endpoint(opened) == endpoint(before), "Opened file endpoint differs")
        pieces = []
        total = 0
        while True:
            part = os.read(fd, min(1024 * 1024, MAX_FILE + 1 - total))
            if not part:
                break
            pieces.append(part)
            total += len(part)
            need(total <= MAX_FILE, "Read bound exceeded")
        ended = os.fstat(fd)
        after = path.lstat()
        need(endpoint(before) == endpoint(ended) == endpoint(after), "File changed during read")
    finally:
        os.close(fd)
    raw = b"".join(pieces)
    need(len(raw) == before.st_size, "Read length differs")
    return raw, dict(identity(raw), path=str(path), mode=stat.S_IMODE(before.st_mode)), endpoint(before)

def matches(observed, pin, label):
    need(type(pin) is dict, label + ": identity object required")
    for key in ("path", "bytes", "sha256", "git_blob", "mode"):
        if key in pin:
            need(key in observed and exact(observed[key], pin[key]), label + ": " + key + " differs")

class Frozen:
    def __init__(self):
        self.rows = {}
        self.endpoints = {}

    def take(self, path, pin=None):
        raw, row, stamp = read(path)
        if pin is not None:
            matches(row, pin, str(path))
        name = row["path"]
        if name in self.rows:
            need(exact(row, self.rows[name]) and exact(stamp, self.endpoints[name]),
                 "Previously frozen file changed: " + name)
        self.rows[name], self.endpoints[name] = row, stamp
        return raw, row

    def recheck(self):
        returned = {}
        for path in sorted(self.rows):
            _, row, stamp = read(path)
            need(exact(row, self.rows[path]) and exact(stamp, self.endpoints[path]),
                 "Frozen original changed: " + path)
            returned[path] = row
        return returned

def relative_path(value):
    need(type(value) is str, "Relative path must be text")
    path = Path(value)
    need(not path.is_absolute() and str(path) == value and
         all(part not in (".", "..") and not part.startswith(".hepta-") for part in path.parts),
         "Noncanonical or reserved relative path")
    return path

def absent(path):
    canonical(path)
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise FileExistsError("Preserve existing destination and do not retry in place: " + str(path))

def exact_artifact_names(manifest):
    expected = {str(OLD_OUTPUT / relative_path(name))
                for name in manifest["original_artifact_inventory"]} | {str(OLD_OUTPUT / "report.json")}
    actual = set()
    def visit(directory):
        with os.scandir(directory) as scan:
            entries = sorted(list(scan), key=lambda item: item.name)
        for item in entries:
            need(not item.name.startswith(".hepta-"), "Reserved artifact entry")
            value = item.stat(follow_symlinks=False)
            if stat.S_ISDIR(value.st_mode):
                visit(Path(item.path))
            else:
                need(stat.S_ISREG(value.st_mode) and not stat.S_ISLNK(value.st_mode),
                     "Nonordinary original artifact")
                actual.add(str(Path(item.path)))
    visit(OLD_OUTPUT)
    need(actual == expected, "Original 1,002-artifact exact set differs")
    return sorted(actual)

def load_payload(frozen, payload_path):
    raw, payload_id = frozen.take(payload_path, PAYLOAD_PIN)
    supplied = strict(raw)
    need(set(supplied) == {"schema", "source_publication", "manifest_text", "new_files"} and
         supplied["schema"] == "heptakernel.poll-zero-dispatch-context-append-payload.v1" and
         supplied["source_publication"] == "c98c9fbb990f3fede2437149ad8d44b4dc65c294",
         "Exact fixed append payload required")
    need(type(supplied["manifest_text"]) is str, "Manifest text must be literal UTF-8")
    manifest_raw = supplied["manifest_text"].encode("utf-8")
    matches(identity(manifest_raw), {k: v for k, v in NEW_MANIFEST_PIN.items() if k != "mode"},
            "Continuation manifest")
    manifest = strict(manifest_raw)
    need(manifest["schema"] == "heptakernel.poll-zero-dispatch-context-continuation-source.v1" and
         manifest["root"] == str(ROOT) and manifest["manifest_path"] == str(NEW_MANIFEST),
         "Continuation manifest root/schema differs")
    need(exact([manifest["file_count"], manifest["source_bytes"], manifest["new_support_file_count"],
                manifest["original_source_count"], manifest["original_artifact_count"],
                manifest["total_source_count"], manifest["total_source_bytes"]],
               [11, 326071, 7, 122, 1002, 133, 3572610]), "Fixed manifest counts differ")
    need(exact(manifest["files"], manifest["existing_unchanged_support"] + manifest["new_support_files"]) and
         len(manifest["existing_unchanged_support"]) == 4 and len(manifest["new_support_files"]) == 7,
         "Four unchanged plus seven new source roles required")
    need(type(supplied["new_files"]) is list and len(supplied["new_files"]) == 7,
         "Exactly seven new payload sources required")
    writes = []
    seen = set()
    for supplied_row, pin in zip(supplied["new_files"], manifest["new_support_files"]):
        need(type(supplied_row) is dict and type(supplied_row.get("content")) is str,
             "Literal source payload row required")
        need(exact({k: v for k, v in supplied_row.items() if k != "content"}, pin),
             "New source descriptor differs")
        path = ROOT / relative_path(pin["path"])
        need(str(path) not in seen and exact(pin["mode"], 0o644), "Duplicate new source or wrong mode")
        seen.add(str(path))
        content = supplied_row["content"].encode("utf-8")
        matches(identity(content), {k: v for k, v in pin.items() if k not in ("path", "mode")},
                str(path))
        writes.append((path, content, pin["mode"]))
    need(sum(len(content) for _, content, _ in writes) == 258946, "New seven-byte total differs")
    writes.append((NEW_MANIFEST, manifest_raw, 0o644))
    return manifest, writes, payload_id

def freeze_original(frozen, manifest):
    old_raw, old_manifest_id = frozen.take(OLD_MANIFEST, OLD_MANIFEST_PIN)
    old_manifest = strict(old_raw)
    need(old_manifest["schema"] == "heptakernel.poll-zero-dispatch-context-source-preparation.v1",
         "Original support manifest schema differs")
    need(old_manifest["root"] == str(ROOT), "Original support root differs")
    for key in ("original_source_root", "original_sources", "original_source_count",
                "original_source_bytes", "original_artifact_root", "original_artifact_count",
                "original_artifact_inventory", "original_tools", "original_interpreter", "fixed_evidence"):
        need(exact(old_manifest[key], manifest[key]), "Original manifest section changed: " + key)
    reduced_old = [{k: v for k, v in row.items() if k != "git_mode"}
                   for row in old_manifest["support_files"]]
    need(exact(reduced_old, manifest["existing_unchanged_support"]) and
         exact(old_manifest["support_file_count"], 4) and exact(old_manifest["support_bytes"], 67125),
         "Original four sources differ")
    need(manifest["original_source_root"] == str(OLD_SOURCE) and
         manifest["original_artifact_root"] == str(OLD_OUTPUT), "Original roots differ")
    original_raw, original_id = frozen.take(
        manifest["fixed_evidence"]["failed_build"]["path"],
        manifest["fixed_evidence"]["failed_build"])
    original = strict(original_raw)
    need(original["status"] == "FAIL" and original["output"] == str(OLD_OUTPUT),
         "The original primitive-stack failure must remain FAIL")
    need(exact(original["source_inputs"], manifest["original_sources"]) and
         exact(original["output_files"], manifest["original_artifact_inventory"]) and
         exact(original["tools"], manifest["original_tools"]), "Original complete inventory differs")
    need(len(original["source_inputs"]) == 122 and len(original["output_files"]) == 1002,
         "Original exact source/artifact counts differ")
    artifact_names = exact_artifact_names(manifest)
    original_frozen = {original_id["path"]: original_id}
    source_rows = {}
    for name, pin in manifest["original_sources"].items():
        path = OLD_SOURCE / relative_path(name)
        need(pin["path"] == str(path), "Original source escaped its root")
        _, row = frozen.take(path, pin)
        original_frozen[str(path)] = row
        source_rows[str(path)] = row
    for name, pin in manifest["original_artifact_inventory"].items():
        path = OLD_OUTPUT / relative_path(name)
        need(pin["path"] == str(path), "Original artifact escaped its root")
        _, original_frozen[str(path)] = frozen.take(path, pin)
    tools = list(original["tools"]["external"].values())
    for rows in original["tools"]["profiles"].values():
        tools.extend(rows.values())
    for pin in tools:
        _, row = frozen.take(pin["path"], pin)
        if row["path"] in original_frozen:
            need(exact(original_frozen[row["path"]], row), "Conflicting tool identity")
        original_frozen[row["path"]] = row
    interpreter = Path(sys.executable).resolve(strict=True)
    need(str(interpreter) == manifest["original_interpreter"]["path"], "Use the fixed original interpreter")
    _, python_id = frozen.take(interpreter, manifest["original_interpreter"])
    need(python_id["mode"] & 0o111 != 0, "Original interpreter is not executable")
    support = {}
    for pin in manifest["existing_unchanged_support"]:
        path = ROOT / relative_path(pin["path"])
        _, support[str(path)] = frozen.take(path, dict(pin, path=str(path)))
    evidence = {}
    for role, pin in manifest["fixed_evidence"].items():
        _, evidence[role] = frozen.take(pin["path"], pin)
    return {
        "old_manifest": old_manifest, "old_manifest_id": old_manifest_id,
        "original": original, "original_id": original_id,
        "original_frozen": original_frozen, "source_rows": source_rows,
        "support": support, "evidence": evidence, "python": python_id,
        "artifact_names": artifact_names}

def verify_materialization(frozen, context, manifest, expected_sha):
    raw, report_id = frozen.take(MATERIALIZATION, {"sha256": expected_sha})
    report = strict(raw)
    need(report["schema"] == "heptakernel.context-support-materialization.v1" and
         report["status"] == "PASS" and report["root"] == str(ROOT),
         "An actual completed original materialization PASS is required")
    need(exact(report["input_manifest"], {k: OLD_MANIFEST_PIN[k] for k in ("bytes", "sha256", "git_blob")}) and
         exact(report["support_file_count"], 4) and exact(report["support_bytes"], 67125) and
         exact(report["candidate_modules_imported"], []), "Original materialization contract differs")
    need("error" not in report, "Original materialization retained a failure")
    matches(report["controller"], MATERIALIZER_PIN, "Original materializer source")
    canonical(report["controller"]["path"])
    need(exact(report["python"], context["python"]), "Original materialization interpreter differs")
    before = report["inputs_before"]
    need(type(before) is dict and exact(before, report["inputs_after"]), "Original materialization after-check differs")
    expected_paths = {context["original_id"]["path"], context["python"]["path"], *COPY_ORIGINS.values()}
    need(set(before) == expected_paths, "Original materialization input set differs")
    need(exact(before[context["original_id"]["path"]], context["original_id"]) and
         exact(before[context["python"]["path"]], context["python"]), "Original materialization core inputs differ")
    for role, path in COPY_ORIGINS.items():
        row = before[path]
        matches(row, {k: manifest["fixed_evidence"][role][k] for k in ("bytes", "sha256", "git_blob")},
                "Original evidence copy source")
        need(row["path"] == path, "Original copy source path differs")
        integer(row["mode"], "Original copy source mode")
    expected_published = {
        str(OLD_MANIFEST): context["old_manifest_id"], **context["support"],
        manifest["fixed_evidence"]["diagnostic"]["path"]: context["evidence"]["diagnostic"],
        manifest["fixed_evidence"]["runtime104_extract"]["path"]: context["evidence"]["runtime104_extract"]}
    published = report["published"]
    need(type(published) is list and len(published) == 7 and
         len({row["path"] for row in published}) == 7, "Seven unique original materialization outputs required")
    need(exact({row["path"]: row for row in published}, expected_published),
         "Original materialization published bytes/modes no longer match")
    return report_id

def verify_admission_receipts(frozen, context, manifest, outer_sha, admission_sha):
    outer_raw, outer_id = frozen.take(ADMISSION_OUTER, {"sha256": outer_sha})
    admission_raw, admission_id = frozen.take(ADMISSION, {"sha256": admission_sha})
    outer, admission = strict(outer_raw), strict(admission_raw)
    need(outer["schema"] == "heptakernel.poll-zero-dispatch-context-first-file-gate.v1" and
         outer["status"] == "PASS" and outer["mode"] == "admit" and
         outer["output"] == str(ADMISSION_OUTER.parent), "Actual original admission outer PASS required")
    integer(outer["pid"], "Admission outer PID", 1)
    need(exact(outer["exit"], 0) and exact(outer["signals"], []) and
         exact(outer["pending_signals_at_cutoff"], []) and
         exact(outer.get("finalization_errors", []), []) and "error" not in outer,
         "Original admission outer has no clean terminal")
    need(outer["original_build_status"] == "FAIL" and
         exact(outer["new_kernel_image"], False) and exact(outer["default_runtime_adopted"], False),
         "Original failure/adoption scope changed")
    need(exact([outer["declared_original_artifacts"], outer["original_source_inputs"]], [1002, 122]),
         "Original outer source/artifact counts differ")
    commands = context["old_manifest"]["planned_commands"]
    selected = [row for row in commands if row["role"] == "first-file-only-context-admission"]
    need(len(selected) == 1, "Unique original admission command required")
    expected_argv = selected[0]["argv"][4:]
    need(exact(outer["argv"], expected_argv), "Original admission argv differs")
    old_outer_path = str(ROOT / "tools/run_x86_vfs_poll_zero_dispatch_context_file_gates_v1.py")
    need(exact(outer["controller"], context["support"][old_outer_path]) and
         exact(outer["python"], context["python"]), "Original admission orchestration differs")
    expected_outer_inputs = dict(context["original_frozen"], **context["support"])
    need(exact(outer["frozen_inputs_before"], expected_outer_inputs) and
         exact(outer["evidence_before"], context["evidence"]), "Original outer frozen inventory differs")
    if "frozen_inputs_after" in outer:
        need(exact(outer["frozen_inputs_after"], expected_outer_inputs), "Optional original after-inventory differs")
    need(exact(outer["admission_report"], admission_id), "Outer does not bind this exact admission report")
    imported = outer["imported_local_files"]
    need(type(imported) is list and all(type(path) is str for path in imported) and
         len(set(imported)) == len(imported) and set(imported) <= set(expected_outer_inputs) and
         str(ROOT / "tests/x86_vfs_poll_zero_v1_dispatch_stack_context.py") in imported,
         "Original admission imported an unfrozen module")
    audit = outer["execution_audit"]
    need(exact(audit["scope_completed"], True) and exact(audit["active"], False),
         "Original admission audit did not close successfully")
    for key in ("rejected_attempts", "new_subprocess_attempts", "new_subject_library_load_attempts"):
        need(exact(audit[key], 0), "Original admission audit contains a rejected execution: " + key)
    integer(audit["system_handle_loads"], "Observed process-image handle loads")
    need(type(audit["events"]) is list, "Original audit event list required")
    for index, row in enumerate(audit["events"]):
        need(exact(row["index"], index) and row["event"] == "ctypes.dlopen" and
             exact(row["allowed_system_handle"], True) and exact(row["rejected"], False) and
             type(row["arguments"]) is str and row["arguments"].startswith("(None,"),
             "Original audit event is not an allowed process-image handle")
    need(audit["system_handle_loads"] == len(audit["events"]), "Actual system-handle event count differs")
    need(audit["journal"]["path"] == str(ADMISSION_JOURNAL), "Original audit journal escaped its root")
    journal_raw, journal_id = frozen.take(ADMISSION_JOURNAL, audit["journal"])
    need(exact([strict(line) for line in journal_raw.splitlines()], audit["events"]),
         "Original audit journal differs from its saved events")

    need(admission["schema"] == "heptakernel.poll-zero-dispatch-stack-context-admission.v1" and
         admission["status"] == "ADMITTED_CONTEXT" and
         admission["output"] == str(ADMISSION.parent), "Actual original context admission required")
    need("error" not in admission and "failure_stage" not in admission,
         "Admission retained a failure")
    for key in ("new_compilers", "new_decoders", "new_subject_library_loads", "new_targets", "new_guests"):
        need(exact(admission[key], 0), "Admission execution scope differs: " + key)
    need(exact(admission["default_runtime_adopted"], False) and
         exact(admission["host_stack_precondition_established"], False) and
         exact(admission["original_failed_report_unchanged"], True),
         "Admission is not the preserved file-only context")
    expected_paths = {role: pin["path"] for role, pin in manifest["fixed_evidence"].items()}
    need(exact(admission["evidence_paths"], expected_paths) and
         exact(admission["evidence"], context["evidence"]), "Admission evidence binding differs")
    support_three = {str(ROOT / row["path"]): context["support"][str(ROOT / row["path"])]
                     for row in manifest["existing_unchanged_support"][:3]}
    need(exact(admission["source_inputs"], dict(context["source_rows"], **support_three)),
         "Admission 125-source closure differs")
    need(exact(admission["libraries"], context["original"]["libraries"]),
         "Admission uses different existing libraries")
    derived = admission["derived"]
    required_summary = {
        "status": "SAVED_CONTEXT_SUBSTITUTION_BOUND", "old_failed_build_status": "FAIL",
        "primitive_limit_bytes": 65536, "primitive_helper_unchanged": True,
        "object_count": 23, "records": 53, "relocations": 36, "public_exports": 23,
        "graph_nodes": 949, "graph_edges": 4562, "acyclic": True,
        "changed_raw_objects": 1, "body_delta": 272, "maximum_stack_bytes": 56464,
        "required_stack_bytes": 173488, "configured_stack_bytes": 262144,
        "new_kernel_image_built": False, "default_runtime_adopted": False,
        "host_stack_precondition_established": False, "fixture_execution_qualified": False,
        "full_linux_acceptance": "HOLD"}
    need(exact({key: derived[key] for key in required_summary}, required_summary),
         "Admission preserved-context summary differs")
    return {"materialized_admission_outer": outer_id, "actual_context_admission": admission_id,
            "actual_admission_journal": journal_id,
            "process_image_handles_in_prior_admission": audit["system_handle_loads"]}

class Audit:
    def __init__(self):
        self.active = True
        self.events = []

    def observe(self, name, args):
        if not self.active:
            return
        reject = (name in {"subprocess.Popen", "os.system", "os.fork", "os.forkpty",
                          "os.exec", "os.posix_spawn", "os.posix_spawnp", "pty.spawn"}
                  or name.startswith("os.spawn") or name.startswith("ctypes.") or name.startswith("socket."))
        if name == "import" and args and type(args[0]) is str:
            top = args[0].split(".", 1)[0]
            reject = reject or top not in sys.stdlib_module_names or top in {
                "ctypes", "_ctypes", "subprocess", "_posixsubprocess", "multiprocessing"}
        if reject:
            self.events.append({"index": len(self.events), "event": name, "rejected": True,
                                "arguments": repr(args), "monotonic_ns": str(time.monotonic_ns())})
            raise RuntimeError("Append-only source operation refused " + name)

def no_project_modules():
    loaded = []
    for name, module in tuple(sys.modules.items()):
        filename = getattr(module, "__file__", None)
        if type(filename) is str:
            path = Path(filename)
            if path.is_absolute() and (path.is_relative_to(ROOT) or path.is_relative_to(OLD_SOURCE)):
                loaded.append({"module": name, "path": filename})
    need(not loaded and "ctypes" not in sys.modules and "_ctypes" not in sys.modules,
         "No project or ctypes module may be imported by the append tool")
    return loaded

def save_report(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")
    temporary = path.with_name(path.name + ".next")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, path)

def write_one(path, raw, mode, record):
    canonical(path)
    record["open_attempted"] = True
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    record["created"] = True
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    returned, row, _ = read(path)
    need(returned == raw and exact(row["mode"], mode), "New complete source readback differs")
    directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return row

def support_names():
    result = set()
    def visit(directory):
        with os.scandir(directory) as iterator:
            entries = sorted(list(iterator), key=lambda item: item.name)
        for item in entries:
            need(not item.name.startswith(".hepta-"), "Reserved support entry")
            value = item.stat(follow_symlinks=False)
            if stat.S_ISDIR(value.st_mode):
                visit(Path(item.path))
            else:
                need(stat.S_ISREG(value.st_mode) and not stat.S_ISLNK(value.st_mode),
                     "Nonordinary support entry")
                result.add(str(Path(item.path).relative_to(ROOT)))
    visit(ROOT)
    return sorted(result)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", required=True)
    parser.add_argument("--self-sha256", required=True)
    parser.add_argument("--materialization-sha256", required=True)
    parser.add_argument("--admission-outer-sha256", required=True)
    parser.add_argument("--admission-sha256", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    report = {
        "schema": SCHEMA, "status": "PRECONDITION_CHECK", "pid": os.getpid(),
        "argv": list(sys.argv), "cwd": os.getcwd(), "root": str(ROOT), "output": str(OUTPUT),
        "original_materialization_launch_state": "NOT_RECONCILED_BY_THIS_TOOL",
        "original_materialization_reexecuted": False,
        "original_failed_build_status": "FAIL", "new_kernel_image": False,
        "default_runtime_adopted": False, "new_host_stack_admission": False,
        "scope": "append-seven-source-files-and-manifest-after-fixed-prior-reports",
        "started_monotonic_ns": str(time.monotonic_ns()), "signals": [],
        "pending_signals_at_cutoff": [], "finalization_errors": [],
        "append_attempts": [], "appended": [], "preconditions_completed": False}
    frozen = Frozen()
    audit = Audit()
    installed = {}
    context = None
    manifest = None
    writes = []
    failure = None
    created_output = False
    phase = "argument-check"
    def interrupted(number, frame):
        report["signals"].append({"signal": number, "phase": phase,
                                  "monotonic_ns": str(time.monotonic_ns())})
    def uncancelled():
        need(not report["signals"], "Signal observed; preserve partial output and do not retry")
    try:
        for number in SIGNALS:
            installed[number] = signal.getsignal(number)
            signal.signal(number, interrupted)
        need(sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode,
             "Use the explicit -I -S -B interpreter flags")
        for name in ("self_sha256", "materialization_sha256", "admission_outer_sha256", "admission_sha256"):
            need(re.fullmatch(r"[0-9a-f]{64}", getattr(args, name)) is not None,
                 "An actual complete SHA256 is required: " + name)
        payload_path = canonical(args.payload)
        self_path = canonical(Path(__file__).absolute())
        output = canonical(args.output)
        need(str(payload_path) == args.payload and str(output) == args.output and output == OUTPUT,
             "Fixed canonical payload/output paths required")
        for path in (self_path, payload_path):
            need(not any(path.is_relative_to(root) for root in (BASE, OLD_SOURCE, OLD_OUTPUT, OUTPUT)),
                 "Append controller and payload must remain outside protected/output roots")
        need(self_path != payload_path, "Controller and payload must be distinct")
        need(sys.argv == [str(self_path), "--payload", str(payload_path),
                          "--self-sha256", args.self_sha256,
                          "--materialization-sha256", args.materialization_sha256,
                          "--admission-outer-sha256", args.admission_outer_sha256,
                          "--admission-sha256", args.admission_sha256, "--output", str(OUTPUT)],
             "Canonical complete argv order required")
        absent(OUTPUT)
        no_project_modules()
        sys.addaudithook(audit.observe)
        phase = "freeze-source-payload"
        _, report["controller"] = frozen.take(self_path, {"sha256": args.self_sha256})
        manifest, writes, report["payload"] = load_payload(frozen, payload_path)
        for path, _, _ in writes:
            absent(path)
        phase = "verify-existing-originals"
        context = freeze_original(frozen, manifest)
        report["python"] = context["python"]
        need(support_names() == sorted(row["path"] for row in manifest["existing_unchanged_support"]),
             "Original worktree is not exactly the four existing support files")
        report["materialization_report"] = verify_materialization(
            frozen, context, manifest, args.materialization_sha256)
        report["prior_admission"] = verify_admission_receipts(
            frozen, context, manifest, args.admission_outer_sha256, args.admission_sha256)
        report["prior_report_verification_scope"] = (
            "Byte-pinned actual report and complete live inventory binding; no repeated graph/admission algorithm.")
        report["frozen_inputs_before"] = dict(frozen.rows)
        report["frozen_endpoints_before"] = dict(frozen.endpoints)
        need(exact(frozen.recheck(), report["frozen_inputs_before"]),
             "Prerequisite input changed before writing")
        need(exact_artifact_names(manifest) == context["artifact_names"],
             "Original artifact set changed before writing")
        for path, _, _ in writes:
            absent(path)
        absent(OUTPUT)
        uncancelled()
        need(not audit.events and no_project_modules() == [], "Append precondition scope is not file-only")
        report["preconditions_completed"] = True
        phase = "create-independent-append-record"
        OUTPUT.mkdir(mode=0o700)
        created_output = True
        report["status"] = "APPENDING"
        save_report(OUTPUT / "report.json", report)
        for path, raw, mode in writes:
            uncancelled()
            need((path == NEW_MANIFEST) or
                 (path.is_relative_to(ROOT) and str(path.relative_to(ROOT)) in
                  {row["path"] for row in manifest["new_support_files"]}),
                 "Destination is not one of the seven sources or the new manifest")
            record = {"index": len(report["append_attempts"]), "path": str(path),
                      "expected": dict(identity(raw), mode=mode),
                      "open_attempted": False, "created": False, "completed": False}
            report["append_attempts"].append(record)
            save_report(OUTPUT / "report.json", report)
            phase = "append-new-source" if path != NEW_MANIFEST else "append-new-manifest"
            row = write_one(path, raw, mode, record)
            record["completed"] = True
            record["observed"] = row
            report["appended"].append(row)
            save_report(OUTPUT / "report.json", report)
        phase = "verify-complete-new-support"
        need(support_names() == sorted(row["path"] for row in manifest["files"]),
             "Complete support root is not the exact eleven-file set")
        for path, raw, mode in writes:
            returned, row, _ = read(path)
            need(returned == raw and exact(row["mode"], mode), "Appended file changed")
        uncancelled()
    except BaseException as error:
        failure = error
        report["error"] = repr(error)
        report["traceback"] = traceback.format_exc()
        report["failure_phase"] = phase
    finally:
        phase = "finalization"
        try:
            signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
        except BaseException as error:
            report["finalization_errors"].append({"stage": "block-terminal-signals", "error": repr(error)})
        if report["preconditions_completed"]:
            try:
                report["frozen_inputs_after"] = frozen.recheck()
                need(exact(report["frozen_inputs_after"], report["frozen_inputs_before"]),
                     "Original prerequisite bytes/modes changed during append")
                need(exact_artifact_names(manifest) == context["artifact_names"],
                     "Original artifact inventory changed during append")
            except BaseException as error:
                report["finalization_errors"].append({"stage": "original-after-check", "error": repr(error)})
        for record in report["append_attempts"]:
            if record["created"] and not record["completed"]:
                try:
                    _, row, _ = read(record["path"])
                    record["retained_partial_file"] = row
                except BaseException as error:
                    record["retained_partial_file_error"] = repr(error)
        try:
            report["candidate_modules_imported"] = no_project_modules()
        except BaseException as error:
            report["finalization_errors"].append({"stage": "module-scope-check", "error": repr(error)})
        report["execution_audit"] = {"rejected_attempts": len(audit.events), "events": audit.events,
                                     "no_project_code_imported": report.get("candidate_modules_imported") == []}
        audit.active = False
        for number, handler in installed.items():
            try:
                signal.signal(number, handler)
            except BaseException as error:
                report["finalization_errors"].append({"stage": "restore-handler", "error": repr(error)})
        try:
            report["pending_signals_at_cutoff"] = sorted(set(signal.sigpending()) & set(SIGNALS))
            report["terminal_signal_cutoff_monotonic_ns"] = str(time.monotonic_ns())
        except BaseException as error:
            report["finalization_errors"].append({"stage": "terminal-signal-cutoff", "error": repr(error)})
        completed = (len(report["append_attempts"]) == 8 and len(report["appended"]) == 8 and
                     all(row["completed"] for row in report["append_attempts"]))
        passed = (failure is None and report["preconditions_completed"] and completed and
                  not report["finalization_errors"] and not report["signals"] and
                  not report["pending_signals_at_cutoff"] and not audit.events)
        report["status"] = "APPEND_SOURCE_BYTES_PASS" if passed else "FAIL"
        report["exit"] = 0 if passed else 1
        report["new_source_files"] = sum(row["completed"] and row["path"] != str(NEW_MANIFEST)
                                         for row in report["append_attempts"])
        report["new_manifest_files"] = sum(row["completed"] and row["path"] == str(NEW_MANIFEST)
                                           for row in report["append_attempts"])
        report["new_compiler_processes"] = 0
        report["new_decoder_processes"] = 0
        report["new_target_calls"] = 0
        report["new_subject_library_loads"] = 0
        report["new_tests"] = 0
        report["new_guest_executions"] = 0
        report["finished_monotonic_ns"] = str(time.monotonic_ns())
        report["elapsed_monotonic_ns"] = str(
            int(report["finished_monotonic_ns"]) - int(report["started_monotonic_ns"]))
        if created_output:
            try:
                save_report(OUTPUT / "report.json", report)
            except BaseException as error:
                report["status"], report["exit"] = "FAIL", 1
                report["finalization_errors"].append({"stage": "save-final-report", "error": repr(error)})
        # Independent CLI process: never restore the blocked terminal signal mask.
    # Full failure details go to the operator's raw stdout even when prerequisites
    # are missing and no output directory may be created.
    print(json.dumps(report, sort_keys=True))
    return report["exit"]

if __name__ == "__main__":
    raise SystemExit(main())
