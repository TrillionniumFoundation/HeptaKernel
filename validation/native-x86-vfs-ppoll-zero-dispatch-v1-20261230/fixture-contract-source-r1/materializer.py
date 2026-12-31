#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
"""Materialize the independent ppoll fixture-only source set; never import it."""
import hashlib
import json
import os
import signal
import stat
import sys
import time
from pathlib import Path

SELF = Path("/tmp/heptakernel-0095-ppoll0-dispatch-source-controller-r1/materialize.py")
BASE = Path("/tmp/heptakernel-0095-ppoll0-dispatch-source-r1")
ROOT = BASE / "worktree"
MANIFEST_PIN = {
    "bytes": 3966,
    "sha256": "dda265efcde269cc024af929c1c98251958bfb157b14a87421cf5fbcbdf5c292",
    "git_blob": "dc944477830fd30a79917fd62de40d949494adcc",
}
RUNNER_PIN = {
    "bytes": 33947,
    "sha256": "863405a1bd0f4e4a370bbbf8dcb6f7dd9ac515bfb21e9ca4da1eeff2bf020673",
    "git_blob": "735f402ffcfdc876dfc17b87f3748a2c9f67a3e0",
}
PYTHON_PIN = {
    "path": "/usr/bin/python3.12",
    "bytes": 8014048,
    "sha256": "665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a",
    "mode": 493,
}
SELECTED = (
    "docs/native-x86-vfs-ppoll-zero-dispatch-v1.md",
    "tests/test_x86_vfs_ppoll_zero_v1_dispatch_cases.py",
    "tests/x86_vfs_poll_zero_v1_dispatch_cases.py",
    "tests/x86_vfs_ppoll_zero_v1_dispatch_cases.py",
)
SIGNALS = (signal.SIGINT, signal.SIGTERM)

def need(value, message):
    if value is not True:
        raise ValueError(message)

def strict(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "Duplicate JSON member")
            out[key] = value
        return out
    def reject(value):
        raise ValueError("Noninteger JSON value: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_float=reject, parse_constant=reject)

def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

def verify(raw, pin):
    observed = identity(raw)
    for field in ("bytes", "sha256", "git_blob"):
        if field in pin:
            need(type(observed[field]) is type(pin[field]) and observed[field] == pin[field],
                 "Pinned " + field + " differs")
    return observed

def parents(path):
    need(path.is_absolute() and path == path.resolve(strict=False), "Canonical absolute path required")
    need(not any(part.startswith(".hepta-") for part in path.parts), "Ordinary paths only")
    for parent in reversed(path.parents):
        need(stat.S_ISDIR(os.lstat(parent).st_mode), "Real directory parent required")

def read(path):
    path = Path(path)
    parents(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "Single ordinary file required")
        chunks = []
        while True:
            block = os.read(fd, 1048576)
            if not block:
                break
            chunks.append(block)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    key = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_nlink, row.st_size,
                       row.st_mtime_ns, row.st_ctime_ns)
    need(key(before) == key(after) == key(os.lstat(path)), "Changed file endpoint")
    raw = b"".join(chunks)
    need(len(raw) == before.st_size, "Short input read")
    return raw, dict(identity(raw), path=str(path), mode=stat.S_IMODE(before.st_mode))

def publish(path, raw):
    need(path.is_relative_to(BASE), "Write escaped fresh ppoll source root")
    path.parent.mkdir(parents=True, exist_ok=True)
    parents(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)
    actual, row = read(path)
    need(actual == raw and row["mode"] == 0o644, "Exact output readback failed")
    return row

def save_report(report):
    target = BASE / "materialization-report.json"
    temporary = BASE / "materialization-report.json.next"
    raw = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)
    os.replace(temporary, target)

class InterruptedMaterialization(BaseException):
    def __init__(self, number):
        self.number = number
        super().__init__("Received signal " + str(number))

def interrupt(number, frame):
    raise InterruptedMaterialization(number)

def main():
    need(Path(__file__).resolve() == SELF, "Controller path differs")
    need(sys.argv == [str(SELF)], "Controller accepts no arguments")
    need(sys.orig_argv == [PYTHON_PIN["path"], "-I", "-S", "-B", str(SELF)],
         "Exact isolated interpreter argv required")
    need(bool(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode),
         "Use -I -S -B")
    raw_payload = sys.stdin.buffer.read(262145)
    need(len(raw_payload) <= 262144, "Payload is too large")
    payload = strict(raw_payload)
    need(type(payload) is dict and set(payload) == {"manifest_text", "runner_text", "sources"},
         "Exact payload keys required")
    need(type(payload["manifest_text"]) is str and type(payload["runner_text"]) is str,
         "UTF-8 source text required")
    manifest_raw = payload["manifest_text"].encode("utf-8")
    runner_raw = payload["runner_text"].encode("utf-8")
    verify(manifest_raw, MANIFEST_PIN)
    verify(runner_raw, RUNNER_PIN)
    manifest = strict(manifest_raw)
    need(manifest["source_root"] == str(ROOT) and manifest["python"] == PYTHON_PIN,
         "Fixed source root/interpreter differs")
    need([row["path"] for row in manifest["files"]] == list(SELECTED),
         "Exact four-file inventory required")
    need(type(payload["sources"]) is list and len(payload["sources"]) == 4, "Four sources required")
    writes = [(BASE / "fixture-inputs.json", manifest_raw),
              (BASE / "run-fixture-contracts.py", runner_raw)]
    for supplied, pin in zip(payload["sources"], manifest["files"]):
        need(type(supplied) is dict and set(supplied) == {"path", "content"},
             "Exact source payload descriptor required")
        need(supplied["path"] == pin["path"] and type(supplied["content"]) is str,
             "Source order or text differs")
        need(type(pin["mode"]) is int and pin["mode"] == 0o644, "Fixed source mode differs")
        raw = supplied["content"].encode("utf-8")
        verify(raw, pin)
        writes.append((ROOT / pin["path"], raw))
    need(sum(len(raw) for path, raw in writes[2:]) == 53948, "Four-source byte total differs")
    python_path = Path(sys.executable).resolve()
    need(str(python_path) == PYTHON_PIN["path"], "Interpreter path differs")
    python_raw, python_before = read(python_path)
    verify(python_raw, PYTHON_PIN)
    need(python_before["mode"] == PYTHON_PIN["mode"], "Interpreter mode differs")
    _, controller_before = read(SELF)
    parents(BASE)
    need(not os.path.lexists(BASE), "Fresh independent ppoll source root required")
    report = dict(schema="heptakernel.ppoll-fixture-source-materialization.v1",
        status="RUNNING", root=str(ROOT), payload=identity(raw_payload),
        controller_before=controller_before, python_before=python_before,
        manifest=dict(MANIFEST_PIN), runner=dict(RUNNER_PIN),
        planned_files=[str(path) for path, raw in writes], published=[],
        active_destination=None, source_imports=None, primary_error=None,
        finalization_errors=[], signals=[], pending_signals_at_cutoff=[],
        terminal_signal_mask_blocked=False, source_tests_started=False,
        native_compiler_started=False, native_target_started=False,
        original_poll_context_accessed=False)
    old_signals = {number: signal.getsignal(number) for number in SIGNALS}
    primary = None
    BASE.mkdir(mode=0o700)
    try:
        for number in SIGNALS:
            signal.signal(number, interrupt)
        save_report(report)
        for path, raw in writes:
            report["active_destination"] = str(path)
            report["published"].append(publish(path, raw))
            report["active_destination"] = None
            save_report(report)
        _, report["python_after"] = read(python_path)
        _, report["controller_after"] = read(SELF)
        need(report["python_after"] == python_before and report["controller_after"] == controller_before,
             "Controller/interpreter changed")
        report["source_imports"] = sorted(name for name in sys.modules
            if name.startswith(("x86_vfs_", "test_x86_", "hia_")))
        need(report["source_imports"] == [], "Project source import during byte materialization")
        report["source_files"] = 4
        report["source_bytes"] = 53948
        report["status"] = "PASS"
    except BaseException as error:
        primary = error
        report["status"] = "FAIL"
        report["primary_error"] = dict(type=type(error).__name__, message=str(error))
        if isinstance(error, InterruptedMaterialization):
            report["signals"].append(error.number)
        elif isinstance(error, KeyboardInterrupt):
            report["signals"].append(signal.SIGINT)
    finally:
        try:
            signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
            report["terminal_signal_mask_blocked"] = True
        except BaseException as error:
            report["status"] = "FAIL"
            report["finalization_errors"].append(
                dict(phase="block_terminal_signals", type=type(error).__name__, message=str(error)))
        try:
            report["pending_signals_at_cutoff"] = sorted(set(signal.sigpending()) & set(SIGNALS))
        except BaseException as error:
            report["status"] = "FAIL"
            report["finalization_errors"].append(
                dict(phase="pending_terminal_signals", type=type(error).__name__, message=str(error)))
        for number, handler in old_signals.items():
            try:
                signal.signal(number, handler)
            except BaseException as error:
                report["status"] = "FAIL"
                report["finalization_errors"].append(
                    dict(phase="restore_signal", type=type(error).__name__, message=str(error)))
        try:
            report["pending_signals_at_cutoff"] = sorted(
                set(report["pending_signals_at_cutoff"]) | (set(signal.sigpending()) & set(SIGNALS)))
            report["terminal_signal_cutoff_monotonic_ns"] = str(time.monotonic_ns())
        except BaseException as error:
            report["status"] = "FAIL"
            report["finalization_errors"].append(
                dict(phase="terminal_signal_cutoff", type=type(error).__name__, message=str(error)))
        if report["signals"] or report["pending_signals_at_cutoff"]:
            report["status"] = "FAIL"
        # This one-shot process retains the terminal signal mask through exit.
        try:
            save_report(report)
        except BaseException as error:
            report["status"] = "FAIL"
            report["finalization_errors"].append(
                dict(phase="save_report", type=type(error).__name__, message=str(error)))
    print(json.dumps(dict(status=report["status"],
        report=str(BASE / "materialization-report.json"),
        published=len(report["published"]), source_tests_started=False,
        primary_error=report["primary_error"], finalization_errors=report["finalization_errors"],
        pending_signals_at_cutoff=report["pending_signals_at_cutoff"],
        terminal_signal_mask_blocked=report["terminal_signal_mask_blocked"]),
        sort_keys=True, allow_nan=False), flush=True)
    if primary is not None:
        raise primary
    if report["finalization_errors"] or report["status"] != "PASS":
        raise RuntimeError("Materialization did not complete successfully")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
