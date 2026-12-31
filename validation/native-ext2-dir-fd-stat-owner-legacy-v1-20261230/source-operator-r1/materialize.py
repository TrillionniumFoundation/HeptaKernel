#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
"""Materialize the independent nr78 FD owner source set; never import it."""
import hashlib
import json
import os
import signal
import stat
import sys
import time
from pathlib import Path

SELF = Path("/tmp/heptakernel-0095-ext2-dir-fd-owner-legacy-source-controller-r1/materialize.py")
BASE = Path("/tmp/heptakernel-0095-ext2-dir-fd-owner-legacy-source-r1")
ROOT = BASE / "worktree"
MANIFEST_PIN = {
    "bytes": 15897,
    "sha256": "08d257e0aa87d49ea9119039f0f67a88d77d5d49fee6e8f744501e89bc2b4846",
    "git_blob": "37b5453acd94e263d3ebde59561ecb49a2a75ddd"
}
RUNNER_PIN = {
    "bytes": 50944,
    "sha256": "7e12fac4915755b2f258798ec078f9e32681b2d5d713e4a59951e198522dfa86",
    "git_blob": "744a57251a238be51744f47e8110d276fe43bced"
}
PYTHON_PIN = {
    "path": "/usr/bin/python3.12",
    "bytes": 8014048,
    "sha256": "665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a",
    "mode": 493,
}
SELECTED = (
    "compatibility/hia-link-disjoint-toolchain-lock.json",
    "compatibility/hia-link-views-toolchain-lock.json",
    "compatibility/native-ext2-dir-emit-batch-abi.json",
    "compatibility/native-ext2-dir-fd-stat-enumeration-stack-v1-abi.json",
    "compatibility/native-ext2-dir-fd-stat-owner-legacy-v1-abi.json",
    "compatibility/native-ext2-dir-fd-stat-owner-stack-v1-abi.json",
    "compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json",
    "compatibility/native-ext2-dir-legacy-emit-batch-v1-abi.json",
    "compatibility/native-ext2-dir-linear-abi.json",
    "compatibility/native-ext2-dir-owned-enumeration-abi.json",
    "compatibility/native-ext2-dir-snapshot-abi.json",
    "compatibility/native-ext2-dir-snapshot-linux-lock.json",
    "compatibility/native-linux-dirent-batch-v1-abi.json",
    "compatibility/native-linux-dirent-batch-v1-linux-source-lock.json",
    "compatibility/native-linux-dirent64-batch-linux-source-lock.json",
    "src/ext2_dir_emit_batch.hepta",
    "src/ext2_dir_fd_stat_enumeration_stack_v1.hepta",
    "src/ext2_dir_fd_stat_owner_legacy_v1.hepta",
    "src/ext2_dir_fd_stat_owner_stack_v1.hepta",
    "src/ext2_dir_fd_stat_owner_v1.hepta",
    "src/ext2_dir_legacy_emit_batch_v1.hepta",
    "src/ext2_dir_linear.hepta",
    "src/ext2_dir_owned_enumeration.hepta",
    "src/ext2_dir_snapshot.hepta",
    "src/linux_dirent64_batch.hepta",
    "src/linux_dirent_batch_v1.hepta",
    "tests/ext2_dir_fd_stat_owner_legacy_v1_reference.py",
    "tests/ext2_dir_legacy_emit_batch_v1_cases.py",
    "tests/linux_reference/dirent64_locked/arch/x86/entry/syscalls/syscall_64.tbl",
    "tests/linux_reference/dirent64_locked/fs/readdir.c",
    "tests/linux_reference/dirent64_locked/include/linux/dirent.h",
    "tests/linux_reference/dirent64_locked/include/linux/fs.h",
    "tests/linux_reference/dirent64_locked/include/linux/fs_dirent.h",
    "tests/linux_reference/dirent64_locked/include/uapi/linux/limits.h",
    "tests/linux_reference/dirent64_locked/include/uapi/linux/stat.h",
    "tests/linux_reference/dirent_batch_v1_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "tests/linux_reference/dirent_batch_v1_locked/include/uapi/asm-generic/bitsperlong.h",
    "tests/linux_reference/ext2_dir_snapshot_locked/fs/ext2/dir.c",
    "tests/linux_reference/ext2_dir_snapshot_locked/fs/ext2/ext2.h",
    "tests/linux_reference/ext2_dir_snapshot_locked/fs/fs_dirent.c",
    "tests/linux_reference/ext2_dir_snapshot_locked/include/linux/fs_dirent.h",
    "tests/test_ext2_dir_fd_stat_owner_legacy_v1_source.py",
    "tools/author_ext2_dir_emit_batch.py",
    "tools/author_ext2_dir_fd_stat_owner_legacy_v1.py",
    "tools/author_ext2_dir_legacy_emit_batch_v1.py",
)
SIGNALS = (signal.SIGINT, signal.SIGTERM)
SIGNAL_EVENTS = []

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
    need(path.is_relative_to(BASE), "Write escaped fresh nr78 FD owner source root")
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
    SIGNAL_EVENTS.append({"signal": number, "monotonic_ns": str(time.monotonic_ns())})

def boundary():
    if SIGNAL_EVENTS:
        raise InterruptedMaterialization(SIGNAL_EVENTS[0]["signal"])

def main():
    report = dict(schema="heptakernel.ext2-dir-fd-owner-legacy-source-materialization.v1",
        status="RUNNING", root=str(ROOT), payload=None,
        controller_before=None, python_before=None,
        manifest=dict(MANIFEST_PIN), runner=dict(RUNNER_PIN),
        planned_source_files=45, planned_source_bytes=1366943,
        planned_files=[], published=[], active_destination=None,
        source_imports=None, primary_error=None, finalization_errors=[],
        signals=[], signal_events=[], pending_signals_at_cutoff=[], terminal_signal_mask_blocked=False,
        source_tests_started=False, native_compiler_started=False, native_target_started=False,
        original_poll_context_accessed=False, phase="initialization",
        started_monotonic_ns=str(time.monotonic_ns()))
    old_signals = {}
    primary = None
    created = False
    try:
        for number in SIGNALS:
            old_signals[number] = signal.getsignal(number)
            signal.signal(number, interrupt)
        report["phase"] = "validate-payload-and-inputs"
        boundary()
        need(Path(__file__).resolve() == SELF, "Controller path differs")
        need(sys.argv == [str(SELF)], "Controller accepts no arguments")
        need(sys.orig_argv == [PYTHON_PIN["path"], "-I", "-S", "-B", str(SELF)],
             "Exact isolated interpreter argv required")
        need(sys.flags.isolated == 1 and sys.flags.no_site == 1 and
             sys.flags.optimize == 0 and sys.dont_write_bytecode is True,
             "Use the unoptimized -I -S -B interpreter")
        raw_payload = sys.stdin.buffer.read(2097153)
        report["payload"] = identity(raw_payload)
        boundary()
        report["payload_limit_bytes"] = 2097152
        need(len(raw_payload) <= 2097152, "Payload is too large")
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
             "Exact forty-five-file inventory required")
        need(type(payload["sources"]) is list and len(payload["sources"]) == 45,
             "Forty-five sources required")
        writes = [(BASE / "source-inputs.json", manifest_raw),
                  (BASE / "run-source-contracts.py", runner_raw)]
        for supplied, pin in zip(payload["sources"], manifest["files"]):
            boundary()
            need(type(supplied) is dict and set(supplied) == {"path", "content"},
                 "Exact source payload descriptor required")
            need(supplied["path"] == pin["path"] and type(supplied["content"]) is str,
                 "Source order or text differs")
            need(type(pin["mode"]) is int and pin["mode"] == 0o644, "Fixed source mode differs")
            raw = supplied["content"].encode("utf-8")
            verify(raw, pin)
            writes.append((ROOT / pin["path"], raw))
        need(sum(len(raw) for path, raw in writes[2:]) == 1366943,
             "Forty-five-source byte total differs")
        report["planned_files"] = [str(path) for path, raw in writes]
        python_path = Path(sys.executable).resolve()
        need(str(python_path) == PYTHON_PIN["path"], "Interpreter path differs")
        python_raw, python_before = read(python_path)
        verify(python_raw, PYTHON_PIN)
        need(python_before["mode"] == PYTHON_PIN["mode"], "Interpreter mode differs")
        report["python_before"] = python_before
        _, controller_before = read(SELF)
        report["controller_before"] = controller_before
        parents(BASE)
        need(not os.path.lexists(BASE), "Fresh independent nr78 FD owner source root required")
        report["phase"] = "create-fresh-root"
        boundary()
        creation_mask = signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)
        try:
            BASE.mkdir(mode=0o700)
            created = True
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, creation_mask)
        boundary()
        save_report(report)
        report["phase"] = "publish-verified-bytes"
        for path, raw in writes:
            boundary()
            report["active_destination"] = str(path)
            report["published"].append(publish(path, raw))
            report["active_destination"] = None
            save_report(report)
            boundary()
        _, report["python_after"] = read(python_path)
        _, report["controller_after"] = read(SELF)
        need(report["python_after"] == python_before and report["controller_after"] == controller_before,
             "Controller/interpreter changed")
        report["source_imports"] = sorted(name for name in sys.modules
            if name.startswith(("ext2_dir_", "test_ext2_dir_", "author_ext2_dir_",
                                "linux_dirent_", "test_linux_dirent_", "author_linux_dirent_", "hia_")))
        need(report["source_imports"] == [], "Project source import during byte materialization")
        boundary()
        report["source_files"] = 45
        report["source_bytes"] = 1366943
        report["status"] = "PASS"
    except BaseException as error:
        primary = error
        report["status"] = "FAIL"
        report["primary_error"] = dict(type=type(error).__name__, message=str(error),
                                      phase=report["phase"])
        if isinstance(error, InterruptedMaterialization):
            report["signals"].append(error.number)
        elif isinstance(error, KeyboardInterrupt):
            report["signals"].append(signal.SIGINT)
    finally:
        report["phase"] = "terminal-sealing"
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
        report["signal_events"] = list(SIGNAL_EVENTS)
        report["signals"] = sorted(set(report["signals"]) |
                                   {event["signal"] for event in SIGNAL_EVENTS})
        if report["signals"] or report["pending_signals_at_cutoff"] or report["finalization_errors"]:
            report["status"] = "FAIL"
        report["exit"] = 0 if report["status"] == "PASS" else 1
        report["finished_monotonic_ns"] = str(time.monotonic_ns())
        report["elapsed_monotonic_ns"] = str(
            int(report["finished_monotonic_ns"]) - int(report["started_monotonic_ns"]))
        # This one-shot process retains the terminal signal mask through exit.
        terminal_saved = False
        if created:
            try:
                save_report(report)
                terminal_saved = True
            except BaseException as error:
                report["status"] = "FAIL"
                report["exit"] = 1
                report["finalization_errors"].append(
                    dict(phase="save_report", type=type(error).__name__, message=str(error)))
        if not terminal_saved:
            try:
                # Never write a preexisting root; emit the complete sealed failure instead.
                print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False),
                      file=sys.stderr, flush=True)
            except BaseException as error:
                report["status"] = "FAIL"
                report["exit"] = 1
                report["finalization_errors"].append(
                    dict(phase="emit_unwritten_terminal", type=type(error).__name__, message=str(error)))
    try:
        print(json.dumps(dict(status=report["status"], exit=report["exit"],
            report=str(BASE / "materialization-report.json") if created else None,
            published=len(report["published"]), source_tests_started=False,
            primary_error=report["primary_error"], finalization_errors=report["finalization_errors"],
            pending_signals_at_cutoff=report["pending_signals_at_cutoff"],
            terminal_signal_mask_blocked=report["terminal_signal_mask_blocked"]),
            sort_keys=True, allow_nan=False), flush=True)
    except BaseException as error:
        report["status"] = "FAIL"
        report["exit"] = 1
        report["finalization_errors"].append(
            dict(phase="emit_summary", type=type(error).__name__, message=str(error)))
        if created:
            try:
                save_report(report)
            except BaseException as save_error:
                report["finalization_errors"].append(
                    dict(phase="save_summary_failure", type=type(save_error).__name__, message=str(save_error)))
        try:
            print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False),
                  file=sys.stderr, flush=True)
        except BaseException:
            pass
    if primary is not None:
        raise primary
    if report["finalization_errors"] or report["status"] != "PASS":
        raise RuntimeError("Materialization did not complete successfully")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
