#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe actual CPL3 FD lifecycle and independent Linux exec inheritance."""
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_guest_fd_exec import CASES, verify_linked

HIGH = 0xA5C31F4800000000
MASK = (1 << 64) - 1


def raw_syscall():
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long

    def raw(nr, *args):
        ctypes.set_errno(0)
        result = syscall(ctypes.c_long(nr), *(ctypes.c_ulonglong(arg & MASK) for arg in args))
        return -ctypes.get_errno() if result == -1 else result

    return raw


def mapped_fd(value):
    low = value & 0xFFFFFFFF
    return (value & ~0xFFFFFFFF) | (32 + low if low <= 4 else low)


class LinuxHistory:
    """Guest fd 0..3 maps to exclusively owned Linux descriptors 32..35."""
    def __init__(self, first_phase):
        self.first_phase = first_phase
        self.records = []
        self.raw = raw_syscall()

    def append(self, record):
        record["phase"] = self.first_phase + len(self.records)
        self.records.append(record)

    def fcntl(self, fd, command, arg, expected):
        mapped_arg = arg
        if command & 0xFFFFFFFF in (0, 1030):
            low = arg & 0xFFFFFFFF
            if low < 0x80000000:
                mapped_arg = (arg & ~0xFFFFFFFF) | (32 + low)
        got = self.raw(72, mapped_fd(fd), command, mapped_arg)
        if got >= 0 and command & 0xFFFFFFFF in (0, 1030):
            got -= 32
        if got != expected:
            raise AssertionError(f"Linux fcntl mismatch: {(fd, command, arg, expected, got)}")
        self.append({"syscall": 72, "fd": fd, "command": command, "argument": arg, "result": got})

    def dup(self, nr, fd, target, flags, expected):
        got = self.raw(nr, mapped_fd(fd), mapped_fd(target), flags)
        if got >= 0:
            got -= 32
        if got != expected:
            raise AssertionError(f"Linux dup mismatch: {(nr, fd, target, flags, expected, got)}")
        self.append({"syscall": nr, "fd": fd, "target": target, "flags": flags, "result": got})

    def close(self, fd, ignored_a, ignored_b, expected):
        got = self.raw(3, mapped_fd(fd), ignored_a, ignored_b)
        if got != expected:
            raise AssertionError(f"Linux close mismatch: {(fd, expected, got)}")
        self.append({"syscall": 3, "fd": fd, "ignored_a": ignored_a,
                     "ignored_b": ignored_b, "result": got})

    def read(self, fd, expected):
        buffer = ctypes.create_string_buffer(b"ZZZZ", 4)
        got = self.raw(0, mapped_fd(fd), ctypes.addressof(buffer), 1)
        wanted = expected + b"Z" * (4 - len(expected))
        if got != len(expected) or buffer.raw != wanted:
            raise AssertionError(f"Linux shared-cursor copy mismatch: {(fd, got, buffer.raw, wanted)}")
        self.append({"syscall": 0, "fd": fd, "count": 1, "result": got,
                     "payload": expected.hex(), "destination_after": buffer.raw.hex()})


def linux_exec_child():
    """Runs only after a genuine subprocess exec; no simulated sweep/close."""
    history = LinuxHistory(25)
    history.fcntl(0, 1, 0, -errno.EBADF)
    history.fcntl(1, 1, 0, -errno.EBADF)
    history.fcntl(2, 1, 0, 0)
    history.fcntl(3, 1, 0, 0)
    history.read(2, b"c")
    history.read(3, b"V")
    history.dup(33, 2, 0, 0, 0)
    history.fcntl(0, 1, 0, 0)
    history.read(0, b"")
    history.close(2, 0, 0, 0)
    history.fcntl(2, 1, 0, -errno.EBADF)
    cursors = [os.lseek(32, 0, os.SEEK_CUR), os.lseek(35, 0, os.SEEK_CUR)]
    if cursors != [3, 2]:
        raise AssertionError(f"post-exec OFD cursors differ: {cursors}")
    print(json.dumps({"status": "PASS", "pid": os.getpid(), "history": history.records,
                      "shared_cursors": cursors, "closed_at_exec": [32, 33],
                      "survived_exec": [34, 35]}, sort_keys=True))


def linux_reference(path):
    if sys.platform != "linux" or os.uname().machine != "x86_64":
        raise SystemExit("the independent raw syscall oracle requires Linux x86-64")
    history = LinuxHistory(0)
    for fd in range(32, 36):
        if history.raw(72, fd, 1, 0) != -errno.EBADF:
            raise SystemExit(f"oracle descriptor {fd} is occupied; refusing to overwrite it")
    old_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    if old_limit[0] < 36 or old_limit[1] < 36:
        raise SystemExit("oracle requires room for its private descriptor range 32..35")
    child_command = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()), "--linux-exec-child"]
    try:
        with tempfile.TemporaryFile() as a, tempfile.TemporaryFile() as b:
            if max(a.fileno(), b.fileno()) >= 32:
                raise SystemExit("oracle temporary files escaped the low descriptor region")
            a.write(b"abc")
            a.seek(0)
            b.write(b"UV")
            b.seek(0)
            os.dup2(a.fileno(), 32, inheritable=True)
            os.dup2(b.fileno(), 35, inheritable=True)
            if history.raw(72, 32, fcntl.F_SETFD, 1) != 0:
                raise AssertionError("could not establish source FD_CLOEXEC")
            resource.setrlimit(resource.RLIMIT_NOFILE, (36, old_limit[1]))
            history.fcntl(0, 1, 0, 1)
            history.dup(33, HIGH | 0, HIGH | 1, HIGH, 1)
            history.fcntl(1, 1, 0, 0)
            history.dup(33, 1, 1, 0, 1)
            history.dup(292, 0, 0, 0, -errno.EINVAL)
            history.dup(292, 0xFFFFFFFF, 1, 1, -errno.EINVAL)
            history.dup(292, 0xFFFFFFFF, 1, 0, -errno.EBADF)
            history.dup(33, 0, 4, 0, -errno.EBADF)
            history.dup(292, 3, 2, 0x80000, 2)
            history.fcntl(2, 1, 0, 1)
            history.read(1, b"a")
            history.read(2, b"U")
            history.dup(33, 0, 2, 0, 2)
            history.fcntl(2, 1, 0, 0)
            history.read(2, b"b")
            history.close(HIGH | 1, HIGH, HIGH, 0)
            history.fcntl(1, 1, 0, -errno.EBADF)
            history.fcntl(0, 1030, 1, 1)
            history.fcntl(1, 1, 0, 1)
            history.close(1, 0, 0, 0)
            history.dup(292, 3, 1, 0x80000, 1)
            history.fcntl(1, 1, 0, 1)
            history.dup(33, 0, 2, 0, 2)
            history.fcntl(0, 1, 0, 1)
            if len(history.records) != 24:
                raise AssertionError("stage-A Linux history length differs")
            before_flags = [history.raw(72, fd, 1, 0) for fd in range(32, 36)]
            before_cursors = [os.lseek(32, 0, os.SEEK_CUR), os.lseek(35, 0, os.SEEK_CUR)]
            if before_flags != [1, 1, 0, 0] or before_cursors != [2, 1]:
                raise AssertionError(f"wrong pre-exec descriptor state: {(before_flags, before_cursors)}")
            result = subprocess.run(child_command, close_fds=False, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=15, check=False)
            if result.returncode != 0:
                raise AssertionError(f"actual exec child failed: {result.returncode} {result.stderr!r}")
            child = json.loads(result.stdout)
            parent_cursors = [os.lseek(32, 0, os.SEEK_CUR), os.lseek(35, 0, os.SEEK_CUR)]
            parent_flags = [history.raw(72, fd, 1, 0) for fd in range(32, 36)]
            if (child["status"] != "PASS" or child["pid"] == os.getpid()
                    or len(child["history"]) != 11 or parent_cursors != [3, 2]
                    or parent_flags != [1, 1, 0, 0]):
                raise AssertionError("actual exec inheritance or shared parent OFD cursor differs")
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, old_limit)
        for fd in range(32, 36):
            try:
                os.close(fd)
            except OSError as exc:
                if exc.errno != errno.EBADF:
                    raise
    records = history.records + child["history"]
    if [record["phase"] for record in records] != [*range(24), *range(25, 36)]:
        raise AssertionError("Linux operation order differs from the actual guest images")
    report = {"status": "PASS", "matched_raw_syscall_calls": len(records),
              "actual_execs": 1, "close_fds": False, "child_command": child_command,
              "test_opcode_without_linux_counterpart": "0x7ff0",
              "descriptor_mapping": {str(i): 32 + i for i in range(4)},
              "temporary_soft_rlimit": 36, "rlimit_restored": True,
              "pre_exec_flags": before_flags, "pre_exec_cursors": before_cursors,
              "parent_post_exec_flags": parent_flags, "parent_post_exec_cursors": parent_cursors,
              "child": child, "history": records}
    path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return report


def verify_trace(path, expected_rip):
    events = []
    for line in path.read_bytes().splitlines():
        match = re.match(rb"\s*\d+: v=([0-9a-f]+) .*cpl=3 IP=([0-9a-f]+):([0-9a-f]+) ", line)
        if match:
            events.append((int(match[1], 16), int(match[2], 16), int(match[3], 16)))
    expected = [] if expected_rip is None else [(6, 0x43, expected_rip)]
    if events != expected:
        raise AssertionError(f"{path}: unexpected actual CPL3 completion/failure: {events!r}")
    return events


def file_sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main(qemu):
    os.chdir(Path(__file__).resolve().parents[1])
    build = Path("build")
    manifest = json.loads((build / "guest-fd-exec-build-report.json").read_text())
    for filename, digest in manifest["inputs"].items():
        if file_sha(filename) != digest:
            raise AssertionError(f"build input changed after compilation: {filename}")
    for record in manifest["cases"].values():
        for obj in record["objects"].values():
            for filename, digest in ((obj["object"], obj["object_sha256"]),
                                     (obj["source"], obj["source_sha256"])):
                if file_sha(filename) != digest:
                    raise AssertionError(f"native input changed after compilation: {filename}")
    linux = linux_reference(build / "guest-fd-exec-linux-oracle.json")
    frames = {"ok": 36, "dup3-cloexec": 10, "close-flags": 16, "skip-close": 25,
              "wrong-release": 25, "copy-noop": 11, "fill-noop": 0,
              "omit-sweep": 25, "return-old": 25, "late-tag": 25,
              "short-reply": 25, "wrong-survivor": 30, "omit-r12-restore": 1}
    user_failures = {"dup3-cloexec", "copy-noop", "return-old", "wrong-survivor", "omit-r12-restore"}
    prefix = b"HIA GUEST FD EXEC "
    observations = []
    for case in CASES:
        record = manifest["cases"][case]
        elf, image = Path(record["elf"]), Path(record["image"])
        if file_sha(elf) != record["elf_sha256"] or file_sha(image) != record["image_sha256"]:
            raise AssertionError(f"image changed after native binding: {case}")
        if verify_linked(elf, image, record["objects"]) != {
                key: record[key] for key in ("native_objects_bound", "stage_a_syscall_sites",
                                            "stage_a_user_bytes", "stage_a_bad_rip")}:
            raise AssertionError(f"linked observations differ: {case}")
        if case == "ok":
            terminal = b"HIA CPL3 FD TABLE ELF TRANSITION PASS"
            rip = manifest["second_elf"]["user_ok_rip"]
        elif case in user_failures:
            terminal = prefix + b"USER MISMATCH"
            rip = (manifest["second_elf"]["user_bad_rip"] if case == "wrong-survivor"
                   else record["stage_a_bad_rip"])
        else:
            terminal = prefix + (b"ELF MISMATCH" if case == "fill-noop" else
                                  b"SWEEP REFUSED INTACT" if case in ("late-tag", "short-reply") else
                                  b"STATE MISMATCH")
            rip = None
        expected_markers = []
        if case != "fill-noop":
            expected_markers.append(prefix + b"ELF MATERIALIZED")
        if case in ("ok", "return-old", "wrong-survivor"):
            expected_markers.append(prefix + b"RELEASE LIST PASS")
        if case in ("ok", "wrong-survivor"):
            expected_markers.append(prefix + b"ELF B ENTERED")
        expected_markers.append(terminal)
        for machine in ("pc", "q35"):
            trace = build / f"guest-fd-exec-{machine}-{case}.trace"
            command = [qemu, "-accel", "tcg", "-machine", machine, "-cpu", "max", "-m", "128M",
                       "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
                       "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", str(image),
                       "-d", "int", "-D", str(trace)]
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    timeout=15, check=False)
            log = build / f"guest-fd-exec-{machine}-{case}.log"
            log.write_bytes(result.stdout)
            expected_exit = 45 if case == "ok" else 35
            lines = result.stdout.splitlines()
            markers = [line for line in lines if line.startswith((prefix, b"HIA CPL3 FD TABLE "))
                       and line != prefix + b"FRAME ADMITTED"]
            if (result.returncode != expected_exit or markers != expected_markers
                    or lines.count(prefix + b"FRAME ADMITTED") != frames[case]):
                raise AssertionError(f"{machine}/{case}: exit {result.returncode}; serial {result.stdout!r}")
            events = verify_trace(trace, rip)
            observations.append({"machine": machine, "case": case, "command": command,
                                 "exit_code": result.returncode, "admitted_frames": frames[case],
                                 "cpl3_events": events, "image_sha256": record["image_sha256"],
                                 "log_sha256": file_sha(log), "trace_sha256": file_sha(trace),
                                 "observed_markers": [marker.decode() for marker in markers]})
            where = "kernel refusal" if rip is None else f"CPL3 UD2 {rip:#x}"
            print(f"{machine}/{case}: exit {expected_exit}; frames {frames[case]}; {where}; {terminal.decode()}")
    report = {"status": "PASS", "scope": "single-owner native FD lifecycle and controlled distinct ELF transition",
              "linux_matched_raw_syscall_calls": linux["matched_raw_syscall_calls"],
              "linux_actual_execs": linux["actual_execs"], "qemu_runs": observations,
              "test_transition_opcode": "0x7ff0", "second_elf": manifest["second_elf"],
              "native_objects_per_image": 29, "all_target_code_hia": False,
              "general_linux_execve": False, "ofd_reclamation": False,
              "full_linux_acceptance": "HOLD"}
    (build / "guest-fd-exec-report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--linux-exec-child":
        linux_exec_child()
    else:
        main(sys.argv[1])
