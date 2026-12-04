#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Linux syscall and PC/Q35 fcntl composition observations."""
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
from build_guest_fcntl import CASES, verify_linked

HIGH = 0xA5C31F4800000000
MASK = (1 << 64) - 1


def linux_reference(path):
    """Use actual raw x86-64 syscalls; a private 32..35 range maps guest 0..3."""
    if sys.platform != "linux" or os.uname().machine != "x86_64":
        raise SystemExit("the independent raw syscall oracle requires Linux x86-64")
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long

    def raw(nr, *args):
        ctypes.set_errno(0)
        result = syscall(ctypes.c_long(nr), *(ctypes.c_ulonglong(arg & MASK) for arg in args))
        return -ctypes.get_errno() if result == -1 else result

    for fd in range(32, 36):
        if raw(72, fd, fcntl.F_GETFD, 0) != -errno.EBADF:
            raise SystemExit(f"oracle descriptor {fd} is occupied; refusing to overwrite it")
    old_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    if old_limit[0] < 36 or old_limit[1] < 36:
        raise SystemExit("oracle requires room for the private descriptor range 32..35")
    records = []

    def mapped_fd(value):
        low = value & 0xFFFFFFFF
        return (value & ~0xFFFFFFFF) | (32 + low if low < 4 else low)

    def check_fcntl(fd, command, arg, expected):
        low_command = command & 0xFFFFFFFF
        mapped_arg = arg
        if low_command in (0, 1030) and (arg & 0xFFFFFFFF) < 0x80000000:
            mapped_arg = (arg & ~0xFFFFFFFF) | (32 + (arg & 0xFFFFFFFF))
        got = raw(72, mapped_fd(fd), command, mapped_arg)
        if got >= 0 and low_command in (0, 1030):
            got -= 32
        if got != expected:
            raise SystemExit(f"Linux fcntl disagreement: {(fd, command, arg, expected, got)}")
        records.append({"syscall": 72, "fd": fd, "command": command,
                        "argument": arg, "result": got})

    def check_close(fd, expected):
        got = raw(3, mapped_fd(fd))
        if got != expected:
            raise SystemExit(f"Linux close disagreement: {(fd, expected, got)}")
        records.append({"syscall": 3, "fd": fd, "result": got})

    def check_read(fd, expected):
        buffer = ctypes.create_string_buffer(b"ZZZZ", 4)
        got = raw(0, mapped_fd(fd), ctypes.addressof(buffer), 1)
        want = expected + b"Z" * (4 - len(expected))
        if got != len(expected) or buffer.raw != want:
            raise SystemExit(f"Linux shared-cursor read disagreement: {(fd, got, buffer.raw)}")
        records.append({"syscall": 0, "fd": fd, "result": got, "payload": expected.hex()})

    try:
        with tempfile.TemporaryFile() as a, tempfile.TemporaryFile() as b:
            if a.fileno() >= 32 or b.fileno() >= 32:
                raise SystemExit("oracle temporary files escaped the low descriptor region")
            a.write(b"abc"); a.seek(0)
            b.write(b"UV"); b.seek(0)
            os.dup2(a.fileno(), 32, inheritable=True)
            os.dup2(b.fileno(), 35, inheritable=True)
            if raw(72, 32, fcntl.F_SETFD, 1) != 0:
                raise SystemExit("could not establish source FD_CLOEXEC")
            resource.setrlimit(resource.RLIMIT_NOFILE, (36, old_limit[1]))
            check_fcntl(HIGH | 0, HIGH | 1, HIGH, 1)
            check_fcntl(0, 2, 0, 0)
            check_fcntl(0, 1, 0, 0)
            check_fcntl(HIGH | 0, HIGH | 2, HIGH | 3, 0)
            check_fcntl(0, 1, 0, 1)
            check_fcntl(HIGH | 0, HIGH, HIGH, 1)
            check_fcntl(1, 1, 0, 0)
            check_fcntl(0, 1, 0, 1)
            check_fcntl(HIGH | 0, HIGH | 1030, HIGH | 1, 2)
            check_fcntl(2, 1, 0, 1)
            check_fcntl(1, 2, 1, 0)
            check_fcntl(1, 1, 0, 1)
            check_fcntl(2, 2, 2, 0)
            check_fcntl(2, 1, 0, 0)
            check_fcntl(0, 1, 0, 1)
            check_fcntl(0, 0, 0, -errno.EMFILE)
            check_fcntl(0, 0x7FFFFFFF, 0, -errno.EINVAL)
            check_fcntl(0xFFFFFFFF, 0x7FFFFFFF, 0, -errno.EBADF)
            check_fcntl(0, 0, 4, -errno.EINVAL)
            check_fcntl(0, 0, 0xFFFFFFFF, -errno.EINVAL)
            check_read(1, b"a")
            check_read(2, b"b")
            check_close(1, 0)
            check_fcntl(1, 1, 0, -errno.EBADF)
            check_fcntl(2, 1030, 0, 1)
            check_fcntl(1, 1, 0, 1)
            check_fcntl(2, 1, 0, 0)
            check_read(1, b"c")
            check_read(0, b"")
            check_read(3, b"U")
            check_close(1, 0)
            check_close(1, -errno.EBADF)
            if raw(999, 0, 0, 0) != -errno.ENOSYS:
                raise SystemExit("unexpected host syscall 999 implementation")
            records.append({"syscall": 999, "result": -errno.ENOSYS})
            check_fcntl(0, 1, 0, 1)
            if len(records) != 34 or (os.lseek(32, 0, os.SEEK_CUR), os.lseek(35, 0, os.SEEK_CUR)) != (3, 1):
                raise SystemExit("Linux history length or independent shared cursor disagrees")
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, old_limit)
        for fd in range(32, 36):
            try:
                os.close(fd)
            except OSError as exc:
                if exc.errno != errno.EBADF:
                    raise
    report = {"status": "PASS", "raw_syscall_calls": len(records),
              "descriptor_mapping": {str(i): 32 + i for i in range(4)},
              "temporary_soft_rlimit": 36, "rlimit_restored": True, "history": records}
    path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return report


def verify_trace(path, expected_rip):
    events = []
    for line in path.read_bytes().splitlines():
        match = re.match(rb"\s*\d+: v=([0-9a-f]+) .*cpl=3 IP=([0-9a-f]+):([0-9a-f]+) ", line)
        if match:
            events.append((int(match[1], 16), int(match[2], 16), int(match[3], 16)))
    if events != [(6, 0x43, expected_rip)]:
        raise SystemExit(f"{path}: wrong actual CPL3 completion/failure: {events!r}")
    return events


def main(qemu):
    os.chdir(Path(__file__).resolve().parents[1])
    build = Path("build")
    manifest = json.loads((build / "guest-fcntl-build-report.json").read_text())
    for filename, digest in manifest["inputs"].items():
        if hashlib.sha256(Path(filename).read_bytes()).hexdigest() != digest:
            raise SystemExit(f"build input changed after compilation: {filename}")
    for record in manifest["cases"].values():
        for obj in record["objects"].values():
            for filename, digest in ((obj["object"], obj["object_sha256"]),
                                     (obj["source"], obj["source_sha256"])):
                if hashlib.sha256(Path(filename).read_bytes()).hexdigest() != digest:
                    raise SystemExit(f"native input changed after compilation: {filename}")
    linux = linux_reference(build / "guest-fcntl-linux-oracle.json")
    frames = {"ok": 34, "clear-cloexec": 10, "omit-sidecar-tag": 7,
              "wrong-ebadf": 18, "skip-lowest": 6, "cursor-not-advanced": 22,
              "omit-r12-restore": 1}
    observations = []
    for case in CASES:
        record = manifest["cases"][case]
        elf, image = Path(record["elf"]), Path(record["image"])
        if (hashlib.sha256(elf.read_bytes()).hexdigest() != record["elf_sha256"]
                or hashlib.sha256(image.read_bytes()).hexdigest() != record["image_sha256"]):
            raise SystemExit(f"image changed after native binding: {case}")
        verify_linked(elf, image, record["objects"])
        for machine in ("pc", "q35"):
            trace = build / f"guest-fcntl-{machine}-{case}.trace"
            command = [qemu, "-accel", "tcg", "-machine", machine, "-cpu", "max", "-m", "128M",
                       "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
                       "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", str(image),
                       "-d", "int", "-D", str(trace)]
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    timeout=15, check=False)
            log = build / f"guest-fcntl-{machine}-{case}.log"
            log.write_bytes(result.stdout)
            expected_exit = 45 if case == "ok" else 35
            expected_marker = (b"HIA CPL3 FCNTL FLAGS ALIASES REUSE PASS" if case == "ok"
                               else b"HIA GUEST FCNTL USER MISMATCH")
            lines = result.stdout.splitlines()
            markers = [line for line in lines if line.startswith((b"HIA CPL3 FCNTL ", b"HIA GUEST FCNTL "))
                       and line != b"HIA GUEST FCNTL FRAME ADMITTED"]
            if (result.returncode != expected_exit or markers != [expected_marker]
                    or lines.count(b"HIA GUEST FCNTL FRAME ADMITTED") != frames[case]):
                raise SystemExit(f"{machine}/{case}: exit {result.returncode}; serial {result.stdout!r}")
            rip = record["user_ok_rip" if case == "ok" else "user_bad_rip"]
            events = verify_trace(trace, rip)
            observations.append({"machine": machine, "case": case, "command": command,
                                 "exit_code": result.returncode, "admitted_frames": frames[case],
                                 "cpl3_events": events, "image_sha256": record["image_sha256"],
                                 "log_sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
                                 "trace_sha256": hashlib.sha256(trace.read_bytes()).hexdigest()})
            print(f"{machine}/{case}: exit {expected_exit}; frames {frames[case]}; CPL3 UD2 {rip:#x}; {expected_marker.decode()}")
    report = {"status": "PASS", "scope": "single-owner fixed-table raw fcntl, alias reads, legacy close and reuse",
              "linux_raw_syscall_calls": linux["raw_syscall_calls"], "qemu_runs": observations,
              "all_target_code_hia": False, "full_linux_acceptance": "HOLD"}
    (build / "guest-fcntl-report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
