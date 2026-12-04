#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent real Linux and PC/Q35 positional I/O observations."""
import ctypes as C
import errno
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_guest_pio import CASES, verify_linked
from test_guest_fcntl import verify_trace

MASK = (1 << 64) - 1
HIGH = 0xA5C31F4800000000
FRAMES = {"ok": 40, "pread-offset": 1, "pwrite-offset": 3, "pwrite-cursor": 3,
          "pread-generation": 1, "commit-omit-user": 1, "commit-omit-state": 5,
          "offset-overflow": 20, "range-shortcut": 23, "reply-status": 1,
          "reply-payload": 1, "stage-cursor": 1, "old-cursor": 1,
          "stage-tail": 3, "corrupt-r10": 1}
UNCHANGED = {"pread-offset", "pwrite-offset", "pwrite-cursor", "pread-generation",
             "offset-overflow", "reply-status", "reply-payload", "stage-cursor", "old-cursor", "stage-tail"}


def linux_reference(path):
    """Raw positional syscalls, real aliases and full independent byte checks."""
    if sys.platform != "linux" or os.uname().machine != "x86_64":
        raise SystemExit("raw positional reference requires Linux x86-64")
    syscall = C.CDLL(None, use_errno=True).syscall
    syscall.restype = C.c_long

    def raw(nr, *args):
        C.set_errno(0)
        result = syscall(C.c_long(nr), *(C.c_ulonglong(x & MASK) for x in args))
        return -C.get_errno() if result == -1 else result

    for fd in range(32, 36):
        if raw(72, fd, 1, 0) != -errno.EBADF:
            raise SystemExit(f"private reference descriptor {fd} is occupied")
    old_limit = resource.getrlimit(resource.RLIMIT_FSIZE)
    if old_limit[1] != resource.RLIM_INFINITY and old_limit[1] < 4096:
        raise SystemExit("reference hard file-size limit is below 4096")
    old_signal = signal.getsignal(signal.SIGXFSZ)
    user = C.create_string_buffer(b"Z" * 4096, 4096)
    records, boundary = [], []

    def mapped(fd):
        low = fd & 0xFFFFFFFF
        return (fd & ~0xFFFFFFFF) | (32 + low if low < 4 else 0xFFFFFFFF)

    def fill(value=0x5A):
        C.memset(C.addressof(user), value, 4096)

    def put(offset, data):
        C.memmove(C.addressof(user) + offset, data, len(data))

    def io(phase, nr, fd, at, count, expected, offset=0, payload=b"", pointer=None):
        before = user.raw
        address = C.addressof(user) + at if pointer is None else pointer
        current_before = raw(8, mapped(fd), 0, 1) if (fd & 0xFFFFFFFF) < 4 else None
        got = raw(nr, mapped(fd), address, count, offset)
        want = bytearray(before)
        if nr in (0, 17) and got > 0:
            assert len(payload) == got
            want[at:at + got] = payload
        if got != expected or user.raw != bytes(want):
            raise SystemExit(f"Linux positional mismatch at phase {phase}: {got}, expected {expected}")
        current_after = raw(8, mapped(fd), 0, 1) if (fd & 0xFFFFFFFF) < 4 else None
        if nr in (17, 18):
            assert current_after == current_before
        records.append({"phase": phase, "syscall": nr, "fd": fd, "count": count,
                        "offset": offset if nr in (17, 18) else None, "result": got,
                        "cursor_before": current_before, "cursor_after": current_after,
                        "read_payload_sha256": hashlib.sha256(payload).hexdigest(),
                        "full_user_page_sha256": hashlib.sha256(user.raw).hexdigest()})

    def seek(phase, fd, expected):
        got = raw(8, mapped(fd), 0, 1)
        if got != expected:
            raise SystemExit(f"Linux shared cursor mismatch at phase {phase}: {got}, expected {expected}")
        records.append({"phase": phase, "syscall": 8, "fd": fd, "offset": 0, "whence": 1, "result": got})

    try:
        with tempfile.TemporaryDirectory(prefix="hepta-guest-pio-") as tmp:
            root = Path(tmp)
            initial_a = b"abcdefghijklmnopqrstuvwxyz012345"
            initial_b = bytes((i * 17 + 3) & 255 for i in range(4096))
            for name, data in (("a", initial_a), ("b", initial_b), ("c", b"c" * 4090)):
                (root / name).write_bytes(data)
            opened = [os.open(root / "a", os.O_RDWR), os.open(root / "b", os.O_RDONLY),
                      os.open(root / "c", os.O_RDWR)]
            try:
                if max(opened) >= 32:
                    raise SystemExit("reference setup descriptors escaped the private low range")
                os.dup2(opened[0], 32); os.dup2(opened[0], 33)
                os.dup2(opened[1], 34); os.dup2(opened[2], 35)
            finally:
                for fd in opened:
                    os.close(fd)
            assert raw(8, 35, 4090, 0) == 4090
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (4096, old_limit[1]))
            io(0, 17, 0, 16, 7, 7, 5, b"fghijkl")
            seek(1, 1, 0)
            fill(); put(0, b"XYZ")
            io(2, 18, 1, 0, 3, 3, 2)
            seek(3, 0, 0)
            fill(); io(4, 0, 0, 0, 8, 8, payload=b"abXYZfgh")
            fill(); io(5, 17, 1, 256, 12, 12, 0, b"abXYZfghijkl")
            seek(6, 1, 8)
            put(0, b"PIPE"); io(7, 18, 0, 0, 4, 4, 64)
            fill(); io(8, 17, 1, 64, 64, 38, 30, b"45" + bytes(32) + b"PIPE")
            seek(9, 0, 8)
            put(0, b"zz"); io(10, 1, 1, 0, 2, 2)
            fill(); io(11, 17, 0, 16, 8, 8, 8, b"zzklmnop")
            fill(); io(12, 17, 2, 0, 16, 6, 4090, initial_b[4090:])
            io(13, 17, 2, 0, 0, 0, (1 << 63) - 1, pointer=0)
            io(14, 18, 0, 0, 0, 0, (1 << 63) - 1, pointer=0)
            io(15, 17, 0, 0, 0, -errno.EINVAL, -1, pointer=0)
            io(16, 18, 4, 0, 1, -errno.EINVAL, -1)
            io(17, 17, 4, 0, 1, -errno.EBADF, 3, pointer=MASK)
            io(18, 18, 2, 0, 1, -errno.EBADF, 1, pointer=MASK)
            io(19, 17, 0, 0, 1, -errno.EINVAL, (1 << 63) - 1)
            io(20, 18, 0, 0, 3, -errno.EINVAL, (1 << 63) - 2)
            fill(); io(24, 17, 0, 0, 8, 0, 4096)
            put(0, bytes(range(0x80, 0x88)))
            io(25, 18, 3, 0, 8, 2, 4094)
            fill(); io(26, 17, 3, 256, 16, 8, 4088, b"cc" + bytes(4) + b"\x80\x81")
            seek(27, 3, 4090)
            fill(); io(28, 0, 3, 0, 6, 6, payload=bytes(4) + b"\x80\x81")
            got = raw(18, mapped(3), C.addressof(user), 1, 4096)
            assert got == -errno.EFBIG
            boundary.append({"phase": 29, "linux_result": got, "guest_result": -errno.ENOSPC,
                             "reason": "RLIMIT_FSIZE and bounded RAM capacity have different exhaustion errors"})
            io(30, 17, 0, 0, 0, -errno.EFAULT, 0, pointer=MASK)
            io(31, 17, 0, 0, 2, 0, (1 << 63) - 3)
            fill(0x6B); io(32, 18, 0, 0, 4096, 4096, 0)
            seek(33, 1, 10)
            fill(); io(34, 17, 0, 0, 4096, 4096, 0, b"k" * 4096)
            fill(); io(35, 0, 1, 0, 3, 3, payload=b"k" * 3)
            fill(); io(36, 17, 0, 16, 4, 4, 7, b"k" * 4)
            seek(37, 0, 13)
            io(38, 18, 0, 0, 0, 0, 4096, pointer=0)
            fill(); io(39, 17, HIGH | 1, 0, 1, 1, 0, b"k")
            assert (root / "a").read_bytes() == b"k" * 4096
            assert (root / "b").read_bytes() == initial_b
            assert (root / "c").read_bytes() == b"c" * 4090 + bytes(4) + b"\x80\x81"
            assert [raw(8, fd, 0, 1) for fd in range(32, 36)] == [13, 13, 0, 4096]
            assert len(records) == 36
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, old_limit)
        signal.signal(signal.SIGXFSZ, old_signal)
        for fd in range(32, 36):
            try:
                os.close(fd)
            except OSError as exc:
                if exc.errno != errno.EBADF:
                    raise
    report = {"status": "PASS", "matching_raw_syscall_calls": len(records),
              "guest_call_count": 40, "descriptor_mapping": {str(i): 32 + i for i in range(4)},
              "temporary_file_size_limit": 4096, "process_limit_and_signal_restored": True,
              "excluded_policy_phases": [21, 22, 23], "capacity_error_policy": boundary,
              "history": records, "full_linux_acceptance": "HOLD"}
    path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return report


def main(qemu):
    os.chdir(Path(__file__).resolve().parents[1])
    build = Path("build")
    manifest = json.loads((build / "guest-pio-build-report.json").read_text())
    for filename, digest in manifest["inputs"].items():
        if hashlib.sha256(Path(filename).read_bytes()).hexdigest() != digest:
            raise SystemExit(f"build input changed after compilation: {filename}")
    for record in manifest["cases"].values():
        for obj in record["objects"].values():
            for filename, digest in ((obj["object"], obj["object_sha256"]),
                                     (obj["source"], obj["source_sha256"])):
                if hashlib.sha256(Path(filename).read_bytes()).hexdigest() != digest:
                    raise SystemExit(f"native input changed after compilation: {filename}")
    linux = linux_reference(build / "guest-pio-linux-oracle.json")
    observations = []
    for case in CASES:
        record = manifest["cases"][case]
        elf, image = Path(record["elf"]), Path(record["image"])
        if (hashlib.sha256(elf.read_bytes()).hexdigest() != record["elf_sha256"]
                or hashlib.sha256(image.read_bytes()).hexdigest() != record["image_sha256"]):
            raise SystemExit(f"image changed after native binding: {case}")
        verify_linked(elf, image, record["objects"])
        for machine in ("pc", "q35"):
            trace = build / f"guest-pio-{machine}-{case}.trace"
            command = [qemu, "-accel", "tcg", "-machine", machine, "-cpu", "max", "-m", "128M",
                       "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
                       "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", str(image),
                       "-d", "int", "-D", str(trace)]
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    timeout=15, check=False)
            log = build / f"guest-pio-{machine}-{case}.log"
            log.write_bytes(result.stdout)
            expected_exit = 45 if case == "ok" else 35
            expected_marker = (b"HIA CPL3 POSITIONAL IO CURSOR PASS" if case == "ok"
                               else b"HIA GUEST IO USER MISMATCH")
            lines = result.stdout.splitlines()
            markers = [line for line in lines if line.startswith((b"HIA CPL3 POSITIONAL IO ", b"HIA GUEST IO "))
                       and line not in (b"HIA GUEST IO FRAME ADMITTED", b"HIA GUEST IO REJECTED UNCHANGED")]
            if (result.returncode != expected_exit or markers != [expected_marker]
                    or lines.count(b"HIA GUEST IO FRAME ADMITTED") != FRAMES[case]
                    or lines.count(b"HIA GUEST IO REJECTED UNCHANGED") != int(case in UNCHANGED)):
                raise SystemExit(f"{machine}/{case}: exit {result.returncode}; serial {result.stdout!r}")
            rip = record["user_ok_rip" if case == "ok" else "user_bad_rip"]
            events = verify_trace(trace, rip)
            observations.append({"machine": machine, "case": case, "command": command,
                                 "exit_code": result.returncode, "admitted_frames": FRAMES[case],
                                 "refusal_preserved_full_state_and_user_page": case in UNCHANGED,
                                 "cpl3_events": events, "image_sha256": record["image_sha256"],
                                 "log_sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
                                 "trace_sha256": hashlib.sha256(trace.read_bytes()).hexdigest()})
            print(f"{machine}/{case}: exit {expected_exit}; frames {FRAMES[case]}; CPL3 UD2 {rip:#x}; {expected_marker.decode()}")
    report = {"status": "PASS", "scope": "single-owner bounded native pread64/pwrite64 with unchanged shared cursor through actual CPL3",
              "linux_matching_raw_syscall_calls": linux["matching_raw_syscall_calls"],
              "guest_syscall_sites": 40, "native_objects_bound_per_image": 28,
              "qemu_runs": observations, "all_target_code_hia": False, "full_linux_acceptance": "HOLD"}
    (build / "guest-pio-report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
