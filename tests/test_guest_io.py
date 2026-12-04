#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Linux and actual PC/Q35 observations for staged native I/O."""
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
from build_guest_io import CASES, verify_linked
from test_guest_fcntl import verify_trace

MASK = (1 << 64) - 1
HIGH = 0xA5C31F4800000000
FRAMES = {"ok": 43, "ram-cursor": 3, "ram-omit-write": 3, "copy-noop": 1,
          "commit-omit-user": 4, "commit-omit-state": 4, "range-shortcut": 10,
          "route-permission": 15, "reply-status": 3, "reply-count": 3,
          "reply-payload": 4, "stage-tail": 3, "stage-cursor": 3, "omit-r12-restore": 1}
UNCHANGED = {"ram-cursor", "ram-omit-write", "copy-noop", "reply-status", "reply-count",
             "reply-payload", "stage-tail", "stage-cursor"}


def linux_reference(path):
    """Compare real syscalls, bytes and alias cursors on a private Linux OFD set.

    Linux RLIMIT_FSIZE supplies a real 4096-byte partial-write boundary. The
    subsequent Linux EFBIG differs from this RAM object's ENOSPC and is recorded
    separately, never counted as matching. Whole-page preflight/count ceilings
    are explicit fixture policy and are excluded from Linux parity counts.
    """
    if sys.platform != "linux" or os.uname().machine != "x86_64":
        raise SystemExit("raw syscall reference requires Linux x86-64")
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

    def io(phase, nr, fd, offset, count, expected, payload=b"", pointer=None):
        before = user.raw
        address = (C.addressof(user) + offset) if pointer is None else pointer
        got = raw(nr, mapped(fd), address, count)
        want = bytearray(before)
        if nr == 0 and got > 0:
            assert len(payload) == got
            want[offset:offset + got] = payload
        if got != expected or user.raw != bytes(want):
            raise SystemExit(f"Linux I/O mismatch at guest phase {phase}: {got}, expected {expected}")
        records.append({"phase": phase, "syscall": nr, "fd": fd, "count": count,
                        "result": got, "read_payload_sha256": hashlib.sha256(payload).hexdigest(),
                        "full_user_page_sha256": hashlib.sha256(user.raw).hexdigest()})

    def seek(phase, fd, offset, whence, expected):
        got = raw(8, mapped(fd), offset, whence)
        if got != expected:
            raise SystemExit(f"Linux seek mismatch at guest phase {phase}: {got}, expected {expected}")
        records.append({"phase": phase, "syscall": 8, "fd": fd, "offset": offset,
                        "whence": whence, "result": got})

    try:
        with tempfile.TemporaryDirectory(prefix="hepta-guest-io-") as tmp:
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
            io(0, 0, 0, 0, 0, 0, pointer=0)
            io(1, 1, 1, 0, 0, 0, pointer=0)
            put(0, b"HELLO")
            io(2, 1, 0, 0, 5, 5)
            fill(); io(3, 0, 1, 16, 7, 7, b"fghijkl")
            seek(4, 1, 0, 0, 0)
            fill(); io(5, 0, HIGH | 0, 32, 8, 8, b"HELLOfgh")
            fill(); io(6, 0, 1, 256, 32, 24, b"ijklmnopqrstuvwxyz012345")
            fill(); io(7, 0, 0, 0, 16, 0)
            io(13, 0, 4, 0, 1, -errno.EBADF, pointer=MASK)
            io(14, 1, 2, 0, 1, -errno.EBADF, pointer=MASK)
            io(15, 0, 0xFFFFFFFF, 0, 0, -errno.EBADF, pointer=MASK)
            assert raw(999, 0, 0, 0) == -errno.ENOSYS
            records.append({"phase": 16, "syscall": 999, "result": -errno.ENOSYS})
            io(17, 0, 2, 0, 4096, 4096, initial_b)
            io(18, 0, 2, 4095, 1, 0)
            fill(); io(19, 0, 3, 4090, 6, 0)
            put(0, bytes(range(0x80, 0x90)))
            io(20, 1, 3, 0, 16, 6)
            got = raw(1, mapped(3), C.addressof(user), 1)
            assert got == -errno.EFBIG
            boundary.append({"phase": 21, "linux_result": got, "guest_result": -errno.ENOSPC,
                             "reason": "RLIMIT_FSIZE is a different exhaustion policy from bounded RAM capacity"})
            io(22, 1, 3, 0, 0, 0, pointer=0)
            seek(23, 3, 4088, 0, 4088)
            fill(); io(24, 0, 3, 256, 16, 8, b"cc" + bytes(range(0x80, 0x86)))
            seek(25, 1, 64, 0, 64)
            put(4095, b"X"); io(26, 1, 0, 4095, 1, 1)
            seek(27, 0, 30, 0, 30)
            fill(); io(28, 0, 1, 64, 64, 35, b"45" + bytes(32) + b"X")
            io(29, 0, 0, 0, 0, 0)
            seek(30, 0, 0, 1, 65)
            seek(31, 0, -1, 0, -errno.EINVAL)
            seek(32, 4, 0, 0, -errno.EBADF)
            seek(33, 0, 0, 5, -errno.EINVAL)
            fill(0x6B); io(36, 1, 0, 0, 4096, 4031)
            seek(37, 1, 64, 0, 64)
            fill(); io(38, 0, 0, 0, 4096, 4032, b"X" + b"k" * 4031)
            io(39, 0, 0, 0, 0, -errno.EFAULT, pointer=MASK)
            seek(41, 0, 0, 2, 4096)
            io(42, 0, 1, 4095, 1, 0)
            expected_a = b"HELLO" + initial_a[5:] + bytes(32) + b"X" + b"k" * 4031
            expected_c = b"c" * 4090 + bytes(range(0x80, 0x86))
            assert (root / "a").read_bytes() == expected_a
            assert (root / "b").read_bytes() == initial_b
            assert (root / "c").read_bytes() == expected_c
            assert [raw(8, fd, 0, 1) for fd in range(32, 36)] == [4096] * 4
            assert len(records) == 34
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
              "guest_call_count": 43, "descriptor_mapping": {str(i): 32 + i for i in range(4)},
              "temporary_file_size_limit": 4096, "process_limit_and_signal_restored": True,
              "excluded_policy_phases": [8, 9, 10, 11, 12, 34, 35, 40],
              "capacity_error_policy": boundary, "history": records,
              "full_linux_acceptance": "HOLD"}
    path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return report


def main(qemu):
    os.chdir(Path(__file__).resolve().parents[1])
    build = Path("build")
    manifest = json.loads((build / "guest-io-build-report.json").read_text())
    for filename, digest in manifest["inputs"].items():
        if hashlib.sha256(Path(filename).read_bytes()).hexdigest() != digest:
            raise SystemExit(f"build input changed after compilation: {filename}")
    for record in manifest["cases"].values():
        for obj in record["objects"].values():
            for filename, digest in ((obj["object"], obj["object_sha256"]),
                                     (obj["source"], obj["source_sha256"])):
                if hashlib.sha256(Path(filename).read_bytes()).hexdigest() != digest:
                    raise SystemExit(f"native input changed after compilation: {filename}")
    linux = linux_reference(build / "guest-io-linux-oracle.json")
    observations = []
    for case in CASES:
        record = manifest["cases"][case]
        elf, image = Path(record["elf"]), Path(record["image"])
        if (hashlib.sha256(elf.read_bytes()).hexdigest() != record["elf_sha256"]
                or hashlib.sha256(image.read_bytes()).hexdigest() != record["image_sha256"]):
            raise SystemExit(f"image changed after native binding: {case}")
        verify_linked(elf, image, record["objects"])
        for machine in ("pc", "q35"):
            trace = build / f"guest-io-{machine}-{case}.trace"
            command = [qemu, "-accel", "tcg", "-machine", machine, "-cpu", "max", "-m", "128M",
                       "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
                       "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", str(image),
                       "-d", "int", "-D", str(trace)]
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    timeout=15, check=False)
            log = build / f"guest-io-{machine}-{case}.log"
            log.write_bytes(result.stdout)
            expected_exit = 45 if case == "ok" else 35
            expected_marker = (b"HIA CPL3 VARIABLE IO ALIASES BOUNDS PASS" if case == "ok"
                               else b"HIA GUEST IO USER MISMATCH")
            lines = result.stdout.splitlines()
            markers = [line for line in lines if line.startswith((b"HIA CPL3 VARIABLE IO ", b"HIA GUEST IO "))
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
    report = {"status": "PASS", "scope": "single-owner bounded staged native RAM read/write through actual CPL3",
              "linux_matching_raw_syscall_calls": linux["matching_raw_syscall_calls"],
              "guest_syscall_sites": 43, "native_objects_bound_per_image": 25,
              "qemu_runs": observations, "all_target_code_hia": False, "full_linux_acceptance": "HOLD"}
    (build / "guest-io-report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
