#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent native x86-64 Linux register-width oracle for F_DUPFD."""
import ctypes
import errno
import json
import os
import platform
import resource

# Pinned Linux x86-64 syscall_64.tbl and include/uapi/asm-generic/fcntl.h.
SYS_FCNTL, F_DUPFD, F_GETFD = 72, 0, 1
UPPER = 0xA5C31F4800000000
FIRST, LIMIT = 32, 36


def main():
    if (platform.system(), platform.machine(), ctypes.sizeof(ctypes.c_long)) != ("Linux", "x86_64", 8):
        raise RuntimeError("requires native x86-64 Linux LP64")
    call = ctypes.CDLL(None, use_errno=True).syscall
    call.restype = ctypes.c_long
    call.argtypes = (ctypes.c_long, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    records = []

    def check(label, fd, command, arg, expected, wanted_errno=0):
        ctypes.set_errno(0)
        got = call(SYS_FCNTL, fd, command, arg)
        err = ctypes.get_errno()
        assert (got, err) == (expected, wanted_errno), (label, got, err)
        records.append([label, got, err])
        return got

    original = resource.getrlimit(resource.RLIMIT_NOFILE)
    if original[0] < LIMIT:
        raise RuntimeError("baseline process limit is too small")
    fd = os.memfd_create("hepta-fcntl-oracle", os.MFD_CLOEXEC)
    owned = set()
    try:
        assert fd < FIRST
        for candidate in range(FIRST, LIMIT):
            try:
                os.fstat(candidate)
            except OSError as e:
                assert e.errno == errno.EBADF
            else:
                raise RuntimeError("comparison range is not private and free")
        resource.setrlimit(resource.RLIMIT_NOFILE, (LIMIT, original[1]))
        os.write(fd, b"ab")
        os.lseek(fd, 0, os.SEEK_SET)
        for label, fdarg, cmdarg, minarg in (
            ("low-words", fd, F_DUPFD, FIRST),
            ("fd-upper-bits", UPPER | fd, F_DUPFD, FIRST),
            ("cmd-upper-bits", fd, UPPER | F_DUPFD, FIRST),
            ("minimum-upper-bits", fd, F_DUPFD, UPPER | FIRST),
            ("all-upper-bits", UPPER | fd, UPPER | F_DUPFD, UPPER | FIRST),
        ):
            n = check(label, fdarg, cmdarg, minarg, FIRST)
            owned.add(n)
            assert os.fstat(n) == os.fstat(fd)
            assert check(label + "-flags", n, F_GETFD, 0, 0) == 0
            os.close(n)
            owned.remove(n)
        for label, fdarg, cmdarg, arg, error in (
            ("negative-low-minimum", fd, F_DUPFD, UPPER | 0xFFFFFFFF, errno.EINVAL),
            ("signed-minimum-boundary", fd, F_DUPFD, 0x80000000, errno.EINVAL),
            ("limit-minimum", fd, F_DUPFD, LIMIT, errno.EINVAL),
            ("unknown-command", fd, UPPER | 0x7FFFFFFF, FIRST, errno.EINVAL),
            ("bad-fd-and-bad-minimum", UPPER | 0xFFFFFFFF, F_DUPFD, UPPER | 0xFFFFFFFF, errno.EBADF),
            ("bad-fd-and-unknown-command", UPPER | 0xFFFFFFFF, UPPER | 0x7FFFFFFF, FIRST, errno.EBADF),
        ):
            check(label, fdarg, cmdarg, arg, -1, error)

        for n in range(FIRST, LIMIT):
            owned.add(check("next-lowest", fd, F_DUPFD, FIRST, n))
        check("full-suffix", fd, F_DUPFD, UPPER | FIRST, -1, errno.EMFILE)
        assert os.read(fd, 1) == b"a" and os.read(FIRST, 1) == b"b"
        os.close(FIRST + 1)
        owned.remove(FIRST + 1)
        owned.add(check("reopen-lowest", UPPER | fd, UPPER | F_DUPFD, UPPER | FIRST, FIRST + 1))
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, original)
        for n in owned:
            os.close(n)
        os.close(fd)
    print(json.dumps({"status": "HOST_LINUX_RAW_FCNTL_PASS", "syscall": SYS_FCNTL,
                      "kernel": platform.release(), "cases": records,
                      "heptakernel_guest_executed": False}, sort_keys=True))


if __name__ == "__main__":
    main()
