#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check session ownership and the six Linux waitid error-path writes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_chown as ownership
import test_disk_init_futex_words as words
import test_disk_init_metadata_route as route
from test_disk_init_credential_guest import check
from build_disk_init_child_processes import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
SETPGID, SETSID, WAITID = 109, 112, 247
LOW = 0xffffffff
FIELDS = (0, 4, 8, 16, 20, 24)
DIRECT = {*ownership.DIRECT, SETPGID, SETSID, WAITID}
OPTIONS = ownership.OPTIONS
abi_checks = ownership.abi_checks


def session_cases():
    values = (0, 1, 2, 0x7fffffff, 0x80000000, LOW)
    for pid, pgid in itertools.product(values, repeat=2):
        result = -22 if (pgid or pid) >= 1 << 31 else -1 if pid <= 1 else -3
        args = (TAG | pid, TAG | pgid, MASK)
        yield SETPGID, args, result
        yield SETSID, args, -1


def status(which, pid, options):
    if options & ~0xe100000f or not options & 14:
        return -22
    if which == 0:
        return -10
    if pid >= 1 << 31:
        return -22
    if which == 1:
        return -10 if pid else -22
    if which == 2:
        return -10
    return -9 if which == 3 else -22


def wait_cases():
    flags = [*range(16), 0xe100000f, 0x01000004, LOW, *(4 | (1 << i) for i in range(32))]
    for which, pid, options in itertools.product((0, 1, 2, 3, 4, LOW),
                                                 (0, 1, 5, 0x7fffffff, 0x80000000, LOW), flags):
        yield which, pid, options, status(which, pid, options)


def output(page, at):
    for field in FIELDS:
        index = at + field
        if not 0 <= index <= 4092:
            return False
        page[index:index + 4] = bytes(4)
    return True


def wait(ns, which, pid, options, rc, *, pointer=BASE + 43):
    expected = bytearray(frames.PAGE)
    if pointer and not output(expected, pointer - BASE):
        rc = -14
    args = TAG | which, TAG | pid, pointer, TAG | options, MASK
    words.verify(ns, WAITID, args, rc, frames.PAGE, expected)


def host_checks(library):
    ns = create.sx.namespace(library)
    for nr, args, rc in session_cases():
        words.verify(ns, nr, args, rc, frames.PAGE, frames.PAGE)
    for which, pid, flags, rc in wait_cases():
        wait(ns, which, pid, flags, rc)
        wait(ns, which, pid, flags, rc, pointer=0)
    for pointer in (0, 1, MASK, BASE - 1, *range(BASE, BASE + 4097, 3),
                    *range(BASE + 4064, BASE + 4096)):
        for which, expected in ((0, -10), (3, -9), (LOW, -22)):
            wait(ns, which, 5, 4, expected, pointer=pointer)
    return dict(frames=ns.calls)


def linux_child(path):
    sys.stdout.flush()
    child = os.fork()
    if child:
        _, status = os.waitpid(child, 0)
        require(os.waitstatus_to_exitcode(status) == 0, "Linux session child")
        return
    os.setsid()
    self = os.getpid()
    require(os.getsid(0) == os.getpgrp() == self, "session leader fixture")
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long

    def raw(nr, *args):
        result = linux.syscall(nr, *map(C.c_ulong, args))
        return -C.get_errno() if result == -1 else result

    for nr, args, rc in session_cases():
        native = [TAG | self if arg & LOW == 1 else arg for arg in args]
        result = raw(nr, *native)
        require(result == rc, f"Linux {nr} {args} got {result}")
        words.verify(ns, nr, args, result, frames.PAGE, frames.PAGE)
    with tempfile.TemporaryFile() as regular:
        for which, pid, flags, rc in wait_cases():
            record = C.create_string_buffer(frames.PAGE, 4096)
            usage = C.create_string_buffer(b"\x55" * 144, 144)
            target = regular.fileno() if which == 3 and pid in (0, 1, 5) else pid
            pointer = C.addressof(record) + 43
            result = raw(WAITID, TAG | which, TAG | target, pointer, TAG | flags,
                         C.addressof(usage))
            require(result == rc, f"Linux waitid {which} {pid} {flags} got {result}")
            require(usage.raw == b"\x55" * 144, "unexpected Linux rusage write")
            args = TAG | which, TAG | pid, BASE + 43, TAG | flags, MASK
            words.verify(ns, WAITID, args, result, frames.PAGE, record.raw)
    for pointer in (0, MASK):
        for which in (0, 1, 2, 3, LOW):
            result = raw(WAITID, which, 0x7fffffff, pointer, 4, MASK)
            args = which, 0x7fffffff, pointer, 4, MASK
            words.verify(ns, WAITID, args, result, frames.PAGE, frames.PAGE)
    print(json.dumps(ns.calls), flush=True)
    os._exit(0)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    calls = [
        (SETSID, (), -1), (SETPGID, (0, 0), -1), (SETPGID, (1, 0), -1),
        (SETPGID, (1, LOW), -22), (SETPGID, (LOW, 0), -22), (SETPGID, (LOW, 1), -3),
        (SETPGID, (TAG | 2, TAG), -3), (SETSID, (), -1),
    ]
    for i, (which, pid, flags, expected) in enumerate([
            (0, LOW, 4, -10), (1, 1, 4, -10), (1, 0, 4, -22),
            (1, LOW, 4, -22), (2, 0, 4, -10), (2, LOW, 4, -22),
            (3, 0, 4, -9), (3, LOW, 4, -22), (4, 1, 4, -22),
            (0, 0, 0xe100000f, -10), (0, 0, 1, -22), (0, 0, 16, -22)]):
        at = 37 + i * 128
        output(page, at)
        args = TAG | which, TAG | pid, BASE + at, TAG | flags, BASE + 1760
        calls.append((WAITID | TAG, args, expected))
    calls.extend([
        (WAITID, (0, 0, 0, 4, MASK), -10),
        (WAITID, (0, 0, MASK, 4, MASK), -14),
        (WAITID, (4, 0, BASE + 4076, 4, 0), -14),
    ])
    output(page, 4076)
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["abi"] = abi_checks(output)
    result["host"] = host_checks(library)
    result["selector"] = route.selector_checks(library, extra=DIRECT, prctl=OPTIONS)
    matches = subprocess.check_output([sys.executable, "-I", "-S", "-B", __file__,
                                       "--linux-child", library], timeout=150)
    result["linux"] = json.loads(matches)
    if qemu:
        wrapper = qemu.resolve(strict=True)
        code, expected, count = workload()

        def execute(board):
            observed = guest.boot(output, board, wrapper, code)
            item = check(observed, expected, count)
            require(guest.observe(output, board, wrapper) == observed, "saved replay differs")
            return board, item

        with ThreadPoolExecutor(max_workers=2) as pool:
            result["boards"] = dict(pool.map(execute, ("pc", "q35")))
    (output / "child-processes-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--linux-child":
        linux_child(Path(sys.argv[2]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--compiler", type=Path, required=True)
        parser.add_argument("--disjoint", type=Path, required=True)
        parser.add_argument("--qemu", type=Path, help="also run PC and Q35")
        parser.add_argument("--output", type=Path, required=True)
        args = parser.parse_args()
        print(json.dumps(campaign(args.compiler, args.disjoint, args.qemu, args.output), sort_keys=True))
