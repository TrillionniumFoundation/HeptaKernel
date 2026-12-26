#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare single-task nice and I/O priority transitions to a Linux child."""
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

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_memfd_write as writes
import test_disk_init_metadata_route as route
from test_disk_init_credential_guest import check
from build_disk_init_priorities import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GET, SET, IOSET, IOGET = 140, 141, 251, 252
NICE, IO = 122320, 122328
LOW = 0xffffffff
abi_checks = writes.abi_checks


def prepare(ns, nice=0, io=0, *, policy=0):
    ns.ctx[NICE - 8:IO + 24] = b"previous" + struct.pack("<3Q", nice, io, policy) + b"adjacent"


def verify(ns, nr, which, who, value, rc):
    args = tuple(TAG | (v & LOW) for v in (which, who, value))
    frame = frames.registers(TAG | nr, args)
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), frames.PAGE, bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "priority frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if rc == 0 and nr in (SET, IOSET):
        if nr == SET:
            struct.pack_into("<Q", ctx, NICE, min(value & LOW, 19))
        else:
            struct.pack_into("<Q", ctx, IO, value & 0xffff)
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), frames.PAGE, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"priority {nr} {which} {who} {value} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def io_status(value):
    kind = (value >> 13) & 7
    if kind == 1:
        return -1
    if kind > 3 or (kind == 0 and value & 7):
        return -22
    return 0


def host_checks(library):
    ns = create.sx.namespace(library)
    prepare(ns)
    for nr, which, who in itertools.product((GET, SET, IOSET, IOGET), range(-1, 5),
                                           (0, 1, 2, LOW, 0x80000000)):
        scope = which - int(nr >= IOSET)
        if scope not in range(3):
            rc = -22
        elif who > (0 if scope == 2 else 1):
            rc = -3
        else:
            rc = 20 if nr == GET else 16388 if nr == IOGET and scope else 0
        verify(ns, nr, which, who, 0, rc)
    for old, request in itertools.product(range(20), (*range(-21, 24), 0x7fffffff,
                                                       0x80000000, 1 << 32)):
        prepare(ns, old)
        signed = C.c_int(request).value
        verify(ns, SET, 1, 1, request, -13 if signed < old else 0)
        nice = max(old, min(signed, 19))
        verify(ns, GET, 2, 0, MASK, 20 - nice)
        verify(ns, IOGET, 2, 1, MASK, 16384 + (nice + 20) // 5)
    for kind, hint, level in itertools.product(range(8), (0, 1, 13, 1023), range(8)):
        prepare(ns, 16, 0x6002)
        raw = (kind << 13) | (hint << 3) | level
        rc = io_status(raw)
        verify(ns, IOSET, 3, 0, raw | 0xabad0000, rc)
        prior = 0x6002 if rc else raw
        verify(ns, IOGET, 1, 1, 0, prior)
        verify(ns, IOGET, 3, 0, 0, prior if prior >= 8192 else 16391)
        verify(ns, IOSET, 9, LOW, raw, rc or -22)
        verify(ns, IOSET, 2, 7, raw, rc or -3)
    for bad in (20, 0x80000000, MASK):
        prepare(ns, bad)
        for nr in (GET, SET, IOGET, IOSET):
            verify(ns, nr, int(nr >= IOSET), 0, 0, -5)
    for bad in (1, 8192, 32768, 65536, MASK):
        prepare(ns, 0, bad)
        verify(ns, IOSET, 1, 1, 0, -5)
        verify(ns, IOGET, 1, 0, 0, -5)
    return dict(frames=ns.calls)


def linux_child(path):
    # Isolate all writes to the child and its private process group.
    sys.stdout.flush()
    pid = os.fork()
    if pid:
        _, status = os.waitpid(pid, 0)
        require(os.waitstatus_to_exitcode(status) == 0, "Linux comparison child")
        return
    os.setsid()
    require(os.getpgrp() == os.getpid(), "Linux process group")
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long

    def raw(*args):
        rc = linux.syscall(*(C.c_ulong(x) for x in args))
        return -C.get_errno() if rc == -1 else rc

    nice = 20 - raw(GET, 0, 0)
    require(0 <= nice <= 19, "expected a nonnegative child nice value")
    prepare(ns, nice, raw(IOGET, 1, 0))

    def compare(nr, scope, who, arg):
        which = scope + int(nr >= IOSET)
        actual = os.getpid() if who == 1 else who
        rc = raw(nr, TAG | (which & LOW), TAG | (actual & LOW), TAG | (arg & LOW))
        verify(ns, nr, which, who, arg, rc)

    for nr, scope, who in itertools.product((GET, SET, IOGET, IOSET), (0, 1), (0, 1)):
        compare(nr, scope, who, nice if nr == SET else 0)
    for nr, scope in itertools.product((GET, SET, IOGET, IOSET), (-1, 0, 1, 3)):
        compare(nr, scope, LOW, 0)
    for kind, hint, level in itertools.product(range(8), (0, 1, 13, 1023), range(8)):
        arg = (kind << 13) | (hint << 3) | level | 0xabad0000
        compare(IOSET, hint & 1, level & 1, arg)
        compare(IOGET, 0, 0, 0)
        compare(IOGET, 1, 1, 0)
        compare(IOSET, 1, LOW, arg)
    compare(IOSET, 0, 0, 0)
    for target in (*range(nice, 22), 0x7fffffff):
        compare(SET, target & 1, (target >> 1) & 1, target)
        compare(GET, 0, 1, 0)
        compare(GET, 1, 0, 0)
        compare(IOGET, 0, 0, 0)
        compare(IOGET, 1, 1, 0)
        compare(SET, 0, 0, -1)
    print(json.dumps(ns.calls), flush=True)
    os._exit(0)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    calls = [
        (GET, (0, 0), 20),
        (IOGET, (1, 1), 0),
        (IOGET, (2, 0), 16388),
        (SET, (1, 1, 5), 0),
        (GET, (2, 0), 15),
        (IOGET, (3, 0), 16389),
        (SET, (0, 1, 4), -13),
        (GET, (0, 1), 15),
        (IOSET, (1, 1, 0x4002), 0),
        (IOGET, (2, 1), 0x4002),
        (SET, (2, 0, 15), 0),
        (IOGET, (3, 0), 0x4002),
        (IOSET, (3, 0, 0x6007), 0),
        (IOGET, (1, 0), 0x6007),
        (IOSET, (1, 1, 0x2000), -1),
        (IOSET, (2, 2, 0x8000), -22),
        (IOGET, (2, 0), 0x6007),
        (IOSET, (2, 1, 8), 0),
        (IOGET, (1, 0), 8),
        (IOGET, (2, 0), 16391),
        (IOSET, (1, 0, 0x14003), 0),
        (IOGET, (3, 0), 0x4003),
        (IOSET, (2, 0, 0), 0),
        (IOGET, (1, 1), 0),
        (GET, (1, 2), -3),
        (GET, (2, 1), -3),
        (SET, (3, 1, 17), -22),
        (SET, (0, 0, MASK), -13),
        (SET, (0, 0, 99), 0),
        (GET, (0, 0), 1),
        (IOGET, (0, 0), -22),
        (IOGET, (1, 2), -3),
        (IOGET, (3, 0), 16391),
    ]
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
    result["selector"] = route.selector_checks(library, extra={GET, SET, IOSET, IOGET})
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
    (output / "priorities-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
