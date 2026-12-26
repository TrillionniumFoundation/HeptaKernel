#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check resident RAM file pages against Linux memfd cachestat."""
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
import test_disk_init_accounting_ops as tasks
import test_disk_init_ofd_locks as ofd
from test_disk_init_credential_guest import check
from build_disk_init_cachestat import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
NUMBER = 451
DIRECT = {*tasks.DIRECT, NUMBER}
LOCAL = {*tasks.LOCAL, NUMBER}
OPTIONS = tasks.OPTIONS
abi_checks = tasks.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL, options=OPTIONS)


def verify(ns, fd, populated, offset=0, size=0, flags=0, src=BASE + 3, dst=BASE + 37,
           *, damaged=False, linux=None):
    nr = NUMBER
    args = (TAG | fd, src, dst, TAG | flags)
    page = bytearray(frames.PAGE)
    if BASE <= src <= BASE + 4080:
        struct.pack_into("<QQ", page, src - BASE, offset, size)
    expected = page.copy()
    if damaged:
        rc = -5
    elif fd not in (0, 1, 5, 7):
        rc = -9
    elif not BASE <= src <= BASE + 4080:
        rc = -14
    elif flags:
        rc = -22
    elif not BASE <= dst < BASE + 4096:
        rc = -14
    else:
        count = min(40, BASE + 4096 - dst)
        cached = int(populated and offset // 4096 == 0)
        expected[dst - BASE:dst - BASE + count] = struct.pack("<5Q", cached, 0, 0, 0, 0)[:count]
        rc = 0 if count == 40 else -14
    if linux:
        libc, mapping = linux
        data = C.create_string_buffer(bytes(page), len(page))

        def translate(value, length):
            if BASE <= value <= BASE + 4096 - length:
                return C.addressof(data) + value - BASE
            require(value in (0, MASK), "invalid Linux buffer")
            return value

        call = (TAG | mapping.get(fd, 0xffffffff), translate(src, 16),
                translate(dst, 40), TAG | flags)
        result = libc.syscall(NUMBER, *(C.c_ulong(q) for q in call))
        got = -C.get_errno() if result == -1 else result
        require(got == rc and data.raw == expected,
                f"Linux cachestat {args} range {(offset, size)} got {got} expected {rc}")
    frame = frames.registers(TAG | nr, args[:3])
    frame[5] = args[3]
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "cachestat frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"cachestat {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def ranges():
    return itertools.product((0, 1, 4095, 4096, 8192, MASK), (0, 1, 4096, MASK))


def host_checks(library):
    ns = create.sx.namespace(library)
    for left, right, reverse in itertools.product((0, 1, 4096), (0, 81, 4096), (False, True)):
        ofd.fixture(ns, same=False, size=left, old=right, reverse=reverse)
        for fd in (0, 1, 5, 7):
            active = (left if fd in (0, 7) else right) > 0
            for offset, size in ranges():
                verify(ns, fd, active, offset, size)
    ofd.fixture(ns, size=4096)
    for at in range(4097):
        verify(ns, 0, True, 0, 1, dst=BASE + at)
        verify(ns, 1, True, 4096, 1, src=BASE + at)
    for flags, fd in itertools.product((0, 1, 2, 0xffffffff), (1, 2, 3, 8, 0xffffffff)):
        verify(ns, fd, True, flags=flags)
        verify(ns, fd, True, flags=flags, src=MASK)
    for at in (create.GRAPH + 8, create.GRAPH + 384 + 48 + 8, create.GRAPH + 776):
        ofd.fixture(ns)
        struct.pack_into("<Q", ns.ctx, at, MASK)
        verify(ns, 0, False, damaged=True)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    left, right = os.memfd_create("cached"), os.memfd_create("empty")
    table = {0: left, 7: os.dup(left), 1: right, 5: os.dup(right)}
    try:
        for a, b in ((0, 0), (1, 0), (4096, 73), (0, 73)):
            ofd.fixture(ns, same=False, size=a, old=b)
            for fd, size in ((left, a), (right, b)):
                os.ftruncate(fd, 0)
                require(os.pwrite(fd, b"x" * size, 0) == size, "memfd setup")
            for fd in (*table, 8):
                active = (a if fd in (0, 7) else b) > 0
                for offset, length in ranges():
                    verify(ns, fd, active, offset, length, linux=(libc, table))
                for src, dst, flags in itertools.product((0, MASK, BASE + 33),
                                                          (0, MASK, BASE + 33, BASE + 37), (0, 1)):
                    verify(ns, fd, active, 0, 1, flags, src, dst, linux=(libc, table))
    finally:
        for fd in table.values():
            os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"."),
                      (32, b""), (40, b"abc")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, name, data = BASE, BASE + 8, BASE + 16, BASE + 40
    for at, offset, size in ((60, 0, 0), (80, 4095, 1), (100, 4096, 0)):
        struct.pack_into("<QQ", page, at, offset, size)
        for pos, word in ((at, offset), (at + 8, size)):
            code.extend([f"movabs ${word:#x}, %rax", f"movq %rax, {BASE + pos:#x}"])
    start, last, beyond = BASE + 60, BASE + 80, BASE + 100
    calls = [
        (2, (a, 2, 0), 0), (32, (0,), 1),
        (77, (0, 0), 0), (NUMBER, (0, start, BASE + 161, 0), 0),
        (1, (0, data, 3), 3), (NUMBER | TAG, (1 | TAG, last, BASE + 211, TAG), 0),
        (NUMBER, (0, beyond, BASE + 261, 0), 0),
        (NUMBER, (1, start, BASE + 311, 0), 0), (8, (1, 0, 1), 3),
        (NUMBER, (2, MASK, MASK, 1), -9), (NUMBER, (0, MASK, MASK, 1), -14),
        (NUMBER, (0, start, MASK, 1), -22), (NUMBER, (0, start, MASK, 0), -14),
        (NUMBER, (0, start, BASE + 4081, 0), -14),
        (77, (1, 0), 0), (NUMBER, (0, start, BASE + 361, 0), 0),
        (3, (1,), 0), (NUMBER, (1, start, BASE + 411, 0), -9),
        (87, (b,), 0), (319, (name, 2), 1), (1, (1, data, 3), 3),
        (NUMBER, (1, start, BASE + 461, 0), 0),
    ]
    for at, value in ((161, 0), (211, 1), (261, 0), (311, 1), (361, 0), (461, 1)):
        struct.pack_into("<5Q", page, at, value, 0, 0, 0, 0)
    page[4081:] = bytes([1]) + bytes(14)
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
    result["selector"] = selector_checks(library)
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
    (output / "cachestat-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
