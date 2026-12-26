#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seal the task's transfer page and compare Linux mapping guards."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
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
import test_disk_init_ustat as parent
from test_disk_init_credential_guest import check
from build_disk_init_memory_seal import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
SEAL, PROTECT, KEYED, REMAP, UNMAP = 462, 10, 329, 25, 11
PAGE, STATE, TOP = 4096, 122746, (1 << 47) - 4096
DIRECT = {*parent.DIRECT, SEAL, PROTECT, KEYED, REMAP, UNMAP}
LOCAL = {*parent.LOCAL, SEAL, PROTECT, KEYED, REMAP, UNMAP}
OPTIONS = parent.OPTIONS
abi_checks = parent.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL, options=OPTIONS)


def oracle(nr, addr, length, arg, option, state):
    if state not in (0, 1):
        return -5
    if addr % PAGE:
        return -22
    rounded = (length + PAGE - 1) // PAGE * PAGE
    end = addr + rounded
    if nr == SEAL:
        if arg or end > MASK:
            return -22
        return 0 if not length or (addr == BASE and length <= PAGE) else -12
    if nr == UNMAP:
        if not length or end > TOP:
            return -22
        if addr <= BASE < end and state:
            return -1
        return 0 if (addr, rounded) == (BASE + PAGE, PAGE) else -95
    if nr == REMAP:
        if option not in (0, 1, 3, 5, 7) or not 0 < arg <= TOP:
            return -22
        if option > 1:
            return -95
        if addr != BASE:
            return -14
        if state:
            return -1
        if not length:
            return -22
        return BASE if length <= PAGE and arg <= PAGE else -95
    if arg & 0x3000000 == 0x3000000:
        return -22
    if not length:
        return 0
    if end > MASK:
        return -12
    if arg > 15 or (nr == KEYED and option & 0xffffffff != 0xffffffff):
        return -22
    if addr != BASE:
        return -12
    if state:
        return -1
    if length > PAGE:
        return -12
    return 0 if arg & 7 == 3 else -95


def verify(ns, nr, addr=BASE, length=PAGE, arg=0, option=0, *, linux=None):
    args = (addr, length, arg, option, 0)
    page = bytearray(frames.PAGE)
    expected = page.copy()
    rc = oracle(nr, *args[:4], ns.ctx[STATE])
    if linux:
        libc, target = linux
        real = (target + addr - BASE, *args[1:])
        result = libc.syscall(nr, *(C.c_ulong(q) for q in real))
        got = -C.get_errno() if result == -1 else result
        if nr == REMAP and got == target:
            got = BASE
        require(got == rc, f"Linux {nr} {args} got {got} expected {rc}")
        require(C.string_at(target, PAGE) == frames.PAGE, "Linux changed page bytes")
    frame = frames.registers(TAG | nr, args[:3])
    frame[5], frame[7] = args[3:]
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "memory_seal frame rejected")
    if nr == SEAL and length and rc == 0:
        ctx[STATE] = 1
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"memory_seal {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    ns.ctx[STATE - 1:STATE + 2] = b"\x7f\0\xee"
    for offset in range(4097):
        verify(ns, SEAL, BASE + offset, 1)
    for state, addr, length in itertools.product(
            (0, 1, 2), (0, BASE - PAGE, BASE, BASE + PAGE, TOP, MASK & -PAGE),
            (0, 1, 4095, PAGE, PAGE + 1, TOP, MASK)):
        for nr in (SEAL, UNMAP):
            for arg in (0, 1, TAG, MASK):
                ns.ctx[STATE] = state
                verify(ns, nr, addr, length, arg)
        for flags, new in itertools.product((0, 1, 2, 3, 4, 7, 8), (0, 1, PAGE, PAGE + 1, MASK)):
            ns.ctx[STATE] = state
            verify(ns, REMAP, addr, length, new, flags)
        for prot in (0, 1, 3, 7, 11, 15, 16, 1 << 24, 3 << 24, MASK):
            ns.ctx[STATE] = state
            verify(ns, PROTECT, addr, length, prot)
            for key in (0, 1, 16, 0xffffffff, MASK):
                verify(ns, KEYED, addr, length, prot, key)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    ns.ctx[STATE] = 0
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    # Only the comparison child owns this pair of pages.
    target = libc.syscall(9, None, C.c_ulong(2 * PAGE), 3, 0x22, -1, C.c_ulong(0))
    require(target > 0, "anonymous map")
    C.memmove(target, frames.PAGE, PAGE)
    require(libc.syscall(UNMAP, C.c_ulong(target + PAGE), C.c_ulong(PAGE)) == 0, "hole")
    linux = (libc, target)
    for sealed in (False, True):
        for flags, length in itertools.product((1, 2, TAG, MASK), (0, 1, PAGE, PAGE + 1)):
            verify(ns, SEAL, BASE, length, flags, linux=linux)
        for offset in range(1, 64):
            verify(ns, SEAL, BASE + offset, PAGE, linux=linux)
        for length in (0, 1, 2, 511, PAGE - 1, PAGE):
            verify(ns, PROTECT, BASE, length, 3, linux=linux)
            verify(ns, KEYED, BASE, length, 3, MASK, linux=linux)
            verify(ns, KEYED, BASE, length, 3, 16, linux=linux)
            if length:
                for new, flags in itertools.product((1, PAGE - 1, PAGE), (0, 1)):
                    verify(ns, REMAP, BASE, length, new, flags, linux=linux)
                if sealed:
                    verify(ns, UNMAP, BASE, length, linux=linux)
                    verify(ns, PROTECT, BASE, length, 1, linux=linux)
        for nr in (PROTECT, SEAL):
            verify(ns, nr, BASE + PAGE, PAGE, linux=linux)
        verify(ns, SEAL, BASE, 0, linux=linux)
        verify(ns, SEAL, BASE, PAGE + 1, linux=linux)
        verify(ns, SEAL, BASE, MASK, linux=linux)
        verify(ns, REMAP, BASE, PAGE, 0, linux=linux)
        verify(ns, SEAL, BASE, 1, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    hole = BASE + PAGE
    calls = [
        (SEAL | TAG, (BASE + 1, 0, 0), -22), (SEAL, (BASE, 1, TAG), -22),
        (SEAL, (BASE, 0, 0), 0), (SEAL, (BASE, MASK, 0), -22),
        (SEAL, (BASE, PAGE + 1, 0), -12), (PROTECT, (BASE, 1, 3), 0),
        (KEYED, (BASE, PAGE, 3, MASK), 0), (KEYED, (BASE, PAGE, 3, 0), -22),
        (PROTECT, (BASE, PAGE, 1), -95), (REMAP, (BASE, 1, PAGE, 1), BASE),
        (REMAP, (BASE, PAGE, PAGE + 1, 0), -95), (UNMAP, (hole, PAGE), 0),
        (UNMAP, (BASE, 0), -22), (UNMAP, (BASE, PAGE), -95),
        (SEAL, (BASE, 1, 0), 0), (PROTECT, (BASE, 1, 3), -1),
        (KEYED, (BASE, PAGE, 1, MASK), -1), (KEYED, (BASE, PAGE, 1, 42), -22),
        (REMAP, (BASE, 1, PAGE, 1), -1), (UNMAP, (BASE, PAGE), -1),
        (UNMAP, (BASE - PAGE, PAGE + 1), -1), (SEAL, (BASE, PAGE, 0), 0),
        (SEAL, (hole, 1, 0), -12), (UNMAP, (hole, PAGE), 0),
        (PROTECT, (BASE, 0, 1), 0), (PROTECT, (BASE, PAGE, 3), -1),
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
    (output / "memory_seal-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
