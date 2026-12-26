#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check nonblocking futex word, wake operation and timeout paths."""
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
import test_disk_init_thread_addresses as thread
import test_disk_init_metadata_route as route
from test_disk_init_credential_guest import check
from build_disk_init_futex_words import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
FUTEX, WAKE, WAIT = 202, 454, 455
LOW, PRIVATE, SIZE = 0xffffffff, 128, 2
WORD, OTHER, TIME = BASE + 12, BASE + 108, BASE + 149
DIRECT = {*thread.DIRECT, FUTEX, WAKE, WAIT}
OPTIONS = thread.OPTIONS
abi_checks = writes.abi_checks


def memory(value=21, other=0xa5ab79ff, seconds=0, nanos=0):
    page = bytearray(frames.PAGE)
    struct.pack_into("<I", page, WORD - BASE, value)
    struct.pack_into("<I", page, OTHER - BASE, other)
    struct.pack_into("<qq", page, TIME - BASE, seconds, nanos)
    return page


def verify(ns, nr, args, rc, page, expected):
    frame = frames.registers(TAG | nr, args[:3])
    for index, value in zip((5, 7, 6), args[3:]):
        frame[index] = value
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "futex frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"futex {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def encode(op, compare, operand, right=0, *, shift=False):
    return (int(shift) << 31 | op << 28 | compare << 24 |
            (operand & 4095) << 12 | (right & 4095))


def cases():
    for private, addr in itertools.product((0, PRIVATE), (WORD, WORD + 1, 0)):
        flags = SIZE | private
        wake = -22 if addr == WORD + 1 else -14 if not addr and not private else 0
        for count, bits in itertools.product((0, 1, LOW), (0, 1, 0x80000000, LOW)):
            yield FUTEX, (addr, private | 1, count, 0, 0, bits), wake
            yield FUTEX, (addr, private | 10, count, 0, 0, bits), wake if bits else -22
            yield WAKE, (addr, bits, count, flags), wake if bits else -22
        for expected, bits in itertools.product((20, 21, LOW), (0, 1, LOW)):
            status = -22 if addr == WORD + 1 else -14 if not addr else -11 if expected != 21 else -110
            yield FUTEX, (addr, private, expected, TIME, 0, bits), status
            for option in (9, 265):
                yield FUTEX, (addr, option | private, expected, TIME, 0, bits), status if bits else -22
            for clock in (0, 1, 2):
                yield WAIT, (addr, expected, bits, flags, TIME, clock), status if bits and clock != 2 else -22
    for flags in (0, 1, 3, PRIVATE, PRIVATE | 3, 256, LOW):
        yield WAKE, (WORD, 1, 1, flags), -22
        yield WAIT, (WORD, 20, 1, flags, TIME, 1), -22
    yield WAKE, (WORD, 1 << 32, 1, SIZE), -22
    yield WAIT, (WORD, 1 << 32, 1, SIZE, TIME, 0), -22
    yield WAIT, (WORD, 21, 1 << 32, SIZE, TIME, 1), -22
    yield WAIT, (WORD, 20, 1, SIZE, 0, LOW), -11
    yield WAIT, (WORD, 21, 1, SIZE, 1, 0), -14
    yield FUTEX, (WORD, 0, 21, 1, 0, 0), -14
    yield FUTEX, (WORD, 257, 1, 0, 0, 0), -38
    yield FUTEX, (WORD, 500, 1, 0, 0, 0), -38
    yield FUTEX, (WORD, 5, 1, 1, OTHER + 1, 0), -22
    yield FUTEX, (WORD, 5, 1, 1, 0, 0), -14


def operations():
    for op, compare, private in itertools.product(range(8), range(8), (0, PRIVATE)):
        for operand, shift in ((-2048, False), (-1, False), (0, False), (2047, False),
                               (1, True), (15, True), (31, True)):
            code = encode(op, compare, operand, -1, shift=shift)
            args = WORD, 5 | private, 1, 1, OTHER, code
            yield args, -38 if op > 4 or compare > 5 else 0, op, 1 << operand if shift else operand


def host_checks(library):
    ns = create.sx.namespace(library)
    page = memory()
    for nr, args, rc in cases():
        verify(ns, nr, args, rc, page, page)
    for args, rc, op, operand in operations():
        for old in (0, 1, LOW, 0x80000000, 0xa5ab79ff):
            changed = (operand, old + operand, old | operand, old & ~operand, old ^ operand)
            new = changed[op] & LOW if op < len(changed) else old
            verify(ns, FUTEX, args, rc, memory(other=old), memory(other=new))
    for ptr in range(BASE, BASE + 4096, 4):
        verify(ns, WAKE, (ptr, 1, 0, TAG | SIZE), 0, page, page)
        verify(ns, FUTEX, (ptr, TAG | 1, 1, 0, 0, 0), 0, page, page)
    for sec, nanos in ((-1, 0), (0, -1), (0, 1000000000), (1, 2), (200, 999999999)):
        page = memory(seconds=sec, nanos=nanos)
        status = -22 if sec < 0 or not 0 <= nanos < 1000000000 else -95
        verify(ns, WAIT, (WORD, 21, 1, SIZE, TIME, 1), status, page, page)
        verify(ns, FUTEX, (WORD, 0, 21, TIME, 0, 0), status, page, page)
    verify(ns, FUTEX, (WORD, 0, 21, 0, 0, 0), -95, page, page)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long

    def compare(nr, args, result, page):
        data = C.create_string_buffer(bytes(page), 4096)
        actual = list(args)
        for i in {FUTEX: (0, 3, 4), WAIT: (0, 4), WAKE: (0,)}[nr]:
            if BASE <= args[i] < BASE + 4096:
                actual[i] = C.addressof(data) + args[i] - BASE
        rc = linux.syscall(nr, *(C.c_ulong(x) for x in actual))
        status = -C.get_errno() if rc == -1 else rc
        require(status == result, f"Linux futex {nr} {args} gave {status}, expected {result}")
        verify(ns, nr, args, status, page, data.raw)

    for nr, args, result in cases():
        compare(nr, args, result, memory())
    for args, result, _, _ in operations():
        compare(FUTEX, args, result, memory())
    for sec, nanos in ((-1, 0), (0, -1), (0, 1000000000)):
        page = memory(seconds=sec, nanos=nanos)
        compare(WAIT, (WORD, 21, 1, SIZE, TIME, 1), -22, page)
        compare(FUTEX, (WORD, 0, 21, TIME, 0, 0), -22, page)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = memory(other=5)
    for address, size in ((WORD, 4), (OTHER, 4), (TIME, 8), (TIME + 8, 8)):
        off = address - BASE
        value = int.from_bytes(page[off:off + size], "little")
        if size == 8:
            code.append(f"movq ${value}, {address:#x}")
        else:
            code.append(f"movl ${value}, {address:#x}")
    calls = [
        (FUTEX, (WORD, 0, 20, 0, 0, 0), -11),
        (FUTEX, (WORD, 0, 21, TIME, 0, 0), -110),
        (FUTEX, (WORD, 137, 21, TIME, 0, 0), -22),
        (FUTEX, (WORD, 265, 21, TIME, 0, 1), -110),
        (FUTEX, (WORD, 1, 1), 0),
        (FUTEX, (WORD, 138, 2, 0, 0, 1), 0),
        (FUTEX, (WORD, 5, 1, 1, OTHER, encode(1, 0, -2)), 0),
        (WAIT, (OTHER, 3, 1, SIZE, TIME, 1), -110),
        (FUTEX, (WORD, 133, 1, 1, OTHER, encode(2, 1, 8)), 0),
        (WAIT, (OTHER, 11, 1, 130, TIME, 0), -110),
        (FUTEX, (WORD, 5, 0, 0, OTHER, encode(3, 2, 1)), 0),
        (WAIT, (OTHER, 10, 1, SIZE, TIME, 1), -110),
        (FUTEX, (WORD, 5, 1, 1, OTHER, encode(4, 3, 31, shift=True)), 0),
        (WAIT, (OTHER, 0x8000000a, 1, SIZE, TIME, 1), -110),
        (FUTEX, (WORD, 5, 1, 1, OTHER, encode(0, 4, -1)), 0),
        (WAIT, (OTHER, LOW, 1, SIZE, TIME, 0), -110),
        (FUTEX, (WORD, 5, 1, 1, OTHER, encode(1, 6, 1)), -38),
        (FUTEX, (WORD, 5, 1, 1, OTHER, encode(5, 0, 7)), -38),
        (WAIT, (OTHER, 0, 1, SIZE, TIME, 0), -110),
        (WAKE, (WORD, 1, 1, SIZE), 0),
        (WAKE, (OTHER, 1, 2, 130), 0),
        (WAKE, (OTHER, 0, 2, 130), -22),
        (WAKE, (WORD + 1, 1, 1, SIZE), -22),
        (WAKE, (0, 1, 1, SIZE), -14),
        (WAIT, (WORD, 20, 1, SIZE, TIME, 1), -11),
        (WAIT, (WORD, 21, 1, SIZE, TIME, 2), -22),
        (WAIT, (WORD, 21, 1, SIZE, BASE + 4081, 0), -14),
        (WAIT, (WORD, 21, 1, SIZE, 0, 0), -95),
    ]
    struct.pack_into("<I", page, OTHER - BASE, 0)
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
    (output / "futex-words-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
