#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare RLIMIT_MEMLOCK mutations and enforcement with Linux."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import mmap
import os
import resource
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_process_ops as tasks
import test_disk_init_page_locks as locks
import test_disk_init_kcmp as comparison
from test_disk_init_credential_guest import check
from build_disk_init_memlock_limit import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GET, SET, PR, STATE = 97, 160, 302, 122768
MLOCK, MUNLOCK, MLOCK2 = locks.MLOCK, locks.MUNLOCK, locks.MLOCK2
SOFT, HARD, MEMLOCK, LOW = STATE, STATE + 8, 8, 0xffffffff
SRC, OUT = BASE + 13, BASE + 61
DIRECT = {*comparison.DIRECT, GET, SET, PR}
OPTIONS = comparison.OPTIONS
abi_checks = comparison.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def prepare(ns, soft=4096, hard=4096):
    struct.pack_into("<2Q", ns.ctx, STATE, 4096 - soft, 4096 - hard)
    struct.pack_into("<Q", ns.ctx, locks.STATE, 0)


def limits(ctx):
    a, b = struct.unpack_from("<2Q", ctx, STATE)
    return 4096 - a, 4096 - b


def apply(nr, args, page, ctx):
    soft, hard = limits(ctx)
    if nr in (MLOCK, MLOCK2, MUNLOCK):
        addr, size, flags = args
        if nr == MLOCK2 and flags & 0xfffffffe:
            return -22
        held, = struct.unpack_from("<Q", ctx, locks.STATE)
        if nr != MUNLOCK:
            if not 0 <= soft <= hard <= 4096:
                return -5
            if not soft:
                return -1
            if (size or held or addr & 4095) and soft < 4096:
                return -12
        if size or addr & 4095:
            mode = 0 if nr == MUNLOCK else 2 if nr == MLOCK2 and flags & 1 else 1
            struct.pack_into("<Q", ctx, locks.STATE, mode)
        return 0
    if nr == PR:
        pid, kind, src, out = args
    else:
        pid, kind = 0, args[0]
        src, out = (args[1], 0) if nr == SET else (0, args[1])
    write = nr == SET or src != 0
    kind &= LOW
    if write and not BASE <= src <= BASE + 4080:
        return -14
    if pid & LOW not in (0, 1):
        return -3
    if kind >= 16:
        return -22
    if kind == MEMLOCK and not 0 <= soft <= hard <= 4096:
        return -5
    if write:
        new, ceiling = struct.unpack_from("<2Q", page, src - BASE)
        if new > ceiling:
            return -22
        if kind != MEMLOCK:
            return -95
        if ceiling > hard:
            return -1
        struct.pack_into("<2Q", ctx, STATE, 4096 - new, 4096 - ceiling)
    elif kind == 7:
        soft = hard = 8
    elif kind != MEMLOCK:
        return -95
    if nr == SET or nr == PR and not out:
        return 0
    offset = out - BASE
    if not 0 <= offset < 4096 or kind == 7 and offset > 4080:
        return -14
    count = min(4096 - offset, 16)
    page[offset:offset + count] = struct.pack("<2Q", soft, hard)[:count]
    return 0 if count == 16 else -14


def verify(ns, nr, args, pair=None, linux=None):
    page = bytearray(frames.PAGE)
    if pair is not None:
        src = args[1] if nr == SET else args[2]
        if BASE <= src <= BASE + 4080:
            struct.pack_into("<2Q", page, src - BASE, *pair)
    expected = bytearray(page)
    ctx = bytearray(ns.ctx)
    rc = apply(nr, args, expected, ctx)
    if linux:
        got, actual = linux(nr, args, page)
        require((got, actual) == (rc, expected), f"Linux {nr} {args} {pair} got {got} wanted {rc}")
    frame = frames.registers(TAG | nr, args[:3])
    if nr == PR:
        frame[5] = args[3]
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ns.ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "memlock frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"memlock {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def vectors():
    for value in (4096, 4095, 1, 0, 4096):
        yield SET, (TAG | MEMLOCK, SRC, MASK), (value, 4096)
        yield GET, (MEMLOCK, OUT, MASK), None
        for nr, length, flags in ((MLOCK, 4096, 0), (MLOCK2, 4096, 1), (MLOCK2, 4096, 2),
                                  (MLOCK, 0, 0), (MUNLOCK, 4096, 0), (MLOCK, 1, 0),
                                  (MUNLOCK, 4096, 0)):
            yield nr, (BASE, length, flags), None
        if value == 4096:
            yield MLOCK, (BASE, 4096, 0), None
    yield MUNLOCK, (BASE, 4096, 0), None
    for target, pair in itertools.product(
            (0, MASK, SRC, OUT, SRC + 1, SRC - 4),
            ((1, 4096), (4096, 4096), (4097, 4096), (0, 4097))):
        yield PR, (1 | TAG, TAG | MEMLOCK, SRC, target), pair
        yield GET, (MEMLOCK, OUT, MASK), None
    for pid, kind, ptr in itertools.product((0, MASK), (MEMLOCK, 16, MASK), (0, MASK, SRC)):
        yield PR, (pid, kind, ptr, OUT), (1, 4096)
    for pair in ((128, 1024), (0, 4096), (2048, 1024), (0, 0), (1, 1)):
        yield PR, (0, MEMLOCK, SRC, OUT), pair
        yield GET, (MEMLOCK, OUT, MASK), None
    yield SET, (MEMLOCK, 0, MASK), None
    yield GET, (MEMLOCK, 0, MASK), None


def host_checks(library):
    ns = create.sx.namespace(library)
    prepare(ns)
    for vector in vectors():
        verify(ns, *vector)
    for offset in range(4097):
        prepare(ns)
        verify(ns, PR, (1, MEMLOCK, BASE + offset, OUT), (1023, 2048))
        verify(ns, GET, (MEMLOCK, BASE + offset, 0))
    for soft, hard in itertools.product((0, 1, 4095, 4096), repeat=2):
        prepare(ns, soft, hard)
        verify(ns, SET, (MEMLOCK, SRC, 0), (1, 4096))
        verify(ns, MLOCK, (BASE, 1, 0))
        verify(ns, PR, (1, MEMLOCK, SRC, MASK), (0, 0))
    for kind in range(17):
        prepare(ns)
        verify(ns, GET, (kind, OUT, 0))
        verify(ns, PR, (1, kind, SRC, OUT), (8, 8))
        verify(ns, PR, (1, kind, SRC, OUT), (9, 8))
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    prepare(ns)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    resource.setrlimit(resource.RLIMIT_MEMLOCK, (4096, 4096))
    with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as page:
        address = C.addressof(C.c_char.from_buffer(page))

        def call(nr, args, data):
            page[:] = data
            pointers = (2, 3) if nr == PR else (1,) if nr in (GET, SET) else (0,)
            raw = [C.c_ulong(address + a - BASE if i in pointers and BASE <= a < BASE + 4096 else a)
                   for i, a in enumerate(args)]
            if nr == PR and args[0] & LOW == 1:
                raw[0] = C.c_ulong(TAG | os.getpid())
            result = linux.syscall(nr, *raw)
            return (-C.get_errno() if result == -1 else result), page[:]

        for vector in vectors():
            verify(ns, *vector, linux=call)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for i, pair in enumerate(((1, 4096), (4096, 4096), (0, 4096), (0, 0), (2, 1))):
        for j, word in enumerate(pair):
            offset = 17 + 16 * i + 8 * j
            struct.pack_into("<Q", page, offset, word)
            code.append(f"movq ${word}, {BASE + offset:#x}")
    low, full, off, drop, bad = [BASE + 17 + i * 16 for i in range(5)]
    cases = [
        (GET, (8, BASE + 101, 0)), (SET, (8, low, 0)), (MLOCK, (BASE, 1, 0)),
        (PR, (0, 8, full, BASE + 131)), (MLOCK2, (BASE, 1, 1)),
        (PR, (1, 8, off, MASK)), (GET, (8, BASE + 161, 0)), (MLOCK, (BASE, 1, 0)),
        (MUNLOCK, (BASE, 4096, 0)), (SET, (8, bad, 0)), (PR, (0, 8, full, 0)),
        (PR, (TAG | 1, TAG | 8, drop, drop)), (SET, (8, full, 0)), (MLOCK, (BASE, 1, 0)),
        (PR, (0, 8, 0, BASE + 191)), (GET, (7, BASE + 221, 0)), (PR, (1, 7, full, 0)),
        (SET, (16, MASK, 0)), (GET, (8, BASE + 4087, 0)), (SET, (8, 0, 0)),
    ]
    ctx = bytearray(frames.CONTEXT)
    calls = [(nr | TAG, args, apply(nr, args, page, ctx)) for nr, args in cases]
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
    (output / "memlock-limit-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
