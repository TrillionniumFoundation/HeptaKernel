#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare user-page locks, invalidation and discard against Linux."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import mmap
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
import test_disk_init_resident_pages as pages
import test_disk_init_madvise as advice
from test_disk_init_credential_guest import check
from build_disk_init_page_locks import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
MLOCK, MUNLOCK, MLOCK2, STATE = 149, 150, 325, 122728
DIRECT = {*advice.DIRECT, MLOCK, MUNLOCK, MLOCK2}
OPTIONS = advice.OPTIONS
abi_checks = tasks.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def prepare(ns, state=0):
    ns.ctx[STATE:STATE + 16] = struct.pack("<Q", state) + b"adjacent"


def verify(ns, nr, args, rc, after=None, native=None):
    page = frames.PAGE
    reset = nr == advice.MADVISE and args[1] and rc == 0 and args[2] in (4, 24)
    expected = bytes(4096) if reset else page
    if native is not None:
        require(native == (rc, expected), f"Linux {nr} {args} got {native[0]} wanted {rc}")
    frame = frames.registers(TAG | nr, args)
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "page-lock frame rejected")
    if after is not None:
        struct.pack_into("<Q", ctx, STATE, after)
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"page-lock {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def vectors():
    for (nr, arg), (offset, length) in itertools.product(
            ((MLOCK, MASK), (MUNLOCK, MASK), (MLOCK2, 0), (MLOCK2, 1),
             (MLOCK2, TAG | 1), (MLOCK2, 2), (MLOCK2, MASK)),
            ((0, 0), (1, 0), (0, 1), (4095, 1), (17, 4079), (0, 4096))):
        valid = nr != MLOCK2 or (arg & 0xffffffff) <= 1
        mode = 2 if nr == MLOCK2 and arg & 1 else 1
        active = mode if valid and nr != MUNLOCK and (offset or length) else 0
        yield MUNLOCK, (BASE, 4096, 0), 0, 0
        yield nr, (BASE + offset, length, arg), 0 if valid else -22, active
        for flags in (1, 2, 3, 4, 6, 7):
            rc = -22 if flags == 7 else -16 if active and flags & 2 else 0
            yield pages.MSYNC, (BASE, 1, flags), rc, None
        yield advice.MADVISE, (BASE, 4096, 4), -22 if active else 0, None
        yield advice.MADVISE, (BASE, 4096, 24), 0, None
        yield pages.MSYNC, (BASE, 1, 2), -16 if active else 0, None
    yield MLOCK, (BASE, 4096, 0), 0, 1
    yield MLOCK2, (BASE + 13, 0, 1), 0, 2
    yield MLOCK2, (BASE, 4096, 2), -22, None
    yield MUNLOCK, (BASE, 0, 0), 0, 2
    yield pages.MSYNC, (BASE, 4096, 6), -16, None
    yield MLOCK, (BASE, 1, 0), 0, 1
    yield MUNLOCK, (BASE + 4095, 0, 0), 0, 0
    yield pages.MSYNC, (BASE, 4096, 6), 0, None
    for nr in (MLOCK, MUNLOCK, MLOCK2):
        yield nr, (0, 1, 0), -12, None
        yield nr, (MASK & ~4095, 1, 0), -22, None


def host_checks(library):
    ns = create.sx.namespace(library)
    prepare(ns)
    for vector in vectors():
        verify(ns, *vector)
    for off in range(4096):
        verify(ns, MLOCK2, (BASE + off, 4096 - off, off & 1), 0, 1 + (off & 1))
        verify(ns, MUNLOCK, (BASE + off, 4097 - off, 0), -95)
        verify(ns, MUNLOCK, (BASE + off, 1, 0), 0, 0)
    for bad in (3, 31, MASK):
        prepare(ns, bad)
        for nr, arg in ((MLOCK, 0), (MLOCK2, 1), (MUNLOCK, 0),
                        (pages.MSYNC, 2), (advice.MADVISE, 4)):
            verify(ns, nr, (BASE, 13, arg), -5)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    prepare(ns)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as page:
        address = C.addressof(C.c_char.from_buffer(page))
        for nr, args, rc, state in vectors():
            addr, size, arg = args
            target = address + addr - BASE if BASE <= addr < BASE + 4096 else addr
            page[:] = frames.PAGE
            result = linux.syscall(nr, C.c_ulong(target), C.c_ulong(size), C.c_ulong(arg))
            verify(ns, nr, args, rc, state, (-C.get_errno() if result == -1 else result, page[:]))
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    calls = [
        (MLOCK, (BASE + 1, 0, MASK), 0), (pages.MSYNC, (BASE, 4096, 6), -16),
        (advice.MADVISE, (BASE, 4096, 4), -22), (MUNLOCK, (BASE, 0, 0), 0),
        (pages.MSYNC, (BASE, 0, 2), 0), (pages.MSYNC, (BASE, 1, 7), -22),
        (MLOCK2 | TAG, (BASE, 4096, TAG | 1), 0), (MLOCK2, (BASE, 1, 2), -22),
        (pages.MSYNC, (BASE, 1, 2), -16), (MUNLOCK, (BASE + 4095, 2, 0), -95),
        (pages.MSYNC, (BASE, 1, 3), -16), (MUNLOCK, (BASE + 4095, 1, 0), 0),
        (pages.MSYNC, (BASE, 1, 2), 0), (MLOCK, (0, 4096, 0), -12),
        (MLOCK2, (MASK & ~4095, 1, 1), -22), (MLOCK2, (BASE, 1, 0), 0),
        (pages.MSYNC, (BASE, 1, 4), 0), (pages.MINCORE, (BASE, 1, BASE + 17), 0),
        (MUNLOCK, (BASE, 4096, 0), 0), (pages.MSYNC, (BASE, 4096, 3), 0),
    ]
    page[17] = 1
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
    (output / "page-locks-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
