#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare eager-page memory advice with private Linux mapping behavior."""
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
import test_disk_init_futex_words as words
from test_disk_init_credential_guest import check
from build_disk_init_madvise import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
MADVISE, WILLNEED, DONTNEED, REMOVE, READ, WRITE, LOCKED = 28, 3, 4, 9, 22, 23, 24
DIRECT = {*pages.DIRECT, MADVISE}
OPTIONS = pages.OPTIONS
abi_checks = tasks.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def verify(ns, args, rc, native=None):
    _, length, raw = args
    reset = length and rc == 0 and (raw & 0xffffffff) in (DONTNEED, LOCKED)
    expected = bytes(4096) if reset else frames.PAGE
    if native is not None:
        require(native == (rc, expected), f"Linux madvise {args} got {native[0]} wanted {rc}")
    words.verify(ns, MADVISE, args, rc, frames.PAGE, expected)


def vectors():
    for addr, length, raw in itertools.product(
            (BASE, BASE + 1, 0, MASK & ~4095), (0, 1, 255, 4095, 4096, MASK),
            (WILLNEED, DONTNEED, REMOVE, READ, WRITE, LOCKED, TAG | DONTNEED, 6, MASK)):
        op = raw & 0xffffffff
        if op in (6, 0xffffffff) or addr & 4095 or addr + ((length + 4095) & ~4095) > MASK:
            rc = -22
        elif not length:
            rc = 0
        elif addr != BASE:
            rc = -12
        else:
            rc = -22 if op == REMOVE else 0
        yield (addr, length, raw), rc


def host_checks(library):
    ns = create.sx.namespace(library)
    for args, rc in vectors():
        verify(ns, args, rc)
    for length in range(1, 4097, 9):
        for op in (DONTNEED, LOCKED, WILLNEED, READ, WRITE, REMOVE):
            verify(ns, (BASE, length, op), -22 if op == REMOVE else 0)
    for length in range(4097, 8193, 31):
        verify(ns, (BASE, length, DONTNEED), -95)
    for op in (0, 1, 2, 8, *range(10, 22), 25, 102, 103):
        verify(ns, (BASE, 1, op), -95)
        verify(ns, (BASE, 0, op), 0)
    for offset in range(1, 4096):
        verify(ns, (BASE + offset, 1, LOCKED), -22)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as page:
        address = C.addressof(C.c_char.from_buffer(page))
        for args, rc in vectors():
            addr, size, arg = args
            target = address + addr - BASE if BASE <= addr < BASE + 4096 else addr
            page[:] = frames.PAGE
            result = linux.syscall(MADVISE, C.c_ulong(target), C.c_ulong(size), C.c_ulong(arg))
            verify(ns, args, rc, (-C.get_errno() if result == -1 else result, page[:]))
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(4096)
    calls = [
        (MADVISE, (BASE, 1, DONTNEED), 0), (MADVISE | TAG, (BASE, 4096, TAG | LOCKED), 0),
        (MADVISE, (BASE, 4096, WILLNEED), 0), (MADVISE, (BASE, 13, WRITE), 0),
        (MADVISE, (BASE, 1, READ), 0), (MADVISE, (BASE, 4096, REMOVE), -22),
        (MADVISE, (BASE + 1, 0, DONTNEED), -22), (MADVISE, (BASE, MASK, DONTNEED), -22),
        (MADVISE, (BASE, 4097, DONTNEED), -95), (MADVISE, (0, 1, DONTNEED), -12),
        (MADVISE, (MASK & ~4095, 1, READ), -22), (MADVISE, (BASE, 0, DONTNEED), 0),
        (MADVISE, (BASE, 0, 6), -22), (MADVISE, (BASE, 4096, 8), -95),
        (pages.MINCORE, (BASE, 4096, BASE + 1), 0), (pages.MSYNC, (BASE, 1, 6), 0),
    ]
    page[1] = 1
    page[4094] = 0xaa
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.append("syscall")
        if i == 0:
            code.extend(["movq %rax, %r12", "movq 0x600007, %r13", "orq 0x600ff8, %r13",
                         "movb $0xab, 0x600001", "movb $0xba, 0x600fff"])
        else:
            code.append(f"movq %rax, {BASE + at:#x}")
        if i == 1:
            code.extend(["movq %r12, 0x600800", "movq %r13, 0x600880", "movb $0xaa, 0x600ffe"])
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
    (output / "madvise-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
