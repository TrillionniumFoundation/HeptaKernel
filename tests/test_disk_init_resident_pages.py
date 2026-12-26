#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise private-page msync and mincore against raw Linux system calls."""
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
import test_disk_init_sigaltstack as stacks
import test_disk_init_futex_words as words
from test_disk_init_credential_guest import check
from build_disk_init_resident_pages import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
MSYNC, MINCORE = 26, 27
DIRECT = {*stacks.DIRECT, MSYNC, MINCORE}
OPTIONS = stacks.OPTIONS
abi_checks = tasks.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def verify(ns, nr, args, rc, native=None):
    page = bytearray(frames.PAGE)
    expected = bytearray(page)
    if nr == MINCORE and rc == 0 and args[1]:
        expected[args[2] - BASE] = 1
    if native is not None:
        require(native == (rc, expected), f"Linux {nr} {args} got {native[0]} wanted {rc}")
    words.verify(ns, nr, args, rc, page, expected)


def vectors():
    for addr, length, vec in itertools.product(
            (BASE, BASE + 1, 0, MASK & ~4095), (0, 1, 257, 4095, 4096, MASK),
            (BASE, BASE + 1, BASE + 4095, 0, MASK)):
        if addr & 4095:
            rc = -22
        elif addr > MASK // 2 or length == MASK:
            rc = -12
        elif vec == MASK:
            rc = -14
        elif not length:
            rc = 0
        elif not addr:
            rc = -12
        else:
            rc = 0 if vec else -14
        yield MINCORE, (addr, length, vec), rc
    for addr, length, bits in itertools.product(
            (0, BASE, BASE + 4095, MASK & ~4095), (0, 1, 4095, 4096, MASK),
            (*range(10), TAG | 4, MASK)):
        if addr & 4095 or bits & 0xfffffff8 or bits & 5 == 5:
            rc = -22
        elif length in (0, MASK):
            rc = 0
        else:
            rc = 0 if addr == BASE else -12
        yield MSYNC, (addr, length, bits), rc


def host_checks(library):
    ns = create.sx.namespace(library)
    for nr, args, rc in vectors():
        verify(ns, nr, args, rc)
    for offset in range(-1, 4097):
        verify(ns, MINCORE, (BASE, 4096, BASE + offset), 0 if 0 <= offset < 4096 else -14)
    for length in range(1, 4097, 3):
        verify(ns, MINCORE, (BASE, length, BASE + 111), 0)
        verify(ns, MSYNC, (BASE, length, 6), 0)
    for addr, length in ((BASE, 4097), (BASE + 4096, 1), (0x40000000, 4096)):
        verify(ns, MINCORE, (addr, length, BASE + 4), -95)
        verify(ns, MSYNC, (addr, length, 1), -95)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as page:
        address = C.addressof(C.c_char.from_buffer(page))

        def pointer(value):
            return address + value - BASE if BASE <= value < BASE + 4096 else value

        for nr, args, rc in vectors():
            addr, size, arg = args
            page[:] = frames.PAGE
            third = pointer(arg) if nr == MINCORE else arg
            result = linux.syscall(nr, C.c_ulong(pointer(addr)), C.c_ulong(size), C.c_ulong(third))
            verify(ns, nr, args, rc, (-C.get_errno() if result == -1 else result, page[:]))
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    calls = [
        (MINCORE, (BASE, 1, BASE), 0), (MINCORE | TAG, (BASE, 4096, BASE + 4095), 0),
        (MINCORE, (BASE + 1, 0, MASK), -22), (MINCORE, (0, 1, BASE + 10), -12),
        (MINCORE, (BASE, 4096, 0), -14), (MINCORE, (BASE, 0, BASE + 51), 0),
        (MSYNC, (BASE, 4096, TAG | 4), 0), (MSYNC, (BASE, 1, 3), 0),
        (MSYNC, (BASE, 1, 5), -22), (MSYNC, (BASE + 1, 0, 0), -22),
        (MSYNC, (0, 4096, 4), -12), (MSYNC, (MASK & ~4095, 1, 2), -12),
        (MSYNC, (BASE, 4097, 4), -95), (MSYNC, (BASE, MASK, 6), 0),
        (MINCORE, (BASE, 4097, BASE + 10), -95), (MINCORE, (BASE, MASK, MASK), -12),
        (MINCORE, (BASE, 1111, BASE + 137), 0),
    ]
    page[0] = page[137] = page[-1] = 1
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
    (output / "resident-pages-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
