#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify batched page location queries and one-node move requests."""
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
import test_disk_init_mbind as binding
import test_disk_init_futex_words as words
from test_disk_init_credential_guest import check
from build_disk_init_move_pages import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
MOVE = 279
PAGES, NODES, STATUS = BASE + 17, BASE + 601, BASE + 1001
DIRECT = {*binding.DIRECT, MOVE}
OPTIONS = binding.OPTIONS
abi_checks = tasks.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def data(window=BASE, bad=None):
    page = bytearray(frames.PAGE)
    for index in range(64):
        addr = (window, 0, window + 4095, MASK)[index % 4]
        struct.pack_into("<Q", page, PAGES - BASE + index * 8, addr)
        struct.pack_into("<i", page, NODES - BASE + index * 4, int(index == bad))
    return page


def apply(page, args, window=BASE):
    pid, count, pages, nodes, status, flags = args
    if flags & 0xfffffff9:
        return -22
    if flags & 4:
        return -1
    if pid & 0xffffffff not in (0, 1):
        return -3
    src, dst, out = pages - BASE, nodes - BASE, status - BASE
    while count:
        batch = min(count, 1 if nodes else 16)
        if src < 0 or src + batch * 8 > 4096:
            return -14
        addresses = struct.unpack_from(f"<{batch}Q", page, src)
        if nodes:
            if not 0 <= dst <= 4092:
                return -14
            if struct.unpack_from("<i", page, dst)[0]:
                return -19
        for addr in addresses:
            if window <= addr < window + 4096:
                value = 0
            elif addr < BASE or addr >= 1 << 47:
                value = -14
            else:
                value = -95
            if out < 0 or out >= 4096 or nodes and out > 4092:
                return -14
            copied = min(4, 4096 - out)
            page[out:out + copied] = struct.pack("<i", value)[:copied]
            if copied != 4:
                return -14
            out += 4
        count -= batch
        src += 8 * batch
        dst += 4 * batch
    return 0


def verify(ns, args, bad=None, linux=None):
    page = data(bad=bad)
    expected = bytearray(page)
    rc = apply(expected, args)
    if linux:
        native, matches = linux(args, bad)
        require(native == rc and matches, f"Linux move_pages {args} got {native} wanted {rc}")
    words.verify(ns, MOVE, args, rc, page, expected)


def vectors():
    for count, nodes, flags in itertools.product(
            (0, 1, 2, 3, 15, 16, 17, 31, 32, 33, 64), (0, NODES), (0, 2, TAG | 2, 1)):
        yield (0, count, PAGES, nodes, STATUS, flags), None
    for bad in (0, 1, 3, 15, 16, 32, 63):
        yield (0, 64, PAGES, NODES, STATUS, 2), bad
    for pages, nodes, status in itertools.product((PAGES, 0, MASK), (0, NODES, MASK), (0, STATUS, MASK)):
        yield (0, 3, pages, nodes, status, 0), None
    for count in range(1, 17):
        yield (0, count, PAGES, 0, PAGES + 9, 0), None
    yield (MASK, 0, MASK, MASK, MASK, 0), None


def host_checks(library):
    ns = create.sx.namespace(library)
    for vector in vectors():
        verify(ns, *vector)
    for offset in range(4097):
        verify(ns, (1, 17, PAGES, 0, BASE + offset, 2))
    for offset, nodes, count in itertools.product(
            range(3944, 4097), (0, NODES), (1, 16, 17, 32, MASK)):
        verify(ns, (TAG | 1, count, BASE + offset, nodes, STATUS, 0))
    for pid, flags in itertools.product((0, 1, 2, 65536, MASK), range(16)):
        verify(ns, (pid, 3, PAGES, 0, STATUS, flags))
    for offset in range(-32, 65):
        verify(ns, (0, 33, PAGES, NODES, NODES + offset, 0))
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as page:
        address = C.addressof(C.c_char.from_buffer(page))

        def call(args, bad):
            before = data(address, bad)
            page[:] = before
            apply(before, args, address)
            raw = [C.c_ulong(address + a - BASE if 2 <= i <= 4 and BASE <= a < BASE + 4096 else a)
                   for i, a in enumerate(args)]
            result = linux.syscall(MOVE, *raw)
            return (-C.get_errno() if result == -1 else result), page[:] == before

        for vector in vectors():
            verify(ns, *vector, linux=call)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for i in range(20):
        word = (BASE, 0, MASK, BASE + 4095)[i % 4]
        struct.pack_into("<Q", page, PAGES - BASE + i * 8, word)
        code.extend([f"movabs ${word:#x}, %rax", f"movq %rax, {PAGES + 8 * i:#x}"])
        node = int(i == 9)
        struct.pack_into("<i", page, NODES - BASE + i * 4, node)
        code.append(f"movl ${node}, {NODES + 4 * i:#x}")
    cases = [
        (0, 17, PAGES, 0, STATUS, 0), (1, 20, PAGES, NODES, STATUS + 101, 2),
        (0, 4, PAGES, NODES, STATUS + 151, 0), (2, 1, PAGES, 0, STATUS, 0),
        (1, 0, MASK, MASK, MASK, 0), (0, 1, PAGES, 0, MASK, 0),
        (0, 1, MASK, 0, STATUS, 0), (0, 1, PAGES, MASK, STATUS, 2),
        (1, 3, PAGES, 0, BASE + 4091, 2), (0, 1, PAGES, NODES, BASE + 4093, 2),
        (TAG | 1, 16, PAGES, 0, STATUS + 201, TAG | 2), (0, 1, PAGES, 0, STATUS, 4),
        (1, 1, PAGES, 0, STATUS, 1), (0, 18, PAGES, 0, PAGES + 9, 0),
        (1, 17, BASE + 3968, 0, STATUS + 311, 0),
    ]
    calls = [(MOVE | TAG, args, apply(page, args)) for args in cases]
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
    (output / "move-pages-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
