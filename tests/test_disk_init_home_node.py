#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test per-mapping NUMA home selection and replacement against Linux."""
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
import test_disk_init_move_pages as locations
from test_disk_init_credential_guest import check
from build_disk_init_home_node import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
BIND, HOME, STATE = binding.BIND, 450, binding.STATE
DIRECT = {*locations.DIRECT, HOME}
OPTIONS = locations.OPTIONS
abi_checks = binding.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def prepare(ns, state=0, mark=0):
    ns.ctx[STATE - 8:STATE + 16] = b"adjacent" + struct.pack("<2Q", state, mark)


def select_home(mode, mark, args):
    addr, size, node, flags = args
    span = ((size + 4095) & MASK) & ~4095
    if addr & 4095 or node or flags or addr + span > MASK:
        return -22, None
    if not span:
        return 0, None
    if addr + span <= BASE or addr >= 1 << 47:
        return -2, None
    if addr != BASE or span != 4096:
        return -95, None
    if mode > 6 or mark > 1 or mark and mode not in (2, 5):
        return -5, None
    if mode == 0:
        return -2, None
    if mode not in (2, 5):
        return -95, None
    return 0, (mode, 1)


def verify(ns, nr, args, nodes=0, linux=None):
    state, mark = struct.unpack_from("<2Q", ns.ctx, STATE)
    page = bytearray(frames.PAGE)
    if nr == BIND and BASE <= args[3] <= BASE + 4088:
        struct.pack_into("<Q", page, args[3] - BASE, nodes)
    expected = bytearray(page)
    if nr == BIND:
        rc, mode = binding.binding(state, args, nodes)
        after = None if mode is None else (mode, 0)
    else:
        rc, after = select_home(state, mark, args)
    if linux:
        got, actual = linux(nr, args, page)
        require((got, actual) == (rc, expected), f"Linux {state} {nr} {args} got {got} wanted {rc}")
    frame = frames.registers(TAG | nr, args[:3])
    for index, value in zip((5, 7, 6), args[3:]):
        frame[index] = value
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "home-node frame rejected")
    if after is not None:
        struct.pack_into("<2Q", ctx, STATE, *after)
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"home-node {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def vectors():
    for mode in (0, 2, 2, 3, 4, 1, 5, 6, 0):
        yield BIND, (BASE, 4096, mode, BASE + 5, 65, 0), int(mode not in (0, 4))
        for size, node, flags in itertools.product(
                (0, 1, 4095, 4096, MASK), (0, 1, TAG, MASK), (0, 1, TAG)):
            yield HOME, (BASE, size, node, flags), 0
        yield BIND, (BASE, 4096, 2, BASE + 5, 65, 0), 0
        yield HOME, (BASE, 4096, 0, 0), 0
        yield HOME, (BASE + 1, 1, 0, 0), 0
        yield HOME, (0, 1, 0, 0), 0


def host_checks(library):
    ns = create.sx.namespace(library)
    prepare(ns)
    for vector in vectors():
        verify(ns, *vector)
    for mode in (2, 5):
        prepare(ns, mode)
        for size in range(1, 4097, 3):
            verify(ns, HOME, (BASE, size, 0, 0))
        for offset in range(1, 4096, 3):
            verify(ns, HOME, (BASE + offset, 1, 0, 0))
        verify(ns, HOME, (BASE, 4097, 0, 0))
        verify(ns, HOME, (MASK & ~4095, 1, 0, 0))
    for mode, mark in ((0, 1), (2, 2), (7, 0), (MASK, MASK)):
        prepare(ns, mode, mark)
        verify(ns, HOME, (BASE, 1, 0, 0))
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    prepare(ns)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as page:
        address = C.addressof(C.c_char.from_buffer(page))

        def call(nr, args, data):
            page[:] = data
            pointers = (0, 3) if nr == BIND else (0,)
            raw = [C.c_ulong(address + a - BASE if i in pointers and BASE <= a < BASE + 4096 else a)
                   for i, a in enumerate(args)]
            result = linux.syscall(nr, *raw)
            return (-C.get_errno() if result == -1 else result), page[:]

        for vector in vectors():
            verify(ns, *vector, linux=call)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb", "movq $1, 0x60000b"]
    page = bytearray(frames.PAGE)
    struct.pack_into("<Q", page, 11, 1)
    calls = [(HOME, (BASE, 1, 0, 0), -2)]
    for mode, rc in ((2, 0), (3, -95), (5, 0), (4, -95), (0, -2)):
        ptr = 0 if mode in (0, 4) else BASE + 11
        calls.extend([(BIND, (BASE, 4096, mode, ptr, 65, 0), 0),
                      (HOME | TAG, (BASE, 1, 0, 0), rc), (HOME, (BASE, 4096, 0, 0), rc)])
    calls.extend([(HOME, (BASE, 0, 0, 0), 0), (HOME, (BASE + 1, 1, 0, 0), -22),
                  (HOME, (BASE, 1, TAG, 0), -22), (HOME, (BASE, 1, 0, TAG), -22),
                  (HOME, (0, 1, 0, 0), -2), (HOME, (BASE, 4097, 0, 0), -95)])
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
    (output / "home-node-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
