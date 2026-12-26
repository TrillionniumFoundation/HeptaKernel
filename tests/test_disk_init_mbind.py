#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check single-node data mapping policies independently of task policies."""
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
import test_disk_init_mempolicy as policies
from test_disk_init_credential_guest import check
from build_disk_init_mbind import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
BIND, SET, GET, STATE = 237, policies.SET, policies.GET, 122752
DIRECT = {*policies.DIRECT, BIND}
OPTIONS = policies.OPTIONS
abi_checks = tasks.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def prepare(ns, state=0):
    ns.ctx[STATE - 8:STATE + 8] = b"adjacent" + struct.pack("<Q", state)


def binding(old, args, nodes):
    start, length, raw, ptr, width, flags = args
    mode = raw & 0xffffffff
    flags &= 0xffffffff
    decoded = policies.request(mode, ptr, width, nodes)
    if mode > 6 or ptr and not 1 <= width <= 32769 or decoded in (-14, -95):
        return decoded, None
    if flags > 7:
        return -22, None
    if flags >= 4:
        return -1, None
    rounded = ((length + 4095) & MASK) & ~4095
    if start & 4095 or start + rounded > MASK:
        return -22, None
    if not rounded:
        return 0, None
    if decoded < 0:
        return decoded, None
    if not BASE <= start < 1 << 47:
        return -12, None
    if start != BASE or rounded != 4096:
        return -95, None
    if old > 6 or decoded == 4 and flags == 1:
        return -5, None
    return 0, decoded


def query(page, state, args):
    policy, ptr, width, addr, flags = args
    if args[4] in (2, 3) and BASE <= addr < BASE + 4096 and (not ptr or width):
        if state > 6:
            return -5
        if flags == 3:
            if state in (0, 4):
                return policies.response(page, 0, policy, ptr, width, 0, 0)
            return policies.response(page, 3, policy, ptr, width, 0, 1)
        return policies.response(page, state, policy, ptr, width, 0, 0)
    return policies.response(page, 3, *args)


def verify(ns, nr, args, nodes=0, linux=None):
    state, = struct.unpack_from("<Q", ns.ctx, STATE)
    page = bytearray(frames.PAGE)
    if nr == BIND and BASE <= args[3] <= BASE + 4088:
        struct.pack_into("<Q", page, args[3] - BASE, nodes)
    expected = bytearray(page)
    if nr == BIND:
        rc, after = binding(state, args, nodes)
    else:
        rc, after = query(expected, state, args), None
    if linux:
        got, actual = linux(nr, args, page)
        require((got, actual) == (rc, expected), f"Linux {state} {nr} {args} {nodes} got {got} wanted {rc}")
    frame = frames.registers(TAG | nr, args[:3])
    for index, value in zip((5, 7, 6), args[3:]):
        frame[index] = value
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "mbind frame rejected")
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
            raise ValueError(f"mbind {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def vectors():
    for mode, nodes, flags in itertools.product((*range(8), TAG | 3), (0, 1, 2, 3), (0, 1, 2, 3, 8)):
        yield BIND, (BASE, 4096, mode, BASE + 5, 65, flags), nodes
        for query_flag in (0, 2, 3):
            addr = BASE + 4095 if query_flag else 0
            yield GET, (BASE + 29, BASE + 42, 65, addr, query_flag), 0
    for width, length, ptr in itertools.product((0, 1, 2, 65), (0, 1, 4095, MASK), (0, BASE, MASK)):
        yield BIND, (BASE, length, 2, ptr, width, 0), 1
        yield GET, (BASE + 17, BASE + 18, 130, BASE + 1, 2), 0
    yield BIND, (BASE, 4096, 0, 0, 0, 0), 0


def host_checks(library):
    ns = create.sx.namespace(library)
    prepare(ns)
    policies.verify(ns, SET, (3, BASE, 65), 1)
    for vector in vectors():
        verify(ns, *vector)
    for offset in range(4096):
        verify(ns, BIND, (BASE + offset, 1, 3, BASE + 5, 65, 0), 1)
        verify(ns, GET, (BASE + offset, BASE + 13, 65, BASE + 4095 - offset, 2))
    for flags, ptr in itertools.product((4, 5, 7, 8, TAG | 3), (0, BASE, MASK)):
        verify(ns, BIND, (BASE, 4096, 2, ptr, 65, flags), 1)
    for addr, length in ((BASE, 4097), (0, 1), (BASE + 4096, 1), (MASK & ~4095, 1)):
        verify(ns, BIND, (addr, length, 2, BASE + 7, 65, 0), 1)
    prepare(ns, 7)
    verify(ns, GET, (BASE, BASE + 4, 65, BASE, 2))
    verify(ns, BIND, (BASE, 1, 0, 0, 0, 0))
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
            pointers = {SET: (1,), GET: (0, 1, 3), BIND: (0, 3)}[nr]
            raw = [C.c_ulong(address + a - BASE if i in pointers and BASE <= a < BASE + 4096 else a)
                   for i, a in enumerate(args)]
            result = linux.syscall(nr, *raw)
            return (-C.get_errno() if result == -1 else result), page[:]

        policies.verify(ns, SET, (3, BASE, 65), 1, linux=call)
        for vector in vectors():
            verify(ns, *vector, linux=call)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb", "movq $1, 0x60000b", "movq $2, 0x600013"]
    page = bytearray(frames.PAGE)
    struct.pack_into("<QQ", page, 11, 1, 2)
    calls = [(SET, (3, BASE + 11, 65), 0)]
    state = 0
    for i, (op, ptr, flags) in enumerate(((2, BASE + 11, 1), (1, BASE + 19, 0),
                                            (4, 0, 1), (4, 0, 0), (6, BASE + 11, TAG | 3),
                                            (3, MASK, 4), (0, 0, 0))):
        args = (BASE, 13, op, ptr, 65, flags)
        rc, after = binding(state, args, 2 if ptr == BASE + 19 else 1)
        if after is not None:
            state = after
        calls.append((BIND | TAG, args, rc))
        for j, flag in enumerate((0, 2, 3)):
            at = BASE + 101 + i * 192 + j * 48
            args = (at, at + 9, 130, BASE + 111 if flag else 0, flag)
            calls.append((GET, args, query(page, state, args)))
    calls.extend([(BIND, (BASE, 0, 2, 0, 65, 0), 0), (BIND, (BASE, 4097, 0, 0, 0, 0), -95),
                  (BIND, (BASE, 1, 2, BASE + 11, 65, 4), -1)])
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
    (output / "mbind-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
