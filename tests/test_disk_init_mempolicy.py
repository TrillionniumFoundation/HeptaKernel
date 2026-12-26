#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare single-node task policies and user masks against raw Linux."""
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
import test_disk_init_page_locks as locks
from test_disk_init_credential_guest import check
from build_disk_init_mempolicy import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
SET, GET, STATE = 238, 239, 122736
DIRECT = {*locks.DIRECT, SET, GET}
OPTIONS = locks.OPTIONS
abi_checks = tasks.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, options=OPTIONS)


def prepare(ns, state=0):
    ns.ctx[STATE:STATE + 16] = struct.pack("<Q", state) + b"adjacent"


def request(mode, ptr, width, nodes):
    mode &= 0xffffffff
    if mode > 6:
        return -95 if mode in (0x4002, 0x8003) else -22
    if ptr == 0 or width == 1:
        nodes = 0
    elif width == 0 or width > 32769:
        return -22
    elif width > 65:
        return -95
    elif not BASE <= ptr <= BASE + 4088:
        return -14
    else:
        nodes &= (1 << (width - 1)) - 1
    if mode in (0, 4):
        return -22 if nodes else mode
    if mode == 1 and not nodes:
        return 4
    return mode if nodes & 1 else -22


def response(page, mode, policy, ptr, width, addr, flags):
    if ptr and width == 0 or flags > 4:
        return -22
    if flags == 4:
        value, mask = 0, 1
    elif flags in (2, 3):
        if not BASE <= addr < BASE + 4096:
            return -14 if addr < BASE or addr >= (1 << 47) else -95
        value, mask = 0, 0
    elif addr or flags == 1 and mode not in (3, 6):
        return -22
    else:
        value, mask = mode if flags == 0 else 0, int(mode not in (0, 4))
    if policy:
        if not BASE <= policy <= BASE + 4092:
            return -14
        struct.pack_into("<I", page, policy - BASE, value)
    size = ((width + 62) & MASK) // 64 * 8
    if not ptr or size == 0:
        return 0
    if size > 4096:
        return -22
    start = ptr - BASE
    if not 0 <= start < 4096:
        return -14
    if size > 8:
        end = min(start + size, 4096)
        if start + 8 < end:
            page[start + 8:end] = bytes(end - start - 8)
        if start + size > 4096:
            return -14
    count = min(8, 4096 - start)
    page[start:start + count] = struct.pack("<Q", mask)[:count]
    return 0 if count == 8 else -14


def verify(ns, nr, args, nodes=0, linux=None):
    mode, = struct.unpack_from("<Q", ns.ctx, STATE)
    page = bytearray(frames.PAGE)
    if nr == SET and BASE <= args[1] <= BASE + 4088:
        struct.pack_into("<Q", page, args[1] - BASE, nodes)
    expected = bytearray(page)
    after = None
    if mode > 6:
        rc = -5
    elif nr == SET:
        decoded = request(*args, nodes)
        rc = min(decoded, 0)
        if not rc:
            after = decoded
    else:
        rc = response(expected, mode, *args)
    if linux:
        got, actual = linux(nr, args, page)
        require((got, actual) == (rc, expected), f"Linux {mode} {nr} {args} {nodes} got {got} wanted {rc}")
    frame = frames.registers(TAG | nr, args[:3])
    if nr == GET:
        frame[5], frame[7] = args[3:]
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "mempolicy frame rejected")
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
            raise ValueError(f"mempolicy {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def vectors():
    for mode, nodes in itertools.product((*range(8), TAG | 3, MASK), (0, 1, 2, 3)):
        yield SET, (mode, BASE + 5, 65), nodes
        for flags in range(6):
            addr = BASE + 4095 if flags in (2, 3, 4) else 0
            yield GET, (BASE + 29, BASE + 42, 65, addr, flags), 0
    for width in (0, 1, 2, 63, 64, 65):
        for ptr in (0, BASE + 11, MASK):
            yield SET, (3, ptr, width), 3
            yield GET, (BASE + 1, BASE + 4, width, 0, 0), 0
            yield GET, (BASE + 9, ptr, width, 0, 4), 0
    for width in (1, 66, 129, 130, 1025, 32769, 32770):
        yield GET, (BASE + 9, BASE, width, 0, 4), 0
    for flags, addr in itertools.product((0, 1, 2, 3, 4, 7, TAG, MASK), (0, MASK)):
        yield GET, (MASK, BASE + 9, 65, addr, flags), 0
    yield SET, (0, 0, 0), 0


def host_checks(library):
    ns = create.sx.namespace(library)
    prepare(ns)
    for vector in vectors():
        verify(ns, *vector)
    for offset in range(4097):
        verify(ns, SET, (3, BASE + offset, 65), 1)
        verify(ns, GET, (BASE + offset, BASE + 7, 130, 0, 0))
    for offset, width in itertools.product(range(4064, 4097), (1, 65, 66, 130, 32769, 32770)):
        verify(ns, GET, (BASE + 4092, BASE + offset, width, 0, 4))
    for mode in (0x4002, 0x8003, 0xc002, 0x2004, 0x8008):
        verify(ns, SET, (mode, MASK, 65))
    for width in (66, 32769, 32770, MASK):
        verify(ns, SET, (2, BASE + 1, width), 1)
    prepare(ns, 7)
    verify(ns, GET, (BASE, BASE + 4, 65, 0, 0))
    verify(ns, SET, (0, 0, 0))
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
            pointers = (1,) if nr == SET else (0, 1, 3)
            raw = [C.c_ulong(address + a - BASE if i in pointers and BASE <= a < BASE + 4096 else a)
                   for i, a in enumerate(args)]
            result = linux.syscall(nr, *raw)
            return (-C.get_errno() if result == -1 else result), page[:]

        for vector in vectors():
            verify(ns, *vector, linux=call)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb", "movq $1, 0x60000b", "movq $2, 0x600013"]
    page = bytearray(frames.PAGE)
    struct.pack_into("<QQ", page, 11, 1, 2)
    calls = []
    mode = 0
    for i, (op, ptr, width) in enumerate(((3, BASE + 11, 65), (2, BASE + 19, 65),
                                         (TAG | 1, 0, 65), (2, BASE + 11, 2),
                                         (6, BASE + 11, 64), (4, MASK, 1), (0, 0, 0))):
        decoded = request(op, ptr, width, 2 if ptr == BASE + 19 else 1)
        if decoded >= 0:
            mode = decoded
        calls.append((SET, (op, ptr, width), min(decoded, 0)))
        for j, flags in enumerate((0, 1, 2, 4)):
            at = BASE + 101 + i * 192 + j * 48
            args = (at, at + 9, 130, BASE if flags >= 2 else 0, flags)
            calls.append((GET, args, response(page, mode, *args)))
    for args in ((BASE + 1741, MASK, 65, 0, 4), (BASE + 1761, BASE + 1761, 65, 0, 4),
                 (BASE + 4093, 0, 1, 0, 0), (BASE + 1771, BASE + 4087, 66, 0, 4)):
        calls.append((GET | TAG, args, response(page, mode, *args)))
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
    (output / "mempolicy-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
