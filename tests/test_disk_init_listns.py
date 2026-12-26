#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare Linux namespace masks, owner selection and strict pagination."""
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
import test_disk_init_statmount as mounts
from test_disk_init_credential_guest import check
from build_disk_init_listns import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
NUMBER = 470
IPC, UTS, USER, PID = 1 << 27, 1 << 26, 1 << 28, 1 << 29
CGROUP, TIME, NET, MNT = 1 << 25, 1 << 7, 1 << 30, 1 << 17
NAMESPACES = (IPC, UTS, USER, PID, CGROUP, TIME, NET, MNT)
ALL = sum(NAMESPACES)
DIRECT = {*mounts.DIRECT, NUMBER}
LOCAL = {*mounts.LOCAL, NUMBER}
OPTIONS = mounts.OPTIONS
abi_checks = mounts.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL, options=OPTIONS)


def request(page, source, size, spare, cursor, types, spare2, owner, extra):
    if BASE <= source < BASE + 4096:
        at = source - BASE
        data = struct.pack("<IIQIIQ", size, spare, cursor, types, spare2, owner)
        data += bytes([extra]) * max(0, min(size, 4096) - 32)
        span = min(4096 - at, len(data))
        page[at:at + span] = data[:span]


def verify(ns, *, src=BASE + 3, dst=BASE + 111, size=32, spare=0, cursor=0,
           types=0, spare2=0, owner=0, count=8, flags=0, extra=0, linux=None):
    nr = NUMBER
    args = (src, dst, count, TAG | flags)
    page = bytearray(frames.PAGE)
    request(page, src, size, spare, cursor, types, spare2, owner, extra)
    expected = page.copy()
    if flags:
        rc = -22
    elif count > 1000000:
        rc = -75
    elif dst + count * 8 > 1 << 47 or not BASE <= src <= BASE + 4092:
        rc = -14
    elif size > 4096:
        rc = -7
    elif size < 32:
        rc = -22
    elif src + size > BASE + 4096:
        rc = -14
    elif size > 32 and extra:
        rc = -7
    elif spare:
        rc = -22
    elif types & ~ALL:
        rc = -95
    elif owner not in (0, 3, MASK):
        rc = -22
    else:
        # A single type uses its own ordered tree unless an owner is specified.
        tree = [(i, t) for i, t in enumerate(NAMESPACES, 1)
                if i > cursor and (not owner or i != 3) and
                (owner or types.bit_count() != 1 or t == types)]
        slots = [i for i, t in tree if not types or t & types][:count]
        rc = len(slots) if tree else -2
        for j, identity in enumerate(slots):
            at = dst + 8 * j
            if not BASE <= at <= BASE + 4088:
                rc = -14
                break
            struct.pack_into("<Q", expected, at - BASE, identity)
    if linux:
        data = C.create_string_buffer(bytes(page), len(page))
        require(dst in (0, MASK) or BASE <= dst <= BASE + 4096 - 8 * min(count, 8),
                "Linux result window")
        first = src if src in (0, MASK) else C.addressof(data) + src - BASE
        output = dst if dst in (0, MASK) else C.addressof(data) + dst - BASE
        call = (first, output, count, TAG | flags)
        result = linux.syscall(NUMBER, *(C.c_ulong(q) for q in call))
        got = -C.get_errno() if result == -1 else result
        require(got == rc and data.raw == expected,
                f"Linux listns {args} size {size} types {types} cursor {cursor} "
                f"owner {owner} got {got} expected {rc}")
    frame = frames.registers(TAG | nr, args[:3])
    frame[5] = args[3]
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "listns frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"listns {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    for at in range(4097):
        verify(ns, src=BASE + at)
        verify(ns, dst=BASE + at)
    for cursor, types, owner, count in itertools.product(
            (*range(10), MASK), (0, *NAMESPACES, MNT | IPC, USER | UTS, ALL, ALL | 1),
            (0, 2, 3, MASK), (0, 1, 3, 9, 1000000, 1000001)):
        verify(ns, cursor=cursor, types=types, owner=owner, count=count)
    for size, flags, spare, spare2, extra in itertools.product(
            (0, 24, 31, 32, 33, 64, 4097), (0, 1, 17), (0, 1), (0, 3), (0, 7)):
        verify(ns, size=size, flags=flags, spare=spare, spare2=spare2, extra=extra)
    verify(ns, src=BASE, size=4096, dst=BASE)
    verify(ns, src=BASE + 4092, size=31)
    verify(ns, src=BASE, dst=BASE + 1)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    # Compare prefixes of the eight Linux initial namespaces. Limit responses
    # so later namespaces created on the host cannot extend a successful call.
    for owner in (0, 3, MASK):
        for types in (0, *NAMESPACES, IPC | PID | MNT, USER | NET, ALL):
            visible = [i for i, t in enumerate(NAMESPACES, 1)
                       if (not owner or i != 3) and (not types or t & types)]
            for cursor in range(8):
                count = sum(i > cursor for i in visible)
                if count:
                    verify(ns, types=types, owner=owner, cursor=cursor, count=count, linux=linux)
        verify(ns, owner=owner, cursor=MASK, linux=linux)
    for size, flags, spare, spare2, extra in itertools.product(
            (0, 24, 31, 32, 33, 64, 4097), (0, 1), (0, 1), (0, 1), (0, 1)):
        verify(ns, size=size, flags=flags, spare=spare, spare2=spare2, extra=extra, linux=linux)
    for item in (dict(dst=0), dict(src=0), dict(dst=MASK), dict(dst=BASE + 3),
                 dict(count=1000001), dict(types=1), dict(owner=2), dict(count=0)):
        verify(ns, **item, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    inputs = ((0, 0, 0), (0, MNT, 0), (0, 0, MASK), (3, UTS | MNT | PID, 3),
              (8, 0, 0), (0, USER, 3), (0, 0, 2), (0, 1, 0), (2, UTS, 0),
              (2, UTS | IPC, 0), (6, TIME | NET | MNT, 0))
    locations = []
    for i, (cursor, types, owner) in enumerate(inputs):
        at = 3 + 32 * i
        locations.append(BASE + at)
        request(page, BASE + at, 32, 0, cursor, types, 0, owner, 0)
        for j in range(4):
            word, = struct.unpack_from("<Q", page, at + j * 8)
            code.extend([f"movabs ${word:#x}, %rax", f"movq %rax, {BASE + at + j*8:#x}"])
    any_ns, mnt, owned, group, end, user, foreign, invalid, done, filtered, tail = locations
    calls = [
        (NUMBER | TAG, (any_ns, BASE + 401, 8, TAG), 8),
        (NUMBER, (mnt, BASE + 481, 2, 0), 1), (NUMBER, (owned, BASE + 501, 9, 0), 7),
        (NUMBER, (group, BASE + 581, 2, 0), 2), (NUMBER, (end, 0, 0, 0), -2),
        (NUMBER, (user, 0, 1, 0), 0), (NUMBER, (foreign, 0, 1, 0), -22),
        (NUMBER, (invalid, 0, 1, 0), -95), (NUMBER, (done, 0, 1, 0), -2),
        (NUMBER, (filtered, 0, 1, 0), 0), (NUMBER, (tail, BASE + 603, 9, 0), 2),
        (NUMBER, (any_ns, BASE + 4088, 2, 0), -14), (NUMBER, (any_ns, MASK, 1, 0), -14),
        (NUMBER, (MASK, 0, 0, 1), -22), (NUMBER, (MASK, 0, 1000001, 0), -75),
        (NUMBER, (MASK, 0, 1, 0), -14), (NUMBER, (any_ns, 0, 0, 0), 0),
        (NUMBER, (any_ns, any_ns, 8, 0), 8),
    ]
    for at, values in ((401, range(1, 9)), (481, (8,)), (501, (1, 2, 4, 5, 6, 7, 8)),
                       (581, (4, 8)), (603, (7, 8)), (4088, (1,)), (3, range(1, 9))):
        struct.pack_into(f"<{len(values)}Q", page, at, *values)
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
    (output / "listns-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
