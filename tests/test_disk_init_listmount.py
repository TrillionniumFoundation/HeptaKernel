#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare Linux listmount request validation and mount pagination."""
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
import test_disk_init_file_attr_path as attrs
from test_disk_init_credential_guest import check
from build_disk_init_listmount import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
NUMBER, MOUNT, ROOT_ID = 458, (1 << 31) + 1, MASK
DIRECT = {*attrs.DIRECT, NUMBER}
LOCAL = {*attrs.LOCAL, NUMBER}
OPTIONS = attrs.OPTIONS
abi_checks = attrs.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL, options=OPTIONS)


def request(page, source, size, nsfd, parent, cursor, namespace, extra):
    if BASE <= source < BASE + 4096:
        at = source - BASE
        data = struct.pack("<IIQQQ", size, nsfd, parent, cursor, namespace)
        data += bytes([extra]) * max(0, min(size, 4096) - 32)
        span = min(4096 - at, len(data))
        page[at:at + span] = data[:span]


def verify(ns, *, src=BASE + 3, dst=BASE + 111, size=32, parent=ROOT_ID,
           cursor=0, count=1, flags=0, nsfd=0, namespace=0, extra=0, linux=None,
           mount_ns=1):
    nr = NUMBER
    args = (src, dst, count, TAG | flags)
    page = bytearray(frames.PAGE)
    request(page, src, size, nsfd, parent, cursor, namespace, extra)
    expected = page.copy()
    if 24 <= size < 32:
        namespace &= (1 << (8 * (size - 24))) - 1
    if flags > 1:
        rc = -22
    elif count > 1000000:
        rc = -75
    elif dst + count * 8 > 1 << 47 or not BASE <= src <= BASE + 4092:
        rc = -14
    elif size > 4096:
        rc = -7
    elif size < 24:
        rc = -22
    elif src + size > BASE + 4096:
        rc = -14
    elif size > 32 and extra:
        rc = -7
    elif parent < MOUNT or 0 < cursor < MOUNT or (nsfd and namespace):
        rc = -22
    elif nsfd:
        rc = -22 if nsfd in (1, 5, 7) else -9
    elif namespace not in (0, mount_ns) or parent not in (ROOT_ID, MOUNT):
        rc = -2
    elif (not count or parent == MOUNT or
          (cursor and (cursor <= MOUNT if flags else cursor >= MOUNT))):
        rc = 0
    elif not BASE <= dst <= BASE + 4088:
        rc = -14
    else:
        struct.pack_into("<Q", expected, dst - BASE, MOUNT)
        rc = 1
    if linux:
        data = C.create_string_buffer(bytes(page), len(page))
        first = src if src in (0, MASK) else C.addressof(data) + src - BASE
        output = dst if dst in (0, MASK) else C.addressof(data) + dst - BASE
        require(count in (0, 1) or count > 1000000, "Linux namespace comparison bound")
        call = (first, output, count, TAG | flags)
        result = linux.syscall(NUMBER, *(C.c_ulong(q) for q in call))
        got = -C.get_errno() if result == -1 else result
        actual = bytearray(data.raw)
        if got == 1:
            sampled, = struct.unpack_from("<Q", actual, dst - BASE)
            require(MOUNT <= sampled < ROOT_ID, "invalid Linux mount id")
            struct.pack_into("<Q", actual, dst - BASE, MOUNT)
        require(got == rc and actual == expected,
                f"Linux listmount {args} size {size} parent {parent} cursor {cursor} "
                f"nsfd {nsfd} got {got} expected {rc}")
    frame = frames.registers(TAG | nr, args[:3])
    frame[5] = args[3]
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "listmount frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"listmount {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library, *, mount_ns=1):
    ns = create.sx.namespace(library)
    for at in range(4097):
        verify(ns, src=BASE + at)
        verify(ns, dst=BASE + at)
    for parent, cursor, flags, count in itertools.product(
            (0, MOUNT - 1, MOUNT, MOUNT + 1, ROOT_ID), (0, 1, MOUNT, MOUNT + 1, MASK),
            (0, 1, 2), (0, 1, 2, 1000000, 1000001)):
        verify(ns, parent=parent, cursor=cursor, flags=flags, count=count)
    identities = (0, 1, 2, MASK) if mount_ns == 1 else (0, 1, 2, mount_ns, MASK)
    for size, nsfd, namespace in itertools.product(range(23, 41), (0, 1, 8), identities):
        verify(ns, size=size, nsfd=nsfd, namespace=namespace, mount_ns=mount_ns)
    verify(ns, size=4096, src=BASE, dst=BASE)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    for size, flags, cursor in itertools.product(
            (0, 23, 24, 25, 31, 32, 33, 64, 4097), (0, 1, 2), (0, 1, MOUNT - 1, MASK)):
        verify(ns, size=size, flags=flags, cursor=cursor, linux=linux)
    for parent, count, dst in itertools.product(
            (0, 1, MOUNT - 1, MASK - 1, ROOT_ID), (0, 1, 1000001), (0, MASK, BASE + 3)):
        verify(ns, parent=parent, count=count, dst=dst, linux=linux)
    for nsfd, namespace in itertools.product((0, 0xffffffff), (0, MASK)):
        verify(ns, nsfd=nsfd, namespace=namespace, linux=linux)
    verify(ns, src=MASK, linux=linux)
    verify(ns, size=33, extra=1, linux=linux)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    headers = ((24, ROOT_ID, 0), (32, ROOT_ID, MOUNT), (32, ROOT_ID, MASK),
               (32, MOUNT, 0), (32, MOUNT + 1, 0), (23, ROOT_ID, 0), (32, ROOT_ID, 1))
    locations = []
    for i, (size, parent, cursor) in enumerate(headers):
        at = 3 + 32 * i
        locations.append(BASE + at)
        request(page, BASE + at, size, 0, parent, cursor, 0, 0)
        for j in range(4):
            word, = struct.unpack_from("<Q", page, at + j * 8)
            code.extend([f"movabs ${word:#x}, %rax", f"movq %rax, {BASE + at + j*8:#x}"])
    a, b, c, root, missing, short, invalid = locations
    calls = [
        (NUMBER | TAG, (a, BASE + 303, 1, TAG), 1),
        (NUMBER, (a, BASE + 319, 7, 1), 1),
        (NUMBER, (b, BASE + 335, 1, 0), 0), (NUMBER, (b, BASE + 335, 1, 1), 0),
        (NUMBER, (c, BASE + 351, 1, 0), 0), (NUMBER, (c, BASE + 367, 1, 1), 1),
        (NUMBER, (root, 0, 4, 0), 0), (NUMBER, (missing, 0, 1, 0), -2),
        (NUMBER, (short, 0, 1, 0), -22), (NUMBER, (invalid, 0, 1, 0), -22),
        (NUMBER, (a, 0, 0, 0), 0), (NUMBER, (a, 0, 1, 0), -14),
        (NUMBER, (MASK, 0, 1, 2), -22), (NUMBER, (MASK, MASK, 1000001, 0), -75),
        (NUMBER, (MASK, 0, 1, 0), -14), (NUMBER, (a, BASE + 4088, 1, 0), 1),
        (NUMBER, (a, a, 1, 0), 1),
    ]
    for at in (303, 319, 367, 4088, 3):
        struct.pack_into("<Q", page, at, MOUNT)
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
    (output / "listmount-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
