#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise open file description locks, conflict queries and lifetime."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_metadata_ops as metadata
import test_disk_init_flock as flock
from test_disk_init_credential_guest import check
from build_disk_init_ofd_locks import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
POSIX, QUERY, SET, WAIT = 5, 36, 37, 38
READ, WRITE, UNLOCK = 0, 1, 2
LOCKS, STRIDE, LIMIT = 121120, 72, 1 << 63


def record(kind, start=0, length=0, whence=0, pid=0):
    return struct.pack("<hhIqqiI", kind, whence, 0x12345678, start, length, pid, 0x98765432)


def fixture(ns, **options):
    case = dict(same=True, imode=3, omode=3)
    case.update(options)
    flock.fixture(ns, flock.sx.Case(**case), 0, 0)
    ns.ctx[LOCKS - 8:LOCKS + 9 * STRIDE + 8] = b"previous" + bytes(9 * STRIDE) + b"adjacent"


def held(ns, owner):
    offset = LOCKS + (owner - 1) * STRIDE
    return [(kind - 1, lo, hi) for kind, lo, hi in
            struct.iter_unpack("<QQQ", ns.ctx[offset:offset + STRIDE]) if kind]


def replace(old, typ, left, right):
    # Use the complete set of endpoints to construct a disjoint partition.
    points = sorted({left, right} | {edge for _, a, b in old for edge in (a, b)})
    result = []
    for a, b in zip(points, points[1:]):
        covering = next((k for k, lo, hi in old if lo <= a < hi), UNLOCK)
        kind = typ if left <= a < right else covering
        if kind == UNLOCK:
            continue
        if result and result[-1][0] == kind and result[-1][2] == a:
            result[-1] = kind, result[-1][1], b
        else:
            result.append((kind, a, b))
    return result


def model(ns, fd, cmd, request):
    kind, whence, _, start, length, pid, _ = struct.unpack("<hhIqqiI", request)
    owner, = struct.unpack_from("<Q", ns.ctx, flock.GRAPH + 8 + 32 * fd)
    inode, cursor, mode = struct.unpack_from("<QQQ", ns.ctx, flock.GRAPH + 392 + 48 * (owner - 1))
    size, = struct.unpack_from("<Q", ns.ctx, flock.GRAPH + 776 + 4112 * (inode - 1))
    if kind not in (READ, WRITE, UNLOCK) or whence not in (0, 1, 2) or cmd == POSIX and kind == UNLOCK:
        return -22, None, None
    offset = (0, cursor, size)[whence] + start
    lo = min(offset, offset + length)
    hi = max(offset, offset + length) if length else LIMIT
    if offset >= LIMIT or hi > LIMIT:
        return -75, None, None
    if lo < 0:
        return -22, None, None
    query = cmd in (POSIX, QUERY)
    if not query and kind != UNLOCK and not mode & (kind + 1):
        return -9, None, None
    if cmd != POSIX and pid:
        return -22, None, None
    match = None
    for idx in range(1, 9):
        other, = struct.unpack_from("<Q", ns.ctx, flock.GRAPH + 392 + 48 * (idx - 1))
        same = idx == owner and cmd != POSIX
        if inode != other or same != (kind == UNLOCK):
            continue
        for typ, a, b in held(ns, idx):
            if a < hi and lo < b and (kind != READ or typ != READ):
                match = record(typ, a, 0 if b == LIMIT else b - a, pid=-1)
                break
        if match:
            break
    if query:
        return 0, match or struct.pack("<h", UNLOCK) + request[2:], None
    if kind != UNLOCK and match:
        return -11 if cmd == SET else -95, None, None
    modified = replace(held(ns, owner), kind, lo, hi)
    if len(modified) > 3:
        return -37, None, None
    rows = b"".join(struct.pack("<QQQ", typ + 1, a, b) for typ, a, b in modified)
    return 0, None, (LOCKS + (owner - 1) * STRIDE, rows.ljust(STRIDE, b"\0"))


def verify(ns, fd, cmd, request, *, pos=101, pointer=None, error=None, linux=None):
    rc, reply, update = model(ns, fd, cmd, request) if error is None else (error, None, None)
    if linux is not None:
        require((rc, reply or request) == linux, f"Linux {fd} {cmd} {request!r} {(rc, reply)} {linux}")
    frame = frames.registers(TAG | 72, (TAG | fd, TAG | cmd, BASE + pos if pointer is None else pointer))
    page = bytearray(frames.PAGE)
    if 0 <= pos <= 4064:
        page[pos:pos + 32] = request
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [item for buf, data in zip(buffers, roots, strict=True)
            for item in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "OFD frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if update is not None:
        start, data = update
        ctx[start:start + STRIDE] = data
    if reply is not None:
        page[pos:pos + 32] = reply
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"{fd} {cmd} {request!r} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1

    return rc


def host_checks(library):
    ns = create.sx.namespace(library)
    fixture(ns)
    for pos in range(0, 4096, 7):
        verify(ns, 0, QUERY, record(WRITE), pos=pos, error=-14 if pos > 4064 else None)
    for cmd in (QUERY, SET, WAIT, POSIX):
        for fd in (2, 8, MASK):
            verify(ns, fd, cmd, record(READ), pointer=MASK, error=-9)
        for pointer in (0, MASK, BASE - 1, BASE + 4065):
            verify(ns, 0, cmd, record(READ), pointer=pointer, error=-14)
        for request in (record(-1), record(3), record(READ, whence=-1), record(READ, whence=3),
                        record(READ, pid=7), record(WRITE, -1, 1), record(READ, 1, -2),
                        record(READ, LIMIT - 1, 1, 1), record(WRITE, LIMIT - 1, 2),
                        record(READ, 0, -LIMIT), record(WRITE, -LIMIT, 0)):
            verify(ns, 0, cmd, request, pos=4064)
    for same, shared in ((False, False), (True, False), (True, True)):
        for reverse, typ, request, start in itertools.product((False, True), (READ, WRITE),
                                                               (READ, WRITE, UNLOCK), range(12)):
            fixture(ns, same=same, shared=shared, reverse=reverse)
            verify(ns, 7, SET, record(typ, 4, 5))
            probe = record(request, start, 2)
            for cmd in (QUERY, POSIX, SET, WAIT):
                verify(ns, 5, cmd, probe)
            verify(ns, 1, QUERY, record(UNLOCK))
            verify(ns, 0, QUERY, record(WRITE))
    for mode in (1, 2, 3):
        fixture(ns, imode=mode)
        for kind in (READ, WRITE, UNLOCK):
            verify(ns, 0, QUERY, record(kind))
            verify(ns, 0, SET, record(kind))
            verify(ns, 7, SET, record(kind, pid=8))
    for origin, start, length in itertools.product(range(3), range(-35, 8, 3), (-5, -1, 0, 1, 5)):
        fixture(ns)
        verify(ns, 7, SET, record(READ, start, length, origin))
        verify(ns, 5, QUERY, record(WRITE))
    fixture(ns)
    for request, rc in ((record(WRITE), 0), (record(READ, 5, 5), 0),
                        (record(UNLOCK, 7, 1), -37), (record(WRITE, 5, 5), 0),
                        (record(UNLOCK, 7, 1), 0), (record(READ, 7, 1), 0),
                        (record(WRITE, 7, 1), 0), (record(UNLOCK), 0)):
        require(verify(ns, 0, SET, request) == rc, "record capacity")
        verify(ns, 1, QUERY, record(WRITE))
    for index in (0, STRIDE, STRIDE + 8, STRIDE + 16, 8 * STRIDE):
        fixture(ns)
        ns.ctx[LOCKS + index] = 7
        verify(ns, 7, SET, record(READ), error=-5)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        first = os.open(os.path.join(root, "test"), os.O_CREAT | os.O_RDWR, 0o600)
        second = os.open(os.path.join(root, "test"), os.O_RDWR)
        fds = {0: first, 7: os.dup(first), 1: second, 5: os.dup(second)}
        try:
            os.ftruncate(first, 32)
            os.lseek(first, 1, os.SEEK_SET)
            os.lseek(second, 3, os.SEEK_SET)
            fixture(ns)

            def compare(fd, cmd, request):
                data = C.create_string_buffer(request, 32)
                rc = linux.syscall(72, C.c_ulong(TAG | fds[fd]), C.c_ulong(TAG | cmd), data)
                status = -C.get_errno() if rc == -1 else rc
                verify(ns, fd, cmd, request, linux=(status, data.raw))

            for type_, mode, start in itertools.product((READ, WRITE), (READ, WRITE), range(16)):
                compare(0, SET, record(type_, 4, 7))
                probe = record(mode, start, 3)
                compare(7, QUERY, probe)
                compare(7, POSIX, probe)
                compare(1, QUERY, probe)
                compare(5, SET, probe)
                compare(1, SET, record(UNLOCK))
                compare(7, SET, record(UNLOCK))
            for origin, start, length in itertools.product(range(3), (-33, -4, -1, 0, 1, 5, LIMIT - 1),
                                                            (-7, -1, 0, 1, 7)):
                compare(0, SET, record(WRITE, start, length, origin))
                compare(5, QUERY, record(READ))
                compare(7, SET, record(UNLOCK))
            for kind in (READ, WRITE):
                for where in range(16):
                    compare(0, WAIT, record(kind))
                    compare(7, SET, record(1 - kind, where, 4))
                    compare(1, QUERY, record(WRITE, where, 1))
                    compare(1, QUERY, record(WRITE, where + 4, 1))
                    compare(0, SET, record(UNLOCK))
        finally:
            for fd in fds.values():
                os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    full = record(WRITE)
    middle = record(WRITE, 8, 4)
    unheld = record(UNLOCK)
    rows = {
        101: record(WRITE, 4, 12), 141: full, 181: full, 221: full,
        261: record(READ, 8, 4), 301: record(READ, 8, 4), 341: middle,
        381: middle, 421: record(UNLOCK, 8, 4), 461: unheld, 501: full,
        541: full, 581: full, 621: unheld, 661: full,
    }
    for offset, row in rows.items():
        page[offset:offset + 32] = row
        for i, word in enumerate(struct.unpack("<4Q", row)):
            code.extend([f"movabs ${word:#x}, %rax", f"movq %rax, {BASE + offset + i * 8:#x}"])
    calls = [
        (2, (BASE, 2, 0), 0),
        (2, (BASE, 2, 0), 1),
        (32, (0,), 2),
        (72 | TAG, (TAG, SET | TAG, BASE + 101), 0),
        (72, (1, QUERY, BASE + 141), 0),
        (72, (2, QUERY, BASE + 181), 0),
        (72, (0, POSIX, BASE + 221), 0),
        (72, (2, SET, BASE + 261), 0),
        (72, (1, QUERY, BASE + 301), 0),
        (72, (1, QUERY, BASE + 341), 0),
        (72, (1, SET, BASE + 261), 0),
        (72, (0, SET, BASE + 381), -11),
        (72, (0, WAIT, BASE + 381), -95),
        (72, (1, SET, BASE + 461), 0),
        (72, (2, SET, BASE + 421), 0),
        (72, (1, WAIT, BASE + 381), 0),
        (72, (1, SET, BASE + 461), 0),
        (3, (0,), 0),
        (72, (1, QUERY, BASE + 501), 0),
        (436, (2, 2, 4), 0),
        (72, (1, SET, BASE + 101), -11),
        (33, (1, 2), 2),
        (72, (1, SET, BASE + 101), 0),
        (2, (BASE, 2, 0), 0),
        (72, (0, QUERY, BASE + 541), 0),
        (436, (1, 2, 0), 0),
        (72, (0, WAIT, BASE + 581), 0),
        (72, (0, QUERY, BASE + 621), 0),
        (72, (0, SET, BASE + 461), 0),
        (72, (0, POSIX, BASE + 661), 0),
        (72, (0, SET, BASE + 4065), -14),
        (72, (7, QUERY, MASK), -9),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    for offset in (141, 221, 541):
        page[offset:offset + 32] = record(WRITE, 4, 12, pid=-1)
    page[181:213] = unheld
    page[301:333] = record(UNLOCK, 8, 4)
    page[341:373] = record(READ, 8, 4, pid=-1)
    page[501:533] = record(WRITE, 4, 4, pid=-1)
    page[621:653] = record(WRITE, pid=-1)
    page[661:693] = unheld
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def abi_checks(output, directory=None, metadata_object=None):
    inner = dict(metadata.INNER, file_fd=([7, 1], 1, 10, 2))
    return metadata.abi_checks(output, directory, metadata_object, inner=inner)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["abi"] = abi_checks(output)
    result["host"] = host_checks(library)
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
    (output / "ofd-locks-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
