#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate process-owned locks and interaction with open-description locks."""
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
import test_disk_init_ofd_locks as ofd
import test_disk_init_flock as flock
from test_disk_init_credential_guest import check
from build_disk_init_posix_locks import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GET, SET, WAIT = 5, 6, 7
READ, WRITE, UNLOCK = 0, 1, 2
START, STRIDE = 121840, ofd.STRIDE
record = ofd.record
abi_checks = ofd.abi_checks


def fixture(ns, **options):
    ofd.fixture(ns, **options)
    ns.ctx[START - 8:START + STRIDE * 2 + 8] = b"previous" + bytes(STRIDE * 2) + b"adjacent"


def verify(ns, fd, cmd, request, rc, *, reply=None, owner=None, intervals=(),
           pointer=None, pos=4059, linux=None):
    if linux is not None:
        require(linux == (rc, reply or request), f"Linux {cmd} {request!r} {rc} {reply} {linux}")
    update = None
    if owner is not None:
        require(rc == 0 and len(intervals) <= 3, "invalid process transition")
        rows = b"".join(struct.pack("<QQQ", typ + 1, a, b) for typ, a, b in intervals)
        update = ofd.LOCKS + (owner - 1) * STRIDE, rows.ljust(STRIDE, b"\0")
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
    require(ns.fn(*argv) == 0, "POSIX frame rejected")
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



def close_case(ns, nr, args, answer, cleared):
    frame = frames.registers(nr, [*args, *([0] * (3 - len(args)))])
    before = bytearray(ns.ctx[START - 8:START + 2 * STRIDE + 8])
    status, raw, page, state = frames.invoke(ns.fn, frame, bytes(ns.ctx))
    for inode in cleared:
        at = 8 + (inode - 1) * STRIDE
        before[at:at + STRIDE] = bytes(STRIDE)
    frame[14] = answer & MASK
    result = state[START - 8:START + 2 * STRIDE + 8]
    require(status == 0 and raw == struct.pack("<20Q", *frame)
            and page == frames.PAGE and result == before, f"close {nr} {args}")
    ns.ctx[:] = state
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    for reverse, same in itertools.product((False, True), repeat=2):
        first = 2 if reverse else 1
        other = first if same else 3 - first
        for kind, start, length in itertools.product((READ, WRITE, UNLOCK), range(0, 12), (-2, 0, 3)):
            fixture(ns, reverse=reverse, same=same)
            verify(ns, 7, SET, record(WRITE, 4, 5, pid=-1), 0,
                   owner=10 + first, intervals=[(WRITE, 4, 9)])
            verify(ns, 0, GET, record(READ), 0, reply=record(UNLOCK))
            verify(ns, 7, ofd.QUERY, record(READ), 0, reply=record(WRITE, 4, 5, pid=1))
            verify(ns, 1, ofd.QUERY, record(READ), 0,
                   reply=record(WRITE, 4, 5, pid=1) if same else record(UNLOCK))
            probe = record(kind, start, length)
            if start + length < 0:
                verify(ns, 1, SET, probe, -22)
                continue
            existing = [(WRITE, 4, 9)] if same else []
            lo, hi = sorted((start, start + length)) if length else (start, ofd.LIMIT)
            after = ofd.replace(existing, kind, lo, hi)
            verify(ns, 1, WAIT, probe, 0, owner=10 + other, intervals=after)
            first_record = record(UNLOCK)
            if after:
                typ, a, b = after[0]
                first_record = record(typ, a, 0 if b == ofd.LIMIT else b - a, pid=1)
            verify(ns, 5, ofd.QUERY, record(WRITE), 0, reply=first_record)
    for reverse in (False, True):
        first = 2 if reverse else 1
        other = 3 - first
        for nr, args, answer, clear in (
                (3, (0,), 0, (first,)), (3, (6,), -9, ()),
                (33, (7, 7), 7, ()), (33, (7, 0), 0, (first,)),
                (33, (0, 5), 5, (other,)), (292, (0, 1, 0), 1, (other,)),
                (292, (0, 1, 1), -22, ()), (33, (8, 7), -9, ()),
                (436, (0, 7, 4), 0, ()), (436, (0, 0, 0), 0, (first,)),
                (436, (1, 5, 0), 0, (other,)), (436, (0, 1, 0), 0, (1, 2)),
                (436, (0, MASK, 0), 0, (1, 2)), (436, (5, 4, 0), -22, ())):
            fixture(ns, reverse=reverse, same=False)
            for fd, inode in ((0, first), (1, other)):
                verify(ns, fd, SET, record(WRITE), 0,
                       owner=10 + inode, intervals=[(WRITE, 0, ofd.LIMIT)])
            close_case(ns, nr, args, answer, clear)
    for mode in (1, 2, 3):
        fixture(ns, imode=mode)
        for cmd in (SET, WAIT):
            verify(ns, 0, cmd, record(READ, -1), -22)
            verify(ns, 0, cmd, record(READ), -14, pointer=0)
            verify(ns, MASK, cmd, record(READ), -9, pointer=MASK)
            kind = READ if mode == 2 else WRITE
            if mode != 3:
                verify(ns, 0, cmd, record(kind), -9)
    fixture(ns)
    verify(ns, 7, ofd.SET, record(WRITE), 0, owner=2, intervals=[(WRITE, 0, ofd.LIMIT)])
    verify(ns, 7, GET, record(READ), 0, reply=record(WRITE, pid=-1))
    verify(ns, 7, SET, record(READ), -11)
    verify(ns, 0, WAIT, record(WRITE), -95)
    verify(ns, 7, ofd.SET, record(UNLOCK), 0, owner=2)
    verify(ns, 7, SET, record(READ), 0, owner=11, intervals=[(READ, 0, ofd.LIMIT)])
    verify(ns, 5, ofd.WAIT, record(WRITE), -95)
    verify(ns, 5, ofd.SET, record(WRITE), -11)
    verify(ns, 5, ofd.QUERY, record(UNLOCK), 0, reply=record(UNLOCK))
    ns.ctx[START] = 255
    verify(ns, 5, GET, record(READ), -5)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        left = os.path.join(root, "file")
        first = os.open(left, os.O_CREAT | os.O_RDWR, 0o600)
        second = os.open(left, os.O_RDWR)
        fds = {0: first, 7: os.dup(first), 1: second, 5: os.dup(second)}
        try:
            fixture(ns)

            def compare(fd, cmd, request, rc=0, **expected):
                data = C.create_string_buffer(request, 32)
                result = linux.syscall(72, fds[fd], cmd, data)
                actual = -C.get_errno() if result == -1 else result
                reply = bytearray(data.raw)
                if cmd == ofd.QUERY:
                    pid, = struct.unpack_from("<i", reply, 24)
                    if pid > 0:
                        require(pid == os.getpid(), "unexpected Linux owner")
                        struct.pack_into("<i", reply, 24, 1)
                verify(ns, fd, cmd, request, rc, linux=(actual, bytes(reply)), **expected)

            for typ, start in itertools.product((READ, WRITE), range(80)):
                lo, hi = start, start + 4
                op = record(typ, lo, 4)
                probe = record(WRITE, lo, 1)
                free = record(UNLOCK, lo, 1)
                compare(7, SET, op, owner=11, intervals=[(typ, lo, hi)])
                compare(1, GET, probe, reply=free)
                compare(5, ofd.QUERY, probe, reply=record(typ, lo, 4, pid=1))
                compare(0, ofd.SET, probe, -11)
                compare(1, WAIT, record(UNLOCK, hi, -4), owner=11)
                compare(5, ofd.SET, op, owner=7, intervals=[(typ, lo, hi)])
                compare(7, GET, probe, reply=record(typ, lo, 4, pid=-1))
                compare(0, SET, probe, -11)
                compare(1, ofd.SET, record(UNLOCK), owner=7)
            compare(0, SET, record(WRITE), owner=11, intervals=[(WRITE, 0, ofd.LIMIT)])
            os.close(fds.pop(5))
            close_case(ns, 3, (5,), 0, (1,))
            compare(7, ofd.QUERY, record(READ), reply=record(UNLOCK))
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
    rows = {
        101: record(WRITE, 4, 7), 141: record(WRITE), 181: record(READ),
        221: record(READ), 261: record(READ), 301: record(READ),
        341: record(WRITE), 381: record(UNLOCK), 421: record(WRITE),
        461: record(READ), 501: record(READ), 541: record(READ),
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
        (72, (1, GET, BASE + 141), 0),
        (72, (1, ofd.QUERY, BASE + 181), 0),
        (72, (0, ofd.SET, BASE + 101), -11),
        (33, (0, 0), 0),
        (436, (1, 1, 4), 0),
        (72, (2, ofd.QUERY, BASE + 221), 0),
        (3, (1,), 0),
        (72, (2, ofd.QUERY, BASE + 261), 0),
        (72, (0, ofd.SET, BASE + 101), 0),
        (72, (2, GET, BASE + 301), 0),
        (72, (0, SET, BASE + 101), -11),
        (72, (2, WAIT, BASE + 101), -95),
        (3, (0,), 0),
        (72, (2, GET, BASE + 341), 0),
        (72, (2, ofd.SET, BASE + 381), 0),
        (72, (2, WAIT, BASE + 101), 0),
        (2, (BASE + 8, 2, 0), 0),
        (72, (0, SET, BASE + 101), 0),
        (33, (0, 2), 2),
        (2, (BASE, 2, 0), 1),
        (72, (1, ofd.QUERY, BASE + 421), 0),
        (72, (2, ofd.QUERY, BASE + 461), 0),
        (436, (0, 0, 0), 0),
        (72, (2, ofd.QUERY, BASE + 501), 0),
        (72, (1, SET, BASE + 101), 0),
        (87, (BASE,), 0),
        (72, (1, ofd.QUERY, BASE + 541), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    for offset in (141, 261, 421, 501):
        page[offset:offset + 32] = record(UNLOCK)
    for offset in (181, 221, 461, 541):
        page[offset:offset + 32] = record(WRITE, 4, 7, pid=1)
    for offset in (301, 341):
        page[offset:offset + 32] = record(WRITE, 4, 7, pid=-1)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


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
    (output / "posix-locks-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
