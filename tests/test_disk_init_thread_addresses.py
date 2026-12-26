#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify native thread-address registration and ordered pointer stores."""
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

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_memfd_write as writes
import test_disk_init_scheduler_cpu as cpu
import test_disk_init_metadata_route as route
from test_disk_init_credential_guest import check
from build_disk_init_thread_addresses import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
PRCTL, TID, SET, GET = 157, 218, 273, 274
GET_TID = 40
ROBUST, CLEAR = 122376, 122384
DIRECT = {*cpu.DIRECT, TID, SET, GET}
OPTIONS = {GET_TID}
abi_checks = writes.abi_checks


def prepare(ns):
    ns.ctx[ROBUST - 8:CLEAR + 16] = b"previous" + bytes(16) + b"adjacent"


def verify(ns, nr, args, rc):
    frame = frames.registers(TAG | nr, args)
    ctx = bytearray(ns.ctx)
    page = bytearray(frames.PAGE)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "thread address frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    head, tid = struct.unpack_from("<2Q", ctx, ROBUST)
    a, b, c = args
    if nr == SET and rc == 0:
        struct.pack_into("<Q", ctx, ROBUST, a)
    if nr == TID and rc == 1:
        struct.pack_into("<Q", ctx, CLEAR, a)
    if nr == GET and (a & 0xffffffff) in (0, 1) and head < (1 << 64) - 4095:
        if BASE <= c <= BASE + 4088:
            struct.pack_into("<Q", page, c - BASE, 24)
            if rc == 0:
                struct.pack_into("<Q", page, b - BASE, head)
    if nr == PRCTL and rc == 0:
        struct.pack_into("<Q", page, b - BASE, tid)
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"{nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    prepare(ns)
    verify(ns, GET, (0, BASE, BASE + 16), 0)
    verify(ns, PRCTL, (GET_TID, BASE, MASK), 0)
    for head in (0, BASE + 33, BASE + 4095, 1, TAG | BASE, MASK - 4095, MASK - 4094, MASK):
        verify(ns, SET, (head, 24, MASK), 0)
        verify(ns, TID, (head ^ 0x1234, MASK, MASK), 1)
        for length in (0, 1, 12, 16, 23, 25, 32, TAG | 24, MASK):
            verify(ns, SET, (BASE + 100, length, 0), -22)
        for pid, pos in itertools.product((0, 1, 2, 0xffffffff), (0, 1, 7, 8, 4088, 4089)):
            rc = (-3 if pid > 1 else head - (1 << 64) if head >= (1 << 64) - 4095
                  else -14 if pos > 4088 else 0)
            verify(ns, GET, (TAG | pid, BASE + pos, BASE + 2), rc)
            verify(ns, GET, (TAG | pid, BASE + 2, BASE + pos), rc)
            verify(ns, PRCTL, (TAG | GET_TID, BASE + pos, MASK), -14 if pos > 4088 else 0)
    for i in range(0, 4096, 4):
        verify(ns, SET, (BASE + i, 24, MASK), 0)
        verify(ns, GET, (0, BASE + i, BASE + 53), -14 if i > 4088 else 0)
        verify(ns, TID, (BASE + i, 0, 0), 1)
        verify(ns, PRCTL, (GET_TID, BASE + i, 0), -14 if i > 4088 else 0)
    return dict(frames=ns.calls)


def linux_child(path):
    sys.stdout.flush()
    pid = os.fork()
    if pid:
        _, status = os.waitpid(pid, 0)
        require(os.waitstatus_to_exitcode(status) == 0, "Linux thread-address child")
        return
    ns = create.sx.namespace(path)
    prepare(ns)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long

    def raw(*args):
        rc = linux.syscall(*args)
        return -C.get_errno() if rc == -1 else rc

    old_head, old_size, old_tid = C.c_ulong(), C.c_ulong(), C.c_ulong()
    require(raw(GET, 0, C.byref(old_head), C.byref(old_size)) == 0 and old_size.value == 24,
            "Linux robust list query")
    require(raw(PRCTL, GET_TID, C.byref(old_tid), 0, 0, 0) == 0, "Linux PR_GET_TID_ADDRESS")
    head = C.create_string_buffer(24)
    struct.pack_into("<3Q", head, 0, C.addressof(head), 0, 0)
    tid = C.c_int(123)
    try:
        for pointer in (0, C.addressof(head), 0):
            for size in (0, 12, 16, 23, 25, TAG | 24, MASK, 24):
                rc = raw(SET, C.c_void_p(pointer), C.c_ulong(size))
                verify(ns, SET, (pointer, size, MASK), rc)
            for task, first, second in itertools.product((0, 1, -1, 0x7fffffff),
                                                        (None, 0, 1, 8, 15), (None, 0, 7, 16)):
                data = C.create_string_buffer(b"\xa5" * 32, 32)
                actual = os.getpid() if task == 1 else task
                dest = None if first is None else C.byref(data, first)
                length = None if second is None else C.byref(data, second)
                rc = raw(GET, actual, dest, length)
                expected = bytearray(b"\xa5" * 32)
                if task in (0, 1) and second is not None:
                    struct.pack_into("<Q", expected, second, 24)
                    if first is not None:
                        struct.pack_into("<Q", expected, first, pointer)
                require(data.raw == expected, "Linux robust list store order")
                a = TAG | (task & 0xffffffff)
                b = 0 if first is None else BASE + first
                c = 0 if second is None else BASE + second
                verify(ns, GET, (a, b, c), rc)
        for pointer in (0, C.addressof(tid), 0):
            require(raw(TID, C.c_void_p(pointer)) == os.getpid(), "Linux returned TID")
            verify(ns, TID, (pointer, 0, 0), 1)
            for offset in (None, 0, 1, 7, 8, 16):
                data = C.create_string_buffer(b"\xa5" * 32, 32)
                output = None if offset is None else C.byref(data, offset)
                rc = raw(PRCTL, GET_TID, output, 1, 1, 1)
                expected = bytearray(b"\xa5" * 32)
                if offset is not None:
                    struct.pack_into("<Q", expected, offset, pointer)
                require(data.raw == expected and tid.value == 123, "Linux clear address")
                verify(ns, PRCTL, (GET_TID, 0 if offset is None else BASE + offset, 1), rc)
    finally:
        require(raw(SET, old_head, old_size) == 0, "restore Linux robust list")
        require(raw(TID, old_tid) == os.getpid(), "restore Linux clear address")
    print(json.dumps(ns.calls), flush=True)
    os._exit(0)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, value in ((0, BASE), (8, 0), (16, 0), (24, 123)):
        struct.pack_into("<Q", page, off, value)
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    calls = [
        (GET, (0, BASE + 65, BASE + 75), 0),
        (PRCTL, (GET_TID, BASE + 85), 0),
        (SET, (BASE, 24), 0),
        (TID, (BASE + 24,), 1),
        (GET, (1, BASE + 95, BASE + 105), 0),
        (PRCTL, (TAG | GET_TID, BASE + 115), 0),
        (SET, (0, TAG | 24), -22),
        (GET, (TAG | 1, BASE + 130, BASE + 126), 0),
        (GET, (0, BASE + 150, BASE + 150), 0),
        (GET, (2, 0, 0), -3),
        (GET, (MASK, 0, BASE + 180), -3),
        (GET, (0, 0, BASE + 190), -14),
        (GET, (0, BASE + 200, BASE + 4089), -14),
        (GET, (1, BASE + 4089, BASE + 210), -14),
        (GET, (0, BASE + 4088, BASE + 220), 0),
        (PRCTL, (GET_TID, BASE + 4089), -14),
        (TID, (0,), 1),
        (PRCTL, (GET_TID, BASE + 230), 0),
        (GET, (0, BASE + 240, BASE + 250), 0),
        (SET, (0, 24), 0),
        (GET, (1, BASE + 260, BASE + 270), 0),
    ]
    for off, value in ((65, 0), (75, 24), (85, 0), (95, BASE), (105, 24), (115, BASE + 24),
                       (126, 24), (130, BASE), (150, BASE), (190, 24), (210, 24), (220, 24),
                       (4088, BASE), (230, 0), (240, BASE), (250, 24), (260, 0), (270, 24)):
        struct.pack_into("<Q", page, off, value)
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
    result["selector"] = route.selector_checks(library, extra=DIRECT, prctl=OPTIONS)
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
    (output / "thread-addresses-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
