#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the fair scheduling interval and the one-CPU affinity intersection."""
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
import test_disk_init_scheduler_attr as attrs
import test_disk_init_metadata_route as route
from test_disk_init_credential_guest import check
from build_disk_init_scheduler_cpu import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
INTERVAL, SETCPU, GETCPU = 148, 203, 204
LOW = 0xffffffff
DIRECT = {*attrs.DIRECT, INTERVAL, SETCPU}
abi_checks = writes.abi_checks


def verify(ns, nr, pid, rc, *, ptr=BASE + 11, length=8, bits=0, nanos=0):
    page = bytearray(frames.PAGE)
    pos = ptr - BASE
    if nr == SETCPU and 0 <= pos < 4096:
        count = min(8, 4096 - pos)
        page[pos:pos + count] = bits.to_bytes(8, "little")[:count]
    first = TAG | (pid & LOW)
    args = ((first, ptr, MASK) if nr == INTERVAL else (first, TAG | (length & LOW), ptr))
    frame = frames.registers(TAG | nr, args)
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "scheduler CPU frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if nr == INTERVAL and rc == 0:
        struct.pack_into("<2Q", page, pos, 0, nanos)
    if nr == GETCPU and rc == 8:
        struct.pack_into("<Q", page, pos, 1)
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"{nr} pid {pid} ptr {ptr} length {length} bits {bits} rc {rc} "
                             f"root {i} byte {j} actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    attrs.prepare(ns)
    for pid, length, mask in itertools.product((0, 1, 2, -1), (*range(10), 16, LOW),
                                               (0, 1, 2, 3, MASK - 1, MASK)):
        count = min(length, 8)
        address = BASE + 4096 - count
        rc = -3 if pid not in (0, 1) else 0 if length and mask & 1 else -22
        verify(ns, SETCPU, pid, rc, length=length, ptr=address, bits=mask)
        verify(ns, SETCPU, pid, -14 if length else rc, length=length, ptr=address + 1, bits=mask)
    for bits in range(256):
        verify(ns, SETCPU, 1, 0 if bits & 1 else -22, length=1, bits=bits)
        verify(ns, GETCPU, 0, 8, ptr=BASE + 4088)
    for runtime in (0, 100000, *range(999999, 100000000, 1000000),
                    *range(1000000, 100000001, 1000000)):
        attrs.prepare(ns, (3, 1, runtime, 0, 1024))
        rounded = runtime // 1000000 * 1000000
        for ptr in (BASE, BASE + 13, BASE + 4080):
            verify(ns, INTERVAL, 0, 0, ptr=ptr, nanos=rounded)
        verify(ns, INTERVAL, 1, -14, ptr=BASE + 4081)
    for ptr in (0, 1, MASK, BASE - 1, BASE + 4096):
        verify(ns, INTERVAL, -1, -22, ptr=ptr)
        verify(ns, INTERVAL, 2, -3, ptr=ptr)
        verify(ns, INTERVAL, 0, -14, ptr=ptr)
        verify(ns, SETCPU, 0, -14, ptr=ptr, length=1)
        verify(ns, SETCPU, 0, -22, ptr=ptr, length=0)
    struct.pack_into("<Q", ns.ctx, attrs.SLICE, MASK)
    verify(ns, INTERVAL, 0, -5)
    return dict(frames=ns.calls)


def linux_child(path):
    sys.stdout.flush()
    pid = os.fork()
    if pid:
        _, status = os.waitpid(pid, 0)
        require(os.waitstatus_to_exitcode(status) == 0, "Linux scheduling child")
        return
    os.setsid()
    ns = create.sx.namespace(path)
    attrs.prepare(ns)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long

    def raw(*args):
        rc = linux.syscall(*args)
        return -C.get_errno() if rc == -1 else rc

    # Map one available host CPU to CPU 0 in the single-processor guest.
    cpu = min(os.sched_getaffinity(0))
    width = 8 * (1 + cpu // 64)
    for pid, length, bits in itertools.product((0, 1), (0, width, width + 8, 128 + width), (0, 1)):
        task = os.getpid() if pid else 0
        buf = C.create_string_buffer((bits << cpu).to_bytes(128 + width, "little"))
        rc = raw(SETCPU, task, length, C.byref(buf))
        verify(ns, SETCPU, pid, rc, length=length, bits=bits)
        require(rc == (0 if length and bits else -22), "Linux affinity intersection")
        if rc == 0:
            require(os.sched_getaffinity(0) == {cpu}, "Linux affinity publication")
            verify(ns, GETCPU, pid, 8)
    for task in (-1, 0x7fffffff, 0, os.getpid()):
        pid = 1 if task == os.getpid() else task
        for ptr in (0, 1):
            rc = raw(INTERVAL, task, C.c_void_p(ptr))
            verify(ns, INTERVAL, pid, rc, ptr=ptr)
            for length in (0, 1):
                rc = raw(SETCPU, task, length, C.c_void_p(ptr))
                verify(ns, SETCPU, pid, rc, ptr=ptr, length=length)
    nice = 20 - raw(140, 0, 0)
    attrs.prepare(ns, (0, nice, 0, 0, 1024))
    for mode, runtime in itertools.product((0, 3), (1, 700000, 20000000, 40000000,
                                                     60000000, 80000000, 100000000)):
        payload = attrs.packet(mode, nice, runtime)
        value = C.create_string_buffer(payload)
        require(raw(attrs.SET, 0, C.byref(value), 0) == 0, "Linux slice request")
        attrs.verify(ns, attrs.SET, 0, payload=payload,
                     updated=(mode, nice, max(100000, runtime), 0, 1024))
        for pid in (0, 1):
            out = C.create_string_buffer(b"\x92" * 30, 30)
            rc = raw(INTERVAL, os.getpid() if pid else 0, C.byref(out, 7))
            sec, nanos = struct.unpack_from("<2q", out.raw, 7)
            require(rc == 0 and sec == 0 and out.raw[:7] == out.raw[-7:] == b"\x92" * 7,
                    "Linux timespec output")
            verify(ns, INTERVAL, pid, rc, nanos=nanos)
    print(json.dumps(ns.calls), flush=True)
    os._exit(0)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for offset, data in ((0, struct.pack("<4Q", 1, 2, 0, MASK)),
                         (32, attrs.packet(3, 0, 3499999)),
                         (96, attrs.packet(0, 0, 100000001)),
                         (160, attrs.packet(3, 0, 100000)),
                         (4088, struct.pack("<Q", 1))):
        page[offset:offset + len(data)] = data
        for j in range(0, len(data), 8):
            word = int.from_bytes(data[j:j + 8], "little")
            code.extend([f"movabs ${word:#x}, %rax", f"movq %rax, {BASE + offset + j:#x}"])
    for pos in (259, 271, 293):
        struct.pack_into("<Q", page, pos, 1)
    for pos, nanos in ((311, 0), (333, 3000000), (355, 100000000), (4080, 0)):
        struct.pack_into("<QQ", page, pos, 0, nanos)
    calls = [
        (GETCPU, (0, 8, BASE + 259), 8),
        (SETCPU, (1, 1, BASE), 0),
        (SETCPU, (1, 8, BASE + 8), -22),
        (SETCPU, (0, 1, BASE + 16), -22),
        (SETCPU, (0, 0, 0), -22),
        (SETCPU, (2, 1, BASE), -3),
        (SETCPU, (MASK, 1, BASE), -3),
        (SETCPU, (2, 1, 0), -14),
        (SETCPU, (0, 8, BASE + 4089), -14),
        (GETCPU, (1, 8, BASE + 271), 8),
        (SETCPU, (0, 32, BASE + 4088), 0),
        (SETCPU, (1, 8, BASE + 24), 0),
        (GETCPU, (1, 16, BASE + 293), 8),
        (INTERVAL, (0, BASE + 311), 0),
        (attrs.SET, (1, BASE + 32, 0), 0),
        (INTERVAL, (1, BASE + 333), 0),
        (attrs.SET, (0, BASE + 96, 0), 0),
        (INTERVAL, (0, BASE + 355), 0),
        (INTERVAL, (2, BASE + 355), -3),
        (INTERVAL, (MASK, 0), -22),
        (INTERVAL, (1, 0), -14),
        (INTERVAL, (0, BASE + 4081), -14),
        (attrs.SET, (0, BASE + 160, 0), 0),
        (INTERVAL, (1, BASE + 4080), 0),
    ]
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
    result["selector"] = route.selector_checks(library, extra=DIRECT)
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
    (output / "scheduler-cpu-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
