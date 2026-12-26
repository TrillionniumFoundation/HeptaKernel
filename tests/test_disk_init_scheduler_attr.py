#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare versioned scheduler attributes and their legacy views with Linux."""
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
import test_disk_init_priorities as priorities
import test_disk_init_scheduler_policy as policy
import test_disk_init_metadata_route as route
from test_disk_init_credential_guest import check
from build_disk_init_scheduler_attr import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
SET, GET, LOW = 314, 315, 0xffffffff
RESET, SLICE, LIMITS = policy.RESET, 122352, 122360
DEFAULT = 700000
DIRECT = {*policy.DIRECT, SET, GET}
abi_checks = writes.abi_checks


def packet(mode=0, nice=0, runtime=0, *, size=56, flags=0, priority=0, minimum=0, maximum=1024):
    data = struct.pack("<IIQiIQQQII", size, mode, flags, nice, priority, runtime,
                       0, 0, minimum, maximum)
    return data.ljust(min(size, 4096), b"\0")


def record(state, size):
    mode, nice, runtime, low, high = state
    data = packet(mode & ~RESET, nice, runtime or DEFAULT, size=min(56, size),
                  flags=int(bool(mode & RESET)), minimum=low, maximum=high)
    return data[:size].ljust(size, b"\0")


def prepare(ns, initial=(0, 0, 0, 0, 1024)):
    mode, nice, runtime, low, high = initial
    priorities.prepare(ns, nice, policy=mode)
    struct.pack_into("<QII", ns.ctx, SLICE, runtime, low, 1024 - high)
    ns.ctx[LIMITS + 8:LIMITS + 16] = b"sentinel"


def verify(ns, nr, rc, *, pid=0, ptr=BASE + 11, flags=0, size=56, payload=None,
           updated=None, observed=None):
    args = TAG | (pid & LOW), ptr, TAG | ((size if nr == GET else flags) & LOW)
    frame = frames.registers(TAG | nr, args)
    frame[5] = TAG | (flags & LOW) if nr == GET else MASK
    ctx = bytearray(ns.ctx)
    page = bytearray(frames.PAGE)
    pos = ptr - BASE
    if payload is not None and 0 <= pos < 4096:
        copied = min(len(payload), 4096 - pos)
        page[pos:pos + copied] = payload[:copied]
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "attribute frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if rc == 0 and nr == SET:
        mode, nice, runtime, low, high = updated
        struct.pack_into("<Q", ctx, priorities.NICE, nice)
        struct.pack_into("<Q", ctx, policy.STATE, mode)
        struct.pack_into("<QII", ctx, SLICE, runtime, low, 1024 - high)
    if rc == -7 and nr == SET:
        struct.pack_into("<I", page, pos, 56)
    if rc == 0 and nr == GET:
        require(len(observed) == size, "attribute output size")
        page[pos:pos + size] = observed
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"{nr} pid {pid} flags {flags} size {size} ptr {ptr} rc {rc} "
                             f"input {str(payload)[:80]} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    for mode, reset, nice in itertools.product((0, 3, 5), (0, RESET), (0, 7, 19)):
        state = (mode | reset, nice, 0, 257, 1010)
        prepare(ns, state)
        for size in (*range(48, 67), 256, 4095, 4096):
            verify(ns, GET, 0, pid=1, size=size, ptr=BASE + 4096 - size,
                   observed=record(state, size))
            verify(ns, GET, -14, size=size, ptr=BASE + 4097 - size)
    prepare(ns)
    for length in (0, 1, 4, 47, 4097, LOW):
        verify(ns, GET, -22, size=length)
        if length:
            verify(ns, SET, -7, payload=packet(size=length), ptr=BASE + 4092)
    for size in (0, *range(48, 70), 128, 4096):
        at = BASE + 4096 - (size or 48)
        for runtime in (0, 1, 99999, 100000, DEFAULT, 100000000, 100000001, MASK):
            state = (3, 9, min(100000000, max(100000, runtime)) if runtime else 0, 0, 1024)
            prepare(ns)
            verify(ns, SET, 0, payload=packet(3, 9, runtime, size=size), ptr=at, updated=state)
            verify(ns, GET, 0, observed=record(state, 56))
            verify(ns, SET, -14, payload=packet(3, 9, runtime, size=size), ptr=at + 1)
        if size > 56:
            verify(ns, SET, -7, payload=packet(size=size)[:-1] + b"\1", ptr=at)
    for lo, hi, flags in itertools.product((0, 1, 127, 512, 1024, 1025, LOW),
                                            (0, 7, 1023, 1024, 1025, LOW), (32, 64, 96)):
        prepare(ns)
        low = lo if flags & 32 and lo != LOW else 0
        high = hi if flags & 64 and hi != LOW else 1024
        state = (0, 0, 0, low, high)
        valid = low <= high <= 1024
        verify(ns, SET, 0 if valid else -22,
               payload=packet(flags=flags, minimum=lo, maximum=hi), updated=state)
        if valid:
            verify(ns, GET, 0, observed=record(state, 56))
    prepare(ns, (3, 5, 300000, 200, 900))
    for payload, rc in ((packet(nice=4), -1), (packet(nice=-1), -1), (packet(mode=1), -22),
                        (packet(mode=2, priority=1), -1), (packet(flags=96, size=55), -22),
                        (packet(mode=LOW, flags=8), -22), (packet(flags=128), -22),
                        (packet(RESET), -22), (packet(3, 5, flags=32, minimum=901), -22)):
        verify(ns, SET, rc, payload=payload)
    for nr in (SET, GET):
        verify(ns, nr, -22, pid=-1, ptr=1)
        verify(ns, nr, -22, ptr=0)
        verify(ns, nr, -22, flags=1)
        verify(ns, nr, -3, pid=2, payload=packet())
        verify(ns, nr, -3 if nr == GET else -14, pid=2, ptr=1)
        for address in (1, BASE - 1, BASE + 4093, MASK):
            verify(ns, nr, -14, ptr=address)
    for off, bad in ((SLICE, 99999), (SLICE, MASK), (LIMITS, 1025),
                     (LIMITS, 1024 << 32 | 1), (policy.STATE, 7), (priorities.NICE, 20)):
        prepare(ns)
        struct.pack_into("<Q", ns.ctx, off, bad)
        verify(ns, GET, -5)
        verify(ns, SET, -5, payload=packet())
    return dict(frames=ns.calls)


def linux_child(path):
    sys.stdout.flush()
    pid = os.fork()
    if pid:
        _, status = os.waitpid(pid, 0)
        require(os.waitstatus_to_exitcode(status) == 0, "Linux attribute child")
        return
    os.setsid()
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long

    def raw(*args):
        rc = linux.syscall(*args)
        return -C.get_errno() if rc == -1 else rc

    def read(size=56):
        page = C.create_string_buffer(b"\xa5" * 4112, 4112)
        rc = raw(GET, os.getpid(), C.byref(page, 7), size, 0)
        data = page.raw
        length = 0 if rc < 0 else size
        require(data[:7] == b"\xa5" * 7 and data[7 + length:] == b"\xa5" * (4105 - length),
                "Linux output boundary")
        return rc, data[7:7 + length]

    def current():
        rc, payload = read()
        require(rc == 0, "Linux sched_getattr")
        _, mode, flags, nice, _, runtime, _, _, low, high = struct.unpack("<IIQiIQQQII", payload)
        return mode | (RESET if flags & 1 else 0), nice, runtime, low, high

    def apply(payload):
        buf = C.create_string_buffer(b"\x71" * 7 + payload + b"\xa5" * 8)
        rc = raw(SET, 0, C.byref(buf, 7), 0)
        expected = bytearray(b"\x71" * 7 + payload + b"\xa5" * 8 + b"\0")
        if rc == -7:
            struct.pack_into("<I", expected, 7, 56)
        require(buf.raw == expected, "Linux input writeback")
        state = current()
        verify(ns, SET, rc, payload=payload, ptr=BASE, updated=state)
        rc, data = read()
        verify(ns, GET, rc, pid=1, observed=data)
        policy.verify(ns, policy.GETSCHED, 1, raw(policy.GETSCHED, os.getpid()))
        priorities.verify(ns, priorities.GET, 0, 0, 0, raw(priorities.GET, 0, 0))

    initial = current()
    nice = initial[1]
    require(initial[0] in (0, 3) and 0 <= nice <= 19, "expected ordinary scheduling policy")
    prepare(ns, initial)
    for length in (0, 1, 47, *range(48, 69), 250, 4096, 4097):
        rc, observed = read(length)
        verify(ns, GET, rc, ptr=BASE, size=length, observed=observed)
        apply(packet(3, nice, 500000, size=length))
        if 56 < length <= 4096:
            apply(packet(3, nice, 500000, size=length)[:-1] + b"\1")
    for runtime in (1, 99999, 100000, 1800000, 99999999, 100000000, MASK):
        apply(packet(0, nice, runtime))
    for flags in (0, 2, 4, 8, 16, 24, 32, 64, 96, 128):
        apply(packet(3, nice, 500000, flags=flags, minimum=101, maximum=907))
    for minimum, maximum in ((0, 0), (1024, 1024), (501, 500), (1025, 900), (LOW, LOW)):
        apply(packet(3, nice, 1000000, flags=96, minimum=minimum, maximum=maximum))
    for mode, requested, flags in ((0, -1, 0), (3, 99, 1), (0, 19, 8), (3, 19, 0), (5, 1, 1)):
        apply(packet(mode, requested, 900000, flags=flags))
    print(json.dumps(ns.calls), flush=True)
    os._exit(0)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    inputs = (
        packet(3, 5, 99999, flags=96, minimum=201, maximum=900),
        packet(0, 4, 1000000),
        packet(0, 10, 400000000, flags=8),
        packet(3, 10, 2000000, size=47),
        packet(3, 10, 2000000, flags=96, minimum=910, maximum=909),
        packet(0, 13, 0, size=48, flags=1),
        packet(3, 14, 3000000),
        packet(5, 0, 900000, flags=97, minimum=LOW, maximum=LOW),
        packet(size=64)[:-1] + b"\1",
    )
    for i, payload in enumerate(inputs):
        start = 16 + 64 * i
        page[start:start + len(payload)] = payload
        for j in range(0, len(payload), 8):
            word = int.from_bytes(payload[j:j + 8], "little")
            code.extend([f"movabs ${word:#x}, %rax", f"movq %rax, {BASE + start + j:#x}"])
    a, b, c, d, e, f, g, h, bad = [BASE + 16 + 64 * i for i in range(len(inputs))]
    first = (3, 5, 100000, 201, 900)
    second = (3, 10, 100000000, 201, 900)
    third = (RESET, 13, 0, 201, 900)
    idle = (RESET | 5, 13, 0, 0, 1024)
    for off, size, state in ((601, 64, (0, 0, 0, 0, 1024)), (673, 56, first), (745, 51, first),
                             (817, 60, second), (889, 48, third), (961, 56, idle)):
        page[off:off + size] = record(state, size)
    struct.pack_into("<I", page, d - BASE, 56)
    struct.pack_into("<I", page, bad - BASE, 56)
    calls = [
        (GET, (0, BASE + 601, 64, 0), 0),
        (SET, (1, a, 0), 0),
        (GET, (1, BASE + 673, 56, 0), 0),
        (priorities.GET, (0, 0), 15),
        (policy.GETSCHED, (1,), 3),
        (SET, (0, b, 0), -1),
        (GET, (0, BASE + 745, 51, 0), 0),
        (SET, (0, c, 0), 0),
        (SET, (0, d, 0), -7),
        (SET, (1, e, 0), -22),
        (GET, (0, BASE + 817, 60, 0), 0),
        (SET, (1, f, 0), 0),
        (GET, (1, BASE + 889, 48, 0), 0),
        (policy.GETSCHED, (1,), RESET),
        (SET, (0, g, 0), -1),
        (SET, (0, h, 0), 0),
        (priorities.GET, (1, 1), 7),
        (priorities.IOGET, (2, 0), 0x6006),
        (GET, (0, BASE + 961, 56, 0), 0),
        (SET, (0, bad, 0), -7),
        (GET, (0, BASE, 47, 0), -22),
        (GET, (1, BASE + 4050, 48, 0), -14),
        (GET, (1, BASE, 56, 1), -22),
        (GET, (2, BASE, 56, 0), -3),
        (SET, (1, BASE + 4093, 0), -14),
        (GET, (0, 0, 56, 0), -22),
        (policy.GETSCHED, (0,), RESET | 5),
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
    (output / "scheduler-attr-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
