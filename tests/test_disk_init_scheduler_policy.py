#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise sched_param and scheduler policy changes in an isolated task."""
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
import test_disk_init_metadata_route as route
from test_disk_init_credential_guest import check
from build_disk_init_scheduler_policy import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
SETPARAM, GETPARAM, SETSCHED, GETSCHED = 142, 143, 144, 145
STATE, RESET, LOW = 122336, 0x40000000, 0xffffffff
CALLS = SETPARAM, GETPARAM, SETSCHED, GETSCHED
DIRECT = {*CALLS, priorities.GET, priorities.SET, priorities.IOSET, priorities.IOGET}
abi_checks = writes.abi_checks


def verify(ns, nr, pid, rc, *, policy=0, value=0, ptr=BASE + 11):
    page = bytearray(frames.PAGE)
    pos = ptr - BASE
    if 0 <= pos <= 4092:
        struct.pack_into("<I", page, pos, value & LOW)
    first = TAG | (pid & LOW)
    args = ((first, TAG | (policy & LOW), ptr) if nr == SETSCHED else (first, ptr, MASK))
    frame = frames.registers(TAG | nr, args)
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "scheduler frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if rc == 0 and nr == SETSCHED:
        struct.pack_into("<Q", ctx, STATE, policy & LOW)
    if rc == 0 and nr == GETPARAM:
        struct.pack_into("<I", page, pos, 0)
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"{nr} pid {pid} mode {policy} value {value} ptr {ptr} "
                             f"rc {rc} root {i} byte {j} actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def transition(old, new, value):
    mode = new & ~RESET
    if mode in (1, 2):
        return -1 if 0 < value <= 99 else -22
    if value or mode not in (0, 3, 5, 7):
        return -22
    if mode == 7:
        return -95
    if (old & RESET and not new & RESET) or (old & ~RESET == 5 and mode != 5):
        return -1
    return 0


def host_checks(library):
    ns = create.sx.namespace(library)
    for old, new, before, after, value in itertools.product(
            (0, 3, 5), range(10), (0, RESET), (0, RESET),
            (0, 1, 2, 98, 99, 100, -1, 0x10000, 0x1000000)):
        first, second = before | old, after | new
        priorities.prepare(ns, 8, policy=first)
        rc = transition(first, second, value)
        final = first if rc else second
        verify(ns, SETSCHED, 1, rc, policy=second, value=value)
        verify(ns, GETSCHED, 0, final)
        verify(ns, GETPARAM, 1, 0, value=MASK)
        verify(ns, SETPARAM, 0, -22 if value else 0, value=value)
        verify(ns, GETSCHED, 1, final)
        effective = (0x6000 if final & ~RESET == 5 else 0x4000) + 5
        priorities.verify(ns, priorities.IOGET, 2, 0, 0, effective)
    priorities.prepare(ns)
    for pos in range(0, 4093, 3):
        verify(ns, SETPARAM, 0, 0, ptr=BASE + pos)
        verify(ns, GETPARAM, 1, 0, ptr=BASE + pos, value=MASK)
    for nr, pid, ptr in itertools.product(CALLS, (-1, 0, 1, 2, 0x7fffffff),
                                          (0, 1, BASE - 1, BASE + 4092, BASE + 4093, MASK)):
        if pid < 0 or (not ptr and nr != GETSCHED):
            rc = -22
        elif nr in (SETPARAM, SETSCHED) and ptr != BASE + 4092:
            rc = -14
        elif pid > 1:
            rc = -3
        elif nr == GETPARAM and ptr != BASE + 4092:
            rc = -14
        else:
            rc = 0
        verify(ns, nr, pid, rc, ptr=ptr)
        if nr == SETSCHED:
            verify(ns, nr, pid, -22, policy=-1, ptr=ptr)
    for bad in (1, 2, RESET | 6, 0x40000008, MASK):
        priorities.prepare(ns, policy=bad)
        for nr in CALLS:
            verify(ns, nr, 0, -5)
        priorities.verify(ns, priorities.IOGET, 3, 0, 0, -5)
    return dict(frames=ns.calls)


def linux_child(path):
    sys.stdout.flush()
    pid = os.fork()
    if pid:
        _, status = os.waitpid(pid, 0)
        require(os.waitstatus_to_exitcode(status) == 0, "Linux scheduler child")
        return
    os.setsid()
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long

    def raw(*args):
        rc = linux.syscall(*args)
        return -C.get_errno() if rc == -1 else rc

    nice = 20 - raw(priorities.GET, 0, 0)
    current = raw(GETSCHED, 0)
    require(current in (0, 3) and 0 <= nice <= 19, "expected ordinary scheduling policy")
    priorities.prepare(ns, nice, raw(priorities.IOGET, 1, 0), policy=current)

    def compare(nr, task, policy=0, value=0, address=None):
        buf = C.create_string_buffer(b"\xa5" * 12)
        struct.pack_into("<I", buf, 3, value & LOW)
        original = bytearray(buf.raw)
        pointer = C.byref(buf, 3) if address is None else C.c_void_p(address)
        actual = os.getpid() if task == 1 else task
        args = ((actual, policy, pointer) if nr == SETSCHED else (actual, pointer))
        rc = raw(nr, *args)
        if nr == GETPARAM and not rc:
            original[3:7] = bytes(4)
        require(buf.raw == bytes(original), "Linux sched_param bounds")
        verify(ns, nr, task, rc, policy=policy, value=value,
               ptr=BASE + 11 if address is None else address)

    for nr, task, address in itertools.product(CALLS, (-1, 0, 1, 0x7fffffff), (0, 1, None)):
        compare(nr, task, value=1, address=address)
    for mode, value in itertools.product((0, 3, 4, 6, 8, 9, -1), (0, 1, 99, 100, -1)):
        compare(SETSCHED, 0, mode, value)
        compare(GETSCHED, 1)
        compare(GETPARAM, 0, value=-1)
    for mode in (RESET | 3, 0, 3, RESET, RESET | 5, RESET | 3, 5):
        compare(SETSCHED, 1, mode)
        compare(GETSCHED, 0)
        compare(SETPARAM, 0)
        compare(GETSCHED, 1)
        compare(GETPARAM, 1, value=0x12345678)
        priorities.verify(ns, priorities.IOGET, 2, 0, 0, raw(priorities.IOGET, 2, 0))
    print(json.dumps(ns.calls), flush=True)
    os._exit(0)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, value in ((11, 0), (55, 1), (71, 99), (83, 100), (4092, 0)):
        code.append(f"movl ${value}, {BASE + off:#x}")
        struct.pack_into("<I", page, off, value)
    z, one = BASE + 11, BASE + 55
    calls = [
        (GETSCHED, (0,), 0),
        (GETPARAM, (1, BASE + 125), 0),
        (SETPARAM, (1, one), -22),
        (SETPARAM, (0, z), 0),
        (SETSCHED, (0, 3, z), 0),
        (GETSCHED, (1,), 3),
        (SETSCHED, (1, 1, one), -1),
        (SETSCHED, (1, 2, BASE + 71), -1),
        (SETSCHED, (1, 2, BASE + 83), -22),
        (SETSCHED, (1, 0, BASE + 4092), 0),
        (GETSCHED, (1,), 0),
        (GETSCHED, (2,), -3),
        (GETSCHED, (MASK,), -22),
        (GETPARAM, (0, 0), -22),
        (GETPARAM, (2, 1), -3),
        (SETPARAM, (2, 1), -14),
        (GETPARAM, (1, BASE + 4093), -14),
        (SETSCHED, (0, MASK, 1), -22),
        (SETSCHED, (0, RESET | 3, z), 0),
        (GETSCHED, (0,), RESET | 3),
        (SETSCHED, (0, 3, z), -1),
        (SETPARAM, (0, z), 0),
        (GETSCHED, (1,), RESET | 3),
        (priorities.SET, (0, 0, 10), 0),
        (priorities.IOGET, (2, 0), 0x4006),
        (SETSCHED, (1, RESET | 5, z), 0),
        (GETSCHED, (0,), RESET | 5),
        (priorities.IOGET, (2, 0), 0x6006),
        (priorities.IOGET, (1, 1), 0),
        (priorities.IOSET, (1, 1, 0x4003), 0),
        (priorities.IOGET, (3, 0), 0x4003),
        (SETSCHED, (1, RESET, z), -1),
        (GETSCHED, (0,), RESET | 5),
        (GETPARAM, (0, BASE + 55), 0),
    ]
    page[125:129] = page[55:59] = bytes(4)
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
    (output / "scheduler-policy-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
