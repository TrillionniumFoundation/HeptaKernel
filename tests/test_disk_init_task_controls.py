#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Persistent task name and umask across native and guest syscall sequences."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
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
from test_disk_init_credential_guest import check
from test_disk_init_rlimit import subject, REGISTERS
from build_disk_init_task_controls import build, require

BASE, MASK, TAG = frames.BASE, frames.MASK, 0x8182434400000000
STATE = slice(119040, 119072)


def record(mask=0o22, name=b"init"):
    return struct.pack("<8sQ16s", b"HKTASK01", mask, name)


class Task:
    def __init__(self, fn):
        self.fn = fn
        self.context = bytearray(frames.CONTEXT)
        self.context[119032:119040] = b"sentry-a"
        self.context[119072:119080] = b"sentry-b"
        self.calls = 0

    def verify(self, nr, arg, ptr, rc, state=None, page=frames.PAGE, output=None):
        frame = frames.registers(nr, (arg, ptr, MASK))
        roots = [struct.pack("<20Q", *frame), bytes(page), bytes(self.context)]
        buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY,
                                          len(data) + 128) for data in roots]
        args = [part for buf, data in zip(buffers, roots, strict=True)
                for part in (C.byref(buf, 64), len(data))]
        require(self.fn(*args) == 0, "task frame rejected")
        wanted = bytearray(self.context)
        struct.pack_into("<18Q", wanted, frames.SAVED, *(frame[i] for i in REGISTERS),
                         1, rc & MASK)
        if state is not None:
            wanted[STATE] = state
        frame[14] = rc & MASK
        user = bytearray(page)
        if output is not None:
            user[ptr - BASE:ptr - BASE + 16] = output
        for i, (buf, data) in enumerate(zip(
                buffers, (struct.pack("<20Q", *frame), user, wanted), strict=True)):
            require(buf.raw == frames.CANARY + data + frames.CANARY,
                    f"{nr}({arg}, {ptr}) expected {rc}, root {i}")
        self.context[:] = buffers[2].raw[64:-64]
        self.calls += 1


def host_checks(path):
    fn = subject(path)
    a, b = Task(fn), Task(fn)
    for ptr in (0, BASE - 1, BASE + 4096, BASE + (1 << 32), MASK):
        for option in (15, 16):
            b.verify(157, option, ptr, -14)
    last = 0o22
    for mask in range(512):
        a.verify(TAG | 95, 0xfffffffffffffe00 | mask, MASK, last, record(mask))
        last = mask
    a.verify(95, 0o77, 0, last, record(0o77))
    for at in range(4096):
        okay = at <= 4080
        a.verify(157 | TAG, 16 | TAG, BASE + at, 0 if okay else -14,
                 output=record()[16:] if okay else None)
    for length in range(33):
        data = bytes(range(0x80, 0x80 + length)) + b"\0ignored"
        page = bytearray(frames.PAGE)
        page[11:11 + len(data)] = data
        state = record(0o77, data[:length][:15])
        a.verify(157, 15 | TAG, BASE + 11, 0, state, page)
        a.verify(157, 16, BASE + 115, 0, output=state[16:])
    for available in range(1, 18):
        for nul in (True, False):
            page = bytearray(frames.PAGE)
            if nul:
                page[-1] = 0
            okay = nul or available >= 15
            if okay:
                state = record(0o77, b"\xa5" * min(15, available - int(nul)))
            a.verify(157, 15, BASE + 4096 - available, 0 if okay else -14, state, page)
            a.verify(157, 16, BASE + 1, 0, output=state[16:])
    # A second task first observes a pristine record independently.
    b.verify(157, 16, BASE, 0, record(), output=record()[16:])
    b.verify(95, 1, 0, 0o22, record(1))
    a.verify(95, 0, 0, 0o77, record(0, state[16:]))
    c = Task(fn)
    for corrupt in (bytes(31) + b"X", b"?" + record()[1:], record(512),
                    record(1, b"X" * 16), record(1, b"a\0b")):
        c.context[STATE] = corrupt
        for nr, opt in ((95, 0o600), (157, 15), (157, 16)):
            c.verify(nr, opt, BASE, -5)
    stopped = shapes = 0
    for nr, opt in ((95, 1), (157, 15), (157, 16)):
        frame = frames.registers(nr, (opt, BASE, 0))
        for at in range(79280, 79312, 8):
            ctx = bytearray(a.context)
            ctx[at] = 1
            result = frames.invoke(fn, frame, bytes(ctx))
            require(result == (17, struct.pack("<20Q", *frame), frames.PAGE, ctx), "after exit")
            stopped += 1
        for i in range(3):
            for delta in (-1, 1):
                sizes = [160, 4096, 122880]
                sizes[i] += delta
                rc, *data = frames.invoke(fn, frame, sizes=sizes)
                require(rc and data == [struct.pack("<20Q", *frame), frames.PAGE,
                                        frames.CONTEXT], "shape accepted")
                shapes += 1
    return dict(frames=a.calls + b.calls + c.calls, stopped=stopped, shapes=shapes)


def linux_child(path):
    # This child changes only its own task name and file creation mask.
    task = Task(subject(path))
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    os.umask(0o22)
    for mode in range(512):
        result = linux.syscall(95, C.c_ulong(TAG | 0o7000 | mode))
        task.verify(95, TAG | 0o7000 | mode, MASK, result, record(mode))
    for name in (b"", b"one", b"two\0tail", bytes(range(0x80, 0xa0)),
                 b"0123456789abcde", b"ab", b"0123456789abcdef"):
        buf = C.create_string_buffer(name)
        page = bytearray(frames.PAGE)
        page[5:5 + len(buf)] = buf.raw
        result = linux.syscall(157, C.c_ulong(15 | TAG), C.byref(buf), 0, 0, 0)
        out = C.create_string_buffer(b"\xa5" * 16, 16)
        get = linux.syscall(157, C.c_ulong(16 | TAG), C.byref(out), 0, 0, 0)
        require((result, get) == (0, 0), "host name operations")
        task.verify(157, 15 | TAG, BASE + 5, result, record(511, out.raw), page)
        task.verify(157, 16 | TAG, BASE + 7, get, output=out.raw)
    for option in (15, 16):
        value = linux.syscall(157, option, None, 0, 0, 0)
        require(value == -1 and C.get_errno() == 14, "host name pointer fault")
        task.verify(157, option, 0, -14)
    print(task.calls)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb", "movabs $0x6168706c61, %rax", "movq %rax, 0x600000"]
    page = bytearray(frames.PAGE)
    page[:8] = b"alpha\0\0\0"
    calls = [
        (157, 16, BASE + 17, 0),
        (95 | TAG, 0o7077 | TAG, 0, 0o22),
        (157, 15 | TAG, BASE, 0),
        (2, BASE, 0, 0),
        (39, 0, 0, 1),
        (157, 16, BASE + 41, 0),
        (3, 0, 0, 0),
        (95, MASK, 0, 0o77),
        (157, 15, BASE + 4081, 0),
        (157, 15, BASE + 4082, -14),
        (157, 16, BASE + 4081, -14),
        (157 | TAG, 16 | TAG, BASE + 61, 0),
        (157, 15, BASE + 5, 0),
        (157, 16, BASE + 4080, 0),
        (157, 15, BASE + 4095, 0),
        (157, 15, MASK, -14),
        (157, 16, BASE + (1 << 32), -14),
        (95, 0, 0, 0o777),
        (157, 16, BASE + 81, 0),
    ]
    for i, (nr, arg, ptr, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx"), (nr, arg, ptr, 0), strict=True):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    for at, name in ((17, b"init"), (41, b"alpha"), (61, b"\xa5" * 15),
                     (81, b""), (4080, b"")):
        page[at:at + 16] = name.ljust(16, b"\0")
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, qemu, output):
    output = output.resolve()
    result = build(compiler, output)
    library = output / "providers.so"
    result["host"] = host_checks(library)
    matches = subprocess.check_output([sys.executable, "-I", "-S", "-B", __file__,
                                       "--linux-child", library], timeout=20)
    result["linux"] = int(matches)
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
    (output / "task-control-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--linux-child":
        linux_child(Path(sys.argv[2]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--compiler", type=Path, required=True)
        parser.add_argument("--qemu", type=Path, help="also run PC and Q35")
        parser.add_argument("--output", type=Path, required=True)
        args = parser.parse_args()
        print(json.dumps(campaign(args.compiler, args.qemu, args.output), sort_keys=True))
