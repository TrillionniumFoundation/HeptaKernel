#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the zero-timeout x86-64 poll routes against real regular files on Linux."""
import argparse
import ctypes as C
import json
from pathlib import Path
import random
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import test_disk_init_compat as compat
from test_disk_init_compat import BASE, MASK, TAG, frames, require, subject

POLLED = ((0, 0xffff), (1, 1), (-1, 0xffff), (3, 0), (7, 2), (0, 4), (5, 320), (12, 1))


def model(entries, live):
    start, end, count = bytearray(), bytearray(), 0
    for fd, events in entries:
        result = 0 if fd < 0 else events & 0x145 if fd in live else 0x20
        start += struct.pack("<iHH", fd, events, 0xa51b)
        end += struct.pack("<iHH", fd, events, result)
        count += result != 0
    return start, end, count


def host_checks(library):
    fn = subject(library)
    calls = 0
    live = (0, 1, 5, 7)

    def trial(nr, args, rc, page=frames.PAGE, output=None):
        nonlocal calls
        compat.verify(fn, nr, args, rc, output, initial=page)
        calls += 1

    for high in (0, TAG):
        for n in (0, 1, 2, 7, 8, 9, 0xffffffff):
            for pointer in (0, BASE-1, BASE, BASE+1, BASE+4032, BASE+4033, BASE+4088, MASK):
                page = bytearray(frames.PAGE)
                page[110:126] = bytes(16)
                output = None
                if n > 8:
                    rc = -22
                elif n == 0:
                    rc = 0
                elif BASE <= pointer <= BASE + 4096 - 8*n:
                    start, end, rc = model(POLLED[:n], live)
                    at = pointer - BASE
                    page[at:at+len(start)] = start
                    output = (at, end)
                else:
                    rc = -14
                trial(7 | high, (pointer, high | n, high), rc, page, output)
                trial(271 | high, (pointer, high | n, BASE+110, 0, MASK), rc, page, output)
    for delta in range(4096):
        entry = ((delta % 13 - 3, (delta*541) & 0xffff),)
        start, end, ready = model(entry, live)
        page = bytearray(frames.PAGE)
        fits = delta <= 4088
        if fits:
            page[delta:delta+8] = start
        trial(7, (BASE+delta, 1, 0), ready if fits else -14, page, (delta, end) if fits else None)
    for s, ns, rc in ((-1, 0, -22), (0, -1, -22), (0, 1000000000, -22),
                      (0, 999999999, -95), (1, 0, -95), (0, 0, 0)):
        page = bytearray(frames.PAGE)
        struct.pack_into("<qq", page, 4080, s, ns)
        trial(271, (0, 0, BASE+4080, 0, 8), rc, page)
    for ptr in (BASE-1, BASE+4081, MASK):
        trial(271, (0, 9, ptr, 0, 0), -14)
    trial(271, (BASE, 0, 0, 0, 8), -95)
    trial(271, (BASE, 0, BASE+4080, BASE, 8), -95, page)
    for wait in (1, 0x80000000, MASK):
        trial(7, (BASE, 1, wait), -95)
    return calls


def linux_checks(library):
    fn = subject(library)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    rng = random.Random(70304)
    cases = 0
    with tempfile.TemporaryFile() as first, tempfile.TemporaryFile() as second:
        aliases = {0: first.fileno(), 1: second.fileno(), 7: first.fileno(), 5: second.fileno()}
        for i in range(512):
            entries = [(rng.choice((-1, -2147483648, 0, 1, 4, 5, 7, 99)), rng.getrandbits(16))
                       for _ in range(i % 9)]
            original, expected, count = model(entries, aliases)
            host = bytearray(original)
            for j, (fd, _) in enumerate(entries):
                struct.pack_into("<i", host, 8*j, fd if fd < 0 else aliases.get(fd, 0x7fffffff))
            for nr in (7, 271):
                data = C.create_string_buffer(bytes(host), len(host)+1)
                timeout = (C.c_long * 2)(0, 0)
                rc = libc.syscall(nr, C.byref(data), len(entries),
                                  C.byref(timeout) if nr == 271 else 0, 0, 8)
                require(rc == count and list(timeout) == [0, 0], "Linux poll count or timeout")
                for j in range(len(entries)):
                    require(data.raw[8*j+6:8*j+8] == expected[8*j+6:8*j+8], "Linux poll events")
                page = bytearray(frames.PAGE)
                page[32:48] = bytes(16)
                page[201:201+len(original)] = original
                compat.verify(fn, nr, (BASE+201, len(entries), BASE+32 if nr == 271 else 0, 0, 8),
                              rc, (201, expected), initial=page)
                cases += 1
    return cases


def workload():
    page = bytearray(frames.PAGE)
    code = ["cld", "movl $4096,%ecx", "movl $0x600000,%edi", "movb $0xa5,%al", "rep stosb"]
    calls = 0

    def put(at, raw):
        require(len(raw) % 8 == 0, "initializer width")
        page[at:at+len(raw)] = raw
        for i in range(0, len(raw), 8):
            n = int.from_bytes(raw[i:i+8], "little")
            code.extend([f"movabs ${n:#x},%rax", f"movq %rax,{BASE+at+i:#x}"])

    def issue(answer, *args):
        nonlocal calls
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), args):
            code.append(f"movabs ${value:#x},%{reg}")
        at = 2048 + 8*calls
        code.extend(["syscall", f"movq %rax,{BASE+at:#x}"])
        struct.pack_into("<q", page, at, answer)
        calls += 1

    put(0, b"alpha".ljust(8,b"\0") + b"beta".ljust(8,b"\0"))
    put(16, bytes(16))
    put(32, struct.pack("<qq", 0, 1000000000))
    put(48, struct.pack("<qq", 1, 0))
    issue(0, 7, 0, 0, 0)
    issue(-22, 7, 0, 9, 0)
    issue(-14, 7, BASE+4089, 1, 0)
    issue(-95, 7, BASE, 1, MASK)
    issue(-22, 271, BASE, 1, BASE+32, 0, 8)
    issue(-95, 271, BASE, 1, BASE+48, 0, 8)
    issue(-95, 271, BASE, 1, BASE+16, BASE+32, 8)
    issue(-14, 271, BASE, 1, MASK, 0, 8)
    issue(0, 2, BASE, 0)
    issue(1, 2, BASE+8, 1)
    issue(2, 32, 0)
    entries = ((0, 0xffff), (1, 1), (1, 4), (2, 0x140), (2, 0), (-1, 7), (3, 1), (0, 0x80))
    for iteration, live in enumerate(((0, 1, 2), (1, 2), (2,), ())):
        at = (65, 199, 321, 4032)[iteration]
        start, end, count = model(entries, live)
        put(at, start)
        issue(count, TAG | 7, BASE+at, TAG | 8, TAG)
        page[at:at+64] = end
        # Reuse the first result as the input to another readiness scan.
        put(560+iteration*64, start)
        issue(count, 271, BASE+560+iteration*64, 8, BASE+16, 0, 8)
        page[560+iteration*64:624+iteration*64] = end
        if live:
            issue(0, 3, live[0])
            _, after, ready = model(entries, live[1:])
            issue(ready, 7, BASE+at, 8, 0)
            page[at:at+64] = after
    code.extend(["movl $60,%eax", "movl $42,%edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, calls


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--library", type=Path, required=True)
    lib = p.parse_args().library
    print(json.dumps(dict(frames=host_checks(lib), linux=linux_checks(lib))))
