#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise one native x86 select bitmap and compare ready regular files with Linux."""
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import random
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import test_disk_init_compat as compat
from test_disk_init_compat import BASE, MASK, TAG, frames, require, subject

LIVE = 0b10100011
PTR = (BASE+1, BASE+17, BASE+33)
NOW = BASE+65


def page_with(values=(0, 0, 0), time=(0, 0)):
    page = bytearray(frames.PAGE)
    for ptr, mask in zip(PTR, values, strict=True):
        struct.pack_into("<Q", page, ptr-BASE, mask)
    struct.pack_into("<qq", page, NOW-BASE, *time)
    return page


def host_checks(library):
    fn = subject(library)
    count = 0

    def test(nr, args, expected, page, wanted=None):
        nonlocal count
        compat.verify(fn, nr, args, expected, (0, wanted) if wanted is not None else None, initial=page)
        count += 1

    for nr in (23, 270):
        for high in (0, TAG):
            for n in (0, 1, 2, 3, 8, 9, 31, 63, 64):
                for masks in ((MASK, 0, 1), (0,0,0), (1,1,1), (LIVE, LIVE, LIVE), (0,0,LIVE),
                              (1 << 63,0,0), (0, 0, 1 << 63), (1,0,4), (0,1,0)):
                    page = page_with(masks)
                    r, w, x = (v & ((1 << n) - 1) for v in masks)
                    bad = (r | w | x) & ~LIVE
                    rc = -9 if bad else r.bit_count() + w.bit_count()
                    wanted = page_with((r,w,0)) if n and not bad else None
                    test(nr|high, (n|high, *PTR, NOW, 0), rc, page, wanted)
                    test(nr|high, (n|high, *PTR, 0, 0), rc or -95, page, wanted if rc else None)
            for i in range(3):
                for ptr in (BASE-1, BASE+4089, MASK, 1):
                    pointers = list(PTR)
                    pointers[i] = ptr
                    test(nr|high, (8, *pointers, NOW, 0), -14, page_with((4, 0, 0)))
            for n, rc in ((-1,-22),(65,-95),(0x80000000,-22)):
                test(nr|high, (n & MASK, 1, 1, 1, NOW, 0), rc, page_with())
            for tv, rc in (((-1,0), -22), ((0,-1), -22), ((1,0), -95), ((0,1000000000), -22 if nr == 270 else -95)):
                test(nr|high, (0, 0, 0, 0, NOW, 0), rc, page_with(time=tv))
            test(nr|high, (0, 0, 0, 0, MASK, 0), -14, page_with())
            test(nr|high, (0, MASK, MASK, MASK, NOW, 0), 0, page_with())
            test(nr|high, (8, PTR[0], PTR[0], PTR[0], NOW, 0), 8, page_with((LIVE,0,0)), page_with())
    test(270, (1, 0,0,0, NOW, BASE), -95, page_with())
    for offset in range(4096):
        page = bytearray(frames.PAGE)
        fits = offset <= 4088
        if fits:
            struct.pack_into("<Q", page, offset, LIVE | (1 << 63))
        wanted = bytearray(page)
        if fits:
            struct.pack_into("<Q", wanted, offset, LIVE)
        test(23 if offset % 2 else 270, (8, BASE+offset,0,0,0,0), 4 if fits else -14, page, wanted)
    return count


def linux_checks(library):
    fn = subject(library)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    rng = random.Random(734)
    completed = 0
    with tempfile.TemporaryFile() as first, tempfile.TemporaryFile() as second:
        aliases = {0:first.fileno(), 1:second.fileno(), 7:os.dup(first.fileno()), 5:os.dup(second.fileno())}
        try:
            require(max(aliases.values()) < 64, "Linux fd outside one word")
            for i in range(512):
                flags = [rng.getrandbits(8) & LIVE for _ in range(3)]
                active = [bool((i >> k) & 1) for k in range(3)]
                for nr in (23, 270):
                    page = page_with(flags)
                    expected = bytearray(page)
                    sets = [C.c_uint64(sum(1 << host for guest, host in aliases.items() if bits & (1 << guest)))
                            for bits in flags]
                    addresses = [C.byref(v) if use else None for v,use in zip(sets,active)]
                    ts = (C.c_long * 2)(0, 0)
                    rc = libc.syscall(nr, max(aliases.values())+1, *addresses, C.byref(ts), C.c_void_p())
                    require(rc >= 0 and list(ts) == [0,0], "Linux call failed")
                    pts = [ptr if use else 0 for ptr,use in zip(PTR,active)]
                    for ptr, bits in zip(pts, sets):
                        if ptr:
                            translated = sum(1 << guest for guest,host in aliases.items() if bits.value & (1 << host))
                            struct.pack_into("<Q", expected, ptr-BASE, translated)
                    compat.verify(fn, nr, (8,*pts,NOW,0), rc, (0,expected), initial=page)
                    completed += 1
        finally:
            os.close(aliases[5])
            os.close(aliases[7])
    return completed


def workload():
    page = bytearray(frames.PAGE)
    code = ["cld", "movl $4096,%ecx", "movl $0x600000,%edi", "movb $0xa5,%al", "rep stosb"]
    calls = 0

    def put(offset, value):
        code.extend([f"movabs ${value:#x},%rax", f"movq %rax,{BASE+offset:#x}"])
        struct.pack_into("<Q", page, offset, value)

    def issue(result, *args):
        nonlocal calls
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), args):
            code.append(f"movabs ${value:#x},%{reg}")
        offset = 2048 + calls * 8
        code.extend(["syscall", f"movq %rax,{BASE+offset:#x}"])
        struct.pack_into("<q", page, offset, result)
        calls += 1

    put(0, int.from_bytes(b"alpha", "little"))
    put(8, int.from_bytes(b"beta", "little"))
    put(65, 0)
    put(73, 0)
    put(81, 0)
    put(89, 1000000000)
    issue(0, 23, 0, MASK, MASK, MASK, NOW)
    issue(-22, 23, MASK, 0, 0, 0, NOW)
    issue(-14, 23, 1, 1, 0, 0, 0)
    issue(-95, 270, 0, 0, 0, 0, NOW, BASE)
    issue(-22, 270, 0, 0, 0, 0, BASE+81, 0)
    issue(0, 2, BASE, 0)
    issue(1, 2, BASE+8, 1)
    issue(2, 32, 1)
    for i, bits in enumerate((7, 6, 4, 0)):
        at = 129 + 64*i
        for j in range(3):
            put(at + 8*j, (1 << 63) | bits)
        pointers = [BASE+at+8*j for j in range(3)]
        issue(2*bits.bit_count(), TAG|270, TAG|3, *pointers, NOW, 0)
        struct.pack_into("<QQQ", page, at, bits, bits, 0)
        if bits:
            issue(2*bits.bit_count(), 23, 3, *pointers, 0)
            issue(0, 3, i)
            issue(-9, 23, 3, *pointers, NOW)
    put(4088, 1)
    issue(-9, 270, 64, 0, 0, BASE+4088, NOW, 0)
    issue(-14, 270, 1, BASE+4088, BASE+4089, 0, NOW, 0)
    issue(0, 2, BASE, 2)
    issue(2, 23, 1, BASE+4088, BASE+4088, BASE+4088, NOW)
    struct.pack_into("<Q", page, 4088, 0)
    issue(0, 3, 0)
    code.extend(["movl $60,%eax", "movl $42,%edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, calls


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--library", type=Path, required=True)
    lib = p.parse_args().library
    print(json.dumps(dict(frames=host_checks(lib), linux=linux_checks(lib))))
