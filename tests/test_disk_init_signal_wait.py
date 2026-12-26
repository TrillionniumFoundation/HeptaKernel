#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synchronous delivery of blocked standard signals on a single x86-64 task."""
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from test_disk_init_sigmask import BASE, MASK, TAG, Task, require, frames

SIGNALS = (1, 2, 10, 12, 13, 14, 15)
BITS = sum(1 << (n-1) for n in SIGNALS)
WHERE = BASE+129
NOW = BASE+17


def event(n, local):
    return struct.pack("<iiiii108x", n, 0, -6 if local else 0, 0, 1)


def page_for(wanted=BITS, sec=0, nsec=0):
    page = bytearray(frames.PAGE)
    struct.pack_into("<Q", page, 1, wanted)
    struct.pack_into("<qq", page, 17, sec, nsec)
    return page


def send(nr, sig, pid=1):
    return (pid,pid,sig,0) if nr == 234 else (pid,sig,0,0)


def host_checks(path):
    page = page_for()
    t = Task(path, BITS)
    initial = BITS,0,0
    for nr in (62,200,234):
        for pid,rc in ((0,-95 if nr==62 else -22), (MASK,-95 if nr==62 else -22), (2,-3), (1,0)):
            t.check(nr,send(nr,0,pid),rc,page,page,initial)
        for sig in (9,19,32,64,65,0xffffffff):
            t.check(nr,send(nr,sig),-95 if sig<=64 else -22,page,page,initial)
    for nr in (62,200,234):
        for sig in SIGNALS:
            bit = 1 << (sig-1)
            state = (BITS,bit,0) if nr == 62 else (BITS,0,bit)
            for _ in range(2):
                t.check(nr|TAG,send(nr,sig|TAG,TAG|1),0,page,page,state)
            t.check(14,(1,BASE+1,0,8),-95,page,page,state)
            t.check(128,(1,WHERE,NOW,8),-14,page,page,state)
            t.check(128,(BASE+1,WHERE,1,8),-14,page,page,state)
            t.check(128,(1,1,1,7),-22,page,page,state)
            for sec,nsec in ((-1,0),(0,-1),(1,1000000000)):
                bad = page_for(BITS,sec,nsec)
                t.check(128,(BASE+1,WHERE,NOW,8),-22,bad,bad,state)
            out = bytearray(page)
            out[129:257] = event(sig, nr != 62)
            t.check(128,(BASE+1,WHERE,0,8),sig,page,out,initial)
            t.check(128,(BASE+1,WHERE,NOW,8),-11,page,page,initial)
            t.check(128,(BASE+1,WHERE,0,8),-95,page,page,initial)
    for off in range(4096):
        state = (BITS,512,0)
        t.check(62,(1,10,0,0),0,page,page,state)
        out = bytearray(page)
        if off <= 3968:
            out[off:off+128] = event(10,False)
        t.check(128,(BASE+1,BASE+off,NOW,8),10 if off<=3968 else -14,page,out,initial)
    return t.calls


def linux_child(path):
    # This subprocess blocks its own USR1 and USR2 before generating events.
    # It never addresses another process or changes the parent's signal state.
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    pid, tid = os.getpid(), libc.syscall(186)
    signals = (10,12)
    bits = (1 << 9) | (1 << 11)
    mask = C.c_uint64(bits)
    old = C.c_uint64()
    require(libc.syscall(14, 0, C.byref(mask), C.byref(old), 8) == 0, "block test signals")
    active = C.c_uint64()
    require(libc.syscall(14, 0, None, C.byref(active), 8) == 0 and active.value & bits == bits,
            "test mask not active")
    t = Task(path, bits)
    rng = random.Random(734)
    time = (C.c_int64 * 2)(0,0)
    for i in range(128):
        shared = local = 0
        page = page_for(bits)
        for _ in range(5):
            sig, nr = rng.choice(signals), rng.choice((62,200,234))
            args = {62:(pid,sig),200:(tid,sig),234:(pid,tid,sig)}[nr]
            require(libc.syscall(nr,*args) == 0, "self-directed signal")
            if nr == 62:
                shared |= 1 << (sig-1)
            else:
                local |= 1 << (sig-1)
            t.check(nr,send(nr,sig),0,page,page,(bits,shared,local))
        while True:
            pending = C.c_uint64()
            require(libc.syscall(127,C.byref(pending),8) == 0 and pending.value & bits == shared | local,
                    "pending set differs")
            output = bytearray(page)
            struct.pack_into("<Q", output, 129, pending.value & bits)
            t.check(127,(WHERE,8,0,0),0,page,output,(bits,shared,local))
            info = C.create_string_buffer(128)
            n = libc.syscall(128,C.byref(mask),C.byref(info),C.byref(time),8)
            if n == -1:
                require(C.get_errno() == 11 and not (shared | local), "unexpected signal wait result")
                t.check(128,(BASE+1,WHERE,NOW,8),-11,page,page,(bits,0,0))
                break
            hit = local or shared
            require(n in signals and n == (hit & -hit).bit_length(), "dequeue order")
            observed = bytearray(info.raw)
            sender, uid = struct.unpack_from("<II", observed, 16)
            require((sender,uid) == (pid,os.getuid()), "sender identity")
            struct.pack_into("<II", observed, 16, 1, 0)
            require(observed == event(n, bool(local)), "siginfo mismatch after identity projection")
            if local:
                local &= ~(1 << (n-1))
            else:
                shared &= ~(1 << (n-1))
            output[129:257] = observed
            t.check(128,(BASE+1,WHERE,NOW,8),n,page,output,(bits,shared,local))
    require(libc.syscall(14, 2, C.byref(old), None, 8) == 0, "restore signal mask")
    print(t.calls)


def workload():
    page = bytearray(frames.PAGE)
    code = ["cld", "movl $4096,%ecx", "movl $0x600000,%edi", "movb $0xa5,%al", "rep stosb"]
    calls = 0

    def put(offset, value):
        code.extend([f"movabs ${value:#x},%rax", f"movq %rax,{BASE+offset:#x}"])
        struct.pack_into("<Q", page, offset, value)

    def issue(result, nr, a, b, c=0, d=8):
        args = nr, a, b, c, d
        nonlocal calls
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), args):
            code.append(f"movabs ${value:#x},%{reg}")
        offset = 2048 + calls * 8
        code.extend(["syscall", f"movq %rax,{BASE+offset:#x}"])
        struct.pack_into("<q", page, offset, result)
        calls += 1

    put(1, BITS)
    put(17, 0)
    put(25, 0)
    issue(0, 14, 2, BASE+1)
    issue(0, 62, 1, 0)
    issue(-3, 200, 2, 0)
    issue(-22, 234, 1, 0, 0)
    issue(0, 62, 1, 10)
    issue(0, 62, 1, 10)
    issue(0, 200, 1, 12)
    issue(0, 234, 1, 1, 12)
    issue(0, 127, BASE+51, 8)
    struct.pack_into("<Q", page, 51, 0xa00)
    issue(-95, 14, 1, BASE+1)
    issue(12, 128, BASE+1, WHERE, NOW)
    page[129:257] = event(12,True)
    issue(10, 128, BASE+1, BASE+257, NOW)
    page[257:385] = event(10,False)
    issue(-11, 128, BASE+1, WHERE, NOW)
    issue(0, 234, 1, 1, 10)
    issue(0, 62, 1, 10)
    issue(-14, 128, BASE+1, 1, NOW)
    issue(10, 128, BASE+1, BASE+385, 0)
    page[385:513] = event(10,False)
    issue(-11, 128, BASE+1, WHERE, NOW)
    issue(0, 14, 1, BASE+1)
    issue(0, 127, BASE+59, 8)
    struct.pack_into("<Q", page, 59, 0)
    code.extend(["movl $60,%eax", "movl $42,%edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, calls


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--linux-child":
        linux_child(Path(sys.argv[2]))
    else:
        import test_disk_init_integrated_queries as matrix
        p = argparse.ArgumentParser(description=__doc__)
        for name in ("build","output","qemu"):
            p.add_argument("--" + name, required=True, type=Path)
        args = p.parse_args()
        build = args.build.resolve(strict=True)
        lib = build / "providers.so"
        count = host_checks(lib)
        checks = int(subprocess.check_output([sys.executable, "-I", "-S", "-B", __file__,
                                              "--linux-child", lib], timeout=60))
        report = json.loads((build / "image/report.json").read_bytes())
        output = args.output.resolve()
        output.mkdir(parents=True, exist_ok=False)
        wrapper = args.qemu.resolve(strict=True)
        families = {"signal-wait": sys.modules[__name__]}
        rows = matrix.programs(build, output, wrapper, False, families, report)
        require(rows == matrix.programs(build, output, wrapper, True, families, report),
                "saved signal program changed")
        print(json.dumps(dict(frames=count, linux=checks, boots=rows, full_linux_acceptance="HOLD")))
