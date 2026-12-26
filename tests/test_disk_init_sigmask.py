#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare task-local signal masks against Linux and a single-process guest."""
import argparse
import ctypes as C
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import test_disk_init_credential_queries as frames
from test_disk_init_rlimit import BASE, MASK, TAG, REGISTERS, subject, require

OFFSET = 119568
VALID = MASK ^ ((1 << (9-1)) | (1 << (19-1)))


class Task:
    def __init__(self, library, blocked=0, shared=0, local=0):
        self.fn = subject(library)
        self.ctx = bytearray(frames.CONTEXT)
        self.ctx[OFFSET-8:OFFSET] = b"boundary"
        self.ctx[OFFSET+24:OFFSET+32] = b"adjacent"
        struct.pack_into("<QQQ", self.ctx, OFFSET, blocked, shared, local)
        self.calls = 0

    def check(self, nr, args, rc, page, result, state):
        frame = frames.registers(nr, args[:3])
        frame[5] = args[3]
        data = (struct.pack("<20Q", *frame), bytes(page), bytes(self.ctx))
        buffers = [C.create_string_buffer(frames.CANARY + v + frames.CANARY, len(v)+128) for v in data]
        roots = [x for buf, v in zip(buffers, data) for x in (C.byref(buf, 64), len(v))]
        require(self.fn(*roots) == 0, "native route refused")
        wanted = bytearray(self.ctx)
        struct.pack_into("<18Q", wanted, frames.SAVED, *(frame[k] for k in REGISTERS), 1, rc & MASK)
        struct.pack_into("<QQQ", wanted, OFFSET, *state)
        frame[14] = rc & MASK
        for i, (buf, v) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), result, wanted))):
            require(buf.raw == frames.CANARY + v + frames.CANARY,
                    f"call {self.calls} nr={nr} args={args} expected {rc} root {i}")
        self.ctx[:] = buffers[2].raw[64:-64]
        self.calls += 1


def host_checks(path):
    t = Task(path)
    old = 0
    for at in range(4096):
        page = bytearray(frames.PAGE)
        bits = ((1 << (at % 64)) | (at << 13)) & MASK
        fits = at <= 4088
        if fits:
            struct.pack_into("<Q", page, at, bits)
        expected = bytearray(page)
        if fits:
            struct.pack_into("<Q", expected, at, old)
            old = bits & VALID
        t.check(TAG | 14, (TAG | 2, BASE+at, BASE+at, 8), 0 if fits else -14, page, expected, (old,0,0))
        # Pure reads ignore how. A short copy_to_user writes the in-range prefix.
        expected = bytearray(page)
        n = min(8, 4096-at)
        expected[at:at+n] = old.to_bytes(8, "little")[:n]
        t.check(14, (MASK, 0, BASE+at, 8), 0 if fits else -14, page, expected, (old,0,0))
    for ptr in (1, BASE-1, BASE+4096, BASE+(1 << 32), MASK):
        for size in (0, 7, 8, 9, (1 << 32)+8, MASK):
            t.check(14, (3,ptr,ptr,size), -14 if size == 8 else -22,
                    frames.PAGE, frames.PAGE, (old,0,0))
        for how in (0,1,2,3):
            v = int.from_bytes(frames.PAGE[:8], "little") & VALID
            old = (old | v, old & ~v, v, old)[how]
            t.check(14, (how, BASE, ptr, 8), -22 if how == 3 else -14,
                    frames.PAGE, frames.PAGE, (old,0,0))
    state = (0x10801, 0x10001, 0x800)
    other = Task(path, *state)
    for n in (*range(10), MASK):
        for ptr in (0, BASE, BASE+1, BASE+4088, BASE+4094, BASE+4096, MASK):
            page = bytearray(frames.PAGE)
            copied = min(n, BASE+4096-ptr) if n <= 8 and BASE <= ptr < BASE+4096 else 0
            if copied:
                page[ptr-BASE:ptr-BASE+copied] = state[0].to_bytes(8, "little")[:copied]
            other.check(127, (ptr,n,0,0), -22 if n>8 else -14 if copied<n else 0, frames.PAGE, page, state)
    other.check(14, (2,BASE,0,8), -95, bytes(4096), bytes(4096), state)
    for malformed in ((256,0,0),(1<<18,0,0),(0,0,1),(0,2,0)):
        Task(path,*malformed).check(14,(0,0,0,8),-5,frames.PAGE,frames.PAGE,malformed)
    return t.calls + other.calls + 4


def linux_child(path):
    # Isolate mask changes from the driver. Read back the mask even on EFAULT.
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    old = C.c_uint64()
    require(libc.syscall(14, 0, None, C.byref(old), 8) == 0, "initial mask")
    t = Task(path, old.value)
    rng = random.Random(734)
    try:
        for i in range(1024):
            page = bytearray(frames.PAGE)
            pos = 1 + i % 63
            value = rng.getrandbits(64) & 0xf080000000040b00
            struct.pack_into("<Q", page, pos, value)
            src = (0, 1, BASE+pos, BASE+pos)[i % 4]
            dst = (BASE+101, BASE+pos, BASE+pos+1, 0, 1)[i // 4 % 5]
            how = (i // 20) % 4
            size = 8 if i % 13 else 7
            user = C.create_string_buffer(bytes(page), 4096)

            def pointer(p):
                return C.c_void_p(p) if p < BASE else C.byref(user, p-BASE)

            rc = libc.syscall(14, how, pointer(src), pointer(dst), size)
            rc = -C.get_errno() if rc == -1 else rc
            after = C.c_uint64()
            require(libc.syscall(14, 0, None, C.byref(after), 8) == 0, "readback")
            t.check(14, (how,src,dst,size), rc, page, user.raw, (after.value,0,0))
        for size in range(10):
            user = C.create_string_buffer(frames.PAGE, 4096)
            rc = libc.syscall(127, C.byref(user,7), size)
            rc = -C.get_errno() if rc == -1 else rc
            t.check(127, (BASE+7,size,0,0), rc, frames.PAGE, user.raw, (after.value,0,0))
    finally:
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

    put(1, MASK)
    put(17, 0x8000000000000200)
    put(33, 1<<11)
    issue(0, 14, 2, BASE+1, BASE+1)
    struct.pack_into("<Q", page, 1, 0)
    issue(0, TAG|14, TAG|1, BASE+17, BASE+41)
    struct.pack_into("<Q", page, 41, VALID)
    issue(0, 14, MASK, 0, BASE+49)
    struct.pack_into("<Q", page, 49, VALID & ~0x8000000000000200)
    issue(-14, 14, 2, BASE+33, 1)
    issue(-22, 14, 7, BASE+1, BASE+49)
    issue(-14, 14, 7, 1, BASE+49)
    issue(-22, 14, 2, 1, 1, 4)
    issue(0, 14, 0, BASE+17, BASE+57)
    struct.pack_into("<Q", page, 57, 1<<11)
    issue(0, 127, BASE+65, 5)
    page[65:70] = bytes(5)
    issue(0, 127, 0, 0)
    issue(-14, 127, 0, 8)
    issue(-22, 127, BASE, 9)
    issue(0, 14, 2, BASE+1, BASE+4088)
    struct.pack_into("<Q", page, 4088, 0x8000000000000a00)
    issue(0, 14, 0, 0, BASE+73)
    struct.pack_into("<Q", page, 73, 0)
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
        families = {"sigmask": sys.modules[__name__]}
        rows = matrix.programs(build, output, wrapper, False, families, report)
        require(rows == matrix.programs(build, output, wrapper, True, families, report),
                "saved signal program changed")
        print(json.dumps(dict(frames=count, linux=checks, boots=rows, full_linux_acceptance="HOLD")))
