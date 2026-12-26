#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real descriptor exhaustion, host resource syscalls and raw disk-init frame checks."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
from pathlib import Path
import resource
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_uname as uname
from test_disk_init_credential_guest import check
from build_disk_init_rlimit import build, require

BASE, MASK = frames.BASE, frames.MASK
TAG = 0x8182434400000000
NOFILE = struct.pack("<QQ", 8, 8)
BAD_LIMITS = struct.pack("<QQ", 9, 8)
REGISTERS = [14, 13, 8, 9, 10, 11, 7, 6, 5, 3, 2, 1, 0, 12, 4, 18]


def subject(path):
    fn = C.CDLL(str(path.resolve())).native_disk_init_usercopy_frame
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    return fn


def verify(fn, nr, args, rc, page=frames.PAGE, output=None, limit=NOFILE):
    frame = frames.registers(nr, args[:3])
    frame[5] = args[3]
    raw = struct.pack("<20Q", *frame)
    wanted = bytearray(frames.CONTEXT)
    struct.pack_into("<18Q", wanted, frames.SAVED, *(frame[i] for i in REGISTERS), 1, rc & MASK)
    roots = [raw, page, frames.CONTEXT]
    blocks = [C.create_string_buffer(frames.CANARY + root + frames.CANARY,
                                     len(root) + 128) for root in roots]
    values = [v for b, data in zip(blocks, roots, strict=True) for v in (C.byref(b, 64), len(data))]
    require(fn(*values) == 0, "frame status")
    frame[14] = rc & MASK
    expected = bytearray(page)
    if output is not None:
        start = output - BASE
        size = min(16, len(expected) - start)
        require(0 < size <= 16, "resource output extent")
        expected[start:start + size] = limit[:size]
    for buf, payload in zip(blocks, (struct.pack("<20Q", *frame), expected, wanted), strict=True):
        require(buf.raw == frames.CANARY + payload + frames.CANARY,
                f"resource call {nr}, args {args}, expected {rc}")


def host_checks(path, *, memlock=False, personality=False):
    fn = subject(path)
    pointers = [0, BASE - 1, BASE, BASE + 1, BASE + 4080, BASE + 4081, BASE + 4095,
                BASE + (1 << 32), MASK]
    count = 0
    for i in range(4096):
        ptr = BASE + i
        ok = i <= 4080
        if i % 2:
            nr, args = 97 | TAG, (7 | TAG, ptr, MASK, MASK)
        else:
            nr, args = 302 | TAG, (1 | TAG, 7 | TAG, 0, ptr)
        verify(fn, nr, args, 0 if ok else -14, output=ptr if ok else None)
        count += 1
    for res, target in itertools.product((*range(17), 0xffffffff), pointers):
        supported = res == 7 or (memlock and res == 8)
        rc = -22 if res >= 16 else -95 if not supported else 0 if BASE <= target <= BASE + 4080 else -14
        limit = struct.pack("<QQ", 4096, 4096) if res == 8 else NOFILE
        # The MEMLOCK path copies the writable prefix on a fault at the end of the page.
        partial = memlock and res == 8 and BASE + 4080 < target < BASE + 4096
        verify(fn, 97, (res, target, MASK, MASK), rc,
               output=target if not rc or partial else None, limit=limit)
        count += 1
    for pid, res, proposed, old in itertools.product(
            (0, 1, 2, 0xffffffff), (0, 7, 15, 16, 0xffffffff), pointers, pointers):
        if proposed and not BASE <= proposed <= BASE + 4080:
            rc = -14
        elif pid not in (0, 1):
            rc = -3
        elif res >= 16:
            rc = -22
        elif proposed or res != 7:
            rc = -95
        elif old and not BASE <= old <= BASE + 4080:
            rc = -14
        else:
            rc = 0
        verify(fn, TAG | 302, (TAG | pid, TAG | res, proposed, old), rc,
               output=old if old and not rc else None)
        count += 1
    for proposal in (NOFILE, BAD_LIMITS, struct.pack("<QQ", 3, 7)):
        for pos in (0, 1, 4080):
            page = bytearray(frames.PAGE)
            page[pos:pos + 16] = proposal
            verify(fn, 302, (1, 7, BASE + pos, BASE + pos),
                   -22 if proposal == BAD_LIMITS else -95, bytes(page))
            count += 1
    return dict(full_frames=count, retained=uname.host_checks(path, direct=personality))


def linux_child(path):
    # Isolate the host limit change in this short-lived oracle only.
    fn = subject(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    require(resource.RLIMIT_NOFILE == 7, "unexpected resource index")
    resource.setrlimit(resource.RLIMIT_NOFILE, (8, 8))
    matched = 0
    for nr, res, dest in itertools.product((97, 302), (7, 16, 0xffffffff), (0, 1, BASE + 31)):
        for pid in ((0,) if nr == 97 else (0, 1, 0xffffffff)):
            buf = C.create_string_buffer(b"\xa5" * 16, 16)
            ptr = C.c_void_p(dest if dest <= 1 else C.addressof(buf))
            r = C.c_ulong(TAG | res)
            if nr == 97:
                value = libc.syscall(97, r, ptr)
                args = (TAG | res, dest, MASK, MASK)
            else:
                host_pid = os.getpid() if pid == 1 else pid
                value = libc.syscall(302, C.c_ulong(TAG | host_pid), r, None, ptr)
                args = (TAG | pid, TAG | res, 0, dest)
            rc = -C.get_errno() if value == -1 else value
            output = dest if rc == 0 and dest else None
            require(buf.raw == (NOFILE if output else b"\xa5" * 16), "Linux output")
            verify(fn, nr, args, rc, output=output)
            matched += 1
    for pid, res in ((0, 7), (0xffffffff, 16)):
        value = libc.syscall(302, pid, res, C.c_void_p(1), None)
        require(value == -1 and C.get_errno() == 14, "Linux update fault precedence")
        verify(fn, 302, (pid, res, 1, 0), -14)
        matched += 1
    print(matched)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb", "movabs $0x6168706c61, %rax", "movq %rax, 0x600000",
            "movq $9, 0x600070", "movq $8, 0x600078"]
    page = bytearray(frames.PAGE)
    page[:8] = b"alpha\0\0\0"
    page[112:128] = BAD_LIMITS
    calls = [(97, (7, BASE + 17), 0)]
    calls.extend((2, (BASE, 0, 0), i) for i in range(8))
    calls.extend([
        (2, (BASE, 0, 0), -24),
        (302, (0, 7, 0, BASE + 4080), 0),
        (302 | TAG, (1 | TAG, 7 | TAG, 0, BASE + 37), 0),
        (302, (0, 7, 0, 0), 0),
        (97, (7, 0), -14),
        (97, (7, BASE + 4081), -14),
        (302, (0, 7, 0, BASE + 4095), -14),
        (302, (2, 16, 0, 1), -3),
        (302, (2, 16, BASE - 1, BASE + 37), -14),
        (302, (1, 16, 0, 1), -22),
        (302, (1, 7, BASE + 112, BASE + 37), -22),
        (302, (1, 7, BASE + 17, BASE + 37), -95),
        (97, (0, BASE + 37), -95),
        (3, (3,), 0),
        (2, (BASE, 0, 0), 3),
        (97 | TAG, (7 | TAG, BASE + 71), 0),
    ])
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    for at in (17, 37, 71, 4080):
        page[at:at + 16] = NOFILE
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
    (output / "limit-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
