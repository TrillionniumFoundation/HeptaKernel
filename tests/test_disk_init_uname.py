#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Full disk-init usercopy and CPL3 checks for the normal x86-64 uname profile."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from build_disk_init_uname import build, require
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
from test_disk_init_credential_guest import check

BASE, MASK = frames.BASE, frames.MASK
FIELDS = (b"Linux", b"hepta", b"7.3.4-hepta", b"#1 HeptaKernel HIA", b"x86_64", b"(none)")
SNAPSHOT = b"".join(field.ljust(65, b"\0") for field in FIELDS)
SCRATCH = 65600 + 320
LAST = 4096 - len(SNAPSHOT)


def host_checks(path, *, direct=False):
    fn = C.CDLL(str(path.resolve())).native_disk_init_usercopy_frame
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    initial = bytearray(frames.CONTEXT)
    initial[SCRATCH:SCRATCH + 4192] = b"\xcc" * 4192
    initial[65600:SCRATCH] = b"\x3d" * 320
    initial[SCRATCH + 4192:frames.SAVED] = b"\x79" * 9024
    expected = bytearray(initial)
    # The personality-aware export writes the user page directly. In that
    # profile the original staging area must retain all of its canary bytes.
    if not direct:
        expected[SCRATCH:SCRATCH + 390] = SNAPSHOT
    source = [14, 13, 8, 9, 10, 11, 7, 6, 5, 3, 2, 1, 0, 12, 4, 18]
    pointers = [BASE + i for i in range(4096)] + [0, BASE - 1, BASE + 4096, BASE + 2**32, MASK]
    success = 0
    for index, pointer in enumerate(pointers):
        nr = 63 | ((index * 0x41c64e6d & 0xffffffff) << 32)
        raw = frames.registers(nr, (pointer, BASE + 8, MASK))
        result = frames.invoke(fn, raw, bytes(initial))
        page = bytearray(frames.PAGE)
        rc = -14
        if BASE <= pointer <= BASE + LAST:
            page[pointer - BASE:pointer - BASE + 390] = SNAPSHOT
            rc = 0
            success += 1
        struct.pack_into("<18Q", expected, frames.SAVED, *(raw[i] for i in source), 1, rc & MASK)
        raw[14] = rc & MASK
        require(result == (0, struct.pack("<20Q", *raw), page, expected),
                f"full frame differs for address {pointer:#x}")
    for at in range(79280, 79312, 8):
        stopped = initial.copy()
        stopped[at] = 1
        frame = frames.registers(63, (BASE, 0, 0))
        require(frames.invoke(fn, frame, bytes(stopped)) ==
                (17, struct.pack("<20Q", *frame), frames.PAGE, stopped), "stopped task changed")
    return dict(success=success, efault=len(pointers) - success, stopped=4,
                retained=frames.exercise(path))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al", "rep stosb"]
    page = bytearray(frames.PAGE)
    calls = [(63, BASE), ((1 << 32) + 63, BASE + 401), ((1 << 63) + 63, BASE + LAST),
             (63, BASE - 1), (63, BASE + LAST + 1), (63, BASE + (1 << 32)), (63, 0),
             (63, MASK), (39, 0), (115, 0), (63, BASE + 1201)]
    for index, (nr, pointer) in enumerate(calls):
        code.extend([f"movabs ${nr:#x}, %rax", f"movabs ${pointer:#x}, %rdi",
                     "movl $0x600030, %esi", "syscall", f"movq %rax, {BASE + 2048 + 8*index:#x}"])
        result = int(nr == 39)
        if nr & 0xffffffff == 63:
            if BASE <= pointer <= BASE + LAST:
                page[pointer - BASE:pointer - BASE + 390] = SNAPSHOT
            else:
                result = -14
        struct.pack_into("<q", page, 2048 + 8*index, result)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, wrapper, output):
    output = output.resolve()
    result = build(compiler, output)
    result["host"] = host_checks(output / "providers.so")
    if wrapper:
        wrapper = wrapper.resolve(strict=True)
        code, expected, count = workload()

        def execute(board):
            observed = guest.boot(output, board, wrapper, code)
            item = check(observed, expected, count)
            require(guest.observe(output, board, wrapper) == observed, "saved replay differs")
            return board, item

        with ThreadPoolExecutor(max_workers=2) as pool:
            result["boards"] = dict(pool.map(execute, ("pc", "q35")))
    (output / "uname-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, help="also run PC and Q35")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(campaign(args.compiler, args.qemu, args.output), sort_keys=True))
