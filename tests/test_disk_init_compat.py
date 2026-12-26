#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the one-process, one-session and bounded statx routes, including complete outputs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
from test_disk_init_rlimit import REGISTERS, subject
from test_disk_init_credential_guest import check
from test_x86_vfs_sendfile import Case
from build_disk_init_compat import compose
from build_disk_init_credential_queries import digest, require
from runtime103_qmp_binding import strict_json

BASE, MASK = frames.BASE, frames.MASK
TAG = 0x8182434400000000
CWD, EMPTY = 0xffffff9c, 0x1000


def statx(inode, size):
    data = bytearray(256)
    root = inode == 11
    struct.pack_into("<II", data, 0, 0x7ff, 4096)
    struct.pack_into("<I", data, 16, 2 if root else 1)
    struct.pack_into("<H", data, 28, 0o40755 if root else 0o100600)
    struct.pack_into("<QQQ", data, 32, inode, size, 0 if root else 8)
    struct.pack_into("<II", data, 136, 0, 1)
    return bytes(data)


def verify(fn, nr, args, rc, output=None, path=None, *, initial=frames.PAGE):
    fields = list(args) + [MASK] * (6 - len(args))
    frame = frames.registers(nr, fields[:3])
    frame[5], frame[7], frame[6] = fields[3:6]
    require(len(initial) == len(frames.PAGE), "expected one complete user page")
    context, page = bytearray(frames.CONTEXT), bytearray(initial)
    struct.pack_into("<QQ32sQQ32s", context, 65600, 1, 5, b"alpha", 2, 4, b"beta")
    context[70112:79136] = Case().buffers()[2]
    if path is not None:
        page[10:11+len(path)] = path + b"\0"
    raw = struct.pack("<20Q", *frame)
    roots = (raw, bytes(page), bytes(context))
    buffers = [C.create_string_buffer(frames.CANARY + v + frames.CANARY, len(v) + 128)
               for v in roots]
    argv = [a for buf, v in zip(buffers, roots, strict=True) for a in (C.byref(buf, 64), len(v))]
    require(fn(*argv) == 0, "frame rejected")
    struct.pack_into("<18Q", context, frames.SAVED, *(frame[i] for i in REGISTERS), 1, rc & MASK)
    if (nr & 0xffffffff) in (262, 332):
        context[65696:65920] = context[frames.SAVED:frames.SAVED+128] + context[65600:65696]
    frame[14] = rc & MASK
    if output is not None:
        at, data = output
        page[at:at+len(data)] = data
    for i, (buf, expected) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), page, context), strict=True)):
        actual = buf.raw
        wanted = frames.CANARY + expected + frames.CANARY
        if actual != wanted:
            pos = next(i for i, (a,b) in enumerate(zip(actual,wanted)) if a != b)
            raise ValueError(f"nr={nr}, args={args}, expected {rc}, root {i} byte {pos-64}: "
                             f"{actual[pos]} vs {wanted[pos]}")


def host_checks(library):
    fn, count = subject(library), 0

    def run(*args, **kwargs):
        nonlocal count
        verify(fn, *args, **kwargs)
        count += 1

    for high in (0, TAG):
        for pid in (0, 1, 2, 3, 100, 1 << 31, 0xffffffff):
            for nr in (121, 124):
                run(nr | high, (high | pid,), 1 if pid < 2 else -3)
        run(111 | high, (), 1)
        run(24 | high, (), 0)
        for fd in (*range(10), 0xffffffff):
            run(81 | high, (fd | high,), -20 if fd in (0,1,5,7) else -9)
        for flags in (0, 0x100, 0x800, 0x2000, 0x4000, 0x6000, 1, 0x80000000):
            for mask in (0, 0x7ff, 0x800, 0x7fffffff, 0x80000000):
                ok = flags in (0, 0x100, 0x800, 0x2000, 0x4000) and mask < 0x80000000
                run(332 | high, (CWD, BASE+10, flags | high, mask | high, BASE+5), 0 if ok else -22,
                    (5, statx(1,32)) if ok else None, b"alpha")
        for fd in (0, 1, 7, 5, 4, 8):
            for address in (0, BASE-1, BASE, BASE+37, BASE+3840, BASE+3841, MASK):
                valid = fd in (0, 1, 7, 5)
                rc = (-9 if not valid else 0 if BASE <= address <= BASE+3840 else -14)
                data = statx(1, 32) if fd in (0, 7) else statx(2, 6)
                run(332 | high, (high|fd, 0, EMPTY, 0x7ff, address), rc,
                    (address-BASE, data) if not rc else None)
        run(332 | high, (CWD, 0, 0, 0, BASE), -14)
        run(332 | high, (CWD, 0, EMPTY, 0, BASE), 0, (0, statx(11,96)))
        run(332 | high, (CWD, BASE+10, 0, 0, BASE+33), 0, (33, statx(2,6)), b"beta")
        run(332 | high, (CWD, BASE+10, 0, 0, BASE+33), -2, path=b"absent")
        root = struct.pack("<QQQIIIIQqqq72x",1,11,2,0o40755,0,0,0,0,96,4096,0)
        run(262 | high, (CWD, 0, BASE+3, EMPTY), 0, (3, root))
    for offset in range(4096):
        success = offset <= 3840
        run(332, (7, 0, EMPTY, 0x7ff, BASE+offset), 0 if success else -14,
            (offset, statx(1,32)) if success else None)
    return count


def linux_checks():
    # Check Linux behavior independently of the guest's synthetic IDs.
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    count = 0

    def expect(nr, args, value):
        nonlocal count
        C.set_errno(0)
        returned = libc.syscall(nr, *args)
        actual = -C.get_errno() if returned == -1 else returned
        require(actual == value, f"Linux syscall {nr}: {actual} != {value}")
        count += 1

    expect(111, (), os.getpgrp())
    for nr, observed in ((121, os.getpgrp()), (124, os.getsid(0))):
        for pid in (0, os.getpid()):
            expect(nr, (pid,), observed)
        expect(nr, (-1,), -3)
    expect(24, (), 0)
    expect(81, (-1,), -9)
    with tempfile.TemporaryFile() as f:
        f.write(b"A" * 32)
        f.flush()
        expect(81, (f.fileno(),), -20)
        for flags in (0, 0x100, 0x800, 0x2000, 0x4000, 0x6000):
            for mask in (0, 0x7ff, 0x80000000):
                data = C.create_string_buffer(b"\xa5" * 256, 256)
                invalid = mask == 0x80000000 or flags == 0x6000
                expect(332, (f.fileno(), C.c_char_p(b""), flags | EMPTY, C.c_uint(mask), C.byref(data)),
                       -22 if invalid else 0)
                if invalid:
                    require(data.raw == b"\xa5" * 256, "refused statx published bytes")
                else:
                    require(struct.unpack_from("<Q", data.raw, 40)[0] == 32
                            and struct.unpack_from("<H", data.raw, 28)[0] & 0o170000 == 0o100000,
                            "host statx size or file type")
    return count


def workload():
    page = bytearray(frames.PAGE)
    code = ["cld", "movl $4096,%ecx", "movl $0x600000,%edi", "movb $0xa5,%al", "rep stosb"]
    for offset, name in ((0, b"alpha"), (8, b"beta"), (16, b"node")):
        value = int.from_bytes(name, "little")
        code.extend([f"movabs ${value:#x},%rax", f"movq %rax,{BASE+offset:#x}"])
        struct.pack_into("<Q", page, offset, value)
    calls = [
        (1,111), (1,121,0), (1,121,1), (-3,121,2), (1,124,1), (-3,124,MASK), (0,24),
        (-9,81,0), (0,2,BASE,0), (-20,81,0),
        (0,332,CWD,BASE,0,0x7ff,BASE+47,BASE+4000),
        (0,TAG|332,0,0,EMPTY,0,BASE+3840,0),
        (0,332,CWD,BASE+8,0x100,0x7ff,BASE+320),
        (0,332,CWD,0,EMPTY,0x7ff,BASE+580),
        (0,262,CWD,0,BASE+850,EMPTY),
        (0,83,BASE+16,0o777), (0,4,BASE+16,BASE+1000),
        (-14,332,CWD,0,0,0,BASE+1500),
        (-14,332,0,0,EMPTY,0,BASE+3841),
        (-22,332,0,0,EMPTY,0x80000000,BASE+1500),
        (-22,332,CWD,BASE,0x6000,0,BASE+1500),
        (0,3,0), (-9,332,0,0,EMPTY,0,BASE+1500), (-9,81,0),
    ]
    for index, (answer, *args) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), args):
            code.append(f"movabs ${value:#x},%{reg}")
        offset = 2048 + index * 8
        code.extend(["syscall", f"movq %rax,{BASE+offset:#x}"])
        struct.pack_into("<q", page, offset, answer)
    code.extend(["movl $60,%eax", "movl $42,%edi", "syscall", "ud2"])
    page[47:303] = page[3840:] = statx(1, 222)
    page[320:576] = statx(2, 205)
    page[580:836] = statx(11, 96)
    page[850:994] = struct.pack("<QQQIIIIQqqq72x",1,11,2,0o40755,0,0,0,0,96,4096,0)
    page[1000:1144] = struct.pack("<QQQIIIIQqqq72x",1,3,2,0o40755,0,0,0,0,0,4096,0)
    return "\n".join(code) + "\n", page, len(calls)


def campaign(build, output, wrapper, replay):
    report = strict_json((build / "compat.json").read_bytes())
    link = report["link"]
    require(link == strict_json((build / "image/report.json").read_bytes()) and
            digest(compose()) == report["source"] and link["status"] == "PASS", "source or link changed")
    library = build / "providers.so"
    require(digest(library.read_bytes()) == report["host_sha256"], "projection changed")
    host = host_checks(library)
    linux = linux_checks()
    require(host == 4324 and linux == 28, "different host coverage")
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    for filename, key in (("guest.elf","linked_sha256"), ("guest32.elf","image_sha256")):
        if not replay:
            shutil.copyfile(build / "image" / filename, output / filename)
        require(digest((output / filename).read_bytes()) == link[key], "image changed")
    code, page, count = workload()
    with tempfile.TemporaryDirectory() as tmp:
        disk = guest.assemble(Path(tmp), code)

    def one(board):
        initial = None if replay else guest.boot(output, board, wrapper, code)
        observed = guest.observe(output, board, wrapper)
        require(replay or initial == observed, "guest wire mismatch")
        require(disk == (output / board / "disk.img").read_bytes(), "workload mismatch")
        return board, check(observed, page, count)

    with ThreadPoolExecutor(max_workers=2) as pool:
        boards = dict(pool.map(one, ("pc", "q35")))
    result = dict(boards=boards, full_frames=host, linux=linux, image=link["image_sha256"],
                  full_linux_acceptance="HOLD")
    path = output / "report.json"
    if replay:
        require(strict_json(path.read_bytes()) == result, "saved campaign differs")
    else:
        path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    parser.add_argument("--replay", action="store_true")
    args = parser.parse_args()
    result = campaign(args.build.resolve(), args.output.resolve(), args.qemu.resolve(strict=True), args.replay)
    print(json.dumps(result | {"fresh_boots": 0 if args.replay else 2}, sort_keys=True))
