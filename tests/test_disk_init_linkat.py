#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise O_TMPFILE publication, inode continuity and description flags."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import fcntl
import itertools
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_memfd as memfd
import test_disk_init_tmpfile as tmpfile
from test_disk_init_credential_guest import check
from build_disk_init_linkat import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GRAPH, STATE = create.GRAPH, memfd.STATE
EMPTY, FOLLOW = 0x1000, 0x400
TMP = os.O_TMPFILE | os.O_RDWR


def prepare(ns, slot=0, *, exclusive=False, nr=2):
    memfd.prepare(ns, slot)
    flags = TMP | (os.O_EXCL if exclusive else 0)
    tmpfile.verify(ns, nr, flags=flags, mode=0o666, mask=0o777, inode=slot + 1, linkat=True)


def verify(ns, rc, *, slot=0, name=b"saved", pos=31, fd=0, dirfd=CWD,
           flags=EMPTY, old=b"", src=BASE + 11, dst=None):
    page = bytearray(frames.PAGE)
    page[11:12 + len(old)] = old + b"\0"
    page[pos:pos + len(name) + 1] = name + b"\0"
    require(len(page) == 4096, "linkat fixture")
    frame = frames.registers(TAG | 265, (TAG | fd, src, TAG | dirfd))
    frame[5] = BASE + pos if dst is None else dst
    frame[7] = TAG | flags
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [item for buf, data in zip(buffers, roots, strict=True)
            for item in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "linkat frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if rc == 0:
        create.lifetime.entry(ctx, slot, name.lstrip(b"/"))
        obj, = struct.unpack_from("<Q", ctx, GRAPH + fd * 32 + 8)
        inode, = struct.unpack_from("<Q", ctx, 65600 + slot * 48)
        struct.pack_into("<Q", ctx, STATE + 8 * (inode - 1), os.O_TMPFILE | obj)
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"linkat {name!r} {flags:#x} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(path, *, hardlinks=False):
    ns = create.sx.namespace(path)
    for nr, slot, flags, length in itertools.product((2, 257, 437), range(2),
                                                      (EMPTY, EMPTY | FOLLOW), range(1, 32)):
        prepare(ns, slot, nr=nr)
        name = b"/" + b"x" * length
        verify(ns, 0, name=name, slot=slot, flags=flags, pos=4095 - len(name), dirfd=MASK)
        verify(ns, -17, name=name)
        verify(ns, -28 if hardlinks else -95, name=b"second")
        create.lifetime.entry(ns.ctx, slot, None)
        verify(ns, -2, name=b"again")
    for slot in range(2):
        prepare(ns, slot, exclusive=True)
        verify(ns, -2)
        verify(ns, -17, name=(b"beta", b"alpha")[slot])
        prepare(ns, slot)
        for addr in (0, BASE - 1, BASE + 4096, MASK):
            verify(ns, -14, src=addr)
            verify(ns, -14, dst=addr)
            verify(ns, -22, src=addr, flags=1)
        for name, rc in ((b"", -2), (b"/", -17), (b".", -17), (b"..", -17),
                         (b"s/t", -95), (b"a" * 32, -36)):
            verify(ns, rc, name=name)
        verify(ns, -9, fd=8)
        verify(ns, -9, dirfd=8)
        verify(ns, -20, dirfd=0)
        verify(ns, -2, flags=0)
        verify(ns, -2, flags=FOLLOW)
        verify(ns, -20 if hardlinks else -95, old=b"named")
        verify(ns, -22, flags=0xffffffff)
        verify(ns, 0, slot=slot)
    for index in (65647, 65695, create.modes.MODES + 1, GRAPH + 8992):
        prepare(ns)
        ns.ctx[index] ^= 255
        verify(ns, -5)
    memfd.prepare(ns)
    memfd.make(ns, 0)
    verify(ns, -18)
    return dict(frames=ns.calls, retained=tmpfile.host_checks(path, linkat=True))


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        for exclusive, follow, size in itertools.product((False, True), (0, FOLLOW), range(1, 32)):
            name = b"x" * size
            fd = os.open(".", TMP | (os.O_EXCL if exclusive else 0), 0o600)
            alias = os.dup(fd)
            prepare(ns, exclusive=exclusive)
            try:
                require(os.write(fd, b"resident") == 8, "Linux payload")
                before = os.fstat(fd)
                require(before.st_nlink == 0, "Linux unnamed file")

                def compare(rc):
                    result = linux.syscall(265, alias, C.c_char_p(b""), -100, C.c_char_p(name),
                                           EMPTY | follow)
                    actual = -C.get_errno() if result == -1 else result
                    require(actual == rc, f"Linux linkat {actual} != {rc}")
                    verify(ns, actual, name=name, flags=EMPTY | follow)

                compare(-2 if exclusive else 0)
                if not exclusive:
                    compare(-17)
                    named = os.open(name, os.O_RDONLY)
                    try:
                        after = os.fstat(named)
                        require(after.st_ino == before.st_ino and after.st_nlink == 1 and
                                os.fstat(fd).st_nlink == 1 and os.read(named, 8) == b"resident"
                                and fcntl.fcntl(named, 3) == 0x8000 and
                                fcntl.fcntl(alias, 3) == TMP | 0x8000, "Linux published inode")
                    finally:
                        os.close(named)
                    os.unlink(name)
                    create.lifetime.entry(ns.ctx, 0, None)
                    compare(-2)
            finally:
                os.close(alias)
                os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"/other"),
                      (32, b"."), (40, b"")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, fresh, other, dot, empty = (BASE + n for n in (0, 8, 16, 24, 32, 40))
    calls = [
        (2, (b, 0, 0), 0),
        (87, (a,), 0),
        (257, (CWD, dot, TMP, 0o666), 1),
        (32, (1,), 2),
        (1, (1, b, 4), 4),
        (265, (2, empty, CWD, fresh, 0), -2),
        (265, (2, empty, CWD, b, EMPTY), -17),
        (265 | TAG, (2 | TAG, empty, CWD | TAG, fresh, EMPTY | TAG), 0),
        (5, (1, BASE + 71), 0),
        (4, (fresh, BASE + 221), 0),
        (72, (2, 3, 0), TMP | 0x8000),
        (2, (fresh, 0, 0), 3),
        (72, (3, 3, 0), 0x8000),
        (17, (3, BASE + 371, 8, 0), 4),
        (3, (1,), 0),
        (72, (2, 3, 0), TMP | 0x8000),
        (3, (2,), 0),
        (2, (fresh, 2, 0), 1),
        (72, (1, 3, 0), 0x8002),
        (87, (fresh,), 0),
        (265, (3, empty, CWD, fresh, EMPTY), -2),
        (436, (0, 3, 0), 0),
        (2, (dot, TMP | os.O_EXCL, 0o666), 0),
        (265, (0, empty, CWD, fresh, EMPTY), -2),
        (3, (0,), 0),
        (319, (fresh, 2), 0),
        (265, (0, empty, CWD, fresh, EMPTY), -18),
        (3, (0,), 0),
        (2, (dot, TMP, 0o600), 0),
        (265, (0, empty, MASK, other, EMPTY | FOLLOW), 0),
        (87, (other,), 0),
        (265, (0, empty, CWD, fresh, EMPTY), -2),
        (72, (0, 3, 0), TMP | 0x8000),
        (3, (0,), 0),
        (133, (fresh, 0o666, 0), 0),
        (4, (fresh, BASE + 411), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[71:215] = create.modes.stat(1, 0o644, 4)
    page[221:365] = create.modes.stat(1, 0o644, 4)
    page[371:375] = b"beta"
    page[411:555] = create.modes.stat(1, 0o644, 0)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["abi"] = memfd.abi_checks(output)
    result["host"] = host_checks(library)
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
    (output / "linkat-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
