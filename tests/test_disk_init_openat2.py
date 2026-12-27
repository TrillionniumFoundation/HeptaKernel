#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check open_how decoding, graph publication, access and existing-file opens."""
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
import test_disk_init_directories as dirs
import test_disk_init_directory_statx as sx
import test_disk_init_file_modes as modes
from test_disk_init_credential_guest import check
from build_disk_init_openat2 import build, require

BASE, MASK, TAG, CWD = dirs.BASE, dirs.MASK, dirs.TAG, dirs.CWD
GRAPH = 70112


def verify(ns, rc, flags=0, mode=0, resolve=0, name=b"alpha", *, size=24, fd=CWD,
           path=BASE + 13, how=BASE + 95, tail=None, sent=False):
    user = bytearray(frames.PAGE)
    if BASE <= path <= BASE + 4096 - len(name) - 1:
        user[path - BASE:path - BASE + len(name) + 1] = name + b"\0"
    if BASE <= how <= BASE + 4096 - size and 24 <= size <= 4096:
        payload = struct.pack("<QQQ", flags, mode, resolve) + bytes(size - 24)
        user[how - BASE:how - BASE + size] = payload
        if tail is not None:
            user[how - BASE + tail] = 1
    frame = frames.registers(TAG | 437, (TAG | fd, path, how))
    frame[5] = size
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(user), bytes(ctx)]
    blocks = [C.create_string_buffer(frames.CANARY + item + frames.CANARY, len(item) + 128)
              for item in roots]
    args = [part for buf, item in zip(blocks, roots, strict=True)
            for part in (C.byref(buf, 64), len(item))]
    require(ns.fn(*args) == 0, "openat2 frame rejected")
    saved = [frame[i] for i in dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if sent or rc >= 0:
        saved[0], saved[5], saved[8] = 257, flags & 0x80603, 0
        struct.pack_into("<16Q", ctx, 65696, *saved)
        ctx[65824:65920] = ctx[65600:65696]
    if rc >= 0:
        status = flags & (os.O_NONBLOCK | os.O_NOFOLLOW)
        if status:
            struct.pack_into("<Q", ctx, 122160, status)
        inode = {b"alpha": 1, b"beta": 2}[name.lstrip(b"/")]
        require(rc == 2, "expected first free descriptor")
        access = 1 + (flags & 3)
        struct.pack_into("<4Q", ctx, GRAPH + 64, 1, 1, access, 0)
        struct.pack_into("<2Q", ctx, GRAPH + 288, 1, int(bool(flags & os.O_CLOEXEC)))
        struct.pack_into("<6Q", ctx, GRAPH + 384, 1, inode, 0, access,
                         flags & os.O_APPEND, 1)
        if flags & os.O_TRUNC:
            start = GRAPH + 768 + 4112 * (inode - 1)
            epoch, previous = struct.unpack_from("<2Q", ctx, start)
            struct.pack_into("<2Q", ctx, start, epoch + int(bool(previous)), 0)
            ctx[start + 16:start + 16 + previous] = bytes(previous)
    for i, (buf, data) in enumerate(zip(blocks, (struct.pack("<20Q", *frame), user, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            pos = next(j for j, (a, b) in enumerate(zip(actual, data)) if a != b)
            raise ValueError(f"openat2 {flags:#x} {mode:o} {resolve:#x} {name!r} size {size}, "
                             f"expected {rc}, root {i} byte {pos} got {actual[pos]} "
                             f"expected {data[pos]}")
    ns.calls += 1


def host_checks(path, *, files=False, creation=False, tmpfile=False, nonblock=False,
                nofollow=False, root_how=False):
    ns = sx.namespace(path)
    for off in range(4096):
        length = 24 + (off % 41)
        pos = BASE + 128 if off < 32 else BASE + 5
        verify(ns, 2 if off + length <= 4096 else -14, off % 3, how=BASE + off,
               size=length, path=pos)
    for i in range(24, 256):
        verify(ns, -7, size=256, tail=i)
    for size in (0, 1, 23, 4097, 1 << 32, MASK):
        verify(ns, -22 if size < 24 else -7, size=size, how=0, path=0)
    verify(ns, -7, size=4096, tail=4095, how=BASE)
    verify(ns, -2, size=4096, how=BASE)
    for ptr in (0, BASE - 1, BASE + 4095, BASE + 4096, BASE + (1 << 32), MASK):
        verify(ns, -14, path=ptr)
        verify(ns, -14, how=ptr)
        verify(ns, -22, mode=1, path=ptr)
    for resolve in range(128):
        for name in (b"alpha", b"/beta"):
            result = -22 if resolve > 63 or resolve & 24 == 24 else (
                -18 if resolve & 8 and name.startswith(b"/") else 2)
            verify(ns, result, resolve=resolve, name=name)
    for flags in (0x4, 0x20, 0x800000, 1 << 32, MASK, os.O_CREAT | os.O_DIRECTORY,
                  os.O_PATH | 1, 1 << 22, os.O_TMPFILE & ~3):
        verify(ns, -22, flags)
    for flags in (os.O_PATH, os.O_NONBLOCK, os.O_DIRECT, os.O_NOFOLLOW, 3, os.O_TMPFILE | 1):
        rc = -20 if tmpfile and flags == (os.O_TMPFILE | 1) else -95
        supported = (nonblock and flags == os.O_NONBLOCK) or (nofollow and flags == os.O_NOFOLLOW)
        verify(ns, 2 if supported else rc, flags)
    for mode in (0o10000, 1 << 32, MASK):
        verify(ns, -22, os.O_CREAT, mode)
    for dfd in (0, 1, 5, 7, 8, MASK):
        error = -20 if dfd in (0, 1, 5, 7) else -9
        verify(ns, error, fd=dfd)
        verify(ns, error, fd=dfd, name=b"/alpha", resolve=16)
        verify(ns, 2, fd=dfd, name=b"/alpha")
    verify(ns, -28 if creation else -95, os.O_CREAT, 0o666, name=b"new")
    verify(ns, -21, os.O_WRONLY, name=b"dir0")
    verify(ns, -95, os.O_RDONLY, name=b"dir0")
    verify(ns, -20, os.O_DIRECTORY)
    verify(ns, -17, os.O_CREAT | os.O_EXCL, 0o777)
    verify(ns, -11, os.O_TRUNC, resolve=32)
    verify(ns, -11, os.O_CREAT, 0o755, 32)
    verify(ns, -2, name=b"gone")
    verify(ns, -2, name=b"")
    verify(ns, -36, name=b"x" * 32)
    verify(ns, -95, name=b"a/b")
    verify(ns, -28 if root_how else -95, name=b".")
    modes.verify(ns, 91, (7, 0o400), b"", inode=1, mode=0o400)
    verify(ns, 2)
    verify(ns, -13, os.O_RDWR)
    verify(ns, -13, os.O_TRUNC)
    verify(ns, -13, os.O_WRONLY | os.O_CREAT, 0o777)
    ns.ctx[GRAPH:GRAPH + 9024] = sx.Case(pin=2, omode=1).buffers()[2]
    verify(ns, -26, os.O_WRONLY, name=b"beta", sent=True)
    ns.ctx[GRAPH + 40] ^= 255
    verify(ns, -5, sent=True)
    return dict(frames=ns.calls, retained=modes.host_checks(path, files=files))


def linux_child(path):
    ns = sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    successes = 0
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        with open("alpha", "w+b", buffering=0) as original:
            fd = original.fileno()
            os.fchmod(fd, 0o600)
            inode = os.fstat(fd).st_ino
            for access, truncate, append, clo, create, scope in itertools.product(
                    range(3), (0, os.O_TRUNC), (0, os.O_APPEND), (0, os.O_CLOEXEC),
                    (0, os.O_CREAT, os.O_CREAT | os.O_EXCL), (0, 1, 2, 4, 7, 8, 16, 24)):
                os.pwrite(fd, b"q" * 73, 0)
                flags = access | truncate | append | clo | create
                mode = 0o641 if create else 0
                payload = C.create_string_buffer(struct.pack("<QQQ8x", flags, mode, scope))
                value = libc.syscall(437, -100, C.c_char_p(b"alpha"), C.byref(payload), 32)
                if value >= 0:
                    try:
                        st = os.fstat(value)
                        require(st.st_ino == inode and st.st_size == (0 if truncate else 73)
                                and st.st_mode == 0o100600 and
                                fcntl.fcntl(value, fcntl.F_GETFL) == 0x8000 | access | append
                                and fcntl.fcntl(value, fcntl.F_GETFD) == int(bool(clo)),
                                "Linux file identity, mode or flags")
                    finally:
                        os.close(value)
                    successes += 1
                    result = 2
                else:
                    result = -C.get_errno()
                    require(os.fstat(fd).st_size == 73, "failed Linux open truncated")
                require(result == (-22 if scope == 24 else -17 if create & os.O_EXCL else 2),
                        f"Linux openat2 {flags:#x} {scope} returned {result}")
                verify(ns, result, flags, mode, scope, size=32)
        for size, flags, mode, scope, extra, rc in (
                (23, 0, 0, 0, 0, -22), (4097, 0, 0, 0, 0, -7), (32, 0, 0, 0, 1, -7),
                (24, 0, 1, 0, 0, -22), (24, 0, 0, 1 << 32, 0, -22),
                (24, MASK, 0, 0, 0, -22), (24, os.O_TRUNC, 0, 32, 0, -11),
                (24, os.O_DIRECTORY, 0, 0, 0, -20), (24, 0, 0, 24, 0, -22)):
            how = C.create_string_buffer(struct.pack("<QQQQ", flags, mode, scope, extra))
            value = libc.syscall(437, -100, C.c_char_p(b"alpha"), C.byref(how), size)
            require(value == -1 and -C.get_errno() == rc, f"Linux expected {rc}")
            verify(ns, rc, flags, mode, scope, size=size, tail=24 if extra else None)
        os.chdir("..")
    print(json.dumps(dict(matches=ns.calls, opens=successes)))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)

    def store(off, value):
        struct.pack_into("<Q", page, off, value)
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])

    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"/alpha"), (24, b"new")):
        store(off, int.from_bytes(text, "little"))

    def how(i, flags, mode=0, scope=0, extra=0):
        off = 41 + 32 * i
        for j, word in enumerate((flags, mode, scope, extra)):
            store(off + 8 * j, word)
        return BASE + off

    read = how(0, os.O_CLOEXEC, scope=7)
    append = how(1, os.O_APPEND | os.O_RDWR, scope=16)
    trunc = how(2, os.O_TRUNC | os.O_WRONLY)
    excl = how(3, os.O_CREAT | os.O_EXCL, 0o600)
    create = how(4, os.O_CREAT, 0o640)
    under = how(5, 0, scope=8)
    invalid = how(6, 1 << 32)
    mode = how(7, 0, mode=1)
    tail = how(8, 0, extra=1)
    cache = how(9, os.O_TRUNC, scope=32)
    a, b, ab, new = BASE, BASE + 8, BASE + 16, BASE + 24
    calls = [
        (437 | TAG, (CWD | TAG, a, read, 32), 0),
        (72, (0, 1, 0), 1),
        (17, (0, BASE + 435, 6, 0), 6),
        (437, (CWD, ab, append, 24), 1),
        (72, (1, 3, 0), 0x8402),
        (1, (1, b, 4), 4),
        (17, (0, BASE + 451, 8, 218), 8),
        (437, (CWD, a, excl, 24), -17),
        (437, (CWD, new, create, 24), -95),
        (437, (CWD, ab, under, 24), -18),
        (437, (CWD, a, invalid, 24), -22),
        (437, (CWD, a, mode, 24), -22),
        (437, (CWD, a, tail, 32), -7),
        (437, (CWD, a, cache, 24), -11),
        (437, (CWD, a, read, 23), -22),
        (437, (CWD, a, read, 4097), -7),
        (437, (CWD, a, MASK, 24), -14),
        (437, (0, a, read, 24), -20),
        (437, (5, a, read, 24), -9),
        (91, (0, 0o400), 0),
        (437, (CWD, a, trunc, 24), -13),
        (332, (CWD, a, 0, 0x7ff, BASE + 475), 0),
        (91, (1, 0o600), 0),
        (437, (CWD, a, trunc, 24), 2),
        (17, (0, BASE + 811, 8, 0), 0),
        (5, (1, BASE + 823), 0),
        (3, (1,), 0),
        (437, (CWD, b, create, 24), 1),
        (17, (1, BASE + 991, 5, 0), 5),
        (3, (0,), 0),
        (3, (1,), 0),
        (3, (2,), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + i * 8
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[435:441] = b"Alpha\n"
    page[451:459] = b"pha\nbeta"
    page[475:731] = sx.statx(1, 0o100400, 226)
    page[823:967] = modes.stat(1, 0o600, 0)
    page[991:996] = b"Beta\n"
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["host"] = host_checks(library)
    matches = subprocess.check_output([sys.executable, "-I", "-S", "-B", __file__,
                                       "--linux-child", library], timeout=60)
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
    (output / "openat2-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
