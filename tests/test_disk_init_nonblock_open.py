#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check open-time nonblocking status, including anonymous and named creation."""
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
import test_disk_init_ofd_locks as ofd
import test_disk_init_file_status as status
import test_disk_init_memfd as memfd
from test_disk_init_credential_guest import check
from build_disk_init_nonblock_open import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GET, SET, FIONBIO = status.GET, status.SET, status.FIONBIO
FLAGS, APPEND, NONBLOCK = status.FLAGS, status.APPEND, status.NONBLOCK
GRAPH, TMP = create.GRAPH, os.O_TMPFILE
CALLS = (2, 257, 437)
abi_checks = ofd.abi_checks


def prepare(ns, free, *, mask=0o022):
    create.populate(ns, free=(0,) if free else (), mask=mask)
    ns.ctx[memfd.STATE:memfd.STATE + 16] = bytes(16)
    if create.EXPECT_CREATED.get():
        ns.ctx[create.CREATED:create.CREATED + 64] = bytes(64)
    ns.ctx[FLAGS - 8:FLAGS + 72] = b"previous" + bytes(64) + b"adjacent"


def verify(ns, nr, flags, *, name=b"alpha", mode=0, mask=0o022, rc=0, stored=None):
    user = bytearray(frames.PAGE)
    user[7:8 + len(name)] = name + b"\0"
    ptr = BASE + 7
    args = {2: (ptr, TAG | flags, TAG | mode), 257: (TAG | CWD, ptr, TAG | flags),
            437: (TAG | CWD, ptr, BASE + 99)}
    frame = frames.registers(TAG | nr, args[nr])
    frame[5] = 24 if nr == 437 else TAG | mode
    if nr == 437:
        struct.pack_into("<3Q", user, 99, flags, mode, 0)
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(user), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "nonblocking open frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if rc == 0:
        fresh = name == b"fresh"
        anonymous = (flags & TMP) == TMP
        if fresh:
            create.lifetime.entry(ctx, 0, name)
            if create.EXPECT_CREATED.get():
                struct.pack_into("<Q", ctx, create.CREATED, 1)
        if not anonymous:
            saved[0], saved[3] = 257, CWD if nr == 2 else TAG | CWD
            saved[4], saved[5], saved[8] = ptr, flags & (0x80403 if fresh else 0x80603), 0
            struct.pack_into("<16Q", ctx, 65696, *saved)
            ctx[65824:65920] = ctx[65600:65696]
        else:
            struct.pack_into("<Q", ctx, memfd.STATE, TMP | (flags & os.O_EXCL))
        if fresh or anonymous:
            struct.pack_into("<Q", ctx, create.modes.MODES, 0o100000 | mode & ~mask)
        access = (flags & 3) + 1
        struct.pack_into("<4Q", ctx, GRAPH, 1, 1, access, 0)
        struct.pack_into("<2Q", ctx, GRAPH + 256, 1, int(bool(flags & os.O_CLOEXEC)))
        struct.pack_into("<6Q", ctx, GRAPH + 384, 1, 1, 0, access, flags & APPEND, 1)
        struct.pack_into("<Q", ctx, FLAGS, flags & NONBLOCK if stored is None else stored)
        if fresh or anonymous or flags & os.O_TRUNC:
            base = GRAPH + 768
            prior, length = struct.unpack_from("<2Q", ctx, base)
            clear = 4096 if fresh or anonymous else length
            struct.pack_into("<2Q", ctx, base, prior + 1, 0)
            ctx[base + 16:base + 16 + clear] = bytes(clear)
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), user, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"open {nr} {name!r} {flags:#x} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.calls += 1
    ns.ctx[:] = ctx


def cases():
    for nr, access, clo, append, truncate in itertools.product(
            CALLS, range(3), (0, os.O_CLOEXEC), (0, APPEND), (0, os.O_TRUNC)):
        flags = access | clo | append | truncate | NONBLOCK
        yield nr, b"alpha", flags, 0
        yield nr, b"alpha", flags | os.O_CREAT, 0o640
        yield nr, b"fresh", flags | os.O_CREAT | os.O_EXCL, 0o674
        if access:
            yield nr, b".", flags | TMP | (os.O_EXCL if clo else 0), 0o610


def host_checks(library):
    ns = create.sx.namespace(library)
    for nr, name, flags, mode in cases():
        prepare(ns, name != b"alpha")
        verify(ns, nr, flags, mode=mode, name=name)
        result = 0x8000 | (flags & 0xc03) | (TMP if name == b"." else 0)
        status.verify(ns, 0, GET, result)
        status.verify(ns, 0, FIONBIO, arg=0)
        status.verify(ns, 0, GET, result & ~NONBLOCK)
    for mask in range(512):
        nr = CALLS[mask % 3]
        prepare(ns, True, mask=mask)
        verify(ns, nr, NONBLOCK | os.O_CREAT | 2, mode=0o777, mask=mask, name=b"fresh")
    for nr in CALLS:
        prepare(ns, False)
        verify(ns, nr, NONBLOCK, name=b"missing", rc=-2)
        verify(ns, nr, NONBLOCK | os.O_CREAT | os.O_EXCL, mode=0o600, rc=-17)
        verify(ns, nr, NONBLOCK | os.O_DIRECTORY, rc=-20)
        verify(ns, nr, NONBLOCK | os.O_DIRECT, rc=-95)
        verify(ns, nr, NONBLOCK | os.O_CREAT, name=b"fresh", mode=0o640, rc=-28)
        verify(ns, nr, NONBLOCK | TMP | 2, name=b".", mode=0o640, rc=-28)
        for perms in range(0, 0o1000, 0o100):
            struct.pack_into("<Q", ns.ctx, create.modes.MODES, 0o100000 | perms)
            for access in range(3):
                required = (0o400, 0o200, 0o600)[access]
                if perms & required != required:
                    verify(ns, nr, NONBLOCK | access, rc=-13)
    for bits in (1 << 32, os.O_PATH, 0x20):
        verify(ns, 437, NONBLOCK | bits, rc=-22)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        os.umask(0o022)
        for nr, name, flags, mode in cases():
            prepare(ns, name != b"alpha")
            if name == b"alpha":
                Path("alpha").write_bytes(b"a" * 73)
            ptr = C.c_char_p(name)
            payload = C.create_string_buffer(struct.pack("<3Q", flags, mode, 0))
            args = {2: (ptr, flags, mode), 257: (-100, ptr, flags, mode),
                    437: (-100, ptr, C.byref(payload), 24)}
            fd = linux.syscall(nr, *args[nr])
            require(fd >= 0, f"Linux open {nr} {flags:#x} {name!r} failed {C.get_errno()}")
            try:
                info = os.fstat(fd)
                expected = 73 if name == b"alpha" and not flags & os.O_TRUNC else 0
                require(info.st_size == expected and info.st_nlink == int(name != b".")
                        and fcntl.fcntl(fd, 1) == int(bool(flags & os.O_CLOEXEC)),
                        "Linux open size, links or close-on-exec")
                if name != b"alpha":
                    require(info.st_mode == 0o100000 | mode & ~0o022, "Linux creation mode")
                verify(ns, nr, flags, name=name, mode=mode)
                alias = os.dup(fd)
                try:
                    status.verify(ns, 0, GET, fcntl.fcntl(alias, GET))
                    require(not os.get_blocking(fd), "Linux did not keep O_NONBLOCK")
                    os.set_blocking(alias, True)
                    status.verify(ns, 0, FIONBIO, arg=0)
                    status.verify(ns, 0, GET, fcntl.fcntl(fd, GET))
                    require(os.get_blocking(fd), "Linux alias did not clear O_NONBLOCK")
                finally:
                    os.close(alias)
            finally:
                os.close(fd)
                if name == b"fresh":
                    os.unlink(name)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"."),
                      (32, b""), (40, b"abc")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    for at, number in ((111, NONBLOCK | APPEND | 2), (119, 0), (127, 0),
                       (4072, NONBLOCK | TMP | os.O_CLOEXEC | 2), (4080, 0o600),
                       (4088, 0)):
        struct.pack_into("<Q", page, at, number)
        code.extend([f"movabs ${number:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
    a, b, new, dot, empty, data = (BASE + i * 8 for i in range(6))
    calls = [
        (2 | TAG, (a, TAG | NONBLOCK | 2, 0), 0),
        (32, (0,), 1),
        (437, (CWD, a, BASE + 111, 24), 2),
        (72, (1, GET, 0), 0x8802),
        (72, (2, GET, 0), 0x8c02),
        (16, (1, FIONBIO, empty), 0),
        (72, (0, GET, 0), 0x8002),
        (72, (2, GET, 0), 0x8c02),
        (257, (CWD, b, NONBLOCK | os.O_CLOEXEC, 0), 3),
        (72, (3, 1, 0), 1),
        (72, (3, GET, 0), 0x8800),
        (3, (3,), 0),
        (87, (b,), 0),
        (257 | TAG, (CWD | TAG, new, TAG | NONBLOCK | os.O_CREAT | 2, 0o666), 3),
        (72, (3, GET, 0), 0x8802),
        (1, (3, data, 3), 3),
        (17, (3, BASE + 200, 3, 0), 3),
        (2, (new, os.O_CREAT | os.O_EXCL | NONBLOCK, 0o600), -17),
        (87, (new,), 0),
        (72, (3, GET, 0), 0x8802),
        (3, (3,), 0),
        (437, (CWD, dot, BASE + 4072, 24), 3),
        (72, (3, GET, 0), TMP | 0x8802),
        (72, (3, 1, 0), 1),
        (265, (3, empty, CWD, new, 4096), 0),
        (72, (3, GET, 0), TMP | 0x8802),
        (2, (new, 0, 0), 4),
        (72, (4, GET, 0), 0x8000),
        (72, (3, SET, APPEND), 0),
        (72, (3, GET, 0), TMP | 0x8402),
        (436, (0, MASK, 0), 0),
        (2, (a, 2, 0), 0),
        (72, (0, GET, 0), 0x8002),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[200:203] = b"abc"
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["abi"] = abi_checks(output)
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
    (output / "nonblock-open-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in ("--linux-child", "--linux-child-created"):
        with create.creation_markers(sys.argv[1] == "--linux-child-created"):
            linux_child(Path(sys.argv[2]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--compiler", type=Path, required=True)
        parser.add_argument("--disjoint", type=Path, required=True)
        parser.add_argument("--qemu", type=Path, help="also run PC and Q35")
        parser.add_argument("--output", type=Path, required=True)
        args = parser.parse_args()
        print(json.dumps(campaign(args.compiler, args.disjoint, args.qemu, args.output), sort_keys=True))
