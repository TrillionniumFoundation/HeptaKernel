#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare O_TMPFILE opens, status flags, modes, lifetime and contents."""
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
from test_disk_init_credential_guest import check
from build_disk_init_tmpfile import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GRAPH = create.GRAPH
TMP = os.O_TMPFILE
FLAGS = TMP | os.O_RDWR | os.O_EXCL | os.O_APPEND | os.O_CLOEXEC
CALLS = (2, 257, 437)


def verify(ns, nr, rc=0, *, flags=FLAGS, mode=0o666, mask=0o022, name=b".",
           root=CWD, inode=1, resolve=0, pos=11, linkat=False):
    page = bytearray(frames.PAGE)
    page[pos:pos + len(name) + 1] = name + b"\0"
    require(len(page) == 4096, "temporary file fixture")
    ptr = BASE + pos
    args = {2: (ptr, TAG | flags, TAG | mode), 257: (root | TAG, ptr, TAG | flags),
            437: (root | TAG, ptr, BASE + 63)}
    frame = frames.registers(TAG | nr, args[nr])
    frame[5] = 24 if nr == 437 else TAG | mode
    if nr == 437:
        struct.pack_into("<3Q", page, 63, flags, mode, resolve)
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [item for buf, data in zip(buffers, roots, strict=True)
            for item in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "temporary file frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if rc == 0:
        access = (flags & 3) + 1
        struct.pack_into("<4Q", ctx, GRAPH, 1, 1, access, 0)
        struct.pack_into("<2Q", ctx, GRAPH + 256, 1, int(bool(flags & os.O_CLOEXEC)))
        struct.pack_into("<6Q", ctx, GRAPH + 384, 1, inode, 0, access, flags & os.O_APPEND, 1)
        base = GRAPH + 768 + 4112 * (inode - 1)
        generation, = struct.unpack_from("<Q", ctx, base)
        struct.pack_into("<2Q4096x", ctx, base, generation + 1, 0)
        effective = 0o100000 | mode & ~mask
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * (inode - 1), effective)
        marker = TMP | (flags & os.O_EXCL if linkat else 0)
        struct.pack_into("<Q", ctx, memfd.STATE + 8 * (inode - 1), marker)
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"{nr} {flags:#x} {name!r} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(path, *, linkat=False):
    ns = create.sx.namespace(path)
    for nr, mask in itertools.product(CALLS, range(512)):
        slot = mask % 2
        create.populate(ns, free=(slot,), mask=mask)
        ns.ctx[memfd.STATE:memfd.STATE + 16] = bytes(16)
        verify(ns, nr, mask=mask, mode=0o1777, inode=slot + 1, linkat=linkat)
        memfd.seal(ns, memfd.GET, 0, -22)
    for nr in CALLS:
        for flags in (TMP | 1, TMP | 2, TMP | 1 | os.O_TRUNC, TMP | 2 | os.O_EXCL):
            memfd.prepare(ns)
            verify(ns, nr, flags=flags, mask=0o777, name=b"/", pos=4094, root=MASK, linkat=linkat)
        memfd.prepare(ns)
        for flags in (TMP, TMP | os.O_CREAT | 2, 0x400001):
            verify(ns, nr, -22, flags=flags)
        verify(ns, nr, -20, name=b"beta")
        verify(ns, nr, -2, name=b"missing")
        verify(ns, nr, -2, name=b"")
        verify(ns, nr, -95, mode=0o4600)
        for perm in range(0, 0o1000, 0o100):
            memfd.prepare(ns)
            at = create.dirs.DIR
            ns.ctx[at:at + 48] = create.dirs.row(b"room", perm)
            rc = 0 if perm & 0o300 == 0o300 else -13
            verify(ns, nr, rc, name=b"room", mask=0o777, linkat=linkat)
        ns.ctx[at:at + 48] = bytes(48)
        memfd.prepare(ns, free=())
        verify(ns, nr, -28)
        memfd.prepare(ns)
        memfd.node.fill_descriptors(ns)
        verify(ns, nr, -24)
    memfd.prepare(ns)
    verify(ns, 437, -18, resolve=8, name=b"..")
    verify(ns, 437, -18, resolve=8, name=b"/")
    verify(ns, 437, -11, resolve=32)
    verify(ns, 437, -9, resolve=16, root=MASK, name=b"/")
    verify(ns, 437, -9, root=MASK)
    verify(ns, 257, -9, root=MASK)
    verify(ns, 437, mask=0o777, name=b".", resolve=8, linkat=linkat)
    return dict(frames=ns.calls, retained=memfd.host_checks(path))


def linux_child(path, *, linkat=False):
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    ns = create.sx.namespace(path)
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        p = C.c_char_p(b".")
        for nr, mask, flags in itertools.product(CALLS, range(0, 512, 7),
                                                 (FLAGS, TMP | 1, TMP | 2, TMP | 1 | os.O_TRUNC)):
            create.populate(ns, mask=mask)
            ns.ctx[memfd.STATE:memfd.STATE + 16] = bytes(16)
            os.umask(mask)
            mode = 0o1777
            payload = C.create_string_buffer(struct.pack("<3Q", flags, mode, 0))
            args = {2: (p, flags, mode), 257: (-100, p, flags, mode),
                    437: (-100, p, C.byref(payload), 24)}
            fd = linux.syscall(nr, *args[nr])
            require(fd >= 0, f"Linux O_TMPFILE failed {C.get_errno()}")
            try:
                st = os.fstat(fd)
                expected = (0o100000 | mode & ~mask, 0, 0)
                require((st.st_mode, st.st_size, st.st_nlink) == expected and
                        fcntl.fcntl(fd, 1) == int(bool(flags & os.O_CLOEXEC)) and
                        fcntl.fcntl(fd, 3) == TMP | 0x8000 | flags & 0x403,
                        "Linux temporary file flags")
                require(os.write(fd, b"tmp") == 3 and not os.listdir("."),
                        "Linux anonymous write")
                verify(ns, nr, mask=mask, flags=flags, mode=mode, linkat=linkat)
            finally:
                os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"/"),
                      (32, b"."), (40, b"..")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, room, root, dot, parent = (BASE + n for n in (0, 8, 16, 24, 32, 40))
    for off, value in ((1011, TMP | 1), (1019, 0o777), (1027, 0)):
        struct.pack_into("<Q", page, off, value)
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    calls = [
        (95, (0o077,), 0o022),
        (2, (dot, TMP | 1, 0o600), -28),
        (87, (a,), 0),
        (257, (CWD, dot, FLAGS, 0o666), 0),
        (72, (0, 1, 0), 1),
        (72, (0, 3, 0), 0x418402),
        (72, (0, memfd.GET, 0), -22),
        (5, (0, BASE + 71), 0),
        (1, (0, b, 4), 4),
        (32, (0,), 1),
        (72, (1, 4, 0), 0),
        (72, (0, 3, 0), 0x418002),
        (3, (0,), 0),
        (17, (1, BASE + 249, 8, 0), 4),
        (2, (b, TMP | 2, 0o600), -20),
        (2, (root, TMP | 2, 0o600), -28),
        (87, (b,), 0),
        (83, (room, 0o500), 0),
        (437, (CWD, room, BASE + 1011, 24), -13),
        (90, (room, 0o700), 0),
        (437, (CWD, room, BASE + 1011, 24), 0),
        (72, (0, 3, 0), 0x418001),
        (17, (0, BASE + 541, 8, 0), -9),
        (1, (0, room, 5), 5),
        (5, (0, BASE + 581), 0),
        (84, (room,), 0),
        (436, (0, 1, 0), 0),
        (2, (root, TMP | 2, 0o660), 0),
        (72, (0, 3, 0), 0x418002),
        (3, (0,), 0),
        (319, (parent, 2), 0),
        (72, (0, 3, 0), 0x8002),
        (72, (0, memfd.GET, 0), 0),
        (3, (0,), 0),
        (133, (a, 0o600, 0), 0),
        (2, (a, 2, 0), 0),
        (72, (0, 3, 0), 0x8002),
        (3, (0,), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[71:215] = create.lifetime.no_links(create.modes.stat(1, 0o600, 0))
    page[249:253] = b"beta"
    page[581:725] = create.lifetime.no_links(create.modes.stat(2, 0o700, 5))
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
    (output / "tmpfile-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in ("--linux-child", "--linux-child-linkat"):
        linux_child(Path(sys.argv[2]), linkat=sys.argv[1] == "--linux-child-linkat")
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--compiler", type=Path, required=True)
        parser.add_argument("--disjoint", type=Path, required=True)
        parser.add_argument("--qemu", type=Path, help="also run PC and Q35")
        parser.add_argument("--output", type=Path, required=True)
        args = parser.parse_args()
        print(json.dumps(campaign(args.compiler, args.disjoint, args.qemu, args.output), sort_keys=True))
