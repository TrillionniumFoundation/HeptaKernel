#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Unlink, replacement and descriptor lifetime in the live RAM namespace."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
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
import test_disk_init_access as access
from test_disk_init_credential_guest import check
from build_disk_init_file_lifetime import build, require

BASE, MASK, TAG, CWD = dirs.BASE, dirs.MASK, dirs.TAG, dirs.CWD
NAMES = (b"alpha", b"beta")
LEFT, RIGHT = BASE + 11, BASE + 71


def no_links(data):
    output = bytearray(data)
    output[16] = 0
    return bytes(output)


def entry(ctx, slot, name):
    offset = 65600 + slot * 48
    part = b"." * (slot + 1) if name is None else name
    struct.pack_into("<Q32s", ctx, offset + 8, len(part), part)


def verify(ns, nr, slot, names=NAMES, *, absolute=False, pos=11, broken=None):
    src = names[slot]
    dst = names[1 - slot]
    replacing = nr in (82, 264, 316)
    old = (b"/" if absolute else b"") + src
    new = (b"/" if absolute else b"") + dst if replacing else b""
    dfd = MASK if absolute else TAG | CWD
    left = BASE + pos
    args = {87: (left, MASK, MASK), 263: (dfd, left, TAG), 82: (left, RIGHT, MASK),
            264: (dfd, left, dfd), 316: (dfd, left, dfd)}
    frame = frames.registers(TAG | nr, args[nr])
    frame[5] = RIGHT
    frame[7] = TAG if nr == 316 else MASK
    user = bytearray(frames.PAGE)
    user[pos:pos + len(old) + 1] = old + b"\0"
    if replacing:
        user[71:72 + len(new)] = new + b"\0"
    require(len(user) == 4096, "name extent")
    ctx = bytearray(ns.ctx)
    for i, name in enumerate(names):
        entry(ctx, i, name)
    if broken is not None:
        ctx[broken] ^= 255
    roots = [struct.pack("<20Q", *frame), bytes(user), bytes(ctx)]
    blocks = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
              for data in roots]
    argv = [part for buf, item in zip(blocks, roots, strict=True)
            for part in (C.byref(buf, 64), len(item))]
    require(ns.fn(*argv) == 0, "lifetime frame")
    result = (-5 if broken is not None else 0) & MASK
    struct.pack_into("<18Q", ctx, frames.SAVED, *(frame[i] for i in dirs.task.REGISTERS),
                     1, result)
    frame[14] = result
    if result == 0:
        if replacing:
            entry(ctx, slot, dst)
        entry(ctx, 1 - slot if replacing else slot, None)
    for i, (buf, data) in enumerate(zip(blocks, (struct.pack("<20Q", *frame), user, ctx),
                                        strict=True)):
        require(buf.raw == frames.CANARY + data + frames.CANARY,
                f"lifetime {nr} {old!r} {new!r} broken {broken} root {i}")
    ns.calls += 1
    return ctx


def metadata(ns, inode, size, mode, linked):
    fd, alias = ((0, 7), (1, 5))[inode - 1]
    standard, extended = modes.stat(inode, mode, size), sx.statx(inode, 0o100000 | mode, size)
    if not linked:
        standard, extended = no_links(standard), no_links(extended)
    for target in (fd, alias):
        modes.verify(ns, 5, (target, BASE + 77), b"", output=77, data=standard)
        sx.verify(ns, b"", target, 0x1000, 0x7ff, sx.BUFFER, 0, extended, direct=False)
        sx.verify(ns, b"", target, 0x1000, 0, sx.BUFFER, 0, standard, direct=False,
                  legacy=True)


def host_checks(path):
    ns = sx.namespace(path)
    for length in range(1, 32):
        for slot, nr, absolute in itertools.product(range(2), (87, 263, 82, 264, 316), range(2)):
            names = (b"x" * length, b"y" * (32 - length))
            verify(ns, nr, slot, names, absolute=absolute, pos=4095 - len(names[slot]) - absolute)
    for pos in (65608, 65647, 65656, 65695, 70112 + 40, 70112 + 8992,
                70112 + 9008, modes.MODES + 1, modes.MODES + 9, dirs.DIR + 8):
        verify(ns, 87, 0, broken=pos)
        verify(ns, 316, 1, broken=pos)
    for ptr in (0, BASE - 1, BASE + 4095, BASE + 4096, BASE + (1 << 32), MASK):
        ns.verify(87, (ptr,), -14)
        ns.verify(263, (CWD, ptr, 0), -14)
        ns.verify(263, (CWD, ptr, 1), -22)
    for fd in (0, 1, 5, 7, 6, 8, MASK):
        ns.verify(263, (fd, LEFT, 0), -20 if fd in (0, 1, 5, 7) else -9, b"alpha")
    for name, rc in ((b"", -2), (b"missing", -2), (b"dir0", -21), (b"/", -21),
                     (b".", -95), (b"..", -95), (b"a/b", -95), (b"x" * 32, -36)):
        ns.verify(87, (LEFT,), rc, name)
        ns.verify(263, (CWD, LEFT, 0), rc, name)
    ns.ctx[:] = verify(ns, 316, 0)
    metadata(ns, 1, 73, 0o600, True)
    metadata(ns, 2, 211, 0o600, False)
    sx.verify(ns, b"beta", CWD, 0, 0x7ff, sx.BUFFER, 0,
              sx.statx(1, 0o100600, 73), direct=False)
    ns.verify(21, (LEFT, 0), -2, b"alpha")
    ns.ctx[:] = verify(ns, 263, 0, (b"beta", None))
    metadata(ns, 1, 73, 0o600, False)
    metadata(ns, 2, 211, 0o600, False)
    for name in NAMES:
        ns.verify(87, (LEFT,), -2, name)
        sx.verify(ns, name, CWD, 0, 0x7ff, sx.BUFFER, -2, direct=False)
    dot = 0 if access.ROOT_COMPONENTS.get() else -95
    for name in (b".", b"..", b"/.", b"/.."):
        ns.verify(21, (LEFT, 0), dot, name)
    modes.verify(ns, 91, (7, 0o700), b"", inode=1, mode=0o700)
    metadata(ns, 1, 73, 0o700, False)
    ns.ctx[70112:79136] = sx.Case(pin=1).buffers()[2]
    verify(ns, 87, 0)
    return dict(frames=ns.calls, retained=dirs.host_checks(path))


def linux_child(path):
    ns = sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        for length, slot, nr in itertools.product(range(1, 32), range(2), (87, 263, 82, 264, 316)):
            names = (b"x" * length, b"y" * (32 - length))
            old, new = names[slot], names[1 - slot]
            src, dst = C.c_char_p(old), C.c_char_p(new)
            args = {87: (src,), 263: (-100, src, 0), 82: (src, dst),
                    264: (-100, src, -100, dst), 316: (-100, src, -100, dst, 0)}
            with open(old, "w+b", buffering=0) as a, open(new, "w+b", buffering=0) as b:
                a.write(b"source")
                b.write(b"target")
                require(linux.syscall(nr, *args[nr]) == 0, "Linux lifetime call")
                replaced = nr in (82, 264, 316)
                surviving = a if replaced else b
                detached = b if replaced else a
                present = os.fstat(surviving.fileno())
                require(os.listdir(b".") == [new] and os.stat(new).st_ino == present.st_ino
                        and present.st_nlink == 1 and os.fstat(detached.fileno()).st_nlink == 0,
                        "Linux detached inode")
                require(os.pread(a.fileno(), 6, 0) == b"source"
                        and os.pread(b.fileno(), 6, 0) == b"target", "Linux retained bytes")
                os.unlink(new)
            verify(ns, nr, slot, names)
        os.chdir("..")
    print(ns.calls)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b = BASE, BASE + 8
    calls = [
        (2, (a, 2, 0), 0),
        (2, (b, 2, 0), 1),
        (32, (1,), 2),
        (316, (CWD, a, CWD, b, 1), -17),
        (82, (a, b), 0),
        (2, (a, 0, 0), -2),
        (2, (b, 0, 0), 3),
        (17, (1, BASE + 49, 5, 0), 5),
        (17, (3, BASE + 65, 6, 0), 6),
        (332, (CWD, b, 0, 0x7ff, BASE + 81), 0),
        (5, (2, BASE + 351), 0),
        (21, (a, 0), -2),
        (87, (a,), -2),
        (263, (CWD, b, 512), -20),
        (263 | TAG, (CWD | TAG, b, TAG), 0),
        (2, (b, 0, 0), -2),
        (332, (3, BASE + 5, 0x1000, 0x7ff, BASE + 507), 0),
        (91, (0, 0o740), 0),
        (77, (0, 3), 0),
        (5, (3, BASE + 787), 0),
        (17, (3, BASE + 951, 8, 0), 3),
        (18, (2, a, 5, 0), 5),
        (17, (1, BASE + 977, 5, 0), 5),
        (5, (1, 0x40004100), 0),
        (83, (a, 0o700), 0),
        (4, (a, BASE + 1005), 0),
        (87, (a,), -21),
        (84, (a,), 0),
        (3, (1,), 0),
        (3, (2,), 0),
        (3, (0,), 0),
        (3, (3,), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[49:54] = b"Beta\n"
    page[65:71] = b"Alpha\n"
    page[81:337] = sx.statx(1, 0o100600, 222)
    page[351:495] = no_links(modes.stat(2, 0o600, 205))
    page[507:763] = no_links(sx.statx(1, 0o100600, 222))
    page[787:931] = no_links(modes.stat(1, 0o740, 3))
    page[951:954] = b"Alp"
    page[977:982] = b"alpha"
    page[1005:1149] = dirs.metadata(0, 0o700)
    code.extend(["movl $0x40004100, %esi", f"movl ${BASE + 1160:#x}, %edi",
                 "movl $18, %ecx", "rep movsq"])
    page[1160:1304] = no_links(modes.stat(2, 0o600, 205))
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
    (output / "file-lifetime-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
