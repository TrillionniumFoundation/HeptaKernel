#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check F_SEAL_EXEC and MFD_NOEXEC_SEAL on executable and ordinary RAM files."""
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

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_memfd_write as writes
import test_disk_init_memfd_shrink as shrink
import test_disk_init_memfd as memfd
from test_disk_init_credential_guest import check
from build_disk_init_memfd_exec import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GRAPH, ADD, GET, EXEC = create.GRAPH, memfd.ADD, memfd.GET, 32
FLAGS = (*memfd.FLAGS, 8, 9, 10, 11)
abi_checks = writes.abi_checks


def fixture(ns, inode, flags):
    memfd.prepare(ns, inode - 1)
    memfd.make(ns, flags, inode=inode)
    struct.pack_into("<4Q", ns.ctx, GRAPH + 7 * 32, 1, 1, 3, 0)
    struct.pack_into("<2Q", ns.ctx, GRAPH + 256 + 7 * 16, 1, 0)
    struct.pack_into("<Q", ns.ctx, GRAPH + 384 + 40, 2)


def chmod(ns, fd, mode, rc, inode, *, at=False):
    nr, args, name = create.modes.arguments(4 if at else 1, fd, mode, b"")
    if rc == 0:
        create.modes.verify(ns, nr, args, name, inode=inode, mode=mode)
    else:
        page = bytearray(frames.PAGE)
        page[11] = 0
        writes.verify(ns, nr, (*args, 0) if nr == 91 else args, rc, page)


def host_checks(library):
    ns = create.sx.namespace(library)
    for inode, flags in itertools.product((1, 2), FLAGS):
        fixture(ns, inode, flags)
        default = EXEC if flags & 8 else 0 if flags & 2 else 1
        memfd.seal(ns, GET, MASK, default, fd=7)
        result = 1 if default == 1 else EXEC if flags & 8 else 62
        memfd.seal(ns, ADD, EXEC, -1 if default == 1 else 0, inode=inode, marker=result + 1)
        memfd.seal(ns, GET, 0, result, fd=7)
        for mode in range(0o1000):
            locked = (mode & 0o111) != (0 if flags & 8 else 0o111) and result & EXEC
            chmod(ns, 7 if mode & 1 else 0, mode, -1 if locked else 0,
                  inode, at=bool(mode & 2))
        shrink.truncate(ns, 7, 3, -1 if result == 62 else 0, inode)
        if result == 62:
            writes.verify(ns, 1, (7, writes.DATA, 3), -1)
        memfd.seal(ns, ADD, 1, -1 if default == 1 else 0, inode=inode, marker=(result | 1) + 1)
        memfd.seal(ns, ADD, EXEC, -1)
    for inode, bit in itertools.product((1, 2), (0, 1, 8, 64, 9, 65, 72, 73)):
        fixture(ns, inode, 2)
        chmod(ns, 7, 0o600 | bit, 0, inode)
        seals = 62 if bit else 32
        memfd.seal(ns, ADD, EXEC, 0, fd=7, inode=inode, marker=seals + 1)
        memfd.seal(ns, GET, 0, seals)
        chmod(ns, 7, 0o400 | bit, 0, inode, at=True)
        chmod(ns, 0, 0o600 | (bit ^ 1), -1, inode)
        shrink.truncate(ns, 0, 3, -1 if bit else 0, inode)
    fixture(ns, 1, 2)
    ns.ctx[create.modes.MODES + 1] ^= 255
    memfd.seal(ns, ADD, EXEC, -5)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long

    def raw(nr, *args):
        rc = linux.syscall(nr, *args)
        return -C.get_errno() if rc == -1 else rc

    for inode, flags in itertools.product((1, 2), FLAGS):
        fixture(ns, inode, flags)
        fd = raw(319, C.c_char_p(b"anon"), flags)
        require(fd >= 0, f"Linux memfd_create({flags}) returned {fd}")
        alias = os.dup(fd)
        try:
            mode = os.fstat(fd).st_mode
            require(mode == (0o100666 if flags & 8 else 0o100777), "Linux default mode")
            memfd.seal(ns, GET, MASK, raw(72, alias, GET, 0), fd=7)
            if flags in (2, 3):
                mode = 0o600 if flags == 2 else 0o601
                os.fchmod(alias, mode)
                chmod(ns, 7, mode, 0, inode)
            added = raw(72, alias, ADD, EXEC)
            seals = raw(72, fd, GET, 0)
            require(0 <= seals < 64, "Linux execution seal mask")
            memfd.seal(ns, ADD, EXEC, added, fd=7, inode=inode, marker=seals + 1)
            memfd.seal(ns, GET, 0, seals)
            for mode in range(0o1000):
                if mode & 1:
                    rc = raw(452, alias, C.c_char_p(b""), mode, 0x1100)
                else:
                    rc = raw(91, fd, mode)
                chmod(ns, 7 if mode & 1 else 0, mode, rc, inode, at=bool(mode & 1))
                expected, = struct.unpack_from("<Q", ns.ctx, create.modes.MODES + 8 * (inode - 1))
                require(os.fstat(fd).st_mode == expected, f"mode after {mode:#o}")
            shrink.truncate(ns, 0, 3, raw(77, fd, 3), inode)
            if seals & 8:
                writes.verify(ns, 1, (7, writes.DATA, 3), raw(1, alias, C.c_char_p(b"abc"), 3))
        finally:
            os.close(alias)
            os.close(fd)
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
    a, b, name, data = BASE, BASE + 8, BASE + 16, BASE + 40
    calls = [
        (87, (b,), 0),
        (319, (name, 24), -22),
        (319, (name, 8), 0),
        (32, (0,), 1),
        (72, (1, GET, 0), 32),
        (5, (0, BASE + 400), 0),
        (91, (1, 0o600), 0),
        (452, (0, BASE + 32, 0o700, 0x1000), -1),
        (72, (1, ADD, EXEC), 0),
        (72, (0, GET, 0), 32),
        (1, (1, data, 3), 3),
        (77, (0, 6), 0),
        (5, (1, BASE + 560), 0),
        (3, (0,), 0),
        (91, (1, 0o601), -1),
        (3, (1,), 0),
        (319, (name, 18), 0),
        (32, (0,), 1),
        (1, (0, data, 3), 3),
        (72, (1, ADD, EXEC), 0),
        (72, (0, GET, 0), 62),
        (91, (1, 0o755), 0),
        (91, (0, 0o744), -1),
        (5, (0, BASE + 720), 0),
        (1, (1, data, 3), -1),
        (18, (0, data, 3, 0), -1),
        (77, (1, 6), -1),
        (77, (0, 2), -1),
        (72, (0, ADD, 1), 0),
        (72, (1, GET, 0), 63),
        (3, (0,), 0),
        (3, (1,), 0),
        (319, (name, 2), 0),
        (91, (0, 0o600), 0),
        (72, (0, ADD, EXEC), 0),
        (72, (0, GET, 0), 32),
        (77, (0, 3), 0),
        (91, (0, 0o700), -1),
        (1, (0, data, 3), 3),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    for off, mode, size in ((400, 0o666, 0), (560, 0o600, 6), (720, 0o755, 3)):
        page[off:off + 144] = create.lifetime.no_links(create.modes.stat(2, mode, size))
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
    (output / "memfd-exec-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
