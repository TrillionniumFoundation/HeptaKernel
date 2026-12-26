#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded live-directory statx with explicit checks of all non-directory routes."""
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
import test_disk_init_directory_rename as rename
from test_disk_init_credential_guest import check
from test_x86_vfs_sendfile import Case
from build_disk_init_directory_statx import build, require

BASE, MASK, TAG, CWD = dirs.BASE, dirs.MASK, dirs.TAG, dirs.CWD
PATH, BUFFER = BASE + 17, BASE + 113


def statx(inode, mode, size=0):
    out = bytearray(256)
    directory = mode & 0o170000 == 0o40000
    struct.pack_into("<II", out, 0, 0x7ff, 4096)
    struct.pack_into("<I", out, 16, 2 if directory else 1)
    struct.pack_into("<H", out, 28, mode)
    struct.pack_into("<QQQ", out, 32, inode, size, 0 if directory else 8)
    struct.pack_into("<I", out, 140, 1)
    return out


def root_stat():
    legacy = dirs.metadata(8, 0o755)
    return legacy[:48] + struct.pack("<Q", 96) + legacy[56:]


def namespace(path):
    ns = dirs.Namespace(path)
    ns.ctx[70112:79136] = Case(size=73, old=211).buffers()[2]
    rows = {f"dir{i}".encode(): (i, 0o1700 | i) for i in range(8)}
    rename.put_rows(ns.ctx, rows)
    return ns


def verify(ns, name, fd, flags, mask, address, rc, expected=None, *, legacy=False,
           direct=True, ptr=PATH):
    args = (fd, ptr, address if legacy else flags)
    frame = frames.registers(TAG | (262 if legacy else 332), args)
    frame[5], frame[7], frame[6] = (flags if legacy else mask), address, MASK
    user = bytearray(frames.PAGE)
    user[17:18 + len(name)] = name + b"\0"
    roots = [struct.pack("<20Q", *frame), bytes(user), bytes(ns.ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY,
                                      len(data) + 128) for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "statx provider rejected frame")
    ctx = bytearray(ns.ctx)
    struct.pack_into("<18Q", ctx, frames.SAVED, *(frame[i] for i in dirs.task.REGISTERS),
                     1, rc & MASK)
    frame[14] = rc & MASK
    if expected is not None:
        user[address - BASE:address - BASE + len(expected)] = expected
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), user, ctx),
                                        strict=True)):
        actual = buf.raw[64:-64]
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        if i == 2 and not direct:
            # The retained bridge can update its scratch packet and output arena.
            actual = actual[:65696] + data[65696:70112] + actual[70112:]
        if actual != data:
            at = next(j for j, (a, b) in enumerate(zip(actual, data)) if a != b)
            raise ValueError(f"{name!r} fd {fd} flags {flags} mask {mask} output {address} "
                             f"expected {rc}, root {i} byte {at}: {actual[at]} != {data[at]}")
    ns.calls += 1


def host_checks(path, *, files=False):
    ns = namespace(path)
    for offset in range(4096):
        i = offset % 8
        name = f"dir{i}".encode()
        if offset % 3:
            name = b"/" + name
        result = statx(i + 3, 0o41700 | i) if offset <= 3840 else None
        verify(ns, name, MASK if name.startswith(b"/") else CWD | TAG, TAG | 0x5900,
               TAG | 0x7fffffff, BASE + offset, 0 if result else -14, result)
    for flags, request, output in itertools.product(
            (0, 0x100, 0x1800, 0x2100, 0x4000, 0x6000, 1, 0x80000000),
            (0, 1, 0x7ff, 0x1000, 0x7fffffff, 0x80000000),
            (0, BASE - 1, BUFFER, BASE + 4096, BASE + (1 << 32), MASK)):
        invalid = flags in (0x6000, 1, 0x80000000) or bool(request & 0x80000000)
        rc = -22 if invalid else 0 if output == BUFFER else -14
        verify(ns, b"dir7", TAG | CWD, TAG | flags, TAG | request, output, rc,
               statx(10, 0o41707) if rc == 0 else None)
    live = ns.calls
    # The remaining names and descriptor queries must reach the compatibility bridge.
    for name, fd, flags, rc, expected in (
            (b"alpha", CWD, 0, 0, statx(1, 0o100600, 73)),
            (b"/beta", MASK, 0, 0, statx(2, 0o100600, 211)),
            (b"gone", CWD, 0, -2, None),
            (b"dir1", 0, 0, -20, None),
            (b"", 5, 0x1000, 0, statx(2, 0o100600, 211)),
            (b"", 6, 0x1000, -9, None),
            (b"", CWD, 0x1000, 0, statx(11, 0o40755, 96))):
        verify(ns, name, fd, flags, 0x7ff, BUFFER, rc, expected, direct=False)
    verify(ns, b"", 7, 0x1000, 0x7ff, BUFFER, 0, statx(1, 0o100600, 73),
           direct=False, ptr=0)
    verify(ns, b"", CWD, 0x1000, 0, BUFFER, 0, root_stat(), legacy=True, direct=False)
    return dict(frames=live, fallback=ns.calls - live, retained=rename.host_checks(path, files=files))


def linux_child(path):
    ns = namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        os.umask(0)
        for i in range(8):
            name = f"dir{i}".encode()
            os.mkdir(name, 0o1700 | i)
            for flags, mask, good in itertools.product(
                    (0, 0x100, 0x1800, 0x2100, 0x4000, 0x6000, 1),
                    (0, 0x7ff, 0x1000, 0x80000000), (True, False)):
                output = C.create_string_buffer(256)
                result = linux.syscall(332, C.c_ulong(TAG | CWD), C.c_char_p(name),
                                       C.c_ulong(TAG | flags), C.c_ulong(TAG | mask),
                                       C.byref(output) if good else None)
                rc = -C.get_errno() if result == -1 else result
                expected = None
                if not rc:
                    mode, = struct.unpack_from("<H", output.raw, 28)
                    inode, = struct.unpack_from("<Q", output.raw, 32)
                    require(mode == (0o41700 | i) and inode == os.stat(name).st_ino,
                            "Linux statx directory fields")
                    expected = statx(3 + i, mode)
                verify(ns, name, TAG | CWD, TAG | flags, TAG | mask, BUFFER if good else 0,
                       rc, expected)
        os.chdir("..")
    print(ns.calls)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"node"), (16, b"/next"), (24, b"other")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, c, empty = BASE + 8, BASE + 16, BASE + 24, BASE + 5
    calls = [
        (83, (a, 0o777), 0),
        (332, (CWD, a, 0, 0x7ff, BASE + 51), 0),
        (332, (CWD, empty, 0x1000, 0, BASE + 351), 0),
        (262, (CWD, empty, BASE + 651, 0x1000), 0),
        (2, (BASE, 0, 0), 0),
        (332, (0, 0, 0x1000, 0x7ff, BASE + 851), 0),
        (332, (CWD, BASE, 0, 0x7ff, BASE + 1151), 0),
        (82, (a, b), 0),
        (332 | TAG, (MASK, b, 0x5900 | TAG, TAG | 0xfff, BASE + 1451), 0),
        (332, (CWD, a, 0, 0, BASE + 1751), -2),
        (83, (c, 0o1700), 0),
        (316, (CWD, b, CWD, c, 2), 0),
        (332, (CWD, b, 0x100, 0, BASE + 3840), 0),
        (332, (CWD, c, 0, 0, BASE + 3841), -14),
        (332, (CWD, c, 0x6000, 0, MASK), -22),
        (332, (CWD, c, 0, 0x80000000, 0), -22),
        (84, (c,), 0),
        (332, (CWD, c, 0, 0, BASE + 1751), -2),
        (3, (0,), 0),
        (332, (0, empty, 0x1000, 0, BASE + 1751), -9),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    for at, data in ((51, statx(3, 0o40755)), (351, statx(11, 0o40755, 96)),
                     (651, root_stat()), (851, statx(1, 0o100600, 222)),
                     (1151, statx(1, 0o100600, 222)), (1451, statx(3, 0o40755)),
                     (3840, statx(4, 0o41700))):
        page[at:at + len(data)] = data
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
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
    (output / "directory-statx-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
