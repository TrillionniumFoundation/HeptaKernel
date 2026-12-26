#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Directory mode changes through three x86-64 pathname interfaces."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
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
import test_disk_init_truncate as truncate
from test_disk_init_credential_guest import check
from build_disk_init_directory_chmod import build, require

BASE, MASK, TAG, CWD = dirs.BASE, dirs.MASK, dirs.TAG, dirs.CWD
P = BASE + 11


def arguments(mode):
    raw = TAG | 0o170000 | mode
    if mode % 3 == 0:
        return 90, (P, raw)
    if mode % 3 == 1:
        return 268, (CWD | TAG, P, raw)
    return 452, (CWD | TAG, P, raw, 0x1100 | TAG)


def host_checks(path, *, file_modes=False, files=False):
    ns = sx.namespace(path)
    ns.verify(95, (0o777,), 0o22)
    for mode in range(4096):
        nr, args = arguments(mode)
        slot = mode % 8
        name = f"dir{slot}".encode()
        ns.verify(nr | TAG, args, 0, name, slot=slot, mode=mode)
        if mode % 2:
            ns.verify(4, (P, BASE + 27), 0, name, slot=slot, mode=mode, output=27)
        else:
            sx.verify(ns, name, CWD, 0, 0x7ff, sx.BUFFER, 0, sx.statx(slot + 3, 0o40000 | mode))
    for flags in (0, 0x100, 0x1000, 0x1100):
        ns.verify(452, (MASK, P, 0o644, flags), 0, b"/dir3", slot=3, mode=0o644)
    for flags in (1, 0x200, 0x800, 0x2000, 0x7fffffff):
        ns.verify(452, (CWD, 0, 0o777, flags), -22)
        ns.verify(452, (CWD, P, 0o777, flags), -22, b"dir3")
    for pointer in (0, BASE - 1, BASE + 4095, BASE + 4096, BASE + (1 << 32), MASK):
        ns.verify(90, (pointer, 0), -14)
        ns.verify(268, (CWD, pointer, 0), -14)
    for name, rc in ((b"gone", -2), (b"", -2), (b"/", -95), (b"alpha", -95),
                     (b"/beta", -95), (b"nested/file", -95), (b"x" * 32, -36)):
        if file_modes and name in (b"alpha", b"/beta"):
            from test_disk_init_file_modes import verify
            verify(ns, 90, (P, 0o755), name, inode=1 if name == b"alpha" else 2, mode=0o755)
        else:
            ns.verify(90, (P, 0o755), rc, name)
    for fd, name, rc in ((0, b"dir2", -20), (6, b"dir2", -9), (CWD, b"", -95),
                         (1, b"", -95), (6, b"", -9)):
        if file_modes and fd == 1 and not name:
            from test_disk_init_file_modes import verify
            verify(ns, 452, (fd, P, 0o777, 0x1000), name, inode=2, mode=0o777)
        else:
            ns.verify(452, (fd, P, 0o777, 0x1000), rc, name)
    ns.ctx[dirs.DIR + 1] = 0xff
    ns.verify(90, (P, 0o755), -5, b"dir0")
    return dict(frames=ns.calls, retained=truncate.host_checks(path, files=files))


def linux_child(path):
    ns = sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        name = b"dir3"
        os.mkdir(name)
        os.umask(0o777)
        ns.verify(95, (0o777,), 0o22)
        inode = os.stat(name).st_ino
        matches = 0
        for mode in range(4096):
            nr, args = arguments(mode)
            host = [C.c_char_p(name) if arg == P else C.c_ulong(arg) for arg in args]
            rc = linux.syscall(nr, *host)
            st = os.stat(name)
            require(rc == 0 and st.st_ino == inode and st.st_mode == 0o40000 | mode,
                    f"Linux chmod {nr} {mode:o}")
            ns.verify(nr, args, rc, name, slot=3, mode=st.st_mode & 0o7777)
            matches += 1
        for raw_name, flags, error in ((name, 1, 22), (b"missing", 0, 2),
                                      (None, 0, 14), (None, 0x800, 22)):
            rc = linux.syscall(452, -100, C.c_char_p(raw_name), 0o755, flags)
            require(rc == -1 and C.get_errno() == error, "Linux fchmodat2 error order")
            ns.verify(452, (CWD, P if raw_name else 0, 0o755, flags), -error, raw_name or b"")
            matches += 1
        os.chdir("..")
    print(matches)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"item"), (16, b"/next"), (24, b"other")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, c = BASE + 8, BASE + 16, BASE + 24
    calls = [
        (95, (0o777,), 0o22),
        (83, (a, 0o777), 0),
        (4, (a, BASE + 45), 0),
        (90 | TAG, (a, 0o7777 | TAG), 0),
        (4, (a, BASE + 205), 0),
        (82, (a, b), 0),
        (332, (CWD, b, 0, 0x7ff, BASE + 401), 0),
        (268, (MASK, b, 0o0701), 0),
        (6, (b, BASE + 701), 0),
        (83, (c, 0o777), 0),
        (316, (CWD, b, CWD, c, 2), 0),
        (262, (CWD, c, BASE + 901, 0), 0),
        (452 | TAG, (CWD | TAG, c, 0o2750 | TAG, 0x1100 | TAG), 0),
        (452, (CWD, c, 0o777, 0x200), -22),
        (332, (CWD, c, 0, 0x7ff, BASE + 1101), 0),
        (90, (BASE, 0o777), -95),
        (90, (a, 0o777), -2),
        (452, (CWD, MASK, 0, 1), -22),
        (84, (c,), 0),
        (83, (c, 0o777), 0),
        (4, (c, BASE + 1401), 0),
        (95, (0,), 0o777),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    for at, mode in ((45, 0), (205, 0o7777), (701, 0o701), (901, 0o701), (1401, 0)):
        page[at:at + 144] = dirs.metadata(0, mode)
    page[401:657] = sx.statx(3, 0o47777)
    page[1101:1357] = sx.statx(3, 0o42750)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["host"] = host_checks(library)
    matches = subprocess.check_output([sys.executable, "-I", "-S", "-B", __file__,
                                       "--linux-child", library], timeout=60)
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
    (output / "directory-chmod-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
