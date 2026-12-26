#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check ordinary rename and exchange of RAM files through Linux and guest frames."""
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
import test_disk_init_directory_rename as rename
import test_disk_init_file_modes as modes
from test_disk_init_credential_guest import check
from build_disk_init_file_rename import build, require

BASE, MASK, TAG, CWD = dirs.BASE, dirs.MASK, dirs.TAG, dirs.CWD
ROWS = (b"alpha", b"beta", b"dir0", b"dir7")
LEFT, RIGHT = BASE + 13, BASE + 71
PERMS = (0o640, 0o700, 0o711, 0o1700)


def tables(ctx, rows):
    ctx[65600:65696] = bytes(96)
    for i, name in enumerate(rows[:2]):
        struct.pack_into("<QQ32s", ctx, 65600 + i * 48, i + 1, len(name), name)
    rename.put_rows(ctx, {rows[i]: (0 if i == 2 else 7, PERMS[i])
                          for i in (2, 3) if rows[i] is not None})
    struct.pack_into("<2Q", ctx, modes.MODES, 0o100640, 0o100700)


def changes(rows, old, new, flags):
    if flags not in (0, 1, 2):
        return -22, rows
    if old not in rows or flags == 2 and new not in rows:
        return -2, rows
    if flags == 1 and new in rows:
        return -17, rows
    if old == new:
        return 0, rows
    i = rows.index(old)
    after = list(rows)
    if new in rows:
        j = rows.index(new)
        if flags == 2:
            after[j] = old
        elif i < 2 and j < 2:
            return -95, rows
        elif i < 2:
            return -21, rows
        elif j < 2:
            return -20, rows
        else:
            after[j] = None
    after[i] = new
    return 0, tuple(after)


def verify(ns, nr, old, new, flags=0, *, rows=ROWS, positions=(13, 71), corrupt=None,
           forced=None):
    rc, after = changes(rows, old.lstrip(b"/"), new.lstrip(b"/"), flags)
    if forced is not None:
        rc, after = forced, rows
    left, right = (BASE + p for p in positions)
    d1 = MASK if old.startswith(b"/") else TAG | CWD
    d2 = MASK if new.startswith(b"/") else TAG | CWD
    args = (left, right, MASK) if nr == 82 else (d1, left, d2)
    frame = frames.registers(TAG | nr, args)
    frame[5] = right if nr != 82 else MASK
    frame[7] = TAG | flags if nr == 316 else MASK
    page = bytearray(frames.PAGE)
    for at, name in zip(positions, (old, new), strict=True):
        page[at:at + len(name) + 1] = name + b"\0"
    require(len(page) == 4096, "name extent")
    ctx = bytearray(ns.ctx)
    tables(ctx, rows)
    if corrupt is not None:
        ctx[corrupt] ^= 255
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    blocks = [C.create_string_buffer(frames.CANARY + item + frames.CANARY, len(item) + 128)
              for item in roots]
    argv = [part for buf, item in zip(blocks, roots, strict=True)
            for part in (C.byref(buf, 64), len(item))]
    require(ns.fn(*argv) == 0, "rename frame")
    struct.pack_into("<18Q", ctx, frames.SAVED, *(frame[i] for i in dirs.task.REGISTERS),
                     1, rc & MASK)
    frame[14] = rc & MASK
    if rc == 0:
        tables(ctx, after)
    for i, (buf, data) in enumerate(zip(blocks, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw == frames.CANARY + data + frames.CANARY,
                f"rename {nr} {old!r} {new!r} flags {flags}, expected {rc}, root {i}")
    ns.calls += 1
    return ctx


def cases():
    names = (*ROWS, b"fresh", b"\xff" * 31)
    calls = [(82, 0), (264, 0)] + [(316, f) for f in (0, 1, 2, 3, 6, 7, 8, 0xffffffff)]
    for (nr, flags), old, new in itertools.product(calls, names, names):
        yield nr, old, new, flags


def host_checks(path, *, replacement=False):
    ns = sx.namespace(path)
    for nr, old, new, flags in cases():
        if replacement and changes(ROWS, old, new, flags)[0] == -95:
            import test_disk_init_file_lifetime as lifetime
            lifetime.verify(ns, nr, ROWS.index(old))
        else:
            verify(ns, nr, old, new, flags)
    for i, j in itertools.product(range(1, 32), repeat=2):
        old, new = b"x" * i, b"y" * j
        pos = (0, 4095 - j)
        verify(ns, 316, old, new, 2, rows=(old, new, *ROWS[2:]), positions=pos)
        verify(ns, 264, old, new, rows=(old, *ROWS[1:]), positions=pos)
        verify(ns, 316, new, old, 2, rows=(old, ROWS[1], ROWS[2], new),
               positions=(4095 - j, 0))
    for pos in (65608, 65647, 65656, 65695, 70112 + 40, 70112 + 8992,
                70112 + 9008, modes.MODES + 1, modes.MODES + 9, dirs.DIR + 8):
        verify(ns, 82, b"alpha", b"fresh", corrupt=pos, forced=-5)
        verify(ns, 316, b"dir0", b"beta", 2, corrupt=pos, forced=-5)
    for bad, rc in ((b"", -2), (b"more/than", -95), (b"z" * 32, -36)):
        verify(ns, 82, b"alpha", bad, forced=rc)
    ns.ctx[:] = verify(ns, 316, b"/alpha", b"/dir7", 2)
    sx.verify(ns, b"dir7", CWD, 0, 0x7ff, sx.BUFFER, 0,
              sx.statx(1, 0o100640, 73), direct=False)
    sx.verify(ns, b"alpha", CWD, 0, 0x7ff, sx.BUFFER, 0, sx.statx(10, 0o41700))
    sx.verify(ns, b"", 7, 0x1000, 0x7ff, sx.BUFFER, 0,
              sx.statx(1, 0o100640, 73), direct=False)
    prior = sx.namespace(path)
    for nr, args, old, new, rc, after in rename.combinations():
        rename.verify(prior, nr | TAG, args, old, new, rc, rename.INITIAL, after)
    return dict(frames=ns.calls, directory_cases=prior.calls, retained=dirs.host_checks(path))


def linux_child(path):
    ns = sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        os.umask(0)
        for nr, old, new, flags in cases():
            expected, rows = changes(ROWS, old, new, flags)
            if expected == -95:
                continue
            for i, name in enumerate(ROWS):
                if i < 2:
                    with open(name, "wb") as stream:
                        stream.write(name)
                        os.fchmod(stream.fileno(), PERMS[i])
                else:
                    os.mkdir(name, PERMS[i])
            before = [os.stat(name) for name in ROWS]
            src, dst = C.c_char_p(old), C.c_char_p(new)
            args = (src, dst) if nr == 82 else (-100, src, -100, dst)
            if nr == 316:
                args += (C.c_ulong(TAG | flags),)
            with open("alpha", "rb") as alpha, open("beta", "rb") as beta:
                result = linux.syscall(nr, *args)
                rc = -C.get_errno() if result == -1 else result
                require(rc == expected, f"Linux {nr} {old} {new} flags {flags}: {rc}")
                require(alpha.read() == b"alpha" and beta.read() == b"beta",
                        "open file data changed")
            require(set(os.listdir(b".")) == set(rows) - {None}, "Linux namespace")
            for i, name in enumerate(rows):
                if name is None:
                    continue
                st = os.stat(name)
                require((st.st_ino, st.st_mode) == (before[i].st_ino, before[i].st_mode),
                        "Linux identity or mode")
                if i < 2:
                    os.unlink(name)
                else:
                    os.rmdir(name)
            verify(ns, nr, old, new, flags)
        os.chdir("..")
    print(ns.calls)


def workload(*, replacement=False):
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"/fresh"), (24, b"other")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, fresh, other = BASE, BASE + 8, BASE + 16, BASE + 24
    calls = [
        (2, (a, 0, 0), 0),
        (90, (a, 0o400), 0),
        (82, (a, fresh), 0),
        (2, (a, 0, 0), -2),
        (17, (0, BASE + 55, 6, 0), 6),
        (4, (fresh, BASE + 75), 0),
        (2, (fresh, 1, 0), -13),
        (83, (a, 0o700), 0),
        (316, (CWD, a, MASK, fresh, 1), -17),
        (316, (CWD, a, MASK, fresh, 2), 0),
        (332, (MASK, fresh, 0, 0x7ff, BASE + 251), 0),
        (332, (CWD, a, 0, 0x7ff, BASE + 551), 0),
        (84, (fresh,), 0),
        (316 | TAG, (CWD, a, CWD, b, TAG | 2), 0),
        (2, (a, 0, 0), 1),
        (17, (1, BASE + 875, 5, 0), 5),
        (17, (0, BASE + 885, 6, 0), 6),
        (21, (b, 2), -13),
        (91, (0, 0o600), 0),
        (21, (b, 2), 0),
        (82, (b, b), 0),
        (316, (CWD, b, CWD, a, 1), -17),
        (82, (b, a), 0 if replacement else -95),
        (264, (CWD, a if replacement else b, CWD, other), 0),
        (76, (other, 3), 0),
        (5, (0, BASE + 921), 0),
        (17, (0, BASE + 1111, 8, 0), 3),
        (316, (CWD, other, CWD, b, 1), 0),
        (6, (b, BASE + 1161), 0),
        (3, (0,), 0),
        (3, (1,), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[55:61] = page[885:891] = b"Alpha\n"
    page[75:219] = modes.stat(1, 0o400, 222)
    page[251:507] = sx.statx(3, 0o40700)
    page[551:807] = sx.statx(1, 0o100400, 222)
    page[875:880] = b"Beta\n"
    page[921:1065] = page[1161:1305] = modes.stat(1, 0o600, 3)
    page[1111:1114] = b"Alp"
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
    (output / "file-rename-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
