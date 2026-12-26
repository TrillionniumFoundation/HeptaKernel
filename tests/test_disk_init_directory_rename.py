#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare bounded directory rename against Linux, preserving inode identity."""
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
from test_disk_init_credential_guest import check
from build_disk_init_directory_rename import build, require

BASE, MASK, TAG, CWD, DIR = dirs.BASE, dirs.MASK, dirs.TAG, dirs.CWD, dirs.DIR
LEFT, RIGHT = BASE + 13, BASE + 71
FIRST, SECOND = b"source", b"destination"
INITIAL = {FIRST: (0, 0o711), SECOND: (1, 0o1700)}


def put_rows(ctx, rows):
    ctx[DIR:DIR + 384] = bytes(384)
    for name, (slot, mode) in rows.items():
        start = DIR + 48 * slot
        ctx[start:start + 48] = dirs.row(name, mode)


def verify(ns, nr, args, old, new, result, before, after, pos=(13, 71), corrupt=None):
    frame = frames.registers(nr, (args[0], args[1], args[2] if len(args) > 2 else MASK))
    frame[5] = args[3] if len(args) > 3 else MASK
    frame[7] = args[4] if len(args) > 4 else MASK
    page = bytearray(frames.PAGE)
    for index, name in zip(pos, (old, new), strict=True):
        if name is not None:
            page[index:index + len(name) + 1] = name + b"\0"
    require(len(page) == 4096, "test page grew")
    ctx = bytearray(ns.ctx)
    put_rows(ctx, before)
    if corrupt is not None:
        ctx[corrupt] = 0xff
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    blocks = [C.create_string_buffer(frames.CANARY + data + frames.CANARY,
                                     len(data) + 128) for data in roots]
    argv = [part for buf, data in zip(blocks, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "rename rejected")
    struct.pack_into("<18Q", ctx, frames.SAVED, *(frame[i] for i in dirs.task.REGISTERS),
                     1, result & MASK)
    frame[14] = result & MASK
    if corrupt is None:
        put_rows(ctx, after)
    for i, (buf, data) in enumerate(zip(blocks, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw == frames.CANARY + data + frames.CANARY,
                f"rename {nr} {args} {old} -> {new}, expected {result}, root {i}")
    ns.calls += 1


def model(old, new, flags):
    rows = dict(INITIAL)
    if flags not in (0, 1, 2):
        return (-95 if flags in (4, 5) else -22), rows
    if old not in rows or flags == 2 and new not in rows:
        return -2, rows
    if flags == 1 and new in rows:
        return -17, rows
    if flags == 2:
        rows[old], rows[new] = rows[new], rows[old]
    else:
        rows[new] = rows.pop(old)
    return 0, rows


def combinations():
    names = (FIRST, SECOND, b"fresh", b"n" * 31, b"\xf1")
    numbers = [(82, 0), (264, 0)] + [(316, x) for x in (0, 1, 2, 3, 6, 7, 8, 0xffffffff)]
    for (nr, flags), old, new in itertools.product(numbers, names, names):
        args = (LEFT, RIGHT) if nr == 82 else (CWD | TAG, LEFT, CWD | TAG, RIGHT)
        if nr == 316:
            args += (flags | TAG,)
        result, after = model(old, new, flags)
        yield nr, args, old, new, result, after


def linux_child(path):
    ns = dirs.Namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        os.umask(0)
        for nr, args, old, new, result, after in combinations():
            identities = {}
            for name, (slot, mode) in INITIAL.items():
                os.mkdir(name, mode)
                identities[slot] = os.stat(name).st_ino
            translated = [C.c_char_p(old) if x == LEFT else C.c_char_p(new) if x == RIGHT
                          else C.c_ulong(x) for x in args]
            call = linux.syscall(nr, *translated)
            rc = -C.get_errno() if call == -1 else call
            require(rc == result and set(os.listdir(b".")) == set(after),
                    f"Linux {nr} {old} -> {new} {args} got {rc} expected {result}")
            for name, (slot, mode) in after.items():
                st = os.stat(name)
                require((st.st_ino, st.st_mode) == (identities[slot], mode | 0o40000),
                        "Linux rename changed identity")
                os.rmdir(name)
            verify(ns, nr | TAG, args, old, new, rc, INITIAL, after)
        os.chdir("..")
    print(ns.calls)


def host_checks(path, *, files=False):
    ns = dirs.Namespace(path)
    for nr, args, old, new, result, after in combinations():
        verify(ns, nr | TAG, args, old, new, result, INITIAL, after)
    for i in range(1, 32):
        for j in range(1, 32):
            old, new = b"s" * i, b"t" * j
            first, second = (7, 0o1711), (3, 0o710)
            before = {old: first, new: second}
            pos = (0, 4095 - j)
            args = (CWD, BASE, CWD, BASE + pos[1], 2)
            verify(ns, 316, args, old, new, 0, before, {old: second, new: first}, pos)
            verify(ns, 82, (BASE, BASE + pos[1]), old, new, 0, before, {new: first}, pos)
    full = {str(i).encode(): (i, 0o700 | i) for i in range(8)}
    changed = dict(full)
    changed[b"new"] = changed.pop(b"4")
    verify(ns, 264, (MASK, LEFT, MASK, RIGHT), b"/4", b"/new", 0, full, changed)
    for bad in (0, 1, BASE - 1, BASE + 4096, BASE + (1 << 32), MASK, BASE + 4095):
        verify(ns, 82, (bad, RIGHT), None, SECOND, -14, INITIAL, INITIAL)
        verify(ns, 82, (LEFT, bad), FIRST, None, -14, INITIAL, INITIAL)
        verify(ns, 316, (CWD, bad, CWD, bad, 3), None, None, -22, INITIAL, INITIAL)
    for flags in (4, 5):
        verify(ns, 316, (CWD, LEFT, CWD, RIGHT, flags), FIRST, SECOND, -95, INITIAL, INITIAL)
    for name, rc in ((b"", -2), (b"z" * 32, -36), (b"two/levels", -95)):
        verify(ns, 82, (LEFT, RIGHT), FIRST, name, rc, INITIAL, INITIAL)
    verify(ns, 82, (LEFT, RIGHT), b"alpha", FIRST, -21, INITIAL, INITIAL)
    verify(ns, 82, (LEFT, RIGHT), FIRST, b"beta", -20, INITIAL, INITIAL)
    if files:
        import test_disk_init_directory_statx as sx
        import test_disk_init_file_rename as move
        live = sx.namespace(path)
        move.verify(live, 82, b"alpha", b"fresh")
        ns.calls += live.calls
    else:
        verify(ns, 82, (LEFT, RIGHT), b"alpha", b"fresh", -95, INITIAL, INITIAL)
    for pos in (65608, DIR + 1, DIR + 8, DIR + 47, DIR + 48 + 47, DIR + 383):
        verify(ns, 82, (LEFT, RIGHT), FIRST, SECOND, -5, INITIAL, INITIAL, corrupt=pos)
    return dict(frames=ns.calls, retained=dirs.host_checks(path))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"one"), (16, b"second"), (24, b"/third")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, c = BASE + 8, BASE + 16, BASE + 24
    calls = [
        (83, (a, 0o777), 0),
        (83, (b, 0o1700), 0),
        (316, (CWD, a, CWD, b, 1), -17),
        (316, (CWD, a, CWD, c, 2), -2),
        (316 | TAG, (CWD | TAG, a, CWD, b, TAG | 2), 0),
        (4, (a, BASE + 55), 0),
        (4, (b, BASE + 255), 0),
        (264, (CWD, b, MASK, c), 0),
        (4, (b, BASE + 455), -2),
        (6, (c, BASE + 655), 0),
        (82, (c, BASE), -20),
        (82, (a, MASK), -14),
        (316, (CWD, c, CWD, a, 3), -22),
        (82, (a, c), 0),
        (4, (c, BASE + 855), 0),
        (84, (a,), -2),
        (83, (a, 0o700), 0),
        (4, (a, BASE + 1055), 0),
        (82, (c, c), 0),
        (84, (a,), 0),
        (84, (c,), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    for at, slot, mode in ((55, 1, 0o1700), (255, 0, 0o755), (655, 0, 0o755),
                           (855, 1, 0o1700), (1055, 0, 0o700)):
        page[at:at + 144] = dirs.metadata(slot, mode)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, qemu, output):
    output = output.resolve()
    result = build(compiler, output)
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
    (output / "rename-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--linux-child":
        linux_child(Path(sys.argv[2]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--compiler", type=Path, required=True)
        parser.add_argument("--qemu", type=Path, help="also run PC and Q35")
        parser.add_argument("--output", type=Path, required=True)
        args = parser.parse_args()
        print(json.dumps(campaign(args.compiler, args.qemu, args.output), sort_keys=True))
