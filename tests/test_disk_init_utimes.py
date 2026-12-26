#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise explicit atime and mtime through paths, aliases and detached files."""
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
import test_disk_init_file_create as create
import test_disk_init_memfd as memfd
from test_disk_init_credential_guest import check
from build_disk_init_utimes import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
TIMES, OMIT, NOW = 119616, 1073741822, 1073741823
CALLS = (132, 235, 261, 280)
SAMPLE = (100, 12345, 200, 54321)


def encode(nr, fields):
    values = fields[::2] if nr == 132 else fields
    return struct.pack("<" + "Q" * len(values), *(x & MASK for x in values))


def normalize(nr, fields, old):
    time = list(fields)
    for offset in (0, 2):
        fraction = time[offset + 1]
        if nr == 280 and fraction == OMIT:
            time[offset:offset + 2] = old[offset:offset + 2]
        elif nr != 280:
            time[offset + 1] = 0 if nr == 132 else 1000 * fraction
    return tuple(x & MASK for x in time)


def stamped(data, fields):
    result = bytearray(data)
    a, m = (64, 112) if len(data) == 256 else (72, 88)
    struct.pack_into("<2Q", result, a, *fields[:2])
    struct.pack_into("<2Q", result, m, *fields[2:])
    return bytes(result)


def verify(ns, nr, fields=SAMPLE, rc=0, *, name=b"alpha", fd=CWD, flags=0,
           inode=1, position=101, pathname=None, times=None):
    page = bytearray(frames.PAGE)
    values = encode(nr, fields)
    path_at = 4000 if position < 50 else 11
    page[path_at:path_at + len(name) + 1] = name + b"\0"
    if 0 <= position <= 4096 - len(values):
        page[position:position + len(values)] = values
    require(len(page) == 4096, "utimes fixture")
    ptr = BASE + path_at if pathname is None else pathname
    stamp = BASE + position if times is None else times
    args = (fd | TAG, ptr, stamp) if nr in (261, 280) else (ptr, stamp, MASK)
    frame = frames.registers(nr | TAG, args)
    frame[5] = TAG | flags if nr == 280 else MASK
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [item for buf, data in zip(buffers, roots, strict=True)
            for item in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "utimes frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    at = TIMES + (inode - 1) * 32
    expected = struct.unpack_from("<4Q", ctx, at)
    if rc == 0:
        expected = normalize(nr, fields, expected)
        struct.pack_into("<4Q", ctx, at, *expected)
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"{nr} {fields!r} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1
    return expected


def metadata(ns, inode, fields):
    name, fd, size = ((b"alpha", 7, 73), (b"beta", 5, 211))[inode - 1]
    standard = stamped(create.modes.stat(inode, 0o600, size), fields)
    extended = stamped(create.sx.statx(inode, 0o100600, size), fields)
    create.modes.verify(ns, 4, (BASE + 11, BASE + 77), name, output=77, data=standard)
    create.modes.verify(ns, 5, (fd, BASE + 85), b"", output=85, data=standard)
    create.sx.verify(ns, name, CWD, 0, 0x7ff, BASE + 93, 0, extended, direct=False)
    create.sx.verify(ns, b"", fd, 0x1000, 0x7ff, BASE + 109, 0, extended, direct=False)


def host_checks(path):
    ns = create.sx.namespace(path)
    ns.ctx[TIMES - 8:TIMES] = b"previous"
    ns.ctx[TIMES + 64:TIMES + 72] = b"adjacent"
    for nr, pos in itertools.product(CALLS, range(0, 4096, 7)):
        limit = 4080 if nr == 132 else 4064
        fields = (pos, pos, 4096 - pos, pos + 1)
        verify(ns, nr, fields, 0 if pos <= limit else -14, position=pos)
    for nr in CALLS:
        pos = 4080 if nr == 132 else 4064
        fields = verify(ns, nr, (-1, 999999, 1 << 32, 1), position=pos)
        metadata(ns, 1, fields)
        verify(ns, nr, rc=-14, position=pos + 1)
        verify(ns, nr, rc=-14, pathname=MASK)
        verify(ns, nr, rc=-14, times=BASE - 1)
        verify(ns, nr, rc=-95, times=0)
        verify(ns, nr, rc=-95, name=b"dir0")
        verify(ns, nr, rc=-2, name=b"gone")
        verify(ns, nr, rc=-2, name=b"")
        fields = verify(ns, nr, name=b"/beta", inode=2, fd=MASK)
        metadata(ns, 2, fields)
    for nr in (235, 261):
        for value in (1000000, OMIT, NOW, MASK):
            verify(ns, nr, (100, value, 0, 0), -22, pathname=MASK)
            verify(ns, nr, (100, 0, 0, value), -22)
    for nr in (261, 280):
        fields = verify(ns, nr, pathname=0, fd=5, inode=2)
        metadata(ns, 2, fields)
        verify(ns, nr, rc=-9, pathname=0, fd=8)
        verify(ns, nr, rc=-20, fd=1)
        verify(ns, nr, rc=-9, fd=8)
    for a, m in itertools.product((0, 999999999, 1000000000, NOW, OMIT, MASK), repeat=2):
        error = -22 if a in (1000000000, MASK) or m in (1000000000, MASK) else (
            -95 if NOW in (a, m) else 0)
        fields = verify(ns, 280, (11, a, 22, m), error, flags=0x100)
        metadata(ns, 1, fields)
    verify(ns, 280, (0, OMIT, 0, OMIT), fd=MASK, flags=MASK, pathname=MASK)
    verify(ns, 280, rc=-22, fd=0, pathname=0, flags=0x1000)
    verify(ns, 280, rc=-22, flags=1)
    fields = verify(ns, 280, name=b"", fd=7, flags=0x1100)
    metadata(ns, 1, fields)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        fd = os.open("alpha", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            for nr, i in itertools.product(CALLS, range(128)):
                a, m = i * 7801, i * 7807
                if nr == 280:
                    a = OMIT if i % 3 == 1 else a * 1000 + 13
                    m = OMIT if i % 3 == 2 else m * 1000 + 17
                fields = (1000000000 + i, a, 1500000000 + i, m)
                payload = C.create_string_buffer(encode(nr, fields))
                byfd = nr in (261, 280) and i % 2
                p = C.c_char_p(None if byfd else b"alpha")
                args = (fd if byfd else -100, p, C.byref(payload), 0) if nr in (261, 280) else (
                    p, C.byref(payload))
                require(linux.syscall(nr, *args) == 0, f"Linux {nr} {C.get_errno()}")
                times = verify(ns, nr, fields, pathname=0 if byfd else None, fd=0 if byfd else CWD)
                actual = os.fstat(fd)
                require(actual.st_atime_ns == 1000000000 * times[0] + times[1] and
                        actual.st_mtime_ns == 1000000000 * times[2] + times[3], "Linux timestamps")
        finally:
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
    a, b, fresh, empty = BASE, BASE + 8, BASE + 16, BASE + 40
    first = (11, 0, 21, 0)
    second = (12, 250, 22, 875000)
    third = (13, 1234, 23, 5678)
    partial = (99, OMIT, 24, 987654321)
    skipped = (0, OMIT, 0, OMIT)
    for offset, values in ((1601, first[::2]), (1621, second), (1661, third),
                           (1701, partial), (1741, skipped)):
        for i, word in enumerate(values):
            at = offset + 8 * i
            struct.pack_into("<Q", page, at, word)
            code.extend([f"movabs ${word:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
    calls = [
        (132, (a, BASE + 1601), 0),
        (4, (a, BASE + 71), 0),
        (2, (a, 2, 0), 0),
        (235, (a, BASE + 1621), 0),
        (5, (0, BASE + 241), 0),
        (132, (b, BASE + 1601), 0),
        (87, (b,), 0),
        (86, (a, fresh), 0),
        (280 | TAG, (CWD | TAG, fresh, BASE + 1661, 256 | TAG), 0),
        (332, (CWD, a, 0, 0x7ff, BASE + 411), 0),
        (87, (a,), 0),
        (87, (fresh,), 0),
        (280, (0, 0, BASE + 1701, 0), 0),
        (5, (0, BASE + 691), 0),
        (261, (0, 0, BASE + 1621), 0),
        (332, (0, empty, 0x1000, 0x7ff, BASE + 851), 0),
        (280, (0, empty, BASE + 1661, 0x1000), 0),
        (280, (MASK, MASK, BASE + 1741, MASK), 0),
        (280, (0, 0, BASE + 1661, 0x1000), -22),
        (280, (0, 0, 0, 0), -95),
        (5, (0, BASE + 1121), 0),
        (3, (0,), 0),
        (133, (a, 0o666, 0), 0),
        (4, (a, BASE + 1271), 0),
        (133, (b, 0o666, 0), 0),
        (4, (b, BASE + 1421), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    import test_disk_init_hardlinks as hardlinks
    old = create.modes.stat(1, 0o600, 222)
    extended = create.sx.statx(1, 0o100600, 222)
    micros = normalize(235, second, first)
    page[71:215] = stamped(old, first)
    page[241:385] = stamped(old, micros)
    page[411:667] = stamped(hardlinks.twice(extended), third)
    page[691:835] = stamped(create.lifetime.no_links(old), normalize(280, partial, third))
    page[851:1107] = stamped(create.lifetime.no_links(extended), micros)
    page[1121:1265] = stamped(create.lifetime.no_links(old), third)
    page[1271:1415] = create.modes.stat(2, 0o644, 0)
    page[1421:1565] = create.modes.stat(1, 0o644, 0)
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
    (output / "utimes-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
