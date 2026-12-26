#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the twelve x86-64 extended attribute operations on regular files."""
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
from build_disk_init_xattr import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
ATTR, WIDTH = 119696, 352
SET, GET, LIST, REMOVE = 188, 191, 194, 197
NAME, OTHER, MISSING = b"user.a", b"user.b", b"user.c"
DATA = b"v\0x\xff"


def record(name, data):
    return struct.pack("<QQ256s80s", len(name), len(data), name, data)


def invoke(ns, frame, page, rc, *, start=None, update=None, pos=None, data=None):
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [item for buf, data in zip(buffers, roots, strict=True)
            for item in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "xattr frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if update is not None:
        require(len(update) == WIDTH and rc == 0, "attribute fixture")
        ctx[start:start + WIDTH] = update
    if data is not None:
        require(len(data) == rc and 0 < rc <= 512, "output fixture")
        page[pos:pos + len(data)] = data
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"{frame!r} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1

def verify(ns, nr, rc, *, name=NAME, source=DATA, size=None, flags=0,
           path=b"alpha", fd=7, inode=1, slot=0, name_at=97, pos=817, output=None,
           path_ptr=None, name_ptr=None, value_ptr=None):
    page = bytearray(frames.PAGE)
    operation = nr - (nr - SET) % 3
    by_fd = nr == operation + 2
    path_at = 11 if name_at >= 32 else 573
    page[path_at:path_at + len(path) + 1] = path + b"\0"
    encoded = (name + b"\0")[:4096 - name_at]
    page[name_at:name_at + len(encoded)] = encoded
    if operation == SET and 0 <= pos <= 4096 - len(source):
        page[pos:pos + len(source)] = source
    require(len(page) == 4096, "xattr page")
    first = BASE + path_at if path_ptr is None else path_ptr
    if by_fd:
        first = fd | TAG
    length = len(source) if size is None else size
    key = BASE + name_at if name_ptr is None else name_ptr
    value = BASE + pos if value_ptr is None else value_ptr
    args = (first, value, length) if operation == LIST else (first, key, value)
    frame = frames.registers(nr | TAG, args)
    frame[5] = length if operation in (SET, GET) else MASK
    frame[7] = flags | TAG if operation == SET else MASK
    update = None
    if rc == 0 and operation in (SET, REMOVE):
        update = record(name, source) if operation == SET else bytes(WIDTH)
    start = ATTR + (2 * (inode - 1) + slot) * WIDTH
    invoke(ns, frame, page, rc, start=start, update=update, pos=pos, data=output)


def host_checks(library):
    ns = create.sx.namespace(library)
    ns.ctx[ATTR - 8:ATTR] = b"previous"
    ns.ctx[ATTR + WIDTH * 4:ATTR + WIDTH * 4 + 8] = b"adjacent"
    for k in range(3):
        put, get, show, remove = (op + k for op in (SET, GET, LIST, REMOVE))
        verify(ns, get, -61)
        verify(ns, show, 0, size=0, value_ptr=MASK)
        verify(ns, remove, -61)
        verify(ns, put, -61, flags=2)
        verify(ns, put, -61, flags=3)
        verify(ns, put, 0, flags=1)
        verify(ns, put, -17, flags=1)
        verify(ns, put, -17, flags=3)
        verify(ns, put, -22, flags=4, name_ptr=MASK)
        verify(ns, put, -7, size=65537, value_ptr=MASK)
        verify(ns, put, -28, source=bytes(81))
        verify(ns, put, -14, source=bytes(81), value_ptr=MASK)
        verify(ns, put, -14, value_ptr=BASE - 1)
        verify(ns, put, -14, pos=4093)
        verify(ns, put, 0, pos=4092)
        verify(ns, get, 4, size=0, value_ptr=MASK)
        verify(ns, get, -34, size=3, value_ptr=MASK)
        verify(ns, get, -14, pos=4093)
        verify(ns, get, 4, size=MASK, pos=4092, output=DATA)
        verify(ns, get, 4, pos=97, output=DATA)
        verify(ns, get, 4, pos=11, output=DATA)
        verify(ns, put, 0, name=OTHER, source=b"", slot=1, value_ptr=MASK)
        verify(ns, get, 0, name=OTHER, size=1, value_ptr=MASK)
        verify(ns, put, -28, name=MISSING)
        verify(ns, put, -61, name=MISSING, flags=2)
        verify(ns, remove, -61, name=MISSING)
        verify(ns, get, -61, name=MISSING)
        names = NAME + b"\0" + OTHER + b"\0"
        verify(ns, show, 14, size=0, value_ptr=MASK)
        verify(ns, show, -34, size=13)
        verify(ns, show, -14, size=14, pos=4083)
        verify(ns, show, 14, size=MASK, pos=4082, output=names)
        verify(ns, remove, 0)
        verify(ns, show, 7, size=7, output=names[7:])
        verify(ns, remove, 0, name=OTHER, slot=1)
        verify(ns, show, 0, size=MASK, value_ptr=MASK)
        for nr in (put, get, remove):
            verify(ns, nr, -14, name_ptr=0)
            verify(ns, nr, -14, name_ptr=MASK)
            verify(ns, nr, -14, name_at=4090)
            verify(ns, nr, -34, name=b"")
            verify(ns, nr, -34, name=b"user." + b"z" * 251)
            verify(ns, nr, -22, name=b"user.")
            verify(ns, nr, -95, name=b"other")
        for nr in (put, get, show, remove):
            if k == 2:
                for fd in (8, CWD, MASK):
                    verify(ns, nr, -9, fd=fd)
            else:
                verify(ns, nr, -14, path_ptr=0)
                verify(ns, nr, -2, path=b"")
                verify(ns, nr, -2, path=b"gone")
                verify(ns, nr, -95, path=b"dir0")
        for length, flag in itertools.product(range(81), (0, 2)):
            data = bytes((length * 13 + i) % 256 for i in range(length))
            verify(ns, put, 0, source=data, flags=flag, pos=4096 - length)
            verify(ns, get, length, size=0, value_ptr=MASK)
            verify(ns, get, length, output=data or None, size=80, pos=4096 - length)
            verify(ns, get, -61, path=b"/beta", fd=5)
        verify(ns, remove, 0)
        for length in range(6, 256):
            name = b"user." + b"/" * (length - 5)
            end = 4095 - length
            verify(ns, put, 0, name=name, name_at=end, path=b"beta", fd=5, inode=2)
            verify(ns, show, length + 1, path=b"beta", fd=5, size=256, output=name + b"\0")
            verify(ns, get, 4, name=name, name_at=end, path=b"beta", fd=5, output=DATA)
            verify(ns, remove, 0, name=name, name_at=end, path=b"beta", fd=5, inode=2)
    verify(ns, SET, 0)
    for mode in range(8):
        struct.pack_into("<Q", ns.ctx, create.modes.MODES, 0o100000 | (mode << 6))
        verify(ns, GET + 2, 4 if mode & 4 else -13, output=DATA if mode & 4 else None)
        verify(ns, SET, 0 if mode & 2 else -13)
        verify(ns, LIST, 7, output=NAME + b"\0", size=7)
        if not mode & 2:
            verify(ns, REMOVE, -13)
    for at, bad in ((0, 300), (8, 81), (16, 0), (22, 1), (WIDTH + 8, 1)):
        struct.pack_into("<Q", ns.ctx, ATTR + at, bad)
        for nr in (SET, GET, LIST, REMOVE):
            verify(ns, nr, -5)
        ns.ctx[ATTR:ATTR + WIDTH] = record(NAME, DATA)
        ns.ctx[ATTR + WIDTH:ATTR + 2 * WIDTH] = bytes(WIDTH)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        fd = os.open("alpha", os.O_CREAT | os.O_RDWR, 0o600)
        os.fchmod(fd, 0o600)

        def compare(nr, *, source=DATA, size=None, flags=0):
            op = nr - (nr - SET) % 3
            first = C.c_int(fd) if nr == op + 2 else C.c_char_p(b"alpha")
            buf = C.create_string_buffer(256)
            length = len(source) if size is None else size
            name = C.c_char_p(NAME)
            if op == LIST:
                args = (buf, C.c_size_t(length))
            elif op == GET:
                args = (name, buf, C.c_size_t(length))
            elif op == REMOVE:
                args = (name,)
            else:
                args = (name, C.c_char_p(source), C.c_size_t(length), flags)
            status = linux.syscall(nr, first, *args)
            rc = -C.get_errno() if status == -1 else status
            expected = buf.raw[:rc] if rc > 0 and length > 0 else None
            verify(ns, nr, rc, source=source, size=length, flags=flags, output=expected)

        try:
            for i in range(81):
                data = bytes((j + i * 7) % 256 for j in range(i))
                k = i % 3
                put = SET + k
                get = GET + (k + 1) % 3
                show = LIST + (k + 2) % 3
                remove = REMOVE + k
                compare(get)
                compare(put, flags=2)
                compare(put, source=data, flags=1)
                compare(put, source=data, flags=1)
                compare(get, size=0)
                compare(get, size=80)
                compare(get, size=max(0, i - 1))
                compare(show, size=0)
                compare(show, size=6)
                compare(show, size=256)
                compare(put, flags=2)
                compare(get)
                compare(remove)
                compare(remove)
        finally:
            os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"/other"),
                      (32, NAME), (40, OTHER), (48, MISSING), (56, DATA)):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, fresh = BASE, BASE + 8, BASE + 16
    key, other, missing, value = (BASE + i for i in (32, 40, 48, 56))
    calls = [
        (191, (a, key, 0, 0), -61),
        (188, (a, key, value, 4, 2), -61),
        (188 | TAG, (a, key, value, 4, TAG | 1), 0),
        (189, (a, key, value, 4, 1), -17),
        (2, (a, 0, 0), 0),
        (193, (TAG, key, 0, 0), 4),
        (193, (0, key, BASE + 100, 3), -34),
        (193, (0, key, BASE + 4093, 4), -14),
        (192, (a, key, BASE + 101, 4), 4),
        (190, (0, other, MASK, 0, 0), 0),
        (188, (a, missing, 0, 0, 0), -28),
        (195, (a, MASK, 0), 14),
        (196, (0, BASE + 141, 13), -34),
        (194, (a, BASE + 161, 14), 14),
        (188, (b, other, value, 4, 0), 0),
        (191, (b, key, 0, 0), -61),
        (87, (b,), 0),
        (86, (a, fresh), 0),
        (198, (fresh, key), 0),
        (193, (0, key, 0, 0), -61),
        (191, (a, other, 0, 0), 0),
        (189, (fresh, other, value, 4, 2), 0),
        (87, (fresh,), 0),
        (87, (a,), 0),
        (196, (0, BASE + 201, 7), 7),
        (193, (0, other, BASE + 4092, 4), 4),
        (199, (0, other), 0),
        (196, (0, MASK, 0), 0),
        (190, (TAG, key, value, 4, 1), 0),
        (3, (0,), 0),
        (133, (a, 0o666, 0), 0),
        (194, (a, 0, 0), 0),
        (133, (b, 0o666, 0), 0),
        (194, (b, 0, 0), 0),
        (188, (b, key, 0, 0, 1), 0),
        (197, (b, key), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[101:105] = DATA
    page[161:175] = NAME + b"\0" + OTHER + b"\0"
    page[201:208] = OTHER + b"\0"
    page[4092:] = DATA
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
    (output / "xattr-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
