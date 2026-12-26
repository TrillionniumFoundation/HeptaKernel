#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate xattrat records, relative lookup and empty-path descriptor operations."""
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
import test_disk_init_xattr as attr
import test_disk_init_memfd as memfd
from test_disk_init_credential_guest import check
from build_disk_init_xattrat import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
SET, GET, LIST, REMOVE = 463, 464, 465, 466
EMPTY, NOFOLLOW = 0x1000, 0x100
NAME, DATA = attr.NAME, attr.DATA


def verify(ns, nr, rc, *, path=b"alpha", fd=CWD, at=0, name=NAME,
           source=DATA, size=None, flags=0, pos=801, usize=16, tail=b"",
           args_ptr=None, path_ptr=None, name_ptr=None, value_ptr=None,
           output=None, inode=1):
    page = bytearray(frames.PAGE)
    path_at, name_at, data_at = (11, 97, 287) if pos >= 400 else (3711, 3751, 3801)
    page[path_at:path_at + len(path) + 1] = path + b"\0"
    page[name_at:name_at + len(name) + 1] = name + b"\0"
    if nr == SET:
        page[data_at:data_at + len(source)] = source
    length = len(source) if size is None else size
    token = BASE + path_at if path_ptr is None else path_ptr
    key = BASE + name_at if name_ptr is None else name_ptr
    value = BASE + data_at if value_ptr is None else value_ptr
    arguments = BASE + pos if args_ptr is None else args_ptr
    if nr in (SET, GET):
        record = struct.pack("<QII", value, length, flags) + tail
        actual = record[:4096 - pos]
        page[pos:pos + len(actual)] = actual
    require(len(page) == 4096, "xattrat page")
    frame = frames.registers(TAG | nr, (fd | TAG, token, at | TAG))
    frame[5] = value if nr == LIST else key
    frame[7] = length if nr == LIST else arguments
    frame[6] = usize
    update = None
    if rc == 0 and nr in (SET, REMOVE):
        update = attr.record(name, source) if nr == SET else bytes(attr.WIDTH)
    attr.invoke(ns, frame, page, rc, start=attr.ATTR + (inode - 1) * 2 * attr.WIDTH,
                update=update, pos=data_at, data=output)


def host_checks(library):
    ns = create.sx.namespace(library)
    for nr, pos in itertools.product((SET, GET), range(0, 4096, 5)):
        rc = (-14 if pos > 4080 else (4 if nr == GET else 0))
        verify(ns, nr, rc, pos=pos, output=DATA if rc == 4 else None)
    for nr in (SET, GET):
        for size in range(16):
            verify(ns, nr, -22, usize=size, args_ptr=MASK)
        for size in (4097, 1 << 32, MASK):
            verify(ns, nr, -7, usize=size, args_ptr=MASK)
        for ptr in (BASE - 1, BASE + 4081, 0, MASK):
            verify(ns, nr, -14, args_ptr=ptr)
        for extra in range(1, 257):
            verify(ns, nr, -7, usize=16 + extra, tail=bytes(extra - 1) + b"!")
            verify(ns, nr, 0 if nr == SET else 4, usize=16 + extra, tail=bytes(extra),
                   output=DATA if nr == GET else None)
        verify(ns, nr, -14, pos=4080, usize=17, tail=b"\0")
        verify(ns, nr, -14, args_ptr=MASK, at=1, name_ptr=MASK)
        verify(ns, nr, -14, value_ptr=MASK)
        verify(ns, nr, -22, flags=1 << 31)
    verify(ns, GET, -22, flags=1)
    verify(ns, GET, -22, flags=2)
    verify(ns, GET, 4, size=0, value_ptr=MASK)
    verify(ns, GET, -34, size=3)
    verify(ns, SET, -7, size=0xffffffff)
    verify(ns, SET, -17, flags=1)
    verify(ns, SET, 0, flags=2)
    verify(ns, REMOVE, 0)
    for nr in (SET, GET, LIST, REMOVE):
        verify(ns, nr, -22, at=1)
        verify(ns, nr, -22, at=0x200, name_ptr=MASK)
        verify(ns, nr, -20, fd=7)
        verify(ns, nr, -9, fd=8)
        verify(ns, nr, -2, path=b"")
        verify(ns, nr, -14, path_ptr=0)
        verify(ns, nr, -14, path_ptr=0, fd=7, at=NOFOLLOW)
        verify(ns, nr, -9, path_ptr=0, fd=8, at=EMPTY)
        verify(ns, nr, -95, path_ptr=0, at=EMPTY)
        verify(ns, nr, -95, path=b"", at=EMPTY)
        verify(ns, nr, -95, path=b"dir0")
    for path, fd, at, null in ((b"/beta", MASK, 0, False), (b"beta", CWD, NOFOLLOW, False),
                               (b"", 5, EMPTY, False), (b"", 5, EMPTY, True),
                               (b"", 5, EMPTY | NOFOLLOW, True)):
        kw = dict(path=path, fd=fd, at=at, path_ptr=0 if null else None, inode=2)
        verify(ns, SET, -61, flags=2, **kw)
        verify(ns, SET, 0, flags=1, **kw)
        verify(ns, GET, 4, output=DATA, **kw)
        verify(ns, LIST, 7, size=0, value_ptr=MASK, **kw)
        verify(ns, LIST, 7, size=7, output=NAME + b"\0", **kw)
        verify(ns, LIST, -34, size=6, **kw)
        verify(ns, REMOVE, 0, **kw)
        verify(ns, GET, -61, **kw)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        fd = os.open("alpha", os.O_CREAT | os.O_RDWR, 0o600)
        os.fchmod(fd, 0o600)

        def compare(nr, mode, *, size=4, data=DATA, flags=0, tail=b"", usize=None):
            byfd = mode >= 2
            token = (b"alpha", b"alpha", b"", None)[mode]
            at = (0, NOFOLLOW, EMPTY, EMPTY | NOFOLLOW)[mode]
            pointer = C.c_char_p(token)
            target = C.c_int(fd if byfd else -100)
            value = C.create_string_buffer(data, 256)
            if nr in (SET, GET):
                raw = struct.pack("<QII", C.addressof(value), size, flags) + tail
                args = C.create_string_buffer(raw)
                n = len(raw) if usize is None else usize
                words = (C.c_char_p(NAME), args, C.c_size_t(n))
            elif nr == LIST:
                words = (value, C.c_size_t(size))
                n = 0
            else:
                words = (C.c_char_p(NAME),)
                n = 0
            result = linux.syscall(nr, target, pointer, at, *words)
            rc = -C.get_errno() if result == -1 else result
            require(rc != -38, "Linux host must support xattrat")
            output = value.raw[:rc] if rc > 0 and size else None
            verify(ns, nr, rc, fd=7 if byfd else CWD, path=token or b"",
                   path_ptr=0 if token is None else None, at=at, tail=tail,
                   flags=flags, usize=n, source=data, size=size, output=output)

        try:
            for i in range(81):
                data = bytes((j * 41 + i) % 256 for j in range(i))
                mode = i % 4
                compare(GET, mode)
                compare(SET, mode, usize=15)
                compare(SET, mode, flags=2)
                compare(SET, mode, flags=1, size=i, data=data, tail=bytes(i))
                compare(GET, (mode + 1) % 4, size=0)
                compare(GET, mode, flags=1)
                compare(GET, mode, tail=b"x")
                compare(GET, mode, size=80, tail=bytes(i))
                compare(LIST, (mode + 2) % 4, size=0)
                compare(LIST, mode, size=6)
                compare(LIST, mode, size=256)
                compare(REMOVE, (mode + 3) % 4)
                compare(REMOVE, mode)
        finally:
            os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"/other"),
                      (32, NAME), (40, b""), (48, b"/alpha"), (56, DATA)):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    path, empty, absolute = BASE, BASE + 40, BASE + 48
    key, value = BASE + 32, BASE + 56
    write, read, query, bad, more = (BASE + i for i in (101, 131, 161, 191, 221))
    for target, payload in ((write, (value, 1 << 32 | 4)), (read, (BASE + 301, 4)),
                            (query, (0, 0)), (bad, (value, 4, 1)),
                            (more, (BASE + 351, 4, 0))):
        for i, word in enumerate(payload):
            at = target - BASE + i * 8
            struct.pack_into("<Q", page, at, word)
            code.extend([f"movabs ${word:#x}, %rax", f"movq %rax, {BASE + at:#x}"])
    calls = [
        (GET, (CWD, path, 0, key, query, 16), -61),
        (SET, (CWD, path, NOFOLLOW, key, write, 15), -22),
        (SET, (CWD, path, 0, key, write, 4097), -7),
        (SET, (CWD, path, 0, key, bad, 17), -7),
        (SET | TAG, (CWD | TAG, path, NOFOLLOW | TAG, key, write, 16), 0),
        (SET, (MASK, absolute, 0, key, write, 16), -17),
        (GET, (CWD, path, 0, key, write, 16), -22),
        (GET, (CWD, path, 0, key, read, 16), 4),
        (2, (path, 0, 0), 0),
        (GET, (TAG, empty, EMPTY | TAG, key, query, 16), 4),
        (GET, (0, 0, 0, key, query, 16), -14),
        (GET, (0, path, 0, key, query, 16), -20),
        (LIST, (0, 0, EMPTY, 0, 0), 7),
        (LIST, (0, empty, EMPTY | NOFOLLOW, BASE + 401, 6), -34),
        (LIST, (0, empty, EMPTY, BASE + 451, 7), 7),
        (87, (path,), 0),
        (LIST, (CWD, path, 0, 0, 0), -2),
        (GET, (0, 0, EMPTY, key, more, 24), 4),
        (REMOVE, (0, empty, EMPTY, key), 0),
        (GET, (0, 0, EMPTY, key, query, 16), -61),
        (SET, (0, 0, EMPTY | NOFOLLOW, key, write, 16), 0),
        (193, (0, key, BASE + 501, 4), 4),
        (3, (0,), 0),
        (REMOVE, (0, 0, EMPTY, key), -9),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[301:305] = DATA
    page[351:355] = DATA
    page[451:458] = NAME + b"\0"
    page[501:505] = DATA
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
    (output / "xattrat-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
