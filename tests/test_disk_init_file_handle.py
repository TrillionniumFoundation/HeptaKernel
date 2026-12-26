#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare identity-only file handles across names, links and live descriptors."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import os
import tempfile
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_accounting_ops as tasks
import test_disk_init_listns as parent
import test_disk_init_file_attr as attrs
import test_disk_init_ofd_locks as ofd
from test_disk_init_credential_guest import check
from build_disk_init_file_handle import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
NUMBER, FID, UNIQUE, CONNECT, FOLLOW, EMPTY = 303, 512, 1, 2, 1024, 4096
DIRECT = {*parent.DIRECT, NUMBER}
LOCAL = {*parent.LOCAL, NUMBER}
OPTIONS = parent.OPTIONS
abi_checks = parent.abi_checks
MOUNT = (1 << 31) + 1


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL, options=OPTIONS)


def verify(ns, *, fd=CWD, name=b"alpha", capacity=8, flags=FID,
           handle=BASE + 101, mount=BASE + 151, linux=None):
    nr = NUMBER
    src = 400 if BASE <= handle <= BASE + 24 else 11
    path = BASE + src if name is not None else 0
    args = (TAG | fd, path, handle, mount, TAG | flags)
    page = bytearray(frames.PAGE)
    if name is not None:
        page[src:src + len(name) + 1] = name + bytes(1)
    if BASE <= handle <= BASE + 4092:
        struct.pack_into("<I", page, handle - BASE, capacity)
    expected = page.copy()
    key = (name or b"").removeprefix(b"/")
    identity = attrs.LIVE.get(fd, 0) + 1 if not name else 1 + int(key == b"beta")
    wide = flags & UNIQUE
    width = 8 if wide else 4
    if flags & ~(FID | UNIQUE | CONNECT | FOLLOW | EMPTY) or (
            flags & CONNECT and flags & (FID | EMPTY)):
        rc = -22
    elif name is None and not flags & EMPTY:
        rc = -14
    elif not name and not flags & EMPTY:
        rc = -2
    elif not name and fd == CWD:
        rc = -95
    elif not name and fd not in attrs.LIVE:
        rc = -9
    elif name and fd != CWD and not name.startswith(b"/"):
        rc = -20 if fd in attrs.LIVE else -9
    elif name and key in (b"", b".", b"dir0"):
        rc = -95
    elif name and key not in (b"alpha", b"beta"):
        rc = -2
    elif not flags & FID:
        rc = -95
    elif not BASE <= handle <= BASE + 4088:
        rc = -14
    elif capacity > 128:
        rc = -22
    elif not BASE <= mount <= BASE + 4096 - width:
        rc = -14
    else:
        struct.pack_into("<Q" if wide else "<I", expected, mount - BASE, MOUNT if wide else 1)
        if capacity < 8:
            struct.pack_into("<II", expected, handle - BASE, 8, 255)
            rc = -75
        elif handle > BASE + 4080:
            rc = -14
        else:
            struct.pack_into("<4I", expected, handle - BASE, 8, 1, identity, 0)
            rc = 0
    if linux:
        libc, table, ids, generations = linux
        data = C.create_string_buffer(bytes(page), 4096)
        base = C.addressof(data)
        real = (TAG | table.get(fd, 0xffffffff), base + src, base + handle - BASE,
                base + mount - BASE, TAG | flags)
        result = libc.syscall(nr, *(C.c_ulong(q) for q in real))
        got = -C.get_errno() if result == -1 else result
        host = expected.copy()
        if rc in (0, -75):
            struct.pack_into("<Q" if wide else "<I", host, mount - BASE, ids[wide])
        if rc == 0:
            # Linux inode generations are filesystem-specific. Freeze the
            # first one and require agreement on every subsequent lookup.
            at = handle - BASE + 8
            generation, = struct.unpack_from("<I", data.raw, at + 4)
            info = os.fstat(table[identity - 1])
            struct.pack_into("<II", host, at, info.st_ino, generations.setdefault(identity, generation))
        require(got == rc and data.raw == host,
                f"Linux file_handle {name} {args} capacity {capacity} got {got} expected {rc}")
    frame = frames.registers(TAG | nr, args[:3])
    frame[5], frame[7] = args[3:]
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "file_handle frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"file_handle {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library):
    ns = create.sx.namespace(library)
    ofd.fixture(ns, same=False)
    for at in range(4097):
        verify(ns, handle=BASE + at)
        verify(ns, mount=BASE + at, flags=FID | (at & 1))
    for fd, name, flags, capacity in itertools.product(
            (CWD, 0, 1, 2, 5, 7, 8), (b"alpha", b"beta", b"/alpha", b"/beta", b"fresh",
                                       b"/", b"dir0", b"", None),
            (0, UNIQUE, CONNECT, FID, FID | EMPTY, FID | UNIQUE, FID | FOLLOW, FID | 2, 4),
            (0, 7, 8, 128, 129)):
        verify(ns, fd=fd, name=name, flags=flags, capacity=capacity)
    verify(ns, handle=MASK)
    verify(ns, mount=MASK)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    ofd.fixture(ns, same=False)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        for filename in ("alpha", "beta"):
            Path(filename).write_bytes(b"X")
        table = {0: os.open("alpha", os.O_RDONLY), 1: os.open("beta", os.O_RDONLY), CWD: CWD}
        try:
            request = C.create_string_buffer(struct.pack("<IIQQQ", 32, table[0], 0, 2, 0))
            snapshot = C.create_string_buffer(512)
            require(libc.syscall(457, C.byref(request), C.byref(snapshot), C.c_ulong(512), 1) == 0,
                    "Linux statmount by fd")
            ids = (struct.unpack_from("<I", snapshot.raw, 56)[0],
                   struct.unpack_from("<Q", snapshot.raw, 40)[0])
            linux = libc, table, ids, {}
            for name, fd, flags, capacity in itertools.product(
                    (b"alpha", b"beta", b"missing"), (0, 2, CWD),
                    (FID, FID | UNIQUE, FID | EMPTY, FID | FOLLOW, FID | CONNECT, FID | 4),
                    (0, 1, 4, 7, 8, 9, 128, 129)):
                verify(ns, fd=fd, name=name, capacity=capacity, flags=flags, linux=linux)
            for fd, flags, capacity in itertools.product((0, 1, 2), (FID | EMPTY, FID | EMPTY | UNIQUE),
                                                          range(17)):
                verify(ns, fd=fd, name=b"", capacity=capacity, flags=flags, linux=linux)
        finally:
            os.close(table[0])
            os.close(table[1])
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for pos, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"")):
        page[pos:pos + 8] = text.ljust(8, bytes(1))
        value = int.from_bytes(page[pos:pos + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + pos:#x}"])
    for i in range(12):
        capacity = (0, 129, 8)[min(i, 2)]
        pos = 43 + 32 * i
        struct.pack_into("<I", page, pos, capacity)
        code.append(f"movl ${capacity}, {BASE + pos:#x}")
    a, b, fresh, blank = BASE, BASE + 8, BASE + 16, BASE + 24
    calls = []

    def query(i, fd, path, flags, rc=0, identity=1):
        h = 43 + 32 * i
        m = h + 16
        calls.append((TAG | NUMBER, (TAG | fd, path, BASE + h, BASE + m, TAG | flags), rc))
        if rc in (0, -75):
            wide = flags & UNIQUE
            struct.pack_into("<Q" if wide else "<I", page, m, MOUNT if wide else 1)
            struct.pack_into("<II", page, h, 8, 1 if not rc else 255)
        if not rc:
            struct.pack_into("<Q", page, h + 8, identity)

    query(0, CWD, a, FID, -75)
    query(0, CWD, a, FID | UNIQUE)
    query(1, CWD, b, FID, -22)
    query(2, CWD, b, FID, identity=2)
    query(3, CWD, fresh, FID, -2)
    query(4, CWD, a, FID | CONNECT, -22)
    query(4, CWD, a, 0, -95)
    calls.extend([(2, (a, 0, 0), 0), (82, (a, fresh), 0)])
    query(5, CWD, a, FID, -2)
    query(6, CWD, fresh, FID | FOLLOW)
    query(7, 0, blank, FID | EMPTY | UNIQUE)
    calls.extend([(87, (b,), 0), (86, (fresh, b), 0)])
    query(8, CWD, b, FID)
    calls.extend([(87, (fresh,), 0), (87, (b,), 0)])
    query(9, 0, 0, FID | EMPTY)
    calls.append((3, (0,), 0))
    query(10, 0, blank, FID | EMPTY, -9)
    query(11, CWD, fresh, FID, -2)
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["abi"] = abi_checks(output)
    result["host"] = host_checks(library)
    result["selector"] = selector_checks(library)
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
    (output / "file_handle-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
