#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare link traversal, metadata and descriptor identity with Linux."""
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
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_event_poll as ep
import test_disk_init_inode_checks as parent
import test_disk_init_symlink as sy
import test_disk_init_proc_links as links
from test_disk_init_credential_guest import check
from build_disk_init_link_follow import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
CWD = create.CWD
NOFOLLOW, OPEN_FLAGS = 0x100, os.O_NOFOLLOW
OPEN, STAT, LSTAT, ACCESS, OPENAT, FSTATAT, FACCESSAT, STATX, FACCESSAT2 = (
    2, 4, 6, 21, 257, 262, 269, 332, 439)
QUERY = (STAT, LSTAT, FSTATAT, STATX)
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks
selector_checks = parent.selector_checks


def record(nr, inode, mode, size):
    if nr != STATX:
        return create.modes.stat(inode, mode, size)
    data = bytearray(256)
    struct.pack_into("<II", data, 0, 0x7ff, 4096)
    struct.pack_into("<I", data, 16, 1)
    struct.pack_into("<H", data, 28, mode)
    struct.pack_into("<QQQ", data, 32, inode, size, 8)
    struct.pack_into("<I", data, 140, 1)
    return data


def arguments(nr, ptr, dst, flags, mode):
    return {
        OPEN: (ptr, flags, 0, 0), OPENAT: (CWD, ptr, flags, 0),
        STAT: (ptr, dst, 0, 0), LSTAT: (ptr, dst, 0, 0),
        FSTATAT: (CWD, ptr, dst, flags), STATX: (CWD, ptr, flags, 0x7ff, dst),
        ACCESS: (ptr, mode, 0, 0), FACCESSAT: (CWD, ptr, mode, 0),
        FACCESSAT2: (CWD, ptr, mode, flags),
    }[nr]


def linux_check(libc, nr, flags, mode, rc, status, own):
    name = C.create_string_buffer(b"x")
    guard = bytes([0xa5]) * 288
    data = C.create_string_buffer(guard, len(guard))
    args = arguments(nr, C.addressof(name), C.addressof(data) + 13, flags, mode)
    result = sem.syscall(libc, nr, *args)
    expected = os.stat(b"x", follow_symlinks=not own) if status is not None else None
    if nr in (OPEN, OPENAT) and result >= 0:
        try:
            require(rc == 0 and os.fstat(result).st_ino == expected.st_ino, "Linux open target")
        finally:
            os.close(result)
        result = 0
    require(result == rc, f"Linux {nr} flags {flags} got {result} expected {rc}")
    if nr not in QUERY or rc:
        require(data.raw == guard, "unexpected Linux output")
        return
    width = 256 if nr == STATX else 144
    payload = data.raw[13:13 + width]
    require(data.raw[:13] == guard[:13] and data.raw[13 + width:] == guard[13 + width:],
            "Linux metadata exceeded result")
    if nr == STATX:
        actual_mode, = struct.unpack_from("<H", payload, 28)
        inode, length = struct.unpack_from("<QQ", payload, 32)
    else:
        actual_mode, = struct.unpack_from("<I", payload, 24)
        inode, = struct.unpack_from("<Q", payload, 8)
        length, = struct.unpack_from("<Q", payload, 48)
    require((inode, actual_mode, length) == (expected.st_ino, *status[1:]),
            f"Linux metadata mismatch for {nr}")


def verify(ns, nr, target, slot, outcome=0, *, flags=0, mode=4, libc=None, pos=13):
    page = bytearray(frames.PAGE)
    page[pos:pos + 2] = b"x\0"
    dst = 315
    args = arguments(nr, BASE + pos, BASE + dst, flags, mode)
    ctx, expected = bytearray(ns.ctx), page.copy()
    own = nr == LSTAT or (nr in (STATX, FSTATAT, FACCESSAT2) and bool(flags & NOFOLLOW))
    opening = nr in (OPEN, OPENAT)
    rc = 0 if own else outcome
    if opening and flags & os.O_NOFOLLOW:
        rc = -40
    if opening and flags & os.O_EXCL and flags & os.O_CREAT:
        rc = -17
    status = None
    if not rc:
        status = ((slot + 1, sy.MODE, len(target)) if own else
                  (2 - slot, (0o100444, 0o100777)[slot], (211, 73)[slot]))
        if nr in QUERY:
            value = record(nr, *status)
            expected[dst:dst + len(value)] = value
        if nr in QUERY or opening:
            frame = frames.registers(TAG | nr, args[:3])
            frame[5] = args[3]
            if nr == STATX:
                frame[7] = args[4]
            saved = [frame[i] for i in create.dirs.task.REGISTERS]
            if opening:
                saved[0] = nr
            struct.pack_into("<16Q", ctx, 65696, *saved)
            ctx[65824:65920] = ctx[65600:65696]
            if not own:
                struct.pack_into("<Q", ctx, 65824, 2)
                struct.pack_into("<Q", ctx, 65872, 1)
        if opening:
            ctx[65920:70016] = page
            graph = create.GRAPH
            struct.pack_into("<4Q", ctx, graph, 1, 1, 1, 0)
            struct.pack_into("<2Q", ctx, graph + 256, 1, 0)
            struct.pack_into("<6Q", ctx, graph + 384, 1, 2 - slot, 0, 1, 0, 1)
    if libc:
        linux_check(libc, nr, flags, mode, rc, status, own)
    sem.frame_check(ns, nr, args, page, expected, ctx, rc)


def exercise(ns, libc=None):
    for slot in (0, 1):
        regular = create.lifetime.NAMES[1 - slot]
        if libc:
            Path(os.fsdecode(regular)).write_bytes(bytes((211, 73)[slot]))
            os.chmod(regular, (0o444, 0o777)[slot])
        for target, rc in ((regular, 0), (b"gone", -2), (b"x", -40)):
            try:
                sy.setup(ns, (slot,))
                sy.verify(ns, sy.SYMLINK, target, b"x", slot=slot, libc=libc)
                for nr in (*QUERY, ACCESS, FACCESSAT, FACCESSAT2):
                    verify(ns, nr, target, slot, rc, libc=libc)
                    if nr in (FSTATAT, STATX, FACCESSAT2):
                        verify(ns, nr, target, slot, rc, flags=NOFOLLOW, libc=libc)
                for nr, flags in itertools.product((OPEN, OPENAT),
                                                   (OPEN_FLAGS, os.O_CREAT | os.O_EXCL, 0)):
                    sy.setup(ns, (slot,))
                    sy.verify(ns, sy.SYMLINK, target, b"x", slot=slot)
                    verify(ns, nr, target, slot, rc, flags=flags, libc=libc)
                    links.verify(ns, links.READLINK, b"x", target, libc=libc)
            finally:
                if libc:
                    Path("x").unlink(missing_ok=True)
        if libc:
            os.unlink(regular)
    for second, rc in ((b"x", -40), (b"gone", -2)):
        sy.setup(ns, (0, 1))
        try:
            sy.verify(ns, sy.SYMLINK, b"y", b"x", libc=libc)
            sy.verify(ns, sy.SYMLINKAT, second, b"y", slot=1, libc=libc)
            for nr in (OPEN, OPENAT, STAT, FSTATAT, STATX, ACCESS, FACCESSAT2):
                verify(ns, nr, b"y", 0, rc, libc=libc)
        finally:
            if libc:
                Path("x").unlink(missing_ok=True)
                Path("y").unlink(missing_ok=True)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    for slot in (0, 1):
        name = create.lifetime.NAMES[1 - slot]
        for target, result in ((b"/" + name, 0), (b"../" + name, -95), (b"/", -95)):
            for nr in (OPEN, OPENAT, STAT, ACCESS, STATX):
                sy.setup(ns, (slot,))
                sy.verify(ns, sy.SYMLINK, target, b"x", slot=slot)
                verify(ns, nr, target, slot, result, pos=4094)
        sy.setup(ns, (slot,))
        sy.verify(ns, sy.SYMLINK, name, b"x", slot=slot)
        for size in (0, 1, 4096, MASK):
            struct.pack_into("<Q", ns.ctx, sy.event.data_at(slot + 1) - 8, size)
            verify(ns, OPEN, name, slot, -5)
    sy.setup(ns, (0,))
    sy.verify(ns, sy.SYMLINK, b"beta", b"x")
    for nr in (ACCESS, FACCESSAT, FACCESSAT2):
        verify(ns, nr, b"beta", 0, -13, mode=2)
        verify(ns, nr, b"beta", 0, -13, mode=1)
    for nr in (OPEN, OPENAT):
        verify(ns, nr, b"beta", 0, -13, flags=os.O_WRONLY)
    for nr in (OPEN, OPENAT, STAT, FSTATAT, STATX, ACCESS):
        # A stopped frame retains both name-to-inode associations.
        sy.setup(ns, (0,))
        sy.verify(ns, sy.SYMLINK, b"beta", b"x")
        page = bytearray(frames.PAGE)
        page[:2] = b"x\0"
        args = arguments(nr, BASE, BASE + 101, 0, 4)
        frame = frames.registers(nr, args[:3])
        frame[5] = args[3]
        if nr == STATX:
            frame[7] = args[4]
        ctx = bytearray(ns.ctx)
        struct.pack_into("<Q", ctx, 79280, 1)
        roots = (struct.pack("<20Q", *frame), bytes(page), bytes(ctx))
        buffers = [C.create_string_buffer(frames.CANARY + part + frames.CANARY, len(part) + 128)
                   for part in roots]
        argv = [arg for buf, part in zip(buffers, roots, strict=True)
                for arg in (C.byref(buf, 64), len(part))]
        require(ns.fn(*argv) == 17, "expected stopped syscall")
        require(all(buf.raw == frames.CANARY + part + frames.CANARY
                    for buf, part in zip(buffers, roots, strict=True)), "changed stopped frame")
        ns.calls += 1
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path.resolve())
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    previous = os.getcwd()
    with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp:
        os.chdir(tmp)
        try:
            exercise(ns, libc)
        finally:
            os.chdir(previous)
    print(json.dumps(ns.calls))


def workload():
    code, page = ep.setup()
    page[241:385] = record(LSTAT, 1, sy.MODE, 4)
    page[401:545] = record(FSTATAT, 1, sy.MODE, 4)
    page[581:837] = record(STATX, 1, sy.MODE, 4)
    page[881:885] = b"beta"
    calls = [
        (87, (BASE,), 0), (sy.SYMLINK, (BASE + 8, BASE), 0),
        (OPEN, (BASE, OPEN_FLAGS, 0), -40),
        (OPENAT | TAG, (CWD, BASE, 0, 0), 0), (3, (0,), 0),
        (ACCESS, (BASE, 4), 0), (LSTAT, (BASE, BASE + 241), 0),
        (FSTATAT, (CWD, BASE, BASE + 401, NOFOLLOW), 0),
        (87, (BASE + 8,), 0), (STAT, (BASE, BASE + 545), -2),
        (FACCESSAT2, (CWD, BASE, 4, 0), -2),
        (FACCESSAT2, (CWD, BASE, 4, NOFOLLOW), 0),
        (STATX, (CWD, BASE, NOFOLLOW, 0x7ff, BASE + 581), 0),
        (links.READLINK, (BASE, BASE + 881, 12), 4),
        (sy.SYMLINKAT, (BASE, CWD, BASE + 8), 0),
        (OPEN, (BASE, 0, 0), -40), (STATX, (CWD, BASE + 8, 0, 0x7ff, BASE + 900), -40),
        (87, (BASE,), 0), (87, (BASE + 8,), 0),
    ]
    return queue.program(code, page, calls)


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
    (output / "link-follow-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

