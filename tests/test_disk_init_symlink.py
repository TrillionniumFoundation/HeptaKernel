#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare symbolic link creation, storage and readback against Linux."""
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
import test_disk_init_ioctl_cloexec as parent
import test_disk_init_event_counter as event
import test_disk_init_getdents as listing
import test_disk_init_proc_links as links
import test_disk_init_root_open as root
import test_disk_init_directory_rename as rename
from test_disk_init_credential_guest import check
from build_disk_init_symlink import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
SYMLINK, SYMLINKAT = 88, 266
MODE, CWD = 0o120777, create.CWD
DIRECT, LOCAL = {*parent.DIRECT, SYMLINK, SYMLINKAT}, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library, *, extra=frozenset()):
    return parent.selector_checks(library, extra=extra | {SYMLINK, SYMLINKAT})


def expected_link(ctx, slot, name, target):
    row = 65600 + slot * 48
    inode, = struct.unpack_from("<Q", ctx, row)
    index = inode - 1
    leaf = name.lstrip(b"/")
    struct.pack_into("<QQ32s", ctx, row, inode, len(leaf), leaf)
    base = event.data_at(inode) - 16
    generation, = struct.unpack_from("<Q", ctx, base)
    struct.pack_into("<2Q4096s", ctx, base, generation + 1, len(target), target)
    struct.pack_into("<Q", ctx, create.modes.MODES + index * 8, MODE)
    struct.pack_into("<Q", ctx, 119592 + 8 * index, 0)
    ctx[119616 + 32 * index:119648 + 32 * index] = bytes(32)
    ctx[119696 + 704 * index:120400 + 704 * index] = bytes(704)
    struct.pack_into("<Q", ctx, 122128 + index * 8, 0)
    ctx[122744 + index] = 0


def verify(ns, nr, target, name, *, dfd=CWD, slot=0, rc=0, libc=None, actual=None,
           target_at=77, name_at=9):
    page = bytearray(frames.PAGE)
    if name is not None:
        page[name_at:name_at + len(name) + 1] = name + b"\0"
    if target is not None:
        page[target_at:target_at + len(target) + 1] = target + b"\0"
    require(len(page) == 4096, "path fixture exceeded the user page")
    address = BASE + target_at if target is not None else 0
    ptr = BASE + name_at if name is not None else 0
    args = ((address, ptr, MASK, MASK) if nr == SYMLINK else
            (address, TAG | dfd, ptr, MASK))
    ctx = bytearray(ns.ctx)
    if not rc:
        expected_link(ctx, slot, name, target)
    if libc:
        require(name is None or not name.startswith(b"/"), "private Linux path required")
        value = C.create_string_buffer(target) if target is not None else None
        path = C.create_string_buffer(name) if name is not None else None
        old = C.addressof(value) if value is not None else 0
        new = C.addressof(path) if path is not None else 0
        desc = actual if actual is not None else dfd
        linux = (old, new) if nr == SYMLINK else (old, TAG | desc, new)
        got = sem.syscall(libc, nr, *linux)
        require(got == rc, f"Linux symlink {nr} {name!r} got {got} expected {rc}")
        if not rc:
            stat = os.lstat(name)
            require(stat.st_mode == MODE and stat.st_size == len(target) and
                    stat.st_nlink == 1 and os.readlink(name) == target, "Linux symbolic link")
    sem.frame_check(ns, nr, args, page, page, ctx, rc)


def setup(ns, free):
    root.mq.prepare(ns, free)
    rename.put_rows(ns.ctx, {})


def exercise(ns, libc=None):
    for nr, slot, target in itertools.product((SYMLINK, SYMLINKAT), (0, 1),
                                             (b"not-there", b"/", b".", b"../a/b", b"z" * 255)):
        setup(ns, (slot,))
        name = b"x" if slot == 0 else b"y" * 31
        try:
            verify(ns, nr, target, name, slot=slot, libc=libc)
            verify(ns, nr, b"changed", name, rc=-17, libc=libc)
            for op in (links.READLINK, links.READLINKAT):
                for count in (0, 1, 3, 9, 128, 256, LOW):
                    links.verify(ns, op, name, target, count, libc=libc)
                links.verify(ns, op, name, target, out=0, libc=libc)
        finally:
            if libc:
                Path(os.fsdecode(name)).unlink(missing_ok=True)
    for nr in (SYMLINK, SYMLINKAT):
        setup(ns, (0,))
        for target, name, rc in ((None, b"x", -14), (b"ok", None, -14), (b"ok", b"", -2),
                                 (b"", b"x", -2), (b"ok", b".", -17), (b"ok", b"..", -17)):
            verify(ns, nr, target, name, rc=rc, libc=libc)
    verify(ns, SYMLINKAT, b"ok", b"x", dfd=LOW, rc=-9, libc=libc)
    setup(ns, (0, 1))
    opened = root.open_root(ns, 0, root.OPEN, b".", root.DIRECTORY, 0, libc=libc)
    try:
        handle = opened[1] if opened else None
        verify(ns, SYMLINKAT, b"beta", b"link", dfd=0, slot=1, libc=libc, actual=handle)
        entries = [(11, 1, 4, b"."), (11, 2, 4, b".."), (2, 4, 10, b"link")]
        for nr in (78, 217):
            listing.verify(ns, nr, 512, entries, target=opened)
            root.seek(ns, 0, 0, 0, 0, opened)
    finally:
        if opened:
            os.close(opened[1])
            Path("link").unlink(missing_ok=True)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    setup(ns, ())
    verify(ns, SYMLINK, b"v", b"alpha", rc=-17)
    verify(ns, SYMLINK, b"v", b"absent", rc=-28)
    setup(ns, (0, 1))
    verify(ns, SYMLINKAT, b"a", b"/x", dfd=LOW)
    verify(ns, SYMLINK, b"x", b"y", slot=1)
    links.verify(ns, links.READLINK, b"/x", b"a")
    links.verify(ns, links.READLINK, b"y", b"x")
    for nr in (SYMLINK, SYMLINKAT):
        for n in (1, 2, 24, 31, 32, 63, 128, 511, 1024, 2048, 3980):
            setup(ns, (0,))
            target = b"a" * n
            verify(ns, nr, target, b"k", target_at=4095 - n)
            for out in (BASE, BASE + 4072, BASE + 4095):
                links.verify(ns, links.READLINK, b"k", target, 24, out=out)
        setup(ns, (0,))
        verify(ns, nr, b"value", b"x" * 32, rc=-36)
        verify(ns, nr, b"value", b"a/b", rc=-95)
        rename.put_rows(ns.ctx, {b"dir": (3, 0o755)})
        verify(ns, nr, b"value", b"dir", rc=-17)
        ns.ctx[create.GRAPH + 8] = 9
        verify(ns, nr, b"value", b"q", rc=-5)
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
    for pos, name in ((91, b"../beta"), (107, b"x"), (123, b"y"), (139, b".")):
        data = int.from_bytes(name, "little")
        code.extend([f"movabs ${data:#x}, %rax", f"movq %rax, {BASE + pos:#x}"])
        struct.pack_into("<Q", page, pos, data)
    entries = [(11, 1, 4, b"."), (11, 2, 4, b".."), (1, 3, 10, b"x")]
    page[301:308] = b"../beta"
    page[321:324] = b"../"
    page[341:413] = b"".join(listing.encode(217, *entry) for entry in entries)
    page[451:458] = b"../beta"
    page[491:495] = b"beta"
    calls = [
        (SYMLINK, (BASE + 91, BASE + 107), -28), (87, (BASE,), 0),
        (SYMLINK, (BASE + 91, BASE + 107), 0), (SYMLINK, (BASE + 8, BASE + 107), -17),
        (links.READLINK, (BASE + 107, BASE + 301, 64), 7),
        (links.READLINKAT, (CWD, BASE + 107, BASE + 321, 3), 3),
        (87, (BASE + 8,), 0), (2, (BASE + 139, root.DIRECTORY, 0), 0),
        (217, (0, BASE + 341, 96), 72), (82, (BASE + 107, BASE + 123), 0),
        (links.READLINK, (BASE + 107, BASE + 440, 8), -2),
        (links.READLINKAT, (0, BASE + 123, BASE + 451, 16), 7),
        (87, (BASE + 123,), 0), (SYMLINKAT | TAG, (BASE + 8, TAG, BASE + 107), 0),
        (links.READLINK, (BASE + 107, BASE + 491, 4), 4),
        (87, (BASE + 107,), 0), (3, (0,), 0),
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
    (output / "symlink-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

