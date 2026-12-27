#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare Linux process links and readlink output boundaries."""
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
import test_disk_init_file_create as create
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
import test_disk_init_event_poll as ep
import test_disk_init_root_chdir as parent
import test_disk_init_root_open as root
import test_disk_init_directory_rename as rename
from test_disk_init_credential_guest import check
from build_disk_init_proc_links import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
READLINK, READLINKAT = 89, 267
CWD, FD, CURRENT = create.CWD, b"/proc/self/fd/", b"/proc/self/cwd"
DIRECT, LOCAL = {*parent.DIRECT, READLINK, READLINKAT}, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library, *, extra=frozenset()):
    return parent.selector_checks(library, extra=extra | {READLINK, READLINKAT})


def verify(ns, nr, path, target, count=128, *, dfd=CWD, start=31, out=BASE + 251,
           libc=None, actual=None, prefix=b""):
    page = bytearray(frames.PAGE)
    if path is None:
        ptr = 0
    else:
        ptr = BASE + start
        page[start:start + len(path) + 1] = path + b"\0"
    require(len(page) == 4096, "input outside test page")
    expected = page.copy()
    rc, copied = target, b""
    if not 0 < count <= 0x7fffffff:
        rc = -22
    elif isinstance(target, bytes):
        copied = target[:count]
        at = out - BASE
        if not 0 <= at <= 4096 - len(copied):
            rc, copied = -14, b""
        else:
            expected[at:at + len(copied)] = copied
            rc = len(copied)
    args = ((ptr, out, TAG | count, MASK) if nr == READLINK else
            (TAG | dfd, ptr, out, TAG | count))
    if libc:
        name = actual if actual is not None else path
        name_buf = C.create_string_buffer(name) if name is not None else None
        path_addr = C.addressof(name_buf) if name_buf is not None else 0
        guard = b"\xa5" * 512
        buf = C.create_string_buffer(guard, 512)
        dest = C.addressof(buf) + 11 if out else 0
        before = prefix if rc > 0 else b""
        size = TAG | (count + len(before))
        linux = ((path_addr, dest, size) if nr == READLINK else
                 (TAG | dfd, path_addr, dest, size))
        got = sem.syscall(libc, nr, *linux)
        require(got == rc + len(before), f"Linux {nr} {name!r} {count} got {got} expected {rc}")
        result = before + copied
        require(buf.raw == guard[:11] + result + guard[11 + len(result):], "Linux link bytes")
    sem.frame_check(ns, nr, args, page, expected, bytearray(ns.ctx), rc)


def setup_regular(ns, slot, name):
    root.mq.prepare(ns, ())
    rename.put_rows(ns.ctx, {})
    create.lifetime.entry(ns.ctx, slot, name)
    graph = create.GRAPH
    struct.pack_into("<4Q", ns.ctx, graph, 1, 1, 1, 0)
    struct.pack_into("<2Q", ns.ctx, graph + 256, 1, 0)
    struct.pack_into("<6Q", ns.ctx, graph + 384, 1, slot + 1, 0, 1, 0, 1)


def exercise(ns, libc=None):
    for nr in (READLINK, READLINKAT):
        previous = os.getcwd() if libc else None
        root.mq.prepare(ns, (0,))
        rename.put_rows(ns.ctx, {})
        if libc:
            os.chdir("/")
        active = root.open_root(ns, 0, root.OPEN, b"/", root.DIRECTORY, 0, libc=libc)
        try:
            raw_fd = FD + str(active[1]).encode() if active else None
            for name, actual in ((CURRENT, None), (FD + b"0", raw_fd)):
                for count in (0, 1, 2, 17, 4096, LOW):
                    verify(ns, nr, name, b"/", count, dfd=LOW, libc=libc, actual=actual)
                verify(ns, nr, name, b"/", out=0, libc=libc, actual=actual)
            verify(ns, nr, FD + b"7", -2, actual=FD + b"2147483647", libc=libc)
            verify(ns, nr, b".", -22, libc=libc)
            verify(ns, nr, b"/", -22, libc=libc)
            verify(ns, nr, None, -14, libc=libc)
        finally:
            if active:
                os.close(active[1])
                os.chdir(previous)
        for slot in (0, 1):
            name = b"abc" if slot == 0 else b"z" * 31
            setup_regular(ns, slot, name)
            if libc:
                real = os.open(name, os.O_CREAT | os.O_RDWR | os.O_EXCL, 0o600)
            try:
                actual = FD + str(real).encode() if libc else None
                for leaf in (name, b"after rename"):
                    if leaf != name:
                        create.lifetime.entry(ns.ctx, slot, leaf)
                        if libc:
                            os.rename(name, leaf)
                    verify(ns, nr, leaf, -22, libc=libc)
                    verify(ns, nr, b"absent", -2, libc=libc)
                    for count in (0, 1, 2, 3, 4, 5, 11, 31, 32, 64, LOW):
                        verify(ns, nr, FD + b"0", b"/" + leaf, count, libc=libc, actual=actual,
                               prefix=os.getcwdb() if libc else b"")
                if nr == READLINKAT:
                    verify(ns, nr, b"after rename", -9, dfd=LOW, libc=libc)
            finally:
                if libc:
                    os.close(real)
                    for leaf in (name, b"after rename"):
                        Path(os.fsdecode(leaf)).unlink(missing_ok=True)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    for nr in (READLINK, READLINKAT):
        setup_regular(ns, 0, b"alpha")
        for index in (0, 1, 17, 4080):
            for out in (0, BASE - 1, BASE, BASE + index, BASE + 4090, BASE + 4091,
                        BASE + 4095, BASE + 4096, MASK):
                for n in (0, 1, 2, 5, 6, 7, LOW):
                    verify(ns, nr, FD + b"0", b"/alpha", n, start=index, out=out)
        verify(ns, nr, CURRENT, b"/", start=4081, out=BASE + 4095)
        if nr == READLINKAT:
            verify(ns, nr, b"alpha", -20, dfd=0)
        create.lifetime.entry(ns.ctx, 0, None)
        verify(ns, nr, FD + b"0", -95)
        setup_regular(ns, 1, b"beta")
        struct.pack_into("<Q", ns.ctx, 65600, 2)
        verify(ns, nr, FD + b"0", -95)
        setup_regular(ns, 1, b"beta")
        ns.ctx[65664] = 47
        verify(ns, nr, FD + b"0", -5)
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
    for pos, value in ((91, CURRENT), (111, FD + b"0"), (131, FD + b"1"), (151, b"y")):
        pair = value.ljust(16, b"\0")
        for i in (0, 8):
            data = int.from_bytes(pair[i:i + 8], "little")
            code.extend([f"movabs ${data:#x}, %rax", f"movq %rax, {BASE + pos + i:#x}"])
        page[pos:pos + 16] = pair
    page[300:301] = b"/"
    page[313:319] = b"/alpha"
    page[341:344] = b"/al"
    page[371:373] = b"/y"
    calls = [
        (READLINK, (BASE + 91, BASE + 300, 128), 1),
        (READLINKAT, (LOW, BASE + 111, BASE + 313, 128), -2),
        (2, (BASE, 0, 0), 0), (32, (0,), 1),
        (READLINK, (BASE + 111, BASE + 313, 128), 6),
        (READLINKAT | TAG, (LOW, BASE + 131, BASE + 341, TAG | 3), 3),
        (READLINK, (BASE + 131, 0, 128), -14),
        (READLINK, (BASE + 131, 0, 0), -22), (82, (BASE, BASE + 151), 0),
        (READLINKAT, (CWD, BASE + 111, BASE + 371, 9), 2),
        (3, (0,), 0), (READLINK, (BASE + 111, BASE + 400, 9), -2),
        (87, (BASE + 151,), 0), (READLINK, (BASE + 131, BASE + 400, 9), -95),
        (3, (1,), 0), (READLINKAT, (CWD, BASE + 131, BASE + 400, 9), -2),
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
    (output / "proc_links-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

