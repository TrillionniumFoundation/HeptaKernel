#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check root chdir and fchdir, including hidden files and descriptor errors."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
from pathlib import Path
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
import test_disk_init_directory_ops as parent
import test_disk_init_root_open as root
import test_disk_init_directory_rename as rename
import test_disk_init_pidfd_open as pidfds
import test_disk_init_accounting_ops as tasks
from test_disk_init_credential_guest import check
from build_disk_init_root_chdir import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, ep.LOW
CHDIR, FCHDIR = 80, 81
DIRECTORY_CALLS = {78, 217, CHDIR, FCHDIR}
DIRECT, LOCAL = {*parent.DIRECT, CHDIR, FCHDIR}, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library, *, extra=frozenset()):
    direct_calls = DIRECT | extra
    report = tasks.process.route.selector_checks(library, extra=direct_calls | METADATA,
                                                  prctl=OPTIONS | CONTROLS)
    for name, direct, options in (("process", direct_calls, OPTIONS), ("accounting", LOCAL, COMMANDS)):
        selector = getattr(C.CDLL(str(library)), name + "_route")
        selector.argtypes = [C.c_uint64, C.c_uint64]
        selector.restype = C.c_uint8
        for nr, cmd in itertools.product((*range(512), LOW), (*range(128), LOW)):
            expected = nr in direct or (nr == 157 and cmd in options)
            require(selector(nr, cmd) == int(expected), f"{name} route {nr} {cmd}")
        report[name + "_cases"] = 513 * 129
    route = C.CDLL(str(library)).directory_route
    route.argtypes = [C.c_uint64]
    route.restype = C.c_uint8
    for nr in (*range(512), MASK):
        require(route(nr) == int(nr in DIRECTORY_CALLS | extra), f"directory route {nr}")
    report["directory_cases"] = 513
    return report


def path_call(ns, name, rc, libc=None, *, ptr=BASE + 13):
    page = bytearray(frames.PAGE)
    if name is not None:
        start = ptr - BASE
        page[start:start + len(name) + 1] = name + b"\0"
        require(len(page) == 4096, "path outside test page")
    if libc:
        value = C.create_string_buffer(name) if name is not None else None
        address = C.addressof(value) if value is not None else 0
        got = sem.syscall(libc, CHDIR, address)
        require(got == rc, f"Linux chdir {name!r} got {got} expected {rc}")
        if not rc:
            require(os.getcwdb() == b"/", "unexpected Linux root")
    sem.frame_check(ns, CHDIR, (ptr, MASK, MASK, MASK), page, page, bytearray(ns.ctx), rc)


def file_call(ns, fd, rc, target=None):
    if target:
        libc, actual = target
        got = sem.syscall(libc, FCHDIR, TAG | actual)
        require(got == rc, f"Linux fchdir {fd} got {got} expected {rc}")
        if not rc:
            require(os.getcwdb() == b"/", "fchdir did not restore root")
    page = bytearray(frames.PAGE)
    sem.frame_check(ns, FCHDIR, (TAG | fd, MASK, MASK, MASK), page, page, bytearray(ns.ctx), rc)


def exercise(ns, libc=None):
    previous = os.getcwd() if libc else None
    for slot in (0, 1):
        root.mq.prepare(ns, (slot,))
        rename.put_rows(ns.ctx, {})
        if libc:
            os.chdir("/")
        active = root.open_root(ns, slot, root.OPEN, b"/", root.DIRECTORY, 0, libc=libc)
        try:
            for i in range(3):
                if libc:
                    os.chdir(previous)
                file_call(ns, 0, 0, active)
                for path in (b"/", b".", b"..", b"//", b"././", b".//..", b"/../.", b"/.///..//"):
                    path_call(ns, path, 0, libc)
                root.seek(ns, 0, i, 0, i, active)
            path_call(ns, None, -14, libc, ptr=0)
            path_call(ns, b"", -2, libc)
            file_call(ns, LOW, -9, (libc, LOW) if libc else None)
        finally:
            if active:
                os.close(active[1])
                os.chdir(previous)
        visible = (b"beta", b"alpha")[slot]
        if libc:
            Path(os.fsdecode(visible)).touch()
        try:
            path_call(ns, visible, -20, libc)
            path_call(ns, b"./" + visible, -20, libc)
            path_call(ns, b"missing", -2, libc)
        finally:
            if libc:
                os.unlink(visible)
        root.mq.prepare(ns, (slot,))
        proc = pidfds.allocate(ns, slot, 1, 0, 0, libc=libc)
        try:
            file_call(ns, 0, -20, proc)
        finally:
            if proc:
                os.close(proc[1])


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    root.mq.prepare(ns, ())
    rename.put_rows(ns.ctx, {b"tree": (3, 0o755)})
    for prefix in (b"", b"/", b"./", b"/../", b".//.//"):
        for name, rc in ((b"alpha", -20), (b"beta", -20), (b"absent", -2),
                         (b"tree", -95), (b"a" * 31, -2), (b"a" * 32, -36)):
            value = prefix + name
            for pos in (0, 15, 4095 - len(value)):
                path_call(ns, value, rc, ptr=BASE + pos)
    for ptr in (0, BASE - 1, BASE + 4095, BASE + 4096, MASK, TAG | BASE):
        path_call(ns, None, -14, ptr=ptr)
    for fd in (*range(16), LOW):
        file_call(ns, fd, -9)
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
    code.extend(["movw $47, 0x600039", "movw $120, 0x60003b", "movw $46, 0x60003d"])
    page[57:63] = b"/\0x\0.\0"
    calls = [
        (CHDIR, (BASE,), -20), (CHDIR, (BASE + 57,), 0),
        (CHDIR, (BASE + 61,), 0), (CHDIR, (0,), -14),
        (CHDIR, (BASE + 58,), -2), (CHDIR, (BASE + 59,), -2),
        (83, (BASE + 59, 0o755), 0), (CHDIR, (BASE + 59,), -95),
        (87, (BASE,), 0), (CHDIR, (BASE,), -2),
        (2, (BASE + 57, root.DIRECTORY, 0), 0), (32, (0,), 1),
        (8, (1, 4, 0), 4), (FCHDIR, (0,), 0), (3, (0,), 0),
        (FCHDIR | TAG, (TAG | 1,), 0), (8, (1, 0, 1), 4),
        (FCHDIR, (0,), -9), (3, (1,), 0), (FCHDIR, (1,), -9),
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
    (output / "root_chdir-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

