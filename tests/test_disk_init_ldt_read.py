#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare Linux x86-64 modify_ldt reads and zero-extended results."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import mmap
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_rseq_v2 as parent
import test_disk_init_semaphore as sem
import test_disk_init_msg_queue as queue
from test_disk_init_credential_guest import check
from build_disk_init_ldt_read import build, require

BASE, MASK, TAG, LOW = create.BASE, create.MASK, create.TAG, 0xffffffff
LDT, DEFAULT_BYTES, PAGE = 154, 128, 4096
DIRECT, LOCAL = {*parent.DIRECT, LDT}, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks


def selector_checks(library, *, extra=frozenset(), metadata_only=frozenset()):
    return parent.selector_checks(library, extra=extra | {LDT}, metadata_only=metadata_only)


def expected(cmd, ptr, count):
    available = BASE + PAGE - ptr if BASE <= ptr < BASE + PAGE else 0
    if cmd == 0:
        return 0, 0
    if cmd == 2:
        total = min(DEFAULT_BYTES, count)
        if available >= total:
            return total, total
        return -14 & LOW, available
    if cmd in (1, 17):
        if count != 16:
            return -22 & LOW, 0
        return (-95 if available >= 16 else -14) & LOW, 0
    return -38 & LOW, 0


def exercise(ns, linux=None):
    def verify(cmd, ptr, count):
        rc, cleared = expected(cmd, ptr, count)
        page = bytearray(frames.PAGE)
        off = ptr - BASE
        if cleared:
            page[off:off + cleared] = bytes(cleared)
        if linux:
            libc, address = linux
            C.memset(address, 0xa5, PAGE)
            dest = address + off if ptr else 0
            require(cmd not in (1, 17) or count != 16 or not dest, "read-only Linux control")
            got = sem.syscall(libc, LDT, TAG | cmd, dest, count)
            require(got == rc and C.string_at(address, PAGE) == page,
                    f"Linux modify_ldt {cmd} offset {off} count {count} got {got} expected {rc}")
        args = TAG | cmd, ptr, count, MASK
        sem.frame_check(ns, LDT, args, frames.PAGE, page, bytearray(ns.ctx), rc)

    for length in (*range(132), 4096, TAG, MASK):
        for off in (0, 1, 29, 3968, 3969, 4095, 4096):
            verify(2, BASE + off, length)
        verify(2, 0, length)
    for off in range(3968, PAGE):
        for length in (PAGE - off, PAGE - off + 1, 128):
            verify(2, BASE + off, length)
    for cmd, length in itertools.product((0, 1, 3, 16, 17, 18, LOW), (0, 1, 15, 16, 17, 128, MASK)):
        verify(cmd, 0, length)
        if not linux or cmd not in (1, 17) or length != 16:
            verify(cmd, BASE + 123, length)
    if not linux:
        for off in range(PAGE):
            verify(2, BASE + off, 128)
        for cmd, ptr in itertools.product((1, 17), (BASE, BASE + 4080, BASE + 4081, MASK)):
            verify(cmd, ptr, 16)


def host_checks(path):
    ns = create.sx.namespace(path)
    exercise(ns)
    return dict(frames=ns.calls)


def linux_child(path):
    ns = create.sx.namespace(path)
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    with mmap.mmap(-1, 2 * PAGE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                   prot=mmap.PROT_READ | mmap.PROT_WRITE) as region:
        address = C.addressof(C.c_ubyte.from_buffer(region))
        require(sem.syscall(libc, 10, address + PAGE, PAGE, 0) == 0, "guard page")
        exercise(ns, (libc, address))
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    calls = []
    cases = [(0, 0, MASK), (0, BASE + 7, 128), (2, 0, 0), (2, 0, 1), (2, BASE + 1, 15),
             (2, BASE + 333, 129), (2, BASE + 635, MASK), (2, BASE + 4095, 1),
             (2, BASE + 4071, 128), (2, BASE + 4096, 7), (2, BASE + 3968, 128),
             (1, 0, 16), (17, 0, 0), (17, BASE + 900, 16), (3, 0, 0), (LOW, BASE, MASK),
             (0, BASE + 900, 64)]
    for cmd, ptr, count in cases:
        rc, cleared = expected(cmd, ptr, count)
        calls.append((TAG | LDT, (TAG | cmd, ptr, count, MASK), rc))
        if cleared:
            off = ptr - BASE
            page[off:off + cleared] = bytes(cleared)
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
    (output / "ldt_read-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

