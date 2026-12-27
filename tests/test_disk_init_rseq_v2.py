#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the extended rseq registration length and 64-byte alignment rules."""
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

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_root_openat2 as parent
import test_disk_init_rseq as legacy
import test_disk_init_msg_queue as queue
from test_disk_init_credential_guest import check
from build_disk_init_rseq_v2 import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
RSEQ, SIZE, STATE = 334, 32, 122688
SIG, LOW = 0x53053053, 0xffffffff
DIRECT, LOCAL = parent.DIRECT, parent.LOCAL
OPTIONS, COMMANDS = parent.OPTIONS, parent.COMMANDS
METADATA, CONTROLS = parent.METADATA, parent.CONTROLS
abi_checks = parent.abi_checks
selector_checks = parent.selector_checks


ALIGN, MAXIMUM = 64, 4096


def cycle(ptr, size, flag):
    other = size - 1 if size > 33 else size + 1
    return (
        (ptr + 32, size, flag, SIG, -22),
        (ptr, size, 1, SIG, -22),
        (ptr, size, flag, SIG, 0),
        (ptr, size, flag, SIG, -16),
        (ptr, size, 0, SIG ^ 1, -1),
        (ptr, SIZE, 0, SIG, -22),
        (ptr + ALIGN, size, 1, SIG, -22),
        (ptr, other, 0, SIG, -22),
        (ptr, other, 1, SIG, -22),
        (ptr, size, 1, SIG ^ 1, -1),
        (ptr, size, 1, SIG, 0),
        (ptr, size, 1, SIG, -22),
    )


def host_checks(library):
    ns = create.sx.namespace(library)
    ns.ctx[STATE - 8:STATE] = b"previous"
    ns.ctx[STATE + 16:STATE + 24] = b"adjacent"
    for off in range(0, MAXIMUM, ALIGN):
        sizes = (33, 47, 64, MAXIMUM - off)
        for size in sizes:
            page = frames.PAGE
            for case in cycle(BASE + off, size, 2 if size & 1 else 0):
                page = legacy.verify(ns, *case, page)
    for n in range(33, 128):
        for off in (32, 4032, 4096):
            rc = -22 if off % ALIGN else -14 if off + n > MAXIMUM else 0
            page = legacy.verify(ns, BASE + off, n, 0, LOW, rc)
            if not rc:
                legacy.verify(ns, BASE + off, n, 1, LOW, 0, page)
    for n in (4097, 8192, LOW):
        legacy.verify(ns, BASE, n, 0, SIG, -95)
    for target, length in ((BASE, 32), (BASE + 32, 33), (BASE + 4032, 65), (BASE, 4097)):
        struct.pack_into("<2Q", ns.ctx, STATE, target, SIG | length << 32)
        legacy.verify(ns, target, length, 1, SIG, -5)
    return dict(frames=ns.calls)


def linux_child(path):
    # The test process needs its own unused registration slot.
    option = "glibc.pthread.rseq=0"
    if os.environ.get("GLIBC_TUNABLES") != option:
        subprocess.run([sys.executable, "-I", "-S", "-B", __file__, "--linux-child", path],
                       env=dict(os.environ, GLIBC_TUNABLES=option), check=True, timeout=120)
        return
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    expected_cpu, node = C.c_uint(), C.c_uint()
    require(linux.syscall(309, C.byref(expected_cpu), C.byref(node), None) == 0
            and expected_cpu.value == cpu, "Linux single-CPU fixture")
    require(linux.getauxval(27) == 33 and linux.getauxval(28) == ALIGN, "Linux rseq feature layout")
    memory = C.create_string_buffer(4096 + ALIGN)
    base = (C.addressof(memory) + ALIGN - 1) & -ALIGN
    for offset, size, flag in itertools.product(
            (0, 64, 1024, 3968), (33, 34, 35, 40, 63, 64, 96, 127), (0, 2)):
        C.memset(base, 0xa5, 4096)
        page = frames.PAGE
        active = False
        for ptr, length, flags, signature, expected in cycle(BASE + offset, size, flag):
            args = base + ptr - BASE, TAG | length, TAG | flags, TAG | signature
            result = linux.syscall(RSEQ, *map(C.c_ulong, args))
            rc = -C.get_errno() if result == -1 else result
            require(rc == expected, f"Linux rseq {length} {flags} got {rc}")
            if rc == 0:
                active = flags != 1
            page = legacy.verify(ns, ptr, length, flags, signature, rc, page)
            actual = bytearray(C.string_at(base, 4096))
            if active:
                start, current, cs, mode, numa, cid = struct.unpack_from("<IIQIII", actual, offset)
                require(start == current == cpu and numa == node.value and cs == mode == 0
                        and cid < os.cpu_count(), "Linux rseq identifiers")
                struct.pack_into("<II", actual, offset, 0, 0)
                struct.pack_into("<II", actual, offset + 20, 0, 0)
            require(page == actual, "Linux rseq user record differs")
    print(json.dumps(ns.calls))


def workload():
    code, page = queue.setup()
    calls = []
    for ptr, length, flags, sig, result in cycle(BASE + 64, 33, 2):
        calls.append((RSEQ | TAG, (ptr, TAG | length, TAG | flags, TAG | sig), result))
    calls.extend([
        (RSEQ, (BASE + 4032, 65, 0, LOW), -14),
        (RSEQ, (BASE + 4032, 64, 0, LOW), 0),
        (RSEQ, (BASE + 4032, 32, 1, LOW), -22),
        (RSEQ, (BASE + 4032, 64, 1, LOW), 0),
        (RSEQ, (BASE + 32, 32, 0, SIG), 0),
    ])
    for off in (64, 4032):
        page[off:off + 28] = bytes(28)
        struct.pack_into("<I", page, off + 4, LOW)
    page[32:60] = bytes(28)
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
    (output / "rseq_v2-report.json").write_text(json.dumps(result, indent=2) + "\n")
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

