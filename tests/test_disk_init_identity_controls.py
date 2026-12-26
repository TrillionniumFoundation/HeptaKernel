#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check Linux ID transition permissions and the irreversible no_new_privs bit."""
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
import test_disk_init_memfd_write as writes
import test_disk_init_capabilities as caps
import test_disk_init_metadata_route as route
from test_disk_init_credential_guest import check
from build_disk_init_identity_controls import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
ONE, TWO, THREE, FS = (105, 106), (113, 114), (117, 119), (122, 123)
GROUPS, PRCTL, SET, GET = 116, 157, 38, 39
LOW, FLAG = 0xffffffff, 122400
DIRECT = {*caps.DIRECT, *ONE, *TWO, *THREE, *FS, GROUPS}
OPTIONS = {*caps.OPTIONS, SET, GET}
abi_checks = writes.abi_checks


def setup(ns, initial):
    ns.ctx[FLAG - 8:FLAG + 16] = b"previous" + struct.pack("<Q", initial) + b"adjacent"


def verify(ns, nr, args, rc):
    frame = frames.registers(TAG | nr, args[:3])
    for i, value in zip((5, 7, 6), args[3:]):
        frame[i] = value
    ctx = bytearray(ns.ctx)
    status, raw, page, result = frames.invoke(ns.fn, frame, bytes(ctx))
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if nr == PRCTL and args[0] & LOW == SET and rc == 0:
        struct.pack_into("<Q", ctx, FLAG, 1)
    require(status == 0 and raw == struct.pack("<20Q", *frame) and page == frames.PAGE
            and result == ctx, f"identity {nr} {args} expected {rc} got {struct.unpack_from('<q', raw, 112)[0]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def cases(values):
    for a, b, c in itertools.product(values, repeat=3):
        args = tuple(TAG | v for v in (a, b, c))
        for nr in ONE:
            yield nr, args, -22 if a == LOW else -1 if a else 0
        for nr in TWO:
            yield nr, args, 0 if a in (0, LOW) and b in (0, LOW) else -1
        for nr in THREE:
            yield nr, args, 0 if {a, b, c} <= {0, LOW} else -1
        for nr in FS:
            yield nr, args, 0
        yield GROUPS, args, -1


def invalid_controls():
    for op, value in ((SET, 1), (GET, 0)):
        for i, bad in itertools.product(range(1, 5), (0, 1, 2, 1 << 32, (1 << 32) | 1, MASK)):
            args = [op | TAG, value, 0, 0, 0, MASK]
            if bad != args[i]:
                args[i] = bad
                yield tuple(args)


def host_checks(library):
    ns = create.sx.namespace(library)
    setup(ns, 1)
    for nr, args, rc in cases((0, 1, 2, 65535, 0x7fffffff, 0x80000000, LOW - 1, LOW)):
        verify(ns, nr, args, rc)
    for initial in (0, 1, 2, MASK):
        setup(ns, initial)
        for args in invalid_controls():
            verify(ns, PRCTL, args, -22)
        for option in (GET, SET, GET, SET, GET):
            old, = struct.unpack_from("<Q", ns.ctx, FLAG)
            want = -5 if old > 1 else old if option == GET else 0
            verify(ns, PRCTL, (TAG | option, int(option == SET), 0, 0, 0, MASK), want)
    return dict(frames=ns.calls)


def linux_child(path):
    sys.stdout.flush()
    pid = os.fork()
    if pid:
        _, status = os.waitpid(pid, 0)
        require(os.waitstatus_to_exitcode(status) == 0, "Linux identity child")
        return
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long

    def raw(nr, args):
        result = linux.syscall(nr, *map(C.c_ulong, args))
        return -C.get_errno() if result == -1 else result

    head = C.create_string_buffer(struct.pack("<Ii", caps.V3, 0))
    sets = C.create_string_buffer(24)
    require(raw(caps.GET, (C.addressof(head), C.addressof(sets))) == 0 and sets.raw == bytes(24),
            "Linux child must have empty capability sets")
    uid, gid = os.getuid(), os.getgid()
    groups = os.getgroups()
    require(os.getresuid() == (uid,) * 3 and os.getresgid() == (gid,) * 3, "unequal IDs")
    initial = raw(PRCTL, (GET, 0, 0, 0, 0))
    require(initial in (0, 1), "Linux no_new_privs state")
    setup(ns, initial)
    for nr, args, expected in cases((0, 1, LOW)):
        # Map current and foreign IDs to equivalents in the Linux child.
        own = uid if nr in (105, 113, 117, 122) else gid
        mapping = {0: own, 1: 2 if own == 1 else 1, LOW: LOW}
        native = args if nr == GROUPS else tuple(TAG | mapping[x & LOW] for x in args)
        rc = raw(nr, native)
        if nr in FS:
            require(rc == own, "previous Linux filesystem ID")
            rc = 0
        require(rc == expected, f"Linux transition {nr} {native} returned {rc}")
        verify(ns, nr, args, rc)
    for op in (GET, SET, GET, SET, GET):
        for args in invalid_controls():
            verify(ns, PRCTL, args, raw(PRCTL, args))
        args = (TAG | op, int(op == SET), 0, 0, 0, MASK)
        verify(ns, PRCTL, args, raw(PRCTL, args))
    require(raw(PRCTL, (GET, 0, 0, 0, 0)) == 1 and os.getresuid() == (uid,) * 3
            and os.getresgid() == (gid,) * 3 and os.getgroups() == groups, "Linux task state")
    print(json.dumps(ns.calls), flush=True)
    os._exit(0)


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    calls = [(PRCTL, (GET, 0, 0, 0, 0), 0), (PRCTL, (SET, 1, 0, 0, TAG), -22)]
    for simple, pair, triple, fs in zip(ONE, TWO, THREE, FS, strict=True):
        calls.extend([
            (simple, (TAG,), 0), (simple, (LOW,), -22), (simple, (1,), -1),
            (pair, (MASK, 0), 0), (pair, (1, LOW), -1), (pair, (0, 7), -1),
            (triple, (TAG, MASK, LOW), 0), (triple, (LOW, 0, TAG | 1), -1),
            (fs, (1,), 0), (fs, (LOW,), 0),
        ])
    calls.extend([
        (GROUPS, (0, 0), -1), (GROUPS, (LOW, MASK), -1),
        (115, (1, BASE + 819), 0),
        (PRCTL, (GET, 0, 0, 0, 0), 0), (PRCTL, (TAG | SET, 1, 0, 0, 0, MASK), 0),
        (PRCTL, (GET, 0, 0, 0, 0), 1), (PRCTL, (SET, 0, 0, 0, 0), -22),
        (PRCTL, (SET, 1, 0, 0, 0), 0), (PRCTL, (GET, 1, 0, 0, 0), -22),
        (118, (BASE + 101, BASE + 105, BASE + 109), 0),
        (120, (BASE + 113, BASE + 117, BASE + 121), 0),
        (PRCTL, (GET, 0, 0, 0, 0), 1),
    ])
    page[101:125] = bytes(24)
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
    result["selector"] = route.selector_checks(library, extra=DIRECT, prctl=OPTIONS)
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
    (output / "identity-controls-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
