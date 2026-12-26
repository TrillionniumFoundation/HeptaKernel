#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare descriptor publication, recycled inodes and creation modes with Linux."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar
import ctypes as C
import fcntl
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
import test_disk_init_directories as dirs
import test_disk_init_directory_statx as sx
import test_disk_init_file_modes as modes
import test_disk_init_file_lifetime as lifetime
import test_disk_init_openat2 as how
from test_disk_init_credential_guest import check
from build_disk_init_file_create import build, require

BASE, MASK, TAG, CWD = dirs.BASE, dirs.MASK, dirs.TAG, dirs.CWD
GRAPH = 70112
FLAGS = os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC | os.O_APPEND
CREAT = os.O_CREAT | os.O_TRUNC | os.O_WRONLY
CALLS = (2, 85, 257, 437)
CREATED = 122240
EXPECT_CREATED = ContextVar("expect_created", default=False)


@contextmanager
def creation_markers(enabled):
    """Scope the newer OFD creation bit to one cumulative or Linux campaign."""
    token = EXPECT_CREATED.set(enabled)
    try:
        yield
    finally:
        EXPECT_CREATED.reset(token)


def populate(ns, free=(0,), mask=0o022, pin=0):
    state = sx.Case(size=73, old=211, pin=pin).buffers()[2]
    state[:768] = bytes(768)
    ns.ctx[GRAPH:GRAPH + 9024] = state
    for slot, text in enumerate(lifetime.NAMES):
        struct.pack_into("<Q", ns.ctx, 65600 + slot * 48, slot + 1)
        lifetime.entry(ns.ctx, slot, None if slot in free else text)
    struct.pack_into("<2Q", ns.ctx, modes.MODES, 0o100777, 0o100444)
    ns.ctx[dirs.task.STATE] = dirs.task.record(mask) if mask is not None else bytes(32)


def verify(ns, nr, slot, mode, *, mask=0o022, flags=FLAGS, rc=0, sent=False,
           name=b"fresh", pos=11):
    ptr = BASE + pos
    root = MASK if name.startswith(b"/") else CWD | TAG
    if nr == 85:
        flags = CREAT
    args = {2: (ptr, TAG | flags, TAG | mode), 85: (ptr, TAG | mode, MASK),
            257: (root, ptr, TAG | flags), 437: (root, ptr, BASE + 79)}
    frame = frames.registers(TAG | nr, args[nr])
    frame[5] = 24 if nr == 437 else TAG | mode
    user = bytearray(frames.PAGE)
    user[pos:pos + len(name) + 1] = name + b"\0"
    require(len(user) == 4096, "creation frame path")
    if nr == 437:
        struct.pack_into("<3Q", user, 79, flags, mode, 0)
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(user), bytes(ctx)]
    blocks = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
              for data in roots]
    argv = [item for buf, data in zip(blocks, roots, strict=True)
            for item in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "create frame rejection")
    saved = [frame[i] for i in dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if rc == 0 or sent:
        saved[0] = 257
        saved[3] = root if nr in (257, 437) else CWD
        saved[4], saved[5], saved[8] = ptr, flags & 0x80403, 0
        struct.pack_into("<16Q", ctx, 65696, *saved)
        ctx[65824:65920] = ctx[65600:65696]
        inode, = struct.unpack_from("<Q", ctx, 65600 + slot * 48)
        component = name.lstrip(b"/")
        struct.pack_into("<QQ32s", ctx, 65824 + slot * 48, inode, len(component), component)
    if rc == 0:
        lifetime.entry(ctx, slot, component)
        if EXPECT_CREATED.get():
            struct.pack_into("<Q", ctx, CREATED, 1)
        access = (flags & 3) + 1
        struct.pack_into("<4Q", ctx, GRAPH, 1, 1, access, 0)
        struct.pack_into("<2Q", ctx, GRAPH + 256, 1, int(bool(flags & os.O_CLOEXEC)))
        struct.pack_into("<6Q", ctx, GRAPH + 384, 1, inode, 0, access, flags & os.O_APPEND, 1)
        struct.pack_into("<Q", ctx, modes.MODES + (inode - 1) * 8, 0o100000 | mode & ~mask)
        data_at = GRAPH + 768 + 4112 * (inode - 1)
        prior, = struct.unpack_from("<Q", ctx, data_at)
        struct.pack_into("<2Q4096x", ctx, data_at, prior + 1, 0)
    for i, (buf, expected) in enumerate(zip(blocks, (struct.pack("<20Q", *frame), user, ctx),
                                             strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != expected:
            at = next(j for j, (a, b) in enumerate(zip(actual, expected)) if a != b)
            raise ValueError(f"create {nr} {mode:o} mask {mask:o} slot {slot} {name!r}, "
                             f"rc {rc} root {i} byte {at} actual {actual[at]} expected {expected[at]}")
    ns.calls += 1


def host_checks(path):
    ns = sx.namespace(path)
    for mask, nr in itertools.product(range(512), CALLS):
        slot = mask % 2
        populate(ns, free=(slot,), mask=mask)
        verify(ns, nr, slot, 0o1777, mask=mask)
    for mode in range(0o2000):
        populate(ns, mask=None)
        verify(ns, CALLS[mode % 4], 0, mode)
    for length in range(1, 32):
        text = b"/" + b"z" * length
        for nr in CALLS:
            populate(ns, free=(0, 1), pin=1)
            verify(ns, nr, 1, 0o600, name=text, pos=4095 - len(text))
    for nr in CALLS:
        populate(ns, free=())
        verify(ns, nr, 0, 0o666, rc=-28)
        populate(ns, pin=1)
        verify(ns, nr, 0, 0o666, rc=-28)
        populate(ns)
        struct.pack_into("<Q", ns.ctx, GRAPH + 768, MASK)
        verify(ns, nr, 0, 0o666, rc=-75)
        populate(ns)
        verify(ns, nr, 0, 0o6777, rc=-95)
        for pos in (119040, 119047, 65647, 65695, modes.MODES + 1, GRAPH + 8992):
            populate(ns)
            ns.ctx[pos] ^= 255
            verify(ns, nr, 0, 0o600, rc=-5)
        # A descriptor allocation failure leaves the candidate unpublished.
        populate(ns)
        for fd in range(8):
            struct.pack_into("<4Q", ns.ctx, GRAPH + 32 * fd, 1, 1, 1, 0)
            struct.pack_into("<2Q", ns.ctx, GRAPH + 256 + 16 * fd, 1, 0)
        struct.pack_into("<6Q", ns.ctx, GRAPH + 384, 1, 2, 0, 1, 0, 8)
        verify(ns, nr, 0, 0o600, rc=-24, sent=True)
        populate(ns)
        struct.pack_into("<Q", ns.ctx, 65600, 2)
        struct.pack_into("<Q", ns.ctx, 65648, 1)
        verify(ns, nr, 0, 0o641)
    busy = sx.namespace(path)
    lifetime.entry(busy.ctx, 0, None)
    lifetime.entry(busy.ctx, 1, None)
    verify(busy, 85, 0, 0o777, rc=-28)
    return dict(frames=ns.calls + busy.calls, retained=lifetime.host_checks(path))


def linux_child(path):
    ns = sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        name = b"fresh"
        p = C.c_char_p(name)
        for mask in range(512):
            mode = 0o1777
            os.umask(mask)
            populate(ns, mask=mask)
            how_buf = C.create_string_buffer(struct.pack("<3Q", FLAGS, mode, 0))
            for nr, args in ((2, (p, FLAGS, mode)), (85, (p, mode)),
                             (257, (-100, p, FLAGS, mode)),
                             (437, (-100, p, C.byref(how_buf), 24))):
                fd = linux.syscall(nr, *args)
                require(fd >= 0, f"Linux {nr} failed {C.get_errno()}")
                try:
                    st = os.fstat(fd)
                    flags = CREAT if nr == 85 else FLAGS
                    require(st.st_mode == 0o100000 | mode & ~mask and st.st_size == 0
                            and st.st_nlink == 1 and os.stat(name).st_ino == st.st_ino
                            and fcntl.fcntl(fd, fcntl.F_GETFL) == 0x8000 | (flags & 0x403)
                            and fcntl.fcntl(fd, fcntl.F_GETFD) == int(bool(flags & os.O_CLOEXEC))
                            and os.write(fd, b"ok") == 2, "Linux create result")
                    verify(ns, nr, 0, mode, mask=mask)
                finally:
                    os.close(fd)
                    os.unlink(name)
        os.chdir("..")
    print(ns.calls)


def openat2_workload():
    code, expected, count = how.workload()
    changed = 2048 + 8 * 8
    require(struct.unpack_from("<q", expected, changed) == (-95,), "prior openat2 fixture")
    struct.pack_into("<q", expected, changed, -28)
    return code, expected, count


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"/other")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    for off, value in ((37, FLAGS), (45, 0o677), (53, 0)):
        struct.pack_into("<Q", page, off, value)
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, fresh, other, payload = BASE, BASE + 8, BASE + 16, BASE + 24, BASE + 37
    calls = [
        (95, (0o077,), 0o022),
        (2, (a, 0, 0), 0),
        (32, (0,), 1),
        (87, (a,), 0),
        (85, (fresh, 0o666), -28),
        (3, (0,), 0),
        (85, (fresh, 0o666), -28),
        (17, (1, BASE + 71, 6, 0), 6),
        (3, (1,), 0),
        (85 | TAG, (fresh, 0o666 | TAG), 0),
        (4, (fresh, BASE + 91), 0),
        (1, (0, b, 4), 4),
        (257, (CWD, fresh, os.O_CREAT | os.O_EXCL, 0o666), -17),
        (257, (CWD, fresh, os.O_CREAT, 0o000), 1),
        (17, (1, BASE + 251, 8, 0), 4),
        (87, (fresh,), 0),
        (87, (b,), 0),
        (437, (MASK, other, payload, 24), 2),
        (72, (2, 1, 0), 1),
        (72, (2, 3, 0), 0x8402),
        (332, (CWD, other, 0, 0x7ff, BASE + 271), 0),
        (1, (2, a, 5), 5),
        (17, (2, BASE + 541, 8, 0), 5),
        (17, (1, BASE + 563, 8, 0), 4),
        (3, (1,), 0),
        (3, (0,), 0),
        (95, (0o777,), 0o077),
        (2, (a, os.O_RDWR | os.O_CREAT, 0o777), 0),
        (1, (0, fresh, 5), 5),
        (2, (a, 0, 0), -13),
        (17, (0, BASE + 577, 8, 0), 5),
        (5, (0, BASE + 601), 0),
        (91, (0, 0o600), 0),
        (85, (a, 0), 1),
        (5, (0, BASE + 763), 0),
        (3, (1,), 0),
        (3, (0,), 0),
        (3, (2,), 0),
        (87, (a,), 0),
        (257, (CWD, b, os.O_CREAT | os.O_EXCL | 1, 0o666), 0),
        (4, (b, BASE + 921), 0),
        (3, (0,), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[71:77] = b"Alpha\n"
    page[91:235] = modes.stat(1, 0o600, 0)
    page[251:255] = page[563:567] = b"beta"
    page[271:527] = sx.statx(2, 0o100600, 0)
    page[541:546] = b"alpha"
    page[577:582] = b"fresh"
    page[601:745] = modes.stat(1, 0, 5)
    page[763:907] = modes.stat(1, 0o600, 0)
    page[921:1065] = modes.stat(1, 0, 0)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["host"] = host_checks(library)
    matches = subprocess.check_output([sys.executable, "-I", "-S", "-B", __file__,
                                       "--linux-child", library], timeout=60)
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
    (output / "file-create-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in ("--linux-child", "--linux-child-created"):
        with creation_markers(sys.argv[1] == "--linux-child-created"):
            linux_child(Path(sys.argv[2]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--compiler", type=Path, required=True)
        parser.add_argument("--disjoint", type=Path, required=True)
        parser.add_argument("--qemu", type=Path, help="also run PC and Q35")
        parser.add_argument("--output", type=Path, required=True)
        args = parser.parse_args()
        print(json.dumps(campaign(args.compiler, args.disjoint, args.qemu, args.output), sort_keys=True))
