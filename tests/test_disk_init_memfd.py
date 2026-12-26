#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise anonymous RAM files, seal state and descriptor reuse."""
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

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_file_ops_split as split
import test_disk_init_flock as flock
import test_disk_init_mknod as node
from test_disk_init_credential_guest import check
from build_disk_init_memfd import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GRAPH, STATE = create.GRAPH, 119592
ADD, GET = 1033, 1034
FLAGS = (0, 1, 2, 3, 16, 17, 18, 19)


EXPECT_SHRINK = ContextVar("expect_shrink", default=False)
EXPECT_GROW = ContextVar("expect_grow", default=False)
EXPECT_EXEC = ContextVar("expect_exec", default=False)


@contextmanager
def shrink_expectations(enabled, *, grow=False, exec_seal=False):
    token = EXPECT_SHRINK.set(enabled)
    growth = EXPECT_GROW.set(grow)
    execution = EXPECT_EXEC.set(exec_seal)
    try:
        yield
    finally:
        EXPECT_EXEC.reset(execution)
        EXPECT_GROW.reset(growth)
        EXPECT_SHRINK.reset(token)


def abi_checks(output, directory=None):
    if directory is None:
        directory = output / "native-objects"
    data = (directory / "075-usercopy-frame.o").read_bytes()
    imports = dict(split.IMPORTS, memfd_dispatch=([7, 7, 1], 1, 14, 1))
    specs = dict(imports=imports, exports=split.EXPORTS)
    linked = split.contract.linked_binding(data, output / "guest.elf", **specs)
    user = split.contract.inspect_object(data, **specs)
    provider = split.abi_records(directory / "102-file-ops.o")
    exports = {r["name"] for r in provider if r["kind"] == 2}
    require(exports == split.BOUNDARY.keys() | {"memfd_dispatch"}, "memfd export set")
    boundary = [r for r in user["records"] if r["name"] in exports]
    bindings = split.contract.bind_ordinary_providers({"records": boundary}, provider)
    require(len(bindings) == len(exports), "memfd file ABI")
    return dict(linked=linked, bindings=len(bindings), relocations=len(user["relocations"]))


def prepare(ns, slot=0, *, free=None, pin=0):
    create.populate(ns, free=(slot,) if free is None else free, mask=0o777, pin=pin)
    ns.ctx[STATE - 8:STATE + 24] = b"previous" + bytes(16) + b"adjacent"


def verify(ns, nr, args, rc, *, name=None, pos=9, inode=1, marker=None):
    frame = frames.registers(TAG | nr, args)
    page = bytearray(frames.PAGE)
    if name is not None:
        page[pos:pos + len(name) + 1] = name + b"\0"
    require(len(page) == 4096, "memfd fixture")
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [item for buf, data in zip(buffers, roots, strict=True)
            for item in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "memfd frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if nr == 319 and rc == 0:
        flags = args[1]
        struct.pack_into("<4Q", ctx, GRAPH, 1, 1, 3, 0)
        struct.pack_into("<2Q", ctx, GRAPH + 256, 1, flags & 1)
        struct.pack_into("<6Q", ctx, GRAPH + 384, 1, inode, 0, 3, 0, 1)
        base = GRAPH + 768 + 4112 * (inode - 1)
        generation, = struct.unpack_from("<Q", ctx, base)
        struct.pack_into("<2Q4096x", ctx, base, generation + 1, 0)
        mode = 0o100666 if flags & 8 else 0o100777
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * (inode - 1), mode)
        marker = 33 if flags & 8 else 1 if flags & 2 else 2
    if marker is not None:
        struct.pack_into("<Q", ctx, STATE + 8 * (inode - 1), marker)
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"{nr} {args!r} rc {rc} root {i} byte {j} actual {actual[j]} "
                             f"expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def make(ns, flags, rc=0, *, name=b"anon", pos=9, inode=1, address=None):
    ptr = BASE + pos if address is None else address
    verify(ns, 319, (ptr, TAG | flags, MASK), rc, name=name, pos=pos, inode=inode)


def seal(ns, command, bits, rc, *, fd=0, inode=1, marker=None):
    verify(ns, 72, (TAG | fd, TAG | command, TAG | bits), rc, inode=inode, marker=marker)


def host_checks(path):
    ns = create.sx.namespace(path)
    for flags, size in itertools.product(FLAGS, range(250)):
        slot = size % 2
        prepare(ns, slot)
        name = b"/" * size
        make(ns, flags, name=name, pos=4095 - size, inode=slot + 1)
        if size in (0, 1, 248, 249):
            seal(ns, GET, 0, 0 if flags & 2 else 1)
            seal(ns, ADD, 64, -22)
            shrink = bool(flags & 2) and EXPECT_SHRINK.get()
            if flags & 2:
                seal(ns, ADD, 2, 0 if shrink else -95, inode=slot + 1,
                     marker=3 if shrink else None)
                seal(ns, ADD, 1, 0, inode=slot + 1, marker=4 if shrink else 2)
            seal(ns, ADD, 1, -1)
            seal(ns, GET, 0, 3 if shrink else 1)
    prepare(ns)
    make(ns, 0, -22, name=b"x" * 250)
    for address in (0, BASE - 1, BASE + 4096, MASK):
        make(ns, 0, -14, address=address)
        make(ns, 32, -22, address=address)
    make(ns, 0, -14, name=None, address=BASE + 4095)
    for flags in (4, 8, 12, 20, 4 | (21 << 26)):
        make(ns, flags, 0 if flags == 8 and EXPECT_EXEC.get() else -95)
    for flags in (24, 31, 32, 1 << 26, 1 << 31):
        make(ns, flags, -22)
    prepare(ns, free=())
    make(ns, 0, -28)
    prepare(ns, pin=1)
    make(ns, 0, -28)
    prepare(ns, free=(0, 1), pin=1)
    make(ns, 0, inode=2)
    prepare(ns)
    node.fill_descriptors(ns)
    make(ns, 0, -24)
    seal(ns, GET, 0, -22)
    seal(ns, GET, 0, -9, fd=8)
    for index in (GRAPH, GRAPH + 384, GRAPH + 768):
        prepare(ns)
        struct.pack_into("<Q", ns.ctx, index, MASK)
        if index == GRAPH:
            struct.pack_into("<Q", ns.ctx, GRAPH + 256, MASK)
        make(ns, 0, -75)
    for index in (65647, 65695, create.modes.MODES + 1, GRAPH + 8992, STATE):
        prepare(ns)
        ns.ctx[index] ^= 255
        make(ns, 0, -5)
    prepare(ns)
    make(ns, 2)
    invalid = 33 if EXPECT_GROW.get() else 5 if EXPECT_SHRINK.get() else 3
    ns.ctx[STATE] = 65 if EXPECT_EXEC.get() else invalid
    seal(ns, GET, 0, -5)
    return dict(frames=ns.calls, mknod=node.host_checks(path), flock=flock.host_checks(path))


def linux_child(path):
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    ns = create.sx.namespace(path)
    os.umask(0o777)
    for flags, size in itertools.product(FLAGS, (0, 1, 31, 32, 128, 248, 249)):
        prepare(ns)
        name = b"/" * size
        fd = linux.syscall(319, C.c_char_p(name), flags)
        require(fd >= 0, f"Linux memfd {C.get_errno()}")
        try:
            st = os.fstat(fd)
            require((st.st_mode, st.st_size, st.st_nlink) == (0o100777, 0, 0) and
                    fcntl.fcntl(fd, 1) == flags & 1 and fcntl.fcntl(fd, 3) == 0x8002,
                    "Linux memfd mode and flags")
            make(ns, flags, name=name)
            alias = os.dup(fd)
            try:
                for command, bits in ((GET, 0), (ADD, 0), (ADD, 1), (GET, 0), (ADD, 1)):
                    try:
                        rc = fcntl.fcntl(alias if command == ADD else fd, command, bits)
                    except OSError as exc:
                        rc = -exc.errno
                    seal(ns, command, bits, rc, marker=2 if command == ADD and bits and rc == 0 else None)
                require(os.write(alias, b"ok") == 2 and os.pread(fd, 2, 0) == b"ok",
                        "Linux F_SEAL_SEAL write behavior")
            finally:
                os.close(alias)
        finally:
            os.close(fd)
    for flags, name in ((0, b"x" * 250), (24, b"a"), (32, b"a")):
        require(linux.syscall(319, C.c_char_p(name), flags) == -1
                and C.get_errno() == 22, "Linux memfd invalid input")
        make(ns, flags, -22, name=name)
    print(json.dumps(ns.calls))


def workload(*, shrink=False):
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"/other")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, fresh, other = BASE, BASE + 8, BASE + 16, BASE + 24
    calls = [
        (95, (0o777,), 0o022),
        (319, (fresh, 0), -28),
        (87, (a,), 0),
        (319 | TAG, (fresh, 3 | TAG), 0),
        (72, (0, 1, 0), 1),
        (72, (0, 3, 0), 0x8002),
        (72, (0, GET, 0), 0),
        (2, (fresh, 0, 0), -2),
        (5, (0, BASE + 71), 0),
        (32, (0,), 1),
        (72, (1, ADD, 2), 0 if shrink else -95),
        (72, (1, ADD, 1), 0),
        (72, (0, GET, 0), 3 if shrink else 1),
        (72, (0, ADD, 1), -1),
        (1, (0, b, 4), 4),
        (3, (0,), 0),
        (72, (1, GET, 0), 3 if shrink else 1),
        (17, (1, BASE + 249, 8, 0), 4),
        (319, (fresh, 0), -28),
        (87, (b,), 0),
        (319, (other, 0), 0),
        (72, (0, GET, 0), 1),
        (17, (0, BASE + 541, 8, 0), 0),
        (33, (0, 1), 1),
        (319, (fresh, 2), 2),
        (72, (2, GET, 0), 0),
        (436, (0, 2, 0), 0),
        (133, (fresh, 0o644, 0), 0),
        (4, (fresh, BASE + 581), 0),
        (90, (fresh, 0o600), 0),
        (2, (fresh, 2, 0), 0),
        (72, (0, GET, 0), -22),
        (3, (0,), 0),
        (319, (other, 3), 0),
        (72, (0, GET, 0), 0),
        (3, (0,), 0),
        (319, (other, 0), 0),
        (72, (0, GET, 0), 1),
        (3, (0,), 0),
        (319, (BASE + 4096, 0), -14),
        (319, (BASE + 4096, 24), -22),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[71:215] = create.lifetime.no_links(create.modes.stat(1, 0o777, 0))
    page[249:253] = b"beta"
    page[581:725] = create.modes.stat(1, 0, 0)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["abi"] = abi_checks(output)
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
    (output / "memfd-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
