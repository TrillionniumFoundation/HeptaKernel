#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check mknod and mknodat in the RAM namespace with a Linux oracle."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import itertools
import json
import os
from pathlib import Path
import resource
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_query_guest as guest
import test_disk_init_credential_queries as frames
import test_disk_init_file_create as create
import test_disk_init_file_ops_split as split
from test_disk_init_credential_guest import check
from build_disk_init_mknod import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
GRAPH = create.GRAPH
CALLS = (133, 259)


def verify(ns, nr, mode, result=0, *, slot=0, mask=0o022, name=b"fresh", pos=11,
           root=CWD, address=None):
    ptr = BASE + pos if address is None else address
    args = (ptr, mode | TAG, MASK) if nr == 133 else (root | TAG, ptr, mode | TAG)
    frame = frames.registers(TAG | nr, args)
    frame[5] = MASK
    user = bytearray(frames.PAGE)
    user[pos:pos + len(name) + 1] = name + b"\0"
    require(len(user) == 4096, "mknod pathname fixture")
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(user), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [item for buf, data in zip(buffers, roots, strict=True)
            for item in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "mknod frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, result & MASK)
    frame[14] = result & MASK
    if result == 0:
        inode, = struct.unpack_from("<Q", ctx, 65600 + slot * 48)
        component = name.lstrip(b"/")
        for at in (65600, 65824):
            struct.pack_into("<QQ32s", ctx, at + slot * 48, inode, len(component), component)
        effective = 0o100000 | (mode & 0o1777 & ~mask)
        struct.pack_into("<Q", ctx, create.modes.MODES + 8 * (inode - 1), effective)
        base = GRAPH + 768 + 4112 * (inode - 1)
        generation, = struct.unpack_from("<Q", ctx, base)
        struct.pack_into("<2Q4096x", ctx, base, generation + 1, 0)
    expected = (struct.pack("<20Q", *frame), user, ctx)
    for i, (buf, data) in enumerate(zip(buffers, expected, strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"{nr} {name!r} mode {mode:o} expected {result} root {i} "
                             f"byte {j} actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def fill_descriptors(ns):
    for fd in range(8):
        struct.pack_into("<4Q", ns.ctx, GRAPH + 32 * fd, 1, 1, 1, 0)
        struct.pack_into("<2Q", ns.ctx, GRAPH + 256 + 16 * fd, 1, 0)
    struct.pack_into("<6Q", ns.ctx, GRAPH + 384, 1, 2, 0, 1, 0, 8)


def host_checks(path):
    ns = create.sx.namespace(path)
    for mask, nr in itertools.product(range(512), CALLS):
        slot = mask % 2
        create.populate(ns, free=(slot,), mask=mask)
        verify(ns, nr, 0o101777, slot=slot, mask=mask)
        verify(ns, nr, 0o600, -17)
    for mode in range(0o2000):
        create.populate(ns, mask=None)
        verify(ns, CALLS[mode % 2], mode)
    for nr in CALLS:
        for length in range(1, 32):
            create.populate(ns, free=(0, 1), pin=1)
            name = b"/" + b"z" * length
            verify(ns, nr, 0o600, slot=1, name=name, root=MASK, pos=4095 - len(name))
        create.populate(ns)
        fill_descriptors(ns)
        verify(ns, nr, 0o640)
        verify(ns, 259, 0o600, -20, root=0)
        create.populate(ns, free=())
        verify(ns, nr, 0o666, -28)
        create.populate(ns, pin=1)
        verify(ns, nr, 0o666, -28)
        create.populate(ns)
        struct.pack_into("<Q", ns.ctx, GRAPH + 768, MASK)
        verify(ns, nr, 0o666, -75)
        create.populate(ns)
        for name, rc in ((b"", -2), (b"x" * 32, -36), (b"beta", -17), (b"a/b", -95)):
            verify(ns, nr, 0o600, rc, name=name)
        for address in (0, BASE - 1, BASE + 4096, MASK):
            verify(ns, nr, 0o600, -14, address=address)
        for kind, rc in ((0o040000, -1), (0o120000, -22), (0o160000, -22),
                         (0o010000, -95), (0o020000, -95), (0o060000, -95),
                         (0o140000, -95), (0o6000, -95)):
            verify(ns, nr, kind | 0o600, rc)
        for pos in (119040, 119047, 65647, 65695, create.modes.MODES + 1, GRAPH + 8992):
            create.populate(ns)
            ns.ctx[pos] ^= 255
            verify(ns, nr, 0o600, -5)
        create.populate(ns)
        struct.pack_into("<Q", ns.ctx, 65600, 2)
        struct.pack_into("<Q", ns.ctx, 65648, 1)
        verify(ns, nr, 0o641)
    create.populate(ns)
    verify(ns, 259, 0o666, -9, root=MASK)
    return dict(frames=ns.calls, retained=create.host_checks(path))


def linux_child(path):
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    ns = create.sx.namespace(path)
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        p = C.c_char_p(b"fresh")
        for nr, mask in itertools.product(CALLS, range(512)):
            create.populate(ns, mask=mask)
            os.umask(mask)
            mode = 0o101777 if mask % 2 else 0o1777
            args = (p, mode, -1) if nr == 133 else (-100, p, mode, -1)
            require(linux.syscall(nr, *args) == 0, f"Linux mknod {C.get_errno()}")
            st = os.stat(b"fresh")
            require(st.st_mode == (0o100000 | mode & ~mask)
                    and st.st_nlink == 1 and st.st_size == 0, "Linux mknod result")
            verify(ns, nr, mode, mask=mask)
            require(linux.syscall(nr, *args) == -1 and C.get_errno() == 17, "exclusive")
            verify(ns, nr, mode, -17)
            os.unlink(b"fresh")
        os.umask(0o022)
        for nr in CALLS:
            create.populate(ns)
            fill_descriptors(ns)
            limit = resource.getrlimit(resource.RLIMIT_NOFILE)
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (0, limit[1]))
                args = (p, 0o644, 0) if nr == 133 else (-100, p, 0o644, 0)
                require(linux.syscall(nr, *args) == 0, "Linux mknod with no fd slots")
            finally:
                resource.setrlimit(resource.RLIMIT_NOFILE, limit)
            verify(ns, nr, 0o644)
            os.unlink(b"fresh")
            for kind, rc in ((0o040000, -1), (0o120000, -22)):
                args = (p, kind, 0) if nr == 133 else (-100, p, kind, 0)
                require(linux.syscall(nr, *args) == -1 and C.get_errno() == -rc, "type")
                verify(ns, nr, kind, rc)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"/other")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, fresh, other = BASE, BASE + 8, BASE + 16, BASE + 24
    calls = [
        (95, (0o077,), 0o022),
        (133, (a, 0o666, 0), -17),
        (259, (CWD, fresh, 0o666, 0), -28),
        (2, (b, 0, 0), 0),
        (259, (0, fresh, 0o666, 0), -20),
        (87, (a,), 0),
        *((32, (0,), i) for i in range(1, 8)),
        (133 | TAG, (fresh, 0o100666 | TAG, MASK), 0),
        (4, (fresh, BASE + 71), 0),
        (2, (fresh, 0, 0), -24),
        (436, (0, 7, 0), 0),
        (2, (fresh, 2, 0), 0),
        (17, (0, BASE + 239, 8, 0), 0),
        (1, (0, b, 4), 4),
        (87, (fresh,), 0),
        (259, (MASK, other, 0o666, 0), -28),
        (17, (0, BASE + 249, 8, 0), 4),
        (3, (0,), 0),
        (259 | TAG, (MASK, other, 0o666 | TAG, MASK), 0),
        (332, (CWD, other, 0, 0x7ff, BASE + 271), 0),
        (133, (other, 0o600, 0), -17),
        (2, (other, 0, 0), 0),
        (17, (0, BASE + 541, 8, 0), 0),
        (3, (0,), 0),
        (87, (b,), 0),
        (259, (MASK, fresh, 0o644, 0), -9),
        (133, (fresh, 0o040600, 0), -1),
        (133, (fresh, 0o120600, 0), -22),
        (133, (fresh, 0o010600, 0), -95),
        (95, (0o777,), 0o077),
        (259, (CWD, fresh, 0o777, 0), 0),
        (2, (fresh, 0, 0), -13),
        (4, (fresh, BASE + 581), 0),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[71:215] = create.modes.stat(1, 0o600, 0)
    page[249:253] = b"beta"
    page[271:527] = create.sx.statx(1, 0o100600, 0)
    page[581:725] = create.modes.stat(2, 0, 0)
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["abi"] = split.abi_checks(output)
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
    (output / "mknod-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
