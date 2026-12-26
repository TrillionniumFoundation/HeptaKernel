#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare Linux mount masks, prefixes and string offsets."""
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
import test_disk_init_accounting_ops as tasks
import test_disk_init_listmount as mounts
from test_disk_init_credential_guest import check
from build_disk_init_statmount import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
NUMBER, MOUNT, SUPPORTED = 457, mounts.MOUNT, 0x107f
DIRECT = {*mounts.DIRECT, NUMBER}
LOCAL = {*mounts.LOCAL, NUMBER}
OPTIONS = mounts.OPTIONS
abi_checks = mounts.abi_checks


def selector_checks(library):
    return tasks.selector_checks(library, direct=DIRECT, local=LOCAL, options=OPTIONS)


def guest_mount(mount_ns=1):
    header = bytearray(512)
    struct.pack_into("<IIQ", header, 16, 0, 1, 0x484b4653)
    struct.pack_into("<QQIIQQ", header, 40, MOUNT, MOUNT, 1, 1, 0, 1 << 18)
    struct.pack_into("<Q", header, 112, mount_ns)
    struct.pack_into("<Q", header, 144, SUPPORTED)
    return header, {32: b"hkfs", 8: b"/", 16: b"/"}


def record(mask, length, snapshot):
    baseline, strings = snapshot
    header = bytearray(512)
    fields = mask & SUPPORTED
    for bit, start, end in ((1, 16, 36), (2, 40, 96), (4, 96, 104),
                            (64, 112, 120), (4096, 144, 152)):
        if fields & bit:
            header[start:end] = baseline[start:end]
    trailer = bytearray()
    for bit, location in ((32, 36), (8, 104), (16, 108)):
        if fields & bit:
            if not trailer:
                trailer.append(0)
            struct.pack_into("<I", header, location, len(trailer))
            trailer.extend(strings[bit] + bytes(1))
    actual = min(length, 512) + len(trailer)
    if actual > length:
        return None
    struct.pack_into("<IIQ", header, 0, actual, 0, fields)
    return header[:512 if trailer else actual] + trailer


def verify(ns, *, src=BASE + 11, dst=BASE + 803, size=32, identity=MOUNT,
           fields=SUPPORTED, length=640, flags=0, fd=0, namespace=0, extra=0, linux=None,
           mount_ns=1):
    nr = NUMBER
    args = (src, dst, length, TAG | flags)
    page = bytearray(frames.PAGE)
    mounts.request(page, src, size, fd, identity, fields, namespace, extra)
    expected = page.copy()
    if 24 <= size < 32:
        namespace &= (1 << (8 * (size - 24))) - 1
    data = record(fields, length, guest_mount(mount_ns))
    if flags > 1:
        rc = -22
    elif not BASE <= src <= BASE + 4092:
        rc = -14
    elif size > 4096:
        rc = -7
    elif size < 24:
        rc = -22
    elif src + size > BASE + 4096:
        rc = -14
    elif size > 32 and extra:
        rc = -7
    elif flags and (identity or namespace):
        rc = -22
    elif not flags and (identity < MOUNT or (fd and namespace)):
        rc = -22
    elif flags and fd not in (0, 1, 5, 7):
        rc = -9
    elif not flags and fd:
        rc = -22 if fd in (1, 5, 7) else -9
    elif namespace not in (0, mount_ns):
        rc = -2
    elif dst + length > 1 << 47:
        rc = -14
    elif fields & 56 and length <= 512:
        rc = -75
    elif not flags and identity != MOUNT:
        rc = -2
    elif data is None:
        rc = -75
    elif data and not BASE <= dst <= BASE + 4096 - len(data):
        rc = -14
    else:
        rc = 0
        if data:
            at = dst - BASE
            expected[at:at + len(data)] = data
    if linux:
        libc, live, mount_id, snapshot = linux
        header = bytearray(4096)
        real_fd = live if fd == 7 else fd
        real_id = mount_id if identity == MOUNT else identity
        mounts.request(header, BASE, size, real_fd, real_id, fields, namespace, extra)
        request = C.create_string_buffer(bytes(header), 4096)
        output = C.create_string_buffer(bytes(page), 4096)
        addr = dst if dst in (0, MASK) else C.addressof(output) + dst - BASE
        require(dst in (0, MASK) or BASE <= dst <= BASE + 4096 - length, "Linux buffer")
        call = (C.addressof(request), addr, length, TAG | flags)
        value = libc.syscall(NUMBER, *(C.c_ulong(q) for q in call))
        got = -C.get_errno() if value == -1 else value
        host = page.copy()
        if not rc:
            result = record(fields, length, snapshot)
            require(result is not None, "host mount record too long")
            if result:
                at = dst - BASE
                host[at:at + len(result)] = result
        require(got == rc and output.raw == host,
                f"Linux statmount {args} mask {fields} fd {fd} id {identity} "
                f"got {got} expected {rc}")
    frame = frames.registers(TAG | nr, args[:3])
    frame[5] = args[3]
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [part for buf, data in zip(buffers, roots, strict=True)
            for part in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "statmount frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), expected, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"statmount {nr} {args} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(library, *, mount_ns=1):
    ns = create.sx.namespace(library)
    for fields, length in itertools.product(range(128), (0, 511, 512, *range(513, 524))):
        verify(ns, mount_ns=mount_ns, fields=fields, length=length)
    for length in range(513):
        verify(ns, mount_ns=mount_ns, fields=0x1047, length=length)
    for pos in range(4097):
        verify(ns, mount_ns=mount_ns, dst=BASE + pos)
    identities = (0, 1, 2) if mount_ns == 1 else (0, 1, 2, mount_ns)
    for fd, flags, identity, namespace in itertools.product(
            (0, 1, 2, 5, 7, 8), (0, 1, 2), (0, 1, MOUNT, MOUNT + 1), identities):
        verify(ns, mount_ns=mount_ns, fd=fd, flags=flags, identity=identity, namespace=namespace)
    for size in (0, 23, 24, 27, 32, 33, 64, 4097):
        verify(ns, mount_ns=mount_ns, size=size, extra=7)
    verify(ns, mount_ns=mount_ns, src=MASK)
    verify(ns, mount_ns=mount_ns, fields=MASK, dst=BASE + 11)
    return dict(frames=ns.calls)


def linux_child(path, *, mount_ns=1):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with open(__file__, "rb") as sample:
        fd = sample.fileno()
        req = C.create_string_buffer(struct.pack("<IIQQQ", 32, fd, 0, SUPPORTED, 0))
        out = C.create_string_buffer(4096)
        require(linux.syscall(NUMBER, C.byref(req), C.byref(out), C.c_ulong(4096), 1) == 0,
                "Linux statmount by fd unavailable")
        raw = out.raw
        total, _, returned, major, minor = struct.unpack_from("<IIQII", raw)
        device = os.fstat(fd).st_dev
        require(512 < total <= 4096 and returned == SUPPORTED and
                (major, minor) == (os.major(device), os.minor(device)), "Linux superblock")
        mount_id, = struct.unpack_from("<Q", raw, 40)
        supported, = struct.unpack_from("<Q", raw, 144)
        require(mount_id >= MOUNT and supported & SUPPORTED == SUPPORTED, "Linux mount fields")
        strings = {}
        for bit, at in ((32, 36), (8, 104), (16, 108)):
            index, = struct.unpack_from("<I", raw, at)
            require(0 < index < total - 512, "Linux string offset")
            strings[bit] = raw[512 + index:total].split(bytes(1), 1)[0]
        target = linux, fd, mount_id, (raw[:512], strings)
        for flags in (0, 1):
            key = dict(flags=flags, fd=7 if flags else 0, identity=0 if flags else MOUNT)
            for mask in range(128):
                verify(ns, mount_ns=mount_ns, **key, fields=mask, length=2048, linux=target)
            for length in (0, 1, 4, 7, 8, 15, 16, 43, 113, 149, 511, 512):
                verify(ns, mount_ns=mount_ns, **key, fields=0x1047, length=length, linux=target)
                verify(ns, mount_ns=mount_ns, **key, fields=32, length=length, linux=target)
            for size in (0, 23, 24, 25, 31, 32, 33, 64, 4097):
                verify(ns, mount_ns=mount_ns, **key, size=size, length=2048, linux=target)
        for item in (dict(identity=1), dict(identity=MASK), dict(flags=2), dict(flags=1),
                     dict(flags=1, fd=0xffffffff, identity=0), dict(fd=0xffffffff),
                     dict(dst=MASK), dict(size=33, extra=1)):
            verify(ns, mount_ns=mount_ns, linux=target, **item)
    print(json.dumps(ns.calls))


def workload(*, mount_ns=1):
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    headers = ((0, MOUNT, SUPPORTED), (0, MOUNT, 0x1047), (0, MOUNT, 32),
               (0, MOUNT + 1, 1), (0, 0, 0x107f), (1, 0, 1), (0, 0, 1))
    addresses = []
    for i, (fd, identity, mask) in enumerate(headers):
        at = 3 + 32 * i
        addresses.append(BASE + at)
        mounts.request(page, BASE + at, 32, fd, identity, mask, 0, 0)
        for j in range(4):
            value, = struct.unpack_from("<Q", page, at + j * 8)
            code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + at + j*8:#x}"])
    page[240:248] = b"alpha" + bytes(3)
    name = int.from_bytes(page[240:248], "little")
    code.extend([f"movabs ${name:#x}, %rax", f"movq %rax, {BASE + 240:#x}"])
    full, plain, fs, missing, byfd, badfd, invalid = addresses
    calls = [
        (NUMBER | TAG, (full, BASE + 301, 522, TAG), 0),
        (NUMBER, (full, BASE + 2400, 521, 0), -75), (NUMBER, (fs, BASE + 2400, 512, 0), -75),
        (NUMBER, (fs, BASE + 861, 518, 0), 0), (NUMBER, (plain, BASE + 1401, 71, 0), 0),
        (NUMBER, (plain, 0, 0, 0), 0), (NUMBER, (missing, 0, 0, 0), -2),
        (NUMBER, (invalid, BASE + 2500, 512, 0), -22), (NUMBER, (MASK, 0, 0, 0), -14),
        (NUMBER, (full, BASE + 2400, 600, 1), -22), (2, (BASE + 240, 2, 0), 0),
        (NUMBER, (byfd, BASE + 2601, 768, 1), 0), (NUMBER, (badfd, BASE + 3300, 512, 1), -9),
        (NUMBER, (plain, BASE + 3584, 512, 0), 0), (3, (0,), 0),
        (NUMBER, (byfd, 0, 512, 1), -9),
    ]
    for pos, mask, length in ((301, SUPPORTED, 522), (861, 32, 518), (1401, 0x1047, 71),
                              (2601, SUPPORTED, 768), (3584, 0x1047, 512)):
        content = record(mask, length, guest_mount(mount_ns))
        page[pos:pos + len(content)] = content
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
    (output / "statmount-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in ("--linux-child", "--linux-child-init"):
        linux_child(Path(sys.argv[2]), mount_ns=8 if sys.argv[1] == "--linux-child-init" else 1)
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--compiler", type=Path, required=True)
        parser.add_argument("--disjoint", type=Path, required=True)
        parser.add_argument("--qemu", type=Path, help="also run PC and Q35")
        parser.add_argument("--output", type=Path, required=True)
        args = parser.parse_args()
        print(json.dumps(campaign(args.compiler, args.disjoint, args.qemu, args.output), sort_keys=True))
