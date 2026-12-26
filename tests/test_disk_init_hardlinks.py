#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check link and linkat across two live names, one inode and descriptor aliases."""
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
import test_disk_init_memfd as memfd
import test_disk_init_linkat as publication
from test_disk_init_credential_guest import check
from build_disk_init_hardlinks import build, require

BASE, MASK, TAG, CWD = create.BASE, create.MASK, create.TAG, create.CWD
EMPTY, FOLLOW = publication.EMPTY, publication.FOLLOW
NAMES = (b"alpha", b"beta")


def twice(metadata):
    result = bytearray(metadata)
    result[16] = 2
    return bytes(result)


def verify(ns, nr, rc=0, *, source=b"alpha", dest=b"alias", fd=CWD, root=CWD, flags=0,
           inode=1, slot=1, pos=79, source_ptr=None, dest_ptr=None):
    old = BASE + 11 if source_ptr is None else source_ptr
    new = BASE + pos if dest_ptr is None else dest_ptr
    page = bytearray(frames.PAGE)
    page[11:12 + len(source)] = source + b"\0"
    page[pos:pos + len(dest) + 1] = dest + b"\0"
    require(len(page) == 4096, "link fixture")
    args = (fd | TAG, old, root | TAG) if nr == 265 else (old, new, MASK)
    frame = frames.registers(TAG | nr, args)
    frame[5] = new if nr == 265 else MASK
    frame[7] = flags | TAG if nr == 265 else MASK
    ctx = bytearray(ns.ctx)
    roots = [struct.pack("<20Q", *frame), bytes(page), bytes(ctx)]
    buffers = [C.create_string_buffer(frames.CANARY + data + frames.CANARY, len(data) + 128)
               for data in roots]
    argv = [item for buf, data in zip(buffers, roots, strict=True)
            for item in (C.byref(buf, 64), len(data))]
    require(ns.fn(*argv) == 0, "link frame rejected")
    saved = [frame[i] for i in create.dirs.task.REGISTERS]
    struct.pack_into("<18Q", ctx, frames.SAVED, *saved, 1, rc & MASK)
    frame[14] = rc & MASK
    if rc == 0:
        remove = nr == 87
        identifier = 3 - inode if remove else inode
        struct.pack_into("<Q", ctx, 65600 + slot * 48, identifier)
        create.lifetime.entry(ctx, slot, None if remove else dest.lstrip(b"/"))
    for i, (buf, data) in enumerate(zip(buffers, (struct.pack("<20Q", *frame), page, ctx),
                                        strict=True)):
        require(buf.raw[:64] == buf.raw[-64:] == frames.CANARY, "canary")
        actual = buf.raw[64:-64]
        if actual != data:
            j = next(k for k, pair in enumerate(zip(actual, data)) if pair[0] != pair[1])
            raise ValueError(f"{nr} {source!r} {dest!r} rc {rc} root {i} byte {j} "
                             f"actual {actual[j]} expected {data[j]}")
    ns.ctx[:] = ctx
    ns.calls += 1


def host_checks(path):
    ns = create.sx.namespace(path)
    for nr, slot, size, remove in itertools.product((86, 265), range(2), range(1, 32), range(2)):
        create.populate(ns, free=(slot,))
        inode = 2 - slot
        name = NAMES[1 - slot]
        alias = b"x" * size
        verify(ns, nr, source=b"/" + name, dest=b"/" + alias, fd=MASK, root=MASK,
               flags=FOLLOW, inode=inode, slot=slot, pos=4094 - size)
        verify(ns, nr, -17, source=name, dest=alias)
        verify(ns, nr, -28, source=name, dest=b"full")
        create.modes.verify(ns, 90, (BASE + 11, 0o640), alias, inode=inode, mode=0o640)
        length, = struct.unpack_from("<Q", ns.ctx, create.GRAPH + 776 + 4112 * (inode - 1))
        ordinary = create.modes.stat(inode, 0o640, length)
        create.modes.verify(ns, 4, (BASE + 11, BASE + 111), name, output=111, data=twice(ordinary))
        extended = twice(create.sx.statx(inode, 0o100640, length))
        create.sx.verify(ns, alias, CWD, 0, 0x7ff, BASE + 131, 0, extended, direct=False)
        deleted, survivor = (alias, name) if remove == slot else (name, alias)
        verify(ns, 87, source=deleted, slot=remove, inode=inode)
        create.modes.verify(ns, 4, (BASE + 11, BASE + 111), survivor, output=111, data=ordinary)
    for nr in (86, 265):
        create.populate(ns, free=())
        verify(ns, nr, -28)
        verify(ns, nr, -17, dest=b"beta")
        create.populate(ns, free=(1,), pin=2)
        verify(ns, nr, -28)
        create.populate(ns, free=(1,))
        for name, error in ((b"", -2), (b"unknown", -2), (b".", -1),
                            (b"dir0", -1), (b"x" * 32, -36), (b"a/b", -95)):
            verify(ns, nr, error, source=name)
        for at in (0, BASE - 1, BASE + 4096, MASK):
            verify(ns, nr, -14, source_ptr=at)
            verify(ns, nr, -14, dest_ptr=at)
        for index in (65647, 65695, create.modes.MODES + 1, create.GRAPH + 8992):
            create.populate(ns, free=(1,))
            ns.ctx[index] ^= 255
            verify(ns, nr, -5)
    create.populate(ns, free=(1,))
    verify(ns, 265, -22, flags=512)
    verify(ns, 265, -9, fd=MASK)
    verify(ns, 265, -9, root=MASK)
    return dict(frames=ns.calls, retained=publication.host_checks(path, hardlinks=True))


def linux_child(path):
    ns = create.sx.namespace(path)
    linux = C.CDLL(None, use_errno=True)
    linux.syscall.restype = C.c_long
    with tempfile.TemporaryDirectory() as root:
        os.chdir(root)
        for nr, size, slot in itertools.product((86, 265), range(1, 32), range(2)):
            create.populate(ns, free=(slot,))
            inode = 2 - slot
            name = NAMES[1 - slot]
            alias = b"z" * size
            fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, b"test")
                source, target = C.c_char_p(name), C.c_char_p(alias)
                args = (source, target) if nr == 86 else (-100, source, -100, target, FOLLOW)
                require(linux.syscall(nr, *args) == 0, f"Linux link {C.get_errno()}")
                verify(ns, nr, source=name, dest=alias, flags=FOLLOW, slot=slot, inode=inode)
                require(linux.syscall(nr, *args) == -1 and C.get_errno() == 17, "Linux collision")
                verify(ns, nr, -17, source=name, dest=alias, flags=FOLLOW)
                st = os.fstat(fd)
                require(st.st_nlink == 2 and st.st_ino == os.stat(alias).st_ino,
                        "Linux inode identity")
                os.chmod(alias, 0o640)
                require(os.stat(name).st_mode == 0o100640 and Path(alias.decode()).read_bytes() == b"test",
                        "Linux shared data")
                os.unlink(name)
                verify(ns, 87, source=name, inode=inode, slot=1 - slot)
                require(os.stat(alias).st_nlink == 1, "Linux link retirement")
                os.unlink(alias)
            finally:
                os.close(fd)
    print(json.dumps(ns.calls))


def workload():
    code = ["cld", "movl $4096, %ecx", "movl $0x600000, %edi", "movb $0xa5, %al",
            "rep stosb"]
    page = bytearray(frames.PAGE)
    for off, text in ((0, b"alpha"), (8, b"beta"), (16, b"fresh"), (24, b"/other"),
                      (32, b"."), (40, b"")):
        page[off:off + 8] = text.ljust(8, b"\0")
        value = int.from_bytes(page[off:off + 8], "little")
        code.extend([f"movabs ${value:#x}, %rax", f"movq %rax, {BASE + off:#x}"])
    a, b, fresh, other, dot, empty = (BASE + n for n in (0, 8, 16, 24, 32, 40))
    calls = [
        (86, (a, fresh), -28),
        (87, (b,), 0),
        (86 | TAG, (a, fresh), 0),
        (4, (fresh, BASE + 71), 0),
        (2, (fresh, 2, 0), 0),
        (2, (a, 0, 0), 1),
        (1, (0, b, 4), 4),
        (17, (1, BASE + 249, 6, 0), 6),
        (90, (fresh, 0o640), 0),
        (5, (1, BASE + 271), 0),
        (332, (CWD, a, 0, 0x7ff, BASE + 421), 0),
        (82, (a, fresh), 0),
        (86, (fresh, other), -28),
        (133, (other, 0o600, 0), -28),
        (319, (fresh, 0), -28),
        (87, (a,), 0),
        (5, (1, BASE + 691), 0),
        (265, (0, empty, MASK, other, EMPTY), 0),
        (76, (other, 3), 0),
        (5, (1, BASE + 841), 0),
        (17, (1, BASE + 991, 6, 0), 3),
        (436, (0, 1, 0), 0),
        (87, (other,), 0),
        (265, (CWD, fresh, CWD, b, FOLLOW), 0),
        (2, (b, 0, 0), 0),
        (17, (0, BASE + 1001, 6, 0), 3),
        (87, (fresh,), 0),
        (5, (0, BASE + 1011), 0),
        (133, (a, 0o600, 0), 0),
        (4, (a, BASE + 1161), 0),
        (87, (b,), 0),
        (5, (0, BASE + 1311), 0),
        (3, (0,), 0),
        (86, (dot, fresh), -1),
        (265, (CWD, fresh, CWD, b, 0), -2),
    ]
    for i, (nr, args, result) in enumerate(calls):
        for reg, value in zip(("rax", "rdi", "rsi", "rdx", "r10", "r8"), (nr, *args)):
            code.append(f"movabs ${value:#x}, %{reg}")
        at = 2048 + 8 * i
        code.extend(["syscall", f"movq %rax, {BASE + at:#x}"])
        struct.pack_into("<q", page, at, result)
    page[71:215] = twice(create.modes.stat(1, 0o600, 222))
    page[249:255] = b"betaa\n"
    page[271:415] = twice(create.modes.stat(1, 0o640, 222))
    page[421:677] = twice(create.sx.statx(1, 0o100640, 222))
    page[691:835] = create.modes.stat(1, 0o640, 222)
    page[841:985] = twice(create.modes.stat(1, 0o640, 3))
    page[991:994] = page[1001:1004] = b"bet"
    page[1011:1155] = create.modes.stat(1, 0o640, 3)
    page[1161:1305] = create.modes.stat(2, 0o600, 0)
    page[1311:1455] = create.lifetime.no_links(create.modes.stat(1, 0o640, 3))
    code.extend(["movl $60, %eax", "movl $42, %edi", "syscall", "ud2"])
    return "\n".join(code) + "\n", page, len(calls)


def campaign(compiler, disjoint, qemu, output):
    output = output.resolve()
    result = build(compiler, disjoint, output)
    library = output / "providers.so"
    result["abi"] = memfd.abi_checks(output)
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
    (output / "hardlinks-report.json").write_text(json.dumps(result, indent=2) + "\n")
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
