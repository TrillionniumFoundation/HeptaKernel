#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native stream owner versus a graph model and actual Linux sendfile calls."""
import collections
import contextlib
import ctypes as C
from dataclasses import dataclass, replace
import hashlib
import itertools
import json
import mmap
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BASE, PAGE = 0x600000, 4096
LIMIT, U64 = (1 << 63) - 1, (1 << 64) - 1
TAG = 0xa1b2c3d400000000
DATA = (bytes(range(256)) * 16, bytes(reversed(range(256))) * 16)
LIBC = C.CDLL(None, use_errno=True)
LIBC.syscall.restype = C.c_long


def put(buf, at, *values):
    struct.pack_into("<" + "Q" * len(values), buf, at, *(v & U64 for v in values))


@dataclass(frozen=True)
class Case:
    count: int = 7
    x: int = 1
    y: int = 3
    offset: int | None = None
    address: int = BASE + 13
    size: int = 32
    old: int = 6
    imode: int = 1
    omode: int = 2
    append: bool = False
    same: bool = False
    shared: bool = False
    reverse: bool = False
    in_fd: int = 7
    out_fd: int = 5
    igen: int = 17
    ogen: int = 31
    version: int = 43
    pin: int = 0

    def rows(self):
        # Two aliases per description or four aliases of a single description.
        x = int(self.reverse)
        y = x if self.same or self.shared else 1 - x
        src = (1, self.igen, x, self.x, self.imode, 0, 4 if self.shared else 2)
        dst = (6, self.ogen, y, self.y, self.omode, 1024 if self.append else 0, 2)
        return src, src if self.shared else dst

    def images(self):
        src, dst = self.rows()
        inodes = [bytearray(data) for data in DATA]
        sizes = [self.old, self.old]
        sizes[src[2]] = self.size
        versions = [11, 11]
        versions[dst[2]] = self.version
        return inodes, sizes, versions

    def buffers(self):
        q = bytearray(b"\xa5" * 128)
        put(q, 0, 40)
        put(q, 24, TAG | self.out_fd, TAG | self.in_fd, 0 if self.offset is None else self.address)
        put(q, 64, self.count)
        u = bytearray(b"\x9d" * PAGE)
        if self.offset is not None and BASE <= self.address <= BASE + PAGE - 8:
            put(u, self.address - BASE, self.offset)
        return q, u, self.encode(self.rows(), self.images())

    def encode(self, rows, images):
        state = bytearray(9024)
        for row, aliases in zip(rows, ((0, 7), (1, 5))):
            slot, epoch, inode, cursor, access, flags, refs = row
            for fd in aliases:
                put(state, fd * 32, 70 + fd, slot + 1, access, 0)
                put(state, 256 + fd * 16, 70 + fd, fd & 1)
            put(state, 384 + slot * 48, epoch, inode + 1, cursor, access, flags, refs)
        data, sizes, versions = images
        for index in (0, 1):
            start = 768 + index * 4112
            put(state, start, versions[index], sizes[index])
            state[start + 16:start + 4112] = data[index]
        put(state, 8992, 3544385981132393288, 5, self.pin,
            versions[self.pin - 1] if self.pin else 0)
        return state

    def expected(self):
        q, u, state = self.buffers()
        src, dst = self.rows()
        data, sizes, versions = self.images()

        def finish(rc, exclusion=None):
            return (rc, q, u, state), exclusion

        if self.offset is not None and not BASE <= self.address <= BASE + PAGE - 8:
            return finish(-14, "fixed window")
        if self.pin and any(r[2] == self.pin - 1 and r[4] & 2 for r in (src, dst)):
            return finish(-5, "pinned writer")
        if self.in_fd not in (0, 7) or not src[4] & 1:
            return finish(-9)
        x = src[3] if self.offset is None else self.offset
        if x < 0 or x + self.count > LIMIT:
            return finish(-22)
        if self.out_fd not in (1, 5) or not dst[4] & 2:
            return finish(-9)
        y = dst[3]
        if dst[5] or y + min(self.count, 0x7ffff000) > LIMIT:
            return finish(-22)
        a, b = src[2], dst[2]
        wanted = min(self.count, max(0, sizes[a] - x))
        if not wanted:
            return finish(0)
        if y >= PAGE:
            return finish(-28, "capacity")
        n = min(wanted, PAGE - y)
        if a == b and 0 < abs(x - y) < n:
            return finish(-95, "partial same-file overlap")
        advance = self.offset is None and not self.shared
        if U64 in (dst[1], versions[b]) or (advance and src[1] == U64):
            return finish(-5, "local generation")
        chunk = data[a][x:x + n]
        if y > sizes[b]:
            data[b][sizes[b]:y] = bytes(y - sizes[b])
        data[b][y:y + n] = chunk
        versions[b] += 1
        sizes[b] = max(sizes[b], y + n)

        def moved(row, position):
            return row[0], row[1] + 1, row[2], position, *row[4:]

        dst = moved(dst, y + n)
        if self.shared:
            src = dst
        elif advance:
            src = moved(src, x + n)
        if self.offset is not None:
            put(u, self.address - BASE, x + n)
        state = self.encode((src, dst), (data, sizes, versions))
        return finish(n, "capacity" if n < wanted else None)


def linux(c, expected):
    rc, _, _, state = expected
    with contextlib.ExitStack() as scope:
        def keep(fd):
            scope.callback(os.close, fd)
            return fd

        files = [keep(os.memfd_create("sendfile")) for _ in range(2)]
        data, sizes, _ = c.images()
        for f, buf, size in zip(files, data, sizes):
            assert os.write(f, buf[:size]) == size

        def opened(row):
            mode = {1: os.O_RDONLY, 2: os.O_WRONLY, 3: os.O_RDWR}[row[4]]
            fd = keep(os.open(f"/proc/self/fd/{files[row[2]]}", mode | row[5]))
            assert os.lseek(fd, row[3], os.SEEK_SET) == row[3]
            return fd

        src, dst = c.rows()
        i = opened(src)
        o = keep(os.dup(i)) if c.shared else opened(dst)
        offset = C.c_int64(c.offset or 0)
        address = C.byref(offset) if c.offset is not None else None
        posted_in = i if c.in_fd in (0, 7) else 0xffffffff
        posted_out = o if c.out_fd in (1, 5) else 0xffffffff
        value = LIBC.syscall(40, C.c_ulong(TAG | posted_out), C.c_ulong(TAG | posted_in),
                             address, C.c_ulong(c.count))
        actual = -C.get_errno() if value == -1 else value
        assert actual == rc, ("Linux result", actual, rc, c)
        if c.offset is not None:
            assert offset.value == c.offset + max(0, rc), ("Linux offset", c)
        for row, fd in ((src, i), (dst, o)):
            cursor, = struct.unpack_from("<Q", state, 400 + row[0] * 48)
            assert os.lseek(fd, 0, os.SEEK_CUR) == cursor, ("Linux cursor", c)
        for index, fd in enumerate(files):
            at = 768 + index * 4112
            size, = struct.unpack_from("<Q", state, at + 8)
            assert os.fstat(fd).st_size == size, ("Linux size", c)
            assert os.pread(fd, PAGE, 0) == state[at + 16:at + 16 + size], ("Linux bytes", c)


def load(obj):
    lib = obj.with_suffix(".so")
    subprocess.run(["ld", "-shared", "-z", "noexecstack", "-o", lib, obj], check=True)

    def text(path):
        output = path.with_suffix(".text")
        subprocess.run(["objcopy", "-O", "binary", "-j", ".text", path, output], check=True)
        return output.read_bytes()

    fn = C.CDLL(str(lib)).f0
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_int32
    raw = text(obj)
    assert raw and raw == text(lib) == C.string_at(C.cast(fn, C.c_void_p), len(raw))
    return fn


def call(fn, buffers):
    left, right = b"L" * 64, b"R" * 64
    mem = [C.create_string_buffer(left + bytes(b) + right, len(b) + 128) for b in buffers]
    rc = fn(*(v for m, b in zip(mem, buffers) for v in (C.addressof(m) + 64, len(b))))
    assert all(m.raw[:64] == left and m.raw[-64:] == right for m in mem), "canary changed"
    return rc, *(m.raw[64:-64] for m in mem)


def cases():
    for x, y, count, offset in itertools.product(
            (0, 5, 31, 32, 4096), (0, 4, 17, 4094, 4096),
            (0, 1, 9, 4096, 2**32, LIMIT, U64), (None, 0, 7, 32, -1)):
        yield Case(x=x, y=y, count=count, offset=offset, reverse=bool(y & 1))
    for imode, omode, append, offset, count in itertools.product(
            (1, 2, 3), (1, 2, 3), (False, True), (None, 2, -1), (0, 7)):
        yield Case(imode=imode, omode=omode, append=append, offset=offset, count=count)
    for shared, x, y, offset in itertools.product(
            (False, True), (0, 3, 9), (0, 3, 9, 14, 43), (None, 0, 7, 19)):
        yield Case(same=True, shared=shared, x=x, y=y, offset=offset, imode=3, omode=3)
    for field, count, offset in itertools.product(("igen", "ogen", "version"), (0, 3), (None, 4)):
        yield replace(Case(count=count, offset=offset), **{field: U64})
    for at in (BASE - 1, BASE, BASE + 1, BASE + 4088, BASE + 4089, U64):
        yield Case(offset=0, size=4096, y=0, address=at, count=4096)
    for in_fd, out_fd, offset in itertools.product((0, 3, 8, 0xffffffff), (1, 4, 8), (None, -1)):
        yield Case(in_fd=in_fd, out_fd=out_fd, offset=offset)
    yield Case(pin=1)
    yield Case(pin=2)
    yield Case(x=1, count=1, offset=LIMIT)
    yield Case(y=LIMIT, count=1)
    yield Case(size=0, count=13)
    yield Case(offset=0, y=4095, size=1)


def guards(fn):
    def protect(at, flags):
        if LIBC.mprotect(C.c_void_p(at), PAGE, flags):
            raise OSError(C.get_errno(), "mprotect")

    # No payload pointer is valid on a shape failure.
    lengths = [128, PAGE, 9024]
    count = 0
    for root, delta in itertools.product(range(3), (-1, 1)):
        sizes = lengths.copy()
        sizes[root] += delta
        assert fn(None, sizes[0], None, sizes[1], None, sizes[2]) == -5
        count += 1
    for right, case in itertools.product((False, True), (
            Case(offset=0, size=PAGE, y=0, count=PAGE, address=BASE + PAGE - 8),
            Case(x=0, size=PAGE, y=0, count=PAGE, reverse=True),
            Case(offset=2, y=PAGE - 1, count=1, address=BASE))):
        with contextlib.ExitStack() as stack:
            args, observed = [], []
            for i, buf in enumerate(case.buffers()):
                space = ((len(buf) + PAGE - 1) // PAGE) * PAGE
                block = stack.enter_context(mmap.mmap(-1, space + PAGE * 2))
                first = C.addressof(C.c_byte.from_buffer(block))
                start = first + PAGE
                address = start + (space - len(buf) if right else 0)
                C.memset(start, 0xb7, space)
                C.memmove(address, bytes(buf), len(buf))
                protect(first, 0)
                protect(start + space, 0)
                if i == 0:
                    protect(start, mmap.PROT_READ)
                args.extend((address, len(buf)))
                observed.append((start, address - start, space))
            rc, *wanted = case.expected()[0]
            assert fn(*args) == rc
            for (ptr, pad, size), buf in zip(observed, wanted):
                assert C.string_at(ptr, size) == b"\xb7" * pad + buf + b"\xb7" * (size - pad - len(buf))
            count += 1
    return count


def regressions(fn, old):
    count = 0
    for nr, cursor, amount in itertools.product((0, 1, 2, 41, TAG | 40, U64),
                                                (0, 9, 4095), (0, 7, PAGE + 1)):
        q, u, s = Case(x=cursor, y=cursor).buffers()
        put(q, 0, nr)
        put(q, 24, 5 if nr == 1 else 7, BASE + 3, amount)
        assert call(fn, (q, u, s)) == call(old, (q, u, s))
        count += 1
    # Preserve the complete state and user page on rejected graph and pin inputs.
    for at in (8, 24, 256, 264, 432, 440, 448, 456, 464, 472, 776, 4888, 8992, 9008, 9016):
        q, u, s = Case(offset=3).buffers()
        put(s, at, U64 if at != 432 else 0)
        assert call(fn, (q, u, s)) == (-5, q, u, s), at
        count += 1
    return count


def main():
    if not __debug__ or platform.system() != "Linux" or platform.machine() != "x86_64":
        raise SystemExit("Requires Python assertions and a Linux x86-64 host")
    compiler = Path(shutil.which(sys.argv[1]) or sys.argv[1]).resolve(strict=True)
    assert hashlib.sha256(compiler.read_bytes()).hexdigest() == (
        "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54")
    owner = (ROOT / "src/x86_vfs_exec_io_syscalls.hepta").read_bytes()
    prefix = (ROOT / "src/x86_vfs_sendfile.inc.hepta").read_bytes()
    source = prefix + owner.split(b"\n", 1)[1]

    def compile_source(data):
        return subprocess.run([compiler], input=data, stdout=subprocess.PIPE, check=True,
                              env={"PATH": "", "LC_ALL": "C"}, timeout=120).stdout

    with tempfile.TemporaryDirectory() as directory:
        def link(name, data):
            obj = Path(directory) / (name + ".o")
            obj.write_bytes(data)
            return load(obj)

        subject = Path(sys.argv[2]).read_bytes()
        assert subject == compile_source(source) == compile_source(source)
        fn = link("subject", subject)
        results = collections.Counter()
        for c in cases():
            expected, why = c.expected()
            actual = call(fn, c.buffers())
            assert actual == expected, (c, actual[0], expected[0])
            if not why:
                linux(c, expected)
            results[why or "Linux matched"] += 1
        guarded = guards(fn)
        regressed = regressions(fn, link("original", compile_source(owner)))
        controls = (
            ('r10:u64 = const() {"value":64}', 'r10:u64 = const() {"value":48}', Case(count=2)),
            ('last:u64 = const() {"value":4088}', 'last:u64 = const() {"value":4087}',
             Case(offset=0, address=BASE + 4088)),
            ('select(vi,cursor,vv)', 'select(vi,vv,cursor)', Case(offset=11)),
            ('call(wu,wp,wx)', 'call(wu,wp,wp)', Case(offset=7)),
            ('call(ps,pb,before,py)', 'call(ps,pb,py,py)', Case(y=31)),
            ('call(us,usrc,up,ux)', 'call(us,usrc,up,up)', Case()),
            ('bool.and(gi,different)', 'bool.and(gi,gi)', Case(shared=True, imode=3)),
            ('bool.or(source_spent,dest_spent)', 'bool.or(source_spent,source_spent)',
             Case(ogen=U64)),
        )
        for i, (before, after, case) in enumerate(controls):
            assert prefix.count(before.encode()) == 1
            mutant = source.replace(before.encode(), after.encode(), 1)
            altered = link(f"control-{i}", compile_source(mutant))
            assert call(altered, case.buffers()) != case.expected()[0], before
        print(json.dumps(dict(host=platform.release(), sendfile=sum(results.values()),
                              comparisons=results, guarded=guarded, regressions=regressed,
                              detected=len(controls), object_sha256=hashlib.sha256(subject).hexdigest()),
                         sort_keys=True))


if __name__ == "__main__":
    main()
