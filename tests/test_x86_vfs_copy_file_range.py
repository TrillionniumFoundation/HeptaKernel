#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check syscall 326, including both offset stores and shared descriptions."""
import collections
import contextlib
import ctypes as C
from dataclasses import dataclass, replace
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import test_x86_vfs_sendfile as stream
from test_x86_vfs_sendfile import BASE, LIMIT, PAGE, U64, LIBC, TAG, put, call


@dataclass(frozen=True)
class Range(stream.Case):
    dest: int | None = None
    destination: int = BASE + 43
    flags: int = 0

    def buffers(self):
        q, u, s = super().buffers()
        put(q, 0, 326)
        put(q, 24, TAG | self.in_fd, 0 if self.offset is None else self.address,
            TAG | self.out_fd, self.count, TAG | self.flags,
            0 if self.dest is None else self.destination)
        if self.dest is not None and BASE <= self.destination <= BASE + PAGE - 8:
            put(u, self.destination - BASE, self.dest)
        return q, u, s

    def expected(self):
        q, u, state = self.buffers()
        src, dst = self.rows()
        data, sizes, versions = self.images()

        def finish(rc, why=None):
            return (rc, q, u, state), why

        if self.pin and any(row[2] == self.pin - 1 and row[4] & 2 for row in (src, dst)):
            return finish(-5, "pinned writer")
        if self.in_fd not in (0, 7) or self.out_fd not in (1, 5):
            return finish(-9)
        positions = []
        for row, value, address in ((src, self.offset, self.address), (dst, self.dest, self.destination)):
            if value is None:
                positions.append(row[3])
            elif BASE <= address <= BASE + PAGE - 8:
                positions.append(struct.unpack_from("<Q", u, address - BASE)[0])
            else:
                return finish(-14, "fixed window")
        if self.flags:
            return finish(-22)
        if not src[4] & 1 or not dst[4] & 2 or dst[5]:
            return finish(-9)
        x, y = positions
        if max(x, y) + self.count > U64:
            return finish(-75)
        a, b = src[2], dst[2]
        # generic_write_check_limits runs before rw_verify_area rejects a
        # negative input position. Only the EOF comparison uses signed x here.
        signed_x = C.c_int64(x).value
        requested = min(self.count, max(0, sizes[a] - signed_x))
        if requested and y == LIMIT:
            return finish(-27)
        if signed_x < 0 or y > LIMIT:
            return finish(-22)
        if not requested:
            return finish(0)
        if a == b and abs(x - y) < requested:
            return finish(-22)
        if y >= PAGE:
            return finish(-28, "capacity")
        n = min(requested, PAGE - y)
        if (versions[b] == U64 or (self.offset is None and src[1] == U64)
                or (self.dest is None and dst[1] == U64)):
            return finish(-5, "local generation")
        chunk = data[a][x:x + n]
        if y > sizes[b]:
            data[b][sizes[b]:y] = bytes(y - sizes[b])
        data[b][y:y + n] = chunk
        versions[b] += 1
        sizes[b] = max(sizes[b], y + n)
        rows = [src, dst]
        for i, (value, addr, pos) in enumerate(((self.offset, self.address, x),
                                                (self.dest, self.destination, y))):
            row = rows[i]
            if value is None:
                rows[i] = (row[0], row[1] + 1, row[2], pos + n, *row[4:])
                if self.shared:
                    rows[1 - i] = rows[i]
            else:
                put(u, addr - BASE, pos + n)
        state = self.encode(rows, (data, sizes, versions))
        return finish(n, "capacity" if n < requested else None)


def linux(c, expected):
    rc, _, user, state = expected
    with contextlib.ExitStack() as scope:
        def keep(fd):
            scope.callback(os.close, fd)
            return fd

        files = [keep(os.memfd_create("copy-file-range")) for _ in range(2)]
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
        page = C.create_string_buffer(bytes(c.buffers()[1]), PAGE)
        ip = C.byref(page, c.address - BASE) if c.offset is not None else None
        op = C.byref(page, c.destination - BASE) if c.dest is not None else None
        fd_in = i if c.in_fd in (0, 7) else 0xffffffff
        fd_out = o if c.out_fd in (1, 5) else 0xffffffff
        value = LIBC.syscall(326, C.c_ulong(TAG | fd_in), ip, C.c_ulong(TAG | fd_out), op,
                             C.c_ulong(c.count), C.c_ulong(TAG | c.flags))
        actual = -C.get_errno() if value == -1 else value
        assert actual == rc, ("Linux result", actual, rc, c)
        assert page.raw == user, ("Linux offset writeback", c)
        for row, fd in ((src, i), (dst, o)):
            cursor, = struct.unpack_from("<Q", state, 400 + row[0] * 48)
            assert os.lseek(fd, 0, os.SEEK_CUR) == cursor, ("Linux cursor", c)
        for index, fd in enumerate(files):
            at = 768 + index * 4112
            size, = struct.unpack_from("<Q", state, at + 8)
            assert os.fstat(fd).st_size == size, ("Linux size", c)
            assert os.pread(fd, PAGE, 0) == state[at + 16:at + 16 + size], ("Linux bytes", c)


def cases():
    for x, y, n, reverse in itertools.product(
            (None, 0, 1, 31, 32, 41, -1, -2, LIMIT), (None, 0, 5, 17, 4095, 4096, -1, LIMIT),
            (0, 1, 7, 4096, 2**32, U64), (False, True)):
        yield Range(offset=x, dest=y, count=n, reverse=reverse)
    for shared, x, y, n in itertools.product((False, True), (None, 0, 7, 16, 31),
                                              (None, 0, 7, 16, 33), (0, 1, 7, 9, 99)):
        yield Range(same=True, shared=shared, offset=x, dest=y, count=n, imode=3, omode=3)
    for inp, out, flags, append in itertools.product((1, 2, 3), (1, 2, 3), (0, 1), (False, True)):
        yield Range(imode=inp, omode=out, flags=flags, append=append)
    for field, x, y in itertools.product(("igen", "ogen", "version"), (None, 0), (None, 0)):
        yield replace(Range(offset=x, dest=y), **{field: U64})
    for delta in (-1, 0, 1, 4088, 4089, PAGE, 2**48):
        yield Range(offset=0, address=BASE + delta, dest=0, size=PAGE, count=PAGE)
        yield Range(dest=0, destination=BASE + delta, flags=1)
    for delta in range(9):
        yield Range(offset=0, address=BASE + 20, dest=0, destination=BASE + 20 + delta)
    for i, o, flags in itertools.product((0, 3, 8), (1, 2, 8), (0, 1)):
        yield Range(in_fd=i, out_fd=o, flags=flags)
    yield Range(pin=1)
    yield Range(pin=2)
    yield Range(x=0, y=0, size=PAGE, count=PAGE)


def main():
    if not __debug__ or platform.system() != "Linux" or platform.machine() != "x86_64":
        raise SystemExit("Requires assertions and a Linux x86-64 host")
    compiler = Path(shutil.which(sys.argv[1]) or sys.argv[1]).resolve(strict=True)
    assert hashlib.sha256(compiler.read_bytes()).hexdigest() == (
        "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54")
    retained = (ROOT / "src/x86_vfs_exec_io_syscalls.hepta").read_bytes()
    header = (ROOT / "src/x86_vfs_sendfile.inc.hepta").read_bytes()
    prefix = (ROOT / "src/x86_vfs_copy_file_range.inc.hepta").read_bytes()
    original = header + retained.split(b"\n", 1)[1]
    source = prefix + original.split(b"\n", 1)[1]

    def compile_source(data):
        return subprocess.run([compiler], input=data, stdout=subprocess.PIPE, check=True,
                              env={"PATH": "", "LC_ALL": "C"}, timeout=120).stdout

    with tempfile.TemporaryDirectory() as directory:
        def link(name, data):
            obj = Path(directory) / (name + ".o")
            obj.write_bytes(data)
            return stream.load(obj)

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
        old = link("stream", compile_source(original))
        inherited = 0
        for c in stream.cases():
            assert call(fn, c.buffers()) == call(old, c.buffers()), c
            inherited += 1
        regressed = stream.regressions(fn, old)
        guarded = stream.guards(fn)
        # Descriptor existence precedes offset access. With a valid descriptor
        # a malformed user address precedes both flags and mode errors.
        for fd, wanted in ((7, -14), (8, -9)):
            c = Range(in_fd=fd, imode=2, flags=1, offset=0, address=BASE - 1)
            q, u, s = c.buffers()
            assert call(fn, (q, u, s)) == (wanted, q, u, s)
        controls = (
            ('r8:u64 = const() {"value":48}', 'r8:u64 = const() {"value":56}', Range(count=2)),
            ('r9:u64 = const() {"value":56}', 'r9:u64 = const() {"value":48}', Range()),
            ('compare.eq(access_bits,read)', 'compare.eq(modes,read)', Range(append=True)),
            ('compare.lt(rx,to_end)', 'compare.le(rx,to_end)', Range(same=True, x=9, y=2)),
            ('call(pu,ps,po,pq,next_y)', 'call(pu,ps,po,pq,next_x)', Range(dest=11)),
            ('call(pu,ps,pi,pp,next_x)', 'call(pu,ps,pi,pp,next_y)', Range(offset=7)),
            ('bool.or(xwrap,ywrap)', 'bool.or(xwrap,xwrap)', Range(offset=0, count=U64)),
            ('branch write_limit too_big() invalid()', 'branch write_limit invalid() invalid()',
             Range(offset=-2, dest=LIMIT, count=1)),
        )
        for i, (before, after, c) in enumerate(controls):
            assert prefix.count(before.encode()) == 1
            mutant = source.replace(before.encode(), after.encode(), 1)
            altered = link(f"control-{i}", compile_source(mutant))
            assert call(altered, c.buffers()) != c.expected()[0], before
        print(json.dumps(dict(host=platform.release(), copy_file_range=sum(results.values()),
                              comparisons=results, inherited_sendfile=inherited,
                              stream_guards=guarded, stream_regressions=regressed, precedence=2,
                              detected=len(controls), object_sha256=hashlib.sha256(subject).hexdigest()),
                         sort_keys=True))


if __name__ == "__main__":
    main()
