#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native bounded lowest-free descriptor duplication and real Linux F_DUPFD comparator."""
import ctypes as C
import errno
import fcntl
import json
import os
from pathlib import Path
import random
import resource
import runpy
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
helpers = runpy.run_path(str(ROOT / "tests/test_vfs_ram_file.py"))
build, bind, sha = (helpers[k] for k in ("build", "bind", "sha"))
Q = struct.Struct("<3Q")
R = struct.Struct("<5Q")
S = struct.Struct("<4Q")
MAX = (1 << 64) - 1
LOCK = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"


def pack_rows(rows):
    return b"".join(S.pack(*row) for row in rows)


def error(code):
    return R.pack(0, -code & MAX, 0, 0, 0)


def valid(row):
    _, obj, mode, reserved = row
    return mode in (0, 1, 2, 3) and bool(mode) == bool(obj) and reserved == 0


def oracle(req, table, cap):
    if cap < R.size:
        return 1, b"", table
    bad = (2, R.pack(2, 0, 0, 0, 0), table)
    if len(req) != Q.size or len(table) % S.size or len(table) > 2048:
        return bad
    src, expect, minimum = Q.unpack(req)
    rows = list(S.iter_unpack(table))
    if src >= len(rows):
        return 0, error(errno.EBADF), table
    generation, obj, mode, _ = rows[src]
    if not valid(rows[src]):
        return bad
    if expect != generation or not mode:
        return 0, error(errno.EBADF), table
    if minimum >= len(rows):
        return 0, error(errno.EINVAL), table
    for index in range(minimum, len(rows)):
        row = rows[index]
        if not valid(row):
            return bad
        if not row[2]:
            if row[0] >= MAX - 1:
                return 0, error(errno.EOVERFLOW), table
            rows[index] = (row[0] + 1, obj, mode, 0)
            return 0, R.pack(0, 0, index, row[0] + 1, obj), pack_rows(rows)
    return 0, error(errno.EMFILE), table


def guard(value):
    # Deliberately unaligned payload, read/write neighbour checks.
    return C.create_string_buffer(b"L" * 5 + value + b"R" * 11, len(value) + 16)


def check(fn, req, table, cap=40):
    status, reply, after = oracle(req, table, cap)
    q, r, t = guard(req), guard(b"?" * cap), guard(table)
    result = fn(C.addressof(q) + 5, len(req), C.addressof(r) + 5, cap,
                C.addressof(t) + 5, len(table))
    assert (result, q.raw, r.raw, t.raw) == (
        status, guard(req).raw, guard(reply + b"?" * (cap - len(reply))).raw,
        guard(after).raw), (result, status, req.hex(), r.raw.hex(), reply.hex())
    return status, reply, after


def campaign(fn):
    rng = random.Random(0xFD64)
    accepted = refused = 0
    normal = pack_rows([(3, 101, 3, 0), (7, 700, 1, 0), (8, 0, 0, 0)])
    shape = [(b"0" * n, normal, 40) for n in range(49)]
    shape += [(Q.pack(0, 3, 0), (normal + bytes(2049))[:n], 40)
              for n in (0, 1, 31, 32, 33, 63, 64, 65, 2048, 2049)]
    shape += [(Q.pack(0, 3, 0), normal, n) for n in (0, 1, 39, 40, 41, 48)]
    for length in (1, 2, 3, 17, 64):
        for source in range(length):
            for minimum in {0, source, (source + 1) % length, length - 1, length, MAX}:
                for filler in ((9, 0, 0, 0), (9, 0, 1, 0), (9, 888, 1, 0),
                               (MAX - 2, 0, 0, 0), (MAX - 1, 0, 0, 0), (MAX, 0, 0, 0)):
                    rows = [filler] * length
                    rows[source] = (3, 101, 3, 0)
                    for g in (2, 3):
                        shape.append((Q.pack(source, g, minimum), pack_rows(rows), 40))
    for _ in range(600):
        n = rng.randrange(1, 65)
        source = rng.randrange(n)
        rows = [(rng.randrange(32), 301, 2, 0) if rng.randrange(3)
                else (rng.randrange(32), 0, 0, 0) for _ in range(n)]
        shape.append((Q.pack(source, rows[source][0], rng.randrange(n + 2)),
                      pack_rows(rows), 40))
    for req, state, cap in shape:
        status, reply, _ = check(fn, req, state, cap)
        if status == 0 and R.unpack(reply)[1] == 0:
            accepted += 1
        else:
            refused += 1
    return accepted, refused


def errno_is(code, f, *args):
    try:
        f(*args)
    except OSError as exc:
        assert exc.errno == code, (exc.errno, code)
    else:
        raise AssertionError(f"expected errno {code}")


def close_row(fn, table, fd, generation):
    a, b, t = guard(R.pack(fd, generation, 1, 0, 0)), guard(b"?" * 40), guard(table)
    rc = fn(C.addressof(a) + 5, 40, C.addressof(b) + 5, 40,
            C.addressof(t) + 5, len(table))
    after = bytearray(table)
    S.pack_into(after, fd * S.size, generation + 1, 0, 0, 0)
    assert rc == 0 and b.raw == guard(R.pack(0, 0, 0, generation + 1, 0)).raw
    assert t.raw == guard(after).raw
    return bytes(after)


def linux(fn, lifecycle):
    # This script runs as a separate process. Reserve the top 16 descriptors
    # under a temporary soft limit to make EMFILE and EINVAL observable.
    counts = dict(duplicates=0, occupied=0, close=0, shared_offsets=0,
                  errors=0, exact_reuses=0, native_closes=0)
    lower, ceiling = 48, 64
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    assert soft == resource.RLIM_INFINITY or soft >= ceiling
    with tempfile.TemporaryFile() as f:
        source = f.fileno()
        assert source < lower
        f.write(b"abcdefgh")
        f.flush()
        for fd in range(lower, ceiling):
            errno_is(errno.EBADF, fcntl.fcntl, fd, fcntl.F_GETFD)
        resource.setrlimit(resource.RLIMIT_NOFILE, (ceiling, hard))
        live = set()
        try:
            rng = random.Random(0xFDD)
            for _ in range(48):
                table_rows = [(0, 0, 0, 0)] * ceiling
                table_rows[source] = (9, 101, 3, 0)
                for fd in rng.sample(range(lower, ceiling), rng.randrange(17)):
                    assert os.dup2(source, fd, inheritable=False) == fd
                    live.add(fd)
                    table_rows[fd] = (1, 707, 3, 0)
                    counts["occupied"] += 1
                table = pack_rows(table_rows)
                for minimum, native_errno in ((ceiling, errno.EINVAL), (MAX, errno.EINVAL)):
                    _, reply, _ = check(fn, Q.pack(source, 9, minimum), table)
                    assert reply == error(native_errno)
                    errno_is(native_errno, fcntl.fcntl, source, fcntl.F_DUPFD, -1 if minimum == MAX else minimum)
                    counts["errors"] += 1
                _, reply, _ = check(fn, Q.pack(ceiling, 9, lower), table)
                assert reply == error(errno.EBADF)
                errno_is(errno.EBADF, fcntl.fcntl, ceiling, fcntl.F_DUPFD, lower)
                counts["errors"] += 1
                for minimum in (lower, rng.randrange(lower, ceiling), ceiling - 1):
                    _, reply, after = check(fn, Q.pack(source, 9, minimum), table)
                    _, e, fd, generation, obj = R.unpack(reply)
                    if e:
                        assert e == (-errno.EMFILE & MAX)
                        errno_is(errno.EMFILE, fcntl.fcntl, source, fcntl.F_DUPFD, minimum)
                        counts["errors"] += 1
                        continue
                    actual = fcntl.fcntl(source, fcntl.F_DUPFD, minimum)
                    live.add(actual)
                    prev_generation = S.unpack_from(table, fd * S.size)[0]
                    assert (actual, generation, obj) == (fd, prev_generation + 1, 101)
                    assert S.unpack_from(after, fd * S.size) == (generation, 101, 3, 0)
                    assert fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC == 0
                    assert os.lseek(source, 2, os.SEEK_SET) == 2
                    assert os.read(fd, 2) == b"cd" and os.lseek(source, 0, os.SEEK_CUR) == 4
                    counts["shared_offsets"] += 1
                    counts["duplicates"] += 1
                    os.close(fd)
                    live.remove(fd)
                    counts["close"] += 1
                    # Linux numeric reuse agrees with the native projection.
                    closed = close_row(lifecycle, after, fd, generation)
                    _, retry, reused_state = check(fn, Q.pack(source, 9, minimum), closed)
                    assert R.unpack(retry) == (0, 0, fd, generation + 2, 101)
                    reused = fcntl.fcntl(source, fcntl.F_DUPFD, minimum)
                    live.add(reused)
                    assert reused == fd
                    os.close(fd)
                    live.remove(fd)
                    counts["exact_reuses"] += 1
                    counts["close"] += 1
                    table = close_row(lifecycle, reused_state, fd, generation + 2)
                    counts["native_closes"] += 2
                for fd in sorted(live):
                    os.close(fd)
                    counts["close"] += 1
                live.clear()
        finally:
            for fd in live:
                os.close(fd)
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
    return counts


def main():
    compiler = Path(sys.argv[1]).resolve()
    out = Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert sha(compiler) == LOCK
    src = ROOT / "src/vfs_fd_duplicate_lowest.hepta"
    so = out / "duplicate.so"
    objects = {"default": build(compiler, src, so)}
    native = bind(so)
    accepted, refused = campaign(native)
    lifecycle_so = out / "lifecycle.so"
    objects["lifecycle"] = build(compiler, ROOT / "src/vfs_fd_lifecycle.hepta", lifecycle_so)
    lifecycle = bind(lifecycle_so)
    counts = linux(native, lifecycle)
    # Explicitly close the final admissible minimum slot at generation MAX.
    terminal_ok = pack_rows([(3, 101, 3, 0), (MAX - 2, 0, 0, 0), (0, 0, 0, 0)])
    _, reply, granted = check(native, Q.pack(0, 3, 1), terminal_ok)
    assert R.unpack(reply) == (0, 0, 1, MAX - 1, 101)
    terminal_closed = close_row(lifecycle, granted, 1, MAX - 1)
    _, reply, _ = check(native, Q.pack(0, 3, 1), terminal_closed)
    assert reply == error(errno.EOVERFLOW)
    clean = pack_rows([(3, 101, 3, 0), (0, 0, 0, 0), (0, 0, 0, 0)])
    terminal = pack_rows([(3, 101, 3, 0), (MAX - 1, 0, 0, 0), (0, 0, 0, 0)])
    rogue = pack_rows([(3, 101, 3, 0), (0, 900, 1, 5), (0, 0, 0, 0)])
    controls = [
        ("skip-minimum", b"jump scan(nr,nt,no,nm,nexti,nn)", b"jump scan(nr,nt,no,nm,nn,nn)", Q.pack(0, 3, 0), clean),
        ("ignore-stale-source", b"compare.eq(ag,av)", b"compare.eq(av,av)", Q.pack(0, 4, 0), clean),
        ("skip-slot-shape", b"branch checked availability", b"branch unchecked availability", Q.pack(0, 3, 1), rogue),
        ("consume-close-headroom", b'{"value":18446744073709551614}', b'{"value":18446744073709551615}', Q.pack(0, 3, 1), terminal),
    ]
    data = src.read_bytes()
    for name, old, new, req, state in controls:
        assert data.count(old) == 1
        changed = data.replace(old, new)
        if name == "skip-slot-shape":
            changed = changed.replace(b"branch unchecked", b"unchecked:bool = compare.eq(dmode,dmode)\n  branch unchecked")
        mut = out / f"{name}.hepta"
        mut.write_bytes(changed)
        target = out / f"{name}.so"
        objects[name] = build(compiler, mut, target)
        try:
            check(bind(target), req, state)
        except AssertionError:
            pass
        else:
            raise AssertionError(f"undetected control: {name}")
    report = dict(native_accepted=accepted, native_refused=refused, linux=counts,
                  compiler=LOCK, objects=objects, compiled_controls=len(controls),
                  live_guest=False, exclusive_owner_required=True, disjoint_buffers_required=True,
                  full_linux_acceptance="HOLD")
    (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
