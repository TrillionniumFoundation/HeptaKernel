#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise native HIA FD planning and compare open-file access with Linux."""
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile

Q = struct.Struct("<QQQ")
SLOT = struct.Struct("<QQQQ")
REPLY = struct.Struct("<QqQQQ")
MAX = 2**64 - 1
COMPILER_SHA = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"


def expected(request, table):
    if len(request) != Q.size or len(table) % SLOT.size or len(table) > 2048:
        return (2, 0, 0, 0, 0)
    fd, cookie, op = Q.unpack(request)
    if op > 2:
        return (2, 0, 0, 0, 0)
    if fd >= len(table) // SLOT.size:
        return (0, -errno.EBADF, 0, 0, 0)
    generation, target, mode, reserved = SLOT.unpack_from(table, fd * SLOT.size)
    if reserved or mode > 3 or bool(target) != bool(mode):
        return (2, 0, 0, 0, 0)
    if not mode or cookie != generation or (op != 2 and not mode & (1 << op)):
        return (0, -errno.EBADF, 0, 0, 0)
    return (0, 0, target, generation, mode)


def check(fn, request, table, capacity):
    want = expected(request, table) if capacity >= REPLY.size else (1,)
    qbytes = b"Q" + request + b"Q"
    tbytes = b"T" * 3 + table + b"T" * 2
    q = ctypes.create_string_buffer(qbytes, len(qbytes))
    t = ctypes.create_string_buffer(tbytes, len(tbytes))
    r = ctypes.create_string_buffer(b"R" * (capacity + 8), capacity + 8)
    rc = fn(ctypes.addressof(q) + 1, len(request), ctypes.addressof(r) + 3, capacity,
            ctypes.addressof(t) + 3, len(table))
    body = b"" if capacity < REPLY.size else REPLY.pack(*want)
    expect = b"R" * 3 + body + b"R" * (capacity + 5 - len(body))
    if (rc, r.raw, q.raw, t.raw) != (want[0], expect, qbytes, tbytes):
        raise AssertionError((rc, want, request.hex(), capacity))
    return want


def synthetic(fn):
    rng = random.Random(0xFD40)
    calls = 0
    for total in (0, 1, 2, 17, 63, 64):
        rows = [(i + 1, 500 + i if i % 4 else 0, i % 4, 0) for i in range(total)]
        table = b"".join(SLOT.pack(*row) for row in rows)
        for fd in [*range(total), total, MAX, 1 << 63]:
            for cookie in (0, fd if fd <= MAX else 0, min(fd + 1, MAX), MAX):
                for op in (0, 1, 2, 3, MAX):
                    for cap in (0, 39, 40, 64):
                        check(fn, Q.pack(fd, cookie, op), table, cap)
                        calls += 1
    for entry in ((1,0,1,0),(1,1,0,0),(1,1,4,0),(1,1,1,1),(MAX,8,3,0)):
        for qlen in (0, 23, 24, 25):
            q = (Q.pack(1, entry[0], 2) + b"Z")[:qlen]
            table = SLOT.pack(0,0,0,0) + SLOT.pack(*entry)
            for slen in (0, 31, 32, 63, 64, 65, 2048, 2049, 2080):
                check(fn,q,(table + b"A" * 2080)[:slen],80)
                calls += 1
    for _ in range(1000):
        mode = rng.randrange(1,4)
        cookie, obj = rng.getrandbits(64), rng.randrange(1,MAX)
        rows = [SLOT.pack(0,0,0,0), SLOT.pack(cookie,obj,mode,0)]
        table = b"".join(rows)
        for op in range(3):
            check(fn, Q.pack(1,cookie,op), table, 40)
            calls += 1
    return calls


def linux(fn):
    """Map actual capability results; generation/token are explicitly HIA-only."""
    calls = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "testfile"
        path.write_bytes(b"abc")
        for mode, flags in enumerate((os.O_RDONLY, os.O_WRONLY, os.O_RDWR), 1):
            fd = os.open(path, flags)
            try:
                # Vary HIA table slot independently of the host's incidental fd.
                table = 63 * SLOT.pack(0,0,0,0) + SLOT.pack(55,101,mode,0)
                for op, action in enumerate((lambda: os.pread(fd,1,0),
                                             lambda: os.pwrite(fd,b"z",0),
                                             lambda: os.fstat(fd))):
                    try:
                        action()
                        result = 0
                    except OSError as exc:
                        result = -exc.errno
                    assert check(fn,Q.pack(63,55,op),table,40)[1] == result
                    calls += 1
            finally:
                os.close(fd)
    return calls


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(compiler, source, out, label):
    obj = out / (label + ".o")
    shared = out / (label + ".so")
    with source.open("rb") as inp, obj.open("wb") as dst:
        subprocess.run([str(compiler)], stdin=inp, stdout=dst, env={"PATH":""}, check=True, timeout=10)
    assert not subprocess.check_output(["nm","-u",str(obj)]).strip()
    subprocess.run(["ld","-shared","-z","noexecstack","-o",str(shared),str(obj)],check=True)
    for f in (obj,shared):
        subprocess.run(["objcopy","-O","binary","-j",".text",str(f),str(f)+".text"],check=True)
    assert sha(Path(str(obj)+".text")) == sha(Path(str(shared)+".text"))
    fn = ctypes.CDLL(str(shared.resolve())).f0
    fn.argtypes = [ctypes.c_void_p,ctypes.c_size_t]*3
    fn.restype = ctypes.c_uint32
    return fn, sha(obj), sha(Path(str(obj)+".text"))


def run(compiler, out):
    assert sha(compiler) == COMPILER_SHA
    root = Path(__file__).resolve().parents[1]
    out.mkdir()
    source = root / "src/vfs_fd_route.hepta"
    fn, obj_sha, text_sha = build(compiler, source, out, "fd")
    mutants = (
        ("slot-cookie", "compare.eq(ag,av)", "compare.eq(ag,ag)", Q.pack(0,8,2), SLOT.pack(9,71,3,0)),
        ("read-mode", "bit.and(pm,needmask)", "bit.or(pm,needmask)", Q.pack(0,9,0), SLOT.pack(9,71,2,0)),
        ("reserved-shape", "compare.eq(reserved,tz)", "compare.eq(reserved,reserved)", Q.pack(0,9,2), SLOT.pack(9,71,3,1)),
        ("object-field", "call(yr,yc,yz,yo,yv,ym)", "call(yr,yc,yz,yv,yv,ym)", Q.pack(0,9,2), SLOT.pack(9,71,3,0)),
    )
    for label, original, replacement, request, table in mutants:
        baseline = source.read_text()
        assert baseline.count(original) == 1
        edited = out / (label + ".hepta")
        edited.write_text(baseline.replace(original,replacement))
        mutant, _, _ = build(compiler,edited,out,label)
        try:
            check(mutant,request,table,40)
        except AssertionError:
            continue
        raise AssertionError("mutation escaped: " + label)
    report = {"compiler":COMPILER_SHA, "source":sha(source), "object":obj_sha,
              "text":text_sha, "mutation_controls":len(mutants), "synthetic":synthetic(fn),
              "linux_live_fd_checks":linux(fn), "guest_vfs":False}
    (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")


if __name__ == "__main__":
    if sys.flags.optimize:
        raise RuntimeError("run with assertions enabled")
    run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
