#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check ordinary overlapping host calls against native subjects and serial replay."""
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import errno
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
ISSUE = runpy.run_path(str(ROOT / "tests/test_vfs_fd_cross_table_reissue.py"))
BORROW = runpy.run_path(str(ROOT / "tests/test_vfs_fd_two_borrow.py"))
CLOSE = runpy.run_path(str(ROOT / "tests/test_vfs_fd_final_close.py"))
HOLD = ISSUE["BASE"]
U = C.c_uint64
R, Q, L, H, ROW, MAX = (ISSUE[k] for k in ("R", "Q", "L", "H", "ROW", "MAX"))
BADFD = R.pack(0, (-errno.EBADF) & MAX, 0, 0, 0)
REISSUE, LEASE, RELEASE, DROP, OBSERVE = range(5)


def oracle(op, args, s):
    if op == REISSUE:
        return ISSUE["oracle"](Q.pack(*args), s, R.size)
    if op in (LEASE, RELEASE):
        rc, rep, ledger = BORROW["oracle"](BORROW["Q"].pack(op == RELEASE, *args),
                                            s[40:80], R.size)
        return rc, rep, s[:40]+ledger+s[80:]
    if op == OBSERVE:
        return (*HOLD["oracle"](s, R.size, 0), s)
    domain, obj, gen = args
    a, b = H.unpack_from(s)[:2]
    if domain not in (a, b) or L.unpack_from(s, 40)[0] != obj:
        return 0, BADFD, s
    offset = 80 if domain == a else 112
    row = s[offset:offset+32]
    if ROW.unpack(row)[1] != obj:
        return 0, BADFD, s
    rc, rep, replaced = CLOSE["oracle"](CLOSE["Q"].pack(0, gen), row, R.size)
    if rc or R.unpack(rep)[1]:
        return rc, rep, s
    other = 112 if offset == 80 else 80
    survivor = ROW.unpack_from(s, other)[1] == obj
    lrc, lrep, ledger = BORROW["oracle"](BORROW["Q"].pack(2, obj, survivor), s[40:80],
                                         R.size)
    assert lrc == 0 and R.unpack(lrep)[1] == 0
    new = s[:40]+ledger+s[80:offset]+replaced+s[offset+32:]
    assert HOLD["oracle"](new, R.size, 0)[0] == 0
    return rc, rep, new


def compile_adapter(output, control=None):
    cc = os.environ.get("CC", "cc")
    flags = [f"-D{control}"] if control else []
    src = ROOT / "validation/vfs_fd_mutex_adapter.c"
    subprocess.run([cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-fPIC",
                    "-shared", "-pthread", *flags, str(src), "-o", str(output)],
                   check=True)
    lib = C.CDLL(str(output))
    lib.fd_owner_create.argtypes = [C.POINTER(U)] + [C.c_void_p]*4
    lib.fd_owner_create.restype = C.c_void_p
    lib.fd_owner_apply.argtypes = [C.c_void_p, C.c_uint, C.POINTER(U), C.POINTER(U),
                                   C.POINTER(U), C.POINTER(U)]
    lib.fd_owner_apply.restype = C.c_int
    lib.fd_owner_destroy.argtypes = [C.c_void_p]
    lib.fd_owner_destroy.restype = None
    return lib


def run_call(lib, owner, op, args, barrier=None):
    q = (U*7)(*args)
    rep, seq, snapshot = (U*5)(), U(), (U*18)()
    if barrier is not None:
        barrier.wait(timeout=10)
    begin = time.monotonic_ns()
    rc = lib.fd_owner_apply(owner, op, q, rep, C.byref(seq), snapshot)
    end = time.monotonic_ns()
    return seq.value, op, args, rc, bytes(rep), bytes(snapshot), begin, end


def race(pool, lib, owner, cases):
    barrier = threading.Barrier(len(cases))
    futures = [pool.submit(run_call, lib, owner, *case, barrier) for case in cases]
    return [f.result(timeout=15) for f in futures]


def replay(s, history, ordinal):
    order = sorted(history)
    for seq, op, args, rc, rep, got, begin, _ in order:
        ordinal += 1
        assert seq == ordinal, ("ordinal", seq, ordinal)
        assert not any(peer[7] < begin and peer[0] >= seq for peer in order)
        want = oracle(op, args, s)
        if (rc, rep, got) != want:
            raise AssertionError("serialized replay differs", op, args, rc, want[0])
        s = got
    return s, ordinal


def main():
    compiler, out = (Path(x).resolve() for x in sys.argv[1:])
    out.mkdir(parents=True, exist_ok=False)
    sha, build, bind = (ISSUE[k] for k in ("sha", "build", "bind"))
    assert sha(compiler) == "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
    names = ["vfs_fd_cross_table_reissue", "vfs_fd_two_borrow", "vfs_fd_final_close",
             "vfs_fd_cross_table_hold"]
    objects = {name: build(compiler, ROOT/"src"/(name+".hepta"), out/(name+".so"))
               for name in names}
    subjects = [bind(out/(name+".so")) for name in names]
    lib = compile_adapter(out/"owner.so")
    split = compile_adapter(out/"split.so", "TEST_SPLIT_REISSUE")
    omit = compile_adapter(out/"omit.so", "TEST_OMIT_RECONCILE")
    base = ISSUE["state"]([(7,0,0,0)], [(19,0,0,0)])
    invalid = ISSUE["state"]([(7,0,0,0)], [(19,0,0,0)], ids=(41,41))
    def new(obj, s, domain):
        old, _, _, _, epoch = L.unpack_from(s, 40)
        slot = ROW.unpack_from(s, 80 if domain == 41 else 112)[0]
        return old, obj, epoch, domain, 0, slot, 1

    initial = [(REISSUE, new(102,base,41)), (REISSUE, new(103,base,42))]
    assert not lib.fd_owner_create((U*18).from_buffer_copy(invalid), *subjects)
    calls = releases = closes = linux_reads = dual_closes = 0
    with ThreadPoolExecutor(max_workers=4) as pool, tempfile.TemporaryDirectory() as temp:
        p = Path(temp)/"shared"
        p.write_bytes(b"AB")
        for turn in range(64):
            owner = lib.fd_owner_create((U*18).from_buffer_copy(base), *subjects)
            assert owner
            try:
                a = race(pool, lib, owner, initial[::1 if turn%2 else -1])
                state, seq = replay(base, a, 0)
                assert sorted(x[3] for x in a) == [0, 2]
                obj, _, _, _, _ = L.unpack_from(state,40)
                dom = 41 if obj == 102 else 42
                gen = ROW.unpack_from(state,80 if dom == 41 else 112)[0]
                a = race(pool, lib, owner, [(LEASE,(obj,0)),(LEASE,(obj,1)),(OBSERVE,())])
                state, seq = replay(state, a, seq)
                _, _, t0, t1, _ = L.unpack_from(state,40)
                assert t0 and t1 and t0 != t1
                a = race(pool, lib, owner, [(DROP,(dom,obj,gen)),(DROP,(dom,obj,gen)),
                                           (RELEASE,(obj,t0)),(OBSERVE,())])
                state, seq = replay(state, a, seq)
                assert sorted(R.unpack(x[4])[1] for x in a if x[1] == DROP) == [0, (-errno.EBADF)&MAX]
                closes += 1
                assert L.unpack_from(state,40)[1:4] == (0,0,t1)
                a = race(pool, lib, owner, [(RELEASE,(obj,t1)),(REISSUE,new(104,state,dom)),
                                           (OBSERVE,())])
                state, seq = replay(state, a, seq)
                releases += 2
                if L.unpack_from(state,40)[0] == obj:
                    a = run_call(lib, owner, REISSUE, new(104,state,dom))
                    state, seq = replay(state, [a], seq)
                    assert a[3] == 0
                assert L.unpack_from(state,40)[:4] == (104,1,0,0)
                calls += seq
            finally:
                lib.fd_owner_destroy(owner)

            # A separate Linux comparator for overlapping reads via a shared OFD.
            # Different FD numbers remain open throughout reads and are closed afterward.
            fd = os.open(p, os.O_RDONLY)
            try:
                peer = os.dup(fd)
                try:
                    start = threading.Barrier(2)
                    def one(n):
                        start.wait(timeout=10)
                        return os.read(n, 1)
                    work = [pool.submit(one, n) for n in (fd, peer)]
                    assert sorted(f.result(timeout=15) for f in work) == [b"A",b"B"]
                    assert os.read(fd, 1) == b""
                    linux_reads += 2
                finally:
                    os.close(peer)
            finally:
                os.close(fd)

        dual = ISSUE["state"]([(7,101,1,0)], [(19,101,1,0)], (101,2,0,0,7))
        for turn in range(32):
            owner = lib.fd_owner_create((U*18).from_buffer_copy(dual), *subjects)
            assert owner
            try:
                a = race(pool, lib, owner, [(LEASE,(101,0)),(LEASE,(101,1))])
                state, seq = replay(dual, a, 0)
                _, _, t0, t1, epoch = L.unpack_from(state,40)
                cases = [(DROP,(41,101,7)),(DROP,(42,101,19)),(OBSERVE,())]
                a = race(pool, lib, owner, cases[::1 if turn%2 else -1])
                state, seq = replay(state, a, seq)
                assert all(x[3] == 0 and R.unpack(x[4])[1] == 0
                           for x in a if x[1] == DROP)
                dual_closes += 2
                dom = 41 if turn%2 else 42
                assert L.unpack_from(state,40) == (101,0,t0,t1,epoch)
                a = race(pool, lib, owner, [(RELEASE,(101,t0)),(RELEASE,(101,t1)),
                                           (REISSUE,new(102,state,dom)),(OBSERVE,())])
                state, seq = replay(state, a, seq)
                if L.unpack_from(state,40)[0] == 101:
                    a = run_call(lib, owner, REISSUE, new(102,state,dom))
                    state, seq = replay(state, [a], seq)
                    assert a[3] == 0
                assert L.unpack_from(state,40)[:4] == (102,1,0,0)
                calls += seq
            finally:
                lib.fd_owner_destroy(owner)

        owner = split.fd_owner_create((U*18).from_buffer_copy(base), *subjects)
        assert owner
        try:
            a = race(pool, split, owner, initial)
            assert [x[3] for x in a] == [0, 0] # both copied the same vacant snapshot
            try:
                replay(base, a, 0)
            except AssertionError as e:
                assert e.args[0] == "serialized replay differs"
            else:
                raise AssertionError("split snapshot/commit control went undetected")
        finally:
            split.fd_owner_destroy(owner)

    owner = omit.fd_owner_create((U*18).from_buffer_copy(dual), *subjects)
    assert owner
    try:
        broken = run_call(omit, owner, DROP, (41,101,7))
        assert (broken[0], broken[3], broken[4], broken[5]) == (
            0, -errno.EIO, bytes(R.size), bytes(len(dual)))
        assert replay(dual, [run_call(omit, owner, OBSERVE, ())], 0) == (dual, 1)
    finally:
        omit.fd_owner_destroy(owner)

    # Do not bind deterministic evidence to nondeterministic OS scheduling;
    # the actual count is separately logged and must lie in the exact range.
    minimum, maximum = 64*12 + 32*9, 64*13 + 32*10
    assert minimum <= calls <= maximum
    print(f"serially replayed {calls} native-backed operations")
    report = dict(histories=96, min_operations=minimum, max_operations=maximum,
                  overlapping_cross_table_closes=dual_closes,
                  guarded_duplicate_closes=closes, successful_releases=releases+64,
                  actual_linux_shared_ofd_reads=linux_reads, detected_split_controls=1, rolled_back_incomplete_close_controls=1,
                  rejected_malformed_initial_states=1, objects=objects,
                  guest_kernel_mutex=False, global_reclamation=False)
    (out/"report.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n")


if __name__ == "__main__":
    main()
