#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise two fixed table domains against HIA close and lease transitions."""
import ctypes as C
import itertools
import json
import os
import random
import runpy
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_vfs_fd_two_borrow.py"))
build, bind, sha, Lease = (BASE[k] for k in ("build", "bind", "sha", "Ledger"))
H, R, ROW, Q = (struct.Struct(f"<{k}Q") for k in (10, 5, 4, 2))
LEASE, OPER = (struct.Struct(f"<{k}Q") for k in (5, 3))
OID = 101


def pack(a, b, ledger, ids=(41, 42), mode=1):
    return H.pack(*ids, len(a)//32, len(b)//32, mode, *LEASE.unpack(ledger))+a+b


def oracle(data, cap, reserve):
    if cap < 40:
        return 1, b""
    bad = 2, R.pack(2, 0, 0, 0, 0)
    if len(data) < H.size or reserve:
        return bad
    ida, idb, na, nb, mode, obj, n, a, b, epoch = H.unpack_from(data)
    if (not ida or not idb or ida == idb or max(na, nb) > 64
            or len(data) != 80+32*(na+nb) or mode not in (1, 2, 3)
            or not obj or n > 64 or max(a, b) > epoch or (a and a == b)):
        return bad
    rows = list(ROW.iter_unpack(data[80:]))
    if any(res or md > 3 or bool(o) != bool(md) or (o == obj and md != mode)
           for _, o, md, res in rows):
        return bad
    ca = sum(o == obj for _, o, _, _ in rows[:na])
    cb = sum(o == obj for _, o, _, _ in rows[na:])
    if ca+cb != n:
        return bad
    return 0, R.pack(0, ca, cb, int(bool(a))+int(bool(b)), int(not (n or a or b)))


def check(fn, data, cap=48, reserve=0):
    original = b"r"*3+data+b"q"*7
    src = C.create_string_buffer(original, len(original))
    out = C.create_string_buffer(b"d"*(cap+12), cap+12)
    guard = C.create_string_buffer(b"x"*(reserve+6), reserve+6)
    rc, rep = oracle(data, cap, reserve)
    got = fn(C.addressof(src)+3, len(data), C.addressof(out)+5, cap,
             C.addressof(guard)+3, reserve)
    assert (got, src.raw, out.raw, guard.raw) == (
        rc, original, b"d"*5+rep+b"d"*(cap+7-len(rep)), b"x"*(reserve+6)
    ), ("native", got, rc, data[:80].hex())
    return R.unpack(out.raw[5:45]) if cap>=40 else None


def random_campaign(fn):
    rng = random.Random(0xC05A)
    calls = 0
    for _ in range(500):
        rows = [
            [ROW.pack(i, o, int(bool(o)), 0)
             for i, o in enumerate(rng.choices((0, OID, OID+1), k=rng.randrange(65)))]
            for _ in range(2)
        ]
        n = sum(ROW.unpack(x)[1] == OID for part in rows for x in part)
        a, b = rng.choice(((0,0), (0,17), (9,0), (9,17)))
        q = pack(*(b"".join(p) for p in rows), LEASE.pack(OID,n,a,b,17))
        for data in (q, q[:-1], q+b"w", q[:8]+q[:8]+q[16:]):
            check(fn, data, rng.choice((0,39,40,48,55)))
            calls += 1
    for a, b in itertools.product((0, 1, 31, 32, 63, 64), repeat=2):
        q = pack(ROW.pack(0,OID,1,0)*a, ROW.pack(0,OID,1,0)*b,
                 LEASE.pack(OID,a+b,0,0,0))
        check(fn,q)
        calls += 1
    return calls


def linux_pair(native, borrow, close):
    # Fork creates distinct fd tables referencing the same OFD. The second
    # closer observes the shared cursor in both close orders. Leases are HIA-only.
    closed = calls = 0
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "data"
        path.write_bytes(b"abcd")
        for order in (0, 1)*12:
            fd = os.open(path, os.O_RDONLY)
            go_r, go_w = os.pipe()
            ack_r, ack_w = os.pipe()
            pid = os.fork()
            if pid == 0:
                try:
                    os.close(go_w); os.close(ack_r)
                    if os.read(go_r,1) != b"g" or os.read(fd,1) != (b"b" if order == 0 else b"a"):
                        os._exit(81)
                    os.close(fd)
                    os.write(ack_w,b"a")
                except BaseException:
                    os._exit(82)
                os._exit(0)
            os.close(go_r); os.close(ack_w)
            held_fd = fd
            try:
                if order == 0: assert os.read(fd,1) == b"a"
                tables = [C.create_string_buffer(ROW.pack(7,OID,1,0),32),
                          C.create_string_buffer(ROW.pack(19,OID,1,0),32)]
                ledger = Lease(borrow,LEASE.pack(OID,2,0,0,0))
                toks = [ledger.check(OPER.pack(0,OID,i))[3] for i in range(2)]
                def observe(expect):
                    nonlocal calls
                    assert check(native,pack(*(t.raw for t in tables),ledger.state)) == (0,*expect)
                    calls += 1
                def native_close(i,gen):
                    nonlocal closed
                    req = C.create_string_buffer(Q.pack(0,gen))
                    rep = C.create_string_buffer(40)
                    assert close(C.addressof(req),16,C.addressof(rep),40,
                                 C.addressof(tables[i]),32) == 0
                    status, err, obj, new_gen, local = R.unpack(rep.raw)
                    assert (status, err, obj, new_gen, local) == (0,0,OID,gen+1,0)
                    # Reconcile receipt with the untouched table's surviving slot.
                    other = int(ROW.unpack(tables[1-i].raw)[1] == OID)
                    assert ledger.check(OPER.pack(2,OID,local+other))[4] == 0
                    closed += 1
                observe((1,1,2,0))
                def host_close(i):
                    nonlocal held_fd
                    if i == 0:
                        os.close(fd); held_fd = -1
                    else:
                        os.write(go_w,b"g")
                        assert os.read(ack_r,1) == b"a"
                gens = (7,19)
                native_close(order,gens[order])
                host_close(order)
                observe((0,1,2,0) if order == 0 else (1,0,2,0))
                # Explicitly reject the false shortcut of consuming a local count.
                ls = list(LEASE.unpack(ledger.state)); ls[1] = 0
                assert check(native,pack(*(t.raw for t in tables),LEASE.pack(*ls)))[0] == 2
                calls += 1
                if order == 1: assert os.read(fd,1) == b"b"
                native_close(1-order,gens[1-order])
                host_close(1-order)
                observe((0,0,2,0))
                assert ledger.check(OPER.pack(1,OID,toks[1]))[4] == 0
                observe((0,0,1,0))
                assert ledger.check(OPER.pack(1,OID,toks[0]))[4] == 1
                observe((0,0,0,1))
            finally:
                os.close(go_w); os.close(ack_r)
                if held_fd >= 0: os.close(held_fd)
                assert os.waitpid(pid,0)[1] == 0
    return calls, closed


def main():
    compiler, out = (Path(x).resolve() for x in sys.argv[1:])
    out.mkdir(parents=True)
    assert sha(compiler) == "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
    subjects = dict(cross="vfs_fd_cross_table_hold", close="vfs_fd_final_close", borrow="vfs_fd_two_borrow")
    objs = {k:build(compiler,ROOT/"src"/(v+".hepta"),out/(k+".so")) for k,v in subjects.items()}
    fn = bind(out/"cross.so")
    calls = random_campaign(fn)
    composed, closes = linux_pair(fn,bind(out/"borrow.so"),bind(out/"close.so"))
    empty = b""
    live = ROW.pack(7,OID,1,0)
    valid = LEASE.pack(OID,1,0,0,0)
    clear = LEASE.pack(OID,0,0,0,0)
    controls = (
       ("ignore-other-table","int.add.wrap(ra,rb)","int.add.wrap(ra,ra)",pack(empty,live,valid)),
       ("ignore-leases","bool.and(no_aliases,no_borrows)","bool.and(no_aliases,no_aliases)",pack(empty,empty,LEASE.pack(OID,0,0,4,4))),
       ("ledger-reconcile","compare.eq(all,rc)","compare.eq(all,all)",pack(empty,live,clear)),
       ("duplicate-domain","compare.ne(fa,fb)","compare.eq(fa,fa)",pack(empty,live,valid,ids=(42,42))),
       ("wrong-mode","bool.or(outside,same_mode)","bool.or(outside,same_obj)",pack(empty,live,valid,mode=2)),
    )
    src = (ROOT/"src/vfs_fd_cross_table_hold.hepta").read_text()
    for name, old, new, req in controls:
        assert src.count(old) == 1
        alt = out/(name+".hepta")
        alt.write_text(src.replace(old,new))
        objs[name] = build(compiler,alt,out/(name+".so"))
        try:
            check(bind(out/(name+".so")),req)
        except AssertionError as err:
            assert err.args[0][0] == "native"
        else:
            raise AssertionError("undetected "+name)
    # Reserved ABI slot is required empty.
    check(fn,pack(empty,live,valid),reserve=1)
    receipt = dict(native_observations=calls+composed+1,native_closes=closes,
                   actual_parent_child_closes=closes, simultaneous_leases=2,
                   distinct_descriptor_tables=2,controls=len(controls),objects=objs,
                   serialized_only=True,reclamation_executed=False)
    (out/"report.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:v for k,v in receipt.items() if k != "objects"},sort_keys=True))


if __name__ == "__main__":
    main()
